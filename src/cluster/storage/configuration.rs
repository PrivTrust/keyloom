//! Durable configuration-entry application and single-owner publication.
//! Live admission remains subject to the separate runtime transport guard.
use super::*;
use crate::cluster::{
    authority::application::{Prepared, Receipt},
    membership::Configuration,
};
use raft::eraftpb::{ConfState, EntryType};

/// Returned only after durable application commits. It is neither serializable
/// nor cloneable, and does not retain voting ownership after the owner exits.
pub(in crate::cluster) struct CommittedConfiguration {
    owner: Weak<Mutex<Inner>>,
    configuration: Configuration,
    index: u64,
    receipt: Receipt,
}
impl CommittedConfiguration {
    pub(in crate::cluster) fn configuration(&self) -> ConfState {
        self.configuration.to_raft()
    }
}
impl Persistent {
    #[cfg(test)]
    pub(in crate::cluster) fn refresh_peer_authority_for_test(
        &self,
        actual: &ConfState,
    ) -> Result<()> {
        self.peer_view.send_replace(None);
        self.reconcile_peer_authority(actual)
    }
    pub(in crate::cluster) fn peer_authority(&self) -> super::super::peer_authority::Handle {
        super::super::peer_authority::Handle::new(&self.peer_view)
    }
    /// Startup/snapshot reconciliation. Normal configuration publication requires
    /// the owned committed token below; storage cache updates never call this.
    pub(in crate::cluster) fn reconcile_peer_authority(&self, actual: &ConfState) -> Result<()> {
        self.require_live_membership()?;
        let actual_configuration = Configuration::from_raft(actual)?;
        if let Some(current) = self.peer_view.borrow().as_ref() {
            if current.configuration != actual_configuration {
                return Err("live peer authority differs from consensus configuration");
            }
            return Ok(());
        }
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let tx = sql(inner.state.unchecked_transaction())?;
        let next = self.project_peer_authority(&tx, actual)?;
        self.peer_view.send_replace(Some(Arc::new(next)));
        Ok(())
    }
    fn project_peer_authority(
        &self,
        tx: &Connection,
        actual: &ConfState,
    ) -> Result<super::super::peer_authority::View> {
        self.require_live_membership()?;
        let persisted = self.verified(tx)?;
        let applied = super::super::membership::Applied::load(tx)?;
        let configuration = Configuration::from_raft(actual)?;
        if applied.configuration() != &configuration {
            return Err("peer authority consensus reconciliation mismatch");
        }
        let mut config = self.peer_config.as_ref().clone();
        let current = super::super::authority::view::Current::load(tx)?;
        if let Some(view) = current {
            config.peers = view.peers();
        }
        let shared_binding = super::super::peer_authority::application_binding(
            tx,
            &config,
            &self.peer_manifest,
            &persisted.trust,
        )?;
        let binding = crate::identity::fingerprint(
            &serde_json::to_vec(&(&shared_binding, config.node_id))
                .map_err(|_| "local peer authority binding unavailable")?,
        );
        let view = super::super::peer_authority::View {
            shared_binding,
            config,
            manifest: self.peer_manifest.to_string(),
            trust: persisted.trust,
            configuration,
            binding,
        };
        view.require_member(self.integrity.node_id(), false)?;
        Ok(view)
    }
    pub(in crate::cluster) fn check_configuration_proposal(&self, entry: &Entry) -> Result<()> {
        self.require_runtime_entry(entry)?;
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let tx = sql(inner.state.unchecked_transaction())?;
        self.verified(&tx)?;
        // Verify the complete signed predecessor/application without committing
        // speculative rows. Only owned committed application can persist them.
        Prepared::apply_committed_in(&tx, self.authority.root_pin()?, entry)?;
        Ok(())
    }
    /// Verified local durable outcome, independent of retained Raft log bytes.
    /// The caller must separately establish majority consistency before using
    /// absence to make an operator decision. This does not publish membership.
    pub(in crate::cluster) fn configuration_outcome(
        &self,
        operation_id: &str,
    ) -> Result<Option<Receipt>> {
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let tx = sql(inner.state.unchecked_transaction())?;
        self.verified(&tx)?;
        crate::cluster::authority::application::retained_outcome(
            &tx,
            self.authority.root_pin()?,
            operation_id,
        )
    }
    /// Admit only supported signed configuration frames to the local log.
    /// Full predecessor, approval and possession validation remains mandatory
    /// in proposal preparation and committed state-machine application.
    pub(in crate::cluster) fn require_runtime_entry(&self, entry: &Entry) -> Result<()> {
        self.require_live_membership()?;
        if entry.entry_type == EntryType::EntryNormal as i32 {
            let verification = self.verification()?;
            super::super::decode_proposal(entry, &verification.trust, false)?;
            return Ok(());
        }
        let packet = Prepared::from_entry(entry)?;
        if !packet
            .revision()
            .candidate()
            .plan()
            .input()
            .action
            .available_online()
        {
            return Err("live membership action is not enabled");
        }
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let tx = sql(inner.state.unchecked_transaction())?;
        let verified = self.verified(&tx)?;
        self.authority.root_pin()?;
        packet.verify_frame(&verified.trust)?;
        Ok(())
    }
    pub(in crate::cluster) fn apply_configuration(
        &self,
        entry: &Entry,
    ) -> Result<CommittedConfiguration> {
        Prepared::from_entry(entry)?;
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        self.require_live_membership()?;
        let tx = sql(inner.state.unchecked_transaction())?;
        self.verified(&tx)?;
        let before = self.authority.committed(&tx, &self.seed)?;
        let previous_configuration = super::super::membership::Applied::load(&tx)?
            .configuration()
            .clone();
        // The engine's caller assertion is insufficient here: require the
        // owner's actual durable hard state and authenticated local log bytes.
        let applied = sql(tx.query_row(
            "SELECT applied FROM cluster_state WHERE singleton=1",
            [],
            read_index,
        ))?;
        let hard = self.durable_hard_state(&inner.log, before.verifier(), applied)?;
        if entry.index > hard.commit || hard.term < entry.term {
            return Err("membership entry is not durably committed");
        }
        let encoded: Vec<u8> = sql(inner.log.query_row(
            "SELECT data FROM entries WHERE idx=?1 AND length(data)<=?2",
            params![
                index(entry.index)?,
                crate::integrity::MAX_ARTIFACT_BYTES as i64
            ],
            |r| r.get(0),
        ))?;
        let (payload, owner) = before.verifier().open_capsule(
            crate::integrity::Purpose::RaftEntry,
            entry.index,
            &[],
            &encoded,
        )?;
        if owner != self.integrity.node_id() || payload != bytes(entry)? {
            return Err("membership committed entry differs from owned durable log");
        }
        let receipt = Prepared::apply_committed_in(&tx, self.authority.root_pin()?, entry)?;
        let configuration = super::super::membership::Applied::load(&tx)?
            .configuration()
            .clone();
        let verified = self.verified(&tx)?;
        let verification = self.cache(&verified, &tx)?;
        self.fence_removed_members(&previous_configuration, &configuration);
        sql(tx.commit())?;
        inner.verification = Arc::new(verification);
        *self
            .verification_view
            .write()
            .map_err(|_| "Raft verification view poisoned")? = inner.verification.clone();
        // No in-memory configuration or success is exposed before this point.
        Ok(CommittedConfiguration {
            owner: Arc::downgrade(&self.inner),
            configuration,
            index: entry.index,
            receipt,
        })
    }
    pub(in crate::cluster) fn publish_configuration(
        &self,
        committed: CommittedConfiguration,
        actual: &ConfState,
    ) -> Result<Receipt> {
        let owner = committed
            .owner
            .upgrade()
            .ok_or("membership application owner closed")?;
        if !Arc::ptr_eq(&owner, &self.inner)
            || Configuration::from_raft(actual)? != committed.configuration
        {
            return Err("membership publication owner or Raft result mismatch");
        }
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let tx = sql(inner.state.unchecked_transaction())?;
        self.verified(&tx)?;
        let applied = super::super::membership::Applied::load(&tx)?;
        if applied.configuration() != &committed.configuration
            || applied.change_index() != committed.index
        {
            return Err("membership publication is stale");
        }
        if self.membership_closed.load(Ordering::Acquire) {
            // Persist and reconcile a node's own removal without publishing
            // another live view or trying to sign a post-removal snapshot.
            if committed.configuration.contains(self.integrity.node_id()) {
                return Err("closed membership owner cannot republish authority");
            }
            drop(tx);
            self.mem
                .wl()
                .set_conf_state(committed.configuration.to_raft());
            inner.force_snapshot = false;
            return Ok(committed.receipt);
        }
        let next = self.project_peer_authority(&tx, actual)?;
        drop(tx);
        self.mem
            .wl()
            .set_conf_state(committed.configuration.to_raft());
        inner.force_snapshot = true;
        // Publication happens only after durable ownership, exact current-state
        // checks and canonical consensus reconciliation have all succeeded.
        let changed = self
            .peer_view
            .borrow()
            .as_ref()
            .is_none_or(|current| current.binding != next.binding);
        if changed {
            self.peer_view.send_replace(Some(Arc::new(next)));
        }
        Ok(committed.receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cluster::{
            authority::{application, runtime},
            membership::planning::Action,
        },
        envelope::StorageCipher,
        integrity::{Identity, Purpose},
    };
    mod enrollment_cases;
    mod revocation_cases;
    #[test]
    fn peer_rpc_capture_uses_promoted_trust_and_rejects_superseded_authority() {
        let f = Fixture::new(3, StorageCipher::default());
        f.owner
            .reconcile_peer_authority(&f.configuration().to_raft())
            .unwrap();
        let handle = f.owner.peer_authority();
        let original = handle.capture(2).unwrap();
        let entry = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        assert!(original.revalidate().is_err());
        assert!(handle.capture(4).is_err());
        assert_eq!(handle.capture(2).unwrap().members().unwrap(), vec![1, 2, 3]);
        let promotion = f
            .packet(Action::EnterJoint {
                voters: vec![2, 3, 4],
            })
            .entry()
            .unwrap();
        f.durable(&promotion, promotion.index);
        let token = f.owner.apply_configuration(&promotion).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        let capture = handle.capture(4).unwrap();
        assert!(
            capture.members().is_err(),
            "joint configuration allowed maintenance"
        );
        let context = capture.bind(b"challenge").unwrap();
        let proof = f
            .joining
            .sign_current_with(&capture.view.trust, Purpose::AuditIntent, 0, &context)
            .unwrap();
        assert!(f
            .identity
            .verify_current(Purpose::AuditIntent, 0, &context, &proof)
            .is_err());
        capture
            .verify(Purpose::AuditIntent, 0, &context, &proof)
            .unwrap();
        let local = capture
            .sign(&f.identity, Purpose::AuditIntentResponse, 0, b"response")
            .unwrap();
        capture
            .view
            .trust
            .verify_current(Purpose::AuditIntentResponse, 0, b"response", &local)
            .unwrap();
        f.owner.refresh_peer_authority_for_test(&actual).unwrap();
        assert!(capture
            .verify(Purpose::AuditIntent, 0, &context, &proof)
            .is_err());
        assert!(capture
            .sign(&f.identity, Purpose::AuditIntentResponse, 0, b"response")
            .is_err());
        assert!(capture.bind(b"challenge").is_err());
        // Kept public evidence still verifies historically; it cannot perform
        // a fresh exchange through an expired capture.
        handle
            .current()
            .unwrap()
            .trust
            .verify(Purpose::AuditIntent, 0, &context, &proof)
            .unwrap();
    }
    #[test]
    fn live_peer_authority_requires_reconciliation_and_owned_publication() {
        let f = Fixture::new(3, StorageCipher::default());
        let observer = f.owner.peer_authority();
        assert!(observer.current().is_err());
        let initial = f.configuration().to_raft();
        let mut wrong = initial.clone();
        wrong.learners.push(4);
        assert!(f.owner.reconcile_peer_authority(&wrong).is_err());
        assert!(observer.current().is_err());
        f.owner.reconcile_peer_authority(&initial).unwrap();
        let captured = observer.current().unwrap();
        let rpc = observer.capture(2).unwrap();
        {
            let inner = f.owner.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            rpc.require_application(&tx).unwrap();
        }
        // Equal public content is not a transferable admission capture.
        let detached = Arc::new(crate::cluster::peer_authority::View {
            config: captured.config.clone(),
            manifest: captured.manifest.clone(),
            trust: captured.trust.clone(),
            configuration: captured.configuration.clone(),
            binding: captured.binding.clone(),
            shared_binding: captured.shared_binding.clone(),
        });
        assert!(observer.require_current(&detached).is_err());
        captured.require_member(1, true).unwrap();
        assert!(captured.require_member(4, false).is_err());
        // Idempotent reconciliation does not create a new authority generation.
        f.owner.reconcile_peer_authority(&initial).unwrap();
        observer.require_current(&captured).unwrap();
        let entry = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let mut raw = raft::RawNode::new(
            &raft::Config {
                id: 1,
                ..Default::default()
            },
            f.owner.clone(),
            &logger,
        )
        .unwrap();
        let token = f.owner.apply_configuration(&entry).unwrap();
        // Durable state/cache changes cannot admit the new learner early.
        observer.require_current(&captured).unwrap();
        {
            let inner = f.owner.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            inner.verification.verify(&tx).unwrap();
            assert!(
                rpc.require_application(&tx).is_err(),
                "old live authority accepted a newer committed application model"
            );
        }
        assert!(observer
            .current()
            .unwrap()
            .require_member(4, false)
            .is_err());
        assert!(f.owner.publish_configuration(token, &initial).is_err());
        observer.require_current(&captured).unwrap();
        let token = f.owner.apply_configuration(&entry).unwrap();
        let change = raft::eraftpb::ConfChangeV2::decode(entry.data.as_slice()).unwrap();
        let actual = raw.apply_conf_change(&change).unwrap();
        f.owner.publish_configuration(token, &actual).unwrap();
        assert!(observer.require_current(&captured).is_err());
        let current = observer.current().unwrap();
        {
            let inner = f.owner.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            observer
                .capture(2)
                .unwrap()
                .require_application(&tx)
                .unwrap();
        }
        current.require_member(4, false).unwrap();
        assert!(current.require_member(4, true).is_err());
        assert!(f
            .joining
            .sign_current_with(&current.trust, Purpose::AuditIntent, 0, b"intent")
            .is_err());
        // Rooted compatibility is independent from current membership authority.
        assert_eq!(current.manifest, captured.manifest);
        assert_ne!(current.binding, captured.binding);
        let retry = f.owner.apply_configuration(&entry).unwrap();
        f.owner.publish_configuration(retry, &actual).unwrap();
        observer.require_current(&current).unwrap();
        // Historical frame validation is distinct from live authority. A
        // retained supported packet cannot republish or replace the live view.
        assert!(f.owner.require_runtime_entry(&entry).is_ok());
        observer.require_current(&current).unwrap();
    }
    #[test]
    fn live_peer_authority_wakes_idle_observers_and_does_not_retain_owner() {
        let f = Fixture::new(3, StorageCipher::default());
        let observer = f.owner.peer_authority();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        f.owner
            .reconcile_peer_authority(&f.configuration().to_raft())
            .unwrap();
        runtime.block_on(async {
            // A newly accepted exchange marks existing publication as seen.
            let mut exchange = observer.exchange().unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(20), exchange.changed())
                    .await
                    .is_err()
            );
            f.owner.peer_view.send_replace(None);
            tokio::time::timeout(Duration::from_secs(1), exchange.changed())
                .await
                .unwrap();
            assert!(observer.current().is_err());
            assert!(!observer.is_closed());
            f.owner
                .reconcile_peer_authority(&f.configuration().to_raft())
                .unwrap();
            tokio::time::timeout(Duration::from_secs(1), exchange.changed())
                .await
                .unwrap();
            let retained_public_view = observer.current().unwrap();
            drop(f.owner);
            tokio::time::timeout(Duration::from_secs(1), exchange.changed())
                .await
                .unwrap();
            assert!(observer.current().is_err());
            assert!(observer.is_closed());
            assert!(observer.require_current(&retained_public_view).is_err());
        });
    }
    #[test]
    fn live_peer_authority_refuses_other_owner_publication() {
        let a = Fixture::new(3, StorageCipher::default());
        let b = Fixture::new(3, StorageCipher::default());
        b.owner
            .reconcile_peer_authority(&b.configuration().to_raft())
            .unwrap();
        let observer = b.owner.peer_authority();
        let before = observer.current().unwrap();
        let entry = a.add().entry().unwrap();
        a.durable(&entry, entry.index);
        let token = a.owner.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        assert!(b.owner.publish_configuration(token, &actual).is_err());
        observer.require_current(&before).unwrap();
    }
    #[test]
    fn configuration_owner_rejects_unknown_raft_kinds_before_dispatch() {
        let mut message = crate::cluster::Message {
            msg_type: i32::MAX,
            ..Default::default()
        };
        assert!(crate::cluster::check_message_kinds(&message).is_err());
        message.msg_type = raft::eraftpb::MessageType::MsgAppend as i32;
        message.entries.push(Entry {
            entry_type: 77,
            ..Default::default()
        });
        assert!(crate::cluster::check_message_kinds(&message).is_err());
        message.entries[0].entry_type = EntryType::EntryNormal as i32;
        assert!(crate::cluster::check_message_kinds(&message).is_ok());
    }
    #[test]
    fn configuration_owner_cache_refuses_resigned_authority_changes() {
        let f = Fixture::new(3, StorageCipher::default());
        f.owner.key_version().unwrap();
        {
            let inner = f.owner.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            let before = crate::state::verify(&tx, f.identity.verifier()).unwrap();
            tx.execute("DELETE FROM cluster_membership_chain", [])
                .unwrap();
            crate::state::advance(&tx, &f.identity, &before).unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            f.owner.key_version(),
            Err("storage authority changed outside its committed owner")
        );
        assert!(f.owner.apply(1, None).is_err());
    }
    #[test]
    fn peer_rpc_manifest_is_rooted_and_stable_across_committed_authority_changes() {
        let f = Fixture::new(3, StorageCipher::default());
        let before = f
            .config
            .manifest_with_trust(
                "policy",
                f.identity.verifier(),
                f.identity.audit_recipient().id(),
            )
            .unwrap();
        let plain = f.config.manifest("policy").unwrap();
        let entry = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        let current = f.owner.verification().unwrap();
        let mut changed = f.config.clone();
        {
            let inner = f.owner.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            changed.peers = crate::cluster::authority::view::Current::load(&tx)
                .unwrap()
                .unwrap()
                .peers();
        }
        assert_eq!(changed.peers.len(), 4);
        assert_ne!(current.trust.trust_digest(), f.identity.trust_digest());
        assert_eq!(
            changed
                .manifest_with_trust("policy", &current.trust, f.identity.audit_recipient().id())
                .unwrap(),
            before
        );
        assert_eq!(changed.manifest("policy").unwrap(), plain);
        assert_ne!(
            changed
                .manifest_with_trust(
                    "other-policy",
                    &current.trust,
                    f.identity.audit_recipient().id()
                )
                .unwrap(),
            before
        );
        changed.cluster_id = "another-scope".into();
        assert!(changed.manifest("policy").is_err());
        changed = f.config.clone();
        changed.authority = None;
        let fixed = changed
            .manifest_with_trust(
                "policy",
                f.identity.verifier(),
                f.identity.audit_recipient().id(),
            )
            .unwrap();
        assert_ne!(
            changed
                .manifest_with_trust("policy", &current.trust, f.identity.audit_recipient().id())
                .unwrap(),
            fixed
        );
        changed.peers[0].id = 99;
        assert_ne!(
            changed
                .manifest_with_trust(
                    "policy",
                    f.identity.verifier(),
                    f.identity.audit_recipient().id()
                )
                .unwrap(),
            fixed
        );
    }
    #[test]
    fn effective_planning_uses_pinned_authority_and_denies_retired_signers() {
        let f = Fixture::new(3, StorageCipher::default());
        let old = f.owner.verification().unwrap();
        let entry = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        let current = f.owner.verification().unwrap();
        {
            let inner = f.owner.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            let before = current.verify(&tx).unwrap();
            crate::state::reattest_with_trust(&tx, &f.joining, &current.trust, &before).unwrap();
            tx.commit().unwrap();
        }
        let database = crate::cluster::database::Database::new(
            Connection::open(&f.database).unwrap(),
            f.identity.clone(),
        );
        assert!(database.verify_cached_read_for_test(old).is_err());
        let observed = database
            .verify_cached_read_for_test(current.clone())
            .unwrap();
        assert_eq!(observed.stamp().sequence, 3);
        let observer = f.owner.application_view();
        observer
            .observe(Instant::now() + Duration::from_secs(2), || {
                let view = observer.verification(Instant::now() + Duration::from_secs(2))?;
                database.verify_cached_read_for_test(view)?;
                Ok(())
            })
            .unwrap();
        let tx = database.unchecked_transaction().unwrap();
        assert!(crate::state::verify(&tx, f.identity.verifier()).is_err());
        drop(tx);
        let mut model = Connection::open_in_memory().unwrap();
        rusqlite::backup::Backup::new(&database, &mut model)
            .unwrap()
            .run_to_completion(128, Duration::ZERO, None)
            .unwrap();
        model
            .execute_batch("BEGIN IMMEDIATE;UPDATE cluster_state SET version=version+1")
            .unwrap();
        let transition =
            crate::state::advance_with_trust(&model, &f.identity, &current.trust, &observed)
                .unwrap();
        let command = || crate::cluster::Command::Sql {
            version: 1,
            statements: vec![],
            transition: Box::new(transition.clone()),
        };
        assert!(crate::cluster::Proposal::signed_with(
            [1; 16],
            command(),
            &f.joining,
            &current.trust
        )
        .is_err());
        let allowed =
            crate::cluster::Proposal::signed_with([1; 16], command(), &f.identity, &current.trust)
                .unwrap();
        allowed.verify(&current.trust, true).unwrap();
        let historical = crate::audit::Envelope::seal_with_trust(
            &f.joining,
            &current.trust,
            f.identity.audit_recipient(),
            StorageCipher::default(),
            crate::audit::Stream::Replicated,
            1,
            &serde_json::json!({"operation":"fixture"}),
        )
        .unwrap();
        let removal = f
            .packet(Action::RemoveLearner {
                node_id: f.joining.node_id(),
            })
            .entry()
            .unwrap();
        f.durable(&removal, removal.index);
        let token = f.owner.apply_configuration(&removal).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        let next = f.owner.verification().unwrap();
        assert!(database.verify_cached_read_for_test(current).is_err());
        database.verify_cached_read_for_test(next.clone()).unwrap();
        historical.verify(&next.trust).unwrap();
        assert!(crate::audit::Envelope::seal_with_trust(
            &f.joining,
            &next.trust,
            f.identity.audit_recipient(),
            StorageCipher::default(),
            crate::audit::Stream::Replicated,
            1,
            &serde_json::json!({"operation":"fixture"})
        )
        .is_err());
        assert_eq!(
            f.owner.apply(removal.index + 1, Some(&command())).unwrap(),
            Err("replicated state changed; retry operation")
        );
        assert_eq!(
            f.owner
                .transport_config(f.config.clone())
                .unwrap()
                .peers
                .len(),
            3
        );
        drop(f.owner);
        assert!(observer
            .verification(Instant::now() + Duration::from_secs(1))
            .is_err());
    }
    struct Fixture {
        owner: Persistent,
        identity: Arc<Identity>,
        joining: Arc<Identity>,
        config: Config,
        database: std::path::PathBuf,
        _store: crate::store::Store,
        _directory: tempfile::TempDir,
    }
    impl Fixture {
        fn new(count: u64, cipher: StorageCipher) -> Self {
            Self::configured(count, cipher, false)
        }
        fn configured(count: u64, cipher: StorageCipher, rooted_manifest: bool) -> Self {
            Self::configured_custom(count, cipher, rooted_manifest, |_| {})
        }
        fn configured_custom(
            count: u64,
            cipher: StorageCipher,
            rooted_manifest: bool,
            configure: impl FnOnce(&mut Config),
        ) -> Self {
            let (directory, config, path, identity, store) =
                super::super::artifact_tests::membership_fixture_parameters_custom(
                    true, count, cipher, configure,
                );
            let root =
                runtime::Runtime::load(&config, identity.verifier(), &"a".repeat(96)).unwrap();
            let manifest = if rooted_manifest {
                config
                    .manifest_with_trust(
                        "configuration-owner-test",
                        identity.verifier(),
                        identity.audit_recipient().id(),
                    )
                    .unwrap()
            } else {
                "configuration-owner-test".into()
            };
            let owner = Persistent::open_checked(
                &config,
                &path,
                &manifest,
                true,
                identity.clone(),
                Some(&root),
                || Ok(()),
            )
            .unwrap();
            let joining = Identity::test_cluster_explicit_with_recipient(
                identity.scope(),
                &[count + 1],
                identity.audit_recipient().clone(),
            )
            .remove(0);
            Self {
                owner,
                identity,
                joining,
                config,
                database: path,
                _store: store,
                _directory: directory,
            }
        }
        fn packet(&self, action: Action) -> Prepared {
            self.packet_with(action, &self.identity)
        }
        fn packet_with(&self, action: Action, signer: &Identity) -> Prepared {
            let mut model = Connection::open_in_memory().unwrap();
            {
                let inner = self.owner.inner.lock().unwrap();
                rusqlite::backup::Backup::new(&inner.state, &mut model)
                    .unwrap()
                    .run_to_completion(128, Duration::ZERO, None)
                    .unwrap();
            }
            model.execute_batch("BEGIN IMMEDIATE").unwrap();
            let pin = self.owner.authority.root_pin().unwrap();
            let input = application::tests::input(
                &model,
                pin,
                &[self.identity.clone(), self.joining.clone()],
                action,
            );
            Prepared::prepare_in_model(&model, pin, signer, input).unwrap()
        }
        fn add(&self) -> Prepared {
            self.packet(Action::AdmitLearner {
                node_id: self.joining.node_id(),
            })
        }
        fn durable(&self, entry: &Entry, commit: u64) {
            let encoded = self
                .identity
                .seal_capsule(Purpose::RaftEntry, entry.index, &[], &bytes(entry).unwrap())
                .unwrap();
            let hard = HardState {
                term: entry.term,
                commit,
                ..Default::default()
            };
            let inner = self.owner.inner.lock().unwrap();
            let applied = inner
                .state
                .query_row("SELECT applied FROM cluster_state", [], read_index)
                .unwrap();
            let hard_capsule = crate::cluster::hard_state::seal(
                &self.identity,
                &inner.verification.trust,
                self.owner.application_root.admission(),
                &self.owner.peer_manifest,
                applied,
                &hard,
            )
            .unwrap();
            let tx = inner.log.unchecked_transaction().unwrap();
            tx.execute(
                "INSERT OR REPLACE INTO entries VALUES(?1,?2)",
                params![entry.index as i64, encoded],
            )
            .unwrap();
            tx.execute(
                "INSERT OR REPLACE INTO meta VALUES('hard',?1)",
                [hard_capsule],
            )
            .unwrap();
            tx.commit().unwrap();
            self.owner
                .mem
                .wl()
                .append(std::slice::from_ref(entry))
                .unwrap();
            self.owner.mem.wl().set_hardstate(hard);
        }
        fn configuration(&self) -> Configuration {
            Configuration::from_raft(&self.owner.mem.initial_state().unwrap().conf_state).unwrap()
        }
        fn persisted(&self) -> (crate::state::Stamp, usize, i64, Configuration) {
            let inner = self.owner.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            let effective = self
                .owner
                .authority
                .committed(&tx, self.identity.verifier())
                .unwrap();
            (
                crate::state::verify(&tx, effective.verifier())
                    .unwrap()
                    .stamp(),
                application::receipt_inventory(&tx).unwrap().len(),
                tx.query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
                    .unwrap(),
                crate::cluster::membership::Applied::load(&tx)
                    .unwrap()
                    .configuration()
                    .clone(),
            )
        }
    }
    fn opening_registry() -> crate::profile::Registry {
        serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap()
    }
    #[test]
    fn application_owner_root_view_refuses_closed_owner_without_retaining_voting_lock() {
        let f = Fixture::new(3, StorageCipher::default());
        let view = f.owner.application_view();
        let root = f.owner.application_root.clone();
        view.require_root(&root).unwrap();
        drop(f.owner);
        assert!(view.require_root(&root).is_err());
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(f.config.directory.join("node.lock"))
            .unwrap();
        lock.try_lock_exclusive().unwrap();
    }
    #[test]
    fn effective_transport_descriptors_match_complete_roles_without_relaxing_founding_input() {
        let (_dir, mut config, _, _identity, _store) =
            super::super::artifact_tests::membership_fixture_parameters(
                true,
                3,
                StorageCipher::default(),
            );
        config.peers.push(crate::cluster::Peer {
            id: 4,
            address: "127.0.0.1:19004".into(),
            server_name: "localhost".into(),
            certificate_sha384: format!("{:096x}", 4),
            additional_certificate_sha384: Vec::new(),
        });
        let learner = Configuration::from_raft(&ConfState {
            voters: vec![1, 2, 3],
            learners: vec![4],
            ..Default::default()
        })
        .unwrap();
        assert!(config.validate().is_err());
        config.validate_effective(&learner).unwrap();
        let joint = Configuration::from_raft(&ConfState {
            voters: vec![2, 3, 4],
            voters_outgoing: vec![1, 2, 3],
            ..Default::default()
        })
        .unwrap();
        config.validate_effective(&joint).unwrap();
        let unsupported = Configuration::from_raft(&ConfState {
            voters: vec![1, 2, 3, 4],
            ..Default::default()
        })
        .unwrap();
        assert!(config.validate_effective(&unsupported).is_err());
        let mut malformed = config.clone();
        malformed.peers.pop();
        assert!(malformed.validate_effective(&learner).is_err());
        malformed = config.clone();
        malformed.peers[3].address = malformed.peers[0].address.clone();
        assert!(malformed.validate_effective(&learner).is_err());
        malformed = config.clone();
        malformed.peers[3].additional_certificate_sha384 =
            vec![malformed.peers[0].certificate_sha384.clone()];
        assert!(malformed.validate_effective(&learner).is_err());
        malformed = config.clone();
        malformed.node_id = 5;
        assert!(malformed.validate_effective(&learner).is_err());
        config.node_id = 4;
        config.validate_effective(&learner).unwrap();
    }
    #[test]
    fn root_aware_opening_refuses_a_removed_local_identity_with_valid_retained_history() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let f = Fixture::new(3, cipher);
            for action in [
                Action::AdmitLearner { node_id: 4 },
                Action::EnterJoint {
                    voters: vec![2, 3, 4],
                },
            ] {
                let entry = f.packet(action).entry().unwrap();
                f.durable(&entry, entry.index);
                let token = f.owner.apply_configuration(&entry).unwrap();
                let actual = token.configuration();
                f.owner.publish_configuration(token, &actual).unwrap();
            }
            let entry = f
                .packet_with(Action::LeaveJoint {}, &f.joining)
                .entry()
                .unwrap();
            assert!(f.owner.require_runtime_entry(&entry).is_err());
            f.durable(&entry, entry.index);
            let token = f.owner.apply_configuration(&entry).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            {
                let inner = f.owner.inner.lock().unwrap();
                let tx = inner.state.unchecked_transaction().unwrap();
                let persisted = f
                    .owner
                    .authority
                    .persisted(&tx, f.identity.verifier(), None)
                    .unwrap();
                assert_eq!(persisted.receipts.len(), 3);
                assert_eq!(
                    persisted.require_local(&tx, &f.identity),
                    Err("cluster opening local member is not active")
                );
            }
            assert!(f.owner.transport_config(f.config.clone()).is_err());
            let Fixture {
                config,
                identity,
                database,
                _store,
                _directory,
                ..
            } = f;
            drop(_store);
            let before = crate::identity::fingerprint(&std::fs::read(&database).unwrap());
            let error = crate::store::Store::sealed_for_cluster(
                &database,
                &opening_registry(),
                cipher,
                identity,
                &config,
            )
            .err()
            .unwrap();
            assert_eq!(error, "cluster opening local member is not active");
            assert_eq!(
                crate::identity::fingerprint(&std::fs::read(&database).unwrap()),
                before
            );
        }
    }
    #[test]
    fn root_aware_opening_keeps_successor_state_read_only_until_consensus_attachment() {
        for count in [3, 5] {
            for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
                let f = Fixture::new(count, cipher);
                let entry = f.add().entry().unwrap();
                f.durable(&entry, entry.index);
                let token = f.owner.apply_configuration(&entry).unwrap();
                let actual = token.configuration();
                f.owner.publish_configuration(token, &actual).unwrap();
                {
                    let inner = f.owner.inner.lock().unwrap();
                    let tx = inner.state.unchecked_transaction().unwrap();
                    let current = f
                        .owner
                        .authority
                        .persisted(&tx, f.identity.verifier(), None)
                        .unwrap();
                    f.owner
                        .authority
                        .persisted(&tx, &current.trust, None)
                        .unwrap();
                    let mut partial = f.identity.public_document().unwrap();
                    partial.keys.pop();
                    let partial =
                        crate::integrity::Trust::from_document(f.identity.scope(), partial)
                            .unwrap();
                    assert!(f.owner.authority.persisted(&tx, &partial, None).is_err());
                    let extra = crate::integrity::combine_trust(vec![
                        f.identity.public_document().unwrap(),
                        f.joining.public_document().unwrap(),
                    ])
                    .unwrap();
                    let extra =
                        crate::integrity::Trust::from_document(f.identity.scope(), extra).unwrap();
                    assert!(f.owner.authority.persisted(&tx, &extra, None).is_err());
                    crate::state::reattest_with_trust(
                        &tx,
                        &f.joining,
                        &current.trust,
                        &current.head,
                    )
                    .unwrap();
                    assert!(crate::state::verify(&tx, f.identity.verifier()).is_err());
                    tx.commit().unwrap();
                }
                let Fixture {
                    owner,
                    identity,
                    config,
                    database,
                    _store,
                    _directory,
                    ..
                } = f;
                let registry = opening_registry();
                drop(_store);
                let paths = [
                    database.clone(),
                    database.with_extension("sqlite.lock"),
                    crate::admission::path(&database),
                    config.directory.join("raft.sqlite"),
                    config.directory.join("node.lock"),
                ];
                let fingerprints = || {
                    paths
                        .iter()
                        .map(|path| crate::identity::fingerprint(&std::fs::read(path).unwrap()))
                        .collect::<Vec<_>>()
                };
                let original = fingerprints();
                let pin = config.authority.as_ref().unwrap();
                let mut document: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&pin.document_file).unwrap()).unwrap();
                document["identity_policy_sha384"] = "b".repeat(96).into();
                let other: crate::cluster::authority::FoundingRoot =
                    serde_json::from_value(document).unwrap();
                let other_path = _directory.path().join("unrelated-root.json");
                std::fs::write(&other_path, other.encode().unwrap()).unwrap();
                let mut wrong = config.clone();
                wrong.authority = Some(crate::cluster::authority::Pin {
                    document_file: other_path,
                    root_sha384: other.summary().unwrap().root_sha384,
                });
                assert!(crate::store::Store::sealed_for_cluster(
                    &database,
                    &registry,
                    cipher,
                    identity.clone(),
                    &wrong
                )
                .is_err());
                assert_eq!(fingerprints(), original);
                wrong = config.clone();
                wrong.cluster_id = "unrelated-scope".into();
                assert!(crate::store::Store::sealed_for_cluster(
                    &database,
                    &registry,
                    cipher,
                    identity.clone(),
                    &wrong
                )
                .is_err());
                assert_eq!(fingerprints(), original);
                let other_cipher = if cipher == StorageCipher::ChaCha20Poly1305 {
                    StorageCipher::Aes256Gcm
                } else {
                    StorageCipher::ChaCha20Poly1305
                };
                assert!(crate::store::Store::sealed_for_cluster(
                    &database,
                    &registry,
                    other_cipher,
                    identity.clone(),
                    &config
                )
                .is_err());
                assert_eq!(fingerprints(), original);
                let mut incompatible_registry = registry.clone();
                incompatible_registry.profiles[0]
                    .context
                    .push_str("-opening");
                incompatible_registry.validate().unwrap();
                assert!(crate::store::Store::sealed_for_cluster(
                    &database,
                    &incompatible_registry,
                    cipher,
                    identity.clone(),
                    &config
                )
                .is_err());
                assert_eq!(fingerprints(), original);
                let opened = crate::store::Store::sealed_for_cluster(
                    &database,
                    &registry,
                    cipher,
                    identity.clone(),
                    &config,
                )
                .unwrap();
                assert!(opened.requires_cluster().unwrap());
                assert_eq!(opened.state(), "sealed");
                assert_eq!(opened.cluster_identity_view().unwrap().1, entry.index);
                assert!(!opened.is_available());
                assert!(opened
                    .audit(&serde_json::json!({"operation":"pending_opening"}))
                    .is_err());
                assert!(opened
                    .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), true)
                    .is_err());
                assert!(opened.activate().is_err());
                assert_eq!(opened.state(), "sealed");
                assert_eq!(fingerprints(), original);
                {
                    let inner = owner.inner.lock().unwrap();
                    let tx = inner.state.unchecked_transaction().unwrap();
                    let before = owner
                        .authority
                        .persisted(&tx, identity.verifier(), None)
                        .unwrap();
                    tx.execute("DELETE FROM cluster_membership_chain", [])
                        .unwrap();
                    crate::state::advance_with_trust(&tx, &identity, &before.trust, &before.head)
                        .unwrap();
                    tx.commit().unwrap();
                }
                // A re-signed mutation cannot replace the independently verified
                // opening authority cache, even before a Node has attached.
                assert!(opened.cluster_identity_view().is_err());
                drop(opened);
                let corrupted = fingerprints();
                assert!(crate::store::Store::sealed_for_cluster(
                    &database,
                    &registry,
                    cipher,
                    identity.clone(),
                    &config
                )
                .is_err());
                assert_eq!(fingerprints(), corrupted);
            }
        }
    }
    #[test]
    fn root_aware_existing_voter_attaches_reconciled_successor_authority_with_real_tls() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (directory, mut config, path, identity, store) =
                super::super::artifact_tests::membership_fixture_parameters(true, 3, cipher);
            let registry = opening_registry();
            let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
            let mut reservations = (0..3)
                .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
                .collect::<Vec<_>>();
            for (peer, listener) in config.peers.iter_mut().zip(&reservations) {
                let pem = std::fs::read(fixtures.join(format!("raft-test-node-{}.pem", peer.id)))
                    .unwrap();
                let cert = rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice()))
                    .next()
                    .unwrap()
                    .unwrap();
                peer.certificate_sha384 = crate::identity::fingerprint(cert.as_ref());
                peer.address = listener.local_addr().unwrap().to_string();
            }
            config.listen = reservations[0].local_addr().unwrap();
            config.certificate_file = fixtures.join("raft-test-node-1.pem");
            config.private_key_file = directory.path().join("tls.key");
            config.ca_file = fixtures.join("raft-test-ca.pem");
            std::fs::copy(
                fixtures.join("raft-test-node-1.key"),
                &config.private_key_file,
            )
            .unwrap();
            std::fs::set_permissions(
                &config.private_key_file,
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            config.authority = None;
            let document = crate::cluster::authority::FoundingRoot::prepare(
                crate::cluster::authority::Preparation {
                    version: 1,
                    cluster: config.clone(),
                    founding_keys: identity.public_document().unwrap(),
                    identity_policy_sha384: "a".repeat(96),
                    minimum_distinct_approvers: 2,
                },
            )
            .unwrap();
            let root_path = directory.path().join("tls-root.json");
            std::fs::write(&root_path, document.encode().unwrap()).unwrap();
            config.authority = Some(crate::cluster::authority::Pin {
                document_file: root_path,
                root_sha384: document.summary().unwrap().root_sha384,
            });
            let manifest = config
                .manifest_with_trust(
                    "opening-policy",
                    identity.verifier(),
                    identity.audit_recipient().id(),
                )
                .unwrap();
            let root =
                runtime::Runtime::load(&config, identity.verifier(), &"a".repeat(96)).unwrap();
            let owner = Persistent::open_checked(
                &config,
                &path,
                &manifest,
                true,
                identity.clone(),
                Some(&root),
                || Ok(()),
            )
            .unwrap();
            let joining = Identity::test_cluster_explicit(identity.scope(), &[4]).remove(0);
            let f = Fixture {
                owner,
                identity,
                joining,
                config,
                database: path,
                _store: store,
                _directory: directory,
            };
            // Backend-applied signed committed state, not a live join operation.
            let entry = f.add().entry().unwrap();
            assert!(f.owner.require_runtime_entry(&entry).is_ok());
            f.durable(&entry, entry.index);
            let token = f.owner.apply_configuration(&entry).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            {
                let inner = f.owner.inner.lock().unwrap();
                let tx = inner.state.unchecked_transaction().unwrap();
                let current = f
                    .owner
                    .authority
                    .persisted(&tx, f.identity.verifier(), None)
                    .unwrap();
                crate::state::reattest_with_trust(&tx, &f.joining, &current.trust, &current.head)
                    .unwrap();
                tx.commit().unwrap();
            }
            let Fixture {
                owner,
                identity,
                config,
                database,
                _store,
                _directory,
                ..
            } = f;
            drop(owner);
            drop(_store);
            let reopened = crate::store::Store::sealed_for_cluster(
                &database,
                &registry,
                cipher,
                identity.clone(),
                &config,
            )
            .unwrap();
            assert!(reopened
                .audit(&serde_json::json!({"operation":"before_attach"}))
                .is_err());
            let node = crate::cluster::Node::start_rooted_with_listener(
                config.clone(),
                database,
                ("opening-policy", &"a".repeat(96)),
                false,
                identity,
                reopened.denial_collector(),
                reservations.remove(0),
            )
            .unwrap();
            reopened.attach_cluster(node.clone()).unwrap();
            let capture = node.peer_rpc_capture(1).unwrap();
            assert_eq!(capture.view.config.peers.len(), 4);
            assert_eq!(capture.members().unwrap(), [1, 2, 3]);
            assert!(node.peer_rpc_capture(4).is_err());
            assert_eq!(reopened.cluster_identity_view().unwrap().1, entry.index);
            assert_eq!(reopened.state(), "sealed");
            assert!(!reopened.probe_ready());
            assert!(node.barrier(true).is_err());
            assert!(node
                .local_membership_outcome(&"0".repeat(96))
                .unwrap()
                .is_none());
            node.shutdown();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !node.status().faulted {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(reopened.cluster_identity_view().is_err());
            assert!(reopened
                .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), true)
                .is_err());
        }
    }
    #[test]
    fn root_aware_fresh_opening_requires_founding_trust_and_defers_all_writes() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (directory, config, _, identity, _store) =
                super::super::artifact_tests::membership_fixture_parameters(true, 3, cipher);
            let registry = opening_registry();
            let path = directory.path().join("fresh-cluster.sqlite");
            let unrelated = Identity::test_cluster_explicit(identity.scope(), &[1, 2, 3]).remove(0);
            assert!(crate::store::Store::sealed_for_cluster(
                &path, &registry, cipher, unrelated, &config
            )
            .is_err());
            assert!(!path.exists());
            assert!(!path.with_extension("sqlite.lock").exists());
            assert!(!crate::admission::path(&path).exists());
            let pending = crate::store::Store::sealed_for_cluster(
                &path, &registry, cipher, identity, &config,
            )
            .unwrap();
            assert!(!pending.requires_cluster().unwrap());
            assert!(!pending.initialized());
            assert!(pending
                .audit(&serde_json::json!({"operation":"pending_bootstrap"}))
                .is_err());
            assert!(pending
                .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), true)
                .is_err());
            assert_eq!(pending.state(), "sealed");
            assert!(!pending.initialized());
            assert!(pending.cluster_identity_view().unwrap().0.is_empty());
        }
    }
    #[test]
    fn local_membership_observation_requires_current_owned_application_and_preserves_learner_roles()
    {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let f = Fixture::new(3, cipher);
            f.owner
                .reconcile_peer_authority(&f.configuration().to_raft())
                .unwrap();
            let handle = f.owner.peer_authority();
            let initial = handle.observe().unwrap();
            let entry = f.add().entry().unwrap();
            f.durable(&entry, entry.index);
            let token = f.owner.apply_configuration(&entry).unwrap();
            {
                let inner = f.owner.inner.lock().unwrap();
                let tx = inner.state.unchecked_transaction().unwrap();
                // Storage verification must not let the old live publication
                // observe a committed successor before consensus reconciles it.
                assert!(f
                    .owner
                    .authority
                    .membership_status(&tx, f.identity.verifier(), &initial)
                    .is_err());
            }
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            assert!(initial.revalidate().is_err());
            let current = handle.observe().unwrap();
            let learner_view = |view: &Arc<crate::cluster::peer_authority::View>| {
                let mut config = view.config.clone();
                config.node_id = f.joining.node_id();
                Arc::new(crate::cluster::peer_authority::View {
                    config,
                    manifest: view.manifest.clone(),
                    trust: view.trust.clone(),
                    configuration: view.configuration.clone(),
                    shared_binding: view.shared_binding.clone(),
                    binding: crate::identity::fingerprint(&f.joining.node_id().to_be_bytes()),
                })
            };
            // A synthetic local learner publication exercises read-only policy;
            // it does not initialize a learner service or grant RPC privileges.
            let (learner_owner, _) =
                tokio::sync::watch::channel(Some(learner_view(&handle.current().unwrap())));
            let learner_handle = crate::cluster::peer_authority::Handle::new(&learner_owner);
            let learner = learner_handle.observe().unwrap();
            assert!(learner_handle.capture(f.joining.node_id()).is_err());
            {
                let inner = f.owner.inner.lock().unwrap();
                let tx = inner.state.unchecked_transaction().unwrap();
                let status = f
                    .owner
                    .authority
                    .membership_status(&tx, f.identity.verifier(), &current)
                    .unwrap();
                assert_eq!(status.mode, "managed-rooted");
                assert_eq!(status.authority.unwrap()["revision"], 1);
                assert_eq!(status.configuration["learners"], serde_json::json!([4]));
                assert!(status.online_changes_available);
                assert_eq!(
                    status.online_actions,
                    crate::cluster::membership::planning::ONLINE_ACTIONS
                );
                let status = f
                    .owner
                    .authority
                    .membership_status(&tx, f.identity.verifier(), &learner)
                    .unwrap();
                assert_eq!(status.local_node, 4);
                // A correctly bound publication alone cannot authenticate
                // modified application rows or a broken receipt inventory.
                tx.execute("DELETE FROM cluster_membership_receipts", [])
                    .unwrap();
                assert!(f
                    .owner
                    .authority
                    .membership_status(&tx, f.identity.verifier(), &current)
                    .is_err());
            }
            let removed = f
                .packet(Action::RemoveLearner { node_id: 4 })
                .entry()
                .unwrap();
            f.durable(&removed, removed.index);
            let token = f.owner.apply_configuration(&removed).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            assert!(current.revalidate().is_err());
            learner_owner.send_replace(Some(learner_view(&handle.current().unwrap())));
            assert!(learner.revalidate().is_err());
            assert!(learner_handle.observe().is_err());
            assert_eq!(f.persisted().1, 2);
        }
    }
    #[test]
    fn configuration_owner_requires_exact_owned_durable_commit_before_state_application() {
        let f = Fixture::new(3, StorageCipher::default());
        let packet = f.add();
        let entry = packet.entry().unwrap();
        let before = f.persisted();
        let unknown = Entry {
            entry_type: 77,
            ..Default::default()
        };
        assert!(f.owner.require_runtime_entry(&unknown).is_err());
        assert!(f.owner.apply_configuration(&entry).is_err());
        f.durable(&entry, 0);
        assert!(f.owner.apply_configuration(&entry).is_err());
        assert_eq!(f.persisted(), before);
        let other = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        assert!(f.owner.apply_configuration(&other).is_err());
        assert_eq!(f.persisted(), before);
        // Signed learner entries are admitted by the supported runtime action.
        // Entry admission does not replace the exact durable-commit checks above
        // or publish the resulting configuration before owned application.
        assert!(f.owner.require_runtime_entry(&entry).is_ok());
        let token = f.owner.apply_configuration(&entry).unwrap();
        assert_eq!(f.configuration(), before.3);
        assert_eq!(f.persisted().1, 1);
        assert_eq!(token.configuration(), packet.configuration().to_raft());
    }
    #[test]
    fn configuration_owner_commits_once_and_publishes_only_the_reconciled_raft_result() {
        for count in [3, 5] {
            for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
                let f = Fixture::new(count, cipher);
                let entry = f.add().entry().unwrap();
                let before = f.configuration();
                f.durable(&entry, entry.index);
                let cfg = raft::Config {
                    id: 1,
                    applied: 0,
                    ..Default::default()
                };
                let logger = slog::Logger::root(slog::Discard, slog::o!());
                let mut raw = raft::RawNode::new(&cfg, f.owner.clone(), &logger).unwrap();
                let token = f.owner.apply_configuration(&entry).unwrap();
                let expected = token.configuration();
                assert_eq!(f.configuration(), before);
                assert!(f
                    .owner
                    .publish_configuration(token, &before.to_raft())
                    .is_err());
                assert_eq!(f.configuration(), before);
                let committed = f.persisted();
                assert_eq!((committed.1, committed.2), (1, 1));
                let retry = f.owner.apply_configuration(&entry).unwrap();
                assert_eq!(f.persisted(), committed);
                let change = raft::eraftpb::ConfChangeV2::decode(entry.data.as_slice()).unwrap();
                let actual = raw.apply_conf_change(&change).unwrap();
                assert_eq!(
                    Configuration::from_raft(&actual).unwrap(),
                    Configuration::from_raft(&expected).unwrap()
                );
                let receipt = f.owner.publish_configuration(retry, &actual).unwrap();
                assert_eq!(
                    f.configuration(),
                    Configuration::from_raft(&actual).unwrap()
                );
                let inner = f.owner.inner.lock().unwrap();
                let tx = inner.state.unchecked_transaction().unwrap();
                assert_eq!(
                    application::retained_outcome(
                        &tx,
                        f.owner.authority.root_pin().unwrap(),
                        receipt.operation_id()
                    )
                    .unwrap(),
                    Some(receipt)
                );
            }
        }
    }
    #[test]
    fn configuration_owner_failures_roll_back_and_never_publish_a_receipt_or_memory_view() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        for outer_commit in [false, true] {
            let f = Fixture::new(3, StorageCipher::default());
            let entry = f.add().entry().unwrap();
            f.durable(&entry, entry.index);
            let before = f.persisted();
            let memory = f.configuration();
            {
                let mut inner = f.owner.inner.lock().unwrap();
                if outer_commit {
                    inner.state.commit_hook(Some(|| true)).unwrap();
                } else {
                    inner
                        .state
                        .authorizer(Some(|ctx: AuthContext<'_>| {
                            if matches!(
                                ctx.action,
                                AuthAction::Insert {
                                    table_name: "cluster_membership_receipts"
                                }
                            ) {
                                Authorization::Deny
                            } else {
                                Authorization::Allow
                            }
                        }))
                        .unwrap();
                }
            }
            assert!(f.owner.apply_configuration(&entry).is_err());
            assert_eq!(f.persisted(), before);
            assert_eq!(f.configuration(), memory);
            {
                let mut inner = f.owner.inner.lock().unwrap();
                inner.state.commit_hook(None::<fn() -> bool>).unwrap();
                inner
                    .state
                    .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
                    .unwrap();
            }
            let token = f.owner.apply_configuration(&entry).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            assert_eq!((f.persisted().1, f.persisted().2), (1, 1));
        }
    }
    #[test]
    fn configuration_owner_rejects_cross_owner_and_stale_publication_tokens() {
        let f = Fixture::new(3, StorageCipher::default());
        let other = Fixture::new(3, StorageCipher::default());
        let first = f.add().entry().unwrap();
        f.durable(&first, first.index);
        let cross = f.owner.apply_configuration(&first).unwrap();
        let actual = cross.configuration();
        let other_before = other.configuration();
        assert!(other.owner.publish_configuration(cross, &actual).is_err());
        assert_eq!(other.configuration(), other_before);
        let stale = f.owner.apply_configuration(&first).unwrap();
        let second = f
            .packet(Action::RemoveLearner {
                node_id: f.joining.node_id(),
            })
            .entry()
            .unwrap();
        f.durable(&second, second.index);
        let latest = f.owner.apply_configuration(&second).unwrap();
        assert!(f.owner.publish_configuration(stale, &actual).is_err());
        let current = latest.configuration();
        f.owner.publish_configuration(latest, &current).unwrap();
        assert_eq!(f.persisted().1, 2);
    }
    #[test]
    fn configuration_owner_outcome_survives_log_compaction_but_refuses_corrupt_state() {
        let f = Fixture::new(3, StorageCipher::default());
        let entry = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        let receipt = f.owner.publish_configuration(token, &actual).unwrap();
        let before = f.persisted();
        {
            let inner = f.owner.inner.lock().unwrap();
            inner.log.execute("DELETE FROM entries", []).unwrap();
        }
        // Application retry still requires the exact owned log; diagnostics do
        // not. Lookup never advances state, publishes a view or appends audit.
        assert!(f.owner.apply_configuration(&entry).is_err());
        assert_eq!(
            f.owner
                .configuration_outcome(receipt.operation_id())
                .unwrap(),
            Some(receipt.clone())
        );
        assert_eq!(
            f.owner.configuration_outcome(&"0".repeat(96)).unwrap(),
            None
        );
        assert!(f.owner.configuration_outcome("invalid").is_err());
        assert_eq!(f.persisted(), before);
        {
            let inner = f.owner.inner.lock().unwrap();
            inner
                .state
                .execute("DELETE FROM cluster_membership_receipts", [])
                .unwrap();
        }
        // Corruption must never be downgraded to an absent operation, including
        // when the requested ID itself was never committed.
        assert!(f
            .owner
            .configuration_outcome(receipt.operation_id())
            .is_err());
        assert!(f.owner.configuration_outcome(&"0".repeat(96)).is_err());
    }
    #[test]
    fn configuration_owner_reopens_committed_authority_and_compacted_snapshots_without_live_admission(
    ) {
        for count in [3, 5] {
            for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
                let f = Fixture::new(count, cipher);
                let initial = Entry {
                    term: 2,
                    index: 1,
                    ..Default::default()
                };
                f.durable(&initial, initial.index);
                f.owner.apply(initial.index, None).unwrap().unwrap();
                f.owner.force_compaction_for_test().unwrap();
                let older_snapshot = f.owner.snapshot(0, 0).unwrap();
                let entry = f.add().entry().unwrap();
                f.durable(&entry, entry.index);
                let token = f.owner.apply_configuration(&entry).unwrap();
                let configuration = token.configuration();
                let receipt = f
                    .owner
                    .publish_configuration(token, &configuration)
                    .unwrap();
                let barrier = Entry {
                    term: entry.term,
                    index: entry.index + 1,
                    ..Default::default()
                };
                f.durable(&barrier, barrier.index);
                f.owner.apply(barrier.index, None).unwrap().unwrap();
                let expected = f.persisted();
                assert!(f.owner.install(&older_snapshot).is_err());
                assert_eq!(f.persisted(), expected);
                f.owner.force_compaction_for_test().unwrap();
                let snapshot = f.owner.snapshot(0, 0).unwrap();
                assert_eq!(snapshot.get_metadata().index, barrier.index);
                assert_eq!(
                    Configuration::from_raft(snapshot.get_metadata().get_conf_state()).unwrap(),
                    expected.3
                );
                assert_eq!(
                    f.owner
                        .transport_config(f.config.clone())
                        .unwrap()
                        .peers
                        .len(),
                    count as usize + 1
                );
                let Fixture {
                    owner,
                    identity,
                    config,
                    database,
                    _store,
                    _directory,
                    ..
                } = f;
                drop(owner);
                let runtime =
                    runtime::Runtime::load(&config, identity.verifier(), &"a".repeat(96)).unwrap();
                let reopened = Persistent::open_checked(
                    &config,
                    &database,
                    "configuration-owner-test",
                    false,
                    identity.clone(),
                    Some(&runtime),
                    || Ok(()),
                )
                .unwrap();
                assert_eq!(
                    Configuration::from_raft(&reopened.initial_state().unwrap().conf_state)
                        .unwrap(),
                    expected.3
                );
                assert_eq!(
                    reopened
                        .configuration_outcome(receipt.operation_id())
                        .unwrap(),
                    Some(receipt)
                );
                assert_eq!(reopened.applied(), barrier.index);
                assert_eq!(
                    reopened.transport_config(config).unwrap().peers.len(),
                    count as usize + 1
                );
                assert!(reopened.peer_authority().current().is_err());
                // Reopening storage must not silently grant live runtime authority.
                reopened.stage_snapshot(&snapshot).unwrap();
                let inner = reopened.inner.lock().unwrap();
                let tx = inner.state.unchecked_transaction().unwrap();
                let verified = reopened
                    .authority
                    .persisted(&tx, identity.verifier(), None)
                    .unwrap();
                assert_eq!(
                    crate::state::verify(&tx, &verified.trust).unwrap().stamp(),
                    expected.0
                );
                assert_eq!(verified.receipts.len(), 1);
            }
        }
    }
    #[test]
    fn configuration_owner_reopens_pending_configuration_without_applying_or_publishing_it() {
        let f = Fixture::new(3, StorageCipher::default());
        let entry = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        let original = f.configuration();
        let Fixture {
            owner,
            identity,
            config,
            database,
            _store,
            _directory,
            ..
        } = f;
        drop(owner);
        let runtime =
            runtime::Runtime::load(&config, identity.verifier(), &"a".repeat(96)).unwrap();
        let reopened = Persistent::open_checked(
            &config,
            &database,
            "configuration-owner-test",
            false,
            identity,
            Some(&runtime),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(reopened.applied(), 0);
        assert_eq!(
            Configuration::from_raft(&reopened.initial_state().unwrap().conf_state).unwrap(),
            original
        );
        assert!(reopened.require_runtime_entry(&entry).is_ok());
        assert_eq!(reopened.applied(), 0);
        assert_eq!(
            Configuration::from_raft(&reopened.initial_state().unwrap().conf_state).unwrap(),
            original
        );
        let token = reopened.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        reopened.publish_configuration(token, &actual).unwrap();
        assert_eq!(reopened.applied(), entry.index);
    }
}
