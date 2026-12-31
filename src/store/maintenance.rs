//! Immutable local maintenance preparation. No peer transfer is performed here.
use super::*;
use crate::key_lifecycle::{Distribution, DistributionSelection, Intent};
use std::time::{Duration, Instant};
mod history;
pub(super) use history::{committed_with_authority, persist_receipt};

pub(crate) struct PreparedMaintenance {
    authority: Option<crate::cluster::peer_authority::Capture>,
    pub(crate) intent: Intent,
    pub(crate) intent_sha384: String,
    custody: CustodyStamp,
    deadline: Instant,
    replacement: Option<Box<ResidentKeys>>,
    prepared_targets: Vec<(u64, u64)>,
    distribution_attempted: bool,
}
/// Constructed only after the current unseal quorum unlocks the expected live
/// hierarchy. It contains storage-purpose bytes, never unseal/root keys.
pub(crate) struct AuthorizedTransfer {
    authority: crate::cluster::peer_authority::Capture,
    intent: Intent,
    payload: Zeroizing<[u8; crate::hierarchy::TRANSFER_BYTES]>,
    custody: CustodyStamp,
    deadline: Instant,
}
impl AuthorizedTransfer {
    pub(crate) fn intent(&self) -> &Intent {
        &self.intent
    }
    pub(crate) fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }
    pub(crate) fn live(&self, store: &Store) -> bool {
        let Some(node) = store.cluster() else {
            return false;
        };
        let status = node.status();
        store.is_available()
            && self.authority.require_intent(&self.intent).is_ok()
            && store.custody_stamp() == self.custody
            && Instant::now() < self.deadline
            && crate::identity::now() < self.intent.expires_at
            && status.is_leader
            && !status.faulted
            && status.term == self.intent.leader_term.unwrap_or(0)
            && node.manifest() == self.intent.cluster_manifest_sha384.as_deref().unwrap_or("")
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
impl PreparedMaintenance {
    pub(super) fn require_application(&self, db: &Connection) -> StoreResult<()> {
        if let Some(authority) = &self.authority {
            authority.require_application(db)?;
        }
        Ok(())
    }
    pub(crate) fn discard_proposal_keys(&mut self) {
        self.replacement.take();
    }
    pub(crate) fn distribution_attempted(&self) -> bool {
        self.distribution_attempted
    }
    #[cfg(test)]
    pub(crate) fn expire_prepared_targets_for_test(&mut self) {
        for (_, expiry) in &mut self.prepared_targets {
            *expiry = 0;
        }
    }
    pub(super) fn require_prepared(&self) -> StoreResult<()> {
        if self.intent.distribution == Distribution::Availability {
            let nodes = self
                .prepared_targets
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            if nodes != self.intent.target_nodes
                || self
                    .prepared_targets
                    .iter()
                    .any(|(_, expiry)| *expiry <= crate::identity::now())
            {
                return Err("required storage targets are not freshly prepared");
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn test_transfer_bytes(
        &self,
    ) -> StoreResult<Zeroizing<[u8; crate::hierarchy::TRANSFER_BYTES]>> {
        self.replacement
            .as_ref()
            .ok_or("storage rotation proposal required")?
            .transfer_bytes()
    }
    pub(crate) fn live(&self, store: &Store) -> bool {
        if !store.is_available()
            || self.custody != store.custody_stamp()
            || Instant::now() >= self.deadline
            || crate::identity::now() >= self.intent.expires_at
            || self.intent.digest().ok().as_deref() != Some(self.intent_sha384.as_str())
            || store.integrity.scope() != self.intent.scope
            || store.integrity.node_id() != self.intent.initiating_node
        {
            return false;
        }
        match (store.cluster(), self.intent.leader_term) {
            (None, None) => {
                self.authority.is_none()
                    && store.integrity.trust_digest() == self.intent.machine_authority_sha384
                    && self.intent.cluster_manifest_sha384.is_none()
                    && self.intent.members == [store.integrity.node_id()]
            }
            (Some(node), Some(term)) => {
                let status = node.status();
                status.is_leader
                    && !status.faulted
                    && status.key_ready
                    && status.term == term
                    && self.intent.cluster_manifest_sha384.as_deref() == Some(node.manifest())
                    && self
                        .authority
                        .as_ref()
                        .is_some_and(|authority| authority.require_intent(&self.intent).is_ok())
            }
            _ => false,
        }
    }
    pub(super) fn require_current(
        &self,
        store: &Store,
        policy: &Policy,
        keys: &ResidentKeys,
    ) -> StoreResult<()> {
        if !self.live(store)
            || policy.generation != self.intent.current_generation
            || keys.active_id() != self.intent.current_storage_key_version
            || hex(keys.database_id()) != self.intent.database_id
            || keys.cipher() != self.intent.cipher
            || hex(&keys.commitment()?) != self.intent.current_keyring_commitment
            || !policy.verifies_resident(keys)
        {
            return Err("key-maintenance intent no longer current");
        }
        let proposed = self.replacement.as_deref().unwrap_or(keys);
        if proposed.active_id() != self.intent.proposed_storage_key_version
            || proposed.cipher() != keys.cipher()
            || proposed.database_id() != keys.database_id()
            || hex(&proposed.commitment()?) != self.intent.proposed_keyring_commitment
        {
            return Err("key-maintenance prepared keyring mismatch");
        }
        Ok(())
    }
    pub(super) fn take_replacement(&mut self) -> Option<Box<ResidentKeys>> {
        self.replacement.take()
    }
}
impl Store {
    pub(crate) fn prepare_required_targets(
        &self,
        prepared: &mut PreparedMaintenance,
        current: &[u8; 32],
        actor: &str,
        revalidate: impl Fn() -> bool + Sync,
    ) -> StoreResult<()> {
        if prepared.intent.distribution != Distribution::Availability || !revalidate() {
            return Err("storage distribution not authorized");
        }
        prepared.prepared_targets.clear();
        let transfer = {
            let resident = self.resident.read().map_err(|_| "key state unavailable")?;
            let keys = resident.as_deref().ok_or("sealed")?;
            let db = self.lock_db()?;
            let policy = Policy::read(&db)?.ok_or("missing storage hierarchy")?;
            prepared.require_application(&db)?;
            prepared.require_current(self, &policy, keys)?;
            if !keys.same_keys(&policy.unlock(current, self.cipher)?) {
                return Err("current unseal quorum does not match storage hierarchy");
            }
            AuthorizedTransfer {
                authority: prepared
                    .authority
                    .as_ref()
                    .ok_or("storage transfer authority missing")?
                    .clone(),
                intent: prepared.intent.clone(),
                payload: prepared
                    .replacement
                    .as_ref()
                    .ok_or("storage rotation required")?
                    .transfer_bytes()?,
                custody: prepared.custody,
                deadline: prepared.deadline,
            }
        };
        let node = self
            .cluster()
            .ok_or("storage distribution requires cluster")?;
        prepared.distribution_attempted = true;
        let observations =
            node.prepare_targets(&transfer, &|| revalidate() && transfer.live(self))?;
        let mut targets = Vec::new();
        for observation in observations {
            if observation.intent_sha384 != prepared.intent_sha384
                || observation.phase != crate::cluster::key_preparation::Phase::Prepared
            {
                return Err("storage target declined preparation");
            }
            let expiry = observation
                .expires_at
                .ok_or("storage target expiry missing")?;
            if !prepared
                .intent
                .target_nodes
                .contains(&observation.target_node)
                || expiry <= crate::identity::now()
                || expiry > prepared.intent.expires_at
            {
                return Err("storage target preparation mismatch");
            }
            if !revalidate() || !transfer.live(self) {
                return Err("storage distribution authority changed");
            }
            self.audit(&serde_json::json!({"timestamp":crate::identity::now(),"plane":"operator","caller":actor,"operation":"key_maintenance","state":"target_prepared","session_id":prepared.intent.session_id,"intent_sha384":prepared.intent_sha384,"target_node":observation.target_node,"expires_at":expiry}))?;
            targets.push((observation.target_node, expiry));
        }
        targets.sort_unstable();
        if targets.iter().map(|(id, _)| *id).collect::<Vec<_>>() != prepared.intent.target_nodes {
            return Err("required storage target set incomplete");
        }
        prepared.prepared_targets = targets;
        prepared.require_prepared()
    }
    /// Caller holds exclusive application lifecycle admission. The consensus
    /// fence precedes all resident/database locks; preparation retains no parent
    /// key and cannot commit a rotation or install a standby keyring.
    #[cfg(test)]
    pub(crate) fn prepare_maintenance(
        &self,
        operation: Operation,
        session_id: &str,
        approval_policy_sha384: String,
        lifetime: Duration,
    ) -> StoreResult<PreparedMaintenance> {
        self.prepare_selected_maintenance(
            operation,
            session_id,
            approval_policy_sha384,
            lifetime,
            DistributionSelection::default(),
        )
    }
    pub(crate) fn validate_distribution(
        &self,
        operation: Operation,
        selection: &DistributionSelection,
    ) -> StoreResult<()> {
        let members = self
            .cluster()
            .map(|node| node.peer_rpc_capture(self.integrity.node_id())?.members())
            .transpose()?;
        let valid = match selection.distribution {
            Distribution::ManualOnly => selection.target_nodes.is_empty(),
            Distribution::CompromiseRecovery => {
                operation == Operation::RotateStorage && selection.target_nodes.is_empty()
            }
            Distribution::Availability => {
                operation == Operation::RotateStorage
                    && self.cluster().is_some()
                    && !selection.target_nodes.is_empty()
                    && members
                        .as_ref()
                        .is_some_and(|voters| selection.target_nodes.len() < voters.len())
                    && selection.target_nodes.windows(2).all(|v| v[0] < v[1])
                    && selection.target_nodes.iter().all(|id| {
                        *id != self.integrity.node_id()
                            && members.as_ref().is_some_and(|voters| voters.contains(id))
                    })
            }
        };
        if !valid {
            return Err("invalid maintenance distribution selection");
        }
        Ok(())
    }
    pub(crate) fn prepare_selected_maintenance(
        &self,
        operation: Operation,
        session_id: &str,
        approval_policy_sha384: String,
        lifetime: Duration,
        selection: DistributionSelection,
    ) -> StoreResult<PreparedMaintenance> {
        self.validate_distribution(operation, &selection)?;
        if lifetime.is_zero() || lifetime > Duration::from_secs(3600) || !self.is_available() {
            return Err("invalid key-maintenance preparation");
        }
        let deadline = Instant::now() + lifetime;
        let expires_at = crate::identity::now()
            .checked_add(lifetime.as_secs())
            .ok_or("key-maintenance expiry exhausted")?;
        let cluster = self.cluster();
        if let Some(node) = &cluster {
            node.barrier(true)?;
        }
        let authority = cluster
            .as_ref()
            .map(|node| node.peer_rpc_capture(self.integrity.node_id()))
            .transpose()?;
        let members = authority
            .as_ref()
            .map(|capture| capture.members())
            .transpose()?
            .unwrap_or_else(|| vec![self.integrity.node_id()]);
        let custody = self.custody_stamp();
        let resident = self.resident.read().map_err(|_| "key state unavailable")?;
        let keys = resident.as_ref().ok_or("sealed")?;
        let db = self.lock_db()?;
        if let Some(capture) = &authority {
            capture.require_application(&db)?;
        }
        crate::schema::verify(&db)?;
        let policy = Policy::read(&db)?.ok_or("missing storage hierarchy")?;
        if !policy.verifies_resident(keys) {
            return Err("resident key hierarchy mismatch");
        }
        let replacement = if operation == Operation::RotateStorage {
            Some(Box::new(keys.rotated()?))
        } else {
            None
        };
        let proposed = replacement.as_deref().unwrap_or(keys);
        let intent = Intent {
            version: 1,
            session_id: session_id.into(),
            operation,
            distribution: selection.distribution,
            target_nodes: selection.target_nodes,
            scope: self.integrity.scope().into(),
            database_id: hex(keys.database_id()),
            cipher: self.cipher,
            machine_authority_sha384: authority
                .as_ref()
                .map(|capture| capture.trust_digest())
                .unwrap_or(self.integrity.trust_digest())
                .into(),
            members,
            cluster_manifest_sha384: cluster.as_ref().map(|n| n.manifest().into()),
            initiating_node: self.integrity.node_id(),
            leader_term: cluster.as_ref().map(|n| n.status().term),
            current_generation: policy.generation,
            proposed_generation: policy
                .generation
                .checked_add(1)
                .ok_or("hierarchy generation exhausted")?,
            current_storage_key_version: keys.active_id(),
            proposed_storage_key_version: proposed.active_id(),
            current_keyring_commitment: hex(&keys.commitment()?),
            proposed_keyring_commitment: hex(&proposed.commitment()?),
            approval_policy_sha384,
            expires_at,
        };
        let intent_sha384 = intent.digest()?;
        let prepared = PreparedMaintenance {
            authority,
            intent,
            intent_sha384,
            custody,
            deadline,
            replacement,
            prepared_targets: Vec::new(),
            distribution_attempted: false,
        };
        if !prepared.live(self) {
            return Err("key-maintenance intent no longer current");
        }
        Ok(prepared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(cipher: StorageCipher) -> (tempfile::TempDir, Registry, Store) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("maintenance.sqlite");
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        let store = Store::open_with_cipher(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            cipher,
            crate::test_support::identity(&path),
        )
        .unwrap();
        (root, registry, store)
    }
    fn prepare(store: &Store, operation: Operation) -> PreparedMaintenance {
        store
            .prepare_maintenance(
                operation,
                &"a".repeat(32),
                "b".repeat(96),
                Duration::from_secs(600),
            )
            .unwrap()
    }

    #[test]
    fn committed_keyring_is_the_approved_proposal_including_later_customer_writes() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (_root, registry, store) = fixture(cipher);
            let mut prepared = prepare(&store, Operation::RotateStorage);
            let original_digest = prepared.intent_sha384.clone();
            let proposed_commitment = prepared.intent.proposed_keyring_commitment.clone();
            // Ordinary customer mutations do not replace the approved intent,
            // and the final transaction must include every intervening record.
            let metadata = KeyMetadata {
                id: "later-record".into(),
                tenant: "tenant".into(),
                profile: registry.profiles[0].clone(),
                public_key: vec![3; 32],
                created_at: crate::identity::now(),
                replaces: None,
            };
            store.insert(metadata, &[9; 48]).unwrap();
            let receipt = store
                .commit_maintenance(&mut prepared, &[7; 32], None, "operator", || true)
                .unwrap();
            assert_eq!(receipt.intent_sha384, original_digest);
            assert_eq!(receipt.intent.digest().unwrap(), original_digest);
            assert_eq!(
                receipt.intent.proposed_keyring_commitment,
                proposed_commitment
            );
            assert_eq!(
                hex(&store
                    .resident
                    .read()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .commitment()
                    .unwrap()),
                proposed_commitment
            );
            assert!(
                store
                    .load("tenant", "later-record")
                    .unwrap()
                    .secret
                    .as_slice()
                    == [9; 48]
            );
            assert!(prepared.replacement.is_none());
            assert!(store
                .commit_maintenance(&mut prepared, &[7; 32], None, "operator", || true)
                .is_err());
            // A completed receipt is historical authority, not an expiring
            // live request. It remains parseable after its intent expires.
            let mut historical = receipt;
            historical.intent.expires_at = 1;
            historical.intent_sha384 = historical.intent.digest().unwrap();
            historical.validate().unwrap();
        }
    }

    #[test]
    fn tampered_expired_or_cross_database_preparation_cannot_reserve_or_commit() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (_root, _registry, store) = fixture(cipher);
            let (_other_root, _other_registry, other) = fixture(cipher);
            let before = Policy::read(&store.lock_db().unwrap()).unwrap().unwrap();
            for case in 0..4 {
                let mut prepared = prepare(&store, Operation::RotateStorage);
                match case {
                    0 => prepared.intent.database_id = "0".repeat(32),
                    1 => prepared.deadline = Instant::now() - Duration::from_secs(1),
                    2 => {
                        prepared.replacement = prepare(&other, Operation::RotateStorage).replacement
                    }
                    3 => {
                        prepared.intent.target_nodes.push(2);
                    }
                    _ => unreachable!(),
                }
                assert!(store
                    .commit_maintenance(&mut prepared, &[7; 32], None, "operator", || true)
                    .is_err());
                let after = Policy::read(&store.lock_db().unwrap()).unwrap().unwrap();
                assert_eq!(after.generation, before.generation);
                assert_eq!(after.unseal_encryptions, before.unseal_encryptions);
                assert_eq!(after.active_id(), before.active_id());
                assert!(store.last_key_operation().is_none());
                assert!(store.is_available());
            }
        }
    }

    #[test]
    fn late_authorization_failure_rolls_back_records_but_preserves_usage_reservation() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (_root, _registry, store) = fixture(cipher);
            let mut prepared = prepare(&store, Operation::RotateStorage);
            let before = Policy::read(&store.lock_db().unwrap()).unwrap().unwrap();
            let checks = std::cell::Cell::new(0);
            let result =
                store.commit_maintenance(&mut prepared, &[7; 32], None, "operator", || {
                    checks.set(checks.get() + 1);
                    checks.get() < 3
                });
            assert!(result.is_err());
            assert_eq!(checks.get(), 3);
            let after = Policy::read(&store.lock_db().unwrap()).unwrap().unwrap();
            assert_eq!(after.generation, before.generation);
            assert_eq!(after.active_id(), before.active_id());
            assert_eq!(after.unseal_encryptions, before.unseal_encryptions + 1);
            assert!(store.last_key_operation().is_none());
            assert!(store.is_available());
            store.verify_current_unseal(&[7; 32]).unwrap();
        }
    }

    #[test]
    fn seal_and_manual_reopen_invalidate_an_earlier_preparation() {
        let (_root, _registry, store) = fixture(StorageCipher::ChaCha20Poly1305);
        let mut prepared = prepare(&store, Operation::Rekey);
        store.begin_seal();
        store.finish_seal();
        store
            .prepare_unseal(Box::new(Zeroizing::new([7; 32])), false)
            .unwrap();
        store.activate().unwrap();
        assert!(store
            .commit_maintenance(&mut prepared, &[7; 32], Some(&[8; 32]), "operator", || true)
            .is_err());
        assert_eq!(store.hierarchy_generation(), 1);
    }

    #[test]
    fn maintenance_receipt_history_survives_later_operations_sealing_and_restart_and_detects_tampering(
    ) {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (root, registry, store) = fixture(cipher);
            let first = store
                .maintain_keys(
                    Operation::RotateStorage,
                    &[7; 32],
                    None,
                    &format!("{:032x}", 1),
                    "operator",
                )
                .unwrap();
            let second = store
                .maintain_keys(
                    Operation::Rekey,
                    &[7; 32],
                    Some(&[8; 32]),
                    &format!("{:032x}", 2),
                    "operator",
                )
                .unwrap();
            assert_eq!(
                store
                    .maintenance_receipt(&first.intent)
                    .unwrap()
                    .unwrap()
                    .intent_sha384,
                first.intent_sha384
            );
            assert_eq!(
                store.last_key_operation().unwrap().intent_sha384,
                second.intent_sha384
            );
            store.begin_seal();
            store.finish_seal();
            assert!(store.maintenance_receipt(&first.intent).unwrap().is_some());
            let identity = store.integrity.clone();
            drop(store);
            let path = root.path().join("maintenance.sqlite");
            let reopened = Store::sealed_with_cipher(&path, &registry, cipher, identity).unwrap();
            assert!(!reopened.is_available());
            assert_eq!(
                reopened
                    .maintenance_receipt(&first.intent)
                    .unwrap()
                    .unwrap()
                    .generation,
                first.generation
            );
            let mut unknown = first.intent.clone();
            unknown.session_id = format!("{:032x}", 3);
            assert!(reopened.maintenance_receipt(&unknown).unwrap().is_none());
            let external = Connection::open(&path).unwrap();
            external
                .execute(
                    "UPDATE key_maintenance_receipts SET receipt='{}' WHERE session_id=?1",
                    [first.session_id],
                )
                .unwrap();
            assert!(reopened.maintenance_receipt(&first.intent).is_err());
            assert!(!reopened.is_available());
        }
    }

    #[test]
    fn maintenance_receipt_history_retains_exactly_the_latest_thirty_two_generations() {
        let (_root, _registry, store) = fixture(StorageCipher::ChaCha20Poly1305);
        let mut receipts = Vec::new();
        for id in 1..=33 {
            receipts.push(
                store
                    .maintain_keys(
                        Operation::RotateStorage,
                        &[7; 32],
                        None,
                        &format!("{id:032x}"),
                        "operator",
                    )
                    .unwrap(),
            );
        }
        assert!(store
            .maintenance_receipt(&receipts[0].intent)
            .unwrap()
            .is_none());
        for receipt in &receipts[1..] {
            assert_eq!(
                store
                    .maintenance_receipt(&receipt.intent)
                    .unwrap()
                    .unwrap()
                    .intent_sha384,
                receipt.intent_sha384
            );
        }
        let db = store.lock_db().unwrap();
        let count: i64 = db
            .query_row("SELECT count(*) FROM key_maintenance_receipts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 32);
        // SQLite text primary keys do not imply NOT NULL. A null retained ID
        // would also defeat NOT IN pruning, so the schema must reject it.
        assert!(db.execute(
            "INSERT INTO key_maintenance_receipts(session_id,intent_sha384,generation,receipt) VALUES(NULL,?1,35,'{}')",
            [format!("{:096x}",34)],
        ).is_err());
        let count: i64 = db
            .query_row("SELECT count(*) FROM key_maintenance_receipts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 32);
    }

    #[cfg(feature = "test-faults")]
    #[test]
    fn maintenance_receipt_history_rolls_back_with_failed_completion_audit() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (_root, _registry, store) = fixture(cipher);
            let mut prepared = prepare(&store, Operation::RotateStorage);
            let intent = prepared.intent.clone();
            store
                .inject_test_failure("audit", Some("key_maintenance"), Some("committed"))
                .unwrap();
            assert!(store
                .commit_maintenance(&mut prepared, &[7; 32], None, "operator", || true)
                .is_err());
            store.clear_test_failure().unwrap();
            assert!(store.maintenance_receipt(&intent).unwrap().is_none());
            assert_eq!(store.hierarchy_generation(), 1);
            assert_eq!(store.storage_key_version(), 1);
            assert!(store.is_available());
        }
    }
}
