//! Capture at one owner-pinned committed index; install only into fresh owners.
use super::*;
impl ApplicationView {
    pub(in crate::cluster) fn capture_backup(
        &self,
        identity: &crate::integrity::Identity,
        key: &[u8; 32],
        cipher: crate::envelope::StorageCipher,
        generation: u64,
        identity_policy: &str,
    ) -> Result<Vec<u8>> {
        self.with_owner(Instant::now() + Duration::from_secs(10), |inner| {
            let tx = sql(inner.state.unchecked_transaction())?;
            inner.verification.verify(&tx)?;
            crate::store::backup::verify_capture(&tx, key, cipher, generation)?;
            let policy: String = sql(tx.query_row(
                "SELECT identity_policy FROM cluster_state WHERE singleton=1",
                [],
                |r| r.get(0),
            ))?;
            if policy != identity_policy {
                return Err("identity policy changed during backup capture");
            }
            let membership = super::super::membership::Applied::load(&tx)?;
            membership
                .configuration()
                .require_fixed(&inner.verification.trust.node_ids())?;
            let applied: u64 = sql(tx.query_row(
                "SELECT applied FROM cluster_state WHERE singleton=1",
                [],
                read_index,
            ))?;
            if applied == 0 {
                return Err("backup requires initialized committed state");
            }
            let term = if inner.snapshot.get_metadata().index == applied {
                inner.snapshot.get_metadata().term
            } else {
                let raw: Vec<u8> = sql(inner.log.query_row(
                    "SELECT data FROM entries WHERE idx=?1",
                    [index(applied)?],
                    |r| r.get(0),
                ))?;
                let (payload, _) = inner.verification.trust.open_capsule(
                    crate::integrity::Purpose::RaftEntry,
                    applied,
                    &[],
                    &raw,
                )?;
                Entry::decode(payload)
                    .map_err(|_| "backup boundary unavailable")?
                    .term
            };
            let mut model = sql(Connection::open_in_memory())?;
            sql(rusqlite::backup::Backup::new(&tx, &mut model))?
                .run_to_completion(128, Duration::ZERO, None)
                .map_err(|_| "backup capture failed")?;
            let payload = sql(model.serialize("main"))?;
            if payload.len() > 32 * 1024 * 1024 {
                return Err("backup exceeds supported size");
            }
            let mut snapshot = Snapshot::default();
            snapshot.mut_metadata().index = applied;
            snapshot.mut_metadata().term = term;
            snapshot
                .mut_metadata()
                .set_conf_state(membership.configuration().to_raft());
            snapshot.set_data(identity.seal_capsule_current_with(
                &inner.verification.trust,
                crate::integrity::Purpose::Snapshot,
                applied,
                &bytes(snapshot.get_metadata())?,
                &payload,
            )?);
            bytes(&snapshot)
        })
    }
}
impl Persistent {
    pub(in crate::cluster) fn verify_backup(
        raw: &[u8],
        config: &Config,
        identity: &crate::integrity::Identity,
        key: &[u8; 32],
        service: &crate::configuration::Service,
        header: &crate::backup::Header,
    ) -> Result<Snapshot> {
        let snapshot = Snapshot::decode(raw).map_err(|_| "invalid backup snapshot")?;
        if snapshot.get_metadata().index == 0 || snapshot.get_metadata().term == 0 {
            return Err("invalid backup position");
        }
        let configuration = super::super::membership::Configuration::from_raft(
            snapshot.get_metadata().get_conf_state(),
        )?;
        configuration.require_fixed(
            &config
                .peers
                .iter()
                .map(|p| p.id)
                .collect::<std::collections::BTreeSet<_>>(),
        )?;
        let payload = Self::snapshot_payload_with(
            identity.verifier(),
            &snapshot,
            config.authority.is_some(),
        )?;
        let image = crate::store::backup::verify_image(payload, service, identity, key, header)?;
        let expected = super::super::authority::runtime::Expected::new(config);
        let current = expected.persisted(&image.db, identity.verifier(), None)?;
        current.require_local(&image.db, identity)?;
        let applied: u64 = sql(image.db.query_row(
            "SELECT applied FROM cluster_state WHERE singleton=1",
            [],
            read_index,
        ))?;
        let policy: String = sql(image.db.query_row(
            "SELECT identity_policy FROM cluster_state WHERE singleton=1",
            [],
            |r| r.get(0),
        ))?;
        if applied != snapshot.get_metadata().index
            || header.identity_policy.as_deref() != Some(policy.as_str())
        {
            return Err("backup position or authorization policy mismatch");
        }
        Ok(snapshot)
    }
    pub(in crate::cluster) fn install_backup(
        &self,
        snapshot: &Snapshot,
        identity_policy: &str,
    ) -> Result<()> {
        let staged = self.stage_snapshot(snapshot)?;
        {
            let mut inner = self.inner.lock().map_err(|_| "restore owner unavailable")?;
            let applied: u64 = sql(inner.state.query_row(
                "SELECT applied FROM cluster_state WHERE singleton=1",
                [],
                read_index,
            ))?;
            let initialized: bool = sql(inner.state.query_row(
                "SELECT EXISTS(SELECT 1 FROM storage_policy)",
                [],
                |r| r.get(0),
            ))?;
            let entries: i64 = sql(inner
                .log
                .query_row("SELECT count(*) FROM entries", [], |r| r.get(0)))?;
            if applied != 0 || initialized || entries != 0 || !inner.snapshot.is_empty() {
                return Err("backup restore refuses existing voting state");
            }
            let incoming = self.verified(&staged.source)?;
            let configured: String = sql(staged.source.query_row(
                "SELECT identity_policy FROM cluster_state WHERE singleton=1",
                [],
                |r| r.get(0),
            ))?;
            if configured != identity_policy {
                return Err("restore authorization policy mismatch");
            }
            incoming.require_local(&staged.source, &self.integrity)?;
            let hard = HardState {
                term: snapshot.get_metadata().term,
                vote: 0,
                commit: snapshot.get_metadata().index,
            };
            let encoded = super::super::hard_state::seal(
                &self.integrity,
                &incoming.trust,
                self.application_root.admission(),
                &self.peer_manifest,
                snapshot.get_metadata().index,
                &hard,
            )?;
            let tx = sql(inner.log.transaction())?;
            sql(tx.execute("UPDATE meta SET value=?1 WHERE key='hard'", [encoded]))?;
            sql(tx.execute("INSERT INTO meta VALUES('snapshot',?1)", [bytes(snapshot)?]))?;
            sql(tx.commit())?;
        }
        // Both files are fresh and remain non-serving on any failure. A partial
        // destination is preserved for inspection and cannot be retried in place.
        self.install_staged(snapshot, staged)?;
        Ok(())
    }
}
