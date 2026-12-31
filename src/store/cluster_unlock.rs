//! Committed cluster custody policy. No parent wrapping key is distributed.
use super::*;
use std::time::{Duration, Instant};

pub(crate) const LEASE: Duration = Duration::from_secs(10);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealState {
    pub epoch: u64,
    pub opened: bool,
    pub approvals_sha384: String,
}
pub(super) fn read(db: &rusqlite::Connection) -> StoreResult<Option<SealState>> {
    let row: Option<(i64, i64, String)> = db
        .query_row(
            "SELECT epoch,opened,approvals_sha384 FROM cluster_seal_control WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|_| "cluster seal policy unavailable")?;
    row.map(|(epoch, opened, digest)| {
        if epoch < 1
            || ![0, 1].contains(&opened)
            || digest.len() != 96
            || !digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid cluster seal policy");
        }
        Ok(SealState {
            epoch: epoch as u64,
            opened: opened == 1,
            approvals_sha384: digest,
        })
    })
    .transpose()
}
impl Store {
    pub(crate) fn cluster_seal_state(&self) -> StoreResult<Option<SealState>> {
        self.cluster_control
            .lock()
            .map(|s| s.clone())
            .map_err(|_| "cluster seal state unavailable")
    }
    /// Call only after a successful majority barrier and pinned-state reconciliation.
    pub(crate) fn cluster_majority_observed(&self) -> StoreResult<()> {
        *self
            .cluster_fresh
            .lock()
            .map_err(|_| "cluster lease unavailable")? = Some(Instant::now());
        Ok(())
    }
    fn cluster_lease_fresh(&self) -> bool {
        self.cluster_fresh
            .lock()
            .ok()
            .and_then(|s| *s)
            .is_some_and(|t| t.elapsed() < LEASE)
    }
    pub(crate) fn cluster_customer_allowed(&self) -> bool {
        let Ok(state) = self.cluster_seal_state() else {
            return false;
        };
        let Some(state) = state else {
            return true;
        };
        state.opened
            && self.cluster_accepted_epoch.load(Ordering::Acquire) == state.epoch
            && self.cluster_blocked_epoch.load(Ordering::Acquire) != state.epoch
            && self.cluster_lease_fresh()
    }
    pub(crate) fn inhibit_cluster_unlock(&self) {
        if let Ok(Some(state)) = self.cluster_seal_state() {
            self.cluster_blocked_epoch
                .store(state.epoch, Ordering::Release);
        }
    }
    pub(crate) fn accept_cluster_open(&self, epoch: u64) -> StoreResult<()> {
        let state = self
            .cluster_seal_state()?
            .ok_or("cluster custody not enabled")?;
        if !state.opened || state.epoch != epoch {
            return Err("cluster custody epoch changed");
        }
        self.cluster_blocked_epoch.store(0, Ordering::Release);
        self.cluster_accepted_epoch.store(epoch, Ordering::Release);
        self.cluster_majority_observed()
    }
    pub(crate) fn commit_cluster_seal(
        &self,
        expected: Option<&SealState>,
        opened: bool,
        approvals: &str,
    ) -> StoreResult<SealState> {
        let node = self.cluster().ok_or("cluster required")?;
        if !node.status().is_leader {
            return Err("cluster ceremony requires leader");
        }
        let mut db = self.lock_db()?;
        let tx = db
            .transaction()
            .map_err(|_| "cluster control unavailable")?;
        if read(&tx)?.as_ref() != expected {
            return Err("cluster seal policy changed");
        }
        let epoch = expected.map_or(Ok(1), |s| {
            s.epoch.checked_add(1).ok_or("cluster epoch exhausted")
        })?;
        let encoded = i64::try_from(epoch).map_err(|_| "cluster epoch exhausted")?;
        tx.execute("INSERT INTO cluster_seal_control VALUES(1,?1,?2,?3) ON CONFLICT(singleton) DO UPDATE SET epoch=excluded.epoch,opened=excluded.opened,approvals_sha384=excluded.approvals_sha384",params![encoded,i64::from(opened),approvals]).map_err(|_|"cluster control unavailable")?;
        tx.append_encrypted_audit(self.integrity.audit_recipient(),self.cipher,&serde_json::json!({"timestamp":crate::identity::now(),"plane":"operator","operation":if opened {"cluster_unseal"} else {"cluster_seal"},"state":"committed","epoch":epoch,"approvals_sha384":approvals})).map_err(|_|"cluster control audit unavailable")?;
        tx.commit()
            .map_err(|_| "cluster control commit uncertain")?;
        let state = SealState {
            epoch,
            opened,
            approvals_sha384: approvals.into(),
        };
        *self
            .cluster_control
            .lock()
            .map_err(|_| "cluster seal state unavailable")? = Some(state.clone());
        Ok(state)
    }
    pub(crate) fn cluster_export(
        &self,
        state: &SealState,
        authority: &crate::cluster::peer_authority::Capture,
    ) -> StoreResult<Zeroizing<Vec<u8>>> {
        if !self.is_available()
            || !self.cluster_customer_allowed()
            || self.cluster_seal_state()?.as_ref() != Some(state)
        {
            return Err("cluster custody unavailable");
        }
        let resident = self.resident.read().map_err(|_| "key state unavailable")?;
        let keys = resident.as_ref().ok_or("sealed")?;
        let db = self.lock_db()?;
        authority.require_local(self.integrity.node_id())?;
        authority.require_application(&db)?;
        let policy = Policy::read(&db)?.ok_or("hierarchy unavailable")?;
        if read(&db)?.as_ref() != Some(state) || !policy.verifies_resident(keys) {
            return Err("cluster custody changed");
        }
        Ok(Zeroizing::new(keys.transfer_bytes()?.to_vec()))
    }
    /// Caller holds exclusive application operation gate and a fresh majority observation.
    pub(crate) fn cluster_import(
        &self,
        state: &SealState,
        raw: &[u8],
        authority: &crate::cluster::peer_authority::Capture,
    ) -> StoreResult<()> {
        self.require_cluster_custody()?;
        if !state.opened
            || !self.cluster_lease_fresh()
            || self.cluster_seal_state()?.as_ref() != Some(state)
            || self.cluster_blocked_epoch.load(Ordering::Acquire) == state.epoch
        {
            return Err("cluster custody not authorized");
        }
        let keys = ResidentKeys::from_transfer_bytes(raw)?;
        let mut resident = self.resident.write().map_err(|_| "key state unavailable")?;
        let db = self.lock_db()?;
        authority.require_local(self.integrity.node_id())?;
        authority.require_application(&db)?;
        let policy = Policy::read(&db)?.ok_or("hierarchy unavailable")?;
        if read(&db)?.as_ref() != Some(state)
            || !policy.verifies_resident(&keys)
            || keys.cipher() != self.cipher
        {
            return Err("cluster custody hierarchy mismatch");
        }
        verify_record_inventory(&db, &keys)?;
        if self.phase.load(Ordering::Acquire) != SEALED || resident.is_some() {
            return Err("node is not sealed");
        }
        self.hierarchy_generation
            .store(policy.generation, Ordering::Release);
        self.storage_key_version
            .store(keys.active_id(), Ordering::Release);
        self.initialized.store(true, Ordering::Release);
        *resident = Some(keys);
        self.cluster_accepted_epoch
            .store(state.epoch, Ordering::Release);
        self.phase.store(OPEN, Ordering::Release);
        if let Some(node) = self.cluster() {
            node.set_key_version(self.storage_key_version());
        }
        Ok(())
    }
    pub(crate) fn cluster_unlock_inhibited(&self, epoch: u64) -> bool {
        self.cluster_blocked_epoch.load(Ordering::Acquire) == epoch
    }
}
