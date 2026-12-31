//! Memory-only standby preparation. Staging never changes resident admission.
use super::*;
use crate::cluster::peer_authority::Capture;
use crate::key_lifecycle::{Distribution, Intent};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
mod control;

pub(crate) const MAX_PENDING_SECONDS: u64 = 60;
const MAX_SEEN: usize = 16;
struct Pending {
    intent: Intent,
    digest: String,
    keys: Box<ResidentKeys>,
    custody: CustodyStamp,
    deadline: Instant,
    expires_at: u64,
}
struct Seen {
    custody: CustodyStamp,
    intent_expires_at: u64,
    retired: bool,
}
struct ChallengeKey {
    secret: Arc<Mutex<Option<Zeroizing<Vec<u8>>>>>,
    deadline: Instant,
    custody: CustodyStamp,
    intent_sha384: String,
}
pub(crate) struct KeyLease {
    secret: Arc<Mutex<Option<Zeroizing<Vec<u8>>>>>,
    owner: Arc<Mutex<Preparations>>,
    nonce: [u8; 32],
    deadline: Instant,
}
impl KeyLease {
    #[cfg(test)]
    pub(crate) fn test_present(&self) -> bool {
        self.secret
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }
    pub(crate) fn take(&self) -> StoreResult<Zeroizing<Vec<u8>>> {
        let mut secret = self.secret.lock().unwrap_or_else(|p| p.into_inner());
        if Instant::now() >= self.deadline {
            secret.take();
            return Err("storage preparation challenge expired");
        }
        secret
            .take()
            .ok_or("storage preparation challenge invalidated")
    }
}
impl Drop for KeyLease {
    fn drop(&mut self) {
        self.secret.lock().unwrap_or_else(|p| p.into_inner()).take();
        pending(&self.owner).challenges.remove(&self.nonce);
    }
}
#[derive(Default)]
pub(super) struct Preparations {
    pending: Option<Pending>,
    seen: std::collections::BTreeMap<String, Seen>,
    faulted: bool,
    challenges: std::collections::BTreeMap<[u8; 32], ChallengeKey>,
}
fn wipe(state: &mut Preparations) {
    for key in state.challenges.values() {
        key.secret.lock().unwrap_or_else(|p| p.into_inner()).take();
    }
    *state = Preparations::default();
}
pub(super) fn clear(slot: &Mutex<Preparations>) {
    let mut state = slot.lock().unwrap_or_else(|p| p.into_inner());
    wipe(&mut state);
    // Explicit lifecycle invalidation establishes fresh custody; do not carry
    // a previous synchronization poison flag into its new preparation state.
    slot.clear_poison();
}
fn pending(slot: &Mutex<Preparations>) -> std::sync::MutexGuard<'_, Preparations> {
    match slot.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            wipe(&mut guard);
            guard.faulted = true;
            slot.clear_poison();
            guard
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admission {
    custody: CustodyStamp,
}
type Inspected<'a> = (
    Admission,
    std::sync::RwLockReadGuard<'a, Option<Box<ResidentKeys>>>,
);
/// Holds bounded shared state, not the owning Store or a strong Node reference.
pub(crate) struct Custody {
    identity: Arc<crate::integrity::Identity>,
    cipher: StorageCipher,
    instance: [u8; 32],
    resident: Arc<RwLock<Option<Box<ResidentKeys>>>>,
    phase: Arc<AtomicU8>,
    epoch: Arc<AtomicU64>,
    generation: Arc<AtomicU64>,
    pending: Arc<Mutex<Preparations>>,
    database: Weak<Mutex<crate::cluster::database::Database>>,
    node: Weak<crate::cluster::Node>,
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn check_deadline(deadline: Instant) -> StoreResult<()> {
    if Instant::now() >= deadline {
        Err("storage preparation expired")
    } else {
        Ok(())
    }
}
impl Custody {
    pub(crate) fn learner_readiness_epoch(&self) -> StoreResult<u64> {
        let epoch = self.epoch.load(Ordering::Acquire);
        let resident = self
            .resident
            .try_read()
            .map_err(|_| "readiness key state busy")?;
        let prepared = self
            .pending
            .try_lock()
            .map_err(|_| "readiness preparation state busy")?;
        if self.phase.load(Ordering::Acquire) != SEALED
            || self.database.upgrade().is_none()
            || self.node.upgrade().is_none()
            || resident.is_some()
            || prepared.pending.is_some()
            || prepared.faulted
            || !prepared.challenges.is_empty()
            || self.epoch.load(Ordering::Acquire) != epoch
            || self.phase.load(Ordering::Acquire) != SEALED
        {
            return Err("readiness requires an attached sealed service without pending custody");
        }
        Ok(epoch)
    }
    pub(crate) fn is_open(&self) -> bool {
        self.phase.load(Ordering::Acquire) == OPEN
    }
    pub(crate) fn invalidate(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        clear(&self.pending);
    }
    #[cfg(test)]
    pub(crate) fn test_pending(&self) -> Option<(String, u64)> {
        pending(&self.pending)
            .pending
            .as_ref()
            .map(|p| (p.digest.clone(), p.expires_at))
    }
    pub(super) fn new(store: &Store, node: &Arc<crate::cluster::Node>) -> Arc<Self> {
        Arc::new(Self {
            identity: store.integrity.clone(),
            cipher: store.cipher,
            instance: store.custody_instance,
            resident: store.resident.clone(),
            phase: store.phase.clone(),
            epoch: store.epoch.clone(),
            generation: store.hierarchy_generation.clone(),
            pending: store.standby_pending.clone(),
            database: Arc::downgrade(&store.db),
            node: Arc::downgrade(node),
        })
    }
    pub(crate) fn matches_identity(&self, identity: &crate::integrity::Identity) -> bool {
        self.identity.scope() == identity.scope()
            && self.identity.node_id() == identity.node_id()
            && self.identity.trust_digest() == identity.trust_digest()
    }
    fn stamp(&self) -> CustodyStamp {
        CustodyStamp {
            instance: self.instance,
            epoch: self.epoch.load(Ordering::Acquire),
        }
    }
    fn authority(&self, intent: &Intent, peer: u64) -> StoreResult<Arc<crate::cluster::Node>> {
        intent.validate()?;
        let node = self
            .node
            .upgrade()
            .ok_or("storage preparation node closed")?;
        let status = node.status();
        if self.phase.load(Ordering::Acquire) != OPEN
            || intent.distribution != Distribution::Availability
            || intent.scope != self.identity.scope()
            || intent.cipher != self.cipher
            || node.peer_rpc_capture(peer)?.require_intent(intent).is_err()
            || intent.cluster_manifest_sha384.as_deref() != Some(node.manifest())
            || peer != intent.initiating_node
            || !intent.target_nodes.contains(&self.identity.node_id())
            || status.faulted
            || !status.key_ready
            || status.leader_id != Some(peer)
            || intent.leader_term != Some(status.term)
            || crate::identity::now() >= intent.expires_at
            || intent.expires_at.saturating_sub(crate::identity::now()) > 3602
        {
            return Err("storage preparation authority is not current");
        }
        Ok(node)
    }
    /// The majority fence is outside all resident/database/pending locks.
    fn inspect(
        &self,
        authority: &Capture,
        intent: &Intent,
        peer: u64,
        deadline: Instant,
    ) -> StoreResult<Inspected<'_>> {
        authority.require_intent(intent)?;
        check_deadline(deadline)?;
        self.authority(intent, peer)?.barrier(false)?;
        self.authority(intent, peer)?;
        let expected = self.stamp();
        let resident = loop {
            check_deadline(deadline)?;
            match self.resident.try_read() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err("storage preparation custody unavailable")
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(2))
                }
            }
        };
        let keys = resident
            .as_deref()
            .ok_or("storage preparation requires unsealed target")?;
        let database = self
            .database
            .upgrade()
            .ok_or("storage preparation database closed")?;
        let db = loop {
            check_deadline(deadline)?;
            match database.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err("storage preparation database unavailable")
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(2))
                }
            }
        };
        let verification = db.begin_read()?;
        let db = StoreDbGuard { db, verification };
        authority.require_application(&db)?;
        crate::audit::pin_policy(&db, &self.identity, self.cipher, false)?;
        let policy = Policy::read(&db)?.ok_or("storage preparation hierarchy unavailable")?;
        if !policy.verifies_resident(keys)
            || policy.generation != intent.current_generation
            || keys.active_id() != intent.current_storage_key_version
            || hex(keys.database_id()) != intent.database_id
            || hex(&keys.commitment()?) != intent.current_keyring_commitment
            || self.stamp() != expected
        {
            return Err("storage preparation predecessor mismatch");
        }
        check_deadline(deadline)?;
        self.authority(intent, peer)?;
        authority.require_intent(intent)?;
        Ok((Admission { custody: expected }, resident))
    }
    fn with_predecessor_view<T>(
        &self,
        authority: &Capture,
        intent: &Intent,
        peer: u64,
        deadline: Instant,
        update: impl FnOnce() -> StoreResult<T>,
    ) -> StoreResult<T> {
        authority.require_intent(intent)?;
        let node = self
            .node
            .upgrade()
            .ok_or("storage preparation node closed")?;
        let database = self
            .database
            .upgrade()
            .ok_or("storage preparation database closed")?;
        let db = loop {
            check_deadline(deadline)?;
            match database.try_lock() {
                Ok(db) => break db,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err("storage preparation database unavailable")
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(2))
                }
            }
        };
        node.with_application_view(deadline, || {
            let verification = db.begin_read()?;
            let db = StoreDbGuard { db, verification };
            authority.require_application(&db)?;
            crate::audit::pin_policy(&db, &self.identity, self.cipher, false)?;
            let policy = Policy::read(&db)?.ok_or("storage preparation hierarchy unavailable")?;
            authority.require_intent(intent)?;
            self.authority(intent, peer)?;
            if !policy.matches_predecessor(intent) {
                return Err("storage preparation predecessor changed");
            }
            check_deadline(deadline)?;
            update()
        })
    }
    pub(crate) fn capture(
        &self,
        authority: &Capture,
        intent: &Intent,
        peer: u64,
        deadline: Instant,
    ) -> StoreResult<Admission> {
        self.inspect(authority, intent, peer, deadline)
            .map(|(admission, _guard)| admission)
    }
    pub(crate) fn register_challenge(
        &self,
        authority: &Capture,
        intent: &Intent,
        admission: Admission,
        nonce: [u8; 32],
        secret: Zeroizing<Vec<u8>>,
        deadline: Instant,
    ) -> StoreResult<KeyLease> {
        let digest = intent.digest()?;
        self.cleanup();
        self.with_predecessor_view(authority, intent, intent.initiating_node, deadline, || {
            let mut pending = pending(&self.pending);
            if pending.faulted
                || pending.challenges.len() >= 4
                || pending.challenges.contains_key(&nonce)
                || self.phase.load(Ordering::Acquire) != OPEN
                || self.stamp() != admission.custody
                || pending.seen.get(&digest).is_some_and(|s| s.retired)
            {
                return Err("storage preparation challenge admission unavailable");
            }
            check_deadline(deadline)?;
            let secret = Arc::new(Mutex::new(Some(secret)));
            pending.challenges.insert(
                nonce,
                ChallengeKey {
                    secret: secret.clone(),
                    deadline,
                    custody: admission.custody,
                    intent_sha384: digest,
                },
            );
            Ok(KeyLease {
                secret,
                owner: self.pending.clone(),
                nonce,
                deadline,
            })
        })
    }
    pub(crate) fn cleanup(&self) {
        let mut pending = pending(&self.pending);
        if self.phase.load(Ordering::Acquire) != OPEN
            || self.node.upgrade().is_none_or(|n| n.status().faulted)
            || pending.pending.as_ref().is_some_and(|p| {
                self.stamp() != p.custody
                    || self.generation.load(Ordering::Acquire) != p.intent.current_generation
            })
        {
            wipe(&mut pending);
        }
        if pending
            .pending
            .as_ref()
            .is_some_and(|p| Instant::now() >= p.deadline || crate::identity::now() >= p.expires_at)
        {
            pending.pending.take();
        }
        let custody = self.stamp();
        let now = crate::identity::now();
        pending
            .seen
            .retain(|_, s| s.custody == custody && s.intent_expires_at > now);
        pending.challenges.retain(|_, key| {
            if Instant::now() >= key.deadline || key.custody != custody {
                key.secret.lock().unwrap_or_else(|p| p.into_inner()).take();
                false
            } else {
                true
            }
        });
    }
    pub(crate) fn stage(
        &self,
        authority: &Capture,
        intent: &Intent,
        peer: u64,
        admission: Admission,
        decode: impl FnOnce() -> StoreResult<Box<ResidentKeys>>,
        deadline: Instant,
    ) -> StoreResult<u64> {
        // The guard drains local decapsulation/plaintext work before finish_seal
        // can complete. No guard is held during any peer/network wait.
        let (current, _resident_guard) = self.inspect(authority, intent, peer, deadline)?;
        if current != admission {
            return Err("storage preparation custody changed");
        }
        let candidate = decode()?;
        let digest = intent.digest()?;
        if candidate.cipher() != intent.cipher
            || hex(candidate.database_id()) != intent.database_id
            || candidate.active_id() != intent.proposed_storage_key_version
            || hex(&candidate.commitment()?) != intent.proposed_keyring_commitment
        {
            return Err("storage preparation keyring mismatch");
        }
        self.cleanup();
        self.with_predecessor_view(authority, intent, peer, deadline, || {
            let now = crate::identity::now();
            let seconds = intent
                .expires_at
                .saturating_sub(now)
                .min(MAX_PENDING_SECONDS);
            if seconds == 0 {
                return Err("storage preparation expired");
            }
            let mut pending = pending(&self.pending);
            check_deadline(deadline)?;
            if pending.faulted {
                return Err("storage preparation state requires recovery");
            }
            if self.phase.load(Ordering::Acquire) != OPEN || self.stamp() != admission.custody {
                return Err("storage preparation custody changed");
            }
            if let Some(existing) = pending.pending.as_ref() {
                if existing.digest == digest
                    && existing.custody == admission.custody
                    && existing.keys.same_keys(&candidate)
                {
                    // An exact retry observes, but never extends, the original lease.
                    return Ok(existing.expires_at);
                }
                return Err("another storage preparation is pending");
            }
            if pending.seen.contains_key(&digest) || pending.seen.len() >= MAX_SEEN {
                return Err("storage preparation retired or replay capacity exhausted");
            }
            let expires_at = now + seconds;
            pending.seen.insert(
                digest.clone(),
                Seen {
                    custody: admission.custody,
                    intent_expires_at: intent.expires_at,
                    retired: false,
                },
            );
            pending.pending = Some(Pending {
                intent: intent.clone(),
                digest,
                keys: candidate,
                custody: admission.custody,
                deadline: Instant::now() + Duration::from_secs(seconds),
                expires_at,
            });
            Ok(expires_at)
        })
    }
}

/// Caller holds the resident write lock and a verified application read view.
/// Historical commitment, rather than current leader/session lifetime, governs adoption.
pub(super) fn adopt(
    store: &Store,
    authority: &Capture,
    db: &Connection,
    policy: &Policy,
    old: &ResidentKeys,
) -> Option<Box<ResidentKeys>> {
    authority.require_local(store.integrity.node_id()).ok()?;
    authority.require_application(db).ok()?;
    let receipt: Receipt = serde_json::from_str(policy.receipt.as_deref()?).ok()?;
    receipt.validate().ok()?;
    let intent = &receipt.intent;
    let node = store.cluster()?;
    let stamp = store.custody_stamp();
    if !store.is_available()
        || !node.custody_open()
        || node.status().faulted
        || intent.distribution != Distribution::Availability
        || !intent.target_nodes.contains(&store.integrity.node_id())
        || intent.scope != store.integrity.scope()
        || intent.cluster_manifest_sha384.as_deref() != Some(node.manifest())
        || intent.current_generation != store.hierarchy_generation()
        || intent.current_storage_key_version != old.active_id()
        || intent.current_keyring_commitment != hex(&old.commitment().ok()?)
        || intent.database_id != hex(old.database_id())
        || intent.cipher != old.cipher()
    {
        return None;
    }
    // Current eligibility is separate from the old intent's authority. The
    // signed pinned application and retained receipt establish historical commit.
    let retained = super::maintenance::committed_with_authority(db, authority, intent).ok()??;
    if serde_json::to_vec(&retained).ok()? != serde_json::to_vec(&receipt).ok()? {
        return None;
    }
    let prepared = {
        let mut state = pending(&store.standby_pending);
        if state.faulted {
            return None;
        }
        let p = state.pending.as_ref()?;
        if p.digest != receipt.intent_sha384
            || p.intent.digest().ok()? != receipt.intent_sha384
            || p.custody != stamp
            || Instant::now() >= p.deadline
            || crate::identity::now() >= p.expires_at
        {
            return None;
        }
        state.pending.take()?
    };
    if !policy.verifies_resident(&prepared.keys)
        || verify_record_inventory(db, &prepared.keys).is_err()
    {
        return None;
    }
    let mut query = db.prepare("SELECT tenant,id,metadata,storage_key_id,nonce,encrypted,public_key_hash FROM keys ORDER BY tenant,id").ok()?;
    let rows = query
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                (
                    r.get::<_, String>(2)?,
                    r.get::<_, u32>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                ),
            ))
        })
        .ok()?;
    for row in rows {
        let (tenant, id, record) = row.ok()?;
        open_record(&prepared.keys, &tenant, &id, record).ok()?;
    }
    if !store.is_available()
        || store.custody_stamp() != stamp
        || !node.custody_open()
        || node.status().faulted
        || Instant::now() >= prepared.deadline
        || crate::identity::now() >= prepared.expires_at
        || authority.require_application(db).is_err()
    {
        return None;
    }
    Some(prepared.keys)
}

#[cfg(test)]
impl Store {
    /// A separately verified pinned model, never a service owner or live install.
    pub(crate) fn test_historical_commit_model(
        &self,
        db: &Connection,
        authority: &Capture,
        intent: &Intent,
    ) -> StoreResult<Option<Receipt>> {
        super::maintenance::committed_with_authority(db, authority, intent)
    }
    pub(crate) fn test_adopt_committed_model(
        &self,
        db: &Connection,
        authority: &Capture,
    ) -> Option<u32> {
        let resident = self.resident.write().ok()?;
        let policy = Policy::read(db).ok()??;
        adopt(self, authority, db, &policy, resident.as_deref()?).map(|keys| keys.active_id())
    }

    pub(crate) fn pending_key_preparation(&self) -> Option<(String, u64)> {
        pending(&self.standby_pending)
            .pending
            .as_ref()
            .map(|p| (p.digest.clone(), p.expires_at))
    }
    pub(crate) fn expire_key_preparation_for_test(&self) {
        if let Some(value) = pending(&self.standby_pending).pending.as_mut() {
            value.deadline = Instant::now() - Duration::from_secs(1);
        }
    }
    pub(crate) fn poison_key_preparation_for_test(&self) {
        let slot = self.standby_pending.clone();
        assert!(std::thread::spawn(move || {
            let _guard = slot.lock().unwrap();
            panic!("test storage preparation lock fault");
        })
        .join()
        .is_err());
    }
}
