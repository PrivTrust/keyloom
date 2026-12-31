use crate::{
    envelope::{self, StorageCipher},
    hierarchy::{Policy, ResidentKeys},
    key_lifecycle::{Operation, Receipt},
    profile::{Profile, Registry},
};
use fs2::FileExt;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::OpenOptionsExt;
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering},
        Mutex, RwLock,
    },
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
pub(crate) mod backup;
mod cluster_unlock;
mod maintenance;
pub(crate) use cluster_unlock::SealState;
pub mod membership;
pub(crate) mod standby;
pub(crate) use maintenance::{AuthorizedTransfer, PreparedMaintenance};

type IdentityDenial = (String, String, u64);
type IdentityView = (String, u64, u64, Vec<IdentityDenial>);
type StoredRecordRow = (String, u32, Vec<u8>, Vec<u8>, Vec<u8>);
type StorageProbeRow = (Vec<u8>, Vec<u8>, String, u32, Vec<u8>, Vec<u8>, Vec<u8>);

fn read_audit_cursor(db: &Connection) -> StoreResult<Option<crate::audit_delivery::Cursor>> {
    crate::audit_outbox::cursor(db)
}

pub type StoreResult<T> = Result<T, &'static str>;
/// Process-local custody observation, never a peer authorization by itself.
/// A fresh owner cannot reuse an earlier owner's counter value as its identity.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CustodyStamp {
    instance: [u8; 32],
    epoch: u64,
}
type RoleCertificate = crate::cluster::authority::enrollment::application::installation::recovery::activation::snapshot::publication::service::Certificate;

enum ClusterOpening<'a> {
    Ordinary(&'a crate::cluster::Config),
    Admitted {
        config: &'a crate::cluster::Config,
        certificate: &'a RoleCertificate,
        policy: &'a str,
        exclusive: Option<std::fs::File>,
    },
}
impl ClusterOpening<'_> {
    fn config(&self) -> &crate::cluster::Config {
        match self {
            Self::Ordinary(config) | Self::Admitted { config, .. } => config,
        }
    }
}

pub struct Store {
    pub(crate) customer_metrics: crate::telemetry::CustomerMetrics,
    pub(crate) logical_metrics: std::sync::Arc<crate::telemetry::LogicalMetrics>,
    standby_pending: std::sync::Arc<Mutex<standby::Preparations>>,
    custody_instance: [u8; 32],
    denials: std::sync::Arc<crate::denial_audit::Collector>,
    local_audit: std::sync::OnceLock<crate::local_audit::Recorder>,
    pending_fault_audit: AtomicU8,
    cluster_control: Mutex<Option<SealState>>,
    cluster_accepted_epoch: AtomicU64,
    cluster_blocked_epoch: AtomicU64,
    cluster_fresh: Mutex<Option<std::time::Instant>>,
    db: std::sync::Arc<Mutex<crate::cluster::database::Database>>,
    cipher: StorageCipher,
    integrity: std::sync::Arc<crate::integrity::Identity>,
    hierarchy_generation: std::sync::Arc<AtomicU64>,
    storage_key_version: std::sync::Arc<AtomicU32>,
    receipt: Mutex<Option<Receipt>>,
    resident: std::sync::Arc<RwLock<Option<Box<ResidentKeys>>>>,
    phase: std::sync::Arc<AtomicU8>,
    initialized: AtomicBool,
    epoch: std::sync::Arc<AtomicU64>,
    cluster: RwLock<Option<std::sync::Arc<crate::cluster::Node>>>,
    attachment: Mutex<()>,
    application_root: crate::admission::ApplicationRoot,
    cluster_required: bool,
    opening_verification: Option<std::sync::Arc<crate::cluster::authority::runtime::Cached>>,
    _exclusive: std::fs::File,
    database_path: std::path::PathBuf,
}
impl Drop for Store {
    fn drop(&mut self) {
        // Shared worker state must not outlive the custody owner's admission or
        // retain its resident secrets after that owner closes.
        self.phase.store(SHUTDOWN, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::AcqRel);
        standby::clear(&self.standby_pending);
        if let Some(node) = self
            .cluster
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            node.set_key_version(0);
        }
        let mut keys = self.resident.write().unwrap_or_else(|p| p.into_inner());
        wipe_resident(&mut keys);
    }
}
struct StoreDbGuard<'a> {
    verification: Option<std::sync::Arc<crate::cluster::authority::runtime::Cached>>,
    db: std::sync::MutexGuard<'a, crate::cluster::database::Database>,
}
impl StoreDbGuard<'_> {
    fn event_verifier<'v>(
        &'v self,
        standalone: &'v crate::integrity::Trust,
    ) -> &'v crate::integrity::Trust {
        self.verification
            .as_ref()
            .map(|view| &view.trust)
            .unwrap_or(standalone)
    }
}
impl std::ops::Deref for StoreDbGuard<'_> {
    type Target = crate::cluster::database::Database;
    fn deref(&self) -> &Self::Target {
        &self.db
    }
}
impl std::ops::DerefMut for StoreDbGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.db
    }
}
impl Drop for StoreDbGuard<'_> {
    fn drop(&mut self) {
        self.db.end_read();
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub id: String,
    pub tenant: String,
    pub profile: Profile,
    pub public_key: Vec<u8>,
    pub created_at: u64,
    pub replaces: Option<String>,
}
pub struct Record {
    pub metadata: KeyMetadata,
    pub secret: Zeroizing<Vec<u8>>,
    pub disabled: bool,
}
const RECORD_FORMAT: &str = "protected-record-v2";
fn index_tag(
    keys: &ResidentKeys,
    key_id: u32,
    domain: &[u8],
    parts: &[&[u8]],
) -> StoreResult<Vec<u8>> {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha384>::new_from_slice(keys.index_key(key_id)?)
        .map_err(|_| "index key unavailable")?;
    mac.update(&keys.record_aad(key_id, domain));
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().to_vec())
}
fn tenant_locator(keys: &ResidentKeys, key_id: u32, tenant: &str) -> StoreResult<Vec<u8>> {
    index_tag(
        keys,
        key_id,
        b"keyloom:protected-record:v2:tenant-index\0",
        &[tenant.as_bytes()],
    )
}
fn key_locator(keys: &ResidentKeys, key_id: u32, tenant: &str, id: &str) -> StoreResult<Vec<u8>> {
    index_tag(
        keys,
        key_id,
        b"keyloom:protected-record:v2:key-index\0",
        &[tenant.as_bytes(), id.as_bytes()],
    )
}
fn public_fingerprint(keys: &ResidentKeys, key_id: u32, public_key: &[u8]) -> StoreResult<Vec<u8>> {
    index_tag(
        keys,
        key_id,
        b"keyloom:protected-record:v2:public-index\0",
        &[public_key],
    )
}
fn record_inventory(db: &Connection, keys: &ResidentKeys) -> StoreResult<hmac::Hmac<sha2::Sha384>> {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha384>::new_from_slice(keys.inventory_key(keys.active_id())?)
        .map_err(|_| "inventory key unavailable")?;
    mac.update(&keys.record_aad(keys.active_id(), b"keyloom:record-inventory:v2\0"));
    let mut query = db.prepare("SELECT tenant,id,metadata,storage_key_id,nonce,encrypted,public_key_hash FROM keys ORDER BY tenant,id")
        .map_err(|_| "record inventory unavailable")?;
    let rows = query
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, u32>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, Vec<u8>>(6)?,
            ))
        })
        .map_err(|_| "record inventory unavailable")?;
    for row in rows {
        let (tenant, id, format, key_id, nonce, encrypted, fingerprint) =
            row.map_err(|_| "record inventory unavailable")?;
        if key_id != keys.active_id()
            || tenant.len() != 48
            || id.len() != 48
            || format != RECORD_FORMAT
        {
            return Err("invalid record routing state");
        }
        for value in [
            tenant.as_slice(),
            id.as_slice(),
            format.as_bytes(),
            &key_id.to_be_bytes(),
            nonce.as_slice(),
            encrypted.as_slice(),
            fingerprint.as_slice(),
        ] {
            mac.update(&(value.len() as u64).to_be_bytes());
            mac.update(value);
        }
    }
    Ok(mac)
}
fn verify_record_inventory(db: &Connection, keys: &ResidentKeys) -> StoreResult<()> {
    use hmac::Mac;
    let (version, tag): (u32, Vec<u8>) = db
        .query_row(
            "SELECT storage_key_id,tag FROM record_inventory WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| "record inventory missing; fresh development database required")?;
    if version != keys.active_id() {
        return Err("record inventory key mismatch");
    }
    record_inventory(db, keys)?
        .verify_slice(&tag)
        .map_err(|_| "record inventory authentication failed")
}
fn persist_record_inventory(
    tx: &crate::cluster::database::Transaction<'_>,
    keys: &ResidentKeys,
) -> StoreResult<()> {
    use hmac::Mac;
    let tag = record_inventory(tx, keys)?.finalize().into_bytes().to_vec();
    tx.execute("INSERT INTO record_inventory(singleton,storage_key_id,tag) VALUES(1,?1,?2) ON CONFLICT(singleton) DO UPDATE SET storage_key_id=excluded.storage_key_id,tag=excluded.tag",params![keys.active_id(),tag])
        .map_err(|_| "record inventory persistence failed")?;
    Ok(())
}
#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct ProtectedRecord {
    #[zeroize(skip)]
    metadata: KeyMetadata,
    secret: Vec<u8>,
    disabled: u8,
}
fn record_context(tenant: &[u8], id: &[u8]) -> StoreResult<Vec<u8>> {
    serde_json::to_vec(&(RECORD_FORMAT, tenant, id)).map_err(|_| "record context encoding failed")
}
fn seal_record(
    keys: &ResidentKeys,
    metadata: &KeyMetadata,
    secret: &[u8],
    disabled: bool,
) -> StoreResult<([u8; 12], Vec<u8>)> {
    #[derive(Serialize)]
    struct Payload<'a> {
        metadata: &'a KeyMetadata,
        secret: &'a [u8],
        disabled: u8,
    }
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&Payload {
            metadata,
            secret,
            disabled: u8::from(disabled),
        })
        .map_err(|_| "record encoding failed")?,
    );
    let tenant = tenant_locator(keys, keys.active_id(), &metadata.tenant)?;
    let id = key_locator(keys, keys.active_id(), &metadata.tenant, &metadata.id)?;
    envelope::seal_with_cipher(
        keys.cipher(),
        keys.encryption_key(keys.active_id())?,
        &plaintext,
        &keys.record_aad(keys.active_id(), &record_context(&tenant, &id)?),
    )
}
fn open_record(
    keys: &ResidentKeys,
    tenant: &[u8],
    id: &[u8],
    row: StoredRecordRow,
) -> StoreResult<Record> {
    use subtle::ConstantTimeEq;
    let (format, key_id, nonce, encrypted, fingerprint) = row;
    if format != RECORD_FORMAT || key_id != keys.active_id() || tenant.len() != 48 || id.len() != 48
    {
        return Err("unsupported record routing/format; fresh development database required");
    }
    let plaintext = envelope::open_with_cipher(
        keys.cipher(),
        keys.encryption_key(key_id)?,
        &nonce,
        &encrypted,
        &keys.record_aad(key_id, &record_context(tenant, id)?),
    )?;
    let mut record: ProtectedRecord =
        serde_json::from_slice(&plaintext).map_err(|_| "invalid stored record")?;
    let expected_tenant = tenant_locator(keys, key_id, &record.metadata.tenant)?;
    let expected_id = key_locator(keys, key_id, &record.metadata.tenant, &record.metadata.id)?;
    if !bool::from(expected_tenant.as_slice().ct_eq(tenant))
        || !bool::from(expected_id.as_slice().ct_eq(id))
    {
        return Err("record identity mismatch");
    }
    let expected_public = public_fingerprint(keys, key_id, &record.metadata.public_key)?;
    if !bool::from(expected_public.as_slice().ct_eq(&fingerprint)) {
        return Err("record index mismatch");
    }
    let disabled = match record.disabled {
        0 => false,
        1 => true,
        _ => return Err("invalid encrypted lifecycle state"),
    };
    Ok(Record {
        metadata: record.metadata.clone(),
        secret: Zeroizing::new(std::mem::take(&mut record.secret)),
        disabled,
    })
}
impl Store {
    /// Test harness only: reject matching writes before their transaction commits.
    /// This never modifies the trusted schema and is unavailable in normal builds.
    #[cfg(feature = "test-faults")]
    pub fn inject_test_failure(
        &self,
        table: &str,
        operation: Option<&str>,
        state: Option<&str>,
    ) -> StoreResult<()> {
        self.lock_db()?
            .faults
            .set(table, operation, state)
            .map_err(|_| "invalid test failure point")
    }
    #[cfg(feature = "test-faults")]
    pub fn clear_test_failure(&self) -> StoreResult<()> {
        self.lock_db()?.faults = Default::default();
        Ok(())
    }
    #[cfg(feature = "test-faults")]
    pub fn initialize_for_test(&self, unseal: Zeroizing<[u8; 32]>) -> StoreResult<()> {
        self.prepare_unseal(Box::new(unseal), true)?;
        self.activate()
    }
    /// Trusted standalone fixture mutation, unavailable in ordinary builds.
    /// Existing state is verified first; this cannot adopt tampered input.
    #[cfg(feature = "test-faults")]
    pub fn apply_test_state(&self, sql: &str) -> StoreResult<()> {
        if self.cluster().is_some() {
            return Err("test fixture mutation requires standalone mode");
        }
        let mut db = self.lock_db()?;
        let tx = db
            .transaction()
            .map_err(|_| "test transaction unavailable")?;
        tx.execute_batch(sql)
            .map_err(|_| "test fixture mutation failed")?;
        tx.commit().map_err(|_| "test fixture commit failed")
    }
    fn lock_db(&self) -> StoreResult<StoreDbGuard<'_>> {
        let db = self.db.lock().map_err(|_| "storage unavailable")?;
        let verification = db.begin_read()?;
        let guard = StoreDbGuard { db, verification };
        crate::audit::pin_policy(&guard, &self.integrity, self.cipher, false)?;
        Ok(guard)
    }

    pub(crate) fn identity_denials(&self) -> StoreResult<(u64, Vec<IdentityDenial>)> {
        let db = self.lock_db()?;
        let mut statement = db
            .prepare("SELECT kind,subject,until FROM identity_denials LIMIT 10001")
            .map_err(|_| "identity state unavailable")?;
        let rows = statement
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64))
            })
            .map_err(|_| "identity state unavailable")?;
        let values = rows
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "identity state unavailable")?;
        if values.len() > 10000 {
            return Err("identity denial quota exceeded");
        }
        Ok((crate::authorization_state::generation(&db)?, values))
    }
    pub(crate) fn identity_denial(
        &self,
        kind: &str,
        subject: &str,
        until: u64,
        remove: bool,
        actor: &str,
        id: &str,
    ) -> StoreResult<()> {
        let mut db = self.lock_db()?;
        let tx = db.transaction().map_err(|_| "identity state unavailable")?;
        tx.execute(
            "DELETE FROM identity_denials WHERE kind='token' AND until<=?1",
            [crate::identity::now() as i64],
        )
        .map_err(|_| "identity state unavailable")?;
        let count: i64 = tx
            .query_row("SELECT count(*) FROM identity_denials", [], |r| r.get(0))
            .map_err(|_| "identity state unavailable")?;
        if !remove && count >= 10000 {
            return Err("identity denial quota exceeded");
        }
        if remove {tx.execute("DELETE FROM identity_denials WHERE kind=?1 AND subject=?2",params![kind,subject])} else {tx.execute("INSERT INTO identity_denials VALUES(?1,?2,?3) ON CONFLICT(kind,subject) DO UPDATE SET until=excluded.until",params![kind,subject,until as i64])}.map_err(|_|"identity state unavailable")?;
        let authorization_generation = crate::authorization_state::advance(&tx)?;
        tx.append_encrypted_audit(self.integrity.audit_recipient(), self.cipher, &serde_json::json!({"timestamp":crate::identity::now(),"plane":"operator","operation":"identity_policy","actor":actor,"identity":id,"state":if remove{"enabled"}else{"revoked"},"kind":kind,"authorization_generation":authorization_generation})).map_err(|_|"audit persistence failed")?;
        tx.commit().map_err(|_| "identity change commit failed")?;
        Ok(())
    }
    fn unseal_fingerprint(key: &[u8; 32]) -> Vec<u8> {
        use sha2::{Digest, Sha384};
        let mut hash = Sha384::new();
        hash.update(b"keyloom:unseal-usage:v5\0");
        hash.update(key);
        hash.finalize().to_vec()
    }
    /// Preserve usage across failed bootstrap/rekey attempts and disallow reuse
    /// of retired unseal keys. Only fingerprints and counters are persisted.
    fn reserve_unseal(
        db: &mut crate::cluster::database::Database,
        key: &[u8; 32],
        generation: Option<u64>,
    ) -> StoreResult<i64> {
        let fingerprint = Self::unseal_fingerprint(key);
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        if let Some(generation) = generation {
            let used:i64=tx.query_row("SELECT unseal_encryptions FROM storage_policy WHERE singleton=1 AND generation=?1",[generation as i64],|r|r.get(0)).map_err(|_|"key hierarchy generation changed")?;
            if used >= envelope::MAX_ENCRYPTIONS {
                return Err("unseal key usage limit reached; rekey required");
            }
            let recorded: i64 = tx
                .query_row(
                    "SELECT encryptions FROM unseal_key_usage WHERE fingerprint=?1 AND retired=0",
                    [&fingerprint],
                    |r| r.get(0),
                )
                .map_err(|_| "unseal usage accounting inconsistent")?;
            if used != recorded {
                return Err("unseal usage accounting inconsistent");
            }
        }
        let changed=tx.execute("INSERT INTO unseal_key_usage(fingerprint,encryptions,retired) VALUES(?1,1,0) ON CONFLICT(fingerprint) DO UPDATE SET encryptions=encryptions+1 WHERE retired=0 AND encryptions<?2",params![fingerprint,envelope::MAX_ENCRYPTIONS]).map_err(|_|"unseal usage accounting failed")?;
        if changed != 1 {
            return Err("unseal key retired or usage limit reached");
        }
        let used: i64 = tx
            .query_row(
                "SELECT encryptions FROM unseal_key_usage WHERE fingerprint=?1",
                [fingerprint],
                |r| r.get(0),
            )
            .map_err(|_| "unseal usage accounting failed")?;
        if let Some(generation) = generation {
            let changed=tx.execute("UPDATE storage_policy SET unseal_encryptions=?1 WHERE singleton=1 AND generation=?2",params![used,generation as i64]).map_err(|_|"unseal usage accounting failed")?;
            if changed != 1 {
                return Err("key hierarchy generation changed");
            }
        }
        tx.commit().map_err(|_| "unseal usage accounting failed")?;
        Ok(used)
    }
    pub fn hierarchy_generation(&self) -> u64 {
        self.hierarchy_generation.load(Ordering::Acquire)
    }
    pub fn storage_key_version(&self) -> u32 {
        self.storage_key_version.load(Ordering::Acquire)
    }
    pub fn last_key_operation(&self) -> Option<Receipt> {
        self.receipt
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub(crate) fn integrity_scope(&self) -> &str {
        self.integrity.scope()
    }
    pub(crate) fn verify_current_unseal(&self, unseal: &[u8; 32]) -> StoreResult<()> {
        let resident = self.resident.read().map_err(|_| "key state unavailable")?;
        let resident = resident.as_ref().ok_or("sealed")?;
        let db = self.lock_db()?;
        crate::schema::verify(&db)?;
        let policy = Policy::read(&db)?.ok_or("missing storage hierarchy")?;
        if !resident.same_keys(&policy.unlock(unseal, self.cipher)?) {
            return Err("resident key hierarchy mismatch");
        }
        Ok(())
    }
    /// The caller holds exclusive lifecycle admission. Completion audit and
    /// ciphertext changes commit atomically. No fallible work follows commit.
    #[cfg(test)]
    pub(crate) fn maintain_keys(
        &self,
        operation: Operation,
        current: &[u8; 32],
        replacement: Option<&[u8; 32]>,
        session_id: &str,
        actor: &str,
    ) -> StoreResult<Receipt> {
        let mut prepared = self.prepare_maintenance(
            operation,
            session_id,
            "0".repeat(96),
            std::time::Duration::from_secs(600),
        )?;
        self.commit_maintenance(&mut prepared, current, replacement, actor, || true)
    }
    pub(crate) fn commit_maintenance(
        &self,
        prepared: &mut PreparedMaintenance,
        current: &[u8; 32],
        replacement: Option<&[u8; 32]>,
        actor: &str,
        revalidate: impl Fn() -> bool,
    ) -> StoreResult<Receipt> {
        use subtle::ConstantTimeEq;
        if !self.is_available() || !revalidate() {
            return Err("sealed");
        }
        let mut resident = self.resident.write().map_err(|_| "key state unavailable")?;
        let current_keys = resident.as_ref().ok_or("sealed")?;
        let mut db = self.lock_db()?;
        let mut policy = Policy::read(&db)?.ok_or("missing storage hierarchy")?;
        prepared.require_application(&db)?;
        prepared.require_current(self, &policy, current_keys)?;
        prepared.require_prepared()?;
        let operation = prepared.intent.operation;
        if !current_keys.same_keys(&policy.unlock(current, self.cipher)?) {
            return Err("resident key hierarchy mismatch");
        }
        let previous_generation = policy.generation;
        let generation = previous_generation
            .checked_add(1)
            .filter(|v| *v <= i64::MAX as u64)
            .ok_or("hierarchy generation exhausted")?;
        let unseal = match operation {
            Operation::Rekey => {
                let next = replacement.ok_or("replacement quorum required")?;
                if bool::from(current.ct_eq(next)) {
                    return Err("rekey requires a new unseal key");
                }
                policy.unseal_encryptions = Self::reserve_unseal(&mut db, next, None)?;
                next
            }
            Operation::RotateStorage => {
                if replacement.is_some() {
                    return Err("rotation does not accept replacement shares");
                }
                // This key survives a rolled-back rotation, so reserve its AEAD
                // use durably before creating a new encrypted root envelope.
                policy.unseal_encryptions =
                    Self::reserve_unseal(&mut db, current, Some(previous_generation))?;
                current
            }
        };
        let replacement_keys = prepared.take_replacement();
        let keys = replacement_keys.as_ref().unwrap_or(current_keys);
        let mut count = if operation == Operation::RotateStorage {
            1
        } else {
            policy.encryptions
        };
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        prepared.require_application(&tx)?;
        verify_record_inventory(&tx, current_keys)?;
        if operation == Operation::RotateStorage {
            let mut cursor: Option<i64> = None;
            loop {
                let row:Option<(i64,StorageProbeRow)>=if let Some(previous)=cursor {
                    tx.query_row("SELECT rowid,tenant,id,metadata,storage_key_id,nonce,encrypted,public_key_hash FROM keys WHERE rowid>?1 ORDER BY rowid LIMIT 1",[previous],|r|Ok((r.get(0)?,(r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?)))).optional()
                } else {
                    tx.query_row("SELECT rowid,tenant,id,metadata,storage_key_id,nonce,encrypted,public_key_hash FROM keys ORDER BY rowid LIMIT 1",[],|r|Ok((r.get(0)?,(r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?)))).optional()
                }.map_err(|_| "storage unavailable")?;
                let Some((rowid, (tenant, id, format, key_id, nonce, encrypted, fingerprint))) =
                    row
                else {
                    break;
                };
                let record = open_record(
                    current_keys,
                    &tenant,
                    &id,
                    (format, key_id, nonce, encrypted, fingerprint),
                )?;
                if count >= envelope::MAX_ENCRYPTIONS {
                    return Err("storage key usage limit reached");
                }
                count += 1;
                let (nonce, encrypted) =
                    seal_record(keys, &record.metadata, &record.secret, record.disabled)?;
                let next_tenant = tenant_locator(keys, keys.active_id(), &record.metadata.tenant)?;
                let next_id = key_locator(
                    keys,
                    keys.active_id(),
                    &record.metadata.tenant,
                    &record.metadata.id,
                )?;
                let changed=tx.execute("UPDATE keys SET tenant=?1,id=?2,storage_key_id=?3,nonce=?4,encrypted=?5,public_key_hash=?6 WHERE tenant=?7 AND id=?8 AND storage_key_id=?9",
                    params![next_tenant,next_id,keys.active_id(),nonce.as_slice(),encrypted,public_fingerprint(keys,keys.active_id(),&record.metadata.public_key)?,tenant,id,key_id]).map_err(|_| "record rotation failed")?;
                if changed != 1 {
                    return Err("record rotation lost its source row");
                }
                cursor = Some(rowid);
            }
        }
        persist_record_inventory(&tx, keys)?;
        policy.rewrap(unseal, keys, count)?;
        // Check the check-record nonce against every newly encrypted record.
        if operation == Operation::RotateStorage {
            policy.reject_check_nonce_collision(&tx)?;
        }
        policy.generation = generation;
        let receipt = Receipt {
            version: 2,
            session_id: prepared.intent.session_id.clone(),
            operation,
            generation,
            storage_key_version: keys.active_id(),
            intent_sha384: prepared.intent_sha384.clone(),
            intent: prepared.intent.clone(),
        };
        receipt.validate()?;
        policy.receipt =
            Some(serde_json::to_string(&receipt).map_err(|_| "receipt encoding failed")?);
        if !prepared.live(self) || !revalidate() {
            return Err("key-maintenance authorization expired before commit");
        }
        prepared.require_prepared()?;
        policy.replace(&tx, previous_generation)?;
        maintenance::persist_receipt(&tx, &receipt)?;
        if operation == Operation::Rekey {
            let retired = tx
                .execute(
                    "UPDATE unseal_key_usage SET retired=1 WHERE fingerprint=?1 AND retired=0",
                    [Self::unseal_fingerprint(current)],
                )
                .map_err(|_| "unseal retirement failed")?;
            if retired != 1 {
                return Err("unseal retirement state inconsistent");
            }
        }
        tx.append_encrypted_audit(self.integrity.audit_recipient(), self.cipher, &serde_json::json!({"timestamp":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),"plane":"operator","caller":actor,"operation":"key_maintenance","state":"committed","receipt":receipt.audit_metadata()})).map_err(|_|"audit persistence failed")?;
        let new_resident = replacement_keys;
        let cached_receipt = receipt.clone();
        if !prepared.live(self) || !revalidate() {
            return Err("key-maintenance authorization expired before commit");
        }
        prepared.require_prepared()?;
        if tx.commit().is_err() {
            // An I/O failure can leave the commit outcome uncertain. Never
            // keep serving with a possibly stale resident keyring.
            self.begin_fault_with(crate::lifecycle_audit::Lifecycle::UncertainCommitSeal);
            wipe_resident(&mut resident);
            drop(new_resident);
            drop(db);
            drop(resident);
            self.record_pending_fault();
            return Err("key hierarchy commit uncertain; restart and verify receipt");
        }
        if let Some(keys) = new_resident {
            *resident = Some(keys);
        }
        self.hierarchy_generation
            .store(generation, Ordering::Release);
        self.storage_key_version
            .store(receipt.storage_key_version, Ordering::Release);
        *self.receipt.lock().unwrap_or_else(|p| p.into_inner()) = Some(cached_receipt);
        if let Some(node) = self.cluster() {
            node.set_key_version(receipt.storage_key_version);
        }
        self.epoch.fetch_add(1, Ordering::AcqRel);
        standby::clear(&self.standby_pending);
        Ok(receipt)
    }
    /// Read-only verification for offline recovery. Never creates/initializes a
    /// database, changes key records, or installs an unsealed application key.
    pub fn verify_recovery_key(
        path: &Path,
        unseal: &[u8; 32],
        trust: &crate::integrity::Trust,
    ) -> StoreResult<()> {
        if !std::fs::symlink_metadata(path)
            .map_err(|_| "recovery database unavailable")?
            .is_file()
        {
            return Err("recovery database must be a regular file");
        }
        // Canonicalize parent aliases (e.g. macOS /var -> /private/var), but never
        // follow a symlink in the final database component.
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let canonical = parent
            .canonicalize()
            .map_err(|_| "recovery database unavailable")?
            .join(path.file_name().ok_or("invalid recovery database path")?);
        let db = Connection::open_with_flags(
            canonical,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| "recovery database unavailable")?;
        let tx = db
            .unchecked_transaction()
            .map_err(|_| "recovery database unavailable")?;
        crate::state::verify(&tx, trust)?;
        let policy = Policy::read(&tx)?.ok_or("recovery database is not initialized")?;
        // Verify both wrapping layers and the active storage-key check without
        // installing keys or changing even an empty initialized database.
        drop(policy.unlock(unseal, policy.cipher()?)?);
        Ok(())
    }

    /// Explicit-key convenience for offline tools/tests. The server uses sealed(), never this constructor.
    pub fn open(
        path: &Path,
        unseal: Zeroizing<[u8; 32]>,
        registry: &Registry,
        integrity: std::sync::Arc<crate::integrity::Identity>,
    ) -> StoreResult<Self> {
        Self::open_with_cipher(path, unseal, registry, StorageCipher::default(), integrity)
    }
    pub fn open_with_cipher(
        path: &Path,
        unseal: Zeroizing<[u8; 32]>,
        registry: &Registry,
        cipher: StorageCipher,
        integrity: std::sync::Arc<crate::integrity::Identity>,
    ) -> StoreResult<Self> {
        let store = Self::sealed_with_cipher(path, registry, cipher, integrity)?;
        store.prepare_unseal(Box::new(unseal), !store.initialized())?;
        store.activate()?;
        Ok(store)
    }
    /// Open only encrypted state and audit metadata; no key material is read from disk.
    pub fn sealed(
        path: &Path,
        registry: &Registry,
        integrity: std::sync::Arc<crate::integrity::Identity>,
    ) -> StoreResult<Self> {
        Self::sealed_with_cipher(path, registry, StorageCipher::default(), integrity)
    }
    pub fn sealed_with_cipher(
        path: &Path,
        registry: &Registry,
        cipher: StorageCipher,
        integrity: std::sync::Arc<crate::integrity::Identity>,
    ) -> StoreResult<Self> {
        Self::sealed_mode(path, registry, cipher, integrity, false, None)
    }
    /// Open cluster metadata under independently provisioned authority. Until
    /// consensus attaches, this constructor grants reads only and stays sealed.
    pub fn sealed_for_cluster(
        path: &Path,
        registry: &Registry,
        cipher: StorageCipher,
        integrity: std::sync::Arc<crate::integrity::Identity>,
        cluster: &crate::cluster::Config,
    ) -> StoreResult<Self> {
        Self::sealed_mode(
            path,
            registry,
            cipher,
            integrity,
            false,
            Some(ClusterOpening::Ordinary(cluster)),
        )
    }
    /// Only the non-serving role-opening owner may obtain this Store. It must
    /// remain encapsulated until runtime admission and quarantine release agree.
    pub(crate) fn sealed_admitted(
        registry: &Registry,
        cipher: StorageCipher,
        integrity: std::sync::Arc<crate::integrity::Identity>,
        config: &crate::cluster::Config,
        certificate: &RoleCertificate,
        policy: &str,
        exclusive: std::fs::File,
    ) -> StoreResult<Self> {
        Self::sealed_mode(
            certificate.application_path(),
            registry,
            cipher,
            integrity,
            false,
            Some(ClusterOpening::Admitted {
                config,
                certificate,
                policy,
                exclusive: Some(exclusive),
            }),
        )
    }
    #[cfg(feature = "legacy-migration")]
    pub(crate) fn create_new(
        path: &Path,
        unseal: Zeroizing<[u8; 32]>,
        registry: &Registry,
        integrity: std::sync::Arc<crate::integrity::Identity>,
    ) -> StoreResult<Self> {
        let store = Self::sealed_mode(
            path,
            registry,
            StorageCipher::default(),
            integrity,
            true,
            None,
        )?;
        store.prepare_unseal(Box::new(unseal), true)?;
        store.activate()?;
        Ok(store)
    }
    fn sealed_mode(
        path: &Path,
        registry: &Registry,
        cipher: StorageCipher,
        integrity: std::sync::Arc<crate::integrity::Identity>,
        fresh_only: bool,
        mut cluster_opening: Option<ClusterOpening<'_>>,
    ) -> StoreResult<Self> {
        let application_lock = match cluster_opening.as_mut() {
            Some(ClusterOpening::Admitted { exclusive, .. }) => exclusive.take(),
            _ => None,
        };
        let cluster = cluster_opening.as_ref().map(ClusterOpening::config);
        let admitted = match cluster_opening.as_ref() {
            Some(ClusterOpening::Admitted {
                config,
                certificate,
                policy,
                ..
            }) => Some((*config, *certificate, *policy)),
            _ => None,
        };
        let opening = cluster
            .filter(|_| admitted.is_none())
            .map(|config| {
                crate::cluster::authority::runtime::Expected::for_opening(config, &integrity)
            })
            .transpose()?;
        if let Some(config) = cluster.filter(|config| config.authority.is_some()) {
            if std::fs::symlink_metadata(path).is_err() {
                crate::cluster::authority::verify_startup_identity(config, &integrity)?;
            }
        }
        if admitted.is_none() {
            crate::quarantine::reject(path)?;
        }
        registry.validate()?;
        // Allocate before creating or modifying persistent state. Failure to
        // obtain randomness must not produce a reusable custody identity.
        let custody_instance = crate::crypto::random::<32>()?;
        // Resolve directory aliases once, while preserving refusal to follow a
        // symlink at the database itself in independent read-only snapshots.
        let database_path = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(|_| "database directory unavailable")?
            .join(path.file_name().ok_or("invalid database path")?);
        let anchor_path = path.with_extension("sqlite.lock");
        let guard_path = crate::admission::path(path);
        let had_anchor = std::fs::symlink_metadata(&anchor_path).is_ok();
        let had_database = std::fs::symlink_metadata(path).is_ok();
        let had_guard = std::fs::symlink_metadata(&guard_path).is_ok();
        if fresh_only && (had_anchor || had_database || had_guard) {
            return Err("destination must be a new guarded root");
        }
        let exclusive = match application_lock {
            Some(file) => file,
            None => std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .create_new(fresh_only)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&anchor_path)
                .map_err(|_| "cannot open database lock")?,
        };
        exclusive
            .try_lock_exclusive()
            .map_err(|_| "database already in use")?;
        if let Some((_, certificate, _)) = admitted {
            certificate.require_application_owner(&exclusive)?;
        }
        // This small anchor is outside the mutable SQLite schema. Retaining it
        // prevents a missing/truncated store from becoming implicit genesis.
        // It is not a monotonic checkpoint or protection against host takeover.
        let anchor_metadata = exclusive
            .metadata()
            .map_err(|_| "store anchor unavailable")?;
        use std::{
            io::{Read, Write},
            os::unix::fs::{MetadataExt, PermissionsExt},
        };
        if !anchor_metadata.is_file()
            || anchor_metadata.len() > crate::admission::MAX_BYTES
            || anchor_metadata.nlink() != 1
            || anchor_metadata.uid() != rustix::process::geteuid().as_raw()
            || anchor_metadata.permissions().mode() & 0o077 != 0
        {
            return Err("store anchor must be a protected bounded regular file");
        }
        let mut anchor = Vec::new();
        (&exclusive)
            .take(crate::admission::MAX_BYTES + 1)
            .read_to_end(&mut anchor)
            .map_err(|_| "store anchor unavailable")?;
        let fresh_root = anchor.is_empty();
        if admitted.is_some() && fresh_root {
            return Err("role opening requires an existing authenticated root");
        }
        if fresh_root {
            if had_anchor || had_database || had_guard {
                return Err(
                    "existing state is missing its admission anchor; explicit recovery required",
                );
            }
            let binding =
                crate::admission::Binding::new(crate::admission::Kind::Service, &integrity)?;
            let header = crate::admission::ServiceAnchor {
                version: 2,
                admission: binding.clone(),
            };
            let encoded =
                serde_json::to_vec(&header).map_err(|_| "store anchor encoding failed")?;
            let guard = crate::admission::Guard::active(binding, &encoded, &integrity)?;
            crate::admission::create(&guard_path, &guard)?;
            (&exclusive)
                .write_all(&encoded)
                .map_err(|_| "store anchor persistence failed")?;
            exclusive
                .sync_all()
                .map_err(|_| "store anchor persistence failed")?;
            std::fs::File::open(
                database_path
                    .parent()
                    .ok_or("database directory unavailable")?,
            )
            .and_then(|d| d.sync_all())
            .map_err(|_| "store anchor directory sync failed")?;
        } else {
            if let Some((config, certificate, _)) = admitted {
                certificate.require_context_for_store(&integrity, config)?;
            } else {
                crate::admission::service_anchor(&anchor, &integrity)?;
                crate::admission::admit_service(path, &integrity)?;
            }
            let present = std::fs::symlink_metadata(path)
                .map_err(|_| "initialized database missing; explicit recovery required")?;
            if !present.is_file()
                || present.len() == 0
                || present.nlink() != 1
                || present.uid() != rustix::process::geteuid().as_raw()
                || present.permissions().mode() & 0o077 != 0
            {
                return Err(
                    "initialized database custody or size is invalid; explicit recovery required",
                );
            }
        }
        let mut options = std::fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        if fresh_root {
            options.create_new(true);
        }
        let _file = options
            .open(path)
            .map_err(|_| "cannot open database file")?;
        if !fresh_root && (opening.is_some() || admitted.is_some()) {
            // Refuse damaged or unrelated existing state before startup PRAGMAs
            // can checkpoint its WAL or otherwise change the original files.
            let read = Connection::open_with_flags(
                &database_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(|_| "cluster opening snapshot unavailable")?;
            let read = read
                .unchecked_transaction()
                .map_err(|_| "cluster opening snapshot unavailable")?;
            if let Some((config, certificate, policy)) = admitted {
                certificate.opening_cache(&read, &integrity, config, policy)?;
            } else if crate::schema::verify(&read)? {
                opening
                    .as_ref()
                    .ok_or("cluster opening authority unavailable")?
                    .opening_cache(&read, &integrity)?;
            } else {
                if let Some(config) = cluster.filter(|config| config.authority.is_some()) {
                    crate::cluster::authority::verify_startup_identity(config, &integrity)?;
                }
                crate::state::assert_initial_cluster_store(&read, &integrity)?;
            }
            Self::verify_opening_configuration(&read, registry, cipher, &integrity)?;
        }
        let mut db = Connection::open(path).map_err(|_| "storage unavailable")?;
        let fresh = crate::schema::initialize(&db)?;
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        let clustered = crate::schema::verify(&tx)?;
        let opening_cache = if let Some((config, certificate, policy)) = admitted {
            Some(
                certificate
                    .opening_cache(&tx, &integrity, config, policy)?
                    .0,
            )
        } else if clustered {
            opening
                .as_ref()
                .map(|expected| expected.opening_cache(&tx, &integrity))
                .transpose()?
                .map(std::sync::Arc::new)
        } else {
            if let Some(config) = cluster.filter(|config| config.authority.is_some()) {
                crate::cluster::authority::verify_startup_identity(config, &integrity)?;
            }
            None
        };
        let before = if fresh {
            crate::state::genesis(&tx, &integrity)?
        } else if let Some(cache) = &opening_cache {
            cache.verify(&tx)?
        } else {
            crate::state::verify(&tx, integrity.verifier())?
        };
        let stored_policy = Policy::read(&tx)?;
        if stored_policy
            .as_ref()
            .is_some_and(|policy| policy.cipher().ok() != Some(cipher))
        {
            return Err("configured storage cipher does not match initialized database");
        }
        let generation = stored_policy.as_ref().map_or(0, |p| p.generation);
        let storage_key_version = stored_policy.as_ref().map_or(0, |p| p.active_id());
        let receipt = stored_policy
            .as_ref()
            .and_then(|p| p.receipt.as_deref())
            .map(serde_json::from_str::<Receipt>)
            .transpose()
            .map_err(|_| "invalid key-maintenance receipt")?;
        if let Some(receipt) = &receipt {
            receipt.validate()?;
            if receipt.generation != generation
                || receipt.storage_key_version != storage_key_version
            {
                return Err("key-maintenance receipt hierarchy mismatch");
            }
        }
        let initialized: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM storage_policy WHERE singleton=1)",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "invalid storage policy")?;
        let mut changed = crate::audit::pin_policy(&tx, &integrity, cipher, fresh)?;
        for p in &registry.profiles {
            let definition_digest = p.definition_digest()?;
            let previous: Option<String> = tx
                .query_row(
                    "SELECT definition_sha384 FROM profiles WHERE id=?1 AND revision=?2",
                    params![p.id, p.revision],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| "storage unavailable")?;
            if clustered && previous.is_none() {
                return Err("cluster profile changes require a coordinated configuration update");
            }
            if previous.as_ref().is_some_and(|s| s != &definition_digest) {
                return Err("profile revision is immutable; create a new revision");
            }
            changed |= tx
                .execute(
                    "INSERT OR IGNORE INTO profiles(id,revision,definition_sha384) VALUES (?1,?2,?3)",
                    params![p.id, p.revision, definition_digest],
                )
                .map_err(|_| "storage unavailable")?
                > 0;
        }
        // Historical definitions must stay available, even after changing the active revision.
        let count: i64 = tx
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
            .map_err(|_| "storage unavailable")?;
        if count != registry.profiles.len() as i64 {
            return Err("historical profile revisions must be retained in configuration");
        }
        if changed {
            if clustered {
                return Err("cluster startup cannot change protected application state");
            }
            crate::state::advance(&tx, &integrity, &before)?;
        }
        tx.commit().map_err(|_| "storage unavailable")?;
        let application_root = crate::admission::ApplicationRoot::capture(
            &database_path,
            &_file,
            if let Some((_, certificate, _)) = admitted {
                certificate.require_application_owner(&exclusive)?;
                certificate.binding().clone()
            } else {
                crate::admission::admit_service(&database_path, &integrity)?
            },
        )?;
        let cluster_required = cluster.is_some() || clustered;
        let database = if cluster_required {
            crate::cluster::database::Database::pending_cluster(
                db,
                integrity.clone(),
                opening_cache.clone(),
                application_root.clone(),
            )
        } else {
            crate::cluster::database::Database::opened(
                db,
                integrity.clone(),
                application_root.clone(),
            )
        };
        let logical_metrics = database.observations.clone();
        Ok(Self {
            customer_metrics: Default::default(),
            logical_metrics,
            standby_pending: std::sync::Arc::new(Mutex::new(standby::Preparations::default())),
            custody_instance,
            denials: std::sync::Arc::new(Default::default()),
            local_audit: std::sync::OnceLock::new(),
            pending_fault_audit: AtomicU8::new(0),
            cluster_control: Mutex::new(None),
            cluster_accepted_epoch: AtomicU64::new(0),
            cluster_blocked_epoch: AtomicU64::new(0),
            cluster_fresh: Mutex::new(None),
            db: std::sync::Arc::new(Mutex::new(database)),
            cipher,
            integrity,
            hierarchy_generation: std::sync::Arc::new(AtomicU64::new(generation)),
            storage_key_version: std::sync::Arc::new(AtomicU32::new(storage_key_version)),
            receipt: Mutex::new(receipt),
            resident: std::sync::Arc::new(RwLock::new(None)),
            phase: std::sync::Arc::new(AtomicU8::new(SEALED)),
            initialized: AtomicBool::new(initialized),
            epoch: std::sync::Arc::new(AtomicU64::new(0)),
            cluster: RwLock::new(None),
            attachment: Mutex::new(()),
            application_root,
            cluster_required,
            opening_verification: opening_cache,
            _exclusive: exclusive,
            database_path,
        })
    }
    pub(crate) fn verify_opening_configuration(
        db: &Connection,
        registry: &Registry,
        cipher: StorageCipher,
        identity: &crate::integrity::Identity,
    ) -> StoreResult<()> {
        crate::audit::pin_policy(db, identity, cipher, false)?;
        if Policy::read(db)?
            .as_ref()
            .is_some_and(|policy| policy.cipher().ok() != Some(cipher))
        {
            return Err("configured storage cipher does not match initialized database");
        }
        let count: i64 = db
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
            .map_err(|_| "cluster opening profile inventory unavailable")?;
        if usize::try_from(count).ok() != Some(registry.profiles.len()) {
            return Err("cluster opening requires the exact retained profile registry");
        }
        for profile in &registry.profiles {
            let stored: Option<String> = db
                .query_row(
                    "SELECT definition_sha384 FROM profiles WHERE id=?1 AND revision=?2",
                    params![profile.id, profile.revision],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|_| "cluster opening profile unavailable")?;
            if stored.as_ref() != Some(&profile.definition_digest()?) {
                return Err("cluster opening requires the exact retained profile registry");
            }
        }
        Ok(())
    }
    pub(crate) fn admitted_opening_observation(
        &self,
        certificate: &RoleCertificate,
        config: &crate::cluster::Config,
        policy: &str,
    ) -> StoreResult<crate::cluster::authority::enrollment::application::installation::recovery::activation::snapshot::publication::service::Observation>{
        if !self.cluster_required
            || self.cluster().is_some()
            || self.phase.load(Ordering::Acquire) != SEALED
            || self
                .resident
                .read()
                .map_err(|_| "key custody unavailable")?
                .is_some()
        {
            return Err("role opening must remain sealed without a consensus owner");
        }
        certificate.require_application_owner(&self._exclusive)?;
        self.application_root.require_current()?;
        let db = Connection::open_with_flags(
            &self.database_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| "role opening snapshot unavailable")?;
        let tx = db
            .unchecked_transaction()
            .map_err(|_| "role opening snapshot unavailable")?;
        let (_, observation) = certificate.opening_cache(&tx, &self.integrity, config, policy)?;
        certificate.require_application_owner(&self._exclusive)?;
        Ok(observation)
    }
    pub(crate) fn require_admitted_application(
        &self,
        root: &crate::admission::ApplicationRoot,
    ) -> StoreResult<()> {
        self.application_root.require_same(root)
    }
    pub(crate) fn refresh_enrolled_opening(
        &mut self,
        certificate: &RoleCertificate,
        config: &crate::cluster::Config,
        identity_policy: &str,
    ) -> StoreResult<()> {
        self.admitted_opening_observation(certificate, config, identity_policy)?;
        let cache = {
            let read = Connection::open_with_flags(
                &self.database_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(|_| "managed opening snapshot unavailable")?;
            let tx = read
                .unchecked_transaction()
                .map_err(|_| "managed opening snapshot unavailable")?;
            certificate
                .opening_cache(&tx, &self.integrity, config, identity_policy)?
                .0
        };
        self.db
            .lock()
            .map_err(|_| "managed opening database unavailable")?
            .replace_pending_verification(cache.clone())?;
        self.opening_verification = Some(cache);
        Ok(())
    }
    pub fn denial_collector(&self) -> std::sync::Arc<crate::denial_audit::Collector> {
        self.denials.clone()
    }
    pub fn cluster_membership(
        &self,
    ) -> StoreResult<Option<crate::cluster::authority::MembershipStatus>> {
        let Some(node) = self.cluster() else {
            return Ok(None);
        };
        node.barrier(false)?;
        let db = self.db.lock().map_err(|_| "storage unavailable")?;
        // Fence the owner before pinning the read, so a WAL snapshot cannot
        // report authority from before an already committed membership change.
        node.with_application_view(
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            || {
                let verification = db.begin_read()?;
                let db = StoreDbGuard { db, verification };
                let mut status = node.membership_status(&db)?;
                status.snapshot = "majority_synchronized_local".into();
                Ok(Some(status))
            },
        )
    }

    pub(crate) fn membership_approval_context(
        &self,
        candidate: &crate::cluster::authority::successor::Candidate,
        identities: &crate::identity::IdentityManager,
    ) -> StoreResult<(crate::cluster::authority::approvals::Context, u64)> {
        let node = self
            .cluster()
            .ok_or("membership administration requires a cluster")?;
        node.with_membership_fence(|position| {
            // Refresh committed policy/denials while the same worker fence
            // excludes every normal proposal source, including peer writers.
            identities.sync_cluster_local(self)?;
            let db = self.lock_db()?;
            let context = node.membership_approval_context(&db, candidate, self.epoch())?;
            Ok((context, position.term))
        })
    }
    pub fn membership_chain(&self) -> StoreResult<crate::cluster::provisioning::ChainReply> {
        let node = self.cluster().ok_or("provisioning requires a cluster")?;
        node.barrier(false)?;
        let db = self.db.lock().map_err(|_| "storage unavailable")?;
        node.with_application_view(
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            || {
                let verification = db.begin_read()?;
                let db = StoreDbGuard { db, verification };
                node.membership_chain(&db)
            },
        )
    }
    #[cfg(test)]
    pub(crate) fn test_has_resident_keys(&self) -> bool {
        self.resident
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }
    #[cfg(test)]
    pub(crate) fn test_hold_database(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::cluster::database::Database> {
        self.db.lock().unwrap()
    }
    /// Provision before serving. The independent writer must represent this
    /// exact machine trust, node, recipient and storage cipher.
    pub fn attach_local_audit(&self, recorder: crate::local_audit::Recorder) -> StoreResult<()> {
        recorder.require_source(&self.integrity, self.cipher)?;
        self.local_audit
            .set(recorder)
            .map_err(|_| "local audit recorder already attached")
    }
    /// Caller holds the exclusive operation gate and has completed key removal.
    pub fn record_lifecycle_fallback(
        &self,
        lifecycle: crate::lifecycle_audit::Lifecycle,
        actor: Option<&str>,
    ) -> crate::lifecycle_audit::Recording {
        use crate::lifecycle_audit::{Lifecycle, Recording};
        let phase = self.phase.load(Ordering::Acquire);
        let valid = match lifecycle {
            Lifecycle::Seal => phase == SEALED || phase == FAULTED || phase == SHUTDOWN,
            Lifecycle::Shutdown => phase == SHUTDOWN,
            Lifecycle::FaultSeal | Lifecycle::UncertainCommitSeal => {
                phase == FAULTED || phase == SHUTDOWN
            }
            Lifecycle::StaleKeyringSeal | Lifecycle::UnsealCancelled => {
                phase == SEALED || phase == FAULTED || phase == SHUTDOWN
            }
        };
        if !valid
            || self
                .resident
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_some()
        {
            return Recording::KeysNotCleared;
        }
        self.denials.record(lifecycle.plane(), lifecycle.kind());
        match self.local_audit.get() {
            Some(writer) => writer.emergency(&self.denials, lifecycle, actor),
            None => Recording::MemoryOnly,
        }
    }
    /// Internal historical observation: callers create it only after wiping the
    /// resident allocation. A later, separately authorized unseal must not erase
    /// evidence of that earlier clearing or change its observation timestamp.
    fn record_observed_clear(
        &self,
        lifecycle: crate::lifecycle_audit::Lifecycle,
        observed_at: u64,
    ) {
        use crate::lifecycle_audit::Recording;
        self.denials.record(lifecycle.plane(), lifecycle.kind());
        let recording = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.local_audit
                .get()
                .map_or(Recording::MemoryOnly, |writer| {
                    writer.emergency_observed(&self.denials, lifecycle, None, observed_at)
                })
        }))
        .unwrap_or(Recording::Buffered);
        eprintln!(
            "{}",
            serde_json::json!({"timestamp":observed_at,"plane":"system","operation":lifecycle.operation(),"state":"key_cleared","shared_audit_attempted":false,"local_recording_durable":recording.durable(),"local_recording":recording})
        );
    }
    fn record_pending_fault(&self) {
        let kind = match self.pending_fault_audit.swap(0, Ordering::AcqRel) {
            1 => crate::lifecycle_audit::Lifecycle::FaultSeal,
            2 => crate::lifecycle_audit::Lifecycle::UncertainCommitSeal,
            _ => return,
        };
        self.record_observed_clear(kind, crate::identity::now());
    }
    pub(crate) fn cluster_identity_view(&self) -> StoreResult<IdentityView> {
        // Operator status/seal must not wait behind private worker admission or
        // a Store mutex held by a write awaiting quorum. Read committed state
        // through an independent, bounded read-only connection instead.
        let db = Connection::open_with_flags(
            &self.database_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| "identity snapshot unavailable")?;
        db.busy_timeout(std::time::Duration::from_millis(50))
            .map_err(|_| "identity snapshot unavailable")?;
        let tx = db
            .unchecked_transaction()
            .map_err(|_| "identity snapshot unavailable")?;
        if let Some(node) = self.cluster() {
            node.application_verification()?.verify(&tx)?;
        } else if let Some(verification) = &self.opening_verification {
            verification.verify(&tx)?;
        } else {
            crate::state::verify(&tx, self.integrity.verifier())?;
        }
        let (policy, applied) = if crate::schema::verify(&tx)? {
            tx.query_row(
                "SELECT identity_policy,applied FROM cluster_state WHERE singleton=1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        u64::try_from(r.get::<_, i64>(1)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    ))
                },
            )
            .map_err(|_| "identity snapshot unavailable")?
        } else {
            (String::new(), 0)
        };
        let mut query = tx
            .prepare("SELECT kind,subject,until FROM identity_denials LIMIT 10001")
            .map_err(|_| "identity snapshot unavailable")?;
        let values = query
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64))
            })
            .map_err(|_| "identity snapshot unavailable")?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| "identity snapshot unavailable")?;
        if values.len() > 10000 {
            return Err("identity denial quota exceeded");
        }
        Ok((
            policy,
            applied,
            crate::authorization_state::generation(&tx)?,
            values,
        ))
    }
    pub(crate) fn publish_identity_policy(&self, digest: &str, actor: &str) -> StoreResult<()> {
        let mut db = self.lock_db()?;
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        if self.cluster().is_some() {
            tx.execute(
                "UPDATE cluster_state SET identity_policy=?1 WHERE singleton=1",
                [digest],
            )
            .map_err(|_| "cluster policy unavailable")?;
        }
        let authorization_generation = crate::authorization_state::advance(&tx)?;
        tx.append_encrypted_audit(self.integrity.audit_recipient(), self.cipher, &serde_json::json!({"timestamp":crate::identity::now(),"plane":"operator","caller":actor,"operation":"identity_reload","state":"completed","policy_hash":digest,"authorization_generation":authorization_generation})).map_err(|_|"audit unavailable")?;
        tx.commit().map_err(|_| "cluster policy commit uncertain")
    }
    /// Verify quorum possession without changing seal state or retaining keys.
    pub(crate) fn verify_authorization_recovery(&self, unseal: &[u8; 32]) -> StoreResult<()> {
        let db = self.lock_db()?;
        let snapshot = &db;
        let policy = Policy::read(snapshot)?.ok_or("initialization required")?;
        let keys = policy.unlock(unseal, self.cipher)?;
        verify_record_inventory(snapshot, &keys)
    }
    pub(crate) fn commit_authorization_recovery(
        &self,
        receipt: &crate::authorization_recovery::Receipt,
    ) -> StoreResult<()> {
        let mut db = self.lock_db()?;
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        let generation: i64 = tx
            .query_row(
                "SELECT generation FROM storage_policy WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "hierarchy unavailable")?;
        if u64::try_from(generation).ok() != Some(receipt.hierarchy_generation) {
            return Err("hierarchy changed during authorization recovery");
        }
        if self.cluster().is_some() {
            tx.execute(
                "UPDATE cluster_state SET identity_policy=?1 WHERE singleton=1",
                [&receipt.policy_sha384],
            )
            .map_err(|_| "cluster policy unavailable")?;
        }
        let encoded = serde_json::to_string(receipt).map_err(|_| "recovery receipt unavailable")?;
        tx.execute(
            "INSERT INTO authorization_recovery_receipts VALUES(?1,?2,?3)",
            params![
                receipt.session_id,
                encoded,
                i64::try_from(receipt.completed_at).map_err(|_| "invalid recovery time")?
            ],
        )
        .map_err(|_| "recovery receipt persistence failed")?;
        tx.execute("DELETE FROM authorization_recovery_receipts WHERE session_id NOT IN (SELECT session_id FROM authorization_recovery_receipts ORDER BY rowid DESC LIMIT 32)",[])
            .map_err(|_| "recovery receipt retention failed")?;
        let authorization_generation = crate::authorization_state::advance(&tx)?;
        tx.append_encrypted_audit(self.integrity.audit_recipient(), self.cipher, &serde_json::json!({"timestamp":receipt.completed_at,"plane":"operator","operation":"authorization_recovery","state":"completed","receipt":receipt,"authorization_generation":authorization_generation}))
            .map_err(|_| "recovery audit persistence failed")?;
        tx.commit()
            .map_err(|_| "authorization recovery commit uncertain")
    }
    pub(crate) fn authorization_recovery_receipt(
        &self,
        id: Option<&str>,
    ) -> StoreResult<Option<crate::authorization_recovery::Receipt>> {
        let db = self.lock_db()?;
        let value: Option<String> = if let Some(id) = id {
            db.query_row(
                "SELECT receipt FROM authorization_recovery_receipts WHERE session_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()
        } else {
            db.query_row(
                "SELECT receipt FROM authorization_recovery_receipts ORDER BY rowid DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
        }
        .map_err(|_| "recovery receipts unavailable")?;
        value
            .map(|s| serde_json::from_str(&s).map_err(|_| "invalid recovery receipt"))
            .transpose()
    }
    pub fn storage_cipher(&self) -> StorageCipher {
        self.cipher
    }
    /// Attach before serving, or after draining workers through the exclusive operation gate.
    pub fn attach_cluster(&self, node: std::sync::Arc<crate::cluster::Node>) -> StoreResult<()> {
        self.attach_cluster_inner(node, false)
    }
    pub(crate) fn attach_enrolled_cluster(
        &self,
        node: std::sync::Arc<crate::cluster::Node>,
    ) -> StoreResult<()> {
        self.attach_cluster_inner(node, true)
    }
    pub(crate) fn application_lease(&self) -> StoreResult<crate::admission::ApplicationLease> {
        crate::admission::ApplicationLease::capture(&self.application_root, &self._exclusive)
    }
    fn attach_cluster_inner(
        &self,
        node: std::sync::Arc<crate::cluster::Node>,
        enrolled: bool,
    ) -> StoreResult<()> {
        let _attachment = self
            .attachment
            .lock()
            .map_err(|_| "cluster attachment unavailable")?;
        if !node.shares_denials(&self.denials) {
            return Err("cluster denial collector mismatch");
        }
        node.require_application_root(&self.application_root)?;
        if enrolled {
            node.require_enrolled_attachment(&self.application_root, &self._exclusive)?;
        } else if crate::admission::admit_service(&self.database_path, &self.integrity)?
            != *self.application_root.admission()
        {
            return Err("store admission changed during cluster attachment");
        }
        let previous = self.cluster();
        if previous
            .as_ref()
            .is_some_and(|old| std::sync::Arc::ptr_eq(old, &node))
        {
            node.retain_application_lease(&self.application_root, &self._exclusive)?;
            return Ok(());
        }
        self.db
            .lock()
            .map_err(|_| "storage unavailable")?
            .attach(node.clone(), self.cipher)
            .map_err(|_| "cannot fence local database writes")?;
        // Retire the previous custody epoch before exposing the new peer
        // callbacks; a fresh preparation must not be cleared after publication.
        if previous.is_some() {
            self.epoch.fetch_add(1, Ordering::AcqRel);
        }
        standby::clear(&self.standby_pending);
        let completion = (|| {
            node.retain_application_lease(&self.application_root, &self._exclusive)?;
            node.attach_audit_database(std::sync::Arc::downgrade(&self.db), self.cipher)?;
            node.attach_key_custody(standby::Custody::new(self, &node))?;
            node.require_application_root(&self.application_root)?;
            node.set_key_version(if self.is_available() {
                self.storage_key_version()
            } else {
                0
            });
            *self.cluster.write().map_err(|_| "cluster unavailable")? = Some(node.clone());
            Ok(())
        })();
        if let Err(error) = completion {
            // The database has switched owners. An incomplete callback set must
            // never continue using resident keys or the previous owner handle.
            node.shutdown();
            self.begin_fault();
            self.finish_seal();
            return Err(error);
        }
        Ok(())
    }
    pub fn cluster(&self) -> Option<std::sync::Arc<crate::cluster::Node>> {
        self.cluster.read().ok()?.clone()
    }
    /// A persisted cluster marker requires a Raft attachment, never local writes.
    pub fn requires_cluster(&self) -> StoreResult<bool> {
        let db = self.lock_db()?;
        crate::schema::verify(&db)
    }
    /// Reconcile resident state after replicated lifecycle changes. A rotated
    /// storage keyring cannot be unlocked from the previous resident keyring.
    pub fn sync_cluster_state(&self) -> StoreResult<()> {
        let Some(node) = self.cluster() else {
            return Ok(());
        };
        let mut observation = ClearAudit {
            store: self,
            incident: None,
        };
        let mut resident = self.resident.write().map_err(|_| "key state unavailable")?;
        let db = self.db.lock().map_err(|_| "storage unavailable")?;
        // Acquire the owner fence before pinning the read: an earlier WAL view
        // could otherwise install keys for a superseded hierarchy. No peer wait
        // may occur while this fence or the resident/database locks are held.
        node.with_application_view(
            std::time::Instant::now() + std::time::Duration::from_secs(5),
            || {
                let verification = db.begin_read()?;
                let db = StoreDbGuard { db, verification };
                crate::audit::pin_policy(&db, &self.integrity, self.cipher, false)?;
                *self
                    .cluster_control
                    .lock()
                    .map_err(|_| "cluster seal state unavailable")? = cluster_unlock::read(&db)?;
                if resident.is_none() {
                    // Sealed replicas, including learners, may reconcile public
                    // hierarchy metadata. They gain no RPC or resident-key
                    // authority from this local read observation.
                    node.application_observation(&db)?;
                    crate::schema::verify(&db)?;
                    let policy = Policy::read(&db)?;
                    let generation = policy.as_ref().map_or(0, |p| p.generation);
                    let version = policy.as_ref().map_or(0, |p| p.active_id());
                    if generation != self.hierarchy_generation() {
                        standby::clear(&self.standby_pending);
                        self.epoch.fetch_add(1, Ordering::AcqRel);
                    }
                    self.hierarchy_generation
                        .store(generation, Ordering::Release);
                    self.storage_key_version.store(version, Ordering::Release);
                    self.initialized.store(policy.is_some(), Ordering::Release);
                    *self.receipt.lock().unwrap_or_else(|p| p.into_inner()) = policy
                        .as_ref()
                        .and_then(|p| p.receipt.as_deref())
                        .map(serde_json::from_str)
                        .transpose()
                        .map_err(|_| "invalid replicated receipt")?;
                    node.set_key_version(0);
                    return Ok(());
                }
                let authority = node.peer_rpc_capture(self.integrity.node_id())?;
                authority.require_application(&db)?;
                crate::schema::verify(&db)?;
                let policy = Policy::read(&db)?;
                let generation = policy.as_ref().map_or(0, |p| p.generation);
                let version = policy.as_ref().map_or(0, |p| p.active_id());
                if generation != self.hierarchy_generation() {
                    if resident.as_ref().is_some_and(|keys| {
                        policy.as_ref().is_none_or(|p| !p.verifies_resident(keys))
                    }) {
                        let adopted = resident.as_deref().and_then(|old| {
                            policy
                                .as_ref()
                                .and_then(|p| standby::adopt(self, &authority, &db, p, old))
                        });
                        if let Some(keys) = adopted {
                            *resident = Some(keys);
                            if self.is_available() {
                                if let Some(node) = self.cluster() {
                                    node.set_key_version(version);
                                }
                            }
                        } else {
                            // Reconciliation may remove stale resident keys while a fault,
                            // shutdown or explicit seal is draining. Never turn a terminal
                            // or still-draining admission back into a state permitting unseal.
                            let _ = self.phase.fetch_update(
                                Ordering::AcqRel,
                                Ordering::Acquire,
                                |phase| {
                                    (!matches!(phase, FAULTED | SHUTDOWN | SEALING))
                                        .then_some(SEALED)
                                },
                            );
                            if let Some(node) = self.cluster() {
                                node.set_key_version(0);
                            }
                            wipe_resident(&mut resident);
                            observation.incident = Some((
                                crate::lifecycle_audit::Lifecycle::StaleKeyringSeal,
                                crate::identity::now(),
                            ));
                        }
                    }
                    standby::clear(&self.standby_pending);
                    self.hierarchy_generation
                        .store(generation, Ordering::Release);
                    self.storage_key_version.store(version, Ordering::Release);
                    self.epoch.fetch_add(1, Ordering::AcqRel);
                    *self.receipt.lock().unwrap_or_else(|p| p.into_inner()) = policy
                        .as_ref()
                        .and_then(|p| p.receipt.as_deref())
                        .map(serde_json::from_str)
                        .transpose()
                        .map_err(|_| "invalid replicated receipt")?;
                }
                self.initialized.store(policy.is_some(), Ordering::Release);
                Ok(())
            },
        )
    }
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
    pub(crate) fn custody_stamp(&self) -> CustodyStamp {
        CustodyStamp {
            instance: self.custody_instance,
            epoch: self.epoch(),
        }
    }
    pub fn initialized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }
    pub fn is_available(&self) -> bool {
        self.phase.load(Ordering::Acquire) == OPEN
    }
    /// Fresh majority fence; it does not make a subsequent write infallible.
    pub(crate) fn probe_consensus(&self) -> bool {
        self.probe_consensus_mode(true)
    }
    pub(crate) fn probe_consensus_mode(&self, leader_only: bool) -> bool {
        let Some(node) = self.cluster() else {
            return true;
        };
        let status = node.status();
        !status.faulted
            && (!leader_only || status.is_leader)
            && status.key_ready
            && node.barrier(leader_only).is_ok()
            && self.sync_cluster_state().is_ok()
            && self.cluster_majority_observed().is_ok()
    }
    pub(crate) fn probe_ready(&self) -> bool {
        if !self.is_available() || !self.cluster_customer_allowed() {
            return false;
        }
        let Ok(resident) = self.resident.try_read() else {
            return false;
        };
        let Some(keys) = resident.as_ref() else {
            return false;
        };
        let Ok(db) = self.db.try_lock() else {
            return false;
        };
        let configured = db.audit_limits;
        db.probe_snapshot(|connection| {
            if crate::audit::pin_policy(connection, &self.integrity, self.cipher, false).is_err() {
                return false;
            }
            let outbox =
                crate::audit_outbox::policy(connection, configured).and_then(|(limits, cursor)| {
                    crate::audit_outbox::counts(connection, limits, cursor.as_ref())
                });
            if !outbox.is_ok_and(|stats| stats.admission_headroom) {
                return false;
            }
            Policy::read(connection)
                .ok()
                .flatten()
                .is_some_and(|policy| {
                    policy.active_id() == keys.active_id() && policy.verifies_resident(keys)
                })
        }) && self.is_available()
    }

    pub fn state(&self) -> &'static str {
        match self.phase.load(Ordering::Acquire) {
            OPEN => "unsealed",
            SEALING => "sealing",
            UNSEALING => "unsealing",
            SHUTDOWN => "shutdown",
            FAULTED => "faulted",
            _ => "sealed",
        }
    }
    /// Caller must serialize lifecycle/crypto admission with the application's operation gate.
    fn require_cluster_custody(&self) -> StoreResult<()> {
        match self.cluster() {
            Some(node) => {
                node.peer_rpc_capture(self.integrity.node_id())?;
                Ok(())
            }
            None if self.cluster_required => {
                Err("cluster custody requires an attached consensus owner")
            }
            None => Ok(()),
        }
    }
    pub(crate) fn prepare_unseal(
        &self,
        unseal: Box<Zeroizing<[u8; 32]>>,
        initialize: bool,
    ) -> StoreResult<()> {
        self.require_cluster_custody()?;
        self.phase
            .compare_exchange(SEALED, UNSEALING, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "state does not permit unseal")?;
        standby::clear(&self.standby_pending);
        let result = (|| {
            let mut resident = self.resident.write().map_err(|_| "key state unavailable")?;
            if resident.is_some() {
                return Err("key state inconsistent");
            }
            let mut db = self.lock_db()?;
            crate::schema::verify(&db)?;
            let policy = Policy::read(&db)?;
            let keys = if let Some(policy) = policy {
                if initialize {
                    return Err("already initialized");
                }
                policy.unlock(&unseal, self.cipher)?
            } else {
                if !initialize {
                    return Err("initialization required");
                }
                let count: i64 = db
                    .query_row("SELECT count(*) FROM keys", [], |r| r.get(0))
                    .map_err(|_| "storage unavailable")?;
                if count > 0 {
                    return Err("missing storage hierarchy; recovery required");
                }
                let used = Self::reserve_unseal(&mut db, &unseal, None)?;
                let (mut policy, keys) = Policy::initialize(&unseal, self.cipher)?;
                policy.unseal_encryptions = used;
                let tx = db.transaction().map_err(|_| "storage unavailable")?;
                policy.persist(&tx)?;
                persist_record_inventory(&tx, &keys)?;
                tx.commit()
                    .map_err(|_| "storage hierarchy initialization failed")?;
                keys
            };
            // Parent keys never become resident. Only the authenticated storage
            // keyring is retained after the complete unseal chain succeeds.
            drop(unseal);
            verify_record_inventory(&db, &keys)?;
            let probe:Option<StorageProbeRow>=db.query_row(
                "SELECT tenant,id,metadata,storage_key_id,nonce,encrypted,public_key_hash FROM keys LIMIT 1",[],
                |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional().map_err(|_| "storage unavailable")?;
            if let Some((tenant, id, format, key_id, nonce, encrypted, fingerprint)) = probe {
                let _record = open_record(
                    &keys,
                    &tenant,
                    &id,
                    (format, key_id, nonce, encrypted, fingerprint),
                )?;
            }
            self.hierarchy_generation.store(
                Policy::read(&db)?
                    .ok_or("missing storage hierarchy")?
                    .generation,
                Ordering::Release,
            );
            self.storage_key_version
                .store(keys.active_id(), Ordering::Release);
            self.initialized.store(true, Ordering::Release);
            *resident = Some(Box::new(keys));
            Ok(())
        })();
        if result.is_err() {
            let _ =
                self.phase
                    .compare_exchange(UNSEALING, SEALED, Ordering::AcqRel, Ordering::Acquire);
        }
        result
    }
    pub(crate) fn activate(&self) -> StoreResult<()> {
        self.require_cluster_custody()?;
        if self
            .resident
            .read()
            .map_err(|_| "key state unavailable")?
            .is_none()
        {
            return Err("key state unavailable");
        }
        self.phase
            .compare_exchange(UNSEALING, OPEN, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "unseal interrupted")?;
        if let Some(node) = self.cluster() {
            node.set_key_version(self.storage_key_version());
        }
        Ok(())
    }
    /// Stop admissions immediately, before waiting for existing operations to drain.
    pub fn begin_seal(&self) {
        if let Some(node) = self.cluster() {
            node.set_key_version(0);
        }
        let _ = self
            .phase
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |p| {
                if p == FAULTED || p == SHUTDOWN {
                    None
                } else {
                    Some(SEALING)
                }
            });
        self.epoch.fetch_add(1, Ordering::AcqRel);
        standby::clear(&self.standby_pending);
    }
    pub fn begin_shutdown(&self) {
        if let Some(node) = self.cluster() {
            node.set_key_version(0);
        }
        self.phase.store(SHUTDOWN, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::AcqRel);
        standby::clear(&self.standby_pending);
    }
    /// Clear a prepared/failed unlock without publishing completion of a concurrent seal.
    pub(crate) fn cancel_unseal(&self) {
        standby::clear(&self.standby_pending);
        let mut key = self.resident.write().unwrap_or_else(|p| p.into_inner());
        let had_prepared_keys = key.is_some();
        wipe_resident(&mut key);
        let observed_at = crate::identity::now();
        let _ = self
            .phase
            .compare_exchange(UNSEALING, SEALED, Ordering::AcqRel, Ordering::Acquire);
        drop(key);
        if had_prepared_keys {
            self.record_observed_clear(
                crate::lifecycle_audit::Lifecycle::UnsealCancelled,
                observed_at,
            );
        }
    }
    /// Must be called only after draining operation/preflight workers through the operation gate.
    pub fn finish_seal(&self) {
        standby::clear(&self.standby_pending);
        let mut key = self.resident.write().unwrap_or_else(|p| p.into_inner());
        wipe_resident(&mut key); // Wipe every resident storage key before freeing the keyring.
        let _ = self
            .phase
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |p| {
                if p == FAULTED || p == SHUTDOWN {
                    None
                } else {
                    Some(SEALED)
                }
            });
        drop(key);
        self.record_pending_fault();
    }
    /// For exclusive lifecycle workers only. Parallel data workers must use
    /// OperationGate::run so fault sealing drains their peers before wiping keys.
    pub fn panic_guard(&self) -> PanicSeal<'_> {
        PanicSeal(self)
    }
    pub(crate) fn begin_fault(&self) {
        self.begin_fault_with(crate::lifecycle_audit::Lifecycle::FaultSeal);
    }
    fn begin_fault_with(&self, lifecycle: crate::lifecycle_audit::Lifecycle) {
        if let Some(node) = self.cluster() {
            node.set_key_version(0);
        }
        // Only the first terminal fault owns a local incident. Parallel panic
        // drainers must not create a second record for the same transition.
        if self
            .phase
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |phase| {
                (phase != SHUTDOWN && phase != FAULTED).then_some(FAULTED)
            })
            .is_ok()
        {
            let kind = if matches!(
                lifecycle,
                crate::lifecycle_audit::Lifecycle::UncertainCommitSeal
            ) {
                2
            } else {
                1
            };
            self.pending_fault_audit.store(kind, Ordering::Release);
        }
        self.epoch.fetch_add(1, Ordering::AcqRel);
        standby::clear(&self.standby_pending);
    }
    fn fault_seal(&self) {
        self.begin_fault();
        self.finish_seal();
    }
    pub fn audit(&self, event: &serde_json::Value) -> StoreResult<()> {
        if let Some(node) = self.cluster() {
            if !node.status().is_leader {
                return node.forward_audit(event);
            }
        }
        let mut db = self.lock_db()?;
        let tx = db
            .transaction()
            .map_err(|_| "audit transaction unavailable")?;
        tx.append_encrypted_audit(self.integrity.audit_recipient(), self.cipher, event)
            .map_err(|_| "audit persistence failed")?;
        tx.commit().map_err(|_| "audit commit unavailable")
    }

    fn audit_delivery_fence(&self) -> StoreResult<()> {
        if let Some(node) = self.cluster() {
            node.barrier(true)?;
        }
        Ok(())
    }
    fn initial_audit_cursor(
        &self,
        receiver: &crate::integrity::Trust,
        receiver_database_id: &str,
    ) -> StoreResult<crate::audit_delivery::Cursor> {
        let limits = self
            .db
            .lock()
            .map_err(|_| "storage unavailable")?
            .audit_limits
            .unwrap_or_default();
        crate::audit_delivery::Cursor::with_limits(
            &self.integrity,
            if self.cluster().is_some() {
                crate::audit::Stream::Replicated
            } else {
                crate::audit::Stream::Standalone
            },
            receiver,
            receiver_database_id,
            limits,
        )
    }
    /// Trusted startup configuration. Once delivery is provisioned its limits
    /// are immutable through this API and bound into the signed checkpoint.
    pub fn configure_audit_outbox(&self, limits: crate::audit_outbox::Limits) -> StoreResult<()> {
        limits.validate()?;
        let mut db = self.lock_db()?;
        let (_, cursor) = crate::audit_outbox::policy(&db, Some(limits))?;
        let counts = crate::audit_outbox::counts(&db, limits, cursor.as_ref())?;
        if counts.pending_events > limits.max_pending_events
            || counts.pending_bytes > limits.max_pending_bytes
        {
            return Err("existing audit queue exceeds configured limits");
        }
        db.audit_limits = Some(limits);
        Ok(())
    }
    /// Verified local committed snapshot; it may lag another cluster member.
    pub fn audit_outbox_statistics(&self) -> StoreResult<crate::audit_outbox::Statistics> {
        let db = self.lock_db()?;
        let (limits, cursor) = crate::audit_outbox::policy(&db, db.audit_limits)?;
        let mut stats = crate::audit_outbox::counts(&db, limits, cursor.as_ref())?;
        let first: Option<String> = db
            .query_row(
                "SELECT event FROM audit WHERE sequence>?1 ORDER BY sequence LIMIT 1",
                [stats.acknowledged_sequence as i64],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| "audit outbox unavailable")?;
        if let Some(first) = first {
            let event = crate::audit::Envelope::parse(first.as_bytes())?;
            event.verify(db.event_verifier(self.integrity.verifier()))?;
            stats.oldest_pending_timestamp = Some(event.header.timestamp);
            stats.oldest_pending_age_seconds =
                Some(crate::identity::now().saturating_sub(event.header.timestamp));
        }
        Ok(stats)
    }
    /// A configured delivery checkpoint cannot be silently disabled or redirected
    /// on restart. This read is valid on followers and needs no customer keys.
    pub fn validate_audit_delivery_configuration(
        &self,
        receiver: Option<(&crate::integrity::Trust, &str)>,
    ) -> StoreResult<()> {
        let expected = receiver
            .map(|(trust, database)| self.initial_audit_cursor(trust, database))
            .transpose()?;
        let db = self.lock_db()?;
        match (read_audit_cursor(&db)?, expected) {
            (Some(cursor), Some(expected)) => cursor.require_policy(&expected),
            (Some(_), None) => Err("configured audit delivery cannot be disabled"),
            (None, _) => Ok(()),
        }
    }
    /// Last verified source checkpoint, independent of customer key residency.
    pub fn audit_delivery_checkpoint(&self) -> StoreResult<Option<crate::audit_delivery::Cursor>> {
        let db = self.lock_db()?;
        read_audit_cursor(&db)
    }
    /// Explicit provisioning only. Requires a fresh retained stream beginning at
    /// sequence one. Repeated provisioning must match the already pinned policy.
    pub fn provision_audit_delivery(
        &self,
        receiver: &crate::integrity::Trust,
        receiver_database_id: &str,
    ) -> StoreResult<()> {
        self.audit_delivery_fence()?;
        let initial = self.initial_audit_cursor(receiver, receiver_database_id)?;
        let mut db = self.lock_db()?;
        if let Some(cursor) = read_audit_cursor(&db)? {
            cursor.require_policy(&initial)?;
            crate::audit_outbox::counts(&db, cursor.limits(), Some(&cursor))?;
            return Ok(());
        }
        let first: Option<i64> = db
            .query_row("SELECT min(sequence) FROM audit", [], |r| r.get(0))
            .map_err(|_| "audit outbox unavailable")?;
        let allocated: i64 = db
            .query_row(
                "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='audit'),0)",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "audit allocator unavailable")?;
        if allocated < 0 || first.is_some_and(|n| n != 1) || (first.is_none() && allocated != 0) {
            return Err("audit delivery requires the complete retained stream");
        }
        let counts = crate::audit_outbox::counts(&db, initial.limits(), Some(&initial))?;
        if counts.pending_events > initial.limits().max_pending_events
            || counts.pending_bytes > initial.limits().max_pending_bytes
        {
            return Err("existing audit queue exceeds configured limits");
        }
        let tx = db
            .transaction()
            .map_err(|_| "audit cursor transaction unavailable")?;
        tx.write_audit_cursor(&initial, None)
            .map_err(|_| "audit cursor persistence failed")?;
        tx.commit().map_err(|_| "audit cursor commit unavailable")
    }
    /// Reads committed verified state, then releases the database before network
    /// work. This API does not send anything or advance durable delivery state.
    pub fn pending_audit_delivery(
        &self,
        receiver: &crate::integrity::Trust,
        receiver_database_id: &str,
    ) -> StoreResult<
        Option<(
            crate::audit_delivery::Cursor,
            crate::audit_delivery::DeliveryRequest,
        )>,
    > {
        self.pending_audit_delivery_snapshot(receiver, receiver_database_id)
            .map(|(pending, _)| pending)
    }
    pub fn pending_audit_delivery_snapshot(
        &self,
        receiver: &crate::integrity::Trust,
        receiver_database_id: &str,
    ) -> StoreResult<(
        Option<(
            crate::audit_delivery::Cursor,
            crate::audit_delivery::DeliveryRequest,
        )>,
        crate::audit_outbox::Statistics,
    )> {
        self.pending_audit_delivery_verified_snapshot(receiver, receiver_database_id)
            .map(|(pending, stats)| (pending.map(|p| (p.cursor, p.request)), stats))
    }
    pub(crate) fn pending_audit_delivery_verified_snapshot(
        &self,
        receiver: &crate::integrity::Trust,
        receiver_database_id: &str,
    ) -> StoreResult<(
        Option<crate::audit_delivery::Pending>,
        crate::audit_outbox::Statistics,
    )> {
        self.audit_delivery_fence()?;
        let initial = self.initial_audit_cursor(receiver, receiver_database_id)?;
        let (cursor, envelope, event_trust, mut stats) = {
            let db = self.lock_db()?;
            let cursor = read_audit_cursor(&db)?.ok_or("audit delivery is not provisioned")?;
            cursor.require_policy(&initial)?;
            let stats = crate::audit_outbox::counts(&db, cursor.limits(), Some(&cursor))?;
            let next = cursor
                .acknowledged_sequence()
                .checked_add(1)
                .ok_or("audit sequence exhausted")?;
            let row: Option<(i64, String)> = db
                .query_row(
                    "SELECT sequence,event FROM audit WHERE sequence>=?1 ORDER BY sequence LIMIT 1",
                    [i64::try_from(next).map_err(|_| "audit sequence exhausted")?],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|_| "audit outbox unavailable")?;
            let Some((sequence, encoded)) = row else {
                return Ok((None, stats));
            };
            if u64::try_from(sequence).ok() != Some(next) {
                return Err("audit outbox has a sequence gap");
            }
            let envelope = crate::audit::Envelope::parse(encoded.as_bytes())?;
            if envelope.header.sequence != next {
                return Err("audit outbox sequence mismatch");
            }
            (
                cursor,
                envelope,
                db.event_verifier(self.integrity.verifier()).clone(),
                stats,
            )
        };
        stats.oldest_pending_timestamp = Some(envelope.header.timestamp);
        stats.oldest_pending_age_seconds =
            Some(crate::identity::now().saturating_sub(envelope.header.timestamp));
        let request = crate::audit_delivery::DeliveryRequest::new_with_event_trust(
            &self.integrity,
            &event_trust,
            envelope,
            cursor.receiver_counter(),
        )?;
        Ok((
            Some(crate::audit_delivery::Pending {
                cursor,
                request,
                event_trust,
            }),
            stats,
        ))
    }
    /// Persists the exact receipt and contiguous checkpoint in one signed,
    /// replicated transaction. A stale publisher must reload and redeliver.
    pub fn acknowledge_audit_delivery(
        &self,
        receiver: &crate::integrity::Trust,
        expected: &crate::audit_delivery::Cursor,
        request: &crate::audit_delivery::DeliveryRequest,
        receipt: &crate::audit_delivery::Acknowledgement,
    ) -> StoreResult<()> {
        self.audit_delivery_fence()?;
        let mut db = self.lock_db()?;
        let current = read_audit_cursor(&db)?.ok_or("audit delivery is not provisioned")?;
        if &current != expected {
            return Err("audit delivery cursor changed");
        }
        crate::audit_outbox::counts(&db, current.limits(), Some(&current))?;
        let encoded: String = db
            .query_row(
                "SELECT event FROM audit WHERE sequence=?1",
                [i64::try_from(request.envelope.header.sequence)
                    .map_err(|_| "invalid audit sequence")?],
                |r| r.get(0),
            )
            .map_err(|_| "pending audit event unavailable")?;
        let retained = crate::audit::Envelope::parse(encoded.as_bytes())?;
        if retained.encode()? != request.envelope.encode()? {
            return Err("pending audit event changed");
        }
        let next = current.advance_with_event_trust(
            self.integrity.verifier(),
            db.event_verifier(self.integrity.verifier()),
            receiver,
            request,
            receipt,
        )?;
        let cut = crate::audit_outbox::retention_cut(&db, &next)?;
        let next = next.prune_through(cut)?;
        let tx = db
            .transaction()
            .map_err(|_| "audit cursor transaction unavailable")?;
        if cut > current.pruned_through() {
            tx.prune_audit_rows(cut)
                .map_err(|_| "audit pruning failed")?;
        }
        tx.write_audit_cursor(&next, Some(receipt))
            .map_err(|_| "audit cursor persistence failed")?;
        tx.commit().map_err(|_| "audit cursor commit unavailable")
    }
    pub fn insert(&self, metadata: KeyMetadata, secret: &[u8]) -> StoreResult<()> {
        let completion = crate::audit::Completion::service("key_insert", &metadata.tenant)?;
        self.insert_audited(metadata, secret, &completion)
    }
    pub(crate) fn insert_audited(
        &self,
        metadata: KeyMetadata,
        secret: &[u8],
        completion: &crate::audit::Completion,
    ) -> StoreResult<()> {
        completion.require_operation(&["create", "rotate", "register-public", "key_insert"])?;
        let event = completion.event(
            &metadata.tenant,
            &metadata.id,
            Some(&metadata.profile),
            metadata.replaces.as_deref(),
        )?;
        let key = self.resident.read().map_err(|_| "key state unavailable")?;
        let keys = key.as_ref().ok_or("sealed")?;

        let mut db = self.lock_db()?;
        verify_record_inventory(&db, keys)?;
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM keys WHERE tenant=?1",
                [tenant_locator(keys, keys.active_id(), &metadata.tenant)?],
                |r| r.get(0),
            )
            .map_err(|_| "storage unavailable")?;
        if count >= 10_000 {
            return Err("key quota reached");
        }
        // Persist consumption before encryption, including operations that later fail.
        // The active storage key is unique to this database; its check consumes one use.
        let consumed=db.execute("UPDATE storage_policy SET encryptions=encryptions+1 WHERE singleton=1 AND encryptions<?1 AND active_key=?2",params![envelope::MAX_ENCRYPTIONS,keys.active_id()]).map_err(|_|"storage unavailable")?;
        if consumed != 1 {
            return Err("storage-key usage limit reached; rotate storage key");
        }
        let (nonce, encrypted) = seal_record(keys, &metadata, secret, false)?;
        let check_nonce: Vec<u8> = db
            .query_row(
                "SELECT check_nonce FROM storage_policy WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "storage unavailable")?;
        if nonce.as_slice() == check_nonce {
            return Err("storage nonce collision detected");
        }
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        verify_record_inventory(&tx, keys)?;
        tx.execute(
            "INSERT INTO keys (tenant,id,metadata,storage_key_id,nonce,encrypted,public_key_hash) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                tenant_locator(keys,keys.active_id(),&metadata.tenant)?,
                key_locator(keys,keys.active_id(),&metadata.tenant,&metadata.id)?,
                RECORD_FORMAT,
                keys.active_id(),
                nonce.as_slice(),
                encrypted,
                public_fingerprint(keys,keys.active_id(),&metadata.public_key)?
            ],
        )
        .map_err(|_| "key persistence failed (including duplicate fingerprint)")?;
        persist_record_inventory(&tx, keys)?;
        tx.append_encrypted_audit(self.integrity.audit_recipient(), self.cipher, &event)
            .map_err(|_| "audit persistence failed")?;
        tx.commit().map_err(|_| "storage unavailable")?;
        completion.mark_committed();
        Ok(())
    }
    pub fn load(&self, tenant: &str, id: &str) -> StoreResult<Record> {
        let key = self.resident.read().map_err(|_| "key state unavailable")?;
        let keys = key.as_ref().ok_or("sealed")?;
        let tenant_tag = tenant_locator(keys, keys.active_id(), tenant)?;
        let id_tag = key_locator(keys, keys.active_id(), tenant, id)?;

        let db = self.lock_db()?;
        let snapshot = &db;
        verify_record_inventory(snapshot, keys)?;
        let row: Option<StoredRecordRow> = snapshot
            .query_row(
                "SELECT metadata,storage_key_id,nonce,encrypted,public_key_hash FROM keys WHERE tenant=?1 AND id=?2",
                params![tenant_tag, id_tag],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|_| "storage unavailable")?;
        let record = open_record(keys, &tenant_tag, &id_tag, row.ok_or("not found")?)?;
        if record.metadata.tenant != tenant || record.metadata.id != id {
            return Err("record identity mismatch");
        }
        Ok(record)
    }
    pub fn disable(&self, tenant: &str, id: &str) -> StoreResult<()> {
        let completion = crate::audit::Completion::service("key_disable", tenant)?;
        self.disable_audited(tenant, id, &completion)
    }
    pub(crate) fn disable_audited(
        &self,
        tenant: &str,
        id: &str,
        completion: &crate::audit::Completion,
    ) -> StoreResult<()> {
        completion.require_operation(&["disable", "key_disable"])?;
        let resident = self.resident.read().map_err(|_| "key state unavailable")?;
        let keys = resident.as_ref().ok_or("sealed")?;
        let tenant_tag = tenant_locator(keys, keys.active_id(), tenant)?;
        let id_tag = key_locator(keys, keys.active_id(), tenant, id)?;
        let mut db = self.lock_db()?;
        verify_record_inventory(&db, keys)?;
        let row: StoredRecordRow = db.query_row(
            "SELECT metadata,storage_key_id,nonce,encrypted,public_key_hash FROM keys WHERE tenant=?1 AND id=?2",
            params![tenant_tag,id_tag], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))
        ).map_err(|_| "stored record unavailable")?;
        let record = open_record(keys, &tenant_tag, &id_tag, row)?;
        if record.metadata.tenant != tenant || record.metadata.id != id {
            return Err("record identity mismatch");
        }
        let event = completion.event(
            tenant,
            id,
            Some(&record.metadata.profile),
            record.metadata.replaces.as_deref(),
        )?;
        if record.disabled {
            let tx = db.transaction().map_err(|_| "storage unavailable")?;
            verify_record_inventory(&tx, keys)?;
            tx.append_encrypted_audit(self.integrity.audit_recipient(), self.cipher, &event)
                .map_err(|_| "audit persistence failed")?;
            tx.commit().map_err(|_| "storage unavailable")?;
            completion.mark_committed();
            return Ok(());
        }
        // Reserve usage durably before encryption even if its later commit fails.
        let consumed = db.execute("UPDATE storage_policy SET encryptions=encryptions+1 WHERE singleton=1 AND encryptions<?1 AND active_key=?2",
            params![envelope::MAX_ENCRYPTIONS, keys.active_id()]).map_err(|_| "storage unavailable")?;
        if consumed != 1 {
            return Err("storage-key usage limit reached; rotate storage key");
        }
        let (nonce, encrypted) = seal_record(keys, &record.metadata, &record.secret, true)?;
        let check_nonce: Vec<u8> = db
            .query_row(
                "SELECT check_nonce FROM storage_policy WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "storage unavailable")?;
        if nonce.as_slice() == check_nonce {
            return Err("storage nonce collision detected");
        }
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        verify_record_inventory(&tx, keys)?;
        let changed = tx.execute(
            "UPDATE keys SET storage_key_id=?1,nonce=?2,encrypted=?3,public_key_hash=?6 WHERE tenant=?4 AND id=?5",
            params![keys.active_id(),nonce.as_slice(),encrypted,tenant_tag,id_tag,public_fingerprint(keys,keys.active_id(),&record.metadata.public_key)?]
        ).map_err(|_| "storage unavailable")?;
        if changed != 1 {
            return Err("stored record unavailable");
        }
        persist_record_inventory(&tx, keys)?;
        tx.append_encrypted_audit(self.integrity.audit_recipient(), self.cipher, &event)
            .map_err(|_| "audit persistence failed")?;
        tx.commit().map_err(|_| "storage unavailable")?;
        completion.mark_committed();
        Ok(())
    }
    pub fn delete(&self, tenant: &str, id: &str) -> StoreResult<()> {
        let completion = crate::audit::Completion::service("key_delete", tenant)?;
        self.delete_audited(tenant, id, &completion)
    }
    pub(crate) fn delete_audited(
        &self,
        tenant: &str,
        id: &str,
        completion: &crate::audit::Completion,
    ) -> StoreResult<()> {
        completion.require_operation(&["delete", "key_delete"])?;
        let resident = self.resident.read().map_err(|_| "key state unavailable")?;
        let keys = resident.as_ref().ok_or("sealed")?;
        let tenant_tag = tenant_locator(keys, keys.active_id(), tenant)?;
        let id_tag = key_locator(keys, keys.active_id(), tenant, id)?;
        let mut db = self.lock_db()?;
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        verify_record_inventory(&tx, keys)?;
        let row: Option<StoredRecordRow> = tx.query_row(
            "SELECT metadata,storage_key_id,nonce,encrypted,public_key_hash FROM keys WHERE tenant=?1 AND id=?2",
            params![tenant_tag,id_tag], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))
        ).optional().map_err(|_| "storage unavailable")?;
        let record = row
            .map(|row| open_record(keys, &tenant_tag, &id_tag, row))
            .transpose()?;
        if record
            .as_ref()
            .is_some_and(|r| r.metadata.tenant != tenant || r.metadata.id != id)
        {
            return Err("record identity mismatch");
        }
        let event = completion.event(
            tenant,
            id,
            record.as_ref().map(|record| &record.metadata.profile),
            record
                .as_ref()
                .and_then(|record| record.metadata.replaces.as_deref()),
        )?;
        tx.execute(
            "DELETE FROM keys WHERE tenant=?1 AND id=?2",
            params![tenant_tag, id_tag],
        )
        .map_err(|_| "storage unavailable")?;
        persist_record_inventory(&tx, keys)?;
        tx.append_encrypted_audit(self.integrity.audit_recipient(), self.cipher, &event)
            .map_err(|_| "audit persistence failed")?;
        tx.commit().map_err(|_| "storage unavailable")?;
        completion.mark_committed();
        Ok(())
    }
}

const SEALED: u8 = 0;
const OPEN: u8 = 1;
const SEALING: u8 = 2;
const UNSEALING: u8 = 3;
const SHUTDOWN: u8 = 4;
const FAULTED: u8 = 5;
struct ClearAudit<'a> {
    store: &'a Store,
    incident: Option<(crate::lifecycle_audit::Lifecycle, u64)>,
}
impl Drop for ClearAudit<'_> {
    fn drop(&mut self) {
        if let Some((kind, observed_at)) = self.incident.take() {
            self.store.record_observed_clear(kind, observed_at);
        }
    }
}
pub struct PanicSeal<'a>(&'a Store);
impl Drop for PanicSeal<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.fault_seal();
        }
    }
}
fn wipe_resident(slot: &mut Option<Box<ResidentKeys>>) {
    if let Some(key) = slot.as_mut() {
        key.as_mut().zeroize();
    } // wipe the resident allocation before moving/freeing it
    drop(slot.take());
}
#[cfg(test)]
mod resident_ownership_tests {
    use super::*;

    fn fixture(cipher: StorageCipher) -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("custody.sqlite");
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json"))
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
        (directory, store)
    }

    #[test]
    fn closing_owner_wipes_keys_even_while_worker_state_handles_remain() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (_directory, store) = fixture(cipher);
            let keys = store.resident.clone();
            let phase = store.phase.clone();
            let epoch = store.epoch.clone();
            let before = epoch.load(Ordering::Acquire);
            assert!(keys.read().unwrap().is_some());
            assert_eq!(phase.load(Ordering::Acquire), OPEN);
            drop(store);
            assert_eq!(phase.load(Ordering::Acquire), SHUTDOWN);
            assert!(epoch.load(Ordering::Acquire) > before);
            assert!(keys.read().unwrap().is_none());
            assert_eq!(std::sync::Arc::strong_count(&keys), 1);
        }
    }

    #[test]
    fn shared_state_observes_sealing_and_invalidates_the_previous_open_epoch() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (_directory, store) = fixture(cipher);
            let keys = store.resident.clone();
            let phase = store.phase.clone();
            let epoch = store.epoch.clone();
            let old = epoch.load(Ordering::Acquire);
            store.begin_seal();
            store.finish_seal();
            assert_eq!(phase.load(Ordering::Acquire), SEALED);
            assert!(keys.read().unwrap().is_none());
            assert!(epoch.load(Ordering::Acquire) > old);
            let sealed = epoch.load(Ordering::Acquire);
            store
                .prepare_unseal(Box::new(Zeroizing::new([7; 32])), false)
                .unwrap();
            store.activate().unwrap();
            assert_eq!(phase.load(Ordering::Acquire), OPEN);
            assert!(epoch.load(Ordering::Acquire) >= sealed);
            assert!(epoch.load(Ordering::Acquire) > old);
            assert!(keys.read().unwrap().is_some());
            drop(store);
            assert!(keys.read().unwrap().is_none());
        }
    }

    #[test]
    fn custody_stamp_changes_on_seal_and_cannot_match_a_reopened_owner() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (directory, store) = fixture(cipher);
            let original = store.custody_stamp();
            assert!(original == store.custody_stamp());
            let path = directory.path().join("custody.sqlite");
            let identity = store.integrity.clone();
            store.begin_seal();
            store.finish_seal();
            assert!(original != store.custody_stamp());
            drop(store);
            let registry: Registry = serde_json::from_value(
                serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json"))
                    .unwrap()["registry"]
                    .clone(),
            )
            .unwrap();
            let reopened = Store::open_with_cipher(
                &path,
                Zeroizing::new([7; 32]),
                &registry,
                cipher,
                identity,
            )
            .unwrap();
            // Both fresh owners start with the same local epoch. The instance
            // binding, rather than the counter, distinguishes their custody.
            assert_eq!(original.epoch, reopened.epoch());
            assert!(original != reopened.custody_stamp());
        }
    }

    #[test]
    fn closing_owner_recovers_poisoned_key_lock_and_clears_resident_keys() {
        let (_directory, store) = fixture(StorageCipher::ChaCha20Poly1305);
        let keys = store.resident.clone();
        let worker = keys.clone();
        assert!(std::thread::spawn(move || {
            let _lock = worker.write().unwrap();
            panic!("test key-lock poisoning");
        })
        .join()
        .is_err());
        drop(store);
        assert!(keys.read().unwrap_or_else(|p| p.into_inner()).is_none());
    }
}

#[cfg(test)]
mod snapshot_path_tests {
    use super::*;
    #[test]
    fn sealed_audit_cursor_survives_restart_and_rejects_stale_publishers_and_tampering() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("delivery.sqlite");
            let registry: Registry = serde_json::from_value(
                serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json"))
                    .unwrap()["registry"]
                    .clone(),
            )
            .unwrap();
            let source = crate::test_support::identity(&path);
            let receiver = crate::integrity::Identity::test_cluster_with_recipient(
                "cursor-receiver",
                &[99],
                source.audit_recipient().clone(),
            )
            .remove(0);
            let database_id = "11".repeat(16);
            let store =
                Store::sealed_with_cipher(&path, &registry, cipher, source.clone()).unwrap();
            assert!(store
                .pending_audit_delivery(receiver.verifier(), &database_id)
                .is_err());
            store
                .audit(&serde_json::json!({"operation":"seal"}))
                .unwrap();
            store
                .audit(&serde_json::json!({"operation":"seal"}))
                .unwrap();
            store
                .provision_audit_delivery(receiver.verifier(), &database_id)
                .unwrap();
            assert!(store
                .provision_audit_delivery(receiver.verifier(), &"22".repeat(16))
                .is_err());
            let (cursor, request) = store
                .pending_audit_delivery(receiver.verifier(), &database_id)
                .unwrap()
                .unwrap();
            let (_, retry) = store
                .pending_audit_delivery(receiver.verifier(), &database_id)
                .unwrap()
                .unwrap();
            assert_ne!(request.nonce, retry.nonce);
            let receipt = crate::audit_delivery::Acknowledgement::committed(
                &receiver,
                &request,
                &database_id,
                1,
                1,
            )
            .unwrap();
            assert!(store
                .acknowledge_audit_delivery(receiver.verifier(), &cursor, &retry, &receipt)
                .is_err());
            store
                .acknowledge_audit_delivery(receiver.verifier(), &cursor, &request, &receipt)
                .unwrap();
            assert!(store
                .acknowledge_audit_delivery(receiver.verifier(), &cursor, &request, &receipt)
                .is_err());
            drop(store);
            let store = Store::sealed_with_cipher(&path, &registry, cipher, source).unwrap();
            store
                .provision_audit_delivery(receiver.verifier(), &database_id)
                .unwrap();
            let (cursor, request) = store
                .pending_audit_delivery(receiver.verifier(), &database_id)
                .unwrap()
                .unwrap();
            assert_eq!(cursor.acknowledged_sequence(), 1);
            assert_eq!(request.envelope.header.sequence, 2);
            assert_eq!(request.minimum_receiver_counter, 1);
            let receipt = crate::audit_delivery::Acknowledgement::committed(
                &receiver,
                &request,
                &database_id,
                2,
                2,
            )
            .unwrap();
            store
                .acknowledge_audit_delivery(receiver.verifier(), &cursor, &request, &receipt)
                .unwrap();
            assert!(store
                .pending_audit_delivery(receiver.verifier(), &database_id)
                .unwrap()
                .is_none());
            let db = Connection::open(&path).unwrap();
            let retained: String = db
                .query_row(
                    "SELECT receipt FROM audit_delivery_cursor WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(
                crate::audit_delivery::Acknowledgement::parse(retained.as_bytes())
                    .unwrap()
                    .counter,
                2
            );
            db.execute("DELETE FROM audit_delivery_cursor", []).unwrap();
            assert!(store
                .pending_audit_delivery(receiver.verifier(), &database_id)
                .is_err());
            assert!(store
                .provision_audit_delivery(receiver.verifier(), &database_id)
                .is_err());
        }
    }
    #[test]
    fn directory_aliases_work_but_database_file_symlinks_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let actual = root.path().join("actual");
        std::fs::create_dir(&actual).unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&actual, &alias).unwrap();
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        let path = alias.join("store.sqlite");
        let store = Store::sealed(&path, &registry, crate::test_support::identity(&path)).unwrap();
        let database = Connection::open(&path).unwrap();
        let tx = database.unchecked_transaction().unwrap();
        let identity = crate::test_support::identity(&path);
        let before = crate::state::verify(&tx, identity.verifier()).unwrap();
        tx.execute_batch(crate::schema::CLUSTER).unwrap();
        tx.execute(
            "INSERT INTO cluster_state VALUES(1,0,7,'expected-policy')",
            [],
        )
        .unwrap();
        crate::state::advance(&tx, &identity, &before).unwrap();
        tx.commit().unwrap();
        let (policy, applied, _, denials) = store.cluster_identity_view().unwrap();
        assert_eq!(policy, "expected-policy");
        assert_eq!(applied, 7);
        assert!(denials.is_empty());
        let saved = actual.join("saved.sqlite");
        std::fs::rename(actual.join("store.sqlite"), &saved).unwrap();
        std::os::unix::fs::symlink(&saved, actual.join("store.sqlite")).unwrap();
        assert!(store.cluster_identity_view().is_err());
    }
}

#[cfg(test)]
mod automatic_audit_tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    struct Fixture {
        _root: tempfile::TempDir,
        store: Arc<Store>,
        descriptor: crate::local_audit::Descriptor,
        source: Arc<crate::integrity::Identity>,
        keys: crate::audit::RecipientKeys,
    }
    impl Fixture {
        fn new(cipher: StorageCipher) -> Self {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("state.sqlite");
            let source = crate::test_support::identity(&path);
            let config = crate::test_support::config(&path);
            let keys = crate::audit::RecipientKeys::load(
                &config
                    .secret_key_file
                    .parent()
                    .unwrap()
                    .join("audit-private.json"),
            )
            .unwrap();
            let registry: Registry = serde_json::from_value(
                serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json"))
                    .unwrap()["registry"]
                    .clone(),
            )
            .unwrap();
            let store = Arc::new(
                Store::sealed_with_cipher(&path, &registry, cipher, source.clone()).unwrap(),
            );
            let (outbox, descriptor) = crate::local_audit::LocalOutbox::create(
                &root.path().join("local"),
                source.clone(),
                cipher,
                crate::local_audit::LocalOutbox::default_limits(),
                None,
            )
            .unwrap();
            store
                .attach_local_audit(crate::local_audit::Recorder::from_outbox(outbox))
                .unwrap();
            Self {
                _root: root,
                store,
                descriptor,
                source,
                keys,
            }
        }
        fn prepare(&self, initialize: bool) {
            self.store
                .prepare_unseal(Box::new(Zeroizing::new([7; 32])), initialize)
                .unwrap();
        }
        fn events(&self) -> Vec<serde_json::Value> {
            let document: serde_json::Value = serde_json::from_slice(
                &std::fs::read(self.descriptor.directory.join("denials.json")).unwrap(),
            )
            .unwrap();
            document["content"]["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|event| {
                    let event =
                        crate::audit::Envelope::parse(&serde_json::to_vec(event).unwrap()).unwrap();
                    serde_json::from_slice(&event.open(self.source.verifier(), &self.keys).unwrap())
                        .unwrap()
                })
                .collect()
        }
    }
    #[test]
    fn automatic_fault_audit_follows_parallel_drain_and_records_one_incident() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new(cipher);
            fixture.prepare(true);
            fixture.store.activate().unwrap();
            let gate = Arc::new(crate::concurrency::OperationGate::default());
            let barrier = Arc::new(Barrier::new(2));
            let workers: Vec<_> = (0..2)
                .map(|_| {
                    let store = fixture.store.clone();
                    let gate = gate.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let _ = gate.run(&store, None, false, || {
                                barrier.wait();
                                panic!("test parallel automatic fault");
                            });
                        }))
                        .is_err()
                    })
                })
                .collect();
            for worker in workers {
                assert!(worker.join().unwrap());
            }
            assert_eq!(fixture.store.state(), "faulted");
            assert!(fixture
                .store
                .resident
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .is_none());
            let events = fixture.events();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["operation"], "fault_seal");
            assert_eq!(events[0]["kind"], "automatic_key_clear");
            assert_eq!(events[0]["state"], "key_cleared");
            fixture.store.finish_seal();
            assert_eq!(fixture.events().len(), 1);
        }
    }
    #[test]
    fn prepared_unseal_cancel_is_recorded_once_and_preserved_after_later_unseal() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new(cipher);
            fixture.prepare(true);
            fixture.store.cancel_unseal();
            fixture.store.cancel_unseal();
            assert_eq!(fixture.store.state(), "sealed");
            assert!(fixture.store.resident.read().unwrap().is_none());
            let before = fixture.events();
            assert_eq!(before.len(), 1);
            assert_eq!(before[0]["operation"], "unseal_cancel");
            fixture.prepare(false);
            fixture.store.activate().unwrap();
            assert!(fixture.store.is_available());
            assert_eq!(fixture.events(), before);
        }
    }
    #[test]
    fn uncertain_hierarchy_commit_faults_and_records_local_evidence_after_key_clear() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new(cipher);
            fixture.prepare(true);
            fixture.store.activate().unwrap();
            fixture
                .store
                .lock_db()
                .unwrap()
                .reject_next_audit_commit_for_test();
            let result = fixture.store.maintain_keys(
                Operation::RotateStorage,
                &[7; 32],
                None,
                &"a".repeat(32),
                "operator",
            );
            assert_eq!(
                result.err(),
                Some("key hierarchy commit uncertain; restart and verify receipt")
            );
            assert_eq!(fixture.store.state(), "faulted");
            assert!(fixture.store.resident.read().unwrap().is_none());
            let events = fixture.events();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["operation"], "uncertain_commit_seal");
            assert_eq!(
                Policy::read(&fixture.store.lock_db().unwrap())
                    .unwrap()
                    .unwrap()
                    .active_id(),
                1
            );
        }
    }
    #[test]
    fn corrupt_local_audit_state_never_prevents_automatic_key_clear() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new(cipher);
            fixture.prepare(true);
            fixture.store.activate().unwrap();
            let path = fixture.descriptor.directory.join("denials.json");
            std::fs::write(&path, b"corrupt").unwrap();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = fixture.store.panic_guard();
                panic!("test local audit unavailable");
            }));
            assert!(result.is_err());
            assert_eq!(fixture.store.state(), "faulted");
            assert!(fixture.store.resident.read().unwrap().is_none());
            assert_eq!(std::fs::read(path).unwrap(), b"corrupt");
        }
    }
}

#[cfg(test)]
mod routing_tests {
    use super::*;

    #[test]
    fn scoped_routing_rotates_every_row_preserves_rekey_and_survives_restart() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("state.sqlite");
            let registry: Registry = serde_json::from_value(
                serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json"))
                    .unwrap()["registry"]
                    .clone(),
            )
            .unwrap();
            let identity = crate::test_support::identity(&path);
            let store = Store::open_with_cipher(
                &path,
                Zeroizing::new([7; 32]),
                &registry,
                cipher,
                identity.clone(),
            )
            .unwrap();
            let mut records = Vec::new();
            for i in 0..24 {
                let metadata = KeyMetadata {
                    tenant: format!("PRIVATE-TENANT-ROUTING-{}", i % 3),
                    id: format!("PRIVATE-KEY-ROUTING-{i}"),
                    profile: registry.profiles[0].clone(),
                    public_key: vec![i as u8; 32],
                    created_at: 1,
                    replaces: None,
                };
                let secret = vec![i as u8; 40];
                store.insert(metadata.clone(), &secret).unwrap();
                if i % 2 == 0 {
                    store.disable(&metadata.tenant, &metadata.id).unwrap();
                }
                records.push((metadata, secret, i % 2 == 0));
            }
            {
                let resident = store.resident.read().unwrap();
                let keys = resident.as_ref().unwrap();
                let version = keys.active_id();
                assert_ne!(
                    key_locator(keys, version, "ab", "c").unwrap(),
                    key_locator(keys, version, "a", "bc").unwrap()
                );
                assert_ne!(
                    tenant_locator(keys, version, "same").unwrap(),
                    key_locator(keys, version, "same", "").unwrap()
                );
                assert_ne!(
                    key_locator(keys, version, "a", "same").unwrap(),
                    key_locator(keys, version, "b", "same").unwrap()
                );
            }
            let db = Connection::open(&path).unwrap();
            let tags = || -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
                db.prepare("SELECT tenant,id,public_key_hash FROM keys ORDER BY rowid")
                    .unwrap()
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap()
            };
            let original = tags();
            assert_eq!(original.len(), 24);
            assert!(original
                .iter()
                .all(|(t, k, p)| t.len() == 48 && k.len() == 48 && p.len() == 48));
            assert_eq!(original[0].0, original[3].0);
            let columns: Vec<String> = db
                .prepare("PRAGMA table_info(keys)")
                .unwrap()
                .query_map([], |r| r.get(1))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert!(!columns.iter().any(|c| c == "disabled"));
            store
                .maintain_keys(
                    Operation::Rekey,
                    &[7; 32],
                    Some(&[8; 32]),
                    &"a".repeat(32),
                    "operator",
                )
                .unwrap();
            assert_eq!(tags(), original);
            #[cfg(feature = "test-faults")]
            {
                store
                    .inject_test_failure("record_inventory", None, None)
                    .unwrap();
                assert!(store
                    .maintain_keys(
                        Operation::RotateStorage,
                        &[8; 32],
                        None,
                        &"b".repeat(32),
                        "operator"
                    )
                    .is_err());
                store.clear_test_failure().unwrap();
                assert_eq!(tags(), original);
                for (metadata, secret, disabled) in &records {
                    let record = store.load(&metadata.tenant, &metadata.id).unwrap();
                    assert!(record.secret.as_slice() == secret.as_slice());
                    assert_eq!(record.disabled, *disabled);
                }
            }
            store
                .maintain_keys(
                    Operation::RotateStorage,
                    &[8; 32],
                    None,
                    &"c".repeat(32),
                    "operator",
                )
                .unwrap();
            let rotated = tags();
            assert_eq!(rotated.len(), original.len());
            for (old, new) in original.iter().zip(&rotated) {
                assert_ne!(old.0, new.0);
                assert_ne!(old.1, new.1);
                assert_ne!(old.2, new.2);
            }
            drop(store);
            let store = Store::open_with_cipher(
                &path,
                Zeroizing::new([8; 32]),
                &registry,
                cipher,
                identity,
            )
            .unwrap();
            for (metadata, secret, disabled) in records {
                let record = store.load(&metadata.tenant, &metadata.id).unwrap();
                assert!(record.secret.as_slice() == secret.as_slice());
                assert_eq!(record.disabled, disabled);
                assert_eq!(record.metadata.public_key, metadata.public_key);
                store.delete(&metadata.tenant, &metadata.id).unwrap();
            }
            assert!(tags().is_empty());
            for suffix in ["", "-wal", "-journal"] {
                let bytes =
                    std::fs::read(format!("{}{suffix}", path.display())).unwrap_or_default();
                for marker in [
                    b"PRIVATE-TENANT-ROUTING-".as_slice(),
                    b"PRIVATE-KEY-ROUTING-".as_slice(),
                ] {
                    assert!(!bytes.windows(marker.len()).any(|w| w == marker));
                }
            }
        }
    }
}
