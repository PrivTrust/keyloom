use crate::{
    envelope,
    profile::{Profile, Registry},
};
use fs2::FileExt;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::OpenOptionsExt;
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
        Mutex, RwLock,
    },
};
use zeroize::{Zeroize, Zeroizing};

type StoragePolicyRow = (i64, String, i64, Vec<u8>, Vec<u8>);
type StorageProbeRow = (String, String, String, Vec<u8>, Vec<u8>);

pub type StoreResult<T> = Result<T, &'static str>;
pub struct Store {
    db: Mutex<Connection>,
    wrapping: RwLock<Option<Box<Zeroizing<[u8; 32]>>>>,
    phase: AtomicU8,
    initialized: AtomicBool,
    epoch: AtomicU64,
    _exclusive: std::fs::File,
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
impl Store {
    /// Explicit-key convenience for offline tools/tests. The server uses sealed(), never this constructor.
    pub fn open(
        path: &Path,
        wrapping: Zeroizing<[u8; 32]>,
        registry: &Registry,
    ) -> StoreResult<Self> {
        let store = Self::sealed(path, registry)?;
        store.prepare_unseal(Box::new(wrapping), !store.initialized())?;
        store.activate()?;
        Ok(store)
    }
    /// Open only encrypted state and audit metadata; no key material is read from disk.
    pub fn sealed(path: &Path, registry: &Registry) -> StoreResult<Self> {
        registry.validate()?;
        let exclusive = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path.with_extension("sqlite.lock"))
            .map_err(|_| "cannot open database lock")?;
        exclusive
            .try_lock_exclusive()
            .map_err(|_| "database already in use")?;
        let _file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| "cannot open database file")?;
        let mut db = Connection::open(path).map_err(|_| "storage unavailable")?;
        let policy_exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='storage_policy')",[],|r|r.get(0)).map_err(|_|"storage unavailable")?;
        let keys_exist: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='keys')",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "storage unavailable")?;
        if !policy_exists && keys_exist {
            let count: i64 = db
                .query_row("SELECT count(*) FROM keys", [], |r| r.get(0))
                .map_err(|_| "storage unavailable")?;
            if count > 0 {
                return Err("legacy encrypted database requires explicit offline migration; never replace or discard keys");
            }
        }
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS storage_policy (singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL, cipher TEXT NOT NULL, encryptions INTEGER NOT NULL CHECK(encryptions>=1), check_nonce BLOB NOT NULL, key_check BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS audit (sequence INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS profiles (id TEXT NOT NULL, revision INTEGER NOT NULL, definition TEXT NOT NULL, PRIMARY KEY(id,revision));
            CREATE TABLE IF NOT EXISTS keys (tenant TEXT NOT NULL, id TEXT NOT NULL, metadata TEXT NOT NULL, nonce BLOB NOT NULL, encrypted BLOB NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(tenant,id));
            CREATE UNIQUE INDEX IF NOT EXISTS nonce_unique ON keys(nonce);
            CREATE UNIQUE INDEX IF NOT EXISTS public_key_unique ON keys(json_extract(metadata, '$.public_key'));")
            .map_err(|e| { eprintln!("storage schema initialization: {e}"); "storage initialization failed" })?;
        let initialized: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM storage_policy WHERE singleton=1)",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "invalid storage policy")?;
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        for p in &registry.profiles {
            let definition = serde_json::to_string(p).map_err(|_| "invalid profile")?;
            let previous: Option<String> = tx
                .query_row(
                    "SELECT definition FROM profiles WHERE id=?1 AND revision=?2",
                    params![p.id, p.revision],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| "storage unavailable")?;
            if previous.as_ref().is_some_and(|s| s != &definition) {
                return Err("profile revision is immutable; create a new revision");
            }
            tx.execute(
                "INSERT OR IGNORE INTO profiles VALUES (?1,?2,?3)",
                params![p.id, p.revision, definition],
            )
            .map_err(|_| "storage unavailable")?;
        }
        // Historical definitions must stay available, even after changing the active revision.
        let count: i64 = tx
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
            .map_err(|_| "storage unavailable")?;
        if count != registry.profiles.len() as i64 {
            return Err("historical profile revisions must be retained in configuration");
        }
        tx.commit().map_err(|_| "storage unavailable")?;
        Ok(Self {
            db: Mutex::new(db),
            wrapping: RwLock::new(None),
            phase: AtomicU8::new(SEALED),
            initialized: AtomicBool::new(initialized),
            epoch: AtomicU64::new(0),
            _exclusive: exclusive,
        })
    }
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
    pub fn initialized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }
    pub fn is_available(&self) -> bool {
        self.phase.load(Ordering::Acquire) == OPEN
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
    pub(crate) fn prepare_unseal(
        &self,
        wrapping: Box<Zeroizing<[u8; 32]>>,
        initialize: bool,
    ) -> StoreResult<()> {
        self.phase
            .compare_exchange(SEALED, UNSEALING, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "state does not permit unseal")?;
        let result = (|| {
            let mut resident = self.wrapping.write().map_err(|_| "key state unavailable")?;
            if resident.is_some() {
                return Err("key state inconsistent");
            }
            let db = self.db.lock().map_err(|_| "storage unavailable")?;
            let policy:Option<StoragePolicyRow>=db.query_row("SELECT version,cipher,encryptions,check_nonce,key_check FROM storage_policy WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(|_|"invalid storage policy")?;
            if let Some((version, cipher, used, nonce, check)) = policy {
                if initialize {
                    return Err("already initialized");
                }
                if version != 2
                    || cipher != envelope::CIPHER
                    || !(1..=envelope::MAX_ENCRYPTIONS).contains(&used)
                {
                    return Err("unsupported storage policy");
                }
                if envelope::open(&wrapping, &nonce, &check, envelope::CHECK_AAD)?.as_slice()
                    != envelope::CHECK
                {
                    return Err("wrapping key verification failed");
                }
            } else {
                if !initialize {
                    return Err("initialization required");
                }
                let count: i64 = db
                    .query_row("SELECT count(*) FROM keys", [], |r| r.get(0))
                    .map_err(|_| "storage unavailable")?;
                if count > 0 {
                    return Err("missing storage policy; recovery required");
                }
                let (nonce, check) =
                    envelope::seal(&wrapping, envelope::CHECK, envelope::CHECK_AAD)?;
                db.execute(
                    "INSERT INTO storage_policy VALUES(1,2,?1,1,?2,?3)",
                    params![envelope::CIPHER, nonce.as_slice(), check],
                )
                .map_err(|_| "storage policy initialization failed")?;
            }
            let probe: Option<StorageProbeRow> = db
                .query_row(
                    "SELECT tenant,id,metadata,nonce,encrypted FROM keys LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .map_err(|_| "storage unavailable")?;
            if let Some((tenant, id, aad, nonce, encrypted)) = probe {
                let _secret = envelope::open(&wrapping, &nonce, &encrypted, aad.as_bytes())?;
                let metadata: KeyMetadata =
                    serde_json::from_str(&aad).map_err(|_| "invalid stored record")?;
                if metadata.tenant != tenant || metadata.id != id {
                    return Err("record identity mismatch");
                }
            }
            self.initialized.store(true, Ordering::Release);
            *resident = Some(wrapping);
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
        if self
            .wrapping
            .read()
            .map_err(|_| "key state unavailable")?
            .is_none()
        {
            return Err("key state unavailable");
        }
        self.phase
            .compare_exchange(UNSEALING, OPEN, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "unseal interrupted")?;
        Ok(())
    }
    /// Stop admissions immediately, before waiting for existing operations to drain.
    pub fn begin_seal(&self) {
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
    }
    pub fn begin_shutdown(&self) {
        self.phase.store(SHUTDOWN, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }
    /// Clear a prepared/failed unlock without publishing completion of a concurrent seal.
    pub(crate) fn cancel_unseal(&self) {
        let mut key = self.wrapping.write().unwrap_or_else(|p| p.into_inner());
        wipe_wrapping(&mut key);
        let _ = self
            .phase
            .compare_exchange(UNSEALING, SEALED, Ordering::AcqRel, Ordering::Acquire);
    }
    /// Must be called only after draining operation/preflight workers through the operation gate.
    pub fn finish_seal(&self) {
        let mut key = self.wrapping.write().unwrap_or_else(|p| p.into_inner());
        wipe_wrapping(&mut key); // Zeroizing wipes the owned wrapping-key buffer here.
        let _ = self
            .phase
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |p| {
                if p == FAULTED || p == SHUTDOWN {
                    None
                } else {
                    Some(SEALED)
                }
            });
    }
    /// For exclusive lifecycle workers only. Parallel data workers must use
    /// OperationGate::run so fault sealing drains their peers before wiping keys.
    pub fn panic_guard(&self) -> PanicSeal<'_> {
        PanicSeal(self)
    }
    pub(crate) fn begin_fault(&self) {
        let _ = self
            .phase
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |phase| {
                (phase != SHUTDOWN).then_some(FAULTED)
            });
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }
    fn fault_seal(&self) {
        self.begin_fault();
        self.finish_seal();
    }
    pub fn audit(&self, event: &serde_json::Value) -> StoreResult<()> {
        let event = serde_json::to_string(event).map_err(|_| "invalid audit event")?;
        self.db
            .lock()
            .map_err(|_| "storage unavailable")?
            .execute("INSERT INTO audit (event) VALUES (?1)", [event])
            .map_err(|_| "audit persistence failed")?;
        Ok(())
    }
    pub fn insert(&self, metadata: KeyMetadata, secret: &[u8]) -> StoreResult<()> {
        let key = self.wrapping.read().map_err(|_| "key state unavailable")?;
        let wrapping = key.as_ref().ok_or("sealed")?;

        let aad = serde_json::to_string(&metadata).map_err(|_| "invalid metadata")?;
        let mut db = self.db.lock().map_err(|_| "storage unavailable")?;
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM keys WHERE tenant=?1",
                [&metadata.tenant],
                |r| r.get(0),
            )
            .map_err(|_| "storage unavailable")?;
        if count >= 10_000 {
            return Err("key quota reached");
        }
        // Persist consumption before encryption, including operations that later fail.
        // Never reuse this wrapping key for another database; the lifetime limit is per key.
        let consumed=db.execute("UPDATE storage_policy SET encryptions=encryptions+1 WHERE singleton=1 AND encryptions<?1",[envelope::MAX_ENCRYPTIONS]).map_err(|_|"storage unavailable")?;
        if consumed != 1 {
            return Err("AES-GCM wrapping-key usage limit reached; rotate storage wrapping key");
        }
        let (nonce, encrypted) = envelope::seal(wrapping, secret, aad.as_bytes())?;
        let check_nonce: Vec<u8> = db
            .query_row(
                "SELECT check_nonce FROM storage_policy WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "storage unavailable")?;
        if nonce.as_slice() == check_nonce {
            return Err("AES-GCM nonce collision detected");
        }
        let tx = db.transaction().map_err(|_| "storage unavailable")?;
        tx.execute(
            "INSERT INTO keys (tenant,id,metadata,nonce,encrypted) VALUES (?1,?2,?3,?4,?5)",
            params![
                metadata.tenant,
                metadata.id,
                aad,
                nonce.as_slice(),
                encrypted
            ],
        )
        .map_err(|_| "key persistence failed (including duplicate fingerprint)")?;
        tx.commit().map_err(|_| "storage unavailable")?;
        Ok(())
    }
    pub fn load(&self, tenant: &str, id: &str) -> StoreResult<Record> {
        let key = self.wrapping.read().map_err(|_| "key state unavailable")?;
        let wrapping = key.as_ref().ok_or("sealed")?;

        let db = self.db.lock().map_err(|_| "storage unavailable")?;
        let row: Option<(String, Vec<u8>, Vec<u8>, bool)> = db
            .query_row(
                "SELECT metadata,nonce,encrypted,disabled FROM keys WHERE tenant=?1 AND id=?2",
                params![tenant, id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|_| "storage unavailable")?;
        let (aad, nonce, encrypted, disabled) = row.ok_or("not found")?;
        let secret = envelope::open(wrapping, &nonce, &encrypted, aad.as_bytes())?;
        let metadata: KeyMetadata =
            serde_json::from_str(&aad).map_err(|_| "invalid stored record")?;
        if metadata.tenant != tenant || metadata.id != id {
            return Err("record identity mismatch");
        }
        Ok(Record {
            metadata,
            secret,
            disabled,
        })
    }
    pub fn disable(&self, tenant: &str, id: &str) -> StoreResult<()> {
        self.db
            .lock()
            .map_err(|_| "storage unavailable")?
            .execute(
                "UPDATE keys SET disabled=1 WHERE tenant=?1 AND id=?2",
                params![tenant, id],
            )
            .map_err(|_| "storage unavailable")?;
        Ok(())
    }
    pub fn delete(&self, tenant: &str, id: &str) -> StoreResult<()> {
        self.db
            .lock()
            .map_err(|_| "storage unavailable")?
            .execute(
                "DELETE FROM keys WHERE tenant=?1 AND id=?2",
                params![tenant, id],
            )
            .map_err(|_| "storage unavailable")?;
        Ok(())
    }
}

const SEALED: u8 = 0;
const OPEN: u8 = 1;
const SEALING: u8 = 2;
const UNSEALING: u8 = 3;
const SHUTDOWN: u8 = 4;
const FAULTED: u8 = 5;
pub struct PanicSeal<'a>(&'a Store);
impl Drop for PanicSeal<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.fault_seal();
        }
    }
}
fn wipe_wrapping(slot: &mut Option<Box<Zeroizing<[u8; 32]>>>) {
    if let Some(key) = slot.as_mut() {
        key.as_mut().zeroize();
    } // wipe the resident allocation before moving/freeing it
    drop(slot.take());
}
impl Drop for Store {
    fn drop(&mut self) {
        self.phase.store(SHUTDOWN, Ordering::Release);
        wipe_wrapping(self.wrapping.get_mut().unwrap_or_else(|p| p.into_inner()));
    }
}
