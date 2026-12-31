use super::{Command, Config, Result};
use fs2::FileExt;
use prost::Message as Proto;
use raft::{
    eraftpb::{Entry, HardState, Snapshot},
    storage::{GetEntriesContext, MemStorage},
    RaftState, Storage, StorageError,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::{
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock, Weak,
    },
    time::{Duration, Instant},
};

mod backup;
mod configuration;
mod enrollment;
mod replay;
mod revocation;
pub(crate) mod rollover;

type RoleCertificate = super::authority::enrollment::application::installation::recovery::activation::snapshot::publication::service::Certificate;

pub(in crate::cluster) struct AdmittedOpen<'a> {
    pub certificate: Arc<RoleCertificate>,
    pub node_lock: std::fs::File,
    pub identity_policy: &'a str,
}
struct OpeningAuthority<'a> {
    runtime: Option<&'a super::authority::runtime::Runtime>,
    admitted: Option<(Arc<RoleCertificate>, std::fs::File)>,
}

type InspectionSchemaObject = (String, String, String, Option<String>);
struct Inner {
    verification: Arc<super::authority::runtime::Cached>,
    log: Connection,
    state: Connection,
    snapshot: Snapshot,
    force_snapshot: bool,
    _lock: std::fs::File,
}
struct SnapshotStagingFile {
    path: String,
    file: std::fs::File,
}
impl Drop for SnapshotStagingFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
struct SnapshotSource {
    source: Connection,
    _staging: SnapshotStagingFile,
}
#[derive(Clone)]
pub(super) struct Persistent {
    application_root: crate::admission::ApplicationRoot,
    authority: super::authority::runtime::Expected,
    integrity: Arc<crate::integrity::Identity>,
    seed: Arc<crate::integrity::Trust>,
    admitted: Option<Arc<RoleCertificate>>,
    mem: MemStorage,
    inner: Arc<Mutex<Inner>>,
    verification_view: Arc<RwLock<Arc<super::authority::runtime::Cached>>>,
    peer_view: Arc<tokio::sync::watch::Sender<Option<Arc<super::peer_authority::View>>>>,
    peer_config: Arc<Config>,
    peer_manifest: Arc<str>,
    membership_closed: Arc<AtomicBool>,
    snapshot: Arc<RwLock<Snapshot>>,
}
/// A weak handle cannot retain voting ownership after the consensus worker exits.
pub(super) struct ApplicationView {
    root: crate::admission::ApplicationRoot,
    owner: Weak<Mutex<Inner>>,
    verification: Weak<RwLock<Arc<super::authority::runtime::Cached>>>,
    membership_closed: Arc<AtomicBool>,
}
impl ApplicationView {
    fn require_live_membership(&self) -> Result<()> {
        if self.membership_closed.load(Ordering::Acquire) {
            Err("local membership owner is closed")
        } else {
            Ok(())
        }
    }
    pub(super) fn readiness_state(
        &self,
        deadline: Instant,
        observation: &super::peer_authority::Observation,
        target: u64,
    ) -> Result<super::readiness::State> {
        self.with_owner(deadline, |inner| {
            let tx = sql(inner.state.unchecked_transaction())?;
            let head = inner.verification.verify(&tx)?;
            observation.require_application(&tx)?;
            let current = super::authority::view::Current::load(&tx)?
                .ok_or("readiness requires rooted membership")?;
            let target = current.readiness_target(target)?;
            let applied_index = sql(tx.query_row(
                "SELECT applied FROM cluster_state WHERE singleton=1",
                [],
                read_index,
            ))?;
            observation.require_application(&tx)?;
            Ok(super::readiness::State {
                applied_index,
                head: head.stamp(),
                target,
            })
        })
    }
    pub(super) fn require_root(&self, root: &crate::admission::ApplicationRoot) -> Result<()> {
        self.require_live_membership()?;
        let _owner = self
            .owner
            .upgrade()
            .ok_or("Raft application owner closed")?;
        self.root.require_same(root)
    }
    pub(super) fn observe<T>(
        &self,
        deadline: Instant,
        inspect: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.with_owner(deadline, |_| inspect())
    }
    pub(super) fn verification(
        &self,
        deadline: Instant,
    ) -> Result<Arc<super::authority::runtime::Cached>> {
        self.require_live_membership()?;
        // Checking liveness must not reacquire the application mutex: observers
        // intentionally hold it while reading through the local database.
        let _owner = self
            .owner
            .upgrade()
            .ok_or("Raft application owner closed")?;
        let view = self
            .verification
            .upgrade()
            .ok_or("Raft verification view closed")?;
        loop {
            if Instant::now() >= deadline {
                return Err("Raft verification observation expired");
            }
            match view.try_read() {
                Ok(current) => {
                    self.require_live_membership()?;
                    return Ok(current.clone());
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err("Raft verification view poisoned")
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(2))
                }
            }
        }
    }
    fn with_owner<T>(
        &self,
        deadline: Instant,
        inspect: impl FnOnce(&Inner) -> Result<T>,
    ) -> Result<T> {
        self.require_live_membership()?;
        let inner = self
            .owner
            .upgrade()
            .ok_or("Raft application owner closed")?;
        let guard = loop {
            if Instant::now() >= deadline {
                return Err("Raft application observation expired");
            }
            match inner.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(_)) => return Err("Raft storage poisoned"),
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(2))
                }
            }
        };
        self.require_live_membership()?;
        inspect(&guard)
    }
}
fn read_index(row: &rusqlite::Row<'_>) -> rusqlite::Result<u64> {
    u64::try_from(row.get::<_, i64>(0)?).map_err(|_| rusqlite::Error::InvalidQuery)
}
fn index(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| "Raft index exhausted")
}
fn sql<T>(r: rusqlite::Result<T>) -> Result<T> {
    r.map_err(|_| "Raft durable storage failed")
}
fn bytes<T: Proto>(v: &T) -> Result<Vec<u8>> {
    Ok(v.encode_to_vec())
}
/// Replicated statements operate inside the transaction owned by apply. They
/// cannot commit it, create nested transaction scopes or change connection policy.
struct MutationConnection<'a> {
    db: &'a mut Connection,
    active: Arc<std::sync::atomic::AtomicBool>,
}
impl<'a> MutationConnection<'a> {
    fn new(db: &'a mut Connection) -> Result<Self> {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        let active = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let enabled = active.clone();
        sql(
            db.authorizer(Some(move |context: AuthContext<'_>| match context.action {
                AuthAction::Transaction { .. }
                | AuthAction::Savepoint { .. }
                | AuthAction::Attach { .. }
                | AuthAction::Detach { .. }
                | AuthAction::Pragma { .. }
                    if enabled.load(std::sync::atomic::Ordering::Acquire) =>
                {
                    Authorization::Deny
                }
                _ => Authorization::Allow,
            })),
        )?;
        Ok(Self { db, active })
    }
}
impl Drop for MutationConnection<'_> {
    fn drop(&mut self) {
        use rusqlite::hooks::{AuthContext, Authorization};
        let _ = self
            .db
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    }
}
struct MutationScope(Arc<std::sync::atomic::AtomicBool>);
impl MutationScope {
    fn new(active: Arc<std::sync::atomic::AtomicBool>) -> Self {
        active.store(true, std::sync::atomic::Ordering::Release);
        Self(active)
    }
}
impl Drop for MutationScope {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}
impl Persistent {
    pub(in crate::cluster) fn raise_service_minimum(
        &mut self,
        certificate: Arc<RoleCertificate>,
    ) -> Result<()> {
        self.require_admitted_owner()?;
        certificate.require_root(&self.application_root)?;
        certificate.require_context_for_store(&self.integrity, &self.peer_config)?;
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let verification = {
            let tx = sql(inner.state.unchecked_transaction())?;
            let (state, _) = certificate.verify_state(&tx, &self.integrity, &self.peer_config)?;
            certificate.require_read_role(&tx, &self.integrity)?;
            Arc::new(certificate.protect_cache(state.cache(&tx)?))
        };
        inner.verification = verification.clone();
        *self
            .verification_view
            .write()
            .map_err(|_| "Raft verification view poisoned")? = verification;
        self.admitted = Some(certificate);
        Ok(())
    }
    fn durable_hard_state(
        &self,
        log: &Connection,
        trust: &crate::integrity::Trust,
        applied: u64,
    ) -> Result<HardState> {
        super::hard_state::read(
            log,
            trust,
            self.application_root.admission(),
            &self.peer_manifest,
            applied,
        )?
        .ok_or("signed Raft hard state missing; explicit recovery required")
    }
    fn hard_update(&self, inner: &Inner, next: Option<&HardState>) -> Result<Option<Vec<u8>>> {
        self.require_live_membership()?;
        self.application_root.require_current()?;
        let tx = sql(inner.state.unchecked_transaction())?;
        inner.verification.verify(&tx)?;
        let applied = sql(tx.query_row(
            "SELECT applied FROM cluster_state WHERE singleton=1",
            [],
            read_index,
        ))?;
        let previous = self.durable_hard_state(&inner.log, &inner.verification.trust, applied)?;
        next.map(|next| {
            super::hard_state::require_progress(&previous, next)?;
            super::hard_state::seal(
                &self.integrity,
                &inner.verification.trust,
                self.application_root.admission(),
                &self.peer_manifest,
                applied,
                next,
            )
        })
        .transpose()
    }
    fn checked_state(
        authority: &super::authority::runtime::Expected,
        seed: &crate::integrity::Trust,
        admitted: Option<&RoleCertificate>,
        db: &Connection,
        runtime: Option<&super::authority::runtime::Runtime>,
    ) -> Result<super::authority::runtime::Persisted> {
        let persisted = authority.persisted(db, seed, runtime)?;
        if let Some(certificate) = admitted {
            let applied = sql(db.query_row(
                "SELECT applied FROM cluster_state WHERE singleton=1",
                [],
                read_index,
            ))?;
            certificate.require_minimum(&persisted, applied)?;
        }
        Ok(persisted)
    }
    fn verified(&self, db: &Connection) -> Result<super::authority::runtime::Persisted> {
        if let Some(certificate) = &self.admitted {
            certificate.require_context_for_store(&self.integrity, &self.peer_config)?;
        }
        Self::checked_state(
            &self.authority,
            &self.seed,
            self.admitted.as_deref(),
            db,
            None,
        )
    }
    fn cache_for(
        certificate: Option<&RoleCertificate>,
        persisted: &super::authority::runtime::Persisted,
        db: &Connection,
    ) -> Result<super::authority::runtime::Cached> {
        let cache = persisted.cache(db)?;
        Ok(match certificate {
            Some(certificate) => certificate.protect_cache(cache),
            None => cache,
        })
    }
    fn cache(
        &self,
        persisted: &super::authority::runtime::Persisted,
        db: &Connection,
    ) -> Result<super::authority::runtime::Cached> {
        Self::cache_for(self.admitted.as_deref(), persisted, db)
    }
    pub(in crate::cluster) fn require_admitted_owner(&self) -> Result<()> {
        let certificate = self
            .admitted
            .as_ref()
            .ok_or("role storage admission missing")?;
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        certificate.require_root(&self.application_root)?;
        certificate.require_context_for_store(&self.integrity, &self.peer_config)?;
        certificate.require_node_owner(&self.peer_config, &inner._lock)?;
        Ok(())
    }
    pub(super) fn verification(&self) -> Result<Arc<super::authority::runtime::Cached>> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| "Raft storage poisoned")?
            .verification
            .clone())
    }
    pub(super) fn transport_config(&self, config: Config) -> Result<Config> {
        self.require_live_membership()?;
        if config.node_id != self.integrity.node_id() {
            return Err("Raft transport local machine mismatch");
        }
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let tx = sql(inner.state.unchecked_transaction())?;
        inner.verification.verify(&tx)?;
        if self.admitted.is_some() {
            self.verified(&tx)?;
        }
        self.authority.transport(&tx, &self.seed, config)
    }
    pub(super) fn application_view(&self) -> ApplicationView {
        ApplicationView {
            root: self.application_root.clone(),
            owner: Arc::downgrade(&self.inner),
            verification: Arc::downgrade(&self.verification_view),
            membership_closed: self.membership_closed.clone(),
        }
    }
    #[cfg(test)]
    pub fn open(
        config: &Config,
        database: &Path,
        manifest: &str,
        bootstrap: bool,
        integrity: Arc<crate::integrity::Identity>,
    ) -> Result<Self> {
        Self::open_checked(
            config,
            database,
            manifest,
            bootstrap,
            integrity,
            None,
            || Ok(()),
        )
    }
    pub(super) fn open_checked(
        config: &Config,
        database: &Path,
        manifest: &str,
        bootstrap: bool,
        integrity: Arc<crate::integrity::Identity>,
        root: Option<&super::authority::runtime::Runtime>,
        check: impl Fn() -> Result<()>,
    ) -> Result<Self> {
        Self::open_with(
            config,
            database,
            manifest,
            bootstrap,
            integrity,
            OpeningAuthority {
                runtime: root,
                admitted: None,
            },
            check,
        )
    }
    pub(in crate::cluster) fn open_admitted(
        config: &Config,
        integrity: Arc<crate::integrity::Identity>,
        store: &crate::store::Store,
        admission: AdmittedOpen<'_>,
    ) -> Result<Self> {
        let AdmittedOpen {
            certificate,
            node_lock,
            identity_policy,
        } = admission;
        certificate.require_pending_quarantine()?;
        certificate.require_node_owner(config, &node_lock)?;
        store.admitted_opening_observation(&certificate, config, identity_policy)?;
        let runtime = certificate.runtime(config, identity_policy)?;
        let database = certificate.application_path().to_owned();
        let manifest = certificate.manifest().to_owned();
        let deadline = Instant::now() + Duration::from_secs(120);
        let owner = Self::open_with(
            config,
            &database,
            &manifest,
            false,
            integrity,
            OpeningAuthority {
                runtime: Some(&runtime),
                admitted: Some((certificate, node_lock)),
            },
            || {
                if Instant::now() >= deadline {
                    Err("role storage opening budget exhausted")
                } else {
                    Ok(())
                }
            },
        )?;
        store.require_admitted_application(&owner.application_root)?;
        owner.require_admitted_owner()?;
        Ok(owner)
    }
    fn open_with(
        config: &Config,
        database: &Path,
        manifest: &str,
        bootstrap: bool,
        integrity: Arc<crate::integrity::Identity>,
        opening: OpeningAuthority<'_>,
        check: impl Fn() -> Result<()>,
    ) -> Result<Self> {
        let OpeningAuthority {
            runtime: root,
            admitted,
        } = opening;
        let (admitted, held_lock) = match admitted {
            Some((certificate, lock)) => (Some(certificate), Some(lock)),
            None => (None, None),
        };
        let seed = Arc::new(match &admitted {
            Some(certificate) => certificate.founding_seed().clone(),
            None => integrity.verifier().clone(),
        });
        check()?;
        if config.authority.is_some() && root.is_none() {
            return Err("rooted storage requires verified startup policy");
        }
        let authority = super::authority::runtime::Expected::new(config);
        if let Some(certificate) = &admitted {
            certificate.require_context_for_store(&integrity, config)?;
            certificate.require_pending_quarantine()?;
        } else {
            crate::quarantine::reject(&config.directory)?;
            crate::quarantine::reject(database)?;
        }
        let meta = std::fs::symlink_metadata(&config.directory)
            .map_err(|_| "Raft directory unavailable")?;
        if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
            return Err("Raft directory must be a private mode-0700 directory");
        }
        let application_guard = match &admitted {
            Some(certificate) => certificate.binding().clone(),
            None => crate::admission::admit_service(database, &integrity)?,
        };
        check()?;
        application_guard.validate(
            crate::admission::Kind::Service,
            &config.cluster_id,
            config.node_id,
        )?;
        let application_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(database)
            .map_err(|_| "Raft application file unavailable")?;
        let application_root = crate::admission::ApplicationRoot::capture(
            database,
            &application_file,
            application_guard.clone(),
        )?;
        if let Some(certificate) = &admitted {
            certificate.require_root(&application_root)?;
        }
        let directory = config
            .directory
            .canonicalize()
            .map_err(|_| "Raft directory unavailable")?;
        let log_path = directory.join("raft.sqlite");
        let node_path = directory.join("node.lock");
        let had_lock = std::fs::symlink_metadata(&node_path).is_ok();
        let had_log = std::fs::symlink_metadata(&log_path).is_ok();
        let lock = match held_lock {
            Some(file) => file,
            None => std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&node_path)
                .map_err(|_| "Raft lock unavailable")?,
        };
        lock.try_lock_exclusive()
            .map_err(|_| "Raft directory already owned")?;
        // A coordinator may have completed quiescence between the initial read
        // and this lock acquisition. Recheck while holding the component lock.
        if let Some(certificate) = &admitted {
            certificate.require_context_for_store(&integrity, config)?;
            certificate.require_node_owner(config, &lock)?;
        } else if crate::admission::admit_service(database, &integrity)? != application_guard {
            return Err("Raft admission binding changed during startup");
        }
        check()?;

        let expected_anchor = crate::admission::node_anchor(&application_guard)?;
        if !had_lock && !had_log {
            use std::io::Write;
            (&lock)
                .write_all(&expected_anchor)
                .map_err(|_| "Raft admission anchor write failed")?;
            lock.sync_all()
                .map_err(|_| "Raft admission anchor sync failed")?;
            std::fs::File::open(&config.directory)
                .and_then(|f| f.sync_all())
                .map_err(|_| "Raft directory sync failed")?;
        } else {
            if !had_lock
                || !had_log
                || crate::integrity::read_file(&node_path, true)?.as_slice()
                    != expected_anchor.as_slice()
            {
                return Err(
                    "Raft admission anchor missing or mismatched; explicit recovery required",
                );
            }
            if std::fs::metadata(&log_path)
                .map_err(|_| "Raft log unavailable")?
                .len()
                == 0
            {
                return Err("Raft log truncated; explicit recovery required");
            }
        }
        if std::fs::symlink_metadata(&log_path).is_ok_and(|m| !m.is_file()) {
            return Err("invalid Raft database file");
        }
        if had_log {
            let metadata =
                std::fs::symlink_metadata(&log_path).map_err(|_| "role Raft log unavailable")?;
            use std::os::unix::fs::MetadataExt;
            if !metadata.is_file()
                || metadata.nlink() != 1
                || metadata.uid() != rustix::process::geteuid().as_raw()
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err("role Raft log custody invalid");
            }
            let read = sql(Connection::open_with_flags(
                &log_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            ))?;
            sql(read.execute_batch("PRAGMA trusted_schema=OFF; BEGIN DEFERRED"))?;
            verify_log_schema(&read)?;
            let expected =
                crate::admission::raft_identity(config.node_id, manifest, &application_guard)?;
            let stored: Vec<u8> = sql(read.query_row(
                "SELECT value FROM meta WHERE key='identity' AND length(value)<=16384",
                [],
                |row| row.get(0),
            ))?;
            if stored != expected {
                return Err("role Raft identity differs from admitted application");
            }
            let application = sql(Connection::open_with_flags(
                application_root.path(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            ))?;
            let state = sql(application.unchecked_transaction())?;
            let (trust, applied) = if crate::schema::verify(&state)? {
                let verified =
                    Self::checked_state(&authority, &seed, admitted.as_deref(), &state, root)?;
                verified.require_local(&state, &integrity)?;
                (
                    verified.trust,
                    sql(state.query_row(
                        "SELECT applied FROM cluster_state WHERE singleton=1",
                        [],
                        read_index,
                    ))?,
                )
            } else {
                crate::state::assert_initial_cluster_store(&state, &integrity)?;
                (seed.as_ref().clone(), 0)
            };
            super::hard_state::read(&read, &trust, &application_guard, manifest, applied)?
                .ok_or("signed Raft hard state missing; explicit recovery required")?;
        }
        let mut flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
        if !had_log {
            flags |= rusqlite::OpenFlags::SQLITE_OPEN_CREATE;
        }
        let log = sql(Connection::open_with_flags(&log_path, flags))?;
        sql(log.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS entries(idx INTEGER PRIMARY KEY,data BLOB NOT NULL);",
        ))?;
        std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "cannot protect Raft database")?;
        let previous: Option<Vec<u8>> = sql(log
            .query_row("SELECT value FROM meta WHERE key='identity'", [], |r| {
                r.get(0)
            })
            .optional())?;
        let identity =
            crate::admission::raft_identity(config.node_id, manifest, &application_guard)?;
        if previous.as_ref().is_some_and(|v| v != &identity) {
            return Err("Raft node identity or cluster manifest changed");
        }
        let state = sql(Connection::open_with_flags(
            application_root.path(),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ))?;
        application_root.require_current()?;
        let clustered = crate::schema::verify(&state)?;
        sql(state.busy_timeout(Duration::from_secs(5)))?;
        sql(state.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA secure_delete=ON; PRAGMA synchronous=FULL",
        ))?;
        let page_size: i64 = sql(state.query_row("PRAGMA page_size", [], |r| r.get(0)))?;
        let page_limit: i64 = sql(state.query_row("PRAGMA max_page_count=8186", [], |r| r.get(0)))?;
        if page_size != 4096 || page_limit > 8186 {
            return Err("Raft state exceeds supported SQLite snapshot size");
        }
        let incoming = config.directory.join("raft.sqlite.incoming");
        if let Ok(meta) = std::fs::symlink_metadata(&incoming) {
            if !meta.is_file() {
                return Err("invalid snapshot staging file");
            }
            std::fs::remove_file(incoming)
                .map_err(|_| "cannot remove abandoned snapshot staging")?;
        }
        let state_tx = sql(state.unchecked_transaction())?;
        let before = if clustered {
            let persisted =
                Self::checked_state(&authority, &seed, admitted.as_deref(), &state_tx, root)?;
            persisted.require_local(&state_tx, &integrity)?;
            persisted.head
        } else {
            crate::state::verify(&state_tx, integrity.verifier())?
        };
        check()?;
        if !clustered {
            crate::state::assert_initial_cluster_store(&state_tx, &integrity)?;
        }
        if previous.is_none() {
            if !bootstrap {
                return Err("Raft voting state missing; explicit first-cluster bootstrap required; never rebootstrap a lost voter in a live cluster");
            }
            if clustered {
                return Err("Raft voting state missing from an existing signed cluster store; explicit recovery required");
            }
            let initialized: bool = sql(state_tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM storage_policy)",
                [],
                |r| r.get(0),
            ))?;
            if initialized {
                return Err("new Raft nodes require fresh storage; existing encrypted databases are never overwritten");
            }
            let genesis = super::hard_state::seal(
                &integrity,
                &seed,
                &application_guard,
                manifest,
                0,
                &HardState::default(),
            )?;
            let initial = sql(log.unchecked_transaction())?;
            sql(initial.execute("INSERT INTO meta VALUES('identity',?1)", [identity]))?;
            sql(initial.execute("INSERT INTO meta VALUES('hard',?1)", [genesis]))?;
            sql(initial.commit())?;
        }
        if !clustered {
            if !bootstrap {
                return Err("initial signed cluster conversion requires explicit bootstrap");
            }
            let initialized: bool = sql(state_tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM storage_policy)",
                [],
                |r| r.get(0),
            ))?;
            if initialized {
                return Err("cluster conversion requires fresh uninitialized customer storage");
            }
            sql(state_tx.execute_batch(crate::schema::CLUSTER))?;
            sql(state_tx.execute("INSERT INTO cluster_state VALUES(1,0,0,'')", []))?;
            let configuration =
                super::membership::Configuration::fixed(config.peers.iter().map(|p| p.id))?;
            configuration.require_fixed(&integrity.node_ids())?;
            super::membership::Applied::initialize(&state_tx, &configuration)?;
            super::authority::runtime::Stored::initialize(&state_tx, root)?;
            crate::state::advance(&state_tx, &integrity, &before)?;
        }
        let membership = super::membership::Applied::load(&state_tx)?;
        let persisted =
            Self::checked_state(&authority, &seed, admitted.as_deref(), &state_tx, root)?;
        let verification = Self::cache_for(admitted.as_deref(), &persisted, &state_tx)?;
        let current_trust = persisted.trust.clone();
        let applied: u64 =
            sql(state_tx.query_row("SELECT applied FROM cluster_state", [], read_index))?;
        let mut replay = replay::Verifier::new(persisted, applied);
        check()?;
        sql(state_tx.commit())?;
        let mem = MemStorage::new_with_conf_state(membership.configuration().to_raft());
        let snapshot = Self::read::<Snapshot>(&log, "snapshot")?.unwrap_or_default();
        if !snapshot.is_empty() {
            Self::snapshot_payload_with(&current_trust, &snapshot, config.authority.is_some())?;
            mem.wl()
                .apply_snapshot(snapshot.clone())
                .map_err(|_| "invalid persisted Raft snapshot")?;
        }
        let mut query = sql(log.prepare("SELECT idx,length(data),data FROM entries ORDER BY idx"))?;
        let encoded = sql(query.query_map([], |r| {
            let len: i64 = r.get(1)?;
            if !(0..=crate::integrity::MAX_ARTIFACT_BYTES as i64).contains(&len) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok((read_index(r)?, r.get::<_, Vec<u8>>(2)?))
        }))?;
        let mut entries = Vec::new();
        for entry in encoded {
            check()?;
            let (idx, encoded) = sql(entry)?;
            let (payload, owner) = replay.trust().open_capsule(
                crate::integrity::Purpose::RaftEntry,
                idx,
                &[],
                &encoded,
            )?;
            if owner != config.node_id {
                return Err("Raft log machine owner mismatch");
            }
            let entry = Entry::decode(payload).map_err(|_| "invalid persisted Raft entry")?;
            if entry.index != idx {
                return Err("Raft log position mismatch");
            }
            replay.entry(&entry)?;
            if entry.index > snapshot.get_metadata().index {
                entries.push(entry);
            }
        }
        drop(query);
        check()?;
        mem.wl()
            .append(&entries)
            .map_err(|_| "invalid persisted Raft log")?;
        let hard =
            super::hard_state::read(&log, &current_trust, &application_guard, manifest, applied)?
                .ok_or("signed Raft hard state missing; explicit recovery required")?;
        let durable_floor = applied.max(snapshot.get_metadata().index);
        if hard.commit < durable_floor
            || hard.commit
                > mem
                    .last_index()
                    .map_err(|_| "Raft log boundary unavailable")?
            || hard.term
                < mem
                    .term(durable_floor)
                    .map_err(|_| "Raft applied term unavailable")?
        {
            return Err("signed Raft hard state conflicts with durable application or log");
        }
        mem.wl().set_hardstate(hard);
        let applied: u64 =
            sql(state.query_row("SELECT applied FROM cluster_state", [], read_index))?;
        let verification = Arc::new(verification);
        let value = Self {
            application_root,
            authority,
            integrity,
            seed,
            admitted,
            mem,
            inner: Arc::new(Mutex::new(Inner {
                verification: verification.clone(),
                log,
                state,
                snapshot: snapshot.clone(),
                force_snapshot: applied > snapshot.get_metadata().index,
                _lock: lock,
            })),
            snapshot: Arc::new(RwLock::new(snapshot.clone())),
            verification_view: Arc::new(RwLock::new(verification)),
            peer_view: Arc::new(tokio::sync::watch::channel(None).0),
            peer_config: Arc::new(config.clone()),
            peer_manifest: manifest.into(),
            membership_closed: Arc::new(AtomicBool::new(false)),
        };
        if !snapshot.is_empty() {
            let staged = value.stage_snapshot(&snapshot)?;
            if applied < snapshot.get_metadata().index {
                value.install_staged(&snapshot, staged)?;
            }
        }
        if value.applied() > value.mem.rl().hard_state().commit {
            return Err("applied state exceeds durable Raft commit");
        }
        // Applying an older retained snapshot must not replace the newer
        // configuration already committed in the signed application state.
        let configuration = {
            let inner = value.inner.lock().map_err(|_| "Raft storage poisoned")?;
            let tx = sql(inner.state.unchecked_transaction())?;
            value.verified(&tx)?;
            let applied = super::membership::Applied::load(&tx)?;
            applied.configuration().to_raft()
        };
        value.mem.wl().set_conf_state(configuration);
        value.application_root.require_current()?;
        value.require_live_membership()?;
        Ok(value)
    }
    fn read<T: Proto + Default>(db: &Connection, key: &str) -> Result<Option<T>> {
        let size: Option<i64> = sql(db
            .query_row("SELECT length(value) FROM meta WHERE key=?1", [key], |r| {
                r.get(0)
            })
            .optional())?;
        let limit = if key == "snapshot" {
            crate::integrity::MAX_ARTIFACT_BYTES as i64 + 4096
        } else {
            4096
        };
        if size.is_some_and(|s| s < 0 || s > limit) {
            return Err("Raft metadata exceeds size limit");
        }
        let value: Option<Vec<u8>> = sql(db
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .optional())?;
        value
            .map(|v| T::decode(v.as_slice()).map_err(|_| "invalid durable Raft metadata"))
            .transpose()
    }
    pub fn key_version(&self) -> Result<u32> {
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        self.require_live_membership()?;
        let tx = sql(inner.state.unchecked_transaction())?;
        inner.verification.verify(&tx)?;
        Ok(sql(tx
            .query_row(
                "SELECT active_key FROM storage_policy WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional())?
        .unwrap_or(0))
    }
    pub fn applied(&self) -> u64 {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner
            .state
            .query_row("SELECT applied FROM cluster_state", [], read_index)
            .unwrap_or(u64::MAX)
    }
    pub fn persist(&self, ready: &raft::Ready) -> Result<()> {
        // Validate both origin and the entire staged SQLite schema before
        // replacing durable log/snapshot state or retiring any entries.
        let staged = if ready.snapshot().is_empty() {
            None
        } else {
            Some(self.stage_snapshot(ready.snapshot())?)
        };
        for entry in ready.entries() {
            self.require_runtime_entry(entry)?;
        }
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let hard = self.hard_update(&inner, ready.hs())?;
        let tx = sql(inner.log.transaction())?;
        if let Some(first) = ready.entries().first() {
            sql(tx.execute("DELETE FROM entries WHERE idx>=?1", [index(first.index)?]))?;
        }
        for entry in ready.entries() {
            let encoded = self.integrity.seal_capsule(
                crate::integrity::Purpose::RaftEntry,
                entry.index,
                &[],
                &bytes(entry)?,
            )?;
            sql(tx.execute(
                "INSERT INTO entries VALUES(?1,?2)",
                params![index(entry.index)?, encoded],
            ))?;
        }
        if let Some(hard) = hard {
            sql(tx.execute("UPDATE meta SET value=?1 WHERE key='hard'", [hard]))?;
        }
        if !ready.snapshot().is_empty() {
            sql(tx.execute(
                "INSERT OR REPLACE INTO meta VALUES('snapshot',?1)",
                [bytes(ready.snapshot())?],
            ))?;
            sql(tx.execute(
                "DELETE FROM entries WHERE idx<=?1",
                [index(ready.snapshot().get_metadata().index)?],
            ))?;
        }
        sql(tx.commit())?;
        drop(inner);
        if let Some(staged) = staged {
            self.install_staged(ready.snapshot(), staged)?;
            self.mem
                .wl()
                .apply_snapshot(ready.snapshot().clone())
                .map_err(|_| "Raft snapshot application failed")?;
        }
        self.mem
            .wl()
            .append(ready.entries())
            .map_err(|_| "Raft log application failed")?;
        if let Some(hard) = ready.hs() {
            self.mem.wl().set_hardstate(hard.clone());
        }
        Ok(())
    }
    pub fn commit_to(&self, index: u64) -> Result<()> {
        let mut hard = self.mem.rl().hard_state().clone();
        hard.commit = index;
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let encoded = self
            .hard_update(&inner, Some(&hard))?
            .ok_or("hard-state update unavailable")?;
        sql(inner
            .log
            .execute("UPDATE meta SET value=?1 WHERE key='hard'", [encoded]))?;
        self.mem.wl().set_hardstate(hard);
        Ok(())
    }
    pub fn apply(&self, index: u64, command: Option<&Command>) -> Result<Result<()>> {
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        self.require_live_membership()?;
        let verification = inner.verification.clone();
        let connection = MutationConnection::new(&mut inner.state)?;
        let active = connection.active.clone();
        let tx = sql(connection.db.transaction())?;
        let before = verification.verify(&tx)?;
        let authorization_before = crate::authorization_state::Boundary::capture(&tx)?;
        let membership_before = super::membership::Applied::load(&tx)?;
        let authority_before = super::authority::runtime::Stored::load(&tx)?;
        let view_before = super::authority::view::Current::load(&tx)?;
        let chain_before = super::authority::durable::Stored::load(&tx)?;
        let receipts_before = super::authority::application::receipt_inventory(&tx)?;
        let (version, applied): (i64, i64) = sql(tx.query_row(
            "SELECT version,applied FROM cluster_state",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ))?;
        if index <= applied as u64 {
            return Ok(Ok(()));
        }
        if index != applied as u64 + 1 {
            return Err("Raft application order mismatch");
        }
        let mut outcome = Ok(());
        let mut lifecycle = false;
        if let Some(Command::Sql {
            version: expected,
            statements,
            transition,
        }) = command
        {
            if *expected != version || transition.before != before.stamp() {
                outcome = Err("replicated state changed; retry operation");
            } else {
                if version == i64::MAX {
                    return Err("replicated state version exhausted");
                }
                transition.authenticate(&verification.trust, false)?;
                {
                    let _scope = MutationScope::new(active.clone());
                    for statement in statements {
                        lifecycle |= statement.starts_with("UPDATE storage_policy SET root_nonce");
                        if !["INSERT ", "UPDATE ", "DELETE "]
                            .iter()
                            .any(|p| statement.starts_with(p))
                        {
                            return Err("invalid replicated SQL operation");
                        }
                        sql(tx.execute_batch(statement))?;
                    }
                }
                if super::membership::Applied::load(&tx)? != membership_before {
                    return Err("ordinary SQL cannot change Raft membership");
                }
                authorization_before.validate(&tx)?;
                if super::authority::runtime::Stored::load(&tx)? != authority_before {
                    return Err("ordinary SQL cannot change founding authority");
                }
                if super::authority::view::Current::load(&tx)? != view_before {
                    return Err("ordinary SQL cannot change membership authority");
                }
                if super::authority::durable::Stored::load(&tx)? != chain_before {
                    return Err("ordinary SQL cannot change membership authority chain");
                }
                if super::authority::application::receipt_inventory(&tx)? != receipts_before {
                    return Err("ordinary SQL cannot change membership receipts");
                }
                sql(tx.execute(
                    "UPDATE cluster_state SET version=version+1 WHERE singleton=1",
                    [],
                ))?;
                crate::state::accept(&tx, &verification.trust, &before, transition, false)?;
            }
        }
        sql(tx.execute(
            "UPDATE cluster_state SET applied=?1 WHERE singleton=1",
            [i64::try_from(index).map_err(|_| "Raft index exhausted")?],
        ))?;
        sql(tx.commit())?;
        drop(connection);
        inner.force_snapshot |= lifecycle;
        Ok(outcome)
    }
    #[cfg(test)]
    fn snapshot_payload<'a>(
        integrity: &crate::integrity::Identity,
        snapshot: &'a Snapshot,
    ) -> Result<&'a [u8]> {
        Self::snapshot_payload_with(integrity.verifier(), snapshot, false)
    }
    fn snapshot_payload_with<'a>(
        trust: &crate::integrity::Trust,
        snapshot: &'a Snapshot,
        rooted: bool,
    ) -> Result<&'a [u8]> {
        let metadata = snapshot.get_metadata();
        let configuration = super::membership::Configuration::from_raft(metadata.get_conf_state())?;
        if !rooted {
            configuration
                .require_fixed(&trust.node_ids())
                .map_err(|_| "unsupported snapshot membership")?;
        }
        trust
            .open_capsule(
                crate::integrity::Purpose::Snapshot,
                metadata.index,
                &bytes(metadata)?,
                &snapshot.data,
            )
            .map(|(payload, _)| payload)
    }
    fn stage_snapshot(&self, snapshot: &Snapshot) -> Result<SnapshotSource> {
        self.require_live_membership()?;
        if snapshot.data.len() > super::transport::MAX_FRAME - 4096 {
            return Err("Raft snapshot exceeds storage limit");
        }
        let (current, current_applied) = {
            let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
            let tx = sql(inner.state.unchecked_transaction())?;
            (
                self.verified(&tx)?,
                sql(tx.query_row("SELECT applied FROM cluster_state", [], read_index))?,
            )
        };
        let payload = Self::snapshot_payload_with(
            &current.trust,
            snapshot,
            self.authority.root_pin().is_ok(),
        )?;
        let path = {
            let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
            inner.log.path().ok_or("Raft path unavailable")?.to_string() + ".incoming"
        };
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| "snapshot staging unavailable")?;
        let mut staging = SnapshotStagingFile { path, file };
        use std::io::Write;
        staging
            .file
            .write_all(payload)
            .map_err(|_| "snapshot staging failed")?;
        staging
            .file
            .sync_all()
            .map_err(|_| "snapshot staging failed")?;
        let source = sql(Connection::open_with_flags(
            &staging.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        ))?;
        sql(source.execute_batch("PRAGMA trusted_schema=OFF; BEGIN DEFERRED"))?;
        let persisted = self.verified(&source)?;
        // Local trust authenticates bytes before SQLite use. The payload's
        // verified rooted history must also authorize this snapshot signer at
        // its exact index, including retirements newer than our local view.
        Self::snapshot_payload_with(
            &persisted.trust,
            snapshot,
            self.authority.root_pin().is_ok(),
        )?;
        if snapshot.get_metadata().index > current_applied {
            current.require_extension(&persisted)?;
        }
        if snapshot.get_metadata().index >= current_applied {
            let prior = current.head.stamp();
            let incoming = persisted.head.stamp();
            Self::validate_snapshot_progress(
                &prior,
                &incoming,
                current_applied,
                snapshot.get_metadata().index,
            )?;
        }
        let head = &persisted.head;
        let membership = super::membership::Applied::load(&source)?;
        if membership.configuration()
            != &super::membership::Configuration::from_raft(
                snapshot.get_metadata().get_conf_state(),
            )?
        {
            return Err("snapshot membership differs from signed application state");
        }
        let check: String = sql(source.query_row("PRAGMA quick_check", [], |r| r.get(0)))?;
        let applied: u64 =
            sql(source.query_row("SELECT applied FROM cluster_state", [], read_index))?;
        let version: u64 =
            sql(source.query_row("SELECT version FROM cluster_state", [], read_index))?;
        if check != "ok"
            || applied != snapshot.get_metadata().index
            || head.stamp().sequence
                != version.checked_add(2).ok_or("snapshot version exhausted")?
        {
            return Err("invalid Raft snapshot state");
        }
        Ok(SnapshotSource {
            source,
            _staging: staging,
        })
    }
    fn validate_snapshot_progress(
        prior: &crate::state::Stamp,
        incoming: &crate::state::Stamp,
        applied: u64,
        incoming_applied: u64,
    ) -> Result<()> {
        let logical_progress = incoming.sequence.checked_sub(prior.sequence);
        let raft_progress = incoming_applied.checked_sub(applied);
        match (logical_progress, raft_progress) {
            (Some(logical), Some(raft)) if logical <= raft && (raft != 0 || incoming == prior) => {
                Ok(())
            }
            _ => Err("snapshot logical progress conflicts with the applied boundary"),
        }
    }

    #[cfg(test)]
    fn install(&self, snapshot: &Snapshot) -> Result<()> {
        self.install_staged(snapshot, self.stage_snapshot(snapshot)?)
    }
    fn install_staged(&self, snapshot: &Snapshot, staged: SnapshotSource) -> Result<()> {
        self.install_staged_with(snapshot, staged, || Ok(()))
    }
    fn install_staged_with(
        &self,
        snapshot: &Snapshot,
        staged: SnapshotSource,
        after_fence: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        self.require_live_membership()?;
        let (verification, configuration) = {
            let tx = sql(inner.state.unchecked_transaction())?;
            let current = self.verified(&tx)?;
            let incoming = self.verified(&staged.source)?;
            current.require_extension(&incoming)?;
            let applied: u64 =
                sql(tx.query_row("SELECT applied FROM cluster_state", [], read_index))?;
            let old = current.head.stamp();
            let new = incoming.head.stamp();
            if snapshot.get_metadata().index < applied
                || new.sequence < old.sequence
                || (new.sequence == old.sequence && new != old)
            {
                return Err("snapshot would replace newer committed application state");
            }
            (
                self.cache(&incoming, &staged.source)?,
                super::membership::Applied::load(&staged.source)?
                    .configuration()
                    .clone(),
            )
        };
        // Suspend network admission before replacing application authority. Only
        // the consensus owner can reconcile and republish the installed view.
        self.close_local_if_removed(&configuration);
        self.peer_view.send_replace(None);
        after_fence()?;
        self.copy_verified_snapshot(&mut inner, snapshot, &staged, verification)
    }
    // Callers hold the owner lock and authenticate the complete staged state
    // and its predecessor before reaching this physical copy operation.
    fn copy_verified_snapshot(
        &self,
        inner: &mut Inner,
        snapshot: &Snapshot,
        staged: &SnapshotSource,
        verification: super::authority::runtime::Cached,
    ) -> Result<()> {
        sql(rusqlite::backup::Backup::new(
            &staged.source,
            &mut inner.state,
        ))?
        .run_to_completion(128, Duration::from_millis(1), None)
        .map_err(|_| "Raft snapshot restore failed")?;
        inner.verification = Arc::new(verification);
        *self
            .verification_view
            .write()
            .map_err(|_| "Raft verification view poisoned")? = inner.verification.clone();
        inner.snapshot = snapshot.clone();
        *self.snapshot.write().map_err(|_| "snapshot unavailable")? = snapshot.clone();
        Ok(())
    }
    pub(in crate::cluster) fn install_service_snapshot(
        &self,
        authorization: &super::service_activation::Verified,
        registry: &crate::profile::Registry,
        cipher: crate::envelope::StorageCipher,
        identity_policy: &str,
    ) -> Result<()> {
        self.install_service_snapshot_with(authorization, registry, cipher, identity_policy, || {
            Ok(())
        })
    }
    #[cfg(test)]
    pub(in crate::cluster) fn install_service_snapshot_fault(
        &self,
        authorization: &super::service_activation::Verified,
        registry: &crate::profile::Registry,
        cipher: crate::envelope::StorageCipher,
        identity_policy: &str,
    ) -> Result<()> {
        self.install_service_snapshot_with(authorization, registry, cipher, identity_policy, || {
            Err("injected service snapshot failure after log commit")
        })
    }
    fn install_service_snapshot_with(
        &self,
        authorization: &super::service_activation::Verified,
        registry: &crate::profile::Registry,
        cipher: crate::envelope::StorageCipher,
        identity_policy: &str,
        after_log: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.require_admitted_owner()?;
        authorization.recheck()?;
        let snapshot = authorization.snapshot();
        let staged = self.stage_snapshot(snapshot)?;
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let (hard, encoded) = {
            let tx = sql(inner.state.unchecked_transaction())?;
            let prior = self.verified(&tx)?;
            let applied = sql(tx.query_row(
                "SELECT applied FROM cluster_state WHERE singleton=1",
                [],
                read_index,
            ))?;
            authorization.require_prior(
                self.admitted
                    .as_ref()
                    .ok_or("service activation requires role admission")?,
                &prior,
                applied,
            )?;
            let incoming = self.verified(&staged.source)?;
            crate::store::Store::verify_opening_configuration(
                &staged.source,
                registry,
                cipher,
                &self.integrity,
            )?;
            let runtime = self
                .admitted
                .as_ref()
                .ok_or("service activation requires role admission")?
                .runtime(&self.peer_config, identity_policy)?;
            Self::checked_state(
                &self.authority,
                &self.seed,
                self.admitted.as_deref(),
                &staged.source,
                Some(&runtime),
            )?;
            authorization.require_incoming(&incoming)?;
            prior.require_extension(&incoming)?;
            let previous = self.durable_hard_state(&inner.log, &prior.trust, applied)?;
            if snapshot.get_metadata().index < previous.commit {
                return Err("service activation would discard a committed local tail");
            }
            let committed_term = self
                .mem
                .term(previous.commit)
                .map_err(|_| "service activation local commit term unavailable")?;
            if snapshot.get_metadata().term < committed_term
                || (snapshot.get_metadata().index == previous.commit
                    && snapshot.get_metadata().term != committed_term)
            {
                return Err("service activation snapshot conflicts with local committed term");
            }
            let mut hard = previous.clone();
            let term = previous.term.max(authorization.raft_term());
            if term > previous.term {
                hard.vote = 0;
            }
            hard.term = term;
            hard.commit = snapshot.get_metadata().index;
            super::hard_state::require_progress(&previous, &hard)?;
            let encoded = super::hard_state::seal(
                &self.integrity,
                &incoming.trust,
                self.application_root.admission(),
                &self.peer_manifest,
                applied,
                &hard,
            )?;
            // Log commits precede application copy. A cold retry must be able
            // to authenticate this metadata under its still-older actual state.
            super::hard_state::open(
                &prior.trust,
                self.application_root.admission(),
                &self.peer_manifest,
                applied,
                &encoded,
            )?;
            (hard, encoded)
        };
        authorization.recheck()?;
        let tx = sql(inner.log.transaction())?;
        sql(tx.execute("UPDATE meta SET value=?1 WHERE key='hard'", [encoded]))?;
        sql(tx.execute("INSERT INTO meta VALUES('snapshot',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [bytes(snapshot)?]))?;
        // This fresh current image supersedes the entire old uncommitted tail.
        // The complete signed snapshot is already verified before any deletion.
        sql(tx.execute("DELETE FROM entries", []))?;
        sql(tx.commit())?;
        drop(inner);
        after_log()?;
        self.install_staged(snapshot, staged)?;
        // No RawNode is running in this admitted preparation path. Rebuild its
        // memory image even at an equal snapshot index, clearing the same old
        // tail removed durably above rather than retaining stale RAM entries.
        let mut memory = raft::storage::MemStorageCore::default();
        memory
            .apply_snapshot(snapshot.clone())
            .map_err(|_| "service snapshot memory application failed")?;
        memory.set_hardstate(hard);
        *self.mem.wl() = memory;
        self.require_admitted_owner()
    }
    #[cfg(test)]
    pub(super) fn force_compaction_for_test(&self) -> Result<()> {
        self.inner
            .lock()
            .map_err(|_| "Raft storage poisoned")?
            .force_snapshot = true;
        self.compact()
    }
    pub fn compact(&self) -> Result<()> {
        self.require_live_membership()?;
        let applied = self.applied();
        let previous = self
            .snapshot
            .read()
            .map_err(|_| "snapshot unavailable")?
            .get_metadata()
            .index;
        let force = self
            .inner
            .lock()
            .map_err(|_| "Raft storage poisoned")?
            .force_snapshot;
        if !force && applied < previous.saturating_add(256) {
            let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
            let log_bytes: i64 = sql(inner.log.query_row(
                "SELECT COALESCE(sum(length(data)),0) FROM entries WHERE idx>?1 AND idx<=?2",
                params![index(previous)?, index(applied)?],
                |r| r.get(0),
            ))?;
            if log_bytes < 8 * 1024 * 1024 {
                return Ok(());
            }
        }
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        self.require_live_membership()?;
        sql(inner.state.execute_batch("BEGIN DEFERRED"))?;
        let captured: Result<(Vec<u8>, crate::integrity::Trust)> = (|| {
            let persisted = self.verified(&inner.state)?;
            let membership = super::membership::Applied::load(&inner.state)?;
            let memory = super::membership::Configuration::from_raft(
                &self
                    .mem
                    .initial_state()
                    .map_err(|_| "Raft membership unavailable")?
                    .conf_state,
            )?;
            if membership.configuration() != &memory {
                return Err("snapshot membership application mismatch");
            }
            Ok((
                sql(inner.state.serialize("main"))?.to_vec(),
                persisted.trust,
            ))
        })();
        sql(inner.state.execute_batch("ROLLBACK"))?;
        let (data, trust) = captured?;
        if data.len() > super::transport::MAX_FRAME - 4096 {
            return Err("Raft database exceeds snapshot size limit");
        }
        let mut snapshot = Snapshot::default();
        snapshot.mut_metadata().index = applied;
        snapshot.mut_metadata().term = self
            .mem
            .term(applied)
            .map_err(|_| "snapshot term unavailable")?;
        snapshot.mut_metadata().set_conf_state(
            self.mem
                .initial_state()
                .map_err(|_| "Raft membership unavailable")?
                .conf_state,
        );
        let associated = bytes(snapshot.get_metadata())?;
        snapshot.set_data(self.integrity.seal_capsule_current_with(
            &trust,
            crate::integrity::Purpose::Snapshot,
            applied,
            &associated,
            &data,
        )?);
        let tx = sql(inner.log.transaction())?;
        sql(tx.execute(
            "INSERT OR REPLACE INTO meta VALUES('snapshot',?1)",
            [bytes(&snapshot)?],
        ))?;
        sql(tx.execute("DELETE FROM entries WHERE idx<?1", [index(applied)?]))?;
        sql(tx.commit())?;
        self.mem
            .wl()
            .compact(applied)
            .map_err(|_| "Raft compaction failed")?;
        inner.snapshot = snapshot.clone();
        inner.force_snapshot = false;
        *self.snapshot.write().map_err(|_| "snapshot unavailable")? = snapshot;
        sql(inner.log.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)"))?;
        Ok(())
    }
}
impl Storage for Persistent {
    fn initial_state(&self) -> raft::Result<RaftState> {
        self.mem.initial_state()
    }
    fn entries(
        &self,
        low: u64,
        high: u64,
        max_size: impl Into<Option<u64>>,
        context: GetEntriesContext,
    ) -> raft::Result<Vec<Entry>> {
        self.mem.entries(low, high, max_size, context)
    }
    fn term(&self, index: u64) -> raft::Result<u64> {
        self.mem.term(index)
    }
    fn first_index(&self) -> raft::Result<u64> {
        self.mem.first_index()
    }
    fn last_index(&self) -> raft::Result<u64> {
        self.mem.last_index()
    }
    fn snapshot(&self, request_index: u64, _to: u64) -> raft::Result<Snapshot> {
        let snapshot = self
            .snapshot
            .read()
            .map_err(|_| raft::Error::Store(StorageError::SnapshotTemporarilyUnavailable))?;
        if snapshot.get_metadata().index < request_index {
            return Err(raft::Error::Store(
                StorageError::SnapshotTemporarilyUnavailable,
            ));
        }
        Ok(snapshot.clone())
    }
}

pub(crate) fn inspect_retained(
    application: &Connection,
    application_head: &crate::state::Head,
    files: &crate::integrity::inspection::RaftFiles,
    context: &crate::integrity::inspection::Context,
    sources: &mut crate::integrity::inspection::Sources,
    binding: &crate::admission::Binding,
) -> Result<crate::integrity::inspection::checkpoint::RaftObservation> {
    let scope = binding.scope.as_str();
    let node = binding.node_id;
    let config = &files.config;
    config.validate()?;
    binding.validate(crate::admission::Kind::Service, scope, node)?;
    if sources.read(
        &config.directory.join("node.lock"),
        crate::admission::MAX_BYTES,
    )? != crate::admission::node_anchor(binding)?
    {
        return Err("inspection Raft admission anchor mismatch");
    }
    let keys = context.keys(scope)?;
    if config.cluster_id != scope
        || config.node_id != node
        || config
            .peers
            .iter()
            .map(|p| p.id)
            .collect::<std::collections::BTreeSet<_>>()
            != keys.current.node_ids()
    {
        return Err("inspection Raft roster mismatch");
    }
    sources.absent(config.directory.join("raft.sqlite.incoming"))?;
    let log = sources.sqlite(&config.directory.join("raft.sqlite"))?;
    inspect_database(application, application_head, files, context, &log, binding)
}
fn verify_log_schema(log: &Connection) -> Result<()> {
    let expected =
        Connection::open_in_memory().map_err(|_| "inspection Raft schema unavailable")?;
    expected.execute_batch("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value BLOB NOT NULL); CREATE TABLE IF NOT EXISTS entries(idx INTEGER PRIMARY KEY,data BLOB NOT NULL);").map_err(|_|"inspection Raft schema unavailable")?;
    let objects = |db: &Connection, temp: bool| -> Result<Vec<InspectionSchemaObject>> {
        let query = if temp {
            "SELECT type,name,tbl_name,sql FROM temp.sqlite_schema ORDER BY type,name LIMIT 9"
        } else {
            "SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name LIMIT 9"
        };
        let mut statement = db
            .prepare(query)
            .map_err(|_| "inspection Raft schema unavailable")?;
        let rows = statement
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(|_| "inspection Raft schema unavailable")?;
        rows.collect::<rusqlite::Result<_>>()
            .map_err(|_| "inspection Raft schema invalid")
    };
    if objects(log, false)? != objects(&expected, false)? || !objects(log, true)?.is_empty() {
        return Err("inspection Raft schema mismatch");
    }
    let unexpected: i64 = sql(log.query_row(
        "SELECT count(*) FROM meta WHERE key NOT IN ('identity','hard','snapshot')",
        [],
        |r| r.get(0),
    ))?;
    if unexpected != 0 {
        return Err("inspection Raft metadata unknown");
    }
    Ok(())
}
fn inspect_database(
    application: &Connection,
    application_head: &crate::state::Head,
    files: &crate::integrity::inspection::RaftFiles,
    context: &crate::integrity::inspection::Context,
    log: &Connection,
    binding: &crate::admission::Binding,
) -> Result<crate::integrity::inspection::checkpoint::RaftObservation> {
    let scope = binding.scope.as_str();
    let node = binding.node_id;
    let config = &files.config;
    config.validate()?;
    let keys = context.keys(scope)?;
    if config.cluster_id != scope
        || config.node_id != node
        || config
            .peers
            .iter()
            .map(|p| p.id)
            .collect::<std::collections::BTreeSet<_>>()
            != keys.current.node_ids()
    {
        return Err("inspection Raft roster mismatch");
    }
    verify_log_schema(log)?;
    let read = |key: &str, limit: usize| -> Result<Option<Vec<u8>>> {
        sql(log
            .query_row(
                "SELECT length(value),value FROM meta WHERE key=?1",
                [key],
                |r| {
                    let len: i64 = r.get(0)?;
                    if !(0..=limit as i64).contains(&len) {
                        return Err(rusqlite::Error::InvalidQuery);
                    }
                    r.get(1)
                },
            )
            .optional())
    };
    if files.expected_manifest_sha384.len() != 96
        || !files
            .expected_manifest_sha384
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("inspection expected Raft manifest fingerprint invalid");
    }
    binding.validate(crate::admission::Kind::Service, scope, node)?;
    let identity = crate::admission::raft_identity(node, &files.expected_manifest_sha384, binding)?;
    if read("identity", 16384)?.as_deref() != Some(identity.as_slice()) {
        return Err("inspection Raft identity mismatch");
    }
    let snapshot = read("snapshot", crate::integrity::MAX_ARTIFACT_BYTES + 65536)?
        .map(|v| Snapshot::decode(v.as_slice()).map_err(|_| "inspection Raft snapshot invalid"))
        .transpose()?
        .unwrap_or_default();
    let membership = super::membership::Applied::load(application)?;
    let authority = super::authority::runtime::Expected::new(&files.config);
    authority.verify(application, &keys.current, None)?;
    membership.require_fixed(&keys.current.node_ids())?;
    let mem = MemStorage::new_with_conf_state(membership.configuration().to_raft());
    let snapshot_index = snapshot.get_metadata().index;
    let mut base = None;
    if !snapshot.is_empty() {
        let metadata = snapshot.get_metadata();
        super::membership::Configuration::from_raft(metadata.get_conf_state())
            .and_then(|configuration| configuration.require_fixed(&keys.current.node_ids()))
            .map_err(|_| "inspection snapshot roster mismatch")?;
        keys.verify_both(|trust| {
            let (payload, _) = trust.open_capsule(
                crate::integrity::Purpose::Snapshot,
                snapshot_index,
                &metadata.encode_to_vec(),
                &snapshot.data,
            )?;
            let db = crate::integrity::inspection::memory_database(payload.to_vec())?;
            let head =
                crate::integrity::inspection::service(&db, context, scope, node, true, false)?;
            let captured_membership = super::membership::Applied::load(&db)?;
            authority.verify(&db, trust, None)?;
            captured_membership.require_fixed(&keys.current.node_ids())?;
            if captured_membership.configuration()
                != &super::membership::Configuration::from_raft(metadata.get_conf_state())?
            {
                return Err("inspection snapshot membership differs from signed state");
            }
            let version: u64 = sql(db.query_row(
                "SELECT version FROM cluster_state WHERE singleton=1",
                [],
                read_index,
            ))?;
            if head.stamp().sequence
                != version
                    .checked_add(2)
                    .ok_or("inspection snapshot version exhausted")?
            {
                return Err("inspection snapshot logical version mismatch");
            }
            base = Some((version, head.stamp()));
            let applied: u64 = sql(db.query_row(
                "SELECT applied FROM cluster_state WHERE singleton=1",
                [],
                read_index,
            ))?;
            if applied != snapshot_index {
                return Err("inspection snapshot applied index mismatch");
            }
            Ok(())
        })?;
        mem.wl()
            .apply_snapshot(snapshot.clone())
            .map_err(|_| "inspection snapshot invalid")?;
    } else if !snapshot.data.is_empty() {
        return Err("inspection empty snapshot has payload");
    }
    let mut statement = sql(log.prepare("SELECT idx,length(data),data FROM entries ORDER BY idx"))?;
    let mut rows = sql(statement.query([]))?;
    let mut entries = Vec::new();
    let mut commands = Vec::new();
    let mut previous = 0;
    while let Some(row) = sql(rows.next())? {
        let idx = sql(read_index(row))?;
        let size: i64 = sql(row.get(1))?;
        if idx == 0
            || idx <= previous
            || !(1..=crate::integrity::MAX_ARTIFACT_BYTES as i64).contains(&size)
        {
            return Err("inspection Raft entry bounds invalid");
        }
        let encoded: Vec<u8> = sql(row.get(2))?;
        let decode = |trust: &crate::integrity::Trust| -> Result<(Entry, Option<super::Proposal>)> {
            let (payload, owner) =
                trust.open_capsule(crate::integrity::Purpose::RaftEntry, idx, &[], &encoded)?;
            if owner != node {
                return Err("inspection Raft entry owner mismatch");
            }
            let entry = Entry::decode(payload).map_err(|_| "inspection Raft entry invalid")?;
            if entry.index != idx {
                return Err("inspection Raft entry index mismatch");
            }
            let proposal = super::decode_proposal(&entry, trust, false)?;
            Ok((entry, proposal))
        };
        let (entry, proposal) = decode(&keys.current)?;
        decode(&keys.successor)?;
        if idx > snapshot_index {
            let expected = entries
                .last()
                .map_or(snapshot_index, |entry: &Entry| entry.index)
                .checked_add(1)
                .ok_or("inspection Raft index exhausted")?;
            if idx != expected {
                return Err("inspection Raft retained log has a gap");
            }
            if let Some(proposal) = proposal {
                commands.push((idx, proposal.command));
            }
            entries.push(entry);
        }
        previous = idx;
    }
    mem.wl()
        .append(&entries)
        .map_err(|_| "inspection Raft retained log has a gap")?;
    let (applied, policy, application_version): (u64, String, u64) = sql(application.query_row(
        "SELECT applied,identity_policy,version FROM cluster_state WHERE singleton=1",
        [],
        |r| {
            Ok((
                read_index(r)?,
                r.get(1)?,
                u64::try_from(r.get::<_, i64>(2)?).map_err(|_| rusqlite::Error::InvalidQuery)?,
            ))
        },
    ))?;
    let encoded_hard = read("hard", super::hard_state::MAX_BYTES)?
        .ok_or("inspection signed Raft hard state missing")?;
    let hard = super::hard_state::open(
        &keys.current,
        binding,
        &files.expected_manifest_sha384,
        applied,
        &encoded_hard,
    )?
    .state;
    keys.verify_both(|trust| {
        super::hard_state::open(
            trust,
            binding,
            &files.expected_manifest_sha384,
            applied,
            &encoded_hard,
        )
        .map(|_| ())
    })?;
    if hard.commit < snapshot_index
        || hard.commit
            > mem
                .last_index()
                .map_err(|_| "inspection Raft last index unavailable")?
        || applied > hard.commit
        || applied < snapshot_index
        || (!context.is_original_epoch_inventory()
            && policy != files.identity_policy
            && !(policy.is_empty() && applied == 0))
    {
        return Err("inspection Raft application or commit binding mismatch");
    }
    if context.is_original_epoch_inventory() {
        context.verify_original_policy(&policy, applied)?;
    }
    let applied_term = mem
        .term(applied)
        .map_err(|_| "inspection applied Raft term unavailable")?;
    if hard.term < applied_term || (hard.vote != 0 && !keys.current.node_ids().contains(&hard.vote))
    {
        return Err("inspection Raft voting state invalid");
    }
    let (mut version, mut stamp) = match base {
        Some(base) => base,
        None => (0, crate::state::cluster_genesis_stamp(application)?),
    };
    for (idx, command) in commands {
        if idx > applied {
            break;
        }
        if let Command::Sql {
            version: expected,
            transition,
            ..
        } = command
        {
            // Conflicting proposals are committed no-ops in the real state
            // machine; accept exactly the same version/stamp predicate here.
            if u64::try_from(expected).map_err(|_| "inspection mutation version invalid")?
                == version
                && transition.before == stamp
            {
                version = version
                    .checked_add(1)
                    .ok_or("inspection mutation version exhausted")?;
                stamp = transition.after.stamp();
            }
        }
    }
    if application_version != version
        || application_head.stamp() != stamp
        || application_head.stamp().sequence
            != application_version
                .checked_add(2)
                .ok_or("inspection application version exhausted")?
    {
        return Err("inspection application head does not match applied signed transitions");
    }
    crate::integrity::inspection::quick_check(log)?;
    Ok(crate::integrity::inspection::checkpoint::RaftObservation {
        scope: scope.into(),
        node_id: node,
        manifest_sha384: files.expected_manifest_sha384.clone(),
        trust_sha384: keys.current.trust_digest().into(),
        identity_policy: policy,
        applied_index: applied,
        commit_index: hard.commit,
        last_index: mem
            .last_index()
            .map_err(|_| "inspection Raft last index unavailable")?,
        applied_term,
        hard_term: hard.term,
        state_version: application_version,
        logical_sequence: stamp.sequence,
        logical_digest: stamp.digest,
    })
}

#[cfg(test)]
mod artifact_tests {
    use super::*;
    #[test]
    fn signed_hard_state_owner_refuses_failed_writes_regression_and_damaged_restart_without_repair()
    {
        let (_dir, config, path, identity, _store) = membership_fixture_mode(true);
        let runtime = super::super::authority::runtime::Runtime::load(
            &config,
            identity.verifier(),
            &"a".repeat(96),
        )
        .unwrap();
        let manifest = "signed-hard-state-owner";
        let owner = Persistent::open_checked(
            &config,
            &path,
            manifest,
            true,
            identity.clone(),
            Some(&runtime),
            || Ok(()),
        )
        .unwrap();
        let mut raw = raft::RawNode::new(
            &raft::Config {
                id: 1,
                ..Default::default()
            },
            owner.clone(),
            &slog::Logger::root(slog::Discard, slog::o!()),
        )
        .unwrap();
        raw.campaign().unwrap();
        let mut ready = raw.ready();
        owner.persist(&ready).unwrap();
        ready.take_messages();
        ready.take_persisted_messages();
        raw.advance(ready);
        let before = {
            let inner = owner.inner.lock().unwrap();
            inner
                .log
                .query_row("SELECT value FROM meta WHERE key='hard'", [], |row| {
                    row.get::<_, Vec<u8>>(0)
                })
                .unwrap()
        };
        assert_eq!(owner.initial_state().unwrap().hard_state.vote, 1);
        raw.raft.vote = 2;
        let invalid = raw.ready();
        assert!(owner.persist(&invalid).is_err());
        assert_eq!(owner.initial_state().unwrap().hard_state.vote, 1);
        drop(raw);
        {
            use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
            let mut inner = owner.inner.lock().unwrap();
            inner
                .log
                .authorizer(Some(|context: AuthContext<'_>| match context.action {
                    AuthAction::Update {
                        table_name: "meta", ..
                    } => Authorization::Deny,
                    _ => Authorization::Allow,
                }))
                .unwrap();
        }
        assert!(owner.commit_to(1).is_err());
        assert_eq!(owner.initial_state().unwrap().hard_state.commit, 0);
        {
            use rusqlite::hooks::{AuthContext, Authorization};
            let mut inner = owner.inner.lock().unwrap();
            inner
                .log
                .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
                .unwrap();
            let after: Vec<u8> = inner
                .log
                .query_row("SELECT value FROM meta WHERE key='hard'", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(after, before);
        }
        drop(owner);
        let binding = crate::admission::admit_service(&path, &identity).unwrap();
        let hard =
            super::super::hard_state::open(identity.verifier(), &binding, manifest, 0, &before)
                .unwrap()
                .state;
        let mut other_binding = binding.clone();
        other_binding.instance_id = if binding.instance_id == "f".repeat(32) {
            "e".repeat(32)
        } else {
            "f".repeat(32)
        };
        let mut corrupted = before.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 1;
        let variants = [
            Some(hard.encode_to_vec()),
            Some(corrupted),
            Some(
                super::super::hard_state::seal(
                    &identity,
                    identity.verifier(),
                    &other_binding,
                    manifest,
                    0,
                    &hard,
                )
                .unwrap(),
            ),
            Some(
                super::super::hard_state::seal(
                    &identity,
                    identity.verifier(),
                    &binding,
                    "different-manifest",
                    0,
                    &hard,
                )
                .unwrap(),
            ),
            None,
        ];
        let log_path = config.directory.join("raft.sqlite");
        let application_before = std::fs::read(&path).unwrap();
        for variant in variants {
            {
                let log = Connection::open(&log_path).unwrap();
                match variant {
                    Some(value) => {
                        log.execute("UPDATE meta SET value=?1 WHERE key='hard'", [value])
                            .unwrap();
                    }
                    None => {
                        log.execute("DELETE FROM meta WHERE key='hard'", [])
                            .unwrap();
                    }
                }
            }
            let preserved = std::fs::read(&log_path).unwrap();
            assert!(Persistent::open_checked(
                &config,
                &path,
                manifest,
                false,
                identity.clone(),
                Some(&runtime),
                || Ok(())
            )
            .is_err());
            assert_eq!(std::fs::read(&log_path).unwrap(), preserved);
            assert_eq!(std::fs::read(&path).unwrap(), application_before);
            let log = Connection::open(&log_path).unwrap();
            log.execute("INSERT INTO meta VALUES('hard',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [&before]).unwrap();
        }
        let reopened = Persistent::open_checked(
            &config,
            &path,
            manifest,
            false,
            identity,
            Some(&runtime),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(reopened.initial_state().unwrap().hard_state, hard);
    }
    #[test]
    fn authorization_generation_owner_rejects_signed_replication_without_the_atomic_counter_and_audit(
    ) {
        for statement in [
            "INSERT INTO identity_denials VALUES('identity','operator',0)",
            "UPDATE authorization_state SET generation=1",
            "UPDATE authorization_state SET generation=2",
        ] {
            let (_dir, config, path, identity, _owner) = membership_fixture();
            let persistent = Persistent::open(
                &config,
                &path,
                "authorization-generation-test",
                true,
                identity.clone(),
            )
            .unwrap();
            let mut stage = Connection::open_in_memory().unwrap();
            {
                let inner = persistent.inner.lock().unwrap();
                rusqlite::backup::Backup::new(&inner.state, &mut stage)
                    .unwrap()
                    .run_to_completion(128, Duration::ZERO, None)
                    .unwrap();
            }
            stage.execute_batch("BEGIN IMMEDIATE").unwrap();
            let before = crate::state::verify(&stage, identity.verifier()).unwrap();
            stage.execute_batch(statement).unwrap();
            stage
                .execute("UPDATE cluster_state SET version=1", [])
                .unwrap();
            let transition = crate::state::advance(&stage, &identity, &before).unwrap();
            let command = Command::Sql {
                version: 0,
                statements: vec![statement.into()],
                transition: Box::new(transition),
            };
            assert!(persistent.apply(1, Some(&command)).is_err());
            assert_eq!(persistent.applied(), 0);
            let inner = persistent.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            assert_eq!(
                crate::state::verify(&tx, identity.verifier())
                    .unwrap()
                    .stamp(),
                before.stamp()
            );
            assert_eq!(crate::authorization_state::generation(&tx).unwrap(), 0);
        }
    }
    fn membership_fixture() -> (
        tempfile::TempDir,
        Config,
        std::path::PathBuf,
        Arc<crate::integrity::Identity>,
        crate::store::Store,
    ) {
        membership_fixture_mode(false)
    }
    pub(super) fn membership_fixture_mode(
        rooted: bool,
    ) -> (
        tempfile::TempDir,
        Config,
        std::path::PathBuf,
        Arc<crate::integrity::Identity>,
        crate::store::Store,
    ) {
        membership_fixture_parameters(rooted, 3, crate::envelope::StorageCipher::default())
    }
    pub(super) fn membership_fixture_parameters(
        rooted: bool,
        count: u64,
        cipher: crate::envelope::StorageCipher,
    ) -> (
        tempfile::TempDir,
        Config,
        std::path::PathBuf,
        Arc<crate::integrity::Identity>,
        crate::store::Store,
    ) {
        membership_fixture_parameters_custom(rooted, count, cipher, |_| {})
    }
    pub(super) fn membership_fixture_parameters_custom(
        rooted: bool,
        count: u64,
        cipher: crate::envelope::StorageCipher,
        configure: impl FnOnce(&mut Config),
    ) -> (
        tempfile::TempDir,
        Config,
        std::path::PathBuf,
        Arc<crate::integrity::Identity>,
        crate::store::Store,
    ) {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("raft");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        let ids = (1..=count).collect::<Vec<_>>();
        let identity = if rooted {
            crate::integrity::Identity::test_cluster_explicit("applied-membership-test", &ids)
        } else {
            crate::integrity::Identity::test_cluster("applied-membership-test", &ids)
        }
        .remove(0);
        let path = root.path().join("state.sqlite");
        let store =
            crate::store::Store::sealed_with_cipher(&path, &registry, cipher, identity.clone())
                .unwrap();
        let mut config = Config {
            authority: None,
            cluster_id: identity.scope().into(),
            node_id: 1,
            listen: "127.0.0.1:19001".parse().unwrap(),
            directory,
            certificate_file: "unused-cert".into(),
            private_key_file: "unused-key".into(),
            ca_file: "unused-ca".into(),
            peers: (1..=count)
                .map(|id| super::super::Peer {
                    id,
                    address: format!("127.0.0.1:{}", 19000 + id),
                    server_name: "localhost".into(),
                    certificate_sha384: format!("{id:096x}"),
                    additional_certificate_sha384: vec![],
                })
                .collect(),
        };
        configure(&mut config);
        if rooted {
            let authority = crate::cluster::authority::FoundingRoot::prepare(
                crate::cluster::authority::Preparation {
                    version: 1,
                    cluster: config.clone(),
                    founding_keys: identity.public_document().unwrap(),
                    identity_policy_sha384: "a".repeat(96),
                    minimum_distinct_approvers: 2,
                },
            )
            .unwrap();
            let document_file = root.path().join("root.json");
            std::fs::write(&document_file, authority.encode().unwrap()).unwrap();
            std::fs::set_permissions(&document_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            config.authority = Some(crate::cluster::authority::Pin {
                document_file,
                root_sha384: authority.summary().unwrap().root_sha384,
            });
        }
        (root, config, path, identity, store)
    }

    #[test]
    fn ordinary_signed_sql_cannot_manufacture_a_membership_outcome() {
        let receipt = super::super::authority::application::tests::example_receipt();
        let value = serde_json::to_value(&receipt).unwrap();
        let hex = receipt
            .encode()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let statement = format!(
            "INSERT INTO cluster_membership_receipts VALUES('{}','{}',1,1,'{}',X'{hex}',1)",
            receipt.operation_id(),
            value["intent_sha384"].as_str().unwrap(),
            receipt.request_sha384()
        );
        let (_dir, config, path, identity, _owner) = membership_fixture_mode(true);
        let root = super::super::authority::runtime::Runtime::load(
            &config,
            identity.verifier(),
            &"a".repeat(96),
        )
        .unwrap();
        let persistent = Persistent::open_checked(
            &config,
            &path,
            "receipt-test",
            true,
            identity.clone(),
            Some(&root),
            || Ok(()),
        )
        .unwrap();
        let mut stage = Connection::open_in_memory().unwrap();
        {
            let inner = persistent.inner.lock().unwrap();
            rusqlite::backup::Backup::new(&inner.state, &mut stage)
                .unwrap()
                .run_to_completion(128, Duration::ZERO, None)
                .unwrap();
        }
        stage.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = crate::state::verify(&stage, identity.verifier()).unwrap();
        stage.execute_batch(&statement).unwrap();
        stage
            .execute("UPDATE cluster_state SET version=1", [])
            .unwrap();
        let transition = crate::state::advance(&stage, &identity, &before).unwrap();
        let command = Command::Sql {
            version: 0,
            statements: vec![statement],
            transition: Box::new(transition),
        };
        assert_eq!(
            persistent.apply(1, Some(&command)).unwrap_err(),
            "ordinary SQL cannot change membership receipts"
        );
        assert_eq!(persistent.applied(), 0);
        let inner = persistent.inner.lock().unwrap();
        let tx = inner.state.unchecked_transaction().unwrap();
        assert_eq!(
            crate::state::verify(&tx, identity.verifier())
                .unwrap()
                .stamp(),
            before.stamp()
        );
        assert!(super::super::authority::application::receipt_inventory(&tx)
            .unwrap()
            .is_empty());
    }
    #[test]
    fn replicated_mutation_scope_preserves_transaction_ownership_and_connection_policy() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE example(value INTEGER);BEGIN IMMEDIATE")
            .unwrap();
        {
            let connection = MutationConnection::new(&mut db).unwrap();
            let _scope = MutationScope::new(connection.active.clone());
            connection
                .db
                .execute("INSERT INTO example VALUES(1)", [])
                .unwrap();
            for statement in [
                "COMMIT",
                "ROLLBACK",
                "SAVEPOINT other",
                "PRAGMA user_version=7",
            ] {
                assert!(connection.db.execute_batch(statement).is_err());
                assert!(!connection.db.is_autocommit());
            }
        }
        db.execute_batch("ROLLBACK").unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM example", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        db.execute_batch("BEGIN IMMEDIATE;INSERT INTO example VALUES(2);COMMIT")
            .unwrap();
        assert_eq!(
            db.query_row("SELECT value FROM example", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
    #[test]
    fn missing_authority_chain_is_not_recreated_from_valid_root_and_newly_signed_head() {
        let (_dir, config, path, identity, _owner) = membership_fixture_mode(true);
        let root = super::super::authority::runtime::Runtime::load(
            &config,
            identity.verifier(),
            &"a".repeat(96),
        )
        .unwrap();
        drop(
            Persistent::open_checked(
                &config,
                &path,
                "chain-test",
                true,
                identity.clone(),
                Some(&root),
                || Ok(()),
            )
            .unwrap(),
        );
        let db = Connection::open(&path).unwrap();
        let tx = db.unchecked_transaction().unwrap();
        let before = crate::state::verify(&tx, identity.verifier()).unwrap();
        tx.execute("DELETE FROM cluster_membership_chain", [])
            .unwrap();
        crate::state::advance(&tx, &identity, &before).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            Persistent::open_checked(
                &config,
                &path,
                "chain-test",
                true,
                identity,
                Some(&root),
                || Ok(())
            )
            .err(),
            Some("membership authority chain missing")
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM cluster_membership_chain", [], |r| r
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            0
        );
    }
    #[test]
    fn ordinary_signed_sql_cannot_remove_or_replace_a_valid_membership_chain() {
        let (foreign, _, pin) = super::super::authority::successor::tests::fixture(3);
        let hex = foreign
            .encode()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let replacement=format!("UPDATE cluster_membership_chain SET root_sha384='{pin}',chain_sha384='{}',document=X'{hex}'",foreign.digest().unwrap());
        for statement in [
            "DELETE FROM cluster_membership_chain".to_owned(),
            replacement,
        ] {
            let (_dir, config, path, identity, _owner) = membership_fixture_mode(true);
            let root = super::super::authority::runtime::Runtime::load(
                &config,
                identity.verifier(),
                &"a".repeat(96),
            )
            .unwrap();
            let persistent = Persistent::open_checked(
                &config,
                &path,
                "chain-test",
                true,
                identity.clone(),
                Some(&root),
                || Ok(()),
            )
            .unwrap();
            let mut stage = Connection::open_in_memory().unwrap();
            {
                let inner = persistent.inner.lock().unwrap();
                rusqlite::backup::Backup::new(&inner.state, &mut stage)
                    .unwrap()
                    .run_to_completion(128, Duration::ZERO, None)
                    .unwrap();
            }
            stage.execute_batch("BEGIN IMMEDIATE").unwrap();
            let before = crate::state::verify(&stage, identity.verifier()).unwrap();
            stage.execute_batch(&statement).unwrap();
            stage
                .execute("UPDATE cluster_state SET version=1", [])
                .unwrap();
            let transition = crate::state::advance(&stage, &identity, &before).unwrap();
            let command = Command::Sql {
                version: 0,
                statements: vec![statement],
                transition: Box::new(transition),
            };
            assert_eq!(
                persistent.apply(1, Some(&command)).unwrap_err(),
                "ordinary SQL cannot change membership authority chain"
            );
            assert_eq!(persistent.applied(), 0);
            let inner = persistent.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            assert_eq!(
                crate::state::verify(&tx, identity.verifier())
                    .unwrap()
                    .stamp(),
                before.stamp()
            );
            super::super::authority::runtime::Expected::new(&config)
                .verify(&tx, identity.verifier(), Some(&root))
                .unwrap();
        }
    }
    #[test]
    fn missing_membership_view_is_not_recreated_from_a_valid_root_or_new_head() {
        let (_dir, config, path, identity, _owner) = membership_fixture_mode(true);
        let root = super::super::authority::runtime::Runtime::load(
            &config,
            identity.verifier(),
            &"a".repeat(96),
        )
        .unwrap();
        drop(
            Persistent::open_checked(
                &config,
                &path,
                "view-test",
                true,
                identity.clone(),
                Some(&root),
                || Ok(()),
            )
            .unwrap(),
        );
        let db = Connection::open(&path).unwrap();
        let tx = db.unchecked_transaction().unwrap();
        let before = crate::state::verify(&tx, identity.verifier()).unwrap();
        tx.execute("DELETE FROM cluster_membership_view", [])
            .unwrap();
        crate::state::advance(&tx, &identity, &before).unwrap();
        tx.commit().unwrap();
        assert_eq!(
            Persistent::open_checked(
                &config,
                &path,
                "view-test",
                true,
                identity,
                Some(&root),
                || Ok(())
            )
            .err(),
            Some("current membership view missing")
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM cluster_membership_view", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn ordinary_signed_sql_cannot_publish_a_canonical_new_membership_revision() {
        let (_dir, config, path, identity, _owner) = membership_fixture_mode(true);
        let root = super::super::authority::runtime::Runtime::load(
            &config,
            identity.verifier(),
            &"a".repeat(96),
        )
        .unwrap();
        let persistent = Persistent::open_checked(
            &config,
            &path,
            "view-test",
            true,
            identity.clone(),
            Some(&root),
            || Ok(()),
        )
        .unwrap();
        let mut stage = Connection::open_in_memory().unwrap();
        {
            let inner = persistent.inner.lock().unwrap();
            rusqlite::backup::Backup::new(&inner.state, &mut stage)
                .unwrap()
                .run_to_completion(128, Duration::ZERO, None)
                .unwrap();
        }
        stage.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = crate::state::verify(&stage, identity.verifier()).unwrap();
        let old = super::super::authority::view::Current::load(&stage)
            .unwrap()
            .unwrap();
        let mut value = serde_json::to_value(old).unwrap();
        value["revision"] = 1.into();
        let candidate: super::super::authority::view::Current =
            serde_json::from_value(value).unwrap();
        let hex = candidate
            .encoded()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let statements = vec![format!(
            "UPDATE cluster_membership_view SET revision=1,view_sha384='{}',document=X'{hex}'",
            candidate.digest().unwrap()
        )];
        stage.execute_batch(&statements[0]).unwrap();
        stage
            .execute("UPDATE cluster_state SET version=1", [])
            .unwrap();
        let transition = crate::state::advance(&stage, &identity, &before).unwrap();
        let command = Command::Sql {
            version: 0,
            statements,
            transition: Box::new(transition),
        };
        assert_eq!(
            persistent.apply(1, Some(&command)).unwrap_err(),
            "ordinary SQL cannot change membership authority"
        );
        assert_eq!(persistent.applied(), 0);
        let inner = persistent.inner.lock().unwrap();
        let tx = inner.state.unchecked_transaction().unwrap();
        crate::state::verify(&tx, identity.verifier()).unwrap();
        super::super::authority::runtime::Expected::new(&config)
            .verify(&tx, identity.verifier(), Some(&root))
            .unwrap();
    }

    #[test]
    fn rooted_storage_rejects_pin_removal_and_missing_root_even_with_a_new_signed_head() {
        let (_dir, config, path, identity, _owner) = membership_fixture_mode(true);
        let root = super::super::authority::runtime::Runtime::load(
            &config,
            identity.verifier(),
            &"a".repeat(96),
        )
        .unwrap();
        drop(
            Persistent::open_checked(
                &config,
                &path,
                "root-test",
                true,
                identity.clone(),
                Some(&root),
                || Ok(()),
            )
            .unwrap(),
        );
        let mut removed = config.clone();
        removed.authority = None;
        assert_eq!(
            Persistent::open(&removed, &path, "root-test", false, identity.clone()).err(),
            Some("rooted storage requires its configured authority pin")
        );
        let db = Connection::open(&path).unwrap();
        let tx = db.unchecked_transaction().unwrap();
        let before = crate::state::verify(&tx, identity.verifier()).unwrap();
        tx.execute("DELETE FROM cluster_authority", []).unwrap();
        crate::state::advance(&tx, &identity, &before).unwrap();
        tx.commit().unwrap();
        assert!(Persistent::open_checked(
            &config,
            &path,
            "root-test",
            true,
            identity,
            Some(&root),
            || Ok(())
        )
        .is_err());
        assert_eq!(
            db.query_row("SELECT count(*) FROM cluster_authority", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn rooted_storage_checks_committed_policy_and_ignores_advisory_seed_changes() {
        let (_dir, config, path, identity, _owner) = membership_fixture_mode(true);
        let root = super::super::authority::runtime::Runtime::load(
            &config,
            identity.verifier(),
            &"a".repeat(96),
        )
        .unwrap();
        drop(
            Persistent::open_checked(
                &config,
                &path,
                "root-test",
                true,
                identity.clone(),
                Some(&root),
                || Ok(()),
            )
            .unwrap(),
        );
        let db = Connection::open(&path).unwrap();
        let tx = db.unchecked_transaction().unwrap();
        let before = crate::state::verify(&tx, identity.verifier()).unwrap();
        tx.execute(
            "UPDATE cluster_state SET identity_policy=?1,version=1,applied=1",
            ["b".repeat(96)],
        )
        .unwrap();
        crate::state::advance(&tx, &identity, &before).unwrap();
        tx.commit().unwrap();
        // This fixture installs one synthetic committed policy version. Keep
        // its signed logical/application/log coordinates consistent; it is not
        // evidence of an actual quorum policy change.
        let log = Connection::open(config.directory.join("raft.sqlite")).unwrap();
        let entry = Entry {
            term: 1,
            index: 1,
            ..Default::default()
        };
        let encoded = identity
            .seal_capsule(
                crate::integrity::Purpose::RaftEntry,
                1,
                &[],
                &bytes(&entry).unwrap(),
            )
            .unwrap();
        log.execute("INSERT INTO entries VALUES(1,?1)", [encoded])
            .unwrap();
        log.execute(
            "INSERT OR REPLACE INTO meta VALUES('hard',?1)",
            [crate::cluster::hard_state::seal(
                &identity,
                identity.verifier(),
                &crate::admission::admit_service(&path, &identity).unwrap(),
                "root-test",
                0,
                &HardState {
                    term: 1,
                    commit: 1,
                    ..Default::default()
                },
            )
            .unwrap()],
        )
        .unwrap();
        assert!(Persistent::open_checked(
            &config,
            &path,
            "root-test",
            false,
            identity.clone(),
            Some(&root),
            || Ok(())
        )
        .is_err());
        let current = super::super::authority::runtime::Runtime::load(
            &config,
            identity.verifier(),
            &"b".repeat(96),
        )
        .unwrap();
        let mut seeds = config.clone();
        seeds.peers.reverse();
        seeds.peers[0].id = 99;
        seeds.peers[0].address = "untrusted.invalid:1".into();
        let resolved = current.resolve(seeds).unwrap();
        assert_eq!(resolved.peers[0].id, 1);
        assert!(resolved
            .peers
            .iter()
            .all(|p| !p.address.contains("untrusted")));
        Persistent::open_checked(
            &resolved,
            &path,
            "root-test",
            false,
            identity,
            Some(&current),
            || Ok(()),
        )
        .unwrap();
    }

    #[test]
    fn ordinary_signed_sql_cannot_replace_a_rooted_authority() {
        let (_dir, config, path, identity, _owner) = membership_fixture_mode(true);
        let root = super::super::authority::runtime::Runtime::load(
            &config,
            identity.verifier(),
            &"a".repeat(96),
        )
        .unwrap();
        let persistent = Persistent::open_checked(
            &config,
            &path,
            "root-test",
            true,
            identity.clone(),
            Some(&root),
            || Ok(()),
        )
        .unwrap();
        let mut stage = Connection::open_in_memory().unwrap();
        {
            let inner = persistent.inner.lock().unwrap();
            rusqlite::backup::Backup::new(&inner.state, &mut stage)
                .unwrap()
                .run_to_completion(128, Duration::ZERO, None)
                .unwrap();
        }
        stage.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = crate::state::verify(&stage, identity.verifier()).unwrap();
        let statements = vec![format!(
            "UPDATE cluster_authority SET root_sha384='{}'",
            "b".repeat(96)
        )];
        stage.execute_batch(&statements[0]).unwrap();
        stage
            .execute("UPDATE cluster_state SET version=1", [])
            .unwrap();
        let transition = crate::state::advance(&stage, &identity, &before).unwrap();
        let command = Command::Sql {
            version: 0,
            statements,
            transition: Box::new(transition),
        };
        assert_eq!(
            persistent.apply(1, Some(&command)).unwrap_err(),
            "ordinary SQL cannot change founding authority"
        );
        assert_eq!(persistent.applied(), 0);
        let inner = persistent.inner.lock().unwrap();
        let tx = inner.state.unchecked_transaction().unwrap();
        crate::state::verify(&tx, identity.verifier()).unwrap();
        super::super::authority::runtime::Expected::new(&config)
            .verify(&tx, identity.verifier(), Some(&root))
            .unwrap();
    }

    #[test]
    fn restart_loads_authenticated_applied_membership_instead_of_seed_list() {
        let (_root, config, path, identity, _owner) = membership_fixture();
        let persistent = Persistent::open(
            &config,
            &path,
            "membership-test-manifest",
            true,
            identity.clone(),
        )
        .unwrap();
        assert_eq!(
            persistent.initial_state().unwrap().conf_state.voters,
            vec![1, 2, 3]
        );
        drop(persistent);
        let mut changed_seed = config;
        changed_seed.peers[1].id = 4;
        // The normal Node constructor additionally pins the complete startup
        // manifest. Even a direct storage caller cannot redefine applied voters.
        let reopened = Persistent::open(
            &changed_seed,
            &path,
            "membership-test-manifest",
            false,
            identity,
        )
        .unwrap();
        assert_eq!(
            reopened.initial_state().unwrap().conf_state.voters,
            vec![1, 2, 3]
        );
    }

    #[test]
    fn every_applied_membership_field_is_covered_by_the_signed_inventory() {
        let (_root, config, path, identity, _owner) = membership_fixture();
        drop(
            Persistent::open(
                &config,
                &path,
                "membership-test-manifest",
                true,
                identity.clone(),
            )
            .unwrap(),
        );
        let database = Connection::open(&path).unwrap();
        for mutation in [
            "DELETE FROM cluster_membership",
            "UPDATE cluster_membership SET bootstrap=X'0102'",
            "UPDATE cluster_membership SET configuration=X'0102'",
            "UPDATE cluster_membership SET configuration_index=1",
        ] {
            let tx = database.unchecked_transaction().unwrap();
            crate::state::verify(&tx, identity.verifier()).unwrap();
            tx.execute(mutation, []).unwrap();
            assert!(
                crate::state::verify(&tx, identity.verifier()).is_err(),
                "{mutation}"
            );
        }
        Persistent::open(&config, &path, "membership-test-manifest", false, identity).unwrap();
    }

    #[test]
    fn missing_membership_is_not_reconstructed_even_with_a_valid_new_head() {
        let (_root, config, path, identity, _owner) = membership_fixture();
        drop(
            Persistent::open(
                &config,
                &path,
                "membership-test-manifest",
                true,
                identity.clone(),
            )
            .unwrap(),
        );
        let database = Connection::open(&path).unwrap();
        let tx = database.unchecked_transaction().unwrap();
        let before = crate::state::verify(&tx, identity.verifier()).unwrap();
        tx.execute("DELETE FROM cluster_membership", []).unwrap();
        crate::state::advance(&tx, &identity, &before).unwrap();
        tx.commit().unwrap();
        assert!(
            Persistent::open(&config, &path, "membership-test-manifest", true, identity).is_err()
        );
    }

    #[test]
    fn ordinary_signed_sql_cannot_change_membership_or_its_applied_boundary() {
        let (_root, config, path, identity, _owner) = membership_fixture();
        let persistent = Persistent::open(
            &config,
            &path,
            "membership-test-manifest",
            true,
            identity.clone(),
        )
        .unwrap();
        let mut stage = Connection::open_in_memory().unwrap();
        {
            let inner = persistent.inner.lock().unwrap();
            rusqlite::backup::Backup::new(&inner.state, &mut stage)
                .unwrap()
                .run_to_completion(128, Duration::ZERO, None)
                .unwrap();
        }
        stage.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = crate::state::verify(&stage, identity.verifier()).unwrap();
        let statements: Vec<String> = vec![
            "UPDATE cluster_membership SET configuration_index=1".into(),
            "UPDATE cluster_state SET applied=1".into(),
        ];
        for statement in &statements {
            stage.execute_batch(statement).unwrap();
        }
        stage
            .execute("UPDATE cluster_state SET version=1", [])
            .unwrap();
        let transition = crate::state::advance(&stage, &identity, &before).unwrap();
        let command = Command::Sql {
            version: 0,
            statements,
            transition: Box::new(transition),
        };
        assert_eq!(
            persistent.apply(1, Some(&command)).unwrap_err(),
            "ordinary SQL cannot change Raft membership"
        );
        assert_eq!(persistent.applied(), 0);
        let inner = persistent.inner.lock().unwrap();
        let tx = inner.state.unchecked_transaction().unwrap();
        crate::state::verify(&tx, identity.verifier()).unwrap();
        super::super::membership::Applied::load(&tx)
            .unwrap()
            .require_fixed(&identity.node_ids())
            .unwrap();
    }
    #[test]
    fn authenticated_snapshot_requires_the_complete_fixed_configuration() {
        let identity =
            crate::integrity::Identity::test_cluster("snapshot-membership-test", &[1, 2, 3])
                .remove(0);
        let base = super::super::membership::Configuration::fixed([1, 2, 3])
            .unwrap()
            .to_raft();
        let mut automatic_exit = base.clone();
        automatic_exit.auto_leave = true;
        let mut joint = base.clone();
        joint.voters_outgoing = vec![1, 2, 3];
        joint.auto_leave = true;
        let mut learner = base.clone();
        learner.learners = vec![4];
        for (configuration, accepted) in [
            (base, true),
            (automatic_exit, false),
            (joint, false),
            (learner, false),
        ] {
            let mut snapshot = Snapshot::default();
            snapshot.mut_metadata().index = 1;
            snapshot.mut_metadata().term = 1;
            snapshot.mut_metadata().set_conf_state(configuration);
            snapshot.set_data(
                identity
                    .seal_capsule(
                        crate::integrity::Purpose::Snapshot,
                        1,
                        &bytes(snapshot.get_metadata()).unwrap(),
                        b"disposable snapshot payload",
                    )
                    .unwrap(),
            );
            let opened = Persistent::snapshot_payload(&identity, &snapshot);
            assert_eq!(opened.is_ok(), accepted);
            if accepted {
                assert_eq!(opened.unwrap(), b"disposable snapshot payload");
            }
        }
    }
    #[test]
    fn signed_snapshot_rejects_substitution_and_metadata_changes_before_staging() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("raft");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let registry: crate::profile::Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        let path = root.path().join("state.sqlite");
        let identities = crate::integrity::Identity::test_cluster("snapshot-test", &[1, 2, 3]);
        let _store = crate::store::Store::sealed(&path, &registry, identities[0].clone()).unwrap();

        let config = Config {
            authority: None,
            cluster_id: "snapshot-test".into(),
            node_id: 1,
            listen: "127.0.0.1:19000".parse().unwrap(),
            directory: directory.clone(),
            certificate_file: Path::new("unused").to_owned(),
            private_key_file: Path::new("unused").to_owned(),
            ca_file: Path::new("unused").to_owned(),
            peers: (1..=3)
                .map(|id| super::super::Peer {
                    id,
                    address: format!("127.0.0.1:{}", 19000 + id),
                    server_name: "localhost".into(),
                    certificate_sha384: "0".repeat(96),
                    additional_certificate_sha384: vec![],
                })
                .collect(),
        };
        let persistent =
            Persistent::open(&config, &path, "test-manifest", true, identities[0].clone()).unwrap();
        let lost = root.path().join("lost-voter");
        std::fs::create_dir(&lost).unwrap();
        std::fs::set_permissions(&lost, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut missing = config.clone();
        missing.directory = lost;
        let error = Persistent::open(
            &missing,
            &path,
            "test-manifest",
            true,
            identities[0].clone(),
        )
        .err()
        .unwrap();
        assert!(error.contains("voting state missing"), "{error}");
        let mut source = Connection::open_in_memory().unwrap();
        {
            let inner = persistent.inner.lock().unwrap();
            rusqlite::backup::Backup::new(&inner.state, &mut source)
                .unwrap()
                .run_to_completion(128, Duration::ZERO, None)
                .unwrap();
        }
        source
            .execute("UPDATE cluster_state SET applied=1", [])
            .unwrap();
        let data = source.serialize("main").unwrap().to_vec();
        let mut snapshot = Snapshot::default();
        snapshot.mut_metadata().index = 1;
        snapshot.mut_metadata().term = 1;
        snapshot.mut_metadata().mut_conf_state().voters = vec![1, 2, 3];
        snapshot.data = identities[1]
            .seal_capsule(
                crate::integrity::Purpose::Snapshot,
                1,
                &bytes(snapshot.get_metadata()).unwrap(),
                &data,
            )
            .unwrap();
        assert_eq!(
            Persistent::snapshot_payload(&identities[0], &snapshot).unwrap(),
            data
        );
        let mut changed = snapshot.clone();
        changed.mut_metadata().term = 2;
        assert!(persistent.install(&changed).is_err());
        let mut changed = snapshot.clone();
        *changed.data.last_mut().unwrap() ^= 1;
        assert!(persistent.install(&changed).is_err());
        let other = crate::integrity::Identity::test_cluster("other-snapshot", &[1, 2, 3]);
        let mut changed = snapshot.clone();
        changed.data = other[0]
            .seal_capsule(
                crate::integrity::Purpose::Snapshot,
                1,
                &bytes(changed.get_metadata()).unwrap(),
                &data,
            )
            .unwrap();
        assert!(persistent.install(&changed).is_err());
        assert!(!directory.join("raft.sqlite.incoming").exists());
        assert_eq!(persistent.applied(), 0);
        // Origin and membership agreement do not excuse an inconsistent
        // logical-version boundary in the authenticated payload.
        {
            source.execute_batch("BEGIN IMMEDIATE").unwrap();
            let before = crate::state::verify(&source, identities[0].verifier()).unwrap();
            source
                .execute("UPDATE cluster_state SET version=2", [])
                .unwrap();
            crate::state::advance(&source, &identities[0], &before).unwrap();
            let mismatched = source.serialize("main").unwrap().to_vec();
            let mut changed = snapshot.clone();
            changed.data = identities[1]
                .seal_capsule(
                    crate::integrity::Purpose::Snapshot,
                    1,
                    &bytes(changed.get_metadata()).unwrap(),
                    &mismatched,
                )
                .unwrap();
            assert!(persistent.install(&changed).is_err());
            source.execute_batch("ROLLBACK").unwrap();
        }
        // Even a correctly signed SQLite image must have the code-defined
        // schema. Origin authentication does not authorize executable schema.
        source.execute_batch("CREATE TRIGGER alter_denials AFTER INSERT ON audit BEGIN DELETE FROM identity_denials; END").unwrap();
        let altered = source.serialize("main").unwrap().to_vec();
        let mut changed = snapshot.clone();
        changed.data = identities[1]
            .seal_capsule(
                crate::integrity::Purpose::Snapshot,
                1,
                &bytes(changed.get_metadata()).unwrap(),
                &altered,
            )
            .unwrap();
        assert!(persistent.install(&changed).is_err());
        assert_eq!(persistent.applied(), 0);
        persistent.install(&snapshot).unwrap();
        assert_eq!(persistent.applied(), 1);
    }
}
