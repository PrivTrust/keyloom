//! Offline public-key inspection of explicitly declared persisted artifacts.
//! Core inspection performs no activation, private-key loading, SQL replay or
//! input-file writes. Separately authorized lifecycle writers are submodules.
use super::{rollover::Bundle, Proof, Purpose, Result, Trust};
pub mod checkpoint;
pub mod installation;
pub mod service_rollover;
pub mod staging;
pub mod transformation;
pub mod witness;
use crate::{
    audit::{Envelope, Stream},
    audit_delivery::{Acknowledgement, RetainedCursorContext},
};
use fs2::FileExt;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, Metadata, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const MAX_FILES: usize = 512;
pub(crate) const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
#[derive(Clone, Debug, Serialize)]
pub struct Boundary {
    pub scope: String,
    pub key_id: String,
    pub node_id: u64,
    pub purpose: Purpose,
    pub from: u64,
    pub through: u64,
}
type Observations = BTreeMap<(String, String, Purpose), Boundary>;
#[derive(Clone, Default)]
pub(crate) struct Recorder(Arc<Mutex<Observations>>);
impl Recorder {
    pub(crate) fn record(&self, proof: &Proof) -> Result<()> {
        let mut entries = self
            .0
            .lock()
            .map_err(|_| "inspection observation state unavailable")?;
        let key = (proof.scope.clone(), proof.key_id.clone(), proof.purpose);
        if !entries.contains_key(&key) && entries.len() >= 16 * 64 * 16 {
            return Err("inspection observation limit reached");
        }
        let entry = entries.entry(key).or_insert_with(|| Boundary {
            scope: proof.scope.clone(),
            key_id: proof.key_id.clone(),
            node_id: proof.node_id,
            purpose: proof.purpose,
            from: proof.sequence,
            through: proof.sequence,
        });
        if entry.node_id != proof.node_id {
            return Err("inspection signer identity changed");
        }
        entry.from = entry.from.min(proof.sequence);
        entry.through = entry.through.max(proof.sequence);
        Ok(())
    }
    fn attach(&self, trust: &mut Trust) {
        trust.observations = Some(self.clone());
    }
    fn boundaries(&self) -> Result<Vec<Boundary>> {
        Ok(self
            .0
            .lock()
            .map_err(|_| "inspection observation state unavailable")?
            .values()
            .cloned()
            .collect())
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub bundle_file: PathBuf,
    pub original_anchor_sha384: String,
    pub successor_bundle_file: Option<PathBuf>,
    pub recipient_id: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaftFiles {
    pub config: crate::cluster::Config,
    pub expected_manifest_sha384: String,
    pub identity_policy: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Artifact {
    Service {
        database: PathBuf,
        scope: String,
        node_id: u64,
        raft: Option<Box<RaftFiles>>,
    },
    LocalAudit {
        descriptor: crate::local_audit::Descriptor,
        scope: String,
        node_id: u64,
        storage_cipher: crate::envelope::StorageCipher,
    },
    Receiver {
        database: PathBuf,
        source_scope: String,
        receiver_scope: String,
        receiver_node: u64,
        limits: crate::audit_receiver::Limits,
        retention: Option<crate::audit_retention::Retention>,
    },
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub version: u32,
    pub scopes: Vec<Scope>,
    pub artifacts: Vec<Artifact>,
}
#[derive(Clone, Debug, Serialize)]
pub struct FileEvidence {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha384: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct TrustEvidence {
    pub scope: String,
    pub original_anchor_sha384: String,
    pub current_sha384: String,
    pub successor_sha384: String,
    pub epoch: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub version: u32,
    pub plan_sha384: String,
    pub result: &'static str,
    pub coverage: &'static str,
    pub artifacts: usize,
    pub files: Vec<FileEvidence>,
    pub trusts: Vec<TrustEvidence>,
    pub boundaries: Vec<Boundary>,
    pub raft_observations: Vec<checkpoint::RaftObservation>,
    pub common_checkpoints: Vec<checkpoint::CommonCheckpoint>,
}
#[derive(Clone)]
pub(crate) struct ScopeKeys {
    pub current: Trust,
    pub successor: Trust,
    pub recipient_id: String,
}
impl ScopeKeys {
    pub(crate) fn verify_both(&self, mut f: impl FnMut(&Trust) -> Result<()>) -> Result<()> {
        f(&self.current)?;
        if self.current.trust_digest() != self.successor.trust_digest() {
            f(&self.successor)?;
        }
        Ok(())
    }
}
#[derive(Clone)]
pub(crate) struct Context {
    scopes: BTreeMap<String, ScopeKeys>,
    pub(crate) expectations: installation::Expectations,
    original_epoch_inventory: bool,
}
impl Context {
    pub(crate) fn is_original_epoch_inventory(&self) -> bool {
        self.original_epoch_inventory
    }
    pub(crate) fn verify_original_policy(&self, policy: &str, applied: u64) -> Result<()> {
        if self.original_epoch_inventory
            && ((policy.is_empty() && applied == 0)
                || (policy.len() == 96
                    && policy
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))))
        {
            Ok(())
        } else {
            Err("abort inspection requires an authenticated canonical committed policy")
        }
    }
    pub(crate) fn successor_startup(&self, scope: &str, node: u64) -> Result<String> {
        let policy = self
            .expectations
            .services
            .get(&(scope.to_owned(), node))
            .ok_or("service transformation requires configured startup policy")?;
        let mut startup: serde_json::Value = serde_json::from_str(&policy.startup)
            .map_err(|_| "invalid captured service startup policy")?;
        if serde_json::to_string(&startup).map_err(|_| "invalid captured startup encoding")?
            != policy.startup
        {
            return Err("service startup policy is not canonical");
        }
        if let Some(delivery) = &policy.delivery {
            if startup["audit_delivery"]["receiver_scope"] != delivery.scope
                || startup["audit_delivery"]["receiver_trust_sha384"] != delivery.trust
            {
                return Err("captured startup delivery authority mismatch");
            }
            startup["audit_delivery"]["receiver_trust_sha384"] = serde_json::Value::String(
                self.keys(&delivery.scope)?.successor.trust_digest().into(),
            );
        } else if !startup["audit_delivery"].is_null() {
            return Err("captured startup has undeclared audit delivery");
        }
        Ok(startup.to_string())
    }
    pub(crate) fn successor_view(&self) -> Result<Self> {
        let mut view = self.clone();
        for (id, policy) in &mut view.expectations.services {
            policy.startup = self.successor_startup(&id.0, id.1)?;
            if let Some(delivery) = &mut policy.delivery {
                delivery.trust = self.keys(&delivery.scope)?.successor.trust_digest().into();
            }
        }
        for delivery in view.expectations.local.values_mut().flatten() {
            delivery.trust = self.keys(&delivery.scope)?.successor.trust_digest().into();
        }
        for keys in view.scopes.values_mut() {
            keys.current = keys.successor.clone();
        }
        Ok(view)
    }
    #[cfg(test)]
    pub(crate) fn test_scopes(scopes: Vec<ScopeKeys>) -> Self {
        Self {
            scopes: scopes
                .into_iter()
                .map(|s| (s.current.scope().to_owned(), s))
                .collect(),
            expectations: Default::default(),
            original_epoch_inventory: false,
        }
    }
    pub(crate) fn keys(&self, scope: &str) -> Result<&ScopeKeys> {
        self.scopes
            .get(scope)
            .ok_or("inspection trust scope not declared")
    }
    pub(crate) fn inspect_cursor(
        &self,
        cursor: &crate::audit_delivery::Cursor,
        source: &ScopeKeys,
        stream: Stream,
        node: u64,
        receipt: Option<&Acknowledgement>,
    ) -> Result<()> {
        let receiver = self.keys(cursor.receiver_scope())?;
        cursor.inspect_retained(
            RetainedCursorContext {
                source: &source.current,
                receiver: &receiver.current,
                current_receiver_digest: receiver.current.trust_digest(),
                recipient_id: &source.recipient_id,
                stream,
                stream_node: node,
            },
            receipt,
        )?;
        cursor.inspect_retained(
            RetainedCursorContext {
                source: &source.successor,
                receiver: &receiver.successor,
                current_receiver_digest: receiver.current.trust_digest(),
                recipient_id: &source.recipient_id,
                stream,
                stream_node: node,
            },
            receipt,
        )
    }
}
struct Captured {
    file: File,
    metadata: Metadata,
    custody_path: PathBuf,
    evidence: FileEvidence,
    permission_mask: u32,
    cached: Option<Vec<u8>>,
}
struct Locked {
    file: File,
    path: PathBuf,
    metadata: Metadata,
}
pub(crate) struct Sources {
    locks: Vec<Locked>,
    files: Vec<Captured>,
    absent: BTreeSet<PathBuf>,
    total: u64,
    file_limit: usize,
    total_limit: u64,
    read_allowlist: Option<BTreeSet<PathBuf>>,
    forbidden: BTreeSet<PathBuf>,
    forbidden_inodes: BTreeSet<(u64, u64)>,
    // Only staging can supply these already-opened, approved payloads. Logical
    // source names never become filesystem paths in historical inspection.
    historical: Option<BTreeMap<PathBuf, Captured>>,
    abort_admissions: Option<transformation::preparation::quiescence::abort::AuthorizedAdmissions>,
    successor_admissions:
        Option<transformation::preparation::successor_configuration::AuthorizedInspection>,
    // Immutable inputs actually used by successful admission verification.
    // This inventory grants no admission authority and is never deserialized.
    admission_evidence: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    recording_admission: Option<BTreeSet<PathBuf>>,
}
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
}
fn protected(path: &Path) -> Result<(File, Metadata)> {
    protected_with_mask(path, 0o077)
}
fn protected_with_mask(path: &Path, permission_mask: u32) -> Result<(File, Metadata)> {
    if !path.is_absolute() {
        return Err("inspection paths must be absolute");
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "inspection file unavailable")?;
    let metadata = file
        .metadata()
        .map_err(|_| "inspection file metadata unavailable")?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.permissions().mode() & permission_mask != 0
    {
        return Err("inspection requires protected single-link regular files");
    }
    let observed = std::fs::symlink_metadata(path).map_err(|_| "inspection path unavailable")?;
    if !same_file(&metadata, &observed) || !observed.is_file() {
        return Err("inspection file custody changed");
    }
    Ok((file, metadata))
}
fn hash(file: &mut File) -> Result<String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|_| "inspection file seek failed")?;
    let mut reader = file.take(MAX_FILE_BYTES + 1);
    let mut digest = Sha384::new();
    let mut buffer = [0; 65536];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buffer)
            .map_err(|_| "inspection file read failed")?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_FILE_BYTES {
            return Err("inspection file grew beyond byte bounds");
        }
        digest.update(&buffer[..n]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

impl Sources {
    fn captured_bytes(&mut self, path: &Path, limit: u64) -> Result<Vec<u8>> {
        if let Some(recording) = &mut self.recording_admission {
            recording.insert(path.into());
        }
        let input = self
            .files
            .iter_mut()
            .find(|f| f.evidence.path == path)
            .ok_or("verified captured input not found")?;
        if input.evidence.bytes > limit {
            return Err("verified captured input exceeds byte bound");
        }
        input
            .file
            .seek(SeekFrom::Start(0))
            .map_err(|_| "captured input seek failed")?;
        let mut bytes = Vec::new();
        (&mut input.file)
            .take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| "captured input read failed")?;
        if bytes.len() as u64 != input.evidence.bytes
            || crate::identity::fingerprint(&bytes) != input.evidence.sha384
        {
            return Err("verified captured input changed");
        }
        Ok(bytes)
    }
    fn new(lock_paths: BTreeSet<PathBuf>) -> Result<Self> {
        let mut result = Self {
            locks: Vec::new(),
            files: Vec::new(),
            absent: BTreeSet::new(),
            total: 0,
            file_limit: MAX_FILES,
            total_limit: MAX_TOTAL_BYTES,
            read_allowlist: None,
            forbidden: BTreeSet::new(),
            forbidden_inodes: BTreeSet::new(),
            historical: None,
            abort_admissions: None,
            successor_admissions: None,
            admission_evidence: BTreeMap::new(),
            recording_admission: None,
        };
        result.lock(lock_paths)?;
        Ok(result)
    }
    // Component manifests repeat public authority history and new Raft checkpoints
    // duplicate application images. Keep output custody bounded independently.
    fn prepared_outputs(lock_paths: BTreeSet<PathBuf>) -> Result<Self> {
        let mut sources = Self::new(BTreeSet::new())?;
        sources.file_limit = 256;
        sources.total_limit = 2 * 1024 * 1024 * 1024;
        sources.lock(lock_paths)?;
        Ok(sources)
    }
    fn forbid(&mut self, paths: impl IntoIterator<Item = PathBuf>) -> Result<()> {
        for path in paths {
            if let Some(pending) = &self.historical {
                if pending.contains_key(&path) {
                    return Err("captured graph contains a private reference");
                }
                self.forbidden.insert(path);
                continue;
            }
            match std::fs::metadata(&path) {
                Ok(metadata) => {
                    self.forbidden_inodes
                        .insert((metadata.dev(), metadata.ino()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("installation private reference metadata unavailable"),
            }
            self.forbidden.insert(path);
        }
        if self.files.iter().any(|f| {
            self.forbidden.contains(&f.evidence.path)
                || self
                    .forbidden_inodes
                    .contains(&(f.metadata.dev(), f.metadata.ino()))
        }) {
            return Err("installation private reference aliases a captured public file");
        }
        Ok(())
    }
    fn public_path(&self, path: &Path) -> Result<()> {
        if self
            .read_allowlist
            .as_ref()
            .is_some_and(|paths| !paths.contains(path))
        {
            return Err("local return inspection requested a file outside its approved allowlist");
        }
        if self.forbidden.contains(path) {
            return Err("installation inspection refuses private input");
        }
        if self.historical.is_none() {
            if let Ok(metadata) = std::fs::metadata(path) {
                if self
                    .forbidden_inodes
                    .contains(&(metadata.dev(), metadata.ino()))
                {
                    return Err("installation public path aliases a private input");
                }
            }
        }
        Ok(())
    }
    fn lock(&mut self, lock_paths: BTreeSet<PathBuf>) -> Result<()> {
        for path in lock_paths {
            self.public_path(&path)?;
            if let Some(authority) = &self.abort_admissions {
                authority.verify_ownership_path(&path)?;
                let held = self
                    .locks
                    .iter()
                    .find(|lock| lock.path == path)
                    .ok_or("abort inspection is missing original ownership custody")?;
                let (_, observed) = protected(&path)?;
                let current = held
                    .file
                    .metadata()
                    .map_err(|_| "abort ownership lock unavailable")?;
                if !same_file(&held.metadata, &current) || !same_file(&current, &observed) {
                    return Err("abort ownership lock custody changed");
                }
                continue;
            }
            if let Some(pending) = &self.historical {
                if !pending.contains_key(&path)
                    && !self.files.iter().any(|f| f.evidence.path == path)
                {
                    return Err("captured graph is missing a component ownership file");
                }
                continue;
            }
            let (file, metadata) = protected(&path)?;
            if self
                .locks
                .iter()
                .any(|l| l.metadata.dev() == metadata.dev() && l.metadata.ino() == metadata.ino())
            {
                return Err("inspection component lock aliases another component");
            }
            file.try_lock_exclusive()
                .map_err(|_| "inspection requires all declared components stopped")?;
            self.locks.push(Locked {
                file,
                path,
                metadata,
            });
        }
        Ok(())
    }
    pub(crate) fn absent(&mut self, path: PathBuf) -> Result<()> {
        if let Some(pending) = &self.historical {
            if pending.contains_key(&path) || self.files.iter().any(|f| f.evidence.path == path) {
                return Err("captured graph contains an unexpected sidecar");
            }
            return Ok(());
        }
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind()==std::io::ErrorKind::NotFound => { self.absent.insert(path); Ok(()) }
            _ => Err("inspection found an interrupted or live sidecar; recover with current configuration and stop cleanly"),
        }
    }
    pub(crate) fn read(&mut self, path: &Path, limit: u64) -> Result<Vec<u8>> {
        self.read_inner(path, limit, 0o077, false)
    }
    fn control(&mut self, path: &Path, limit: u64, private: bool) -> Result<Vec<u8>> {
        if let Some(authority) = &self.successor_admissions {
            authority.public_dependency(path)?;
        }
        self.read_inner(path, limit, if private { 0o077 } else { 0o022 }, true)
    }
    fn read_inner(
        &mut self,
        path: &Path,
        limit: u64,
        permission_mask: u32,
        cache: bool,
    ) -> Result<Vec<u8>> {
        if let Some(recording) = &mut self.recording_admission {
            recording.insert(path.into());
        }
        self.public_path(path)?;
        if let Some(previous) = self.files.iter().find(|f| f.evidence.path == path) {
            if cache
                && previous.permission_mask == permission_mask
                && previous.evidence.bytes <= limit
            {
                if let Some(bytes) = &previous.cached {
                    return Ok(bytes.clone());
                }
            }
            return Err("duplicate inspection input path");
        }
        if self.files.len() >= self.file_limit {
            return Err("inspection file count limit reached");
        }
        if let Some(pending) = &mut self.historical {
            let mut input = pending
                .remove(path)
                .ok_or("captured graph does not contain a required input")?;
            if input.evidence.bytes > limit.min(MAX_FILE_BYTES) {
                return Err("captured graph input exceeds byte limit");
            }
            input
                .file
                .seek(SeekFrom::Start(0))
                .map_err(|_| "captured input seek failed")?;
            let mut bytes = Vec::new();
            (&mut input.file)
                .take(input.evidence.bytes + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| "captured input read failed")?;
            if bytes.len() as u64 != input.evidence.bytes
                || crate::identity::fingerprint(&bytes) != input.evidence.sha384
            {
                return Err("captured input differs from approved bytes");
            }
            input.permission_mask = permission_mask;
            input.cached = cache.then(|| bytes.clone());
            self.files.push(input);
            return Ok(bytes);
        }
        let (mut file, metadata) = protected_with_mask(path, permission_mask)?;
        if self
            .files
            .iter()
            .any(|f| f.metadata.dev() == metadata.dev() && f.metadata.ino() == metadata.ino())
        {
            return Err("inspection input aliases an already declared file");
        }
        let limit = limit.min(MAX_FILE_BYTES);
        self.total = self
            .total
            .checked_add(metadata.len())
            .filter(|v| *v <= self.total_limit)
            .ok_or("inspection total byte limit reached")?;
        if metadata.len() > limit {
            return Err("inspection file exceeds byte limit");
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "inspection file read failed")?;
        if bytes.len() as u64 != metadata.len() {
            return Err("inspection input changed while reading");
        }
        let digest = format!("{:x}", Sha384::digest(&bytes));
        self.files.push(Captured {
            permission_mask,
            cached: cache.then(|| bytes.clone()),
            file,
            metadata,
            custody_path: path.into(),
            evidence: FileEvidence {
                path: path.into(),
                bytes: bytes.len() as u64,
                sha384: digest,
            },
        });
        Ok(bytes)
    }
    pub(crate) fn sqlite(&mut self, path: &Path) -> Result<Connection> {
        for suffix in ["-wal", "-shm", "-journal"] {
            self.absent(PathBuf::from(format!("{}{suffix}", path.display())))?;
        }
        memory_database(self.read(path, MAX_FILE_BYTES)?)
    }
    fn finish(&mut self) -> Result<Vec<FileEvidence>> {
        if self
            .historical
            .as_ref()
            .is_some_and(|pending| !pending.is_empty())
        {
            return Err("captured graph contains unclassified inputs");
        }
        for lock in &self.locks {
            let current = lock
                .file
                .metadata()
                .map_err(|_| "inspection ownership lock unavailable")?;
            let path = std::fs::symlink_metadata(&lock.path)
                .map_err(|_| "inspection ownership path disappeared")?;
            if !same_file(&lock.metadata, &current)
                || !same_file(&current, &path)
                || !path.is_file()
                || path.nlink() != 1
                || path.permissions().mode() & 0o077 != 0
            {
                return Err("inspection ownership lock custody changed");
            }
        }
        for path in &self.absent {
            if !matches!(std::fs::symlink_metadata(path), Err(error) if error.kind()==std::io::ErrorKind::NotFound)
            {
                return Err(
                    "inspection sidecar appeared or became unavailable during verification",
                );
            }
        }
        for input in &mut self.files {
            let current = input
                .file
                .metadata()
                .map_err(|_| "inspection file metadata unavailable")?;
            let path = std::fs::symlink_metadata(&input.custody_path)
                .map_err(|_| "inspection input disappeared")?;
            if !same_file(&input.metadata, &current)
                || !same_file(&current, &path)
                || !path.is_file()
                || path.nlink() != 1
                || path.permissions().mode()
                    & (input.permission_mask | if self.historical.is_some() { 0o077 } else { 0 })
                    != 0
                || (self.historical.is_some() && path.uid() != input.metadata.uid())
                || hash(&mut input.file)? != input.evidence.sha384
            {
                return Err("inspection input changed during verification");
            }
        }
        // Keep ownership until the final file and absence checks complete.
        let _locks = &self.locks;
        Ok(self.files.iter().map(|v| v.evidence.clone()).collect())
    }
}
pub(crate) fn inspect_admission(
    path: &Path,
    binding: &crate::admission::Binding,
    anchor: &[u8],
    context: &Context,
    sources: &mut Sources,
) -> Result<()> {
    if sources.recording_admission.is_some() {
        return Err("nested admission evidence scope is not permitted");
    }
    let bytes = if sources.abort_admissions.is_some() {
        let bytes = sources.captured_bytes(path, crate::admission::MAX_BYTES)?;
        sources
            .abort_admissions
            .as_mut()
            .ok_or("abort inspection authority unavailable")?
            .verify_guard(path, &bytes)?;
        bytes
    } else {
        sources.absent(crate::admission::intent_path(path))?;
        sources.read(path, crate::admission::MAX_BYTES)?
    };
    let guard = crate::admission::Guard::parse(&bytes)?;
    let keys = context.keys(&binding.scope)?;
    guard.bind(binding, anchor, &keys.current, &keys.recipient_id)?;
    guard.verify(&keys.successor, false)?;
    let track = sources.abort_admissions.is_none()
        && sources.successor_admissions.is_none()
        && guard.content.phase == crate::admission::Phase::Active;
    if track {
        sources.recording_admission = Some(BTreeSet::new());
    }
    let result = (|| {
        if let Some(authority) = &mut sources.successor_admissions {
            authority.guard(path, &bytes, &guard)
        } else if sources.abort_admissions.is_some() {
            Ok(())
        } else if sources.historical.is_some()
            && guard.content.phase == crate::admission::Phase::Active
            && guard.content.revision != 0
            && transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::completion::captured_evidence(sources, path, &guard)?
        {
            transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::completion::verify_captured_admission(
                sources, path, &guard, &keys.current, &keys.recipient_id)
        } else if sources.historical.is_some()
            && guard.content.phase == crate::admission::Phase::Active
            && guard.content.revision != 0
            && transformation::preparation::successor_configuration::activation::delivery::completion::captured_evidence(sources, path)?
        {
            transformation::preparation::successor_configuration::activation::delivery::completion::verify_captured_admission(
                sources, path, &guard, &keys.current, &keys.recipient_id)
        } else if sources.historical.is_some() || guard.content.phase != crate::admission::Phase::Active
        {
            // Captured predecessor inspection is authorized by its immutable
            // capture. Logical names must never reopen the original live source.
            guard.admit()
        } else if guard.content.revision == 0 {
            crate::admission::admit_at(path, &guard, &keys.current, &keys.recipient_id)
        } else if transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::completion::selected_evidence(path, &guard)? {
            transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::completion::admit_using(
                sources, path, &guard, &keys.current, &keys.recipient_id)
        } else if transformation::preparation::successor_configuration::activation::delivery::completion::evidence(path)? {
            transformation::preparation::successor_configuration::activation::delivery::completion::admit_using(
                sources, path, &guard, &keys.current, &keys.recipient_id)
        } else {
            transformation::preparation::quiescence::abort::preparation::decision::local_return::archive::execution::completion::admit_using(
                sources, path, &guard, &keys.current, &keys.recipient_id)
        }
    })();
    if track {
        let mut evidence = sources
            .recording_admission
            .take()
            .ok_or("admission evidence scope was lost")?;
        if result.is_ok() {
            evidence.retain(|p| p != path && sources.files.iter().any(|f| &f.evidence.path == p));
            sources.admission_evidence.insert(path.into(), evidence);
        }
    }
    result
}
pub(crate) fn memory_database(mut bytes: Vec<u8>) -> Result<Connection> {
    if bytes.len() < 100
        || bytes.len() as u64 > MAX_FILE_BYTES
        || &bytes[..16] != b"SQLite format 3\0"
    {
        return Err("inspection input is not a bounded SQLite image");
    }
    // The caller excluded live journals under the component lock. Normalize
    // only the in-memory image so deserialize never tries to open disk sidecars.
    if bytes[18] == 2 && bytes[19] == 2 {
        bytes[18] = 1;
        bytes[19] = 1;
    }
    let mut db =
        Connection::open_in_memory().map_err(|_| "inspection memory database unavailable")?;
    use rusqlite::limits::Limit;
    for (kind, limit) in [
        (Limit::SQLITE_LIMIT_LENGTH, 32 * 1024 * 1024),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 65536),
        (Limit::SQLITE_LIMIT_COLUMN, 64),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 32),
        (Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 0),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
    ] {
        db.set_limit(kind, limit)
            .map_err(|_| "inspection SQLite limit unavailable")?;
    }
    let size = bytes.len();
    db.deserialize_read_exact("main", std::io::Cursor::new(bytes), size, true)
        .map_err(|_| "inspection SQLite image invalid")?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN DEFERRED")
        .map_err(|_| "inspection pinned read unavailable")?;
    Ok(db)
}
/// Copy an already verified pinned image into a writable memory transaction.
/// Only application-owned fixed transformations may be applied by the caller.
pub(crate) fn writable_copy(source: &Connection) -> Result<Connection> {
    let mut target =
        Connection::open_in_memory().map_err(|_| "transformation memory database unavailable")?;
    {
        let backup = rusqlite::backup::Backup::new(source, &mut target)
            .map_err(|_| "transformation memory copy unavailable")?;
        if backup
            .step(-1)
            .map_err(|_| "transformation memory copy failed")?
            != rusqlite::backup::StepResult::Done
        {
            return Err("transformation memory copy incomplete");
        }
    }
    target.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=MEMORY; PRAGMA secure_delete=ON; BEGIN IMMEDIATE")
        .map_err(|_| "transformation memory transaction unavailable")?;
    Ok(target)
}
pub(crate) fn quick_check(db: &Connection) -> Result<()> {
    let result: String = db
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(|_| "inspection SQLite integrity check failed")?;
    if result != "ok" {
        return Err("inspection SQLite integrity check failed");
    }
    Ok(())
}
pub(crate) fn service(
    db: &Connection,
    context: &Context,
    scope: &str,
    node: u64,
    clustered_expected: bool,
    current_policy: bool,
) -> Result<crate::state::Head> {
    let keys = context.keys(scope)?;
    if !keys.current.node_ids().contains(&node) {
        return Err("inspection service node not trusted");
    }
    let clustered = crate::schema::verify_signed(db)?;
    if clustered != clustered_expected {
        return Err("inspection service cluster mode mismatch");
    }
    let head = crate::state::verify(db, &keys.current)?;
    if keys.current.trust_digest() != keys.successor.trust_digest() {
        crate::state::verify(db, &keys.successor)?;
    }
    let (recipient, cipher): (String, String) = db
        .query_row(
            "SELECT recipient_id,cipher FROM audit_policy WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| "inspection audit policy missing")?;
    let cipher = crate::envelope::StorageCipher::from_format(&cipher)?;
    if recipient != keys.recipient_id {
        return Err("inspection audit recipient mismatch");
    }
    let cursor = crate::audit_outbox::cursor(db)?;
    if let Some(cursor) = &cursor {
        let encoded: String = db
            .query_row(
                "SELECT receipt FROM audit_delivery_cursor WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "inspection retained receipt missing")?;
        let receipt: Option<Acknowledgement> =
            serde_json::from_str(&encoded).map_err(|_| "inspection retained receipt invalid")?;
        context.inspect_cursor(
            cursor,
            keys,
            if clustered {
                Stream::Replicated
            } else {
                Stream::Standalone
            },
            if clustered { 0 } else { node },
            receipt.as_ref(),
        )?;
    }
    if let Some(expected) = context
        .expectations
        .services
        .get(&(scope.to_owned(), node))
        .filter(|_| current_policy)
    {
        if cipher != expected.cipher {
            return Err("installation storage cipher differs from configured policy");
        }
        if clustered_expected {
            let identity_policy: String = db
                .query_row(
                    "SELECT identity_policy FROM cluster_state WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .map_err(|_| "installation identity policy unavailable")?;
            if context.original_epoch_inventory {
                let applied: i64 = db
                    .query_row(
                        "SELECT applied FROM cluster_state WHERE singleton=1",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(|_| "abort inspection applied position unavailable")?;
                let applied = u64::try_from(applied)
                    .map_err(|_| "abort inspection applied position invalid")?;
                context.verify_original_policy(&identity_policy, applied)?;
            } else if identity_policy != expected.identity_policy {
                return Err(
                    "installation committed identity policy differs from captured configuration",
                );
            }
        }
        installation::Expectations::delivery(cursor.as_ref(), expected.delivery.as_ref())?;
        let mut query = db
            .prepare("SELECT id,revision,definition_sha384 FROM profiles ORDER BY id,revision")
            .map_err(|_| "installation profile inventory unavailable")?;
        let actual = query
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u32>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|_| "installation profile inventory unavailable")?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| "installation profile inventory invalid")?;
        let mut profiles = expected.profiles.clone();
        profiles.sort();
        if actual != profiles {
            return Err("installation configured profiles differ from persisted definitions");
        }
    }
    let limits = cursor
        .as_ref()
        .map_or_else(Default::default, |c| c.limits());
    let counts = crate::audit_outbox::counts(db, limits, cursor.as_ref())?;
    let mut previous = cursor.as_ref().map_or(0, |c| c.pruned_through());
    let mut statement = db
        .prepare("SELECT sequence,event FROM audit ORDER BY sequence")
        .map_err(|_| "inspection audit query failed")?;
    let mut rows = statement
        .query([])
        .map_err(|_| "inspection audit query failed")?;
    while let Some(row) = rows
        .next()
        .map_err(|_| "inspection audit row unavailable")?
    {
        let sequence = u64::try_from(
            row.get::<_, i64>(0)
                .map_err(|_| "inspection audit sequence invalid")?,
        )
        .map_err(|_| "inspection audit sequence invalid")?;
        let encoded: String = row
            .get(1)
            .map_err(|_| "inspection audit envelope invalid")?;
        let envelope = Envelope::parse(encoded.as_bytes())?;
        if previous.checked_add(1) != Some(sequence)
            || envelope.header.sequence != sequence
            || envelope.header.scope != scope
            || envelope.header.recipient_id != recipient
            || envelope.header.cipher != cipher
            || envelope.header.stream
                != if clustered {
                    Stream::Replicated
                } else {
                    Stream::Standalone
                }
            || (!clustered && envelope.header.node_id != node)
        {
            return Err("inspection audit stream binding mismatch");
        }
        keys.verify_both(|trust| envelope.verify(trust))?;
        previous = sequence;
    }
    if previous != counts.allocated_sequence {
        return Err("inspection audit allocation mismatch");
    }
    quick_check(db)?;
    Ok(head)
}
impl Plan {
    pub fn load(path: &Path) -> Result<Self> {
        serde_json::from_slice(&super::read_file(path, false)?)
            .map_err(|_| "invalid machine inspection plan")
    }
    pub fn inspect(&self) -> Result<Report> {
        self.inspect_using(Sources::new(BTreeSet::new())?, Default::default())
    }
    fn inspect_using(
        &self,
        sources: Sources,
        expectations: installation::Expectations,
    ) -> Result<Report> {
        self.inspect_using_with(sources, expectations, |report, _, _| Ok(report))
    }
    fn inspect_using_with<T>(
        &self,
        mut sources: Sources,
        expectations: installation::Expectations,
        finish: impl FnOnce(Report, &Context, &mut Sources) -> Result<T>,
    ) -> Result<T> {
        if self.version != 2
            || self.scopes.is_empty()
            || self.scopes.len() > 16
            || self.artifacts.is_empty()
            || self.artifacts.len() > 32
        {
            return Err("invalid machine inspection plan bounds");
        }
        if let Some(authority) = &sources.successor_admissions {
            authority.layout(&self.artifacts)?;
        }
        let mut locks = BTreeSet::new();
        for artifact in &self.artifacts {
            match artifact {
                Artifact::Service { database, raft, .. } => {
                    locks.insert(database.with_extension("sqlite.lock"));
                    if let Some(raft) = raft {
                        locks.insert(raft.config.directory.join("node.lock"));
                    }
                }
                Artifact::LocalAudit { descriptor, .. } => {
                    locks.insert(descriptor.directory.join("denials.lock"));
                }
                Artifact::Receiver { database, .. } => {
                    locks.insert(database.with_extension("audit.lock"));
                }
            }
        }
        sources.lock(locks)?;
        let recorder = Recorder::default();
        let mut context = Context {
            scopes: BTreeMap::new(),
            expectations,
            original_epoch_inventory: sources.abort_admissions.is_some(),
        };
        if context.original_epoch_inventory {
            context.expectations.common_raft = false;
        }
        let mut trusts = Vec::new();
        for spec in &self.scopes {
            let bundle = Bundle::parse(
                &sources.control(
                    &spec.bundle_file,
                    super::rollover::MAX_BUNDLE_BYTES as u64,
                    true,
                )?,
                &spec.original_anchor_sha384,
            )?;
            let mut current = bundle.verify(&spec.original_anchor_sha384)?;
            let candidate = spec
                .successor_bundle_file
                .as_ref()
                .map(|path| {
                    Bundle::parse(
                        &sources.control(path, super::rollover::MAX_BUNDLE_BYTES as u64, true)?,
                        &spec.original_anchor_sha384,
                    )
                })
                .transpose()?;
            let mut successor = if let Some(candidate) = &candidate {
                if candidate.transitions.len() != bundle.transitions.len() + 1
                    || serde_json::to_vec(&candidate.transitions[..bundle.transitions.len()])
                        .map_err(|_| "invalid machine inspection history")?
                        != serde_json::to_vec(&bundle.transitions)
                            .map_err(|_| "invalid machine inspection history")?
                {
                    return Err(
                        "inspection successor must extend the exact current history by one epoch",
                    );
                }
                candidate.verify(&spec.original_anchor_sha384)?
            } else {
                current.clone()
            };
            if spec.recipient_id.len() != 96
                || !spec
                    .recipient_id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || context.scopes.contains_key(current.scope())
            {
                return Err("invalid or duplicate machine inspection scope");
            }
            trusts.push(TrustEvidence {
                scope: current.scope().into(),
                original_anchor_sha384: spec.original_anchor_sha384.clone(),
                current_sha384: current.trust_digest().into(),
                successor_sha384: successor.trust_digest().into(),
                epoch: bundle.transitions.len() as u64,
            });
            recorder.attach(&mut current);
            recorder.attach(&mut successor);
            bundle.inspect_history(&current)?;
            bundle.inspect_history(&successor)?;
            if let Some(candidate) = &candidate {
                candidate.inspect_history(&successor)?;
            }
            if context.original_epoch_inventory {
                sources
                    .abort_admissions
                    .as_ref()
                    .ok_or("abort scope authority missing")?
                    .verify_scope(&current, &successor, &spec.recipient_id)?;
                // The proposed successor is not active yet. Its retirement caps
                // must not reject legitimate newer writes in the original epoch.
                // Fresh abort approvals still use both original authority rosters.
                successor = current.clone();
                trusts
                    .last_mut()
                    .ok_or("abort trust evidence missing")?
                    .successor_sha384 = current.trust_digest().into();
            }
            context.scopes.insert(
                current.scope().into(),
                ScopeKeys {
                    current,
                    successor,
                    recipient_id: spec.recipient_id.clone(),
                },
            );
        }
        if let Some(authority) = &sources.successor_admissions {
            authority.context(&context)?;
        }
        let mut raft_observations = Vec::new();
        for artifact in &self.artifacts {
            if let Some(observation) = inspect_artifact(artifact, &context, &mut sources)? {
                raft_observations.push(observation);
            }
        }
        if let Some(authority) = &sources.abort_admissions {
            authority.verify_complete()?;
        }
        if let Some(authority) = &sources.successor_admissions {
            authority.complete()?;
        }
        let common_checkpoints = if context.expectations.common_raft {
            checkpoint::common(&raft_observations, &context)?
        } else {
            Vec::new()
        };
        let boundaries = recorder.boundaries()?;
        let report = Report {
            version: 2,
            plan_sha384: crate::identity::fingerprint(
                &serde_json::to_vec(self).map_err(|_| "inspection plan encoding failed")?,
            ),
            result: "verified_declared_artifacts_not_activated",
            coverage: "declared-artifacts-only",
            artifacts: self.artifacts.len(),
            files: sources.finish()?,
            trusts,
            boundaries,
            raft_observations,
            common_checkpoints,
        };
        let result = finish(report, &context, &mut sources)?;
        // Configuration is not itself locked by the component ownership locks.
        // Recheck every input after signing/verification and before releasing
        // custody or returning an artifact for publication.
        sources.finish()?;
        Ok(result)
    }
}

/// Inspect one declared artifact under caller-held ownership and authority.
/// This shares all schema, signature, admission and retained-state checks with
/// complete installation inspection; it acquires no remote component roots.
fn inspect_artifact(
    artifact: &Artifact,
    context: &Context,
    sources: &mut Sources,
) -> Result<Option<checkpoint::RaftObservation>> {
    match artifact {
        Artifact::Service {
            database,
            scope,
            node_id,
            raft,
        } => {
            let anchor = sources.read(
                &database.with_extension("sqlite.lock"),
                crate::admission::MAX_BYTES,
            )?;
            let header = crate::admission::parse_service_anchor(&anchor, scope, *node_id)?;
            inspect_admission(
                &crate::admission::path(database),
                &header.admission,
                &anchor,
                context,
                sources,
            )?;
            let db = sources.sqlite(database)?;
            let head = service(&db, context, scope, *node_id, raft.is_some(), true)?;
            if let Some(raft) = raft {
                return crate::cluster::inspect_retained(
                    &db,
                    &head,
                    raft,
                    context,
                    sources,
                    &header.admission,
                )
                .map(Some);
            }
        }
        Artifact::LocalAudit {
            descriptor,
            scope,
            node_id,
            storage_cipher,
        } => crate::local_audit::inspect_retained(
            descriptor,
            scope,
            *node_id,
            *storage_cipher,
            context,
            sources,
        )?,
        Artifact::Receiver {
            database,
            source_scope,
            receiver_scope,
            receiver_node,
            limits,
            retention,
        } => crate::audit_receiver::inspect_retained(
            crate::audit_receiver::Inspection {
                database,
                source_scope,
                receiver_scope,
                receiver_node: *receiver_node,
                limits: *limits,
                retention: retention.as_ref(),
                expected_database_id: context
                    .expectations
                    .receivers
                    .get(database)
                    .map(String::as_str),
            },
            context,
            sources,
        )?,
    }
    Ok(None)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[test]
    fn local_read_allowlist_rejects_undeclared_inputs_before_capture() {
        let root = tempfile::tempdir().unwrap();
        let allowed = root.path().join("approved");
        let other = root.path().join("other");
        std::fs::write(&allowed, b"approved").unwrap();
        std::fs::write(&other, b"do not read").unwrap();
        for path in [&allowed, &other] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut sources = Sources::new(BTreeSet::new()).unwrap();
        sources.read_allowlist = Some(BTreeSet::from([allowed.clone()]));
        for path in [&other, &root.path().join("unavailable")] {
            assert_eq!(
                sources.read(path, 1024).err(),
                Some("local return inspection requested a file outside its approved allowlist")
            );
        }
        assert!(sources.files.is_empty());
        assert_eq!(sources.read(&allowed, 1024).unwrap(), b"approved");
        sources.finish().unwrap();
        assert_eq!(std::fs::read(other).unwrap(), b"do not read");
    }
    use crate::{
        envelope::StorageCipher,
        integrity::{
            rollover::{ApprovalRole, PURPOSES},
            Config, Identity, PublicIdentity, SecretDocument, TrustedKeys, VersionRange,
        },
        profile::Registry,
        store::Store,
    };
    fn write(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn captured_sources(root: &Path, objects: &[(&str, &[u8])]) -> Sources {
        let mut sources = Sources::new(BTreeSet::new()).unwrap();
        let entries = objects
            .iter()
            .enumerate()
            .map(|(index, (logical, bytes))| {
                let custody_path = root.join(format!("payload-{index}"));
                write(&custody_path, bytes);
                let file = File::open(&custody_path).unwrap();
                (
                    PathBuf::from(logical),
                    Captured {
                        metadata: file.metadata().unwrap(),
                        file,
                        custody_path,
                        evidence: FileEvidence {
                            path: logical.into(),
                            bytes: bytes.len() as u64,
                            sha384: crate::identity::fingerprint(bytes),
                        },
                        permission_mask: 0o077,
                        cached: None,
                    },
                )
            })
            .collect();
        sources.historical = Some(entries);
        sources
    }
    #[test]
    fn captured_sources_require_complete_coverage_and_never_fall_back_to_logical_paths() {
        let root = tempfile::tempdir().unwrap();
        let mut sources = captured_sources(
            root.path(),
            &[
                ("/unavailable-original/policy", b"approved policy"),
                ("/unavailable-original/node.lock", b"ownership"),
            ],
        );
        sources
            .lock(BTreeSet::from([PathBuf::from(
                "/unavailable-original/node.lock",
            )]))
            .unwrap();
        assert!(sources
            .control(Path::new("/etc/passwd"), 65536, false)
            .is_err());
        assert_eq!(
            sources
                .control(Path::new("/unavailable-original/policy"), 1024, false)
                .unwrap(),
            b"approved policy"
        );
        assert!(
            sources.finish().is_err(),
            "unclassified captured ownership bytes must not be ignored"
        );
        assert_eq!(
            sources
                .read(Path::new("/unavailable-original/node.lock"), 1024)
                .unwrap(),
            b"ownership"
        );
        assert_eq!(sources.finish().unwrap().len(), 2);
        assert!(sources
            .absent(PathBuf::from("/unavailable-original/policy"))
            .is_err());
        assert!(sources
            .forbid([PathBuf::from("/unavailable-original/policy")])
            .is_err());
        let mut sources = captured_sources(
            root.path(),
            &[("/unavailable-original/private", b"private")],
        );
        assert!(sources
            .forbid([PathBuf::from("/unavailable-original/private")])
            .is_err());
    }
    #[test]
    fn captured_sources_recheck_private_permissions_and_inode_custody_after_public_reads() {
        let root = tempfile::tempdir().unwrap();
        let mut sources = captured_sources(
            root.path(),
            &[("/unavailable-original/policy", b"approved")],
        );
        sources
            .control(Path::new("/unavailable-original/policy"), 1024, false)
            .unwrap();
        let actual = root.path().join("payload-0");
        std::fs::set_permissions(&actual, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            sources.finish().is_err(),
            "public source policy still has private capture custody"
        );
        std::fs::set_permissions(&actual, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(sources.finish().is_ok());
        std::fs::rename(&actual, root.path().join("held-payload")).unwrap();
        write(&actual, b"approved");
        assert!(
            sources.finish().is_err(),
            "same-content replacement must not lose descriptor custody"
        );
    }
    pub(crate) fn scope(root: &Path, identity: &Identity, name: &str) -> Scope {
        let document = TrustedKeys {
            version: 1,
            scope: identity.scope().into(),
            keys: identity
                .trusted
                .values()
                .map(|k| k.metadata.clone())
                .collect(),
        };
        let bundle = Bundle::new(document).unwrap();
        let anchor = bundle.anchor_digest().unwrap();
        let path = root.join(name);
        write(&path, &bundle.encode(&anchor).unwrap());
        Scope {
            bundle_file: path,
            original_anchor_sha384: anchor,
            successor_bundle_file: None,
            recipient_id: identity.audit_recipient().id().into(),
        }
    }
    fn snapshot(root: &Path) -> BTreeMap<PathBuf, String> {
        fn walk(root: &Path, result: &mut BTreeMap<PathBuf, String>) {
            for entry in std::fs::read_dir(root).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, result)
                } else if path.is_file() {
                    result.insert(
                        path.clone(),
                        format!("{:x}", Sha384::digest(std::fs::read(path).unwrap())),
                    );
                }
            }
        }
        let mut result = BTreeMap::new();
        walk(root, &mut result);
        result
    }
    struct Fixture {
        root: tempfile::TempDir,
        plan: Plan,
        source: Arc<Identity>,
        receiver: Arc<Identity>,
    }
    impl Fixture {
        fn new(cipher: StorageCipher) -> Self {
            let root = tempfile::tempdir().unwrap();
            let recipient = crate::audit::Recipient::generate().unwrap().recipient;
            let source =
                Identity::test_cluster_with_recipient("inspection-source", &[1], recipient.clone())
                    .remove(0);
            let receiver =
                Identity::test_cluster_with_recipient("inspection-receiver", &[9], recipient)
                    .remove(0);
            let database = root.path().join("service.sqlite");
            let registry: Registry = serde_json::from_value(
                serde_json::from_str::<serde_json::Value>(include_str!(
                    "../../config/example.json"
                ))
                .unwrap()["registry"]
                    .clone(),
            )
            .unwrap();
            let store =
                Store::sealed_with_cipher(&database, &registry, cipher, source.clone()).unwrap();
            store
                .audit(&serde_json::json!({"operation":"seal","caller":"PRIVATE_INSPECTION_ACTOR"}))
                .unwrap();
            let archive_path = root.path().join("archive.sqlite");
            let limits = crate::audit_receiver::Limits {
                records: 64,
                envelope_bytes: 4 * 1024 * 1024,
            };
            let mut archive = crate::audit_receiver::Receiver::create(
                &archive_path,
                receiver.clone(),
                source.verifier().clone(),
                limits,
            )
            .unwrap();
            let archive_id = archive.statistics().unwrap().database_id;
            store
                .provision_audit_delivery(receiver.verifier(), &archive_id)
                .unwrap();
            let (cursor, request) = store
                .pending_audit_delivery(receiver.verifier(), &archive_id)
                .unwrap()
                .unwrap();
            let receipt = archive.receive(&request).unwrap();
            store
                .acknowledge_audit_delivery(receiver.verifier(), &cursor, &request, &receipt)
                .unwrap();
            store
                .audit(&serde_json::json!({"operation":"seal","caller":"PRIVATE_INSPECTION_ACTOR"}))
                .unwrap();
            let (mut local, descriptor) = crate::local_audit::LocalOutbox::create(
                &root.path().join("local"),
                source.clone(),
                cipher,
                crate::local_audit::LocalOutbox::default_limits(),
                Some((receiver.verifier(), &archive_id)),
            )
            .unwrap();
            let collector = crate::denial_audit::Collector::default();
            collector.record(
                crate::denial_audit::Plane::Customer,
                crate::denial_audit::Kind::Authentication,
            );
            local.flush(&collector, &mut None).unwrap();
            local.freeze().unwrap();
            let (cursor, request) = local.pending().unwrap().unwrap();
            let receipt = archive.receive(&request).unwrap();
            local
                .acknowledge(receiver.verifier(), &cursor, &request, &receipt)
                .unwrap();
            collector.record(
                crate::denial_audit::Plane::Customer,
                crate::denial_audit::Kind::Authentication,
            );
            local.flush(&collector, &mut None).unwrap();
            local.freeze().unwrap();
            let plan = Plan {
                version: 2,
                scopes: vec![
                    scope(root.path(), &source, "source-bundle.json"),
                    scope(root.path(), &receiver, "receiver-bundle.json"),
                ],
                artifacts: vec![
                    Artifact::Service {
                        database,
                        scope: source.scope().into(),
                        node_id: 1,
                        raft: None,
                    },
                    Artifact::LocalAudit {
                        descriptor,
                        scope: source.scope().into(),
                        node_id: 1,
                        storage_cipher: cipher,
                    },
                    Artifact::Receiver {
                        database: archive_path,
                        source_scope: source.scope().into(),
                        receiver_scope: receiver.scope().into(),
                        receiver_node: 9,
                        limits,
                        retention: None,
                    },
                ],
            };
            assert!(
                plan.inspect().is_err(),
                "live owners must prevent inspection"
            );
            drop(local);
            drop(store);
            drop(archive);
            Self {
                root,
                plan,
                source,
                receiver,
            }
        }
        fn successor(
            &self,
            scope_index: usize,
            observations: &[Boundary],
            undersized: Option<Purpose>,
        ) -> PathBuf {
            let spec = &self.plan.scopes[scope_index];
            let old = if scope_index == 0 {
                &self.source
            } else {
                &self.receiver
            };
            let bundle = Bundle::load(&spec.bundle_file, &spec.original_anchor_sha384).unwrap();
            let generated = crate::integrity::generate(old.scope(), old.node_id()).unwrap();
            let mut next = bundle.genesis.clone();
            for key in &mut next.keys {
                key.active = false;
                key.bounds = PURPOSES
                    .into_iter()
                    .map(|purpose| {
                        let max = observations
                            .iter()
                            .filter(|b| {
                                b.scope == old.scope()
                                    && b.key_id == key.key_id
                                    && b.purpose == purpose
                            })
                            .map(|b| b.through)
                            .max()
                            .unwrap_or(0)
                            .max(u64::from(purpose == Purpose::TrustTransition));
                        (
                            purpose,
                            VersionRange {
                                from: 0,
                                through: Some(if undersized == Some(purpose) { 0 } else { max }),
                            },
                        )
                    })
                    .collect();
            }
            next.keys.push(PublicIdentity {
                ..generated.public.clone()
            });
            let signer = Identity::from_documents(
                &Config {
                    scope: old.scope().into(),
                    node_id: old.node_id(),
                    audit_recipient_file: PathBuf::new(),
                    secret_key_file: PathBuf::new(),
                    trusted_keys_file: PathBuf::new(),
                },
                &serde_json::from_slice::<SecretDocument>(generated.secret_document()).unwrap(),
                next.clone(),
                old.audit_recipient().clone(),
            )
            .unwrap();
            let mut transition = bundle.prepare(&spec.original_anchor_sha384, next).unwrap();
            transition.previous_approvals.push(
                bundle
                    .endorse(
                        &spec.original_anchor_sha384,
                        &transition,
                        old,
                        ApprovalRole::PreviousApproval,
                    )
                    .unwrap(),
            );
            transition.successor_possessions.push(
                bundle
                    .endorse(
                        &spec.original_anchor_sha384,
                        &transition,
                        &signer,
                        ApprovalRole::SuccessorPossession,
                    )
                    .unwrap(),
            );
            let approved = bundle
                .append(&spec.original_anchor_sha384, transition)
                .unwrap();
            let path = self.root.path().join(format!(
                "candidate-{scope_index}-{}.json",
                if undersized.is_some() { "bad" } else { "good" }
            ));
            write(
                &path,
                &approved.encode(&spec.original_anchor_sha384).unwrap(),
            );
            path
        }
    }
    #[test]
    fn replaced_ownership_paths_cannot_leave_a_successful_inspection_on_an_orphaned_lock() {
        let root = tempfile::tempdir().unwrap();
        let lock = root.path().join("node.lock");
        write(&lock, b"owned");
        let mut sources = Sources::new(BTreeSet::from([lock.clone()])).unwrap();
        std::fs::rename(&lock, root.path().join("orphaned.lock")).unwrap();
        write(&lock, b"replacement");
        assert!(sources.finish().is_err());
        assert_eq!(std::fs::read(&lock).unwrap(), b"replacement");
        assert_eq!(
            std::fs::read(root.path().join("orphaned.lock")).unwrap(),
            b"owned"
        );
    }
    #[test]
    fn inspection_authenticates_all_three_artifact_classes_and_preserves_every_input_for_both_ciphers(
    ) {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new(cipher);
            let before = snapshot(fixture.root.path());
            let report = fixture.plan.inspect().unwrap();
            assert_eq!(report.artifacts, 3);
            assert_eq!(report.coverage, "declared-artifacts-only");
            assert_eq!(snapshot(fixture.root.path()), before);
            for purpose in [
                Purpose::StateManifest,
                Purpose::AuditEvent,
                Purpose::AuditDelivery,
                Purpose::AuditAcknowledgement,
                Purpose::LocalAudit,
                Purpose::LocalAuditState,
                Purpose::AuditReceiverState,
            ] {
                assert!(
                    report.boundaries.iter().any(|b| b.purpose == purpose),
                    "missing observation: {purpose:?}"
                );
            }
            assert!(!serde_json::to_string(&report)
                .unwrap()
                .contains("PRIVATE_INSPECTION_ACTOR"));
            let mut plan = fixture.plan.clone();
            plan.scopes[0].successor_bundle_file =
                Some(fixture.successor(0, &report.boundaries, None));
            plan.scopes[1].successor_bundle_file =
                Some(fixture.successor(1, &report.boundaries, None));
            let before = snapshot(fixture.root.path());
            let checked = plan.inspect().unwrap();
            assert_eq!(snapshot(fixture.root.path()), before);
            assert!(checked
                .trusts
                .iter()
                .all(|t| t.current_sha384 != t.successor_sha384));
            assert!(checked
                .boundaries
                .iter()
                .any(|b| b.purpose == Purpose::TrustTransition));
        }
    }
    #[test]
    fn undersized_nested_request_or_receipt_bounds_fail_without_publishing_or_modifying_inputs() {
        let fixture = Fixture::new(StorageCipher::default());
        let report = fixture.plan.inspect().unwrap();
        for (scope, purpose) in [
            (0, Purpose::AuditDelivery),
            (1, Purpose::AuditAcknowledgement),
        ] {
            let path = fixture.successor(scope, &report.boundaries, Some(purpose));
            let mut plan = fixture.plan.clone();
            plan.scopes[scope].successor_bundle_file = Some(path);
            let before = snapshot(fixture.root.path());
            assert!(plan.inspect().is_err());
            assert_eq!(snapshot(fixture.root.path()), before);
        }
    }
    #[test]
    fn inspection_rejects_sidecars_aliases_missing_contexts_and_tampered_state_without_adoption() {
        let fixture = Fixture::new(StorageCipher::default());
        let Artifact::Service { database, .. } = &fixture.plan.artifacts[0] else {
            unreachable!()
        };
        let wal = PathBuf::from(format!("{}-wal", database.display()));
        write(&wal, b"UNRECOVERED_WAL");
        let before = snapshot(fixture.root.path());
        assert!(fixture.plan.inspect().is_err());
        assert_eq!(snapshot(fixture.root.path()), before);
        std::fs::remove_file(wal).unwrap();
        let mut missing = fixture.plan.clone();
        missing.scopes.pop();
        assert!(missing.inspect().is_err());
        let mut duplicate = fixture.plan.clone();
        duplicate.artifacts.push(duplicate.artifacts[0].clone());
        assert!(duplicate.inspect().is_err());
        let db = Connection::open(database).unwrap();

        assert_eq!(
            db.execute("UPDATE audit SET event='{}' WHERE sequence=1", [])
                .unwrap(),
            1
        );
        drop(db);
        let before = snapshot(fixture.root.path());
        assert!(fixture.plan.inspect().is_err());
        assert_eq!(snapshot(fixture.root.path()), before);
    }
    #[test]
    fn signing_callback_retains_real_ownership_and_rechecks_inputs_before_returning() {
        let fixture = Fixture::new(Default::default());
        let database = fixture
            .plan
            .artifacts
            .iter()
            .find_map(|a| match a {
                Artifact::Service { database, .. } => Some(database),
                _ => None,
            })
            .unwrap();
        let bundle = &fixture.plan.scopes[0].bundle_file;
        let original = std::fs::read(bundle).unwrap();
        let called = std::cell::Cell::new(false);
        let result = fixture.plan.inspect_using_with(
            Sources::new(BTreeSet::new()).unwrap(),
            Default::default(),
            |report, _, _| {
                called.set(true);
                let competing = std::fs::OpenOptions::new()
                    .read(true)
                    .open(database.with_extension("sqlite.lock"))
                    .unwrap();
                assert!(fs2::FileExt::try_lock_exclusive(&competing).is_err());
                std::fs::write(bundle, b"changed during signing callback").unwrap();
                Ok(report)
            },
        );
        assert!(called.get());
        assert_eq!(
            result.err(),
            Some("inspection input changed during verification")
        );
        std::fs::write(bundle, &original).unwrap();
        assert!(fixture.plan.inspect().is_ok());
    }
}
