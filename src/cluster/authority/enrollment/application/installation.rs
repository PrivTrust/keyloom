//! Fresh, quarantined learner roots. Publication here is not runtime activation.
use super::*;
use fs2::FileExt;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const DOMAIN: &str = "keyloom:learner-installation:v1";
const MAX_RECEIPT: usize = 2 * 1024 * 1024;
const MAX_LOG: usize = crate::integrity::MAX_ARTIFACT_BYTES + 1024 * 1024;
const LOG_SCHEMA: &str = "CREATE TABLE meta(key TEXT PRIMARY KEY,value BLOB NOT NULL);CREATE TABLE entries(idx INTEGER PRIMARY KEY,data BLOB NOT NULL);";

pub mod recovery;

/// Retain independently after preparation; an inspected bundle cannot supply
/// its own expected receipt pin. This is not a live service admission permit.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub receipt_sha384: String,
    pub enrollment_sha384: String,
    pub root_sha384: String,
    pub manifest_sha384: String,
    pub target: Binding,
}
pub struct Prepared {
    pub directory: PathBuf,
    pub database: PathBuf,
    pub raft_directory: PathBuf,
    pub pin: Pin,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Content {
    version: u32,
    enrollment: Enrollment,
    enrollment_sha384: String,
    anchor_sha384: String,
    database_sha384: String,
    log_sha384: String,
    prepared_at: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    content: Content,
    proof: Proof,
}
trait Bundle {
    fn anchor_version(&self) -> u32 {
        3
    }
    fn marker(&self) -> &'static [u8] {
        DOMAIN.as_bytes()
    }
    fn receipt_limit(&self) -> usize {
        MAX_RECEIPT
    }
    fn encode(&self, content: Content, identity: &Identity, trust: &Trust) -> Result<Vec<u8>> {
        let proof = identity.sign_current_with(
            trust,
            Purpose::MembershipPossession,
            content.enrollment.content.request.content.revision,
            &frame(DOMAIN, &content)?,
        )?;
        serde_json::to_vec(&Receipt { content, proof })
            .map_err(|_| "learner receipt encoding failed")
    }
    fn verify(&self, directory: &Path, pin: &Pin, identity: &Identity) -> Result<()> {
        verify(directory, pin, identity)
    }
    fn recheck(&self) -> Result<()> {
        Ok(())
    }
}
struct Initial;
impl Bundle for Initial {}
fn sync(directory: &Path) -> Result<()> {
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(|_| "learner directory durability uncertain; preserve prepared files")
}
fn create(path: &Path, bytes: &[u8]) -> Result<File> {
    let mut file = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "learner file already exists or is unavailable")?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "learner file durability uncertain; preserve prepared files")?;
    Ok(file)
}
fn private_directory(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| "learner directory unavailable")?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err("learner directory must be private and owned");
    }
    Ok(())
}
fn inventory(directory: &Path, expected: &[&str]) -> Result<()> {
    let mut names = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(directory).map_err(|_| "learner inventory unavailable")? {
        let entry = entry.map_err(|_| "learner inventory unavailable")?;
        if names.len() >= expected.len() || !names.insert(entry.file_name()) {
            return Err("unexpected prepared learner files");
        }
    }
    if names != expected.iter().map(std::ffi::OsString::from).collect() {
        return Err("prepared learner file inventory mismatch");
    }
    Ok(())
}
fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "prepared learner file unavailable")?;
    let meta = file
        .metadata()
        .map_err(|_| "prepared learner file metadata unavailable")?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
        || meta.len() == 0
        || meta.len() > limit as u64
    {
        return Err("prepared learner file custody or bounds invalid");
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "prepared learner file read failed")?;
    if bytes.len() as u64 != meta.len() {
        return Err("prepared learner file changed while reading");
    }
    Ok(bytes)
}
impl Application {
    /// Create a fresh encrypted application and independently owned snapshot log
    /// under a private parent. Existing destinations are never overwritten.
    /// The published directory remains quarantined until runtime activation is
    /// implemented. Do not remove its staging marker manually.
    pub fn prepare_installation(self, destination: &Path, identity: &Identity) -> Result<Prepared> {
        self.prepare_installation_inner(destination, identity, &Initial, |_| Ok(()), || Ok(()))
    }
    #[cfg(test)]
    pub(in crate::cluster) fn prepare_installation_fault(
        self,
        destination: &Path,
        identity: &Identity,
    ) -> Result<Prepared> {
        self.prepare_installation_inner(
            destination,
            identity,
            &Initial,
            |_| Err("injected learner publication failure"),
            || Ok(()),
        )
    }
    #[cfg(test)]
    pub(in crate::cluster) fn prepare_installation_post_publish_fault(
        self,
        destination: &Path,
        identity: &Identity,
    ) -> Result<Prepared> {
        self.prepare_installation_inner(
            destination,
            identity,
            &Initial,
            |_| Ok(()),
            || Err("injected learner post-rename failure"),
        )
    }
    fn prepare_installation_inner(
        self,
        destination: &Path,
        identity: &Identity,
        bundle: &impl Bundle,
        after_files: impl FnOnce(&Path) -> Result<()>,
        after_rename: impl FnOnce() -> Result<()>,
    ) -> Result<Prepared> {
        self.recheck(crate::identity::now())?;
        bundle.recheck()?;
        let c = &self.enrollment.enrollment.content;
        let binding = &c.request.content.target;
        if identity.scope() != binding.scope
            || identity.node_id() != binding.node_id
            || identity.key_id() != c.request.content.machine_key_id
        {
            return Err("learner installation local identity mismatch");
        }
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(|_| "learner parent unavailable")?;
        private_directory(&parent)?;
        let name = destination
            .file_name()
            .ok_or("invalid learner destination")?;
        let destination = parent.join(name);
        match std::fs::symlink_metadata(&destination) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("learner destination must not exist"),
        }
        let nonce: String = crate::crypto::random::<16>()?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let stage = parent.join(format!(".keyloom-learner-{nonce}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&stage)
            .map_err(|_| "learner staging creation failed")?;
        // The final path is not visible until this marker and every owned file
        // are durable. An interrupted staging root remains unusable.
        create(&stage.join(crate::quarantine::MARKER), bundle.marker())?;
        sync(&stage)?;
        let database = stage.join("application.sqlite");
        let anchor = serde_json::to_vec(&crate::admission::ServiceAnchor {
            version: bundle.anchor_version(),
            admission: binding.clone(),
        })
        .map_err(|_| "learner anchor encoding failed")?;
        let lock = create(&database.with_extension("sqlite.lock"), &anchor)?;
        lock.try_lock_exclusive()
            .map_err(|_| "learner root already owned")?;
        let payload = self
            .enrollment
            .snapshot_payload(&self.snapshot, crate::identity::now())?;
        let application = create(&database, payload)?;
        crate::admission::ApplicationRoot::capture(&database, &application, binding.clone())?;
        let raft = stage.join("raft");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&raft)
            .map_err(|_| "learner Raft directory creation failed")?;
        let node = create(
            &raft.join("node.lock"),
            &crate::admission::node_anchor(binding)?,
        )?;
        node.try_lock_exclusive()
            .map_err(|_| "learner voting log already owned")?;
        let log_path = raft.join("raft.sqlite");
        create(&log_path, &[])?;
        let mut log = Connection::open_with_flags(
            &log_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| "learner log creation failed")?;
        log.execute_batch(
            "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON",
        )
        .map_err(|_| "learner log policy failed")?;
        let tx = log
            .transaction()
            .map_err(|_| "learner log transaction unavailable")?;
        tx.execute_batch(LOG_SCHEMA)
            .map_err(|_| "learner log schema failed")?;
        let hard = raft::eraftpb::HardState {
            term: c.term,
            commit: c.index,
            ..Default::default()
        };
        for (key, value) in [
            (
                "identity",
                crate::admission::raft_identity(
                    binding.node_id,
                    &c.request.content.manifest_sha384,
                    binding,
                )?,
            ),
            ("snapshot", self.snapshot.encode_to_vec()),
            (
                "hard",
                crate::cluster::hard_state::seal(
                    identity,
                    &self.cache.trust,
                    binding,
                    &c.request.content.manifest_sha384,
                    c.index,
                    &hard,
                )?,
            ),
        ] {
            tx.execute(
                "INSERT INTO meta VALUES(?1,?2)",
                rusqlite::params![key, value],
            )
            .map_err(|_| "learner log initialization failed")?;
        }
        tx.commit()
            .map_err(|_| "learner log commit uncertain; preserve prepared files")?;
        log.close().map_err(|_| "learner log close failed")?;
        File::open(&log_path)
            .and_then(|file| file.sync_all())
            .map_err(|_| "learner log durability uncertain")?;
        let content = Content {
            version: 1,
            enrollment: self.enrollment.enrollment.clone(),
            enrollment_sha384: self.enrollment.enrollment.digest()?,
            anchor_sha384: crate::identity::fingerprint(&anchor),
            database_sha384: crate::identity::fingerprint(payload),
            log_sha384: crate::identity::fingerprint(&read(&log_path, MAX_LOG)?),
            prepared_at: crate::identity::now(),
        };
        let receipt = bundle.encode(content, identity, &self.enrollment.trust)?;
        if receipt.len() > bundle.receipt_limit() {
            return Err("learner receipt exceeds byte bounds");
        }
        create(&crate::admission::path(&database), &receipt)?;
        let pin = Pin {
            receipt_sha384: crate::identity::fingerprint(&receipt),
            enrollment_sha384: self.enrollment.enrollment.digest()?,
            root_sha384: c.request.content.root_sha384.clone(),
            manifest_sha384: c.request.content.manifest_sha384.clone(),
            target: binding.clone(),
        };
        sync(&raft)?;
        sync(&stage)?;
        after_files(&stage)?;
        self.recheck(crate::identity::now())?;
        bundle.verify(&stage, &pin, identity)?;
        let parent_file = File::open(&parent).map_err(|_| "learner parent unavailable")?;
        bundle.recheck()?;
        lifetime(c.issued_at, c.expires_at, crate::identity::now())?;
        rustix::fs::renameat_with(
            &parent_file,
            stage.file_name().ok_or("invalid learner stage")?,
            &parent_file,
            name,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| "learner publication uncertain; preserve staging and destination")?;
        after_rename()?;
        sync(&parent)?;
        Ok(Prepared {
            database: destination.join("application.sqlite"),
            raft_directory: destination.join("raft"),
            directory: destination,
            pin,
        })
    }
}

/// Inspect an unchanged prepared root against independently retained pins.
/// This verifies initial installation, not current membership or runtime admission.
pub fn verify(directory: &Path, pin: &Pin, identity: &Identity) -> Result<()> {
    verify_key(
        directory,
        pin,
        identity.scope(),
        identity.node_id(),
        identity.key_id(),
    )
}
fn verify_key(directory: &Path, pin: &Pin, scope: &str, node: u64, key: &str) -> Result<()> {
    private_directory(directory)?;
    private_directory(&directory.join("raft"))?;
    inventory(
        directory,
        &[
            crate::quarantine::MARKER,
            "application.sqlite",
            "application.sqlite.lock",
            "application.admission.json",
            "raft",
        ],
    )?;
    inventory(&directory.join("raft"), &["node.lock", "raft.sqlite"])?;
    if read(&directory.join(crate::quarantine::MARKER), 128)? != DOMAIN.as_bytes() {
        return Err("learner preparation quarantine marker mismatch");
    }
    let database = directory.join("application.sqlite");
    let bytes = read(&crate::admission::path(&database), MAX_RECEIPT)?;
    if crate::identity::fingerprint(&bytes) != pin.receipt_sha384 {
        return Err("learner receipt pin mismatch");
    }
    let receipt: Receipt = serde_json::from_slice(&bytes).map_err(|_| "invalid learner receipt")?;
    if serde_json::to_vec(&receipt).map_err(|_| "learner receipt encoding failed")? != bytes {
        return Err("noncanonical learner receipt");
    }
    receipt.verify_pin(pin, scope, node, key)?;
    let c = &receipt.content;
    let anchor = read(&database.with_extension("sqlite.lock"), 65536)?;
    let expected = serde_json::to_vec(&crate::admission::ServiceAnchor {
        version: 3,
        admission: pin.target.clone(),
    })
    .map_err(|_| "learner anchor encoding failed")?;
    if anchor != expected
        || crate::identity::fingerprint(&anchor) != c.anchor_sha384
        || crate::identity::fingerprint(&read(&database, crate::integrity::MAX_ARTIFACT_BYTES)?)
            != c.database_sha384
        || crate::identity::fingerprint(&read(&directory.join("raft/raft.sqlite"), MAX_LOG)?)
            != c.log_sha384
        || read(&directory.join("raft/node.lock"), 65536)?
            != crate::admission::node_anchor(&pin.target)?
    {
        return Err("prepared learner files differ from signed receipt");
    }
    Ok(())
}
impl Receipt {
    fn verify_pin(&self, pin: &Pin, scope: &str, node: u64, key: &str) -> Result<Verified> {
        let encoded = serde_json::to_vec(self).map_err(|_| "learner receipt encoding failed")?;
        if crate::identity::fingerprint(&encoded) != pin.receipt_sha384 {
            return Err("learner receipt pin mismatch");
        }
        let receipt = self;
        let c = &receipt.content;
        if c.version != 1 || c.enrollment_sha384 != pin.enrollment_sha384 {
            return Err("learner receipt version or enrollment pin mismatch");
        }
        let enrolled = Enrollment::parse_verified(
            &c.enrollment.encode()?,
            &pin.enrollment_sha384,
            &pin.root_sha384,
            &pin.manifest_sha384,
            &pin.target,
            c.prepared_at,
        )?;
        let request = &enrolled.enrollment.content.request.content;
        if scope != pin.target.scope
            || node != pin.target.node_id
            || key != request.machine_key_id
            || receipt.proof.node_id != pin.target.node_id
            || receipt.proof.key_id != request.machine_key_id
        {
            return Err("learner receipt local machine mismatch");
        }
        enrolled.trust.verify_current(
            Purpose::MembershipPossession,
            request.revision,
            &frame(DOMAIN, c)?,
            &receipt.proof,
        )?;
        Ok(enrolled)
    }
}
