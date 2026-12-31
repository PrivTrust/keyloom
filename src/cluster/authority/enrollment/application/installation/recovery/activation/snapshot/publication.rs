//! Consistent current image publication with durable role-specific evidence.
//! Published roots remain quarantined until runtime admission is implemented.
use super::*;
use crate::cluster::authority::enrollment::application::installation::sync;
use crate::cluster::authority::enrollment::application::installation::{
    inventory, private_directory, read, recovery, Bundle, Content, Pin, Prepared, Receipt, MAX_LOG,
};
const DOMAIN: &str = "keyloom:learner-current-root:v1";
const MAX_RECORD: usize = 8 * 1024 * 1024;
pub mod service;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Data {
    version: u32,
    origin_pin: Pin,
    origin: Receipt,
    authorization: Grant,
    current: Content,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    content: Data,
    proof: Proof,
}

/// Persistent current-root candidate, with its independent receipt pin. It
/// contains no local runtime owner and does not authorize quarantine removal.
pub struct Published {
    pub root: Prepared,
    pub origin: Pin,
}
struct Plan<'a> {
    authorized: &'a Authorized,
    origin: Receipt,
    registry: Registry,
    cipher: StorageCipher,
}
impl Bundle for Plan<'_> {
    fn anchor_version(&self) -> u32 {
        4
    }
    fn marker(&self) -> &'static [u8] {
        DOMAIN.as_bytes()
    }
    fn receipt_limit(&self) -> usize {
        MAX_RECORD
    }
    fn encode(&self, current: Content, identity: &Identity, trust: &Trust) -> Result<Vec<u8>> {
        let sequence = current.enrollment.content.request.content.revision;
        let content = Data {
            version: 1,
            origin_pin: self.authorized.prepared().pin.clone(),
            origin: self.origin.clone(),
            authorization: self.authorized.grant.clone(),
            current,
        };
        let proof = identity.sign_current_with(
            trust,
            Purpose::MembershipPossession,
            sequence,
            &frame(DOMAIN, &content)?,
        )?;
        serde_json::to_vec(&Record { content, proof })
            .map_err(|_| "current learner receipt encoding failed")
    }
    fn verify(&self, directory: &Path, pin: &Pin, identity: &Identity) -> Result<()> {
        verify(directory, pin, identity, &self.registry, self.cipher)
    }
    fn recheck(&self) -> Result<()> {
        self.authorized.recheck(crate::identity::now())
    }
}
impl Current {
    /// Publish a NEW candidate; never replace the prepared root. Both
    /// application and fresh local snapshot log derive from this current image.
    /// Original ownership stays held through final rename and directory sync.
    pub fn publish(self, destination: &Path, identity: &Identity) -> Result<Published> {
        self.publish_inner(destination, identity, |_| Ok(()), || Ok(()))
    }
    #[cfg(test)]
    pub(in crate::cluster) fn publish_fault(
        self,
        destination: &Path,
        identity: &Identity,
        after_rename: bool,
    ) -> Result<Published> {
        self.publish_inner(
            destination,
            identity,
            |_| {
                if after_rename {
                    Ok(())
                } else {
                    Err("injected current root pre-publication failure")
                }
            },
            || {
                if after_rename {
                    Err("injected current root post-rename failure")
                } else {
                    Ok(())
                }
            },
        )
    }
    fn publish_inner(
        self,
        destination: &Path,
        identity: &Identity,
        after_files: impl FnOnce(&Path) -> Result<()>,
        after_rename: impl FnOnce() -> Result<()>,
    ) -> Result<Published> {
        self.recheck(crate::identity::now())?;
        let origin: Receipt = serde_json::from_slice(&read(
            &self
                .authorized
                .prepared()
                .database
                .with_extension("admission.json"),
            crate::cluster::authority::enrollment::application::installation::MAX_RECEIPT,
        )?)
        .map_err(|_| "original learner receipt unavailable")?;
        let Self {
            authorized,
            application,
        } = self;
        let plan = Plan {
            authorized: &authorized,
            origin,
            registry: application.registry.clone(),
            cipher: application.cipher,
        };
        let root = application.prepare_installation_inner(
            destination,
            identity,
            &plan,
            after_files,
            after_rename,
        )?;
        Ok(Published {
            root,
            origin: authorized.prepared().pin.clone(),
        })
    }
}
fn record(directory: &Path, pin: &Pin, identity: &Identity) -> Result<(Record, Verified)> {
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
        return Err("current learner quarantine marker mismatch");
    }
    let bytes = read(&directory.join("application.admission.json"), MAX_RECORD)?;
    certificate(&bytes, pin, identity)
}
fn certificate(bytes: &[u8], pin: &Pin, identity: &Identity) -> Result<(Record, Verified)> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD {
        return Err("current learner receipt size invalid");
    }
    if crate::identity::fingerprint(bytes) != pin.receipt_sha384 {
        return Err("current learner receipt pin mismatch");
    }
    let record: Record =
        serde_json::from_slice(bytes).map_err(|_| "invalid current learner receipt")?;
    if serde_json::to_vec(&record).map_err(|_| "current learner receipt encoding failed")? != bytes
    {
        return Err("noncanonical current learner receipt");
    }
    let c = &record.content;
    let current = &c.current;
    if c.version != 1
        || current.version != 1
        || current.enrollment_sha384 != pin.enrollment_sha384
        || pin.target != c.origin_pin.target
        || pin.root_sha384 != c.origin_pin.root_sha384
        || pin.manifest_sha384 != c.origin_pin.manifest_sha384
    {
        return Err("current learner receipt authority coordinates differ");
    }
    c.origin.verify_pin(
        &c.origin_pin,
        identity.scope(),
        identity.node_id(),
        identity.key_id(),
    )?;
    let grant = &c.authorization.content;
    if grant.request.content.receipt_sha384 != c.origin_pin.receipt_sha384
        || grant.request.content.enrollment_sha384 != c.origin_pin.enrollment_sha384
        || grant.request.content.prepared_at != c.origin.content.prepared_at
        || grant.request.content.enrollment.encode()? != c.origin.content.enrollment.encode()?
    {
        return Err("current learner authorization differs from original receipt");
    }
    let effective = c.authorization.verify(current.prepared_at)?;
    let enrolled = &current.enrollment.content;
    if current.enrollment.digest()? != pin.enrollment_sha384
        || enrolled.minimum_head.is_none()
        || enrolled.chain.digest()? != grant.chain.digest()?
        || enrolled.index < grant.applied_index
        || enrolled.term < grant.raft_term
        || !voter(&effective, enrolled.source_node)
        || enrolled.source_node != current.enrollment.proof.node_id
    {
        return Err("current learner image differs from fresh authorization");
    }
    effective.verifier().verify_current(
        Purpose::Snapshot,
        enrolled.index,
        &frame(
            crate::cluster::authority::enrollment::ENROLLMENT_DOMAIN,
            enrolled,
        )?,
        &current.enrollment.proof,
    )?;
    if record.proof.node_id != pin.target.node_id || record.proof.key_id != identity.key_id() {
        return Err("current learner local receipt owner mismatch");
    }
    effective.verifier().verify_current(
        Purpose::MembershipPossession,
        effective.revision(),
        &frame(DOMAIN, c)?,
        &record.proof,
    )?;
    let verified = current.enrollment.clone().verify_contents(
        &pin.root_sha384,
        &pin.manifest_sha384,
        &pin.target,
        current.prepared_at,
    )?;
    Ok((record, verified))
}
/// Inspect the unchanged published candidate against independently retained
/// pins. This is initial publication verification, not a live runtime permit.
pub fn verify(
    directory: &Path,
    pin: &Pin,
    identity: &Identity,
    registry: &Registry,
    cipher: StorageCipher,
) -> Result<()> {
    inspect(directory, pin, identity, registry, cipher).map(|_| ())
}
fn inspect(
    directory: &Path,
    pin: &Pin,
    identity: &Identity,
    registry: &Registry,
    cipher: StorageCipher,
) -> Result<(Record, Application)> {
    let (record, verified) = record(directory, pin, identity)?;
    let current = &record.content.current;
    let anchor = read(&directory.join("application.sqlite.lock"), 65536)?;
    let expected = serde_json::to_vec(&crate::admission::ServiceAnchor {
        version: 4,
        admission: pin.target.clone(),
    })
    .map_err(|_| "current learner anchor encoding failed")?;
    let database = read(
        &directory.join("application.sqlite"),
        crate::integrity::MAX_ARTIFACT_BYTES,
    )?;
    let log = read(&directory.join("raft/raft.sqlite"), MAX_LOG)?;
    if anchor != expected
        || crate::identity::fingerprint(&anchor) != current.anchor_sha384
        || crate::identity::fingerprint(&database) != current.database_sha384
        || crate::identity::fingerprint(&log) != current.log_sha384
        || read(&directory.join("raft/node.lock"), 65536)?
            != crate::admission::node_anchor(&pin.target)?
    {
        return Err("current learner files differ from published receipt");
    }
    let expected = recovery::EnrollmentPin {
        enrollment_sha384: pin.enrollment_sha384.clone(),
        root_sha384: pin.root_sha384.clone(),
        manifest_sha384: pin.manifest_sha384.clone(),
        target: pin.target.clone(),
    };
    let snapshot = recovery::snapshot(&log, &expected, &verified.trust)?;
    let payload = verified.snapshot_payload(&snapshot, current.prepared_at)?;
    if payload != database {
        return Err("current learner application and snapshot log diverge");
    }
    let application = verified.validate_application(
        &snapshot,
        identity,
        registry,
        cipher,
        current.prepared_at,
    )?;
    Ok((record, application))
}

/// Holds actual current-root component locks after recovery. Serialized pins or
/// certificates cannot manufacture this ownership.
pub struct Reconciled {
    published: Published,
    record: Record,
    application: Application,
    locks: (File, File),
}
pub fn reconcile(
    directory: &Path,
    origin: &recovery::EnrollmentPin,
    identity: &Identity,
    registry: &Registry,
    cipher: StorageCipher,
) -> Result<Reconciled> {
    private_directory(directory)?;
    let directory = directory
        .canonicalize()
        .map_err(|_| "current root directory unavailable")?;
    private_directory(&directory.join("raft"))?;
    let locks = (
        recovery::lock(&directory.join("application.sqlite.lock"))?,
        recovery::lock(&directory.join("raft/node.lock"))?,
    );
    let bytes = read(&directory.join("application.admission.json"), MAX_RECORD)?;
    let data: Record =
        serde_json::from_slice(&bytes).map_err(|_| "current root receipt invalid")?;
    let expected = &data.content.origin_pin;
    if expected.enrollment_sha384 != origin.enrollment_sha384
        || expected.root_sha384 != origin.root_sha384
        || expected.manifest_sha384 != origin.manifest_sha384
        || expected.target != origin.target
    {
        return Err("current root differs from independent original enrollment");
    }
    let pin = Pin {
        receipt_sha384: crate::identity::fingerprint(&bytes),
        enrollment_sha384: data.content.current.enrollment_sha384.clone(),
        root_sha384: origin.root_sha384.clone(),
        manifest_sha384: origin.manifest_sha384.clone(),
        target: origin.target.clone(),
    };
    // This local pin is derived only for receipt transport. Independent original
    // enrollment, both source signatures and exact source payload/log equality
    // must all authenticate before returning any recovered publication result.
    let (record, application) = inspect(&directory, &pin, identity, registry, cipher)?;
    let published = Published {
        origin: record.content.origin_pin.clone(),
        root: Prepared {
            database: directory.join("application.sqlite"),
            raft_directory: directory.join("raft"),
            directory,
            pin,
        },
    };
    let result = Reconciled {
        published,
        record,
        application,
        locks,
    };
    result.require_files()?;
    result.sync()?;
    Ok(result)
}
impl Reconciled {
    pub fn published(&self) -> &Published {
        &self.published
    }
    pub fn recheck(&self, now: u64) -> Result<()> {
        self.require_files()?;
        let c = &self.record.content.authorization.content;
        window(c.issued_at, c.expires_at, now)?;
        self.application.recheck(now)
    }
    fn require_files(&self) -> Result<()> {
        let directory = &self.published.root.directory;
        recovery::require_lock(&directory.join("application.sqlite.lock"), &self.locks.0)?;
        recovery::require_lock(&directory.join("raft/node.lock"), &self.locks.1)?;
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
        if read(&directory.join(crate::quarantine::MARKER), 128)? != DOMAIN.as_bytes()
            || crate::identity::fingerprint(&read(
                &directory.join("application.admission.json"),
                MAX_RECORD,
            )?) != self.published.root.pin.receipt_sha384
        {
            return Err("current root evidence changed after reconciliation");
        }
        let c = &self.record.content.current;
        for (name, limit, hash) in [
            ("application.sqlite.lock", 65536, &c.anchor_sha384),
            (
                "application.sqlite",
                crate::integrity::MAX_ARTIFACT_BYTES,
                &c.database_sha384,
            ),
            ("raft/raft.sqlite", MAX_LOG, &c.log_sha384),
        ] {
            if crate::identity::fingerprint(&read(&directory.join(name), limit)?) != *hash {
                return Err("current root files changed after reconciliation");
            }
        }
        if read(&directory.join("raft/node.lock"), 65536)?
            != crate::admission::node_anchor(&self.published.root.pin.target)?
        {
            return Err("current root node binding changed");
        }
        Ok(())
    }
    fn sync(&self) -> Result<()> {
        let directory = &self.published.root.directory;
        for name in [
            "application.sqlite",
            "application.sqlite.lock",
            "application.admission.json",
            "raft/node.lock",
            "raft/raft.sqlite",
            crate::quarantine::MARKER,
        ] {
            File::open(directory.join(name))
                .and_then(|file| file.sync_all())
                .map_err(|_| "current root recovery durability uncertain")?;
        }
        sync(&directory.join("raft"))?;
        sync(directory)?;
        sync(
            directory
                .parent()
                .ok_or("current root parent unavailable")?,
        )?;
        self.require_files()
    }
    pub fn publish(self, destination: &Path) -> Result<Published> {
        self.publish_at(destination, crate::identity::now)
    }
    #[cfg(test)]
    pub(in crate::cluster) fn publish_expired_for_test(
        self,
        destination: &Path,
    ) -> Result<Published> {
        let expired = self
            .record
            .content
            .authorization
            .content
            .expires_at
            .saturating_add(1);
        self.publish_at(destination, || expired)
    }
    fn publish_at(self, destination: &Path, now: impl Fn() -> u64) -> Result<Published> {
        self.require_files()?;
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(|_| "current root destination parent unavailable")?;
        private_directory(&parent)?;
        let name = destination
            .file_name()
            .ok_or("invalid current root destination")?;
        let destination = parent.join(name);
        if destination == self.published.root.directory {
            self.sync()?;
            return Ok(self.published);
        }
        if self.published.root.directory.parent() != Some(parent.as_path())
            || !self
                .published
                .root
                .directory
                .file_name()
                .ok_or("invalid current root stage")?
                .to_string_lossy()
                .starts_with(".keyloom-learner-")
        {
            return Err("current root can only publish a sibling hidden stage");
        }
        match std::fs::symlink_metadata(&destination) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("current root destination already exists"),
        }
        let c = &self.record.content.authorization.content;
        self.recheck(now())?;
        let parent_file = File::open(&parent).map_err(|_| "current root parent unavailable")?;
        window(c.issued_at, c.expires_at, now())?;
        rustix::fs::renameat_with(
            &parent_file,
            self.published
                .root
                .directory
                .file_name()
                .ok_or("invalid current root stage")?,
            &parent_file,
            name,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| "current root publication uncertain; preserve both paths")?;
        sync(&parent)?;
        Ok(Published {
            origin: self.published.origin,
            root: Prepared {
                database: destination.join("application.sqlite"),
                raft_directory: destination.join("raft"),
                directory: destination,
                pin: self.published.root.pin,
            },
        })
    }
}
