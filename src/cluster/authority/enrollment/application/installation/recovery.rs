//! Reconcile a complete quarantined preparation using independent enrollment pins.
use super::*;
pub mod activation;

/// Provision before preparation. Unlike Pin, no local receipt is trusted yet.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentPin {
    pub enrollment_sha384: String,
    pub root_sha384: String,
    pub manifest_sha384: String,
    pub target: Binding,
}

/// Exact unchanged files held under both real local component locks. This is
/// neither serializable nor a permit to start a service or remove quarantine.
pub struct Recovered {
    prepared: Prepared,
    application: Application,
    locks: (File, File),
}
impl Application {
    pub fn enrollment_pin(&self) -> Result<EnrollmentPin> {
        let c = &self.enrollment.enrollment.content;
        Ok(EnrollmentPin {
            enrollment_sha384: self.enrollment.enrollment.digest()?,
            root_sha384: c.request.content.root_sha384.clone(),
            manifest_sha384: c.request.content.manifest_sha384.clone(),
            target: c.request.content.target.clone(),
        })
    }
}
fn lock(path: &Path) -> Result<File> {
    // Validate custody before using the handle, and retain the actual flock for
    // all parsing, durability reconciliation and any subsequent rename.
    read(path, 65536)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "learner recovery lock unavailable")?;
    let meta = file
        .metadata()
        .map_err(|_| "learner recovery lock metadata unavailable")?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o077 != 0
        || meta.len() == 0
        || meta.len() > 65536
    {
        return Err("learner recovery lock custody invalid");
    }
    file.try_lock_exclusive()
        .map_err(|_| "learner preparation is already owned")?;
    require_lock(path, &file)?;
    Ok(file)
}
fn require_lock(path: &Path, file: &File) -> Result<()> {
    let held = file
        .metadata()
        .map_err(|_| "learner recovery held lock unavailable")?;
    let current =
        std::fs::symlink_metadata(path).map_err(|_| "learner recovery lock path unavailable")?;
    if !current.is_file()
        || current.nlink() != 1
        || current.uid() != rustix::process::geteuid().as_raw()
        || current.permissions().mode() & 0o077 != 0
        || current.dev() != held.dev()
        || current.ino() != held.ino()
    {
        return Err("learner recovery lock owner changed");
    }
    Ok(())
}
type Object = (String, String, String, Option<String>);
fn objects(db: &Connection) -> Result<Vec<Object>> {
    let mut query = db
        .prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name LIMIT 9")
        .map_err(|_| "learner recovery log schema unavailable")?;
    let rows = query
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(|_| "learner recovery log schema unavailable")?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| "learner recovery log schema invalid")
}
fn snapshot(log: &[u8], pin: &EnrollmentPin, trust: &Trust) -> Result<Snapshot> {
    let source = crate::integrity::inspection::memory_database(log.to_vec())?;
    let expected =
        Connection::open_in_memory().map_err(|_| "learner recovery log schema unavailable")?;
    expected
        .execute_batch(LOG_SCHEMA)
        .map_err(|_| "learner recovery log schema unavailable")?;
    if objects(&source)? != objects(&expected)? {
        return Err("learner recovery log schema mismatch");
    }
    let entries: i64 = source
        .query_row("SELECT count(*) FROM entries", [], |row| row.get(0))
        .map_err(|_| "learner recovery entries unavailable")?;
    let mut query = source
        .prepare("SELECT key,length(value),value FROM meta ORDER BY key LIMIT 4")
        .map_err(|_| "learner recovery metadata unavailable")?;
    let rows = query
        .query_map([], |row| {
            let size: i64 = row.get(1)?;
            if !(1..=crate::integrity::MAX_ARTIFACT_BYTES as i64 + 4096).contains(&size) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(2)?))
        })
        .map_err(|_| "learner recovery metadata unavailable")?;
    let meta = rows
        .collect::<std::result::Result<std::collections::BTreeMap<_, _>, _>>()
        .map_err(|_| "learner recovery metadata invalid")?;
    if entries != 0
        || meta.len() != 3
        || meta.get("identity")
            != Some(&crate::admission::raft_identity(
                pin.target.node_id,
                &pin.manifest_sha384,
                &pin.target,
            )?)
    {
        return Err("learner recovery requires fresh local snapshot log");
    }
    let encoded = meta
        .get("snapshot")
        .ok_or("learner recovery snapshot missing")?;
    let snapshot =
        Snapshot::decode(encoded.as_slice()).map_err(|_| "learner recovery snapshot invalid")?;
    let hard = raft::eraftpb::HardState {
        term: snapshot.get_metadata().term,
        commit: snapshot.get_metadata().index,
        ..Default::default()
    };
    let opened = crate::cluster::hard_state::open_current(
        trust,
        &pin.target,
        &pin.manifest_sha384,
        snapshot.get_metadata().index,
        meta.get("hard")
            .ok_or("learner recovery signed voting state missing")?,
    )?;
    if snapshot.encode_to_vec() != *encoded
        || opened.state != hard
        || opened.authorization_index != hard.commit
    {
        return Err("learner recovery initial voting boundary mismatch");
    }
    let check: String = source
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|_| "learner recovery log integrity unavailable")?;
    if check != "ok" {
        return Err("learner recovery log integrity failed");
    }
    Ok(snapshot)
}

/// Recover the local receipt pin only after linking every initial byte back to
/// the independently provisioned enrollment. Works for complete unpublished
/// stages and already-renamed destinations, even after enrollment expiry.
/// Incomplete or changed bundles are preserved and refused; nothing is rebuilt.
pub fn reconcile(
    directory: &Path,
    expected: &EnrollmentPin,
    identity: &Identity,
    registry: &Registry,
    cipher: StorageCipher,
) -> Result<Recovered> {
    private_directory(directory)?;
    let directory = directory
        .canonicalize()
        .map_err(|_| "learner recovery directory unavailable")?;
    private_directory(&directory.join("raft"))?;
    let locks = (
        lock(&directory.join("application.sqlite.lock"))?,
        lock(&directory.join("raft/node.lock"))?,
    );
    let bytes = read(&directory.join("application.admission.json"), MAX_RECEIPT)?;
    let receipt: Receipt =
        serde_json::from_slice(&bytes).map_err(|_| "learner recovery receipt invalid")?;
    if serde_json::to_vec(&receipt).map_err(|_| "learner recovery receipt encoding failed")?
        != bytes
    {
        return Err("noncanonical learner recovery receipt");
    }
    let c = &receipt.content;
    let enrolled = Enrollment::parse_verified(
        &c.enrollment.encode()?,
        &expected.enrollment_sha384,
        &expected.root_sha384,
        &expected.manifest_sha384,
        &expected.target,
        c.prepared_at,
    )?;
    let pin = Pin {
        receipt_sha384: crate::identity::fingerprint(&bytes),
        enrollment_sha384: expected.enrollment_sha384.clone(),
        root_sha384: expected.root_sha384.clone(),
        manifest_sha384: expected.manifest_sha384.clone(),
        target: expected.target.clone(),
    };
    // This derived receipt pin is not independent authority: verify the receipt
    // under pinned enrollment first, then authenticate its snapshot and complete
    // application against that SAME external enrollment below.
    verify(&directory, &pin, identity)?;
    let log = read(&directory.join("raft/raft.sqlite"), MAX_LOG)?;
    let snapshot = snapshot(&log, expected, &enrolled.trust)?;
    let payload = enrolled.snapshot_payload(&snapshot, c.prepared_at)?;
    if crate::identity::fingerprint(payload) != c.database_sha384 {
        return Err("learner recovery application differs from pinned snapshot");
    }
    let application =
        enrolled.validate_application(&snapshot, identity, registry, cipher, c.prepared_at)?;
    for path in [
        "application.sqlite",
        "application.sqlite.lock",
        "application.admission.json",
        "raft/node.lock",
        "raft/raft.sqlite",
        crate::quarantine::MARKER,
    ] {
        File::open(directory.join(path))
            .and_then(|file| file.sync_all())
            .map_err(|_| "learner recovery file durability uncertain")?;
    }
    sync(&directory.join("raft"))?;
    sync(&directory)?;
    sync(
        directory
            .parent()
            .ok_or("learner recovery parent unavailable")?,
    )?;
    let recovered = Recovered {
        prepared: Prepared {
            database: directory.join("application.sqlite"),
            raft_directory: directory.join("raft"),
            directory,
            pin,
        },
        application,
        locks,
    };
    recovered.require_files()?;
    Ok(recovered)
}
impl Recovered {
    pub fn prepared(&self) -> &Prepared {
        &self.prepared
    }
    fn require_files(&self) -> Result<()> {
        require_lock(
            &self.prepared.directory.join("application.sqlite.lock"),
            &self.locks.0,
        )?;
        require_lock(
            &self.prepared.directory.join("raft/node.lock"),
            &self.locks.1,
        )?;
        let request = &self
            .application
            .enrollment
            .enrollment
            .content
            .request
            .content;
        verify_key(
            &self.prepared.directory,
            &self.prepared.pin,
            &request.target.scope,
            request.target.node_id,
            &request.machine_key_id,
        )
    }
    /// Publish a complete hidden stage without replacing any destination.
    /// Repeating against its existing final directory only reconciles durability;
    /// it neither renames again nor refreshes enrollment authorization.
    pub fn publish(self, destination: &Path) -> Result<Prepared> {
        self.publish_with_clock(destination, crate::identity::now)
    }
    #[cfg(test)]
    pub(in crate::cluster) fn publish_expired_for_test(
        self,
        destination: &Path,
    ) -> Result<Prepared> {
        let expired = self
            .application
            .enrollment
            .enrollment
            .content
            .expires_at
            .saturating_add(1);
        self.publish_with_clock(destination, || expired)
    }
    fn publish_with_clock(self, destination: &Path, now: impl Fn() -> u64) -> Result<Prepared> {
        self.require_files()?;
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(|_| "learner recovery destination parent unavailable")?;
        private_directory(&parent)?;
        let name = destination
            .file_name()
            .ok_or("invalid learner recovery destination")?;
        let destination = parent.join(name);
        if destination == self.prepared.directory {
            sync(&parent)?;
            return Ok(self.prepared);
        }
        if self.prepared.directory.parent() != Some(parent.as_path())
            || !self
                .prepared
                .directory
                .file_name()
                .ok_or("invalid learner recovery stage")?
                .to_string_lossy()
                .starts_with(".keyloom-learner-")
        {
            return Err("learner recovery can only publish a sibling hidden stage");
        }
        match std::fs::symlink_metadata(&destination) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("learner recovery destination already exists"),
        }
        self.application.recheck(now())?;
        let c = &self.application.enrollment.enrollment.content;
        let parent_file = File::open(&parent).map_err(|_| "learner recovery parent unavailable")?;
        lifetime(c.issued_at, c.expires_at, now())?;
        rustix::fs::renameat_with(
            &parent_file,
            self.prepared
                .directory
                .file_name()
                .ok_or("invalid learner recovery stage")?,
            &parent_file,
            name,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| "learner recovery publication uncertain; preserve both paths")?;
        sync(&parent)?;
        Ok(Prepared {
            database: destination.join("application.sqlite"),
            raft_directory: destination.join("raft"),
            directory: destination,
            pin: self.prepared.pin,
        })
    }
}

#[cfg(test)]
pub(in crate::cluster) fn resign_receipt_for_test(
    directory: &Path,
    identity: &Identity,
) -> Result<Pin> {
    let path = directory.join("application.admission.json");
    let mut receipt: Receipt = serde_json::from_slice(&read(&path, MAX_RECEIPT)?)
        .map_err(|_| "test receipt unavailable")?;
    let content = &mut receipt.content;
    let c = &content.enrollment.content;
    let enrolled = Enrollment::parse_verified(
        &content.enrollment.encode()?,
        &content.enrollment.digest()?,
        &c.request.content.root_sha384,
        &c.request.content.manifest_sha384,
        &c.request.content.target,
        content.prepared_at,
    )?;
    let pin = EnrollmentPin {
        enrollment_sha384: content.enrollment.digest()?,
        root_sha384: c.request.content.root_sha384.clone(),
        manifest_sha384: c.request.content.manifest_sha384.clone(),
        target: c.request.content.target.clone(),
    };
    content.database_sha384 = crate::identity::fingerprint(&read(
        &directory.join("application.sqlite"),
        crate::integrity::MAX_ARTIFACT_BYTES,
    )?);
    content.log_sha384 =
        crate::identity::fingerprint(&read(&directory.join("raft/raft.sqlite"), MAX_LOG)?);
    receipt.proof = identity.sign_current_with(
        &enrolled.trust,
        Purpose::MembershipPossession,
        enrolled.enrollment.content.request.content.revision,
        &frame(DOMAIN, content)?,
    )?;
    let bytes = serde_json::to_vec(&receipt).map_err(|_| "test receipt encoding failed")?;
    std::fs::write(path, &bytes).map_err(|_| "test receipt write failed")?;
    Ok(Pin {
        receipt_sha384: crate::identity::fingerprint(&bytes),
        enrollment_sha384: pin.enrollment_sha384,
        root_sha384: pin.root_sha384,
        manifest_sha384: pin.manifest_sha384,
        target: pin.target,
    })
}
