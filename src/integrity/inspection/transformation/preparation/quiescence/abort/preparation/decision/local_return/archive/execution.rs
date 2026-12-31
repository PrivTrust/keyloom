//! Resumable, non-overwriting archive delivery. The primary blocker is retained.
use super::*;
pub mod completion;
const EXECUTION_DOMAIN: &str = "keyloom:abort-return-archive-execution:v1";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    version: u32,
    plan_sha384: String,
    archive: staging::Parent,
    proof: Proof,
}
#[derive(Serialize)]
pub struct Delivery {
    pub result: &'static str,
    pub plan_sha384: String,
    pub execution_sha384: String,
    pub archived_files: usize,
    pub primary_blocker_retained: bool,
    pub source_admission_restored: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptionPoint {
    JournalPublished,
    EntryMoved(usize),
}
fn interrupt_at(actual: Option<InterruptionPoint>, point: InterruptionPoint) -> Result<()> {
    if actual == Some(point) {
        Err("injected archive delivery interruption; preserve evidence")
    } else {
        Ok(())
    }
}
fn execution_path(guard: &Path, decision: &str) -> Result<PathBuf> {
    proof_path(guard, decision, "execution")
}
impl Execution {
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            EXECUTION_DOMAIN,
            self.version,
            &self.plan_sha384,
            &self.archive,
        ))
    }
    fn verify(&self, plan: &ArchivePlan, context: &Context) -> Result<()> {
        if self.version != 1
            || self.plan_sha384 != witness::digest(plan)?
            || self.archive.path.file_name() != plan.directory.file_name()
            || self.proof.node_id != plan.intent.component.node_id
        {
            return Err("archive execution differs from signed plan");
        }
        context
            .keys(&plan.intent.component.scope)?
            .current
            .verify_current(
                Purpose::TrustTransition,
                plan.intent.after.content.authority_epoch,
                &self.frame()?,
                &self.proof,
            )
    }
}
fn require_pin(live: &mut Sources, actual: &Path, expected: &FilePin) -> Result<()> {
    if !matches!(expected.permission_mask, 0o077 | 0o022) {
        return Err("archive input permission mask is unsupported");
    }
    live.read_inner(actual, expected.bytes, expected.permission_mask, false)?;
    owned(live, actual)?;
    let observed = live
        .files
        .iter()
        .find(|f| f.evidence.path == actual)
        .ok_or("archive input custody missing")?;
    let mut observed = pin(observed);
    observed.path = expected.path.clone();
    if &observed != expected {
        return Err("archive input differs from its immutable file pin");
    }
    Ok(())
}
fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("archive path presence unavailable"),
    }
}
fn private_archive(directory: &Directory, expected: &Path) -> Result<()> {
    let metadata =
        std::fs::symlink_metadata(expected).map_err(|_| "archive directory custody unavailable")?;
    if !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || directory.binding.path
            != expected
                .canonicalize()
                .map_err(|_| "archive directory path unavailable")?
        || metadata.dev() != directory.binding.device
        || metadata.ino() != directory.binding.inode
        || metadata.uid() != directory.binding.uid
    {
        return Err("archive directory requires original private non-symlink custody");
    }
    directory.check()
}
fn exact_names(directory: &Directory, allowed: &BTreeSet<String>) -> Result<()> {
    directory.check()?;
    let entries = std::fs::read_dir(&directory.binding.path)
        .map_err(|_| "archive directory inventory unavailable")?;
    for (count, entry) in entries.enumerate() {
        if count >= allowed.len() {
            return Err("archive directory contains unplanned entries");
        }
        let name = entry
            .map_err(|_| "archive directory entry unavailable")?
            .file_name();
        let name = name
            .to_str()
            .ok_or("archive directory name is not canonical")?;
        if !allowed.contains(name) {
            return Err("archive directory contains unplanned entries");
        }
    }
    directory.check()
}
fn publish(directory: &Directory, target: &Path, bytes: &[u8]) -> Result<()> {
    let nonce = crate::crypto::random::<16>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let temporary = target.with_file_name(format!(".return-execution-{nonce}.new"));
    directory.write(&temporary, bytes)?;
    directory.check()?;
    rustix::fs::renameat_with(
        &directory.file,
        temporary
            .file_name()
            .ok_or("invalid archive temporary name")?,
        &directory.file,
        target.file_name().ok_or("invalid archive execution name")?,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|_| "archive execution publication uncertain; preserve evidence")?;
    directory
        .file
        .sync_all()
        .map_err(|_| "archive execution durability uncertain")?;
    directory.check()
}
impl ArchivePlan {
    fn verify_delivery(
        &self,
        commit: &Commit,
        artifact: &Artifact,
        owner: &Identity,
    ) -> Result<Context> {
        let component = Component::artifact(artifact);
        if component.scope != owner.scope() || component.node_id != owner.node_id() {
            return Err("archive delivery requires original local machine signer");
        }
        self.verify_public_delivery(
            commit,
            artifact,
            owner.verifier(),
            owner.audit_recipient().id(),
        )
    }
    fn verify_public_delivery(
        &self,
        commit: &Commit,
        artifact: &Artifact,
        trust: &crate::integrity::Trust,
        recipient: &str,
    ) -> Result<Context> {
        self.verify_delivery_evidence(commit, artifact, trust, recipient, false)
    }
    fn verify_delivery_evidence(
        &self,
        commit: &Commit,
        artifact: &Artifact,
        trust: &crate::integrity::Trust,
        recipient: &str,
        captured: bool,
    ) -> Result<Context> {
        let component = Component::artifact(artifact);
        let context = commit.public_context(trust, &component, recipient)?;
        let source = commit
            .permit
            .draft
            .evidence
            .sources
            .iter()
            .find(|s| s.source.component == component)
            .ok_or("archive component not committed")?;
        if artifact_guard(artifact) != source.source.guard
            || self.version != 1
            || self.proof.node_id != component.node_id
        {
            return Err("archive plan differs from original component");
        }
        self.intent.verify(commit, artifact, source, &context)?;
        context.keys(&component.scope)?.current.verify_current(
            Purpose::TrustTransition,
            source.current.content.authority_epoch,
            &self.frame()?,
            &self.proof,
        )?;
        let parent = source.source.guard.parent().ok_or("invalid archive root")?;
        let expected_directory = parent.join(format!(
            ".keyloom-return-{}-{}.archive",
            commit.fingerprint()?,
            source.current.content.binding.instance_id
        ));
        if self.directory != expected_directory
            || self.entries.is_empty()
            || self.entries.len() > MAX_FILES + 4 * MAX_GENERATIONS + 16
            || self.intent.files.len() > MAX_FILES + 4 * MAX_GENERATIONS + 16
        {
            return Err("archive plan directory or entry bounds differ");
        }
        let inspection = Inspection::new(
            commit.permit.draft.previous.as_deref(),
            Some(&commit.permit),
            &commit.permit.draft.quiescence,
            &context,
        )?;
        let mut metadata = inspection.paths(&source.source);
        metadata.extend([
            crate::admission::intent_path(&source.source.guard),
            path(&source.source.guard),
            super::super::super::super::super::super::receipt_path(&source.source.guard),
            super::super::super::super::super::super::temporary_path(&source.source.guard),
        ]);
        let (locks, data) = own_files(artifact);
        let required_roots = locks
            .iter()
            .map(|p| p.parent().ok_or("invalid archive ownership root"))
            .collect::<Result<BTreeSet<_>>>()?;
        let required_directories = required_roots
            .into_iter()
            .map(|p| {
                if captured {
                    // Historical bindings are signed facts, not present custody.
                    self.intent
                        .root_bindings
                        .iter()
                        .find(|binding| binding.logical_path == p)
                        .map(|binding| binding.directory.clone())
                        .ok_or("captured return omits a signed logical root binding")
                } else {
                    staging::parent(p).map(|(_, binding)| binding)
                }
            })
            .collect::<Result<Vec<_>>>()?;
        if self.intent.directories != required_directories
            || self
                .intent
                .directories
                .iter()
                .any(|p| !commit.permit.draft.evidence.directories.contains(p))
        {
            return Err("archive preparation directory scope differs");
        }
        let mut seen = BTreeSet::new();
        let mut expected = BTreeMap::new();
        for input in &self.intent.files {
            if !seen.insert(input.path.clone())
                || input.bytes > MAX_FILE_BYTES
                || (!data.contains(&input.path)
                    && input.path != source.source.guard
                    && !metadata.contains(&input.path)
                    && !self.intent.retained.iter().any(|pin| pin == input))
            {
                return Err("archive preparation declares an unapproved input");
            }
            if metadata.contains(&input.path) {
                expected.insert(input.path.clone(), input.clone());
            }
        }
        if !data.is_subset(&seen) || !seen.contains(&source.source.guard) {
            return Err("archive preparation omits component data or guard");
        }
        if !self
            .intent
            .retained
            .iter()
            .all(|pin| self.intent.files.contains(pin))
        {
            return Err("archive preparation omits retained admission metadata");
        }
        for required in [
            crate::admission::intent_path(&source.source.guard),
            anchor_path(&source.source.guard),
            intent_path(&commit.permit, &source.source.guard),
            ready_path(&commit.permit, &source.source.guard),
        ] {
            if !expected.contains_key(&required) {
                return Err("archive preparation omits required lifecycle metadata");
            }
        }
        let local_path = path(&source.source.guard);
        let local_entry = self
            .entries
            .iter()
            .find(|e| e.source.path == local_path)
            .ok_or("archive plan omits local preparation")?;
        let bytes = encoded(&self.intent)?;
        if local_entry.source.sha384 != crate::identity::fingerprint(&bytes)
            || local_entry.source.bytes != bytes.len() as u64
        {
            return Err("archive plan local preparation fingerprint differs");
        }
        expected.insert(local_path, local_entry.source.clone());
        let actual: Vec<_> = self
            .entries
            .iter()
            .map(|e| (&e.source.path, &e.source))
            .collect();
        if actual != expected.iter().collect::<Vec<_>>() {
            return Err("archive plan differs from exact lifecycle metadata");
        }
        for (i, entry) in self.entries.iter().enumerate() {
            if entry.name != format!("artifact-{i:03}.json")
                || entry.source.path.parent() != Some(parent)
                || entry.source.path == source.source.guard
                || data.contains(&entry.source.path)
            {
                return Err("archive entry escapes its approved metadata root");
            }
        }
        Ok(context)
    }
}
impl Commit {
    pub fn archive_local_return_metadata(
        &self,
        expected_sha384: &str,
        artifact: &Artifact,
        signer: &Identity,
    ) -> Result<Delivery> {
        self.archive_local_inner(expected_sha384, artifact, signer, None)
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    pub fn archive_local_return_metadata_with_interruption(
        &self,
        expected_sha384: &str,
        artifact: &Artifact,
        signer: &Identity,
        point: InterruptionPoint,
    ) -> Result<Delivery> {
        self.archive_local_inner(expected_sha384, artifact, signer, Some(point))
    }
    fn archive_local_inner(
        &self,
        expected_sha384: &str,
        artifact: &Artifact,
        signer: &Identity,
        failure: Option<InterruptionPoint>,
    ) -> Result<Delivery> {
        self.permit.draft.validate_lineage()?;
        encoding(self)?;
        if serde_json::to_vec(artifact)
            .map_err(|_| "archive artifact encoding failed")?
            .len()
            > 1024 * 1024
            || !staging::canonical_hash(expected_sha384)
            || self.fingerprint()? != expected_sha384
        {
            return Err("archive delivery input or fingerprint differs");
        }
        let guard = artifact_guard(artifact);
        let target = plan_path(&guard, expected_sha384)?;
        let journal = execution_path(&guard, expected_sha384)?;
        let (locks, _) = own_files(artifact);
        let mut live = Sources::new(locks)?;
        live.file_limit = MAX_FILES + 4 * MAX_GENERATIONS + 32;
        live.total_limit = MAX_TOTAL_BYTES + 6 * LOCAL_BOUND;
        live.read_allowlist = Some(BTreeSet::from([target.clone(), journal.clone()]));
        let bytes = live.read(&target, LOCAL_BOUND)?;
        owned(&live, &target)?;
        let plan: ArchivePlan =
            serde_json::from_slice(&bytes).map_err(|_| "invalid archive plan")?;
        let context = plan.verify_delivery(self, artifact, signer)?;
        let source = self
            .permit
            .draft
            .evidence
            .sources
            .iter()
            .find(|s| s.source.guard == guard)
            .ok_or("archive source guard not committed")?;
        let mut inspection = Inspection::new(
            self.permit.draft.previous.as_deref(),
            Some(&self.permit),
            &self.permit.draft.quiescence,
            &context,
        )?;
        inspection.local_return = Some(path(&guard));
        inspection.names(&source.source)?;
        let mut lifecycle = inspection.paths(&source.source);
        lifecycle.extend([
            crate::admission::intent_path(&guard),
            super::super::super::super::super::super::receipt_path(&guard),
            super::super::super::super::super::super::temporary_path(&guard),
        ]);
        for path in lifecycle {
            if !plan.entries.iter().any(|entry| entry.source.path == path) {
                live.absent(path)?;
            }
        }

        if bytes != encoded(&plan)? {
            return Err("archive plan is not canonical");
        }
        let mut directories = Vec::new();
        for binding in &plan.intent.directories {
            let current = Directory::open(&binding.path)?;
            if current.binding != *binding {
                return Err("archive source directory custody changed");
            }
            directories.push(current);
        }
        let parent_binding = staging::parent(guard.parent().ok_or("invalid archive parent")?)?.1;
        let root = directories
            .iter()
            .find(|d| d.binding == parent_binding)
            .ok_or("archive source parent is not pinned")?;
        let execution: Option<Execution> = optional(&mut live, &journal, LOCAL_BOUND)?;
        let archive = if let Some(execution) = &execution {
            execution.verify(&plan, &context)?;
            owned(&live, &journal)?;
            if live.captured_bytes(&journal, LOCAL_BOUND)? != encoded(execution)? {
                return Err("archive execution is not canonical");
            }
            let directory = Directory::open(&plan.directory)?;
            if directory.binding != execution.archive {
                return Err("archive directory custody changed");
            }
            directory
        } else {
            // No journal means no file is authorized to have moved.
            for entry in &plan.entries {
                if !exists(&entry.source.path)? {
                    return Err("archive input moved before durable execution authorization");
                }
            }
            if !exists(&plan.directory)? {
                rustix::fs::mkdirat(
                    &root.file,
                    plan.directory
                        .file_name()
                        .ok_or("invalid archive directory name")?,
                    rustix::fs::Mode::from_raw_mode(0o700),
                )
                .map_err(|_| "archive directory creation uncertain")?;
                root.file
                    .sync_all()
                    .map_err(|_| "archive directory creation durability uncertain")?;
            }
            let directory = Directory::open(&plan.directory)?;
            private_archive(&directory, &plan.directory)?;
            exact_names(&directory, &BTreeSet::new())?;
            directory
        };
        private_archive(&archive, &plan.directory)?;
        archive
            .file
            .sync_all()
            .map_err(|_| "archive directory durability uncertain")?;
        if archive.binding.device != root.binding.device {
            return Err("archive must remain on original filesystem");
        }
        let allowed = plan.entries.iter().map(|e| e.name.clone()).collect();
        exact_names(&archive, &allowed)?;
        let primary = crate::admission::intent_path(&guard);
        let allowlist = live
            .read_allowlist
            .as_mut()
            .ok_or("archive read allowlist missing")?;
        allowlist.extend(plan.intent.files.iter().map(|p| p.path.clone()));
        allowlist.extend(
            plan.entries
                .iter()
                .flat_map(|e| [e.source.path.clone(), plan.directory.join(&e.name)]),
        );
        let databases = match artifact {
            Artifact::Service { database, raft, .. } => {
                let mut databases = vec![database.clone()];
                if let Some(raft) = raft {
                    databases.push(raft.config.directory.join("raft.sqlite"));
                }
                databases
            }
            Artifact::Receiver { database, .. } => vec![database.clone()],
            Artifact::LocalAudit { descriptor, .. } => {
                live.absent(descriptor.directory.join("denials.pending"))?;
                Vec::new()
            }
        };
        for database in databases {
            for suffix in ["-wal", "-shm", "-journal"] {
                live.absent(PathBuf::from(format!("{}{suffix}", database.display())))?;
            }
        }
        for suffix in ["retirement.pending", "retirement-receipt.json"] {
            live.absent(guard.with_extension(suffix))?;
        }
        let archived_paths: BTreeSet<_> =
            plan.entries.iter().map(|e| e.source.path.clone()).collect();
        for input in &plan.intent.files {
            if !archived_paths.contains(&input.path) {
                require_pin(&mut live, &input.path, input)?;
            }
        }
        let mut archived = 0;
        for entry in &plan.entries {
            let destination = plan.directory.join(&entry.name);
            match (exists(&entry.source.path)?, exists(&destination)?) {
                (true, false) => {
                    require_pin(&mut live, &entry.source.path, &entry.source)?;
                    live.absent(destination)?;
                }
                (false, true) if entry.source.path != primary && execution.is_some() => {
                    require_pin(&mut live, &destination, &entry.source)?;
                    live.absent(entry.source.path.clone())?;
                    archived += 1;
                }
                _ => return Err("archive input must have exactly one authorized location"),
            }
        }
        finish_live(&mut live)?;
        for directory in &directories {
            directory.check()?;
        }
        archive.check()?;
        let execution = if let Some(execution) = execution {
            execution
        } else {
            let mut execution = Execution {
                version: 1,
                plan_sha384: witness::digest(&plan)?,
                archive: archive.binding.clone(),
                proof: plan.proof.clone(),
            };
            execution.proof = signer.sign(
                Purpose::TrustTransition,
                plan.intent.after.content.authority_epoch,
                &execution.frame()?,
            )?;
            publish(root, &journal, &encoded(&execution)?)?;
            added(&mut live, &journal, &encoded(&execution)?)?;
            execution
        };
        interrupt_at(failure, InterruptionPoint::JournalPublished)?;
        for (i, entry) in plan.entries.iter().enumerate() {
            if entry.source.path == primary {
                continue;
            }
            let destination = plan.directory.join(&entry.name);
            if live.files.iter().any(|f| f.evidence.path == destination) {
                continue;
            }
            finish_live(&mut live)?;
            root.check()?;
            archive.check()?;
            rustix::fs::renameat_with(
                &root.file,
                entry
                    .source
                    .path
                    .file_name()
                    .ok_or("invalid archive source name")?,
                &archive.file,
                entry.name.as_str(),
                rustix::fs::RenameFlags::NOREPLACE,
            )
            .map_err(|_| "archive move uncertain; preserve both locations")?;
            archive
                .file
                .sync_all()
                .and_then(|_| root.file.sync_all())
                .map_err(|_| "archive move durability uncertain; preserve evidence")?;
            let captured = live
                .files
                .iter_mut()
                .find(|f| f.evidence.path == entry.source.path)
                .ok_or("archive move source custody missing")?;
            captured.evidence.path = destination.clone();
            captured.custody_path = destination.clone();
            live.absent.remove(&destination);
            live.absent.insert(entry.source.path.clone());
            archived += 1;
            finish_live(&mut live)?;
            interrupt_at(failure, InterruptionPoint::EntryMoved(i))?;
        }
        exact_names(&archive, &allowed)?;
        for directory in &directories {
            directory.check()?;
        }
        synchronize(&mut live, &directories, &archive)?;
        Ok(Delivery {
            result: "local_abort_return_metadata_archived_startup_blocked",
            plan_sha384: witness::digest(&plan)?,
            execution_sha384: witness::digest(&execution)?,
            archived_files: archived,
            primary_blocker_retained: true,
            source_admission_restored: false,
        })
    }
}

fn synchronize(live: &mut Sources, roots: &[Directory], archive: &Directory) -> Result<()> {
    live.finish()?;
    for input in &live.files {
        input
            .file
            .sync_all()
            .map_err(|_| "return file durability uncertain; preserve evidence")?;
    }
    archive.check()?;
    archive
        .file
        .sync_all()
        .map_err(|_| "return archive durability uncertain")?;
    for root in roots {
        root.check()?;
        root.file
            .sync_all()
            .map_err(|_| "return source directory durability uncertain")?;
    }
    live.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn archive_custody_refuses_public_or_linked_directories_and_preserves_unknown_entries() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("archive");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let directory = Directory::open(&path).unwrap();
        private_archive(&directory, &path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_archive(&directory, &path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.path().join("alias");
        symlink(&path, &alias).unwrap();
        assert!(private_archive(&Directory::open(&alias).unwrap(), &alias).is_err());
        let unknown = path.join("unplanned");
        std::fs::write(&unknown, b"retain evidence").unwrap();
        assert!(exact_names(&directory, &BTreeSet::new()).is_err());
        assert_eq!(std::fs::read(unknown).unwrap(), b"retain evidence");
    }
}
