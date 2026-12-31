//! Local, source-locked return preparation. The active candidate remains a
//! signed proposal: neither the current guard nor its startup blocker changes.
use super::*;
pub mod archive;

const LOCAL_VERSION: u32 = 3;
const DOMAIN: &str = "keyloom:abort-local-return-preparation:v3";
const LOCAL_BOUND: u64 = BOUND + 2 * 1024 * 1024;
const MAX_RETURN_HISTORY: usize = 8;
fn return_ids(guard: &Path, paths: impl IntoIterator<Item = PathBuf>) -> Result<BTreeSet<String>> {
    let prefix = format!(
        "{}.return-",
        guard
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid return guard name")?
    );
    let mut sets = BTreeMap::<String, u8>::new();
    for path in paths {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        if path.parent() != guard.parent() {
            return Err("return proof escaped its selected root");
        }
        let (decision, phase) = rest.split_once('.').ok_or("invalid return proof name")?;
        if !staging::canonical_hash(decision) {
            return Err("invalid return proof decision");
        }
        let bit = match phase {
            "plan.json" => 1,
            "execution.json" => 2,
            "complete.json" => 4,
            _ => return Err("unknown return proof phase"),
        };
        let mask = sets.entry(decision.into()).or_default();
        if *mask & bit != 0 {
            return Err("duplicate return proof phase");
        }
        *mask |= bit;
    }
    if sets.values().any(|mask| *mask != 7) {
        return Err("retained return proof set is incomplete");
    }
    Ok(sets.into_keys().collect())
}
pub(in crate::integrity::inspection) fn history_budget(sources: &Sources) -> Result<()> {
    for (guard, paths) in &sources.admission_evidence {
        if return_ids(guard, paths.iter().cloned())?.len() >= MAX_RETURN_HISTORY {
            return Err(
                "return history bound reached; approved recovery required before quiescence",
            );
        }
    }
    Ok(())
}

pub fn load_artifact(path: &Path) -> Result<Artifact> {
    witness::load(path, 1024 * 1024)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootBinding {
    logical_path: PathBuf,
    directory: staging::Parent,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    version: u32,
    commit: Commit,
    artifact: Artifact,
    component: Component,
    before_sha384: String,
    after: Guard,
    directories: Vec<staging::Parent>,
    root_bindings: Vec<RootBinding>,
    retained: Vec<FilePin>,
    files: Vec<FilePin>,
    proof: Proof,
}
#[derive(Serialize)]
pub struct Preparation {
    pub version: u32,
    pub result: &'static str,
    pub component: Component,
    pub commit_sha384: String,
    pub preparation_sha384: String,
    pub candidate_guard_sha384: String,
    pub local_files: usize,
    pub startup_blocked: bool,
    pub source_admission_restored: bool,
    pub successor_activated: bool,
}
fn proof_path(guard: &Path, decision: &str, phase: &str) -> Result<PathBuf> {
    if !staging::canonical_hash(decision) || !matches!(phase, "plan" | "execution" | "complete") {
        return Err("return proof requires an exact decision and phase");
    }
    Ok(guard.with_extension(format!("return-{decision}.{phase}.json")))
}
fn selected_decision(guard: &Guard) -> Result<&str> {
    let decision = guard
        .content
        .operation_sha384
        .as_deref()
        .ok_or("returned guard has no selected operation")?;
    if !staging::canonical_hash(decision) {
        return Err("invalid returned guard operation");
    }
    Ok(decision)
}
fn path(guard: &Path) -> PathBuf {
    guard.with_extension("abort-return.pending")
}
fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "local return encoding failed")?;
    if bytes.len() as u64 > LOCAL_BOUND {
        return Err("local return artifact exceeds byte bounds");
    }
    Ok(bytes)
}
fn artifact_guard(artifact: &Artifact) -> PathBuf {
    match artifact {
        Artifact::Service { database, .. } | Artifact::Receiver { database, .. } => {
            crate::admission::path(database)
        }
        Artifact::LocalAudit { descriptor, .. } => {
            descriptor.directory.join("denials.admission.json")
        }
    }
}
fn own_files(artifact: &Artifact) -> (BTreeSet<PathBuf>, BTreeSet<PathBuf>) {
    match artifact {
        Artifact::Service { database, raft, .. } => {
            let anchor = database.with_extension("sqlite.lock");
            let mut locks = BTreeSet::from([anchor.clone()]);
            let mut files = BTreeSet::from([database.clone(), anchor]);
            if let Some(raft) = raft {
                let anchor = raft.config.directory.join("node.lock");
                locks.insert(anchor.clone());
                files.insert(anchor);
                files.insert(raft.config.directory.join("raft.sqlite"));
            }
            (locks, files)
        }
        Artifact::LocalAudit { descriptor, .. } => {
            let anchor = descriptor.directory.join("denials.lock");
            (
                BTreeSet::from([anchor.clone()]),
                BTreeSet::from([anchor, descriptor.directory.join("denials.json")]),
            )
        }
        Artifact::Receiver { database, .. } => {
            let anchor = database.with_extension("audit.lock");
            (
                BTreeSet::from([anchor.clone()]),
                BTreeSet::from([database.clone(), anchor]),
            )
        }
    }
}
fn root_bindings(artifact: &Artifact, directories: &[staging::Parent]) -> Result<Vec<RootBinding>> {
    let roots = own_files(artifact)
        .0
        .into_iter()
        .map(|p| {
            p.parent()
                .map(Path::to_path_buf)
                .ok_or("invalid return logical root")
        })
        .collect::<Result<BTreeSet<_>>>()?;
    if roots.len() != directories.len() {
        return Err("return logical and physical root rosters differ");
    }
    Ok(roots
        .into_iter()
        .zip(directories.iter().cloned())
        .map(|(logical_path, directory)| RootBinding {
            logical_path,
            directory,
        })
        .collect())
}
fn retained_inputs(
    commit: &Commit,
    artifact: &Artifact,
    directories: &[staging::Parent],
) -> Result<Vec<FilePin>> {
    let guard = artifact_guard(artifact);
    let bindings = root_bindings(artifact, directories)?;
    let files = commit
        .permit
        .draft
        .evidence
        .retained_admissions
        .iter()
        .find(|entry| entry.guard == guard)
        .map(|entry| entry.files.clone())
        .unwrap_or_default();
    let (locks, data) = own_files(artifact);
    for file in &files {
        if file.path == guard
            || locks.contains(&file.path)
            || data.contains(&file.path)
            || !bindings.iter().any(|root| {
                file.path.starts_with(&root.logical_path)
                    || file.path.starts_with(&root.directory.path)
            })
        {
            return Err("retained admission escapes immutable component metadata");
        }
    }
    Ok(files)
}
fn read_retained(live: &mut Sources, files: &[FilePin]) -> Result<()> {
    for expected in files {
        if !matches!(expected.permission_mask, 0o077 | 0o022) {
            return Err("retained admission permission mask is unsupported");
        }
        if !live
            .files
            .iter()
            .any(|file| file.evidence.path == expected.path)
        {
            live.read_inner(
                &expected.path,
                expected.bytes,
                expected.permission_mask,
                false,
            )?;
        }
        let actual = live
            .files
            .iter()
            .find(|file| file.evidence.path == expected.path)
            .ok_or("retained admission input was not inspected")?;
        if pin(actual) != *expected {
            return Err("retained admission custody or bytes changed");
        }
    }
    Ok(())
}
fn after_content(commit: &Commit, source: &SourceState) -> Result<crate::admission::Content> {
    let mut content = source.current.content.clone();
    content.phase = Phase::Active;
    content.revision = content
        .revision
        .checked_add(1)
        .ok_or("admission revision exhausted")?;
    content.predecessor_sha384 = Some(source.guard_sha384.clone());
    content.operation_sha384 = Some(commit.fingerprint()?);
    Ok(content)
}
fn pin(live: &Captured) -> FilePin {
    FilePin {
        path: live.evidence.path.clone(),
        bytes: live.evidence.bytes,
        sha384: live.evidence.sha384.clone(),
        device: live.metadata.dev(),
        inode: live.metadata.ino(),
        uid: live.metadata.uid(),
        permission_mask: live.permission_mask,
    }
}
impl Intent {
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            DOMAIN,
            self.version,
            self.commit.fingerprint()?,
            witness::digest(&self.artifact)?,
            &self.component,
            &self.before_sha384,
            witness::digest(&self.after)?,
            witness::digest(&self.directories)?,
            witness::digest(&self.root_bindings)?,
            witness::digest(&self.retained)?,
            witness::digest(&self.files)?,
        ))
    }
    fn verify(
        &self,
        commit: &Commit,
        artifact: &Artifact,
        source: &SourceState,
        context: &Context,
    ) -> Result<()> {
        if self.version != LOCAL_VERSION
            || self.root_bindings != root_bindings(artifact, &self.directories)?
            || self.retained != retained_inputs(commit, artifact, &self.directories)?
            || self.commit.fingerprint()? != commit.fingerprint()?
            || witness::digest(&self.artifact)? != witness::digest(artifact)?
            || self.component != source.source.component
            || self.before_sha384 != source.guard_sha384
            || self.after.content != after_content(commit, source)?
            || self.proof.node_id != self.component.node_id
        {
            return Err("local return preparation differs from its committed source");
        }
        if return_ids(
            &artifact_guard(artifact),
            self.retained.iter().map(|p| p.path.clone()),
        )?
        .len()
            >= MAX_RETURN_HISTORY
        {
            return Err("return history exceeds its declared bound");
        }
        let keys = context.keys(&self.component.scope)?;
        self.after.verify(&keys.current, true)?;
        keys.current.verify_current(
            Purpose::TrustTransition,
            source.current.content.authority_epoch,
            &self.frame()?,
            &self.proof,
        )?;
        Ok(())
    }
    fn summary(&self) -> Result<Preparation> {
        Ok(Preparation {
            version: LOCAL_VERSION,
            result: "local_abort_return_prepared_not_admitted",
            component: self.component.clone(),
            commit_sha384: self.commit.fingerprint()?,
            preparation_sha384: witness::digest(self)?,
            candidate_guard_sha384: crate::identity::fingerprint(&self.after.encode()?),
            local_files: self.files.len(),
            startup_blocked: true,
            source_admission_restored: false,
            successor_activated: false,
        })
    }
}
struct Local<'a> {
    commit: &'a Commit,
    artifact: &'a Artifact,
    source: &'a SourceState,
    context: Context,
    inspection: Inspection<'a>,
    live: Sources,
    directories: Vec<staging::Parent>,
    retained: Vec<FilePin>,
    existing: Option<Intent>,
    data_paths: BTreeSet<PathBuf>,
    metadata_records: BTreeSet<PathBuf>,
}
impl<'a> Local<'a> {
    fn open(commit: &'a Commit, artifact: &'a Artifact, owner: &Identity) -> Result<Self> {
        let component = Component::artifact(artifact);
        if component.scope != owner.scope() || component.node_id != owner.node_id() {
            return Err("local return requires this component's original machine signer");
        }
        let context =
            commit.public_context(owner.verifier(), &component, owner.audit_recipient().id())?;
        let source = commit
            .permit
            .draft
            .evidence
            .sources
            .iter()
            .find(|s| s.source.component == component)
            .ok_or("local return source not committed")?;
        if artifact_guard(artifact) != source.source.guard {
            return Err("local return artifact moved the original source guard");
        }
        let (locks, data_paths) = own_files(artifact);
        for data in &data_paths {
            if !commit
                .permit
                .draft
                .evidence
                .files
                .iter()
                .any(|p| &p.path == data)
            {
                return Err("local return data path was not approved in the decision");
            }
        }
        let anchor = match artifact {
            Artifact::Service { database, .. } => database.with_extension("sqlite.lock"),
            Artifact::Receiver { database, .. } => database.with_extension("audit.lock"),
            Artifact::LocalAudit { descriptor, .. } => descriptor.directory.join("denials.lock"),
        };
        if !commit
            .permit
            .draft
            .evidence
            .files
            .iter()
            .any(|p| p.path == anchor && p.sha384 == source.current.content.anchor_sha384)
        {
            return Err("local return anchor does not belong to this original instance");
        }
        let observation = commit
            .permit
            .draft
            .evidence
            .raft
            .iter()
            .find(|r| r.scope == component.scope && r.node_id == component.node_id);
        match (artifact, observation) {
            (
                Artifact::Service {
                    raft: Some(raft), ..
                },
                Some(observation),
            ) => {
                let anchor = raft.config.directory.join("node.lock");
                let digest = crate::identity::fingerprint(&crate::admission::node_anchor(
                    &source.current.content.binding,
                )?);
                if raft.expected_manifest_sha384 != observation.manifest_sha384
                    || !commit
                        .permit
                        .draft
                        .evidence
                        .files
                        .iter()
                        .any(|p| p.path == anchor && p.sha384 == digest)
                {
                    return Err("local return Raft root does not belong to this original instance");
                }
            }
            (Artifact::Service { raft: None, .. }, None) => {}
            (Artifact::Service { .. }, _) => {
                return Err("local return omitted or introduced a Raft root")
            }
            (_, None) => {}
            (_, Some(_)) => {
                return Err("local return component has an unexpected Raft observation")
            }
        }
        let mut directories = Vec::new();
        for root in locks
            .iter()
            .map(|p| p.parent().ok_or("invalid local ownership root"))
            .collect::<Result<BTreeSet<_>>>()?
        {
            let directory = Directory::open(root)?;
            if !commit
                .permit
                .draft
                .evidence
                .directories
                .contains(&directory.binding)
            {
                return Err("local return directory custody differs from the approved source");
            }
            directories.push(directory.binding);
        }
        let mut inspection = Inspection::new(
            commit.permit.draft.previous.as_deref(),
            Some(&commit.permit),
            &commit.permit.draft.quiescence,
            &context,
        )?;
        let retained = retained_inputs(commit, artifact, &directories)?;
        let mut allowed = data_paths.clone();
        allowed.extend(retained.iter().map(|file| file.path.clone()));
        allowed.extend(inspection.paths(&source.source));
        allowed.extend([
            source.source.guard.clone(),
            crate::admission::intent_path(&source.source.guard),
            super::super::super::super::receipt_path(&source.source.guard),
            super::super::super::super::temporary_path(&source.source.guard),
            path(&source.source.guard),
        ]);
        let mut live = Sources::new(locks.clone())?;
        live.file_limit = MAX_FILES + 4 * MAX_GENERATIONS + 16;
        live.total_limit = MAX_TOTAL_BYTES + 4 * LOCAL_BOUND;
        live.read_allowlist = Some(allowed);
        if let Artifact::Service {
            raft: Some(raft), ..
        } = artifact
        {
            live.forbid([raft.config.private_key_file.clone()])?;
        }
        let bytes = live.read(&source.source.guard, crate::admission::MAX_BYTES)?;
        owned(&live, &source.source.guard)?;
        if crate::identity::fingerprint(&bytes) != source.guard_sha384
            || Guard::parse(&bytes)? != source.current
        {
            return Err("local return guard differs from its committed predecessor");
        }
        for suffix in ["retirement.pending", "retirement-receipt.json"] {
            live.absent(source.source.guard.with_extension(suffix))?;
        }
        let local_path = path(&source.source.guard);
        let existing: Option<Intent> = optional(&mut live, &local_path, LOCAL_BOUND)?;
        if let Some(existing) = &existing {
            existing.verify(commit, artifact, source, &context)?;
            if live.captured_bytes(&local_path, LOCAL_BOUND)? != encoded(existing)? {
                return Err("local return preparation is not canonical");
            }
            inspection.local_return = Some(local_path);
        }
        Ok(Self {
            commit,
            artifact,
            source,
            context,
            inspection,
            live,
            directories,
            retained,
            existing,
            data_paths,
            metadata_records: BTreeSet::from([path(&source.source.guard)]),
        })
    }
    fn finish(&mut self) -> Result<()> {
        finish_live(&mut self.live)?;
        self.inspection.names(&self.source.source)?;
        if directories(&self.live)? != self.directories {
            return Err("local return root identity changed");
        }
        Ok(())
    }
    fn inspect(&mut self) -> Result<Vec<FilePin>> {
        read_retained(&mut self.live, &self.retained)?;
        let primary_path = crate::admission::intent_path(&self.source.source.guard);
        let primary: Option<serde_json::Value> =
            optional(&mut self.live, &primary_path, FILE_BOUND)?;
        let mut additions = BTreeSet::new();
        self.inspection.inspect(
            CurrentSource {
                source: &self.source.source,
                guard: &self.source.current,
                guard_sha384: &self.source.guard_sha384,
                primary: primary.as_ref(),
            },
            &self.context,
            &mut self.live,
            &mut additions,
        )?;
        let receipt = self
            .commit
            .receipts
            .iter()
            .find(|r| r.intent.component == self.source.source.component)
            .ok_or("local return lacks its committed ready receipt")?;
        if self.live.captured_bytes(
            &ready_path(&self.commit.permit, &self.source.source.guard),
            FILE_BOUND,
        )? != encoding(receipt)?
            || self.live.captured_bytes(
                &intent_path(&self.commit.permit, &self.source.source.guard),
                FILE_BOUND,
            )? != encoding(&receipt.intent)?
        {
            return Err("local return ready evidence differs from the complete decision");
        }
        // Quiescence sidecars remain exact approved inputs; do not interpret an
        // unrelated or partial file as authority to repair the source.
        for sidecar in [
            super::super::super::super::receipt_path(&self.source.source.guard),
            super::super::super::super::temporary_path(&self.source.source.guard),
        ] {
            if self
                .commit
                .permit
                .draft
                .evidence
                .files
                .iter()
                .any(|p| p.path == sidecar)
            {
                self.live.read(&sidecar, FILE_BOUND)?;
                owned(&self.live, &sidecar)?;
            } else {
                self.live.absent(sidecar)?;
            }
        }
        self.live.abort_admissions = Some(AuthorizedAdmissions {
            guards: BTreeMap::from([(
                self.source.source.guard.clone(),
                self.source.guard_sha384.clone(),
            )]),
            ownership: self.live.locks.iter().map(|l| l.path.clone()).collect(),
            inspected: BTreeSet::new(),
            scopes: self
                .context
                .scopes
                .iter()
                .map(|(scope, keys)| {
                    (
                        scope.clone(),
                        (
                            keys.current.trust_digest().into(),
                            keys.successor.trust_digest().into(),
                            keys.recipient_id.clone(),
                        ),
                    )
                })
                .collect(),
        });
        let mut data_context = self.context.clone();
        data_context.original_epoch_inventory = true;
        data_context.expectations.common_raft = false;
        for keys in data_context.scopes.values_mut() {
            keys.successor = keys.current.clone();
        }
        let raft = inspect_artifact(self.artifact, &data_context, &mut self.live)?;
        self.live
            .abort_admissions
            .as_ref()
            .ok_or("local admission authority missing")?
            .verify_complete()?;
        let expected_raft = self.commit.permit.draft.evidence.raft.iter().find(|r| {
            r.scope == self.source.source.component.scope
                && r.node_id == self.source.source.component.node_id
        });
        if raft.as_ref() != expected_raft {
            return Err("local return Raft position differs from committed preparation");
        }
        for file in &self.live.files {
            if additions.contains(&file.evidence.path)
                || self.metadata_records.contains(&file.evidence.path)
            {
                continue;
            }
            if !self
                .commit
                .permit
                .draft
                .evidence
                .files
                .iter()
                .any(|p| p == &pin(file))
            {
                return Err("local return file differs from its approved bytes or identity");
            }
        }
        if !self
            .data_paths
            .iter()
            .all(|p| self.live.files.iter().any(|f| &f.evidence.path == p))
        {
            return Err("local return inspection omitted a declared data file");
        }
        self.finish()?;
        let mut files = self
            .live
            .files
            .iter()
            .filter(|f| !self.metadata_records.contains(&f.evidence.path))
            .map(pin)
            .collect::<Vec<_>>();
        files.sort_by_key(|p| p.path.clone());
        if let Some(existing) = &self.existing {
            if existing.files != files || existing.directories != self.directories {
                return Err("local return preparation no longer matches local custody");
            }
        }
        Ok(files)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum InterruptionPoint {
    Staged,
    Published,
}
fn interrupt(wanted: Option<InterruptionPoint>, at: InterruptionPoint) -> Result<()> {
    if wanted == Some(at) {
        Err("injected local return interruption; preserve evidence")
    } else {
        Ok(())
    }
}
impl Commit {
    pub fn prepare_local_return(
        &self,
        expected_sha384: &str,
        artifact: &Artifact,
        signer: &Identity,
    ) -> Result<Preparation> {
        self.prepare_local_inner(expected_sha384, artifact, signer, None)
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    pub fn prepare_local_return_with_interruption(
        &self,
        expected_sha384: &str,
        artifact: &Artifact,
        signer: &Identity,
        point: InterruptionPoint,
    ) -> Result<Preparation> {
        self.prepare_local_inner(expected_sha384, artifact, signer, Some(point))
    }
    fn prepare_local_inner(
        &self,
        expected_sha384: &str,
        artifact: &Artifact,
        signer: &Identity,
        failure: Option<InterruptionPoint>,
    ) -> Result<Preparation> {
        self.permit.draft.validate_lineage()?;
        encoding(self)?;
        if serde_json::to_vec(artifact)
            .map_err(|_| "local artifact encoding failed")?
            .len()
            > 1024 * 1024
        {
            return Err("local return artifact declaration exceeds byte bounds");
        }
        if !staging::canonical_hash(expected_sha384) || self.fingerprint()? != expected_sha384 {
            return Err("local return decision differs from recorded fingerprint");
        }
        let mut local = Local::open(self, artifact, signer)?;
        let files = local.inspect()?;
        if let Some(existing) = &local.existing {
            let result = existing.summary()?;
            File::open(path(&local.source.source.guard))
                .and_then(|f| f.sync_all())
                .map_err(|_| "local return preparation synchronization uncertain")?;
            sync_parent(&local.source.source.guard)?;
            local.finish()?;
            return Ok(result);
        }
        let after = Guard::sign(after_content(self, local.source)?, signer)?;
        let mut intent = Intent {
            version: LOCAL_VERSION,
            commit: self.clone(),
            artifact: artifact.clone(),
            component: local.source.source.component.clone(),
            before_sha384: local.source.guard_sha384.clone(),
            after,
            directories: local.directories.clone(),
            root_bindings: root_bindings(artifact, &local.directories)?,
            retained: local.retained.clone(),
            files,
            proof: local.source.current.proof.clone(),
        };
        intent.proof = signer.sign(
            Purpose::TrustTransition,
            local.source.current.content.authority_epoch,
            &intent.frame()?,
        )?;
        intent.verify(self, artifact, local.source, &local.context)?;
        let bytes = encoded(&intent)?;
        let target = path(&local.source.source.guard);
        publish_metadata(&mut local, &target, &bytes, failure)?;
        intent.summary()
    }
}

fn publish_metadata(
    local: &mut Local<'_>,
    target: &Path,
    bytes: &[u8],
    failure: Option<InterruptionPoint>,
) -> Result<()> {
    local
        .live
        .read_allowlist
        .as_mut()
        .ok_or("local return allowlist missing")?
        .insert(target.into());
    let directory = Directory::open(target.parent().ok_or("invalid local return parent")?)?;
    let random = crate::crypto::random::<16>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let temporary = target.with_file_name(format!(".local-return-{random}.new"));
    local
        .live
        .read_allowlist
        .as_mut()
        .ok_or("local return allowlist missing")?
        .insert(temporary.clone());
    local.finish()?;
    directory.write(&temporary, bytes)?;
    added(&mut local.live, &temporary, bytes)?;
    interrupt(failure, InterruptionPoint::Staged)?;
    directory.check()?;
    rustix::fs::renameat_with(
        &directory.file,
        temporary
            .file_name()
            .ok_or("invalid local temporary name")?,
        &directory.file,
        target.file_name().ok_or("invalid local return name")?,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|_| "local return publication uncertain; preserve evidence")?;
    directory
        .file
        .sync_all()
        .map_err(|_| "local return directory durability uncertain")?;
    let index = local
        .live
        .files
        .iter()
        .position(|f| f.evidence.path == temporary)
        .ok_or("local return temporary custody missing")?;
    local.live.total = local
        .live
        .total
        .checked_sub(local.live.files[index].evidence.bytes)
        .ok_or("invalid local return byte accounting")?;
    local.live.files.remove(index);
    local.live.absent(temporary)?;
    added(&mut local.live, target, bytes)?;
    if target == path(&local.source.source.guard) {
        local.inspection.local_return = Some(target.to_path_buf());
    }
    directory.check()?;
    local.finish()?;
    interrupt(failure, InterruptionPoint::Published)?;
    Ok(())
}
