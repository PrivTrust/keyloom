//! Proof-aware local return. The primary blocker is archived last; mutable data
//! is checked against the preparation only while that blocker is still present.
use super::*;
const DOMAIN: &str = "keyloom:abort-return-completion:v1";
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    version: u32,
    plan_sha384: String,
    execution_sha384: String,
    guard: FilePin,
    proof: Proof,
}
#[derive(Serialize)]
pub struct Summary {
    pub result: &'static str,
    pub completion_sha384: String,
    pub source_admission_restored: bool,
    pub successor_activated: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptionPoint {
    GuardStaged,
    GuardPublished,
    CompletionPublished,
    PrimaryArchived,
}
fn interrupt(actual: Option<InterruptionPoint>, expected: InterruptionPoint) -> Result<()> {
    if actual == Some(expected) {
        Err("injected return completion interruption; preserve evidence")
    } else {
        Ok(())
    }
}
fn complete_path(guard: &Path, decision: &str) -> Result<PathBuf> {
    proof_path(guard, decision, "complete")
}
fn permit(live: &mut Sources, path: &Path) {
    if let Some(paths) = &mut live.read_allowlist {
        paths.insert(path.into());
    }
}
fn bytes(live: &mut Sources, path: &Path, limit: u64) -> Result<Vec<u8>> {
    permit(live, path);
    if live.files.iter().any(|f| f.evidence.path == path) {
        live.captured_bytes(path, limit)
    } else {
        live.read(path, limit)
    }
}
fn observed(live: &Sources, path: &Path) -> Result<FilePin> {
    Ok(pin(live
        .files
        .iter()
        .find(|f| f.evidence.path == path)
        .ok_or("return input custody missing")?))
}
impl Complete {
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            DOMAIN,
            self.version,
            &self.plan_sha384,
            &self.execution_sha384,
            &self.guard,
        ))
    }
    fn verify(
        &self,
        plan: &ArchivePlan,
        execution: &Execution,
        context: &Context,
        path: &Path,
    ) -> Result<()> {
        let candidate = plan.intent.after.encode()?;
        if self.version != 1
            || self.plan_sha384 != witness::digest(plan)?
            || self.execution_sha384 != witness::digest(execution)?
            || self.guard.path != path
            || self.guard.permission_mask != 0o077
            || self.guard.bytes != candidate.len() as u64
            || self.guard.sha384 != crate::identity::fingerprint(&candidate)
            || self.proof.node_id != plan.intent.component.node_id
        {
            return Err("return completion differs from authorized candidate");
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
    fn summary(&self) -> Result<Summary> {
        Ok(Summary {
            result: "local_abort_return_completed",
            completion_sha384: witness::digest(self)?,
            source_admission_restored: true,
            successor_activated: false,
        })
    }
}
struct HistoricalReturn {
    plan: ArchivePlan,
    execution: Execution,
}
fn archive_binding_path(plan: &ArchivePlan) -> Result<PathBuf> {
    let parent = plan
        .directory
        .parent()
        .ok_or("invalid return archive parent")?;
    let root = plan
        .intent
        .root_bindings
        .iter()
        .find(|b| b.logical_path == parent)
        .ok_or("return archive has no signed root binding")?;
    Ok(root.directory.path.join(
        plan.directory
            .file_name()
            .ok_or("invalid return archive name")?,
    ))
}
fn compatible_pin(actual: &FilePin, expected: &FilePin) -> bool {
    actual.path == expected.path
        && actual.bytes == expected.bytes
        && actual.sha384 == expected.sha384
        && actual.device == expected.device
        && actual.inode == expected.inode
        && actual.uid == expected.uid
        && (actual.permission_mask | expected.permission_mask) == actual.permission_mask
}
fn retained_returns(
    sources: &mut Sources,
    plan: &ArchivePlan,
    trust: &crate::integrity::Trust,
    recipient: &str,
    captured: bool,
) -> Result<Vec<HistoricalReturn>> {
    let guard = artifact_guard(&plan.intent.artifact);
    let ids = return_ids(&guard, plan.intent.retained.iter().map(|p| p.path.clone()))?;
    if ids.len() >= MAX_RETURN_HISTORY {
        return Err("retained return history exceeds bound");
    }
    let current = plan.intent.commit.fingerprint()?;
    let mut history = Vec::new();
    for id in &ids {
        if id == &current {
            return Err("return history contains its current decision");
        }
        let read = |sources: &mut Sources, path: PathBuf| -> Result<Vec<u8>> {
            if !plan.intent.retained.iter().any(|p| p.path == path) {
                return Err("older return proof was not retained");
            }
            sources.captured_bytes(&path, LOCAL_BOUND)
        };
        let raw = read(sources, plan_path(&guard, id)?)?;
        let old: ArchivePlan =
            serde_json::from_slice(&raw).map_err(|_| "invalid older return plan")?;
        if raw != encoded(&old)?
            || old.intent.commit.fingerprint()? != *id
            || artifact_guard(&old.intent.artifact) != guard
            || old.intent.component != plan.intent.component
            || old.intent.after.content.binding != plan.intent.after.content.binding
            || old.intent.after.content.revision >= plan.intent.after.content.revision
        {
            return Err("older return does not belong to this immutable history");
        }
        let context = old.verify_delivery_evidence(
            &old.intent.commit,
            &old.intent.artifact,
            trust,
            recipient,
            captured,
        )?;
        for expected in &old.intent.retained {
            if !plan
                .intent
                .retained
                .iter()
                .any(|actual| compatible_pin(actual, expected))
            {
                return Err("return history omits or weakens a previous retained input");
            }
        }
        let raw = read(sources, execution_path(&guard, id)?)?;
        let execution: Execution =
            serde_json::from_slice(&raw).map_err(|_| "invalid older return execution")?;
        execution.verify(&old, &context)?;
        if raw != encoded(&execution)? || execution.archive.path != archive_binding_path(&old)? {
            return Err("older return archive binding differs");
        }
        let raw = read(sources, complete_path(&guard, id)?)?;
        let complete: Complete =
            serde_json::from_slice(&raw).map_err(|_| "invalid older return completion")?;
        complete.verify(&old, &execution, &context, &guard)?;
        if raw != encoded(&complete)? {
            return Err("older return completion is not canonical");
        }
        let mut expected = BTreeSet::new();
        for entry in &old.entries {
            let destination = old.directory.join(&entry.name);
            let retained = plan
                .intent
                .retained
                .iter()
                .find(|p| p.path == destination)
                .ok_or("older return archive input missing")?;
            let mut original = retained.clone();
            original.path = entry.source.path.clone();
            if !compatible_pin(&original, &entry.source) {
                return Err("older return archive pin differs");
            }
            expected.insert(destination);
        }
        let actual = plan
            .intent
            .retained
            .iter()
            .filter(|p| p.path.parent() == Some(old.directory.as_path()))
            .map(|p| p.path.clone())
            .collect::<BTreeSet<_>>();
        if actual != expected {
            return Err("older archive membership differs");
        }
        if captured {
            let actual = historical_paths(sources)
                .filter(|p| p.parent() == Some(old.directory.as_path()))
                .cloned()
                .collect::<BTreeSet<_>>();
            if actual != expected {
                return Err("captured older archive membership differs");
            }
        }
        history.push(HistoricalReturn {
            plan: old,
            execution,
        });
    }
    if !history.is_empty() {
        let predecessor = plan
            .intent
            .commit
            .permit
            .draft
            .quiescence
            .draft
            .sources
            .iter()
            .find(|s| s.guard == guard)
            .ok_or("return predecessor guard missing")?;
        let old = history
            .iter()
            .find(|old| old.plan.intent.after == predecessor.before)
            .ok_or("retained return history has no exact active predecessor")?;
        let mut closure = return_ids(
            &guard,
            old.plan.intent.retained.iter().map(|p| p.path.clone()),
        )?;
        closure.insert(old.plan.intent.commit.fingerprint()?);
        if closure != ids {
            return Err("retained return history is not the exact predecessor closure");
        }
    }
    Ok(history)
}
fn return_namespace<'a>(
    sources: &Sources,
    path: &Path,
    plan: &ArchivePlan,
    history: impl IntoIterator<Item = &'a HistoricalReturn>,
) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let root = path.parent().ok_or("invalid return namespace root")?;
    let prefix = format!(
        "{}.return-",
        path.file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid guard name")?
    );
    let decision = plan.intent.commit.fingerprint()?;
    let mut allowed = [
        plan_path(path, &decision)?,
        execution_path(path, &decision)?,
        complete_path(path, &decision)?,
    ]
    .iter()
    .filter_map(|p| p.file_name().map(|n| n.to_os_string()))
    .collect::<BTreeSet<_>>();
    for file in &plan.intent.retained {
        if file.path.parent() == Some(root) {
            allowed.insert(
                file.path
                    .file_name()
                    .ok_or("invalid retained name")?
                    .to_os_string(),
            );
        }
    }
    let mut archives = BTreeSet::from([plan
        .directory
        .file_name()
        .ok_or("invalid archive name")?
        .to_os_string()]);
    for old in history {
        archives.insert(
            old.plan
                .directory
                .file_name()
                .ok_or("invalid older archive name")?
                .to_os_string(),
        );
    }
    let check = |name: &std::ffi::OsStr| -> Result<()> {
        if name.as_bytes().starts_with(prefix.as_bytes()) && !allowed.contains(name) {
            return Err("return root contains an unapproved proof decision");
        }
        if name.as_bytes().starts_with(b".keyloom-return-") && !archives.contains(name) {
            return Err("return root contains an unapproved archive");
        }
        Ok(())
    };
    if sources.historical.is_some() {
        let mut names = BTreeSet::new();
        for path in historical_paths(sources) {
            if let Ok(relative) = path.strip_prefix(root) {
                if let Some(name) = relative.components().next() {
                    names.insert(name.as_os_str().to_os_string());
                }
            }
        }
        if names.len() > 4096 {
            return Err("captured return namespace exceeds bound");
        }
        for name in names {
            check(&name)?;
        }
    } else {
        for (count, entry) in std::fs::read_dir(root)
            .map_err(|_| "return namespace unavailable")?
            .enumerate()
        {
            if count >= 4096 {
                return Err("return namespace exceeds bound");
            }
            check(
                &entry
                    .map_err(|_| "return namespace entry unavailable")?
                    .file_name(),
            )?;
        }
    }
    Ok(())
}
struct State {
    plan: ArchivePlan,
    execution: Execution,
    complete: Option<Complete>,
    context: Context,
    roots: Vec<Directory>,
    archive: Directory,
    retained: Vec<(HistoricalReturn, Directory)>,
    guard: Guard,
    primary_archived: bool,
}
impl State {
    fn open(
        live: &mut Sources,
        path: &Path,
        decision: &str,
        trust: &crate::integrity::Trust,
        recipient: &str,
    ) -> Result<Self> {
        if live.historical.is_some() {
            return Err("historical return evidence cannot grant runtime admission");
        }
        live.file_limit = live.file_limit.max(MAX_FILES + 4 * MAX_GENERATIONS + 32);
        live.total_limit = live.total_limit.max(MAX_TOTAL_BYTES + 8 * LOCAL_BOUND);
        let plan_path = plan_path(path, decision)?;
        let input = bytes(live, &plan_path, LOCAL_BOUND)?;
        owned(live, &plan_path)?;
        let plan: ArchivePlan =
            serde_json::from_slice(&input).map_err(|_| "invalid return archive plan")?;
        let context = plan.verify_public_delivery(
            &plan.intent.commit,
            &plan.intent.artifact,
            trust,
            recipient,
        )?;
        let declared_guard = artifact_guard(&plan.intent.artifact);
        if input != encoded(&plan)?
            || plan.intent.commit.fingerprint()? != decision
            || declared_guard
                .canonicalize()
                .map_err(|_| "declared return guard path unavailable")?
                != path
                    .canonicalize()
                    .map_err(|_| "runtime return guard path unavailable")?
            || declared_guard
                .parent()
                .ok_or("declared return parent missing")?
                .canonicalize()
                .map_err(|_| "declared return parent unavailable")?
                != path
                    .parent()
                    .ok_or("runtime return parent missing")?
                    .canonicalize()
                    .map_err(|_| "runtime return parent unavailable")?
        {
            return Err("return plan differs from this component path");
        }
        for retained in &plan.intent.retained {
            permit(live, &retained.path);
        }
        read_retained(live, &plan.intent.retained)?;
        let history = retained_returns(live, &plan, trust, recipient, false)?;
        return_namespace(live, path, &plan, history.iter())?;
        let mut retained = Vec::new();
        for old in history {
            let directory = Directory::open(&old.plan.directory)?;
            private_archive(&directory, &old.plan.directory)?;
            if directory.binding != old.execution.archive {
                return Err("older archive custody changed");
            }
            exact_names(
                &directory,
                &old.plan.entries.iter().map(|e| e.name.clone()).collect(),
            )?;
            retained.push((old, directory));
        }
        let journal = execution_path(path, decision)?;
        let input = bytes(live, &journal, LOCAL_BOUND)?;
        owned(live, &journal)?;
        let execution: Execution =
            serde_json::from_slice(&input).map_err(|_| "invalid return execution record")?;
        execution.verify(&plan, &context)?;
        if input != encoded(&execution)? {
            return Err("return execution is not canonical");
        }
        let mut roots = Vec::new();
        for binding in &plan.intent.directories {
            let root = Directory::open(&binding.path)?;
            if root.binding != *binding {
                return Err("return original directory custody changed");
            }
            roots.push(root);
        }
        let archive = Directory::open(&plan.directory)?;
        private_archive(&archive, &plan.directory)?;
        if archive.binding != execution.archive {
            return Err("return archive directory custody changed");
        }
        let complete_path = complete_path(path, decision)?;
        permit(live, &complete_path);
        let complete: Option<Complete> = optional(live, &complete_path, LOCAL_BOUND)?;
        if let Some(complete) = &complete {
            owned(live, &complete_path)?;
            complete.verify(&plan, &execution, &context, &declared_guard)?;
            if live.captured_bytes(&complete_path, LOCAL_BOUND)? != encoded(complete)? {
                return Err("return completion is not canonical");
            }
        }
        let input = bytes(live, path, crate::admission::MAX_BYTES)?;
        owned(live, path)?;
        let guard = Guard::parse(&input)?;
        let source = plan
            .intent
            .commit
            .permit
            .draft
            .evidence
            .sources
            .iter()
            .find(|s| s.source.guard == declared_guard)
            .ok_or("return source not committed")?;
        if (guard != source.current && guard != plan.intent.after) || input != guard.encode()? {
            return Err("return guard differs from exact predecessor and candidate");
        }
        if let Some(complete) = &complete {
            let mut actual_guard = observed(live, path)?;
            actual_guard.path = declared_guard.clone();
            if guard != plan.intent.after || actual_guard != complete.guard {
                return Err("completed return guard custody changed");
            }
        }
        let primary = crate::admission::intent_path(&declared_guard);
        let mut primary_archived = false;
        for entry in &plan.entries {
            let destination = plan.directory.join(&entry.name);
            permit(live, &entry.source.path);
            permit(live, &destination);
            match (exists(&entry.source.path)?, exists(&destination)?) {
                (false, true) => {
                    if entry.source.path == primary {
                        if complete.is_none() {
                            return Err("primary archived before durable completion");
                        }
                        primary_archived = true;
                    }
                    require_pin(live, &destination, &entry.source)?;
                    live.absent(entry.source.path.clone())?;
                }
                (true, false) if entry.source.path == primary => {
                    require_pin(live, &entry.source.path, &entry.source)?;
                    live.absent(destination)?;
                }
                _ => return Err("return requires every nonprimary record archived exactly once"),
            }
        }
        if primary_archived && guard != plan.intent.after {
            return Err("returned source has no active candidate");
        }
        let mut inspection = Inspection::new(
            plan.intent.commit.permit.draft.previous.as_deref(),
            Some(&plan.intent.commit.permit),
            &plan.intent.commit.permit.draft.quiescence,
            &context,
        )?;
        inspection.local_return = Some(super::super::super::path(&declared_guard));
        inspection.names(&source.source)?;
        let mut lifecycle = inspection.paths(&source.source);
        lifecycle.extend([
            crate::admission::intent_path(&declared_guard),
            super::super::super::super::super::super::super::receipt_path(&declared_guard),
            super::super::super::super::super::super::super::temporary_path(&declared_guard),
        ]);
        for path in lifecycle {
            if !plan.entries.iter().any(|entry| entry.source.path == path) {
                live.absent(path)?;
            }
        }
        for suffix in ["retirement.pending", "retirement-receipt.json"] {
            live.absent(declared_guard.with_extension(suffix))?;
        }
        Ok(Self {
            plan,
            execution,
            complete,
            context,
            roots,
            archive,
            retained,
            guard,
            primary_archived,
        })
    }
    fn check(&self, live: &mut Sources) -> Result<()> {
        for (old, directory) in &self.retained {
            private_archive(directory, &old.plan.directory)?;
            if directory.binding != old.execution.archive {
                return Err("older archive custody changed");
            }
            exact_names(
                directory,
                &old.plan.entries.iter().map(|e| e.name.clone()).collect(),
            )?;
        }
        return_namespace(
            live,
            &artifact_guard(&self.plan.intent.artifact),
            &self.plan,
            self.retained.iter().map(|(old, _)| old),
        )?;
        for root in &self.roots {
            root.check()?;
        }
        private_archive(&self.archive, &self.plan.directory)?;
        exact_names(
            &self.archive,
            &self.plan.entries.iter().map(|e| e.name.clone()).collect(),
        )?;
        live.finish()?;
        Ok(())
    }
}
/// The caller separately binds the guard to its live component ownership anchor.
pub(crate) fn admit_using(
    live: &mut Sources,
    path: &Path,
    guard: &Guard,
    trust: &crate::integrity::Trust,
    recipient: &str,
) -> Result<()> {
    let state = State::open(live, path, selected_decision(guard)?, trust, recipient)?;
    if !state.primary_archived || state.complete.is_none() || &state.guard != guard {
        return Err("return completion has not restored admission");
    }
    state.check(live)
}
pub(crate) fn selected_evidence(path: &Path, guard: &Guard) -> Result<bool> {
    let decision = selected_decision(guard)?;
    for phase in ["plan", "execution", "complete"] {
        match std::fs::symlink_metadata(proof_path(path, decision, phase)?) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("selected return proof presence unavailable"),
        }
    }
    Ok(false)
}
pub(crate) fn admit(
    path: &Path,
    guard: &Guard,
    trust: &crate::integrity::Trust,
    recipient: &str,
) -> Result<()> {
    let mut live = Sources::new(BTreeSet::new())?;
    live.read_allowlist = Some(BTreeSet::new());
    admit_using(&mut live, path, guard, trust, recipient)
}
impl Commit {
    pub fn complete_local_return(
        &self,
        expected: &str,
        artifact: &Artifact,
        signer: &Identity,
    ) -> Result<Summary> {
        self.complete_local_inner(expected, artifact, signer, None)
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    pub fn complete_local_return_with_interruption(
        &self,
        expected: &str,
        artifact: &Artifact,
        signer: &Identity,
        point: InterruptionPoint,
    ) -> Result<Summary> {
        self.complete_local_inner(expected, artifact, signer, Some(point))
    }
    fn complete_local_inner(
        &self,
        expected: &str,
        artifact: &Artifact,
        signer: &Identity,
        failure: Option<InterruptionPoint>,
    ) -> Result<Summary> {
        self.permit.draft.validate_lineage()?;
        encoding(self)?;
        if !staging::canonical_hash(expected)
            || self.fingerprint()? != expected
            || serde_json::to_vec(artifact)
                .map_err(|_| "return artifact encoding failed")?
                .len()
                > 1024 * 1024
        {
            return Err("return finalization input or fingerprint differs");
        }
        let component = Component::artifact(artifact);
        if signer.scope() != component.scope || signer.node_id() != component.node_id {
            return Err("return finalization requires original local signer");
        }
        let path = artifact_guard(artifact);
        let (locks, _) = own_files(artifact);
        // A terminal retry is a read-only proof check. It never opens mutable
        // payloads or competes with the service's already-held ownership locks.
        if !exists(&crate::admission::intent_path(&path))? {
            let mut live = Sources::new(BTreeSet::new())?;
            live.read_allowlist = Some(BTreeSet::new());
            let state = State::open(
                &mut live,
                &path,
                expected,
                signer.verifier(),
                signer.audit_recipient().id(),
            )?;
            if !state.primary_archived
                || state.plan.intent.commit.fingerprint()? != expected
                || witness::digest(&state.plan.intent.artifact)? != witness::digest(artifact)?
            {
                return Err("terminal return retry differs from local authorization");
            }
            return terminal_retry(&state, &mut live, locks);
        }
        let mut live = Sources::new(locks.clone())?;
        live.read_allowlist = Some(BTreeSet::new());
        let mut state = State::open(
            &mut live,
            &path,
            expected,
            signer.verifier(),
            signer.audit_recipient().id(),
        )?;
        if state.plan.intent.commit.fingerprint()? != expected
            || witness::digest(&state.plan.intent.artifact)? != witness::digest(artifact)?
        {
            return Err("return finalization differs from local authorization");
        }
        if state.primary_archived {
            return terminal_retry(&state, &mut live, locks);
        }
        let metadata: BTreeSet<_> = state
            .plan
            .entries
            .iter()
            .map(|e| e.source.path.clone())
            .collect();
        for input in &state.plan.intent.files {
            if metadata.contains(&input.path) || input.path == path {
                continue;
            }
            permit(&mut live, &input.path);
            require_pin(&mut live, &input.path, input)?;
        }
        match artifact {
            Artifact::Service { database, raft, .. } => {
                sqlite_absent(&mut live, database)?;
                if let Some(raft) = raft {
                    sqlite_absent(&mut live, &raft.config.directory.join("raft.sqlite"))?;
                }
            }
            Artifact::Receiver { database, .. } => sqlite_absent(&mut live, database)?,
            Artifact::LocalAudit { descriptor, .. } => {
                live.absent(descriptor.directory.join("denials.pending"))?
            }
        }
        state.check(&mut live)?;
        // Existing archive locations may follow an uncertain earlier rename.
        // Flush them before publishing the candidate guard or completion proof.
        synchronize(&mut live, &state.roots, &state.archive)?;
        let parent_binding = staging::parent(path.parent().ok_or("invalid return parent")?)?.1;
        let root = state
            .roots
            .iter()
            .find(|d| d.binding == parent_binding)
            .ok_or("return root not pinned")?;
        if state.guard != state.plan.intent.after {
            let before = state
                .plan
                .intent
                .files
                .iter()
                .find(|p| p.path == path)
                .ok_or("return predecessor pin missing")?;
            if observed(&live, &path)? != *before {
                return Err("return predecessor custody changed");
            }
            let nonce = crate::crypto::random::<16>()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let temporary = path.with_file_name(format!(".return-guard-{nonce}.new"));
            root.write(&temporary, &state.plan.intent.after.encode()?)?;
            interrupt(failure, InterruptionPoint::GuardStaged)?;
            state.check(&mut live)?;
            root.replace(&temporary, &path)?;
            let index = live
                .files
                .iter()
                .position(|f| f.evidence.path == path)
                .ok_or("return predecessor capture missing")?;
            live.total = live
                .total
                .checked_sub(live.files[index].evidence.bytes)
                .ok_or("return byte accounting failed")?;
            live.files.remove(index);
            added(&mut live, &path, &state.plan.intent.after.encode()?)?;
            state.guard = state.plan.intent.after.clone();
        }
        state.check(&mut live)?;
        interrupt(failure, InterruptionPoint::GuardPublished)?;
        let complete = if let Some(complete) = &state.complete {
            complete.clone()
        } else {
            let mut complete = Complete {
                version: 1,
                plan_sha384: witness::digest(&state.plan)?,
                execution_sha384: witness::digest(&state.execution)?,
                guard: observed(&live, &path)?,
                proof: state.plan.proof.clone(),
            };
            complete.proof = signer.sign(
                Purpose::TrustTransition,
                state.plan.intent.after.content.authority_epoch,
                &complete.frame()?,
            )?;
            complete.verify(&state.plan, &state.execution, &state.context, &path)?;
            let target = complete_path(&path, expected)?;
            publish(root, &target, &encoded(&complete)?)?;
            added(&mut live, &target, &encoded(&complete)?)?;
            complete
        };
        state.check(&mut live)?;
        interrupt(failure, InterruptionPoint::CompletionPublished)?;
        let primary = crate::admission::intent_path(&path);
        let entry = state
            .plan
            .entries
            .iter()
            .find(|e| e.source.path == primary)
            .ok_or("return primary not planned")?;
        let destination = state.plan.directory.join(&entry.name);
        rustix::fs::renameat_with(
            &root.file,
            primary.file_name().ok_or("invalid return primary name")?,
            &state.archive.file,
            entry.name.as_str(),
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| "return primary archival uncertain; preserve evidence")?;
        state
            .archive
            .file
            .sync_all()
            .and_then(|_| root.file.sync_all())
            .map_err(|_| "return completion durability uncertain")?;
        let captured = live
            .files
            .iter_mut()
            .find(|f| f.evidence.path == primary)
            .ok_or("return primary custody missing")?;
        captured.evidence.path = destination.clone();
        captured.custody_path = destination.clone();
        live.absent.remove(&destination);
        live.absent.insert(primary);
        state.check(&mut live)?;
        interrupt(failure, InterruptionPoint::PrimaryArchived)?;
        synchronize(&mut live, &state.roots, &state.archive)?;
        complete.summary()
    }
}
fn sqlite_absent(live: &mut Sources, database: &Path) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        live.absent(PathBuf::from(format!("{}{suffix}", database.display())))?;
    }
    Ok(())
}

fn terminal_retry(state: &State, live: &mut Sources, locks: BTreeSet<PathBuf>) -> Result<Summary> {
    for lock in locks {
        let expected = state
            .plan
            .intent
            .files
            .iter()
            .find(|p| p.path == lock)
            .ok_or("return ownership anchor not pinned")?;
        permit(live, &lock);
        require_pin(live, &lock, expected)?;
    }
    state.check(live)?;
    synchronize(live, &state.roots, &state.archive)?;
    state
        .complete
        .as_ref()
        .ok_or("return completion missing")?
        .summary()
}

fn historical_paths(sources: &Sources) -> impl Iterator<Item = &PathBuf> {
    sources
        .historical
        .iter()
        .flat_map(|pending| pending.keys())
        .chain(sources.files.iter().map(|file| &file.evidence.path))
}
pub(crate) fn captured_evidence(sources: &Sources, path: &Path, guard: &Guard) -> Result<bool> {
    if sources.historical.is_none() {
        return Err("historical return source unavailable");
    }
    let decision = selected_decision(guard)?;
    let evidence = [
        plan_path(path, decision)?,
        execution_path(path, decision)?,
        complete_path(path, decision)?,
    ];
    Ok(historical_paths(sources).any(|p| evidence.contains(p)))
}
fn captured_bytes(sources: &mut Sources, path: &Path, bound: u64) -> Result<Vec<u8>> {
    if sources.historical.is_none() {
        return Err("historical return source unavailable");
    }
    if sources.files.iter().any(|file| file.evidence.path == path) {
        sources.captured_bytes(path, bound)
    } else {
        // Sources resolves only an approved capture descriptor in this mode.
        // A missing logical name cannot fall back to the original installation.
        sources.read(path, bound)
    }
}
/// Historical proof verification only. It creates no State, opens no logical
/// source directory and grants no startup or present-custody authority.
pub(crate) fn verify_captured_admission(
    sources: &mut Sources,
    path: &Path,
    guard: &Guard,
    trust: &crate::integrity::Trust,
    recipient: &str,
) -> Result<()> {
    if sources.historical.is_none() {
        return Err("historical return source unavailable");
    }
    sources.file_limit = sources.file_limit.max(MAX_FILES + 4 * MAX_GENERATIONS + 32);
    sources.total_limit = sources.total_limit.max(MAX_TOTAL_BYTES + 8 * LOCAL_BOUND);
    let decision = selected_decision(guard)?;
    let input = captured_bytes(sources, &plan_path(path, decision)?, LOCAL_BOUND)?;
    let plan: ArchivePlan =
        serde_json::from_slice(&input).map_err(|_| "invalid captured return archive plan")?;
    if input != encoded(&plan)?
        || artifact_guard(&plan.intent.artifact) != path
        || plan.intent.commit.fingerprint()? != decision
    {
        return Err("captured return plan differs from exact logical component");
    }
    let context = plan.verify_delivery_evidence(
        &plan.intent.commit,
        &plan.intent.artifact,
        trust,
        recipient,
        true,
    )?;
    for retained in &plan.intent.retained {
        if !matches!(retained.permission_mask, 0o077 | 0o022) {
            return Err("captured retained admission mask is unsupported");
        }
        let bytes = captured_bytes(sources, &retained.path, retained.bytes)?;
        if bytes.len() as u64 != retained.bytes
            || crate::identity::fingerprint(&bytes) != retained.sha384
        {
            return Err("captured retained admission changed");
        }
    }
    let history = retained_returns(sources, &plan, trust, recipient, true)?;
    return_namespace(sources, path, &plan, history.iter())?;
    let input = captured_bytes(sources, &execution_path(path, decision)?, LOCAL_BOUND)?;
    let execution: Execution =
        serde_json::from_slice(&input).map_err(|_| "invalid captured return execution")?;
    execution.verify(&plan, &context)?;
    let logical_parent = plan
        .directory
        .parent()
        .ok_or("invalid captured archive parent")?;
    let physical_parent = &plan
        .intent
        .root_bindings
        .iter()
        .find(|binding| binding.logical_path == logical_parent)
        .ok_or("captured archive has no signed parent binding")?
        .directory
        .path;
    let physical_archive = physical_parent.join(
        plan.directory
            .file_name()
            .ok_or("invalid captured archive name")?,
    );
    if input != encoded(&execution)? || execution.archive.path != physical_archive {
        return Err("captured return execution differs from signed archive binding");
    }
    let input = captured_bytes(sources, &complete_path(path, decision)?, LOCAL_BOUND)?;
    let complete: Complete =
        serde_json::from_slice(&input).map_err(|_| "invalid captured return completion")?;
    complete.verify(&plan, &execution, &context, path)?;
    if input != encoded(&complete)? || guard != &plan.intent.after {
        return Err("captured return has no exact completed active guard");
    }
    let input = captured_bytes(sources, path, crate::admission::MAX_BYTES)?;
    if input != guard.encode()? {
        return Err("captured return guard differs from approved bytes");
    }
    let mut archive_names = BTreeSet::new();
    for entry in &plan.entries {
        sources.absent(entry.source.path.clone())?;
        if !matches!(entry.source.permission_mask, 0o077 | 0o022) {
            return Err("captured archive input permission mask is unsupported");
        }
        let destination = plan.directory.join(&entry.name);
        let bytes = captured_bytes(sources, &destination, entry.source.bytes)?;
        if bytes.len() as u64 != entry.source.bytes
            || crate::identity::fingerprint(&bytes) != entry.source.sha384
        {
            return Err("captured return archive differs from exact metadata pin");
        }
        archive_names.insert(destination);
    }
    let actual_names = historical_paths(sources)
        .filter(|p| p.parent() == Some(plan.directory.as_path()))
        .cloned()
        .collect::<BTreeSet<_>>();
    if actual_names != archive_names {
        return Err("captured return archive contains unplanned metadata");
    }
    let source = plan
        .intent
        .commit
        .permit
        .draft
        .evidence
        .sources
        .iter()
        .find(|s| s.source.guard == path)
        .ok_or("captured return source not committed")?;
    let mut inspection = Inspection::new(
        plan.intent.commit.permit.draft.previous.as_deref(),
        Some(&plan.intent.commit.permit),
        &plan.intent.commit.permit.draft.quiescence,
        &context,
    )?;
    inspection.local_return = Some(super::super::super::path(path));
    let mut lifecycle = inspection.paths(&source.source);
    let root = path.parent().ok_or("invalid captured return root")?;
    let prefix = format!(
        "{}.abort",
        path.file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid captured return guard name")?
    );
    let mut count = 0;
    for name in historical_paths(sources).filter(|p| p.parent() == Some(root)) {
        count += 1;
        if count > 4096 {
            return Err("captured return namespace exceeds bound");
        }
        let leaf = name
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("invalid captured return metadata name")?;
        if leaf.starts_with(&prefix) && !lifecycle.contains(name) {
            return Err("captured return contains undeclared abort evidence");
        }
    }
    lifecycle.extend([
        crate::admission::intent_path(path),
        super::super::super::super::super::super::super::receipt_path(path),
        super::super::super::super::super::super::super::temporary_path(path),
    ]);
    for name in lifecycle {
        if !plan.entries.iter().any(|entry| entry.source.path == name) {
            sources.absent(name)?;
        }
    }
    for suffix in ["retirement.pending", "retirement-receipt.json"] {
        sources.absent(path.with_extension(suffix))?;
    }
    // The enclosing capture inspector independently rechecks all current blob
    // descriptors, permissions, ownership, lengths, hashes and exact coverage.
    Ok(())
}
