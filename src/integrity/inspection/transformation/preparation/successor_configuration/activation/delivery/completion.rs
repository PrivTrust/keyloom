//! Local cutover with a durable startup blocker. Completion is signed after the
//! candidate and archived quarantine are durable; the blocker retires last.
use super::*;

pub(crate) const COMPLETE_FILE: &str = "successor-activation.complete.json";
const ARCHIVED_MARKER: &str = "successor-activation.staging.retired";
const ARCHIVED_BLOCKER: &str = "successor-activation.blocker.retired.json";
const GUARD_TEMP: &str = "successor-activation.guard.tmp";
const READY_TEMP: &str = "successor-selection.guard.tmp";
const COMPLETE_DOMAIN: &str = "keyloom:successor-local-delivery-complete:v1";
const SMALL: u64 = 262144;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Complete {
    pub version: u32,
    pub intent_sha384: String,
    pub guard_sha384: String,
    pub directory: staging::Parent,
    pub completed_at: u64,
    pub proof: Proof,
}
#[derive(Serialize)]
pub struct CompletionSummary {
    pub result: &'static str,
    pub component: Component,
    pub commit_sha384: String,
    pub completion_sha384: String,
    pub admission_installed: bool,
    pub runtime_started: bool,
    pub customer_unseal_performed: bool,
}
impl Complete {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, SMALL)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn check_public(
        &self,
        expected: &str,
        intent: &Intent,
        expected_intent: &str,
        expected_commit: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
    ) -> Result<serde_json::Value> {
        if !staging::canonical_hash(expected) || self.fingerprint()? != expected {
            return Err("completion differs from independently recorded fingerprint");
        }
        intent.check_public(
            expected_intent,
            expected_commit,
            pinned,
            component,
            recipient,
        )?;
        self.verify(intent, pinned)?;
        Ok(
            serde_json::json!({"result":"signed_local_successor_completion_verified", "completion_sha384":expected,
            "preparation_sha384":expected_intent,"commit_sha384":expected_commit,"local_completion_attested":true,
            "current_custody_verified":false,"private_files_opened":false,"startup_permitted":false}),
        )
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            COMPLETE_DOMAIN,
            self.version,
            &self.intent_sha384,
            &self.guard_sha384,
            &self.directory,
            self.completed_at,
        ))
    }
    fn verify(&self, intent: &Intent, trust: &Trust) -> Result<()> {
        let selected = ready(&intent.commit, &intent.component)?;
        if self.version != VERSION
            || self.intent_sha384 != intent.fingerprint()?
            || self.guard_sha384 != witness::digest(&intent.after)?
            || self.directory != selected.selection.content.directory
            || self.completed_at < intent.proposed_at
            || self.completed_at > crate::identity::now().saturating_add(30)
            || self.proof.node_id != intent.component.node_id
        {
            return Err("successor completion differs from exact local intent and root");
        }
        trust.verify_current(
            Purpose::TrustTransition,
            intent.after.content.authority_epoch,
            &self.frame()?,
            &self.proof,
        )
    }
}
fn blocker(intent: &Intent) -> Result<Vec<u8>> {
    encoded(&(
        "keyloom:successor-cutover-blocker:v1",
        intent.fingerprint()?,
    ))
}
fn primary(component: &Component) -> PathBuf {
    Path::new(readiness::guard_name(component.kind)).with_extension("pending")
}
fn optional(directory: &File, name: &str, limit: u64) -> Result<Option<Vec<u8>>> {
    match rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(_) => Err("successor cutover metadata unavailable"),
        Ok(_) => staging::bounded(directory, name, limit).map(Some),
    }
}
fn summary(intent: &Intent, complete: &Complete, installed: bool) -> Result<CompletionSummary> {
    Ok(CompletionSummary {
        result: if installed {
            "local_successor_admission_installed"
        } else {
            "local_successor_completion_retained_startup_blocked"
        },
        component: intent.component.clone(),
        commit_sha384: intent.commit.fingerprint()?,
        completion_sha384: complete.fingerprint()?,
        admission_installed: installed,
        runtime_started: false,
        customer_unseal_performed: false,
    })
}
fn read(live: &mut Sources, path: &Path, limit: u64) -> Result<Vec<u8>> {
    if live.historical.is_some() {
        if let Some(found) = live.files.iter_mut().find(|f| f.evidence.path == path) {
            found.permission_mask |= 0o077;
            return live.captured_bytes(path, limit);
        }
        return live.read(path, limit);
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|_| "successor evidence unavailable")?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err("successor evidence requires private operator-owned single-link files");
    }
    if let Some(found) = live.files.iter_mut().find(|f| f.evidence.path == path) {
        found.permission_mask |= 0o077;
        return live.captured_bytes(path, limit);
    }
    live.read(path, limit)
}
fn required(live: &mut Sources, path: &Path, expected: &[u8]) -> Result<()> {
    let observed = read(live, path, expected.len() as u64)?;
    if observed != expected {
        return Err("successor immutable admission evidence differs");
    }
    if live.historical.is_some() {
        return Ok(());
    }
    let uid = std::fs::symlink_metadata(path)
        .map_err(|_| "successor admission evidence unavailable")?
        .uid();
    if uid != rustix::process::geteuid().as_raw() {
        return Err("successor admission evidence owner differs");
    }
    Ok(())
}
fn directory_check(path: &Path, expected: &staging::Parent) -> Result<File> {
    let canonical = path
        .canonicalize()
        .map_err(|_| "successor root unavailable")?;
    let (directory, binding) = readiness::prepared_directory(&canonical)?;
    if &binding != expected {
        return Err("successor root path or filesystem identity differs");
    }
    Ok(directory)
}
fn captured_paths(live: &Sources) -> impl Iterator<Item = &PathBuf> {
    live.historical
        .iter()
        .flat_map(|pending| pending.keys())
        .chain(live.files.iter().map(|file| &file.evidence.path))
}
fn optional_evidence(
    live: &mut Sources,
    root: &Path,
    name: &str,
    limit: u64,
    directory: Option<&File>,
) -> Result<Option<Vec<u8>>> {
    if let Some(directory) = directory {
        return optional(directory, name, limit);
    }
    if live.historical.is_none() {
        return Err("captured successor source unavailable");
    }
    let path = root.join(name);
    if captured_paths(live).any(|candidate| candidate == &path) {
        read(live, &path, limit).map(Some)
    } else {
        live.absent(path)?;
        Ok(None)
    }
}
fn captured_namespace(live: &Sources, root: &Path, expected: &BTreeSet<String>) -> Result<()> {
    let names = captured_paths(live)
        .filter(|path| path.parent() == Some(root))
        .map(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .ok_or("invalid captured successor name")
        })
        .collect::<Result<BTreeSet<_>>>()?;
    if names.len() > 4096 {
        return Err("captured successor namespace exceeds bound");
    }
    for name in names {
        check_namespace_name(name, expected, false)?;
    }
    Ok(())
}
pub(crate) fn captured_evidence(live: &Sources, path: &Path) -> Result<bool> {
    if live.historical.is_none() {
        return Err("captured successor source unavailable");
    }
    let root = path.parent().ok_or("invalid captured successor root")?;
    for path in captured_paths(live).filter(|p| p.parent() == Some(root)) {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid captured successor name")?;
        if name.starts_with("successor-activation.") || name.starts_with("successor-selection.") {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(crate) fn verify_captured_admission(
    live: &mut Sources,
    path: &Path,
    guard: &Guard,
    trust: &Trust,
    recipient: &str,
) -> Result<()> {
    let evidence =
        read_admission_evidence(live, path, guard, trust, recipient, EvidenceMode::Captured)?;
    if evidence.pending {
        return Err("captured successor retains an unfinished startup blocker");
    }
    // The enclosing capture inspector must still verify complete coverage and
    // recheck all captured file owners, permissions, inodes and hashes.
    Ok(())
}
fn check_namespace_name(name: &str, expected: &BTreeSet<String>, strict: bool) -> Result<()> {
    if (strict
        || name.starts_with("successor-activation.")
        || name.starts_with("successor-selection.")
        || name.starts_with(".keyloom-staging")
        || name.starts_with(".keyloom-return-")
        || name.contains(".admission.abort")
        || name.contains(".admission.retirement")
        || name.contains(".admission.return-"))
        && !expected.contains(name)
    {
        return Err("successor root retains unknown lifecycle evidence");
    }
    Ok(())
}

fn namespace(root: &Path, expected: &BTreeSet<String>, strict: bool) -> Result<()> {
    for (count, entry) in std::fs::read_dir(root)
        .map_err(|_| "successor namespace unavailable")?
        .enumerate()
    {
        if count >= 4096 {
            return Err("successor namespace exceeds entry bound");
        }
        let name = entry
            .map_err(|_| "successor namespace entry unavailable")?
            .file_name()
            .into_string()
            .map_err(|_| "invalid successor namespace name")?;
        check_namespace_name(&name, expected, strict)?;
    }
    Ok(())
}
fn anchor_names(manifest: &Manifest) -> Vec<&'static str> {
    match &manifest.receipt.preservation {
        Preservation::Service(s) => {
            if s.raft.is_some() {
                vec!["store.sqlite.lock", "node.lock"]
            } else {
                vec!["store.sqlite.lock"]
            }
        }
        Preservation::LocalAudit(_) => vec!["denials.lock"],
        Preservation::Receiver(_) => vec!["archive.audit.lock"],
    }
}
struct Installed {
    intent: Intent,
    complete: Complete,
    pending: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum EvidenceMode {
    Live,
    Captured,
}
struct CompletionEvidence {
    intent: Intent,
    complete: Complete,
    pending: bool,
}
impl Installed {
    fn open(
        live: &mut Sources,
        path: &Path,
        guard: &Guard,
        trust: &Trust,
        recipient: &str,
    ) -> Result<Self> {
        if live.historical.is_some() {
            return Err("historical successor capture is not supported by runtime admission");
        }
        let evidence =
            read_admission_evidence(live, path, guard, trust, recipient, EvidenceMode::Live)?;
        Ok(Self {
            intent: evidence.intent,
            complete: evidence.complete,
            pending: evidence.pending,
        })
    }
}
// The captured branch validates immutable historical bytes only. It cannot
// construct Installed or establish present directory custody/startup authority.
fn read_admission_evidence(
    live: &mut Sources,
    path: &Path,
    guard: &Guard,
    trust: &Trust,
    recipient: &str,
    mode: EvidenceMode,
) -> Result<CompletionEvidence> {
    if (mode == EvidenceMode::Captured) != live.historical.is_some() {
        return Err("successor evidence mode differs from its source ownership");
    }
    let root = path.parent().ok_or("invalid successor guard parent")?;
    let intent: Intent = serde_json::from_slice(&read(live, &root.join(INTENT_FILE), LIMIT)?)
        .map_err(|_| "invalid successor admission intent")?;
    let component = &intent.component;
    if path.file_name() != Some(std::ffi::OsStr::new(readiness::guard_name(component.kind))) {
        return Err("successor guard path differs from assigned component");
    }
    intent.verify(&intent.commit.fingerprint()?, trust, component, recipient)?;
    let selected = ready(&intent.commit, component)?;
    match mode {
        EvidenceMode::Live => {
            directory_check(root, &selected.selection.content.directory)?;
        }
        EvidenceMode::Captured => {
            if root != selected.selection.content.directory.path {
                return Err("captured successor logical root differs from signed completion");
            }
        }
    }
    if guard != &intent.after {
        return Err("successor live guard differs from authorized candidate");
    }
    required(live, path, &intent.after.encode()?)?;
    let permit = &intent.commit.draft.permit;
    let prepared = selected_component(permit, component)?;
    let output = permit
        .draft
        .prepared()
        .draft
        .permit
        .plan
        .output(component)?;
    match mode {
        EvidenceMode::Live => {
            if staging::parent(root.parent().ok_or("invalid successor parent")?)?.1 != output.parent
            {
                return Err("successor root parent binding differs");
            }
        }
        EvidenceMode::Captured => {
            if root.parent() != Some(output.parent.path.as_path()) {
                return Err("captured successor parent differs from signed declaration");
            }
        }
    }
    let manifest_bytes = read(live, &root.join(MANIFEST), 16 * 1024 * 1024)?;
    if crate::identity::fingerprint(&manifest_bytes) != prepared.manifest_sha384 {
        return Err("successor historical manifest differs");
    }
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| "invalid successor historical manifest")?;
    if witness::digest(&manifest.receipt)? != prepared.receipt_sha384
        || manifest.receipt.component != *component
    {
        return Err("successor historical receipt differs");
    }
    manifest.receipt.verify(
        &permit.draft.prepared().draft.permit,
        &permit.draft.context()?,
    )?;
    let marker = read(live, &root.join(ARCHIVED_MARKER), 32768)?;
    if crate::identity::fingerprint(&marker) != prepared.marker_sha384 {
        return Err("successor archived quarantine differs");
    }
    live.absent(root.join(crate::quarantine::MARKER))?;
    for (name, bytes) in readiness::retained_readiness_files(selected)? {
        required(live, &root.join(name), &bytes)?;
    }
    for name in anchor_names(&manifest) {
        let pin = manifest
            .receipt
            .payloads
            .iter()
            .find(|p| p.name == name)
            .ok_or("successor anchor pin missing")?;
        let value = read(live, &root.join(name), pin.bytes)?;
        if crate::identity::fingerprint(&value) != pin.sha384 {
            return Err("successor ownership anchor differs");
        }
    }
    let complete_bytes = read(live, &root.join(COMPLETE_FILE), SMALL)?;
    let complete: Complete =
        serde_json::from_slice(&complete_bytes).map_err(|_| "invalid successor completion")?;
    complete.verify(&intent, trust)?;
    if complete_bytes != encoded(&complete)? {
        return Err("successor completion is not canonical");
    }
    let directory = if mode == EvidenceMode::Live {
        Some(directory_check(
            root,
            &selected.selection.content.directory,
        )?)
    } else {
        None
    };
    let primary_name = primary(component);
    let primary_name = primary_name
        .to_str()
        .ok_or("invalid successor blocker name")?;
    let pending = optional_evidence(live, root, primary_name, SMALL, directory.as_ref())?;
    let retired = optional_evidence(live, root, ARCHIVED_BLOCKER, SMALL, directory.as_ref())?;
    match (&pending, &retired) {
        (Some(value), None) | (None, Some(value)) if value == &blocker(&intent)? => {}
        _ => return Err("successor completion requires one exact retained startup blocker"),
    }
    let mut names = BTreeSet::from([
        INTENT_FILE.into(),
        COMPLETE_FILE.into(),
        ARCHIVED_MARKER.into(),
        MANIFEST.into(),
        readiness::guard_name(component.kind).into(),
    ]);
    names.extend(
        readiness::retained_readiness_files(selected)?
            .into_iter()
            .map(|(n, _)| n.into()),
    );
    for (name, wanted) in [
        (READY_TEMP, selected.guard.encode()?),
        (GUARD_TEMP, intent.after.encode()?),
    ] {
        if let Some(found) = optional_evidence(live, root, name, SMALL, directory.as_ref())? {
            if found != wanted {
                return Err("successor temporary guard conflicts");
            }
            required(live, &root.join(name), &found)?;
            names.insert(name.into());
        }
    }
    let blocker_name = if pending.is_some() {
        primary_name
    } else {
        ARCHIVED_BLOCKER
    };
    required(live, &root.join(blocker_name), &blocker(&intent)?)?;
    names.insert(blocker_name.into());
    if mode == EvidenceMode::Captured {
        captured_namespace(live, root, &names)?;
    } else {
        namespace(root, &names, false)?;
        live.finish()?;
    }
    for file in live
        .files
        .iter()
        .filter(|f| f.evidence.path.parent() == Some(root))
    {
        if mode == EvidenceMode::Live
            && file
                .file
                .metadata()
                .map_err(|_| "successor immutable descriptor unavailable")?
                .uid()
                != rustix::process::geteuid().as_raw()
        {
            return Err("successor immutable descriptor owner changed");
        }
    }
    match mode {
        EvidenceMode::Live => {
            directory_check(root, &selected.selection.content.directory)?;
        }
        EvidenceMode::Captured => {
            if root != selected.selection.content.directory.path {
                return Err("captured successor logical root differs from signed completion");
            }
        }
    }
    Ok(CompletionEvidence {
        intent,
        complete,
        pending: pending.is_some(),
    })
}

fn selected_component<'a>(
    permit: &'a Permit,
    component: &Component,
) -> Result<&'a PreparedComponent> {
    permit
        .draft
        .prepared()
        .draft
        .evidence
        .components
        .iter()
        .find(|c| &c.component == component)
        .ok_or("successor prepared component missing")
}
pub(crate) fn evidence(path: &Path) -> Result<bool> {
    let root = path.parent().ok_or("invalid successor root")?;
    for (count, entry) in std::fs::read_dir(root)
        .map_err(|_| "successor metadata inventory unavailable")?
        .enumerate()
    {
        if count >= 4096 {
            return Err("successor metadata entry bound exceeded");
        }
        let name = entry
            .map_err(|_| "successor metadata entry unavailable")?
            .file_name();
        let name = name.to_str().ok_or("invalid successor metadata name")?;
        if name.starts_with("successor-activation.") || name.starts_with("successor-selection.") {
            return Ok(true);
        }
    }
    Ok(false)
}
pub(crate) fn admit_using(
    live: &mut Sources,
    path: &Path,
    guard: &Guard,
    trust: &Trust,
    recipient: &str,
) -> Result<()> {
    let state = Installed::open(live, path, guard, trust, recipient)?;
    if state.pending {
        return Err("successor completion retains a startup blocker");
    }
    Ok(())
}
pub(crate) fn admit(path: &Path, guard: &Guard, trust: &Trust, recipient: &str) -> Result<()> {
    admit_using(
        &mut Sources::new(BTreeSet::new())?,
        path,
        guard,
        trust,
        recipient,
    )
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum InterruptionPoint {
    Blocker,
    MarkerRenamed,
    MarkerDurable,
    GuardTemporary,
    GuardRenamed,
    GuardDurable,
    CompleteFile,
    CompleteDirectory,
    BlockerRetired,
}
fn interrupt(at: InterruptionPoint, requested: Option<InterruptionPoint>) -> Result<()> {
    if requested == Some(at) {
        Err("injected successor cutover interruption; preserve evidence")
    } else {
        Ok(())
    }
}
struct Frozen {
    directory: File,
    binding: staging::Parent,
    parent: staging::Parent,
    sources: Sources,
    intent: Intent,
    manifest: Manifest,
    archived: bool,
}
impl Frozen {
    fn open(intent: Intent, trust: &Trust, recipient: &str) -> Result<Self> {
        intent.verify(
            &intent.commit.fingerprint()?,
            trust,
            &intent.component,
            recipient,
        )?;
        let selected = ready(&intent.commit, &intent.component)?;
        let permit = &intent.commit.draft.permit;
        let prepared = selected_component(permit, &intent.component)?;
        let root = &selected.selection.content.directory.path;
        let directory = directory_check(root, &selected.selection.content.directory)?;
        let original = optional(&directory, crate::quarantine::MARKER, 32768)?;
        let retired = optional(&directory, ARCHIVED_MARKER, 32768)?;
        let (marker, archived) = match (&original, &retired) {
            (Some(_), None) => (crate::quarantine::MARKER, false),
            (None, Some(_)) => (ARCHIVED_MARKER, true),
            _ => return Err("cutover requires exactly one original or archived quarantine marker"),
        };
        let mut locks = BTreeSet::from([root.join(marker)]);
        let mut sources = Sources::prepared_outputs(BTreeSet::new())?;
        let manifest_bytes = sources.read(&root.join(MANIFEST), 16 * 1024 * 1024)?;
        if crate::identity::fingerprint(&manifest_bytes) != prepared.manifest_sha384 {
            return Err("cutover manifest differs from preparation");
        }
        let manifest: Manifest =
            serde_json::from_slice(&manifest_bytes).map_err(|_| "invalid cutover manifest")?;
        if witness::digest(&manifest.receipt)? != prepared.receipt_sha384
            || manifest.receipt.component != intent.component
        {
            return Err("cutover receipt differs from preparation");
        }
        manifest.receipt.verify(
            &permit.draft.prepared().draft.permit,
            &permit.draft.context()?,
        )?;
        locks.extend(anchor_names(&manifest).into_iter().map(|n| root.join(n)));
        sources.lock(locks)?;
        let marker_bytes = sources.read(&root.join(marker), 32768)?;
        if crate::identity::fingerprint(&marker_bytes) != prepared.marker_sha384 {
            return Err("cutover quarantine differs");
        }
        for (name, value) in readiness::retained_readiness_files(selected)? {
            required(&mut sources, &root.join(name), &value)?;
        }
        required(&mut sources, &root.join(INTENT_FILE), &encoded(&intent)?)?;
        for payload in &manifest.receipt.payloads {
            if payload.name != readiness::guard_name(intent.component.kind) {
                let value = sources.read(&root.join(&payload.name), payload.bytes)?;
                if value.len() as u64 != payload.bytes
                    || crate::identity::fingerprint(&value) != payload.sha384
                {
                    return Err("cutover payload differs from frozen preparation");
                }
            }
        }
        let parent = permit
            .draft
            .prepared()
            .draft
            .permit
            .plan
            .output(&intent.component)?
            .parent
            .clone();
        let mut state = Self {
            directory,
            binding: selected.selection.content.directory.clone(),
            parent,
            sources,
            intent,
            manifest,
            archived,
        };
        state.check()?;
        Ok(state)
    }
    fn check(&mut self) -> Result<()> {
        directory_check(&self.binding.path, &self.binding)?;
        if staging::parent(&self.parent.path)?.1 != self.parent {
            return Err("cutover parent custody changed");
        }
        self.sources.finish()?;
        let selected = ready(&self.intent.commit, &self.intent.component)?;
        let guard = staging::bounded(
            &self.directory,
            readiness::guard_name(self.intent.component.kind),
            crate::admission::MAX_BYTES,
        )?;
        if guard != selected.guard.encode()? && guard != self.intent.after.encode()? {
            return Err("cutover guard conflicts with exact candidates");
        }
        let p = primary(&self.intent.component);
        let p = p.to_str().ok_or("invalid cutover blocker")?;
        let pending = optional(&self.directory, p, SMALL)?;
        let retired = optional(&self.directory, ARCHIVED_BLOCKER, SMALL)?;
        if retired.is_some() {
            return Err("uncompleted cutover has an already retired blocker");
        }
        if let Some(value) = &pending {
            if value != &blocker(&self.intent)? {
                return Err("cutover startup blocker conflicts");
            }
        }
        if (self.archived || guard == self.intent.after.encode()?) && pending.is_none() {
            return Err("cutover transition lacks durable startup blocker");
        }
        if !self.archived && guard == self.intent.after.encode()? {
            return Err("cutover active guard precedes quarantine archival");
        }
        let mut names: BTreeSet<String> = self
            .manifest
            .receipt
            .payloads
            .iter()
            .map(|p| p.name.clone())
            .collect();
        names.extend([
            MANIFEST.into(),
            INTENT_FILE.into(),
            if self.archived {
                ARCHIVED_MARKER.into()
            } else {
                crate::quarantine::MARKER.into()
            },
        ]);
        names.extend(
            readiness::retained_readiness_files(selected)?
                .into_iter()
                .map(|(n, _)| n.into()),
        );
        if pending.is_some() {
            names.insert(p.into());
        }
        for (name, wanted) in [
            (READY_TEMP, selected.guard.encode()?),
            (GUARD_TEMP, self.intent.after.encode()?),
        ] {
            if let Some(value) = optional(&self.directory, name, SMALL)? {
                if value != wanted {
                    return Err("cutover temporary guard conflicts");
                }
                names.insert(name.into());
            }
        }
        namespace(&self.binding.path, &names, true)
    }
    fn publish(&mut self, name: &str, value: &[u8]) -> Result<()> {
        self.check()?;
        match optional(&self.directory, name, LIMIT)? {
            Some(found) if found == value => staging::open_at(
                &self.directory,
                &staging::cstr(std::ffi::OsStr::new(name))?,
                false,
            )?
            .sync_all()
            .map_err(|_| "cutover retained file sync uncertain")?,
            Some(_) => return Err("cutover publication conflicts; preserve evidence"),
            None => staging::write_new(&self.directory, name, value)?,
        }
        Ok(())
    }
    fn sync(&mut self) -> Result<()> {
        self.directory
            .sync_all()
            .map_err(|_| "cutover directory sync uncertain; preserve evidence")?;
        self.check()
    }
    fn rename_marker(&mut self) -> Result<()> {
        self.check()?;
        rustix::fs::renameat_with(
            &self.directory,
            crate::quarantine::MARKER,
            &self.directory,
            ARCHIVED_MARKER,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| "cutover quarantine archival uncertain; preserve evidence")?;
        let from = self.binding.path.join(crate::quarantine::MARKER);
        let to = self.binding.path.join(ARCHIVED_MARKER);
        for f in &mut self.sources.files {
            if f.evidence.path == from {
                f.evidence.path = to.clone();
                f.custody_path = to.clone();
            }
        }
        for l in &mut self.sources.locks {
            if l.path == from {
                l.path = to.clone();
            }
        }
        self.archived = true;
        Ok(())
    }
}
fn reconcile(
    state: &Installed,
    root: &Path,
    live: &mut Sources,
    failure: Option<InterruptionPoint>,
) -> Result<CompletionSummary> {
    if state.pending {
        let directory = directory_check(
            root,
            &ready(&state.intent.commit, &state.intent.component)?
                .selection
                .content
                .directory,
        )?;
        let marker = staging::open_at(
            &directory,
            &staging::cstr(std::ffi::OsStr::new(ARCHIVED_MARKER))?,
            false,
        )?;
        marker
            .try_lock_exclusive()
            .map_err(|_| "successor lifecycle reconciliation is busy")?;
        live.finish()?;
        for f in &live.files {
            f.file
                .sync_all()
                .map_err(|_| "successor completed evidence sync uncertain")?;
        }
        interrupt(InterruptionPoint::CompleteFile, failure)?;
        directory
            .sync_all()
            .map_err(|_| "successor completed directory sync uncertain")?;
        interrupt(InterruptionPoint::CompleteDirectory, failure)?;
        rustix::fs::renameat_with(
            &directory,
            primary(&state.intent.component),
            &directory,
            ARCHIVED_BLOCKER,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| "successor blocker retirement uncertain; preserve evidence")?;
        directory
            .sync_all()
            .map_err(|_| "successor final blocker sync uncertain; preserve evidence")?;
        let from = root.join(primary(&state.intent.component));
        let to = root.join(ARCHIVED_BLOCKER);
        for input in &mut live.files {
            if input.evidence.path == from {
                input.evidence.path = to.clone();
                input.custody_path = to.clone();
            }
        }
        live.absent(from)?;
        required(live, &to, &blocker(&state.intent)?)?;
        live.finish()?;
        directory_check(
            root,
            &ready(&state.intent.commit, &state.intent.component)?
                .selection
                .content
                .directory,
        )?;
    }
    interrupt(InterruptionPoint::BlockerRetired, failure)?;
    summary(&state.intent, &state.complete, true)
}
impl Commit {
    #[allow(clippy::too_many_arguments)]
    pub fn complete_local_delivery(
        &self,
        expected: &str,
        preparation: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration: &Path,
    ) -> Result<CompletionSummary> {
        self.complete_local_delivery_inner(
            expected,
            preparation,
            pinned,
            component,
            recipient,
            configuration,
            None,
        )
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn complete_local_delivery_with_interruption(
        &self,
        expected: &str,
        preparation: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration: &Path,
        point: InterruptionPoint,
    ) -> Result<CompletionSummary> {
        self.complete_local_delivery_inner(
            expected,
            preparation,
            pinned,
            component,
            recipient,
            configuration,
            Some(point),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn complete_local_delivery_inner(
        &self,
        expected: &str,
        preparation: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration: &Path,
        failure: Option<InterruptionPoint>,
    ) -> Result<CompletionSummary> {
        self.check_public(expected, pinned, component, recipient)?;
        let selected = ready(self, component)?;
        if selected.selection.content.configuration_file != configuration {
            return Err("cutover configuration differs from selected main file");
        }
        let root = &selected.selection.content.directory.path;
        let bytes = readiness::read_delivery_record(selected)?
            .ok_or("local cutover requires a retained signed preparation")?;
        let intent: Intent =
            serde_json::from_slice(&bytes).map_err(|_| "invalid retained cutover intent")?;
        intent.verify(expected, pinned, component, recipient)?;
        if !staging::canonical_hash(preparation) || intent.fingerprint()? != preparation {
            return Err("cutover differs from recorded preparation fingerprint");
        }
        let guard_path = root.join(readiness::guard_name(component.kind));
        if has_completion(selected)? {
            let mut live = Sources::new(BTreeSet::new())?;
            let guard = Guard::parse(&staging::bounded(
                &directory_check(root, &selected.selection.content.directory)?,
                readiness::guard_name(component.kind),
                crate::admission::MAX_BYTES,
            )?)?;
            let state = Installed::open(&mut live, &guard_path, &guard, pinned, recipient)?;
            return reconcile(&state, root, &mut live, failure);
        }
        let permit = &self.draft.permit;
        permit.with_local_credentials(
            &permit.fingerprint()?,
            pinned,
            component,
            recipient,
            configuration,
            |owner, _, public| {
                let endpoints =
                    readiness::EndpointCustody::open(permit, component, configuration, public)?;
                let mut state = Frozen::open(intent.clone(), pinned, recipient)?;
                public.finish()?;
                endpoints.check()?;
                for f in &state.sources.files {
                    f.file
                        .sync_all()
                        .map_err(|_| "cutover input sync uncertain")?;
                }
                let pending = primary(component);
                let pending = pending.to_str().ok_or("invalid cutover blocker")?;
                state.publish(pending, &blocker(&intent)?)?;
                state.sync()?;
                interrupt(InterruptionPoint::Blocker, failure)?;
                if !state.archived {
                    state.rename_marker()?;
                    interrupt(InterruptionPoint::MarkerRenamed, failure)?;
                    state.sync()?;
                }
                interrupt(InterruptionPoint::MarkerDurable, failure)?;
                let current = staging::bounded(
                    &state.directory,
                    readiness::guard_name(component.kind),
                    crate::admission::MAX_BYTES,
                )?;
                if current != intent.after.encode()? {
                    state.publish(GUARD_TEMP, &intent.after.encode()?)?;
                    state.sync()?;
                    interrupt(InterruptionPoint::GuardTemporary, failure)?;
                    public.finish()?;
                    endpoints.check()?;
                    state.check()?;
                    rustix::fs::renameat(
                        &state.directory,
                        GUARD_TEMP,
                        &state.directory,
                        readiness::guard_name(component.kind),
                    )
                    .map_err(|_| "cutover guard replacement uncertain")?;
                    interrupt(InterruptionPoint::GuardRenamed, failure)?;
                    state.sync()?;
                }
                interrupt(InterruptionPoint::GuardDurable, failure)?;
                public.finish()?;
                endpoints.check()?;
                state.check()?;
                let mut complete = Complete {
                    version: VERSION,
                    intent_sha384: intent.fingerprint()?,
                    guard_sha384: witness::digest(&intent.after)?,
                    directory: selected.selection.content.directory.clone(),
                    completed_at: crate::identity::now(),
                    proof: intent.proof.clone(),
                };
                complete.proof = owner.sign(
                    Purpose::TrustTransition,
                    intent.after.content.authority_epoch,
                    &complete.frame()?,
                )?;
                complete.verify(&intent, pinned)?;
                state.publish(COMPLETE_FILE, &encoded(&complete)?)?;
                interrupt(InterruptionPoint::CompleteFile, failure)?;
                state
                    .directory
                    .sync_all()
                    .map_err(|_| "cutover completion directory sync uncertain")?;
                interrupt(InterruptionPoint::CompleteDirectory, failure)?;
                // Completion now authorizes current mutable state. Subsequent retries
                // use retained proof rather than the frozen initial database hashes.
                drop(state);
                let mut live = Sources::new(BTreeSet::new())?;
                let state =
                    Installed::open(&mut live, &guard_path, &intent.after, pinned, recipient)?;
                let result = reconcile(&state, root, &mut live, failure)?;
                interrupt(InterruptionPoint::BlockerRetired, failure)?;
                Ok(result)
            },
        )
    }
}

#[derive(Serialize)]
pub struct ActivationStatus {
    pub result: &'static str,
    pub component: Component,
    pub commit_sha384: String,
    pub preparation_sha384: String,
    pub completion_sha384: Option<String>,
    pub quarantine_archived: bool,
    pub candidate_installed: bool,
    pub completion_retained: bool,
    pub startup_blocked: bool,
    pub admission_installed: bool,
    pub initial_payloads_verified: bool,
    pub private_credentials_verified: bool,
    pub runtime_running_verified: bool,
}
fn has_completion(selected: &Ready) -> Result<bool> {
    let directory = directory_check(
        &selected.selection.content.directory.path,
        &selected.selection.content.directory,
    )?;
    Ok(optional(&directory, COMPLETE_FILE, SMALL)?.is_some())
}
fn installed_for(
    commit: &Commit,
    selected: &Ready,
    pinned: &Trust,
    recipient: &str,
) -> Result<(Installed, Sources)> {
    let root = &selected.selection.content.directory.path;
    let directory = directory_check(root, &selected.selection.content.directory)?;
    let guard_path = root.join(readiness::guard_name(
        selected.selection.content.component.kind,
    ));
    let guard = Guard::parse(&staging::bounded(
        &directory,
        readiness::guard_name(selected.selection.content.component.kind),
        crate::admission::MAX_BYTES,
    )?)?;
    let mut live = Sources::new(BTreeSet::new())?;
    let state = Installed::open(&mut live, &guard_path, &guard, pinned, recipient)?;
    if state.intent.commit.fingerprint()? != commit.fingerprint()? {
        return Err("retained completion belongs to another decision");
    }
    Ok((state, live))
}
impl Commit {
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_local_activation(
        &self,
        expected: &str,
        preparation: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration: &Path,
    ) -> Result<ActivationStatus> {
        self.check_public(expected, pinned, component, recipient)?;
        let selected = ready(self, component)?;
        if selected.selection.content.configuration_file != configuration {
            return Err("activation status must name the selected configuration");
        }
        let raw = readiness::read_delivery_record(selected)?
            .ok_or("activation status requires a retained local proposal")?;
        let intent: Intent = serde_json::from_slice(&raw)
            .map_err(|_| "invalid retained local activation proposal")?;
        intent.verify(expected, pinned, component, recipient)?;
        if !staging::canonical_hash(preparation) || intent.fingerprint()? != preparation {
            return Err("activation status differs from pinned preparation");
        }
        if has_completion(selected)? {
            let (state, mut live) = installed_for(self, selected, pinned, recipient)?;
            live.finish()?;
            return Ok(ActivationStatus {
                result: "local_successor_activation_inspected",
                component: component.clone(),
                commit_sha384: expected.into(),
                preparation_sha384: preparation.into(),
                completion_sha384: Some(state.complete.fingerprint()?),
                quarantine_archived: true,
                candidate_installed: true,
                completion_retained: true,
                startup_blocked: state.pending,
                admission_installed: !state.pending,
                initial_payloads_verified: false,
                private_credentials_verified: false,
                runtime_running_verified: false,
            });
        }
        let permit = &self.draft.permit;
        permit.with_local_credentials(
            &permit.fingerprint()?,
            pinned,
            component,
            recipient,
            configuration,
            |_, _, public| {
                let endpoints =
                    readiness::EndpointCustody::open(permit, component, configuration, public)?;
                let mut state = Frozen::open(intent.clone(), pinned, recipient)?;
                let candidate_installed = staging::bounded(
                    &state.directory,
                    readiness::guard_name(component.kind),
                    crate::admission::MAX_BYTES,
                )? == intent.after.encode()?;
                state.check()?;
                endpoints.check()?;
                Ok(ActivationStatus {
                    result: "local_successor_cutover_incomplete",
                    component: component.clone(),
                    commit_sha384: expected.into(),
                    preparation_sha384: preparation.into(),
                    completion_sha384: None,
                    quarantine_archived: state.archived,
                    candidate_installed,
                    completion_retained: false,
                    startup_blocked: true,
                    admission_installed: false,
                    initial_payloads_verified: true,
                    private_credentials_verified: true,
                    runtime_running_verified: false,
                })
            },
        )
    }
}
/// Completed preparation/readiness reconciliation reads only immutable local
/// authority and anchors. It deliberately does not load old private files or
/// hash mutable databases, and is safe while the daemon owns its runtime locks.
pub(crate) fn completed_readiness(
    permit: &Permit,
    expected: &str,
    pinned: &Trust,
    component: &Component,
    recipient: &str,
    configuration: &Path,
) -> Result<Option<(Ready, bool)>> {
    permit.check_public(expected, pinned, component, recipient)?;
    let entry = selected_component(permit, component)?;
    let directory = directory_check(&entry.directory.path, &entry.directory)?;
    if optional(&directory, COMPLETE_FILE, SMALL)?.is_none() {
        return Ok(None);
    }
    let guard_path = entry
        .directory
        .path
        .join(readiness::guard_name(component.kind));
    let guard = Guard::parse(&staging::bounded(
        &directory,
        readiness::guard_name(component.kind),
        crate::admission::MAX_BYTES,
    )?)?;
    let mut live = Sources::new(BTreeSet::new())?;
    let state = Installed::open(&mut live, &guard_path, &guard, pinned, recipient)?;
    if state.intent.commit.draft.permit.fingerprint()? != expected {
        return Err("retained completion uses another configuration permit");
    }
    let ready = ready(&state.intent.commit, component)?;
    if ready.selection.content.configuration_file != configuration {
        return Err("completed readiness retry uses another selected configuration");
    }
    Ok(Some((ready.clone(), !state.pending)))
}
pub(crate) fn completed_preparation(
    commit: &Commit,
    expected: &str,
    pinned: &Trust,
    component: &Component,
    recipient: &str,
    configuration: &Path,
) -> Result<Option<Summary>> {
    commit.check_public(expected, pinned, component, recipient)?;
    let selected = ready(commit, component)?;
    if selected.selection.content.configuration_file != configuration {
        return Err("completed handoff retry uses another selected configuration");
    }
    if !has_completion(selected)? {
        return Ok(None);
    }
    let (state, mut live) = installed_for(commit, selected, pinned, recipient)?;
    live.finish()?;
    let mut result = super::summary(commit, component, Some(&state.intent))?;
    result.result = "local_delivery_completion_reconciled";
    result.startup_blocked = state.pending;
    result.activated = !state.pending;
    result.current_custody_verified = false;
    result.private_credentials_verified = false;
    Ok(Some(result))
}
