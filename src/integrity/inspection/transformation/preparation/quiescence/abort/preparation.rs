//! Durable, exact-operation abort readiness. No source is admitted by this phase.
use super::*;
use std::os::unix::ffi::OsStrExt;
pub mod decision;
pub use decision::Commit;

const INTENT_DOMAIN: &str = "keyloom:source-abort-intent:v3";
const READY_DOMAIN: &str = "keyloom:source-abort-ready:v3";
const FILE_BOUND: u64 = 131072;
pub(super) const MAX_GENERATIONS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    version: u32,
    permit_sha384: String,
    evidence_sha384: String,
    component: Component,
    guard_sha384: String,
    primary_preexisting_sha384: Option<String>,
    created_at: u64,
    proof: Proof,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    version: u32,
    intent: Intent,
    ready_at: u64,
    proof: Proof,
}
#[derive(Serialize)]
pub struct Observation {
    pub component: Component,
    pub startup_blocked: bool,
    pub ready: bool,
}
#[derive(Serialize)]
pub struct Status {
    pub version: u32,
    pub permit_sha384: String,
    pub sources: Vec<Observation>,
    pub all_sources_ready: bool,
    pub source_admission_restored: bool,
    pub successor_activated: bool,
}
fn anchor_path(guard: &Path) -> PathBuf {
    guard.with_extension("abort.pending")
}
fn intent_path(permit: &Permit, guard: &Path) -> PathBuf {
    guard.with_extension(format!("abort-{}.pending", permit.draft.nonce))
}
fn ready_path(permit: &Permit, guard: &Path) -> PathBuf {
    guard.with_extension(format!("abort-{}.ready.json", permit.draft.nonce))
}
pub(super) fn predecessor_completed(draft: &super::Draft) -> Result<bool> {
    if draft.evidence.sources.is_empty()
        || draft.evidence.sources.len() > 32
        || draft.evidence.positions.len() != draft.evidence.sources.len()
        || draft.evidence.raft.len() > draft.evidence.sources.len()
        || draft.evidence.directories.is_empty()
        || draft.evidence.directories.len() > 64
        || draft.evidence.files.len() > MAX_FILES + (6 + 2 * MAX_GENERATIONS) * 32 + 1
    {
        return Err("abort draft evidence exceeds supported graph bounds");
    }
    let Some(previous) = draft.previous.as_deref() else {
        return Ok(false);
    };
    // Validate predecessor identifiers before deriving any filename from them.
    moment(&previous.draft, previous.draft.created_at)?;
    if previous.draft.evidence.sources.is_empty() || previous.draft.evidence.sources.len() > 32 {
        return Err("abort predecessor source coverage is invalid");
    }
    let paths = draft
        .evidence
        .files
        .iter()
        .map(|pin| &pin.path)
        .collect::<BTreeSet<_>>();
    Ok(previous
        .draft
        .evidence
        .sources
        .iter()
        .all(|source| paths.contains(&ready_path(previous, &source.source.guard))))
}
fn expected<'a>(permit: &'a Permit, source: &Source) -> Result<&'a SourceState> {
    permit
        .draft
        .evidence
        .sources
        .iter()
        .find(|s| &s.source == source)
        .ok_or("abort preparation source differs from approved inventory")
}
fn verify_proof(
    source: &SourceState,
    context: &Context,
    bytes: &[u8],
    proof: &Proof,
) -> Result<()> {
    if proof.node_id != source.source.component.node_id {
        return Err("abort preparation requires the source machine signature");
    }
    let keys = context.keys(&source.source.component.scope)?;
    let epoch = source.current.content.authority_epoch;
    keys.current
        .verify_current(Purpose::TrustTransition, epoch, bytes, proof)?;
    keys.successor
        .verify(Purpose::TrustTransition, epoch, bytes, proof)
}
impl Intent {
    fn frame(&self) -> Result<Vec<u8>> {
        encoding(&(
            INTENT_DOMAIN,
            self.version,
            &self.permit_sha384,
            &self.evidence_sha384,
            &self.component,
            &self.guard_sha384,
            &self.primary_preexisting_sha384,
            self.created_at,
        ))
    }
    fn verify(&self, permit: &Permit, source: &SourceState, context: &Context) -> Result<()> {
        if self.version != VERSION
            || self.permit_sha384 != permit.fingerprint()?
            || self.evidence_sha384 != witness::digest(&permit.draft.evidence)?
            || self.component != source.source.component
            || self.guard_sha384 != source.guard_sha384
            || self.primary_preexisting_sha384 != source.intent_sha384
        {
            return Err("abort intent differs from approved source and operation");
        }
        moment(&permit.draft, self.created_at)?;
        verify_proof(source, context, &self.frame()?, &self.proof)
    }
}
impl Ready {
    fn frame(&self) -> Result<Vec<u8>> {
        encoding(&(
            READY_DOMAIN,
            self.version,
            witness::digest(&self.intent)?,
            self.ready_at,
        ))
    }
    fn verify(&self, permit: &Permit, source: &SourceState, context: &Context) -> Result<()> {
        self.intent.verify(permit, source, context)?;
        if self.version != VERSION || self.ready_at < self.intent.created_at {
            return Err("invalid abort readiness chronology");
        }
        moment(&permit.draft, self.ready_at)?;
        verify_proof(source, context, &self.frame()?, &self.proof)
    }
}
fn canonical<T: Serialize>(live: &mut Sources, path: &Path, value: &T) -> Result<()> {
    if live.captured_bytes(path, FILE_BOUND)? != encoding(value)? {
        return Err("abort preparation requires canonical evidence bytes");
    }
    Ok(())
}
/// A bounded, verified chain of earlier approvals. Historical files stay in the
/// next approved inventory; only a current operation's exact additions may be
/// omitted from its baseline comparison. Nothing here grants runtime admission.
pub(super) struct Inspection<'a> {
    history: Vec<&'a Permit>,
    current: Option<&'a Permit>,
    local_return: Option<PathBuf>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Primary {
    Absent,
    Quiescence,
    Historical,
    Current,
}
pub(super) struct CurrentSource<'a> {
    pub source: &'a Source,
    pub guard: &'a Guard,
    pub guard_sha384: &'a str,
    pub primary: Option<&'a serde_json::Value>,
}
impl<'a> Inspection<'a> {
    pub(super) fn new(
        previous: Option<&'a Permit>,
        current: Option<&'a Permit>,
        base: &super::super::Permit,
        context: &Context,
    ) -> Result<Self> {
        let mut history = Vec::new();
        let mut cursor = previous;
        while let Some(permit) = cursor {
            if history.len() >= MAX_GENERATIONS {
                return Err("abort renewal exceeds the supported generation bound");
            }
            history.push(permit);
            cursor = permit.draft.previous.as_deref();
        }
        history.reverse();
        let inspection = Self {
            history,
            current,
            local_return: None,
        };
        if inspection.operations() > MAX_GENERATIONS {
            return Err("abort renewal exceeds the supported generation bound");
        }
        let operation = base.fingerprint()?;
        let mut nonces = BTreeSet::new();
        for permit in inspection.history.iter().copied().chain(current) {
            permit.authorized(context)?;
            if permit.draft.quiescence.fingerprint()? != operation
                || permit.draft.evidence.directories != base.draft.directories
                || !nonces.insert(permit.draft.nonce.clone())
                || permit
                    .draft
                    .evidence
                    .sources
                    .iter()
                    .map(|s| &s.source)
                    .collect::<Vec<_>>()
                    != base.draft.sources.iter().collect::<Vec<_>>()
            {
                return Err("abort renewal changed the original source or authority lineage");
            }
        }
        Ok(inspection)
    }
    pub(super) fn operations(&self) -> usize {
        self.history.len() + usize::from(self.current.is_some())
    }
    fn paths(&self, source: &Source) -> BTreeSet<PathBuf> {
        let mut paths = BTreeSet::from([anchor_path(&source.guard)]);
        for permit in self.history.iter().copied().chain(self.current) {
            paths.insert(intent_path(permit, &source.guard));
            paths.insert(ready_path(permit, &source.guard));
        }
        if let Some(path) = &self.local_return {
            paths.insert(path.clone());
        }
        paths
    }
    fn names(&self, source: &Source) -> Result<()> {
        let directory = Directory::open(source.guard.parent().ok_or("invalid abort root")?)?;
        let mut prefix = source
            .guard
            .file_stem()
            .ok_or("invalid abort guard name")?
            .as_bytes()
            .to_vec();
        prefix.extend_from_slice(b".abort");
        let allowed = self
            .paths(source)
            .into_iter()
            .map(|p| {
                p.file_name()
                    .ok_or("invalid abort sidecar name")
                    .map(|s| s.as_bytes().to_vec())
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let entries = rustix::fs::Dir::read_from(&directory.file)
            .map_err(|_| "abort evidence directory unavailable")?;
        for (index, entry) in entries.enumerate() {
            if index >= 4096 {
                return Err("abort evidence directory entry bound exceeded");
            }
            let entry = entry.map_err(|_| "abort evidence directory read failed")?;
            let name = entry.file_name().to_bytes();
            if name.starts_with(&prefix) && !allowed.contains(name) {
                return Err("abort source contains undeclared preparation evidence");
            }
        }
        directory.check()
    }
    pub(super) fn verify_names(&self, states: &[SourceState]) -> Result<()> {
        for state in states {
            self.names(&state.source)?;
        }
        Ok(())
    }
    fn known(&self, intent: &Intent) -> Result<&Permit> {
        for permit in self.history.iter().copied().chain(self.current) {
            if permit.fingerprint()? == intent.permit_sha384 {
                return Ok(permit);
            }
        }
        Err("abort startup evidence belongs to an undeclared authorization")
    }
    fn check_intent(
        &self,
        intent: &Intent,
        source: &Source,
        guard_sha384: &str,
        primary: Option<&serde_json::Value>,
        context: &Context,
    ) -> Result<()> {
        let permit = self.known(intent)?;
        let baseline = expected(permit, source)?;
        intent.verify(permit, baseline, context)?;
        if intent.guard_sha384 != guard_sha384 {
            return Err("abort preparation no longer matches its original guard");
        }
        let primary = primary.ok_or("abort preparation lost its primary startup blocker")?;
        if let Some(expected) = &intent.primary_preexisting_sha384 {
            // Compare the actual encoded bytes below in inspect; JSON value
            // reserialization must not replace a noncanonical quiescence intent.
            if expected.is_empty() {
                return Err("abort startup predecessor is missing");
            }
        } else if serde_json::from_value::<Intent>(primary.clone())
            .ok()
            .as_ref()
            != Some(intent)
        {
            return Err("abort preparation lacks its exact primary startup blocker");
        }
        Ok(())
    }
    pub(super) fn inspect(
        &self,
        actual: CurrentSource<'_>,
        context: &Context,
        live: &mut Sources,
        additions: &mut BTreeSet<PathBuf>,
    ) -> Result<Primary> {
        let CurrentSource {
            source,
            guard: current,
            guard_sha384,
            primary,
        } = actual;
        self.names(source)?;
        let primary_path = crate::admission::intent_path(&source.guard);
        let primary_digest = primary
            .map(|_| fingerprint(live, &primary_path))
            .transpose()?;
        let check = |intent: &Intent| -> Result<()> {
            self.check_intent(intent, source, guard_sha384, primary, context)?;
            if intent
                .primary_preexisting_sha384
                .as_ref()
                .is_some_and(|p| Some(p) != primary_digest.as_ref())
            {
                return Err("abort preparation startup predecessor changed");
            }
            Ok(())
        };
        let mut kind = Primary::Absent;
        if let Some(value) = primary {
            if serde_json::from_value::<super::super::Intent>(value.clone()).is_ok() {
                kind = Primary::Quiescence;
            } else {
                let intent: Intent = serde_json::from_value(value.clone())
                    .map_err(|_| "invalid abort startup blocker")?;
                check(&intent)?;
                canonical(live, &primary_path, &intent)?;
                kind = if self
                    .current
                    .is_some_and(|p| p.fingerprint().ok().as_ref() == Some(&intent.permit_sha384))
                {
                    additions.insert(primary_path.clone());
                    Primary::Current
                } else {
                    Primary::Historical
                };
            }
        }
        let path = anchor_path(&source.guard);
        let anchor: Option<Intent> = optional(live, &path, FILE_BOUND)?;
        if let Some(anchor) = &anchor {
            check(anchor)?;
            canonical(live, &path, anchor)?;
            if self.current.is_some_and(|p| {
                p.fingerprint().ok().as_ref() == Some(&anchor.permit_sha384)
                    && !p.draft.evidence.files.iter().any(|f| f.path == path)
            }) {
                additions.insert(path);
            }
        }
        for permit in self.history.iter().copied().chain(self.current) {
            let is_current = self.current.is_some_and(|p| std::ptr::eq(p, permit));
            let baseline = expected(permit, source)?;
            if is_current && current != &baseline.current {
                return Err("abort preparation guard changed from approved current source");
            }
            let path = intent_path(permit, &source.guard);
            let intent: Option<Intent> = optional(live, &path, FILE_BOUND)?;
            if let Some(intent) = &intent {
                intent.verify(permit, baseline, context)?;
                check(intent)?;
                canonical(live, &path, intent)?;
                if anchor.is_none() {
                    return Err("abort preparation lost its durable anchor");
                }
                if is_current {
                    additions.insert(path);
                }
            }
            let path = ready_path(permit, &source.guard);
            let ready: Option<Ready> = optional(live, &path, FILE_BOUND)?;
            if let Some(ready) = &ready {
                ready.verify(permit, baseline, context)?;
                canonical(live, &path, ready)?;
                if intent.as_ref() != Some(&ready.intent) {
                    return Err("abort ready receipt lacks its durable exact intent");
                }
                if is_current {
                    additions.insert(path);
                }
            }
        }
        // Once an earlier approval included a predecessor's preparation file,
        // its exact bytes and local filesystem identity cannot disappear or be
        // silently refreshed during another renewal.
        let mut pinned_paths = self.paths(source);
        pinned_paths.insert(primary_path);
        for permit in &self.history {
            for pin in permit
                .draft
                .evidence
                .files
                .iter()
                .filter(|p| pinned_paths.contains(&p.path))
            {
                let actual = live
                    .files
                    .iter()
                    .find(|f| f.evidence.path == pin.path)
                    .ok_or("abort renewal lost previously approved preparation evidence")?;
                if actual.evidence.bytes != pin.bytes
                    || actual.evidence.sha384 != pin.sha384
                    || actual.metadata.dev() != pin.device
                    || actual.metadata.ino() != pin.inode
                    || actual.metadata.uid() != pin.uid
                    || actual.permission_mask != pin.permission_mask
                {
                    return Err("abort renewal changed previously approved preparation custody");
                }
            }
        }
        Ok(kind)
    }
    pub(super) fn minimum_positions(
        &self,
        positions: &[Position],
        raft: &[checkpoint::RaftObservation],
    ) -> Result<()> {
        for permit in &self.history {
            for old in &permit.draft.evidence.positions {
                let actual = positions
                    .iter()
                    .find(|p| p.component == old.component)
                    .ok_or("abort renewal omitted an earlier source position")?;
                monotonic(old, actual)?;
            }
            for old in &permit.draft.evidence.raft {
                let actual = raft
                    .iter()
                    .find(|p| p.scope == old.scope && p.node_id == old.node_id)
                    .ok_or("abort renewal omitted an earlier Raft position")?;
                if actual.applied_index < old.applied_index
                    || actual.commit_index < old.commit_index
                    || actual.hard_term < old.hard_term
                    || (actual.applied_index == old.applied_index
                        && (actual.applied_term != old.applied_term
                            || actual.logical_digest != old.logical_digest))
                {
                    return Err("abort renewed Raft state regressed below previous approval");
                }
            }
        }
        Ok(())
    }
}
fn captured_optional<T: serde::de::DeserializeOwned>(
    live: &mut Sources,
    path: &Path,
) -> Result<Option<T>> {
    if live.files.iter().any(|f| f.evidence.path == path) {
        serde_json::from_slice(&live.captured_bytes(path, FILE_BOUND)?)
            .map(Some)
            .map_err(|_| "abort preparation evidence unavailable")
    } else {
        Ok(None)
    }
}
fn with_preparation<T>(
    permit: &Permit,
    original: &Installation,
    finish: impl FnOnce(&Context, &mut Sources) -> Result<T>,
) -> Result<T> {
    current_sources_preparing(
        original,
        &permit.draft.current,
        &permit.draft.quiescence,
        Some(permit),
        |actual, context, live| {
            if actual != &permit.draft.evidence {
                return Err("abort preparation source state differs from approved inventory");
            }
            finish(context, live)
        },
    )
}
impl Permit {
    pub fn readiness_path(&self, component: &Component) -> Result<PathBuf> {
        self.draft.validate_lineage()?;
        let source = self
            .draft
            .evidence
            .sources
            .iter()
            .find(|s| &s.source.component == component)
            .ok_or("abort readiness path component not approved")?;
        Ok(ready_path(self, &source.source.guard))
    }
    pub fn preparation_status(&self, original: &Installation) -> Result<Status> {
        with_preparation(self, original, |_, live| {
            let sources = self
                .draft
                .evidence
                .sources
                .iter()
                .map(|source| {
                    let ready: Option<Ready> =
                        captured_optional(live, &ready_path(self, &source.source.guard))?;
                    Ok(Observation {
                        component: source.source.component.clone(),
                        startup_blocked: source.intent_sha384.is_some()
                            || live.files.iter().any(|f| {
                                f.evidence.path
                                    == crate::admission::intent_path(&source.source.guard)
                            }),
                        ready: ready.is_some(),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Status {
                version: VERSION,
                permit_sha384: self.fingerprint()?,
                all_sources_ready: sources.iter().all(|s| s.ready && s.startup_blocked),
                sources,
                source_admission_restored: false,
                successor_activated: false,
            })
        })
    }
    pub fn prepare(
        &self,
        original: &Installation,
        component: &Component,
        signer: &Identity,
    ) -> Result<Ready> {
        self.prepare_inner(original, component, signer, None)
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    pub fn prepare_with_interruption(
        &self,
        original: &Installation,
        component: &Component,
        signer: &Identity,
        point: InterruptionPoint,
    ) -> Result<Ready> {
        self.prepare_inner(original, component, signer, Some(point))
    }
    fn prepare_inner(
        &self,
        original: &Installation,
        component: &Component,
        signer: &Identity,
        failure: Option<InterruptionPoint>,
    ) -> Result<Ready> {
        with_preparation(self, original, |context, live| {
            let source = self
                .draft
                .evidence
                .sources
                .iter()
                .find(|s| &s.source.component == component)
                .ok_or("abort preparation component not approved")?;
            let keys = context.keys(&component.scope)?;
            if signer.scope() != component.scope
                || signer.node_id() != component.node_id
                || signer.verifier().trust_digest() != keys.current.trust_digest()
                || signer.audit_recipient().id() != keys.recipient_id
            {
                return Err("abort preparation requires this source's current machine signer");
            }
            let guard = &source.source.guard;
            let directory = Directory::open(guard.parent().ok_or("invalid abort source parent")?)?;
            if !self.draft.evidence.directories.contains(&directory.binding) {
                return Err("abort preparation directory differs from approved custody");
            }
            let primary_path = crate::admission::intent_path(guard);
            let pending_path = intent_path(self, guard);
            let anchor_path = anchor_path(guard);
            let receipt_path = ready_path(self, guard);
            if let Some(ready) = captured_optional::<Ready>(live, &receipt_path)? {
                for path in [&primary_path, &anchor_path, &pending_path, &receipt_path] {
                    File::open(path)
                        .and_then(|f| f.sync_all())
                        .map_err(|_| "completed abort preparation synchronization uncertain")?;
                }
                sync_parent(guard)?;
                directory.check()?;
                return Ok(ready);
            }
            moment(&self.draft, crate::identity::now())?;
            let pending: Option<Intent> = captured_optional(live, &pending_path)?;
            let primary: Option<Intent> = if source.intent_sha384.is_none() {
                captured_optional(live, &primary_path)?
            } else {
                None
            };
            let anchor: Option<Intent> = captured_optional(live, &anchor_path)?;
            let current_anchor =
                anchor.filter(|i| self.fingerprint().ok().as_ref() == Some(&i.permit_sha384));
            let intent = if let Some(intent) = pending.or(primary).or(current_anchor) {
                intent
            } else {
                let mut intent = Intent {
                    version: VERSION,
                    permit_sha384: self.fingerprint()?,
                    evidence_sha384: witness::digest(&self.draft.evidence)?,
                    component: component.clone(),
                    guard_sha384: source.guard_sha384.clone(),
                    primary_preexisting_sha384: source.intent_sha384.clone(),
                    created_at: crate::identity::now(),
                    proof: source.current.proof.clone(),
                };
                intent.proof = signer.sign(
                    Purpose::TrustTransition,
                    source.current.content.authority_epoch,
                    &intent.frame()?,
                )?;
                intent.verify(self, source, context)?;
                intent
            };
            let bytes = encoding(&intent)?;
            if source.intent_sha384.is_none()
                && !live.files.iter().any(|f| f.evidence.path == primary_path)
            {
                finish_live(live)?;
                moment(&self.draft, crate::identity::now())?;
                directory.write(&primary_path, &bytes)?;
                added(live, &primary_path, &bytes)?;
            }
            interrupt(InterruptionPoint::StartupIntent, failure)?;
            if !live.files.iter().any(|f| f.evidence.path == anchor_path) {
                finish_live(live)?;
                moment(&self.draft, crate::identity::now())?;
                directory.write(&anchor_path, &bytes)?;
                added(live, &anchor_path, &bytes)?;
            }
            interrupt(InterruptionPoint::Anchor, failure)?;
            if !live.files.iter().any(|f| f.evidence.path == pending_path) {
                finish_live(live)?;
                moment(&self.draft, crate::identity::now())?;
                directory.write(&pending_path, &bytes)?;
                added(live, &pending_path, &bytes)?;
            }
            interrupt(InterruptionPoint::Intent, failure)?;
            finish_live(live)?;
            let mut ready = Ready {
                version: VERSION,
                intent,
                ready_at: crate::identity::now(),
                proof: source.current.proof.clone(),
            };
            ready.proof = signer.sign(
                Purpose::TrustTransition,
                source.current.content.authority_epoch,
                &ready.frame()?,
            )?;
            ready.verify(self, source, context)?;
            moment(&self.draft, crate::identity::now())?;
            let bytes = encoding(&ready)?;
            directory.write(&receipt_path, &bytes)?;
            added(live, &receipt_path, &bytes)?;
            finish_live(live)?;
            interrupt(InterruptionPoint::Ready, failure)?;
            moment(&self.draft, crate::identity::now())?;
            Ok(ready)
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum InterruptionPoint {
    StartupIntent,
    Anchor,
    Intent,
    Ready,
}
fn interrupt(at: InterruptionPoint, wanted: Option<InterruptionPoint>) -> Result<()> {
    if wanted == Some(at) {
        Err("injected abort preparation interruption; preserve evidence")
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_directory_inventory_is_bounded_and_never_cleans_unknown_evidence() {
        let root = tempfile::tempdir().unwrap();
        let owner = Identity::test_cluster("abort-directory-unit", &[1]).remove(0);
        let binding =
            crate::admission::Binding::new(crate::admission::Kind::Service, &owner).unwrap();
        let before = Guard::active(binding, b"disposable anchor", &owner).unwrap();
        let source = Source {
            component: Component {
                kind: Kind::Service,
                scope: owner.scope().into(),
                node_id: 1,
            },
            guard: root.path().join("state.admission.json"),
            before_sha384: crate::identity::fingerprint(&before.encode().unwrap()),
            before,
        };
        let inspection = Inspection {
            history: Vec::new(),
            current: None,
            local_return: None,
        };
        std::fs::write(root.path().join("unrelated"), b"keep").unwrap();
        inspection.names(&source).unwrap();
        let unknown = source.guard.with_extension("abort-unknown.pending");
        std::fs::write(&unknown, b"preserve unknown evidence").unwrap();
        assert_eq!(
            inspection.names(&source).err(),
            Some("abort source contains undeclared preparation evidence")
        );
        assert_eq!(
            std::fs::read(&unknown).unwrap(),
            b"preserve unknown evidence"
        );
        std::fs::remove_file(unknown).unwrap(); // Disposable fixture only.
        for index in 0..4096 {
            std::fs::write(root.path().join(format!("unrelated-{index}")), b"").unwrap();
        }
        let count = std::fs::read_dir(root.path()).unwrap().count();
        assert_eq!(
            inspection.names(&source).err(),
            Some("abort evidence directory entry bound exceeded")
        );
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), count);
        assert_eq!(
            std::fs::read(root.path().join("unrelated")).unwrap(),
            b"keep"
        );
    }
}
