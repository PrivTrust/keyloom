//! Fresh authorization to return to the original epoch. Planning and approval
//! inspect actual signed state; they do not clear fencing or grant admission.
use super::*;
pub mod preparation;

const VERSION: u32 = 3;
const DOMAIN: &str = "keyloom:source-abort-approval:v3";
const BOUND: u64 = 64 * 1024 * 1024;

// This capability is deliberately not deserializable and cannot be selected by
// an inspection declaration. Only verified quiescence lineage under custody can
// construct it. It never substitutes bytes for an input file.
pub(in crate::integrity::inspection) struct AuthorizedAdmissions {
    guards: BTreeMap<PathBuf, String>,
    ownership: BTreeSet<PathBuf>,
    inspected: BTreeSet<PathBuf>,
    scopes: BTreeMap<String, (String, String, String)>,
}
impl AuthorizedAdmissions {
    pub(in crate::integrity::inspection) fn verify_scope(
        &self,
        current: &Trust,
        successor: &Trust,
        recipient: &str,
    ) -> Result<()> {
        if self.scopes.get(current.scope())
            != Some(&(
                current.trust_digest().into(),
                successor.trust_digest().into(),
                recipient.into(),
            ))
        {
            return Err("abort current declaration changed the original authority rosters");
        }
        Ok(())
    }
    pub(in crate::integrity::inspection) fn verify_ownership_path(
        &self,
        path: &Path,
    ) -> Result<()> {
        if self.ownership.contains(path) {
            Ok(())
        } else {
            Err("abort inspection requested a different original root")
        }
    }
    pub(in crate::integrity::inspection) fn verify_guard(
        &mut self,
        path: &Path,
        bytes: &[u8],
    ) -> Result<()> {
        if self.guards.get(path) != Some(&crate::identity::fingerprint(bytes))
            || !self.inspected.insert(path.into())
        {
            return Err("abort inspection admission differs from verified current source");
        }
        Ok(())
    }
    pub(in crate::integrity::inspection) fn verify_complete(&self) -> Result<()> {
        if self.inspected.len() == self.guards.len() {
            Ok(())
        } else {
            Err("abort inspection omitted an original source")
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceState {
    pub source: Source,
    pub current: Guard,
    pub guard_sha384: String,
    pub intent_sha384: Option<String>,
    pub receipt_sha384: Option<String>,
    pub temporary_sha384: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub component: Component,
    pub sequence: u64,
    pub content_sha384: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedAdmission {
    pub guard: PathBuf,
    pub files: Vec<FilePin>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub inventory_sha384: String,
    pub current_declaration_sha384: String,
    pub sources: Vec<SourceState>,
    pub files: Vec<FilePin>,
    pub retained_admissions: Vec<RetainedAdmission>,
    pub directories: Vec<staging::Parent>,
    pub positions: Vec<Position>,
    pub raft: Vec<checkpoint::RaftObservation>,
    pub data_changed_since_capture: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub version: u32,
    pub quiescence: super::Permit,
    pub current: Installation,
    pub nonce: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub evidence: Evidence,
    pub previous: Option<Box<Permit>>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub version: u32,
    pub draft_sha384: String,
    pub scope: String,
    pub epoch: u64,
    pub role: ApprovalRole,
    pub observed_at: u64,
    pub proof: Proof,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permit {
    pub version: u32,
    pub draft: Draft,
    pub approvals: Vec<Approval>,
}
#[derive(Serialize)]
pub struct Verification {
    pub version: u32,
    pub result: &'static str,
    pub permit_sha384: String,
    pub original_sources: usize,
    pub data_changed_since_capture: bool,
    pub source_admission_restored: bool,
    pub successor_activated: bool,
}
fn encoding(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "abort authorization encoding failed")?;
    if bytes.len() as u64 > BOUND {
        return Err("abort artifact exceeds byte bounds");
    }
    Ok(bytes)
}
fn moment(draft: &Draft, at: u64) -> Result<()> {
    if draft.version != VERSION
        || draft.expires_at <= draft.created_at
        || draft.expires_at - draft.created_at > 900
        || draft.created_at > crate::identity::now().saturating_add(30)
        || at < draft.created_at
        || at >= draft.expires_at
        || at > crate::identity::now().saturating_add(30)
        || draft.nonce.len() != 64
        || !draft
            .nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid or expired new abort authorization");
    }
    Ok(())
}
fn fingerprint(live: &Sources, path: &Path) -> Result<String> {
    live.files
        .iter()
        .find(|f| f.evidence.path == path)
        .map(|f| f.evidence.sha384.clone())
        .ok_or("abort evidence custody missing")
}
fn guard_states(
    base: &super::Permit,
    report: &InstallationReport,
    context: &Context,
    captured: &mut Sources,
    live: &mut Sources,
    inspection: &preparation::Inspection<'_>,
) -> Result<(Vec<SourceState>, BTreeSet<PathBuf>)> {
    let source_specs = source_specs(report, captured)?;
    if source_specs != base.draft.sources {
        return Err("abort source lineage differs from quiescence authorization");
    }
    let operation = base.fingerprint()?;
    let mut observations = Vec::new();
    let mut additions = BTreeSet::new();
    for source in source_specs {
        // Retirement has no abort path, even when its guard write is uncertain.
        // Reserve recognized later-phase paths now; unknown root phases below
        // are also refused rather than treated as an interrupted quiescence.
        for suffix in ["retirement.pending", "retirement-receipt.json"] {
            live.absent(source.guard.with_extension(suffix))?;
        }
        let bytes = live.read(&source.guard, crate::admission::MAX_BYTES)?;
        owned(live, &source.guard)?;
        let current = Guard::parse(&bytes)?;
        let guard_sha384 = crate::identity::fingerprint(&bytes);
        if guard_sha384 == source.before_sha384 {
            if current != source.before {
                return Err("abort original guard content mismatch");
            }
        } else {
            verify_after(&source, &operation, &current, context)?;
            if bytes != current.encode()? {
                return Err("abort requires exact canonical quiesced guard bytes");
            }
        }
        let pending = crate::admission::intent_path(&source.guard);
        let primary: Option<serde_json::Value> = optional(live, &pending, 131072)?;
        let kind = inspection.inspect(
            preparation::CurrentSource {
                source: &source,
                guard: &current,
                guard_sha384: &guard_sha384,
                primary: primary.as_ref(),
            },
            context,
            live,
            &mut additions,
        )?;
        let intent: Option<Intent> = if kind == preparation::Primary::Quiescence {
            Some(
                serde_json::from_slice(&live.captured_bytes(&pending, 131072)?)
                    .map_err(|_| "invalid original quiescence intent")?,
            )
        } else {
            None
        };
        if let Some(intent) = &intent {
            intent.verify(&source, &operation, context)?;
            if current != source.before && current != intent.after {
                return Err("abort source guard differs from its quiescence intent");
            }
        } else if current != source.before {
            return Err("abort quiesced source is missing its intent");
        }
        let receipt_file = receipt_path(&source.guard);
        let receipt: Option<Receipt> = optional(live, &receipt_file, 131072)?;
        if let Some(receipt) = &receipt {
            receipt.verify(&source, &operation, context)?;
            if current != receipt.after || intent.as_ref().is_none_or(|i| i.after != receipt.after)
            {
                return Err("abort source receipt differs from actual guard");
            }
        }
        let temporary = temporary_path(&source.guard);
        let temporary_sha384 = match std::fs::symlink_metadata(&temporary) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                live.absent(temporary.clone())?;
                None
            }
            Ok(_) => {
                let bytes = live.read(&temporary, crate::admission::MAX_BYTES)?;
                owned(live, &temporary)?;
                if current != source.before
                    || intent
                        .as_ref()
                        .is_none_or(|i| i.after.encode().ok().as_ref() != Some(&bytes))
                {
                    return Err("abort found an uncertain quiescence replacement");
                }
                Some(crate::identity::fingerprint(&bytes))
            }
            Err(_) => return Err("abort quiescence temporary unavailable"),
        };
        observations.push(SourceState {
            source,
            current,
            guard_sha384,
            intent_sha384: if intent.is_some() || kind == preparation::Primary::Historical {
                Some(fingerprint(live, &pending)?)
            } else {
                None
            },
            receipt_sha384: if receipt.is_some() {
                Some(fingerprint(live, &receipt_file)?)
            } else {
                None
            },
            temporary_sha384,
        });
    }
    Ok((observations, additions))
}
fn position(artifact: &Artifact, bytes: &[u8], context: &Context) -> Result<Position> {
    let component = Component::artifact(artifact);
    let (sequence, content_sha384) = match artifact {
        Artifact::Service { scope, .. } => {
            let db = memory_database(bytes.to_vec())?;
            let stamp = crate::state::verify(&db, &context.keys(scope)?.current)?.stamp();
            (stamp.sequence, stamp.digest)
        }
        Artifact::LocalAudit { .. } => {
            let value: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|_| "abort local state unavailable")?;
            let content = value.get("content").ok_or("abort local content missing")?;
            (
                content["revision"]
                    .as_u64()
                    .ok_or("abort local revision missing")?,
                witness::digest(content)?,
            )
        }
        Artifact::Receiver { .. } => {
            let db = memory_database(bytes.to_vec())?;
            let encoded: String = db
                .query_row(
                    "SELECT head FROM receiver_state WHERE singleton=1",
                    [],
                    |r| r.get(0),
                )
                .map_err(|_| "abort receiver head missing")?;
            let mut value: serde_json::Value =
                serde_json::from_str(&encoded).map_err(|_| "abort receiver head invalid")?;
            let sequence = value["counter"]
                .as_u64()
                .ok_or("abort receiver counter missing")?;
            value
                .as_object_mut()
                .ok_or("abort receiver head malformed")?
                .remove("proof");
            (sequence, witness::digest(&value)?)
        }
    };
    Ok(Position {
        component,
        sequence,
        content_sha384,
    })
}
fn data_path(artifact: &Artifact) -> PathBuf {
    match artifact {
        Artifact::Service { database, .. } | Artifact::Receiver { database, .. } => {
            database.clone()
        }
        Artifact::LocalAudit { descriptor, .. } => descriptor.directory.join("denials.json"),
    }
}
fn same_original_roots(original: &InstallationReport, current: &InstallationReport) -> Result<()> {
    let roots = |report: &InstallationReport| {
        report
            .derived_plan
            .artifacts
            .iter()
            .map(|a| {
                let placement = match a {
                    Artifact::Service { database, raft, .. } => vec![
                        database.clone(),
                        raft.as_ref()
                            .map(|r| r.config.directory.clone())
                            .unwrap_or_default(),
                    ],
                    Artifact::LocalAudit { descriptor, .. } => vec![descriptor.directory.clone()],
                    Artifact::Receiver { database, .. } => vec![database.clone()],
                };
                (Component::artifact(a), placement)
            })
            .collect::<BTreeMap<_, _>>()
    };
    if roots(original) != roots(current) {
        return Err("abort must retain every original component and placement");
    }
    Ok(())
}
fn monotonic(original: &Position, current: &Position) -> Result<()> {
    if original.component != current.component
        || current.sequence < original.sequence
        || (current.sequence == original.sequence
            && current.content_sha384 != original.content_sha384)
    {
        return Err("abort current signed state regressed or changed at the captured position");
    }
    Ok(())
}
fn current_sources<T>(
    original: &Installation,
    current: &Installation,
    base: &super::Permit,
    finish: impl FnOnce(&Evidence, &Context, &mut Sources) -> Result<T>,
) -> Result<T> {
    current_sources_preparing(original, current, base, None, finish)
}
fn current_sources_preparing<T>(
    original: &Installation,
    current: &Installation,
    base: &super::Permit,
    preparing: Option<&Permit>,
    finish: impl FnOnce(&Evidence, &Context, &mut Sources) -> Result<T>,
) -> Result<T> {
    current_sources_with_history(
        original,
        current,
        base,
        preparing.and_then(|p| p.draft.previous.as_deref()),
        preparing,
        finish,
    )
}
fn observed_file(file: &crate::integrity::inspection::Captured) -> FilePin {
    FilePin {
        path: file.evidence.path.clone(),
        bytes: file.evidence.bytes,
        sha384: file.evidence.sha384.clone(),
        device: file.metadata.dev(),
        inode: file.metadata.ino(),
        uid: file.metadata.uid(),
        permission_mask: file.permission_mask,
    }
}
fn retain_input_pins(
    expected_pins: &[FilePin],
    paths: &BTreeSet<PathBuf>,
    live: &mut Sources,
) -> Result<()> {
    for path in paths {
        let expected = expected_pins
            .iter()
            .find(|pin| &pin.path == path)
            .ok_or("retained admission has no approved custody pin")?;
        if !live.files.iter().any(|file| &file.evidence.path == path) {
            live.read_inner(path, expected.bytes, expected.permission_mask, false)?;
        }
        let actual = live
            .files
            .iter()
            .find(|file| &file.evidence.path == path)
            .ok_or("retained admission input was not inspected")?;
        if observed_file(actual) != *expected {
            return Err("retained admission changed after source capture");
        }
    }
    Ok(())
}
// Admission overlays change only the current guard's interpretation. They must
// not discard immutable proof inputs from the authenticated active predecessor.
fn retain_admission_evidence(
    base: &super::Permit,
    captured: &Sources,
    live: &mut Sources,
) -> Result<()> {
    for (guard, paths) in &captured.admission_evidence {
        if !base
            .draft
            .sources
            .iter()
            .any(|source| &source.guard == guard)
        {
            return Err("retained admission belongs to an undeclared source");
        }
        // Ownership anchors are independently inspected as component inputs.
        let retained = paths
            .iter()
            .filter(|path| !live.locks.iter().any(|lock| &lock.path == *path))
            .cloned()
            .collect::<BTreeSet<_>>();
        retain_input_pins(&base.draft.files, &retained, live)?;
        live.admission_evidence.insert(guard.clone(), retained);
    }
    Ok(())
}
fn current_sources_with_history<T>(
    original: &Installation,
    current: &Installation,
    base: &super::Permit,
    previous: Option<&Permit>,
    preparing: Option<&Permit>,
    finish: impl FnOnce(&Evidence, &Context, &mut Sources) -> Result<T>,
) -> Result<T> {
    prepared_graph(
        original,
        &base.draft.prepared,
        |baseline, authority, captured| {
            base.authorized(authority)?;
            let inspection = preparation::Inspection::new(previous, preparing, base, authority)?;
            let ownership = locks(baseline);
            let mut live = Sources::new(BTreeSet::new())?;
            let sidecar_bound = 6 + 2 * inspection.operations();
            live.file_limit = MAX_FILES + sidecar_bound * base.draft.sources.len() + 1;
            live.total_limit = MAX_TOTAL_BYTES
                + BOUND
                + sidecar_bound as u64 * base.draft.sources.len() as u64 * 131072;
            live.forbid(
                baseline
                    .private_references_not_read
                    .iter()
                    .map(|r| r.path.clone()),
            )?;
            live.lock(ownership.clone())?;
            sidecars(&mut live, baseline)?;
            if directories(&live)? != base.draft.directories {
                return Err("abort original directory custody changed");
            }
            let (states, additions) =
                guard_states(base, baseline, authority, captured, &mut live, &inspection)?;
            retain_admission_evidence(base, captured, &mut live)?;
            let admissions = AuthorizedAdmissions {
                guards: states
                    .iter()
                    .map(|s| (s.source.guard.clone(), s.guard_sha384.clone()))
                    .collect(),
                ownership,
                inspected: BTreeSet::new(),
                scopes: authority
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
            };
            live.abort_admissions = Some(admissions);
            current.inspect_sources_with(live, |mut report, state_context, live| {
                same_original_roots(baseline, &report)?;
                if !state_context.is_original_epoch_inventory() {
                    return Err("abort current inspection mode missing");
                }
                if state_context.scopes.len() != authority.scopes.len() {
                    return Err("abort machine scope set changed");
                }
                for (scope, keys) in &authority.scopes {
                    let actual = state_context.keys(scope)?;
                    if actual.current.trust_digest() != keys.current.trust_digest()
                        || actual.recipient_id != keys.recipient_id
                    {
                        return Err("abort must retain original machine trust and recipient");
                    }
                }
                let mut positions = Vec::new();
                for artifact in &report.derived_plan.artifacts {
                    let path = data_path(artifact);
                    let bytes = live.captured_bytes(&path, MAX_FILE_BYTES)?;
                    let observed = position(artifact, &bytes, state_context)?;
                    let predecessor = baseline
                        .derived_plan
                        .artifacts
                        .iter()
                        .find(|a| Component::artifact(a) == observed.component)
                        .ok_or("abort source predecessor missing")?;
                    let old = position(
                        predecessor,
                        &captured.captured_bytes(&data_path(predecessor), MAX_FILE_BYTES)?,
                        authority,
                    )?;
                    monotonic(&old, &observed)?;
                    positions.push(observed);
                }
                positions.sort_by_key(|p| p.component.clone());
                inspection.minimum_positions(&positions, &report.inspection.raft_observations)?;
                for observed in &report.inspection.raft_observations {
                    let old = baseline
                        .inspection
                        .raft_observations
                        .iter()
                        .find(|n| n.scope == observed.scope && n.node_id == observed.node_id)
                        .ok_or("abort Raft predecessor missing")?;
                    if observed.applied_index < old.applied_index
                        || observed.commit_index < old.commit_index
                        || observed.hard_term < old.hard_term
                        || (observed.applied_index == old.applied_index
                            && (observed.applied_term != old.applied_term
                                || observed.logical_digest != old.logical_digest))
                    {
                        return Err("abort current Raft state regressed below captured evidence");
                    }
                }
                let mut files = live
                    .files
                    .iter()
                    .filter(|f| !additions.contains(&f.evidence.path))
                    .map(observed_file)
                    .collect::<Vec<_>>();
                files.sort_by_key(|f| f.path.clone());
                let data_changed_since_capture = baseline.inspection.files.iter().any(|before| {
                    !states.iter().any(|s| s.source.guard == before.path)
                        && live
                            .files
                            .iter()
                            .find(|f| f.evidence.path == before.path)
                            .is_none_or(|f| f.evidence.sha384 != before.sha384)
                });
                // Exact authenticated additions stay in live descriptor custody,
                // but do not change the baseline that the machine rosters approved.
                report
                    .inspection
                    .files
                    .retain(|f| !additions.contains(&f.path));
                let retained_admissions = live
                    .admission_evidence
                    .iter()
                    .filter(|(_, paths)| !paths.is_empty())
                    .map(|(guard, paths)| {
                        let files = paths
                            .iter()
                            .map(|path| {
                                live.files
                                    .iter()
                                    .find(|file| &file.evidence.path == path)
                                    .map(observed_file)
                                    .ok_or("retained admission input missing")
                            })
                            .collect::<Result<Vec<_>>>()?;
                        Ok(RetainedAdmission {
                            guard: guard.clone(),
                            files,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                let evidence = Evidence {
                    inventory_sha384: witness::digest(&report)?,
                    current_declaration_sha384: witness::digest(current)?,
                    sources: states.clone(),
                    files,
                    retained_admissions,
                    directories: directories(live)?,
                    positions,
                    raft: report.inspection.raft_observations.clone(),
                    data_changed_since_capture,
                };
                encoding(&evidence)?;
                finish_live(live)?;
                let result = finish(&evidence, authority, live)?;
                finish_live(live)?;
                if directories(live)? != evidence.directories {
                    return Err("abort original directory custody changed before completion");
                }
                inspection.verify_names(&states)?;
                Ok(result)
            })
        },
    )
}
impl Draft {
    fn validate_retained_admissions(&self) -> Result<()> {
        let mut guards = BTreeSet::new();
        for retained in &self.evidence.retained_admissions {
            if !guards.insert(&retained.guard)
                || !self
                    .quiescence
                    .draft
                    .sources
                    .iter()
                    .any(|s| s.guard == retained.guard)
                || retained.files.is_empty()
                || retained.files.len() > self.quiescence.draft.files.len()
                || !retained.files.windows(2).all(|w| w[0].path < w[1].path)
            {
                return Err("retained admission roster is not exact and bounded");
            }
            for file in &retained.files {
                if file.path == retained.guard
                    || !self.evidence.files.contains(file)
                    || !self.quiescence.draft.files.contains(file)
                {
                    return Err("retained admission differs from approved immutable input");
                }
            }
        }
        Ok(())
    }
    fn validate_lineage(&self) -> Result<()> {
        let mut cursor = Some(self);
        let mut nonces = BTreeSet::new();
        while let Some(draft) = cursor {
            if nonces.len() >= preparation::MAX_GENERATIONS || !nonces.insert(draft.nonce.clone()) {
                return Err("abort renewal lineage is repeated or exceeds generation bounds");
            }
            moment(draft, draft.created_at)?;
            draft.validate_retained_admissions()?;
            if preparation::predecessor_completed(draft)? {
                return Err("completed abort predecessor must be delivered, not renewed");
            }
            cursor = draft.previous.as_deref().map(|p| &p.draft);
        }
        Ok(())
    }
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, BOUND)
    }
    pub fn fingerprint(&self) -> Result<String> {
        self.validate_lineage()?;
        witness::digest(self)
    }
    pub fn renew(
        original: &Installation,
        current: Installation,
        previous: Permit,
        previous_sha384: &str,
        seconds: u64,
    ) -> Result<Self> {
        if seconds == 0 || seconds > 900 {
            return Err("abort authorization duration must be 1..900 seconds");
        }
        if !staging::canonical_hash(previous_sha384) || previous.fingerprint()? != previous_sha384 {
            return Err("abort renewal predecessor differs from recorded fingerprint");
        }
        current_sources_with_history(
            original,
            &current,
            &previous.draft.quiescence,
            Some(&previous),
            None,
            |evidence, _, _| {
                let now = crate::identity::now();
                let draft = Self {
                    version: VERSION,
                    quiescence: previous.draft.quiescence.clone(),
                    current: current.clone(),
                    nonce: crate::crypto::random::<32>()?
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect(),
                    created_at: now,
                    expires_at: now.checked_add(seconds).ok_or("invalid abort expiry")?,
                    evidence: evidence.clone(),
                    previous: Some(Box::new(previous.clone())),
                };
                draft.validate_lineage()?;
                encoding(&draft)?;
                Ok(draft)
            },
        )
    }
    pub fn create(
        original: &Installation,
        current: Installation,
        quiescence: super::Permit,
        seconds: u64,
    ) -> Result<Self> {
        if seconds == 0 || seconds > 900 {
            return Err("abort authorization duration must be 1..900 seconds");
        }
        current_sources(original, &current, &quiescence, |evidence, _, _| {
            let now = crate::identity::now();
            let draft = Self {
                version: VERSION,
                quiescence: quiescence.clone(),
                current: current.clone(),
                nonce: crate::crypto::random::<32>()?
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
                created_at: now,
                expires_at: now.checked_add(seconds).ok_or("invalid abort expiry")?,
                evidence: evidence.clone(),
                previous: None,
            };
            moment(&draft, crate::identity::now())?;
            encoding(&draft)?;
            Ok(draft)
        })
    }
    fn with_current<T>(
        &self,
        original: &Installation,
        fresh: bool,
        finish: impl FnOnce(&Context, &mut Sources) -> Result<T>,
    ) -> Result<T> {
        self.validate_lineage()?;
        encoding(self)?;
        current_sources_with_history(
            original,
            &self.current,
            &self.quiescence,
            self.previous.as_deref(),
            None,
            |evidence, context, live| {
                if &self.evidence != evidence {
                    return Err("abort observed source state differs from approved draft");
                }
                if fresh {
                    moment(self, crate::identity::now())?;
                }
                let result = finish(context, live)?;
                if fresh {
                    moment(self, crate::identity::now())?;
                }
                Ok(result)
            },
        )
    }
}
fn approval_frame(
    draft: &Draft,
    scope: &str,
    epoch: u64,
    approval_role: ApprovalRole,
    at: u64,
) -> Result<Vec<u8>> {
    encoding(&(
        DOMAIN,
        VERSION,
        draft.fingerprint()?,
        scope,
        epoch,
        approval_role,
        at,
    ))
}
impl Approval {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, 32768)
    }
    pub fn issue(
        original: &Installation,
        draft: &Draft,
        signer: &Identity,
        approval_role: ApprovalRole,
    ) -> Result<Self> {
        draft.with_current(original, true, |context, _| {
            let keys = context.keys(signer.scope())?;
            let trust = if approval_role == ApprovalRole::PreviousApproval {
                &keys.current
            } else {
                &keys.successor
            };
            if signer.verifier().trust_digest() != trust.trust_digest()
                || signer.audit_recipient().id() != keys.recipient_id
            {
                return Err("abort signer differs from required machine role");
            }
            let epoch = draft
                .quiescence
                .draft
                .prepared
                .draft
                .permit
                .plan
                .capture
                .plan
                .witnesses
                .intent
                .authority(signer.scope())?
                .epoch();
            let at = crate::identity::now();
            let approval = Self {
                version: VERSION,
                draft_sha384: draft.fingerprint()?,
                scope: signer.scope().into(),
                epoch,
                role: approval_role,
                observed_at: at,
                proof: signer.sign(
                    Purpose::TrustTransition,
                    epoch,
                    &approval_frame(draft, signer.scope(), epoch, approval_role, at)?,
                )?,
            };
            approval.verify(draft, context)?;
            Ok(approval)
        })
    }
    fn verify(&self, draft: &Draft, context: &Context) -> Result<()> {
        moment(draft, self.observed_at)?;
        let epoch = draft
            .quiescence
            .draft
            .prepared
            .draft
            .permit
            .plan
            .capture
            .plan
            .witnesses
            .intent
            .authority(&self.scope)?
            .epoch();
        if self.version != VERSION
            || self.draft_sha384 != draft.fingerprint()?
            || self.epoch != epoch
        {
            return Err("abort approval differs from exact draft");
        }
        let keys = context.keys(&self.scope)?;
        let trust = if self.role == ApprovalRole::PreviousApproval {
            &keys.current
        } else {
            &keys.successor
        };
        let frame = approval_frame(draft, &self.scope, epoch, self.role, self.observed_at)?;
        trust.verify_current(Purpose::TrustTransition, epoch, &frame, &self.proof)?;
        if self.role == ApprovalRole::PreviousApproval {
            keys.successor
                .verify(Purpose::TrustTransition, epoch, &frame, &self.proof)?;
        }
        Ok(())
    }
}
impl Permit {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, BOUND)
    }
    pub fn fingerprint(&self) -> Result<String> {
        self.draft.validate_lineage()?;
        witness::digest(self)
    }
    fn authorized(&self, context: &Context) -> Result<()> {
        self.draft.validate_lineage()?;
        encoding(self)?;
        if self.version != VERSION || self.approvals.is_empty() || self.approvals.len() > 128 {
            return Err("invalid abort approval set bounds");
        }
        let mut seen = BTreeSet::new();
        let mut previous = None;
        for approval in &self.approvals {
            approval.verify(&self.draft, context)?;
            let key = (
                approval.scope.clone(),
                role(approval.role),
                approval.proof.node_id,
            );
            if previous.as_ref().is_some_and(|p| p >= &key) || !seen.insert(key.clone()) {
                return Err("abort approvals must be canonically ordered and unique");
            }
            previous = Some(key);
        }
        for scope in &self
            .draft
            .quiescence
            .draft
            .prepared
            .draft
            .permit
            .plan
            .capture
            .plan
            .scopes
        {
            let keys = context.keys(&scope.scope)?;
            for (role, trust) in [(0, &keys.current), (1, &keys.successor)] {
                for node in trust.node_ids() {
                    if !seen.contains(&(scope.scope.clone(), role, node)) {
                        return Err("abort requires every current and successor machine approval");
                    }
                }
            }
        }
        Ok(())
    }
    pub fn collect(
        original: &Installation,
        draft: Draft,
        mut approvals: Vec<Approval>,
    ) -> Result<Self> {
        approvals.sort_by_key(|a| (a.scope.clone(), role(a.role), a.proof.node_id));
        let permit = Self {
            version: VERSION,
            draft,
            approvals,
        };
        permit
            .draft
            .with_current(original, true, |context, _| permit.authorized(context))?;
        Ok(permit)
    }
    pub fn check(&self, original: &Installation, expected_sha384: &str) -> Result<Verification> {
        if !staging::canonical_hash(expected_sha384)
            || self.fingerprint() != Ok(expected_sha384.into())
        {
            return Err("abort permit differs from recorded fingerprint");
        }
        self.draft
            .with_current(original, true, |context, _| self.authorized(context))?;
        Ok(Verification {
            version: VERSION,
            result: "abort_authorized_not_restored",
            permit_sha384: self.fingerprint()?,
            original_sources: self.draft.evidence.sources.len(),
            data_changed_since_capture: self.draft.evidence.data_changed_since_capture,
            source_admission_restored: false,
            successor_activated: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn abort_position_validation_preserves_the_captured_minimum() {
        let before = Position {
            component: Component {
                kind: Kind::Service,
                scope: "abort-position".into(),
                node_id: 1,
            },
            sequence: 8,
            content_sha384: "a".repeat(96),
        };
        monotonic(&before, &before).unwrap();
        let mut current = before.clone();
        current.sequence = 9;
        current.content_sha384 = "b".repeat(96);
        monotonic(&before, &current).unwrap();
        current.sequence = 8;
        assert!(monotonic(&before, &current).is_err());
        current.content_sha384 = before.content_sha384.clone();
        current.sequence = 7;
        assert!(monotonic(&before, &current).is_err());
        current.sequence = 9;
        current.component.node_id = 2;
        assert!(monotonic(&before, &current).is_err());
    }
    #[test]
    fn abort_inspection_capability_requires_exact_rosters_files_and_complete_coverage() {
        let owner = Identity::test_cluster("abort-capability", &[1]).remove(0);
        let different = Identity::test_cluster("abort-capability", &[1]).remove(0);
        let guard = PathBuf::from("/disposable/guard.json");
        let lock = PathBuf::from("/disposable/node.lock");
        let bytes = b"disposable verified guard bytes";
        let mut capability = AuthorizedAdmissions {
            guards: BTreeMap::from([(guard.clone(), crate::identity::fingerprint(bytes))]),
            ownership: BTreeSet::from([lock.clone()]),
            inspected: BTreeSet::new(),
            scopes: BTreeMap::from([(
                owner.scope().into(),
                (
                    owner.verifier().trust_digest().into(),
                    owner.verifier().trust_digest().into(),
                    owner.audit_recipient().id().into(),
                ),
            )]),
        };
        capability
            .verify_scope(
                owner.verifier(),
                owner.verifier(),
                owner.audit_recipient().id(),
            )
            .unwrap();
        assert!(capability
            .verify_scope(
                owner.verifier(),
                different.verifier(),
                owner.audit_recipient().id()
            )
            .is_err());
        capability.verify_ownership_path(&lock).unwrap();
        assert!(capability
            .verify_ownership_path(Path::new("/unapproved/node.lock"))
            .is_err());
        assert!(capability.verify_complete().is_err());
        assert!(capability.verify_guard(&guard, b"different bytes").is_err());
        capability.verify_guard(&guard, bytes).unwrap();
        capability.verify_complete().unwrap();
        assert!(capability.verify_guard(&guard, bytes).is_err());
    }
    #[test]
    fn retained_input_pins_refuse_mutation_replacement_and_undeclared_reads() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("proof.json");
        let approved = b"approved proof";
        std::fs::write(&path, approved).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut original = Sources::new(BTreeSet::new()).unwrap();
        original.read(&path, 1024).unwrap();
        let expected = vec![observed_file(&original.files[0])];
        let paths = BTreeSet::from([path.clone()]);
        let mut good = Sources::new(BTreeSet::new()).unwrap();
        retain_input_pins(&expected, &paths, &mut good).unwrap();
        good.finish().unwrap();
        std::fs::write(&path, b"tampered proof").unwrap();
        let mut changed = Sources::new(BTreeSet::new()).unwrap();
        assert!(retain_input_pins(&expected, &paths, &mut changed).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"tampered proof");
        let replacement = root.path().join("replacement");
        std::fs::write(&replacement, approved).unwrap();
        std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        let mut replaced = Sources::new(BTreeSet::new()).unwrap();
        assert!(retain_input_pins(&expected, &paths, &mut replaced).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), approved);
        let other = root.path().join("not-approved");
        std::fs::write(&other, b"do not read").unwrap();
        let mut refused = Sources::new(BTreeSet::new()).unwrap();
        assert!(retain_input_pins(&expected, &BTreeSet::from([other]), &mut refused).is_err());
        assert!(refused.files.is_empty());
    }
}
