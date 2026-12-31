//! Fresh, exact-roster authorization for stopped-source quiescence. This path
//! admits only explicit guard deltas; ordinary inspection remains unchanged.
use super::*;
use crate::admission::{Guard, Phase};
pub mod abort;
pub mod retirement;

const VERSION: u32 = 1;
const LIMIT: u64 = 64 * 1024 * 1024;
const APPROVAL_DOMAIN: &str = "keyloom:source-quiescence-approval:v1";
const RECEIPT_DOMAIN: &str = "keyloom:source-quiescence-receipt:v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePin {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha384: String,
    pub device: u64,
    pub inode: u64,
    pub uid: u32,
    pub permission_mask: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub component: Component,
    pub guard: PathBuf,
    pub before: Guard,
    pub before_sha384: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub version: u32,
    pub prepared: Prepared,
    pub nonce: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub sources: Vec<Source>,
    pub files: Vec<FilePin>,
    pub directories: Vec<staging::Parent>,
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
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    version: u32,
    permit_sha384: String,
    component: Component,
    before_sha384: String,
    after: Guard,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub version: u32,
    pub permit_sha384: String,
    pub component: Component,
    pub before_sha384: String,
    pub after: Guard,
    pub proof: Proof,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub version: u32,
    pub permit: Permit,
    pub receipts: Vec<Receipt>,
}
#[derive(Serialize)]
pub struct Observation {
    pub component: Component,
    pub phase: &'static str,
    pub guard_sha384: String,
    pub receipt_present: bool,
}
#[derive(Serialize)]
pub struct Status {
    pub version: u32,
    pub permit_sha384: String,
    pub observations: Vec<Observation>,
    pub complete_quiescence: bool,
    pub retired: bool,
    pub activated: bool,
}
struct Observed {
    current: Guard,
    intent: Option<Intent>,
    receipt: Option<Receipt>,
}
fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "quiescence encoding failed")?;
    if bytes.len() as u64 > LIMIT {
        return Err("quiescence artifact exceeds byte bounds");
    }
    Ok(bytes)
}
fn receipt_path(guard: &Path) -> PathBuf {
    guard.with_extension("quiescence-receipt.json")
}
fn temporary_path(guard: &Path) -> PathBuf {
    guard.with_extension("quiescence-new")
}
fn time(draft: &Draft, at: u64) -> Result<()> {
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
        return Err("quiescence authorization time or nonce is invalid");
    }
    Ok(())
}
fn locks(report: &InstallationReport) -> BTreeSet<PathBuf> {
    let mut result = BTreeSet::new();
    for artifact in &report.derived_plan.artifacts {
        match artifact {
            Artifact::Service { database, raft, .. } => {
                result.insert(database.with_extension("sqlite.lock"));
                if let Some(raft) = raft {
                    result.insert(raft.config.directory.join("node.lock"));
                }
            }
            Artifact::LocalAudit { descriptor, .. } => {
                result.insert(descriptor.directory.join("denials.lock"));
            }
            Artifact::Receiver { database, .. } => {
                result.insert(database.with_extension("audit.lock"));
            }
        }
    }
    result
}
fn source_specs(report: &InstallationReport, captured: &mut Sources) -> Result<Vec<Source>> {
    let mut result = Vec::new();
    for artifact in &report.derived_plan.artifacts {
        let guard = match artifact {
            Artifact::Service { database, .. } | Artifact::Receiver { database, .. } => {
                crate::admission::path(database)
            }
            Artifact::LocalAudit { descriptor, .. } => {
                descriptor.directory.join("denials.admission.json")
            }
        };
        let before_bytes = captured.captured_bytes(&guard, crate::admission::MAX_BYTES)?;
        let before = Guard::parse(&before_bytes)?;
        before.require_active_predecessor()?;
        result.push(Source {
            component: Component::artifact(artifact),
            guard,
            before,
            before_sha384: crate::identity::fingerprint(&before_bytes),
        });
    }
    result.sort_by_key(|s| s.component.clone());
    if result.is_empty()
        || result.len() > 32
        || result.windows(2).any(|s| s[0].component == s[1].component)
    {
        return Err("invalid source component coverage");
    }
    Ok(result)
}
fn directories(custody: &Sources) -> Result<Vec<staging::Parent>> {
    custody
        .locks
        .iter()
        .map(|l| l.path.parent().ok_or("invalid source ownership parent"))
        .collect::<Result<BTreeSet<_>>>()?
        .into_iter()
        .map(|path| staging::parent(path).map(|(_, p)| p))
        .collect()
}
pub(super) fn prepared_graph<T>(
    installation: &Installation,
    prepared: &Prepared,
    finish: impl FnOnce(&InstallationReport, &Context, &mut Sources) -> Result<T>,
) -> Result<T> {
    prepared_graph_with_outputs(installation, prepared, |report, context, captured, _| {
        finish(report, context, captured)
    })
}
pub(super) fn prepared_graph_with_outputs<T>(
    installation: &Installation,
    prepared: &Prepared,
    finish: impl FnOnce(&InstallationReport, &Context, &mut Sources, &mut Sources) -> Result<T>,
) -> Result<T> {
    let capture = &prepared.draft.permit.plan.capture;
    staging::inspect_with(
        installation,
        &capture.plan.root,
        &capture.fingerprint()?,
        |actual, report, context, captured| {
            if actual.fingerprint()? != capture.fingerprint()? {
                return Err("quiescence predecessor capture changed");
            }
            prepared.authorized(context)?;
            graph_with_outputs(
                &prepared.draft.permit,
                &report,
                context,
                captured,
                |evidence, captured, outputs| {
                    if evidence != prepared.draft.evidence {
                        return Err("quiescence prepared output graph changed");
                    }
                    finish(&report, context, captured, outputs)
                },
            )
        },
    )
}
fn sidecars(custody: &mut Sources, report: &InstallationReport) -> Result<()> {
    for artifact in &report.derived_plan.artifacts {
        let mut databases = Vec::new();
        match artifact {
            Artifact::Service { database, raft, .. } => {
                databases.push(database.clone());
                if let Some(raft) = raft {
                    databases.push(raft.config.directory.join("raft.sqlite"));
                    custody.absent(raft.config.directory.join("raft.sqlite.incoming"))?;
                }
            }
            Artifact::Receiver { database, .. } => databases.push(database.clone()),
            Artifact::LocalAudit { descriptor, .. } => {
                custody.absent(descriptor.directory.join("denials.pending"))?;
            }
        }
        for database in databases {
            for suffix in ["-wal", "-shm", "-journal"] {
                custody.absent(PathBuf::from(format!("{}{suffix}", database.display())))?;
            }
        }
    }
    Ok(())
}
fn optional<T: serde::de::DeserializeOwned>(
    custody: &mut Sources,
    path: &Path,
    limit: u64,
) -> Result<Option<T>> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            custody.absent(path.into())?;
            Ok(None)
        }
        Ok(_) => {
            let bytes = custody.read(path, limit)?;
            owned(custody, path)?;
            serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| "invalid source transition sidecar")
        }
        Err(_) => Err("source transition sidecar unavailable"),
    }
}
fn owned(custody: &Sources, path: &Path) -> Result<()> {
    if custody
        .files
        .iter()
        .find(|f| f.evidence.path == path)
        .is_none_or(|f| f.metadata.uid() != rustix::process::geteuid().as_raw())
    {
        return Err("quiescence evidence must be owned by the local operator");
    }
    Ok(())
}
fn finish_live(custody: &mut Sources) -> Result<()> {
    custody.finish()?;
    for input in &custody.files {
        if input
            .file
            .metadata()
            .map_err(|_| "source file ownership unavailable")?
            .uid()
            != input.metadata.uid()
        {
            return Err("source file ownership changed during quiescence");
        }
    }
    for lock in &custody.locks {
        if lock
            .file
            .metadata()
            .map_err(|_| "source lock ownership unavailable")?
            .uid()
            != lock.metadata.uid()
        {
            return Err("source ownership lock owner changed during quiescence");
        }
    }
    Ok(())
}
fn quiesced_content(source: &Source, operation: &str) -> Result<crate::admission::Content> {
    let mut content = source.before.content.clone();
    content.phase = Phase::Quiesced;
    content.revision = content
        .revision
        .checked_add(1)
        .ok_or("admission revision exhausted")?;
    content.predecessor_sha384 = Some(source.before_sha384.clone());
    content.operation_sha384 = Some(operation.into());
    Ok(content)
}
fn verify_after(source: &Source, operation: &str, after: &Guard, context: &Context) -> Result<()> {
    if after.content != quiesced_content(source, operation)? {
        return Err("source guard changed outside the authorized quiescence delta");
    }
    let keys = context.keys(&source.component.scope)?;
    after.verify(&keys.current, true)?;
    after.verify(&keys.successor, false)
}
impl Intent {
    fn verify(&self, source: &Source, operation: &str, context: &Context) -> Result<()> {
        if self.version != VERSION
            || self.permit_sha384 != operation
            || self.component != source.component
            || self.before_sha384 != source.before_sha384
        {
            return Err("source intent differs from authorized quiescence");
        }
        verify_after(source, operation, &self.after, context)
    }
}
impl Receipt {
    fn frame(&self) -> Result<Vec<u8>> {
        encode(&(
            RECEIPT_DOMAIN,
            VERSION,
            &self.permit_sha384,
            &self.component,
            &self.before_sha384,
            witness::digest(&self.after)?,
        ))
    }
    fn verify(&self, source: &Source, operation: &str, context: &Context) -> Result<()> {
        if self.version != VERSION
            || self.permit_sha384 != operation
            || self.component != source.component
            || self.before_sha384 != source.before_sha384
            || self.proof.node_id != source.component.node_id
        {
            return Err("source receipt differs from authorized quiescence");
        }
        verify_after(source, operation, &self.after, context)?;
        let keys = context.keys(&source.component.scope)?;
        keys.current.verify_current(
            Purpose::TrustTransition,
            source.before.content.authority_epoch,
            &self.frame()?,
            &self.proof,
        )?;
        keys.successor.verify(
            Purpose::TrustTransition,
            source.before.content.authority_epoch,
            &self.frame()?,
            &self.proof,
        )
    }
}
fn inspect_live<T>(
    report: &InstallationReport,
    context: &Context,
    captured: &mut Sources,
    draft: Option<&Draft>,
    permit: Option<&Permit>,
    finish: impl FnOnce(
        &mut Sources,
        Vec<Source>,
        Vec<FilePin>,
        Vec<staging::Parent>,
        Vec<Observed>,
    ) -> Result<T>,
) -> Result<T> {
    let sources = source_specs(report, captured)?;
    let mut live = Sources::new(BTreeSet::new())?;
    // Baseline inputs were independently bounded by captured inspection. Reserve
    // additional, bounded custody for only these sources' intent/receipt/temp
    // files and one certificate, so a valid graph cannot run out of bookkeeping
    // slots only after a durable guard change. This does not admit more baseline
    // inputs or bypass their original count/byte limits.
    live.file_limit = MAX_FILES + 3 * sources.len() + 1;
    live.total_limit = MAX_TOTAL_BYTES + LIMIT + 3 * sources.len() as u64 * 131072;
    live.forbid(
        report
            .private_references_not_read
            .iter()
            .map(|p| p.path.clone()),
    )?;
    live.lock(locks(report))?;
    sidecars(&mut live, report)?;
    let dirs = directories(&live)?;
    if let Some(draft) = draft {
        if draft.sources != sources
            || draft.directories != dirs
            || draft.files.len() != captured.files.len()
        {
            return Err("source graph or directory custody differs from quiescence draft");
        }
    }
    let operation = permit.map(Permit::fingerprint).transpose()?;
    let mut baseline = captured.files.iter().collect::<Vec<_>>();
    baseline.sort_by_key(|f| &f.evidence.path);
    let mut files = Vec::new();
    for (index, original) in baseline.into_iter().enumerate() {
        let bytes = live.read_inner(
            &original.evidence.path,
            MAX_FILE_BYTES,
            original.permission_mask,
            false,
        )?;
        let observed = live.files.last().ok_or("source file custody unavailable")?;
        let spec = sources.iter().find(|s| s.guard == original.evidence.path);
        if spec.is_some() {
            owned(&live, &original.evidence.path)?;
        }
        let original_pin = FilePin {
            path: original.evidence.path.clone(),
            bytes: original.evidence.bytes,
            sha384: original.evidence.sha384.clone(),
            device: observed.metadata.dev(),
            inode: observed.metadata.ino(),
            uid: observed.metadata.uid(),
            permission_mask: original.permission_mask,
        };
        let expected = draft.map(|d| &d.files[index]);
        if let Some(expected) = expected {
            if expected.path != original_pin.path
                || expected.bytes != original_pin.bytes
                || expected.sha384 != original_pin.sha384
                || expected.permission_mask != original_pin.permission_mask
                || expected.uid != original_pin.uid
            {
                return Err("quiescence source file pin differs from captured baseline");
            }
        }
        let unchanged = bytes.len() as u64 == original.evidence.bytes
            && crate::identity::fingerprint(&bytes) == original.evidence.sha384;
        if unchanged {
            if expected
                .is_some_and(|p| p.device != original_pin.device || p.inode != original_pin.inode)
            {
                return Err("source file was replaced after quiescence planning");
            }
        } else if let (Some(source), Some(operation)) = (spec, operation.as_deref()) {
            let after = Guard::parse(&bytes)?;
            verify_after(source, operation, &after, context)?;
            if after.encode()? != bytes {
                return Err("quiesced guard bytes differ from the canonical transition");
            }
        } else {
            return Err("source data differs from prepared capture");
        }
        files.push(expected.cloned().unwrap_or(original_pin));
    }
    let mut observations = Vec::new();
    for source in &sources {
        // A quiescence authorization cannot cross a later lifecycle boundary.
        // In particular, an abort-ready source must never be reused as input
        // to a stale quiescence certificate or a later retirement decision.
        for suffix in [
            "abort.pending",
            "abort-ready.json",
            "retirement.pending",
            "retirement-receipt.json",
        ] {
            live.absent(source.guard.with_extension(suffix))?;
        }
        let current =
            Guard::parse(&live.captured_bytes(&source.guard, crate::admission::MAX_BYTES)?)?;
        let intent: Option<Intent> = optional(
            &mut live,
            &crate::admission::intent_path(&source.guard),
            131072,
        )?;
        let receipt: Option<Receipt> = optional(&mut live, &receipt_path(&source.guard), 131072)?;
        if let Some(intent) = &intent {
            let operation = operation
                .as_deref()
                .ok_or("source already has a quiescence intent")?;
            intent.verify(source, operation, context)?;
            if current != source.before && current != intent.after {
                return Err("source guard differs from its durable intent");
            }
        } else if current != source.before {
            return Err("transitioned source is missing its intent");
        }
        if let Some(receipt) = &receipt {
            receipt.verify(
                source,
                operation.as_deref().ok_or("unexpected source receipt")?,
                context,
            )?;
            if current != receipt.after || intent.as_ref().is_none_or(|i| i.after != receipt.after)
            {
                return Err("source receipt does not describe actual guard");
            }
        }
        match std::fs::symlink_metadata(temporary_path(&source.guard)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                live.absent(temporary_path(&source.guard))?
            }
            Ok(_) => {
                let bytes =
                    live.read(&temporary_path(&source.guard), crate::admission::MAX_BYTES)?;
                owned(&live, &temporary_path(&source.guard))?;
                if current != source.before
                    || intent
                        .as_ref()
                        .is_none_or(|i| i.after.encode().ok().as_ref() != Some(&bytes))
                {
                    return Err("uncertain or conflicting quiescence temporary file");
                }
            }
            Err(_) => return Err("quiescence temporary path unavailable"),
        }
        observations.push(Observed {
            current,
            intent,
            receipt,
        });
    }
    finish_live(&mut live)?;
    let result = finish(&mut live, sources, files, dirs.clone(), observations)?;
    finish_live(&mut live)?;
    if directories(&live)? != dirs {
        return Err("source directory custody changed");
    }
    Ok(result)
}
impl Draft {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    pub fn create(installation: &Installation, prepared: Prepared, seconds: u64) -> Result<Self> {
        if seconds == 0 || seconds > 900 {
            return Err("quiescence duration must be 1..900 seconds");
        }
        prepared_graph(installation, &prepared, |report, context, captured| {
            abort::preparation::decision::local_return::history_budget(captured)?;
            inspect_live(
                report,
                context,
                captured,
                None,
                None,
                |_, sources, files, directories, _| {
                    let now = crate::identity::now();
                    let draft = Self {
                        version: VERSION,
                        prepared: prepared.clone(),
                        nonce: crate::crypto::random::<32>()?
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect(),
                        created_at: now,
                        expires_at: now
                            .checked_add(seconds)
                            .ok_or("invalid quiescence expiry")?,
                        sources,
                        files,
                        directories,
                    };
                    time(&draft, now)?;
                    encode(&draft)?;
                    Ok(draft)
                },
            )
        })
    }
}
fn approval_frame(
    draft: &Draft,
    scope: &str,
    epoch: u64,
    approval_role: ApprovalRole,
    at: u64,
) -> Result<Vec<u8>> {
    encode(&(
        APPROVAL_DOMAIN,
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
        installation: &Installation,
        draft: &Draft,
        signer: &Identity,
        approval_role: ApprovalRole,
    ) -> Result<Self> {
        prepared_graph(
            installation,
            &draft.prepared,
            |report, context, captured| {
                inspect_live(
                    report,
                    context,
                    captured,
                    Some(draft),
                    None,
                    |_, _, _, _, _| {
                        let keys = context.keys(signer.scope())?;
                        let trust = if approval_role == ApprovalRole::PreviousApproval {
                            &keys.current
                        } else {
                            &keys.successor
                        };
                        if signer.verifier().trust_digest() != trust.trust_digest()
                            || signer.audit_recipient().id() != keys.recipient_id
                        {
                            return Err("quiescence signer differs from approved role");
                        }
                        let epoch = draft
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
                        time(draft, at)?;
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
                    },
                )
            },
        )
    }
    fn verify(&self, draft: &Draft, context: &Context) -> Result<()> {
        time(draft, self.observed_at)?;
        let epoch = draft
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
            return Err("quiescence approval differs from exact draft");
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
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn authorized(&self, context: &Context) -> Result<()> {
        encode(self)?;
        if self.version != VERSION || self.approvals.is_empty() || self.approvals.len() > 128 {
            return Err("invalid quiescence approval bounds");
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
                return Err("quiescence approvals must be unique and canonically ordered");
            }
            previous = Some(key);
        }
        for scope in &self.draft.prepared.draft.permit.plan.capture.plan.scopes {
            let keys = context.keys(&scope.scope)?;
            for (role, trust) in [(0, &keys.current), (1, &keys.successor)] {
                for node in trust.node_ids() {
                    if !seen.contains(&(scope.scope.clone(), role, node)) {
                        return Err(
                            "quiescence requires the complete current and successor rosters",
                        );
                    }
                }
            }
        }
        Ok(())
    }
    pub fn collect(
        installation: &Installation,
        draft: Draft,
        mut approvals: Vec<Approval>,
    ) -> Result<Self> {
        approvals.sort_by_key(|a| (a.scope.clone(), role(a.role), a.proof.node_id));
        let permit = Self {
            version: VERSION,
            draft,
            approvals,
        };
        permit.with_live(installation, true, |_, _, _, _| Ok(()))?;
        Ok(permit)
    }
    fn with_live<T>(
        &self,
        installation: &Installation,
        fresh: bool,
        finish: impl FnOnce(&Context, &mut Sources, Vec<Source>, Vec<Observed>) -> Result<T>,
    ) -> Result<T> {
        prepared_graph(
            installation,
            &self.draft.prepared,
            |report, context, captured| {
                self.authorized(context)?;
                if fresh {
                    time(&self.draft, crate::identity::now())?;
                }
                inspect_live(
                    report,
                    context,
                    captured,
                    Some(&self.draft),
                    Some(self),
                    |live, sources, _, _, observed| {
                        let result = finish(context, live, sources, observed)?;
                        if fresh {
                            time(&self.draft, crate::identity::now())?;
                        }
                        Ok(result)
                    },
                )
            },
        )
    }
    pub fn status(&self, installation: &Installation) -> Result<Status> {
        self.with_live(installation, false, |_, _, sources, observations| {
            status_for(self, &sources, &observations)
        })
    }
}
fn status_for(permit: &Permit, sources: &[Source], observations: &[Observed]) -> Result<Status> {
    Ok(Status {
        version: VERSION,
        permit_sha384: permit.fingerprint()?,
        complete_quiescence: observations
            .iter()
            .all(|o| o.current.content.phase == Phase::Quiesced && o.receipt.is_some()),
        observations: sources
            .iter()
            .zip(observations)
            .map(|(s, o)| {
                Ok(Observation {
                    component: s.component.clone(),
                    guard_sha384: if o.current == s.before {
                        s.before_sha384.clone()
                    } else {
                        witness::digest(&o.current)?
                    },
                    phase: if o.current.content.phase == Phase::Quiesced {
                        "quiesced"
                    } else if o.intent.is_some() {
                        "active-with-intent"
                    } else {
                        "active"
                    },
                    receipt_present: o.receipt.is_some(),
                })
            })
            .collect::<Result<Vec<_>>>()?,
        retired: false,
        activated: false,
    })
}
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptionPoint {
    Intent,
    Temporary,
    Guard,
    Receipt,
}
fn interrupt(at: InterruptionPoint, wanted: Option<InterruptionPoint>) -> Result<()> {
    if wanted == Some(at) {
        Err("injected quiescence interruption; preserve evidence")
    } else {
        Ok(())
    }
}

fn sync_parent(path: &Path) -> Result<()> {
    File::open(path.parent().ok_or("invalid quiescence file parent")?)
        .and_then(|f| f.sync_all())
        .map_err(|_| "quiescence directory sync uncertain; preserve evidence")
}
struct Directory {
    file: File,
    binding: staging::Parent,
}
impl Directory {
    fn open(path: &Path) -> Result<Self> {
        let (file, binding) = staging::parent(path)?;
        Ok(Self { file, binding })
    }
    fn check(&self) -> Result<()> {
        let current = self
            .file
            .metadata()
            .map_err(|_| "quiescence directory custody unavailable")?;
        if current.dev() != self.binding.device
            || current.ino() != self.binding.inode
            || current.uid() != self.binding.uid
            || staging::parent(&self.binding.path)?.1 != self.binding
        {
            return Err("quiescence directory custody changed");
        }
        Ok(())
    }
    fn write(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        self.check()?;
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("invalid quiescence filename")?;
        staging::write_new(&self.file, name, bytes)?;
        self.file
            .sync_all()
            .map_err(|_| "quiescence directory sync uncertain; preserve evidence")?;
        self.check()
    }
    fn replace(&self, from: &Path, to: &Path) -> Result<()> {
        self.check()?;
        rustix::fs::renameat(
            &self.file,
            from.file_name()
                .ok_or("invalid quiescence temporary name")?,
            &self.file,
            to.file_name().ok_or("invalid quiescence guard name")?,
        )
        .map_err(|_| "quiescence guard replacement uncertain; preserve evidence")?;
        self.file
            .sync_all()
            .map_err(|_| "quiescence guard directory sync uncertain")?;
        self.check()
    }
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    Directory::open(path.parent().ok_or("invalid quiescence file parent")?)?.write(path, bytes)
}
fn added(live: &mut Sources, path: &Path, expected: &[u8]) -> Result<()> {
    live.absent.remove(path);
    let bytes = live.read(path, expected.len() as u64)?;
    if bytes != expected {
        return Err("published quiescence file differs from authorized bytes");
    }
    Ok(())
}
fn refreshed_guard(live: &mut Sources, source: &Source, after: &[u8]) -> Result<()> {
    let index = live
        .files
        .iter()
        .position(|f| f.evidence.path == source.guard)
        .ok_or("source guard custody missing at replacement")?;
    let old = &live.files[index];
    if old.evidence.sha384 != source.before_sha384 {
        return Err("source guard replacement predecessor mismatch");
    }
    live.total = live
        .total
        .checked_sub(old.evidence.bytes)
        .ok_or("invalid source byte accounting")?;
    live.files.remove(index);
    let bytes = live.read(&source.guard, crate::admission::MAX_BYTES)?;
    if bytes != after {
        return Err("source guard replacement differs from authorized bytes");
    }
    Ok(())
}
impl Permit {
    /// Quiesce exactly one local source, with all source and successor roots held.
    /// A partial graph stays non-retired; already quiesced sources remain blocked.
    pub fn apply(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
    ) -> Result<Receipt> {
        self.apply_inner(installation, component, signer, None)
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    pub fn apply_with_interruption(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
        point: InterruptionPoint,
    ) -> Result<Receipt> {
        self.apply_inner(installation, component, signer, Some(point))
    }
    fn apply_inner(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
        failure: Option<InterruptionPoint>,
    ) -> Result<Receipt> {
        self.with_live(
            installation,
            false,
            |context, live, sources, mut observations| {
                let index = sources
                    .iter()
                    .position(|s| &s.component == component)
                    .ok_or("source component is absent from approved quiescence")?;
                let source = &sources[index];
                let directory =
                    Directory::open(source.guard.parent().ok_or("invalid source guard parent")?)?;
                if !self.draft.directories.contains(&directory.binding) {
                    return Err("source guard directory is not in the approved ownership graph");
                }
                let observed = &mut observations[index];
                let keys = context.keys(&component.scope)?;
                if signer.scope() != component.scope
                    || signer.node_id() != component.node_id
                    || signer.verifier().trust_digest() != keys.current.trust_digest()
                    || signer.audit_recipient().id() != keys.recipient_id
                {
                    return Err("quiescence requires this source's current machine signer");
                }
                if let Some(receipt) = &observed.receipt {
                    // Completed retries verify actual state and re-sync existing evidence;
                    // they do not renew authority or mint another randomized receipt.
                    for path in [
                        &source.guard,
                        &crate::admission::intent_path(&source.guard),
                        &receipt_path(&source.guard),
                    ] {
                        File::open(path)
                            .and_then(|f| f.sync_all())
                            .map_err(|_| "completed quiescence synchronization uncertain")?;
                    }
                    sync_parent(&source.guard)?;
                    return Ok(receipt.clone());
                }
                time(&self.draft, crate::identity::now())?;
                let operation = self.fingerprint()?;
                if observed.intent.is_none() {
                    let after = Guard::sign(quiesced_content(source, &operation)?, signer)?;
                    verify_after(source, &operation, &after, context)?;
                    let intent = Intent {
                        version: VERSION,
                        permit_sha384: operation.clone(),
                        component: component.clone(),
                        before_sha384: source.before_sha384.clone(),
                        after,
                    };
                    let bytes = encode(&intent)?;
                    let path = crate::admission::intent_path(&source.guard);
                    finish_live(live)?;
                    time(&self.draft, crate::identity::now())?;
                    directory.write(&path, &bytes)?;
                    added(live, &path, &bytes)?;
                    observed.intent = Some(intent);
                    interrupt(InterruptionPoint::Intent, failure)?;
                }
                let intent = observed
                    .intent
                    .as_ref()
                    .ok_or("quiescence intent missing")?;
                let after = intent.after.encode()?;
                if observed.current == source.before {
                    let temporary = temporary_path(&source.guard);
                    if !live.files.iter().any(|f| f.evidence.path == temporary) {
                        time(&self.draft, crate::identity::now())?;
                        directory.write(&temporary, &after)?;
                        added(live, &temporary, &after)?;
                    }
                    interrupt(InterruptionPoint::Temporary, failure)?;
                    finish_live(live)?;
                    time(&self.draft, crate::identity::now())?;
                    directory.replace(&temporary, &source.guard)?;
                    // A single explicitly authorized rename invalidates two captured
                    // descriptors. Rebind only those exact paths/bytes, never arbitrary
                    // changed data or ownership anchors.
                    let temporary_index = live
                        .files
                        .iter()
                        .position(|f| f.evidence.path == temporary)
                        .ok_or("quiescence temporary custody missing")?;
                    if live.files[temporary_index].evidence.sha384
                        != crate::identity::fingerprint(&after)
                    {
                        return Err("quiescence temporary predecessor changed");
                    }
                    live.total = live
                        .total
                        .checked_sub(live.files[temporary_index].evidence.bytes)
                        .ok_or("invalid quiescence temporary byte accounting")?;
                    live.files.remove(temporary_index);
                    live.absent(temporary)?;
                    refreshed_guard(live, source, &after)?;
                }
                finish_live(live)?;
                interrupt(InterruptionPoint::Guard, failure)?;
                let mut receipt = Receipt {
                    version: VERSION,
                    permit_sha384: operation.clone(),
                    component: component.clone(),
                    before_sha384: source.before_sha384.clone(),
                    after: intent.after.clone(),
                    proof: intent.after.proof.clone(),
                };
                receipt.proof = signer.sign(
                    Purpose::TrustTransition,
                    source.before.content.authority_epoch,
                    &receipt.frame()?,
                )?;
                receipt.verify(source, &operation, context)?;
                time(&self.draft, crate::identity::now())?;
                let path = receipt_path(&source.guard);
                let bytes = encode(&receipt)?;
                directory.write(&path, &bytes)?;
                added(live, &path, &bytes)?;
                finish_live(live)?;
                interrupt(InterruptionPoint::Receipt, failure)?;
                time(&self.draft, crate::identity::now())?;
                Ok(receipt)
            },
        )
    }
}
impl Certificate {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn observed(
        permit: &Permit,
        sources: &[Source],
        observations: &[Observed],
        context: &Context,
    ) -> Result<Self> {
        let operation = permit.fingerprint()?;
        let mut receipts = Vec::new();
        for (source, observed) in sources.iter().zip(observations) {
            let receipt = observed
                .receipt
                .as_ref()
                .ok_or("complete quiescence requires every durable source receipt")?;
            receipt.verify(source, &operation, context)?;
            if observed.current != receipt.after
                || observed.current.content.phase != Phase::Quiesced
            {
                return Err("complete quiescence requires every actual source guard");
            }
            receipts.push(receipt.clone());
        }
        if receipts.len() != permit.draft.sources.len() {
            return Err("incomplete quiescence source set");
        }
        let certificate = Self {
            version: VERSION,
            permit: permit.clone(),
            receipts,
        };
        encode(&certificate)?;
        Ok(certificate)
    }
    pub fn finish(installation: &Installation, permit: Permit, path: &Path) -> Result<Self> {
        let (_, parent) = staging::parent(
            path.parent()
                .ok_or("invalid quiescence certificate parent")?,
        )?;
        let path = parent.path.join(
            path.file_name()
                .ok_or("invalid quiescence certificate filename")?,
        );
        permit.with_live(
            installation,
            false,
            |context, live, sources, observations| {
                // Publication belongs outside every source, capture and output root.
                if permit.draft.files.iter().any(|f| f.path == path)
                    || permit
                        .draft
                        .directories
                        .iter()
                        .any(|d| path.starts_with(&d.path))
                    || path.starts_with(&permit.draft.prepared.draft.permit.plan.capture.plan.root)
                    || permit
                        .draft
                        .prepared
                        .draft
                        .evidence
                        .components
                        .iter()
                        .any(|c| path.starts_with(&c.directory.path))
                {
                    return Err(
                        "quiescence certificate must be outside source and successor roots",
                    );
                }
                let certificate = Self::observed(&permit, &sources, &observations, context)?;
                match std::fs::symlink_metadata(&path) {
                    Ok(_) => {
                        let bytes = live.read(&path, LIMIT)?;
                        owned(live, &path)?;
                        let existing: Self = serde_json::from_slice(&bytes)
                            .map_err(|_| "existing quiescence certificate is invalid")?;
                        if existing.fingerprint()? != certificate.fingerprint()? {
                            return Err(
                                "existing quiescence certificate conflicts with actual operation",
                            );
                        }
                        File::open(&path).and_then(|f| f.sync_all()).map_err(|_| {
                            "existing quiescence certificate synchronization uncertain"
                        })?;
                        sync_parent(&path)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        time(&permit.draft, crate::identity::now())?;
                        finish_live(live)?;
                        let bytes = encode(&certificate)?;
                        time(&permit.draft, crate::identity::now())?;
                        write_new(&path, &bytes)?;
                        added(live, &path, &bytes)?;
                        time(&permit.draft, crate::identity::now())?;
                    }
                    Err(_) => return Err("quiescence certificate path unavailable"),
                }
                if staging::parent(&parent.path)?.1 != parent {
                    return Err("quiescence certificate parent changed");
                }
                Ok(certificate)
            },
        )
    }
    pub fn check(&self, installation: &Installation, expected_sha384: &str) -> Result<Status> {
        if self.version != VERSION
            || !staging::canonical_hash(expected_sha384)
            || self.fingerprint()? != expected_sha384
        {
            return Err("quiescence certificate differs from recorded fingerprint");
        }
        self.permit
            .with_live(installation, false, |context, _, sources, observations| {
                let actual = Self::observed(&self.permit, &sources, &observations, context)?;
                if actual.fingerprint()? != self.fingerprint()? {
                    return Err("quiescence certificate differs from actual guards and receipts");
                }
                status_for(&self.permit, &sources, &observations)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn source() -> (Source, Arc<Identity>, Context) {
        let owner = Identity::test_cluster("quiescence-unit", &[1]).remove(0);
        let binding =
            crate::admission::Binding::new(crate::admission::Kind::Service, &owner).unwrap();
        let before = Guard::active(binding, b"disposable anchor", &owner).unwrap();
        // A valid original may use a noncanonical outer JSON representation.
        // Its exact bytes, not a re-serialization, identify the predecessor.
        let bytes = serde_json::to_vec_pretty(&before).unwrap();
        let source = Source {
            component: Component {
                kind: Kind::Service,
                scope: owner.scope().into(),
                node_id: 1,
            },
            guard: PathBuf::from("/disposable/store.admission.json"),
            before,
            before_sha384: crate::identity::fingerprint(&bytes),
        };
        let context = Context::test_scopes(vec![ScopeKeys {
            current: owner.verifier().clone(),
            successor: owner.verifier().clone(),
            recipient_id: owner.audit_recipient().id().into(),
        }]);
        (source, owner, context)
    }
    #[test]
    fn quiescence_delta_requires_exact_predecessor_and_preserves_every_identity_field() {
        let (source, owner, context) = source();
        let operation = "a".repeat(96);
        assert_ne!(
            source.before_sha384,
            witness::digest(&source.before).unwrap()
        );
        let content = quiesced_content(&source, &operation).unwrap();
        assert_eq!(
            content.predecessor_sha384.as_deref(),
            Some(source.before_sha384.as_str())
        );
        let guard = Guard::sign(content.clone(), &owner).unwrap();
        verify_after(&source, &operation, &guard, &context).unwrap();
        assert!(guard.admit().is_err());
        for index in 0..5 {
            let mut altered = content.clone();
            match index {
                0 => altered.anchor_sha384 = "b".repeat(96),
                1 => altered.operation_sha384 = Some("c".repeat(96)),
                2 => altered.predecessor_sha384 = Some(witness::digest(&source.before).unwrap()),
                3 => altered.phase = Phase::Retired,
                _ => altered.revision += 1,
            }
            let signed = Guard::sign(altered, &owner).unwrap();
            assert!(verify_after(&source, &operation, &signed, &context).is_err());
        }
    }
    #[test]
    fn quiescence_receipt_requires_its_own_domain_and_exact_component() {
        let (source, owner, context) = source();
        let operation = "d".repeat(96);
        let guard = Guard::sign(quiesced_content(&source, &operation).unwrap(), &owner).unwrap();
        let mut receipt = Receipt {
            version: VERSION,
            permit_sha384: operation.clone(),
            component: source.component.clone(),
            before_sha384: source.before_sha384.clone(),
            proof: guard.proof.clone(),
            after: guard,
        };
        assert!(receipt.verify(&source, &operation, &context).is_err());
        receipt.proof = owner
            .sign(
                Purpose::TrustTransition,
                source.before.content.authority_epoch,
                &receipt.frame().unwrap(),
            )
            .unwrap();
        receipt.verify(&source, &operation, &context).unwrap();
        receipt.component.kind = Kind::Receiver;
        assert!(receipt.verify(&source, &operation, &context).is_err());
    }
    #[test]
    fn quiescence_directory_writes_are_private_non_overwriting_and_parent_bound() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("source");
        std::fs::create_dir(&path).unwrap();
        let directory = Directory::open(&path).unwrap();
        let file = path.join("intent");
        directory.write(&file, b"first").unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(directory.write(&file, b"second").is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"first");
        let alias = path.join("alias");
        std::os::unix::fs::symlink(&file, &alias).unwrap();
        assert!(directory.write(&alias, b"replacement").is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"first");
        std::fs::rename(&path, root.path().join("retained")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(directory
            .write(&path.join("new"), b"never published")
            .is_err());
        assert!(!path.join("new").exists());
        assert_eq!(
            std::fs::read(root.path().join("retained/intent")).unwrap(),
            b"first"
        );
    }
}
