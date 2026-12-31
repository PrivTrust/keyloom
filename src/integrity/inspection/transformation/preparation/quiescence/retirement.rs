//! Separately approved terminal retirement. The first durable selection marker
//! closes abort; all markers precede every retired guard. Payloads stay unchanged.
use super::*;
use crate::integrity::inspection::transformation::preparation::quiescence as q;
mod application;
pub use application::InterruptionPoint;
mod inspection;
pub mod public;

const VERSION: u32 = 2;
const APPROVAL_DOMAIN: &str = "keyloom:source-retirement-approval:v2";
const SELECTION_DOMAIN: &str = "keyloom:source-retirement-selection:v2";
const RECEIPT_DOMAIN: &str = "keyloom:source-retirement-receipt:v2";
const RECORD_BOUND: u64 = 131072;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub version: u32,
    pub quiescence: q::Certificate,
    pub nonce: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub files: Vec<FilePin>,
    pub directories: Vec<staging::Parent>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    version: u32,
    draft_sha384: String,
    scope: String,
    epoch: u64,
    role: ApprovalRole,
    observed_at: u64,
    proof: Proof,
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
pub struct Selection {
    version: u32,
    permit_sha384: String,
    selector: Component,
    selected_at: u64,
    proof: Proof,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u32,
    permit_sha384: String,
    component: Component,
    before_sha384: String,
    selection: Selection,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    version: u32,
    permit_sha384: String,
    component: Component,
    before_sha384: String,
    after: Guard,
    proof: Proof,
    selection_sha384: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub version: u32,
    pub permit: Permit,
    pub receipts: Vec<Receipt>,
    pub selection: Selection,
}
#[derive(Serialize)]
pub struct Observation {
    pub component: Component,
    pub selected: bool,
    pub retired: bool,
    pub receipt_present: bool,
}
#[derive(Serialize)]
pub struct Status {
    pub result: &'static str,
    pub permit_sha384: String,
    pub observations: Vec<Observation>,
    pub selection_started: bool,
    pub all_sources_selected: bool,
    pub complete_retirement: bool,
    pub successor_activated: bool,
    pub selection_sha384: Option<String>,
}
struct Observed {
    current: Guard,
    marker: Option<Marker>,
    receipt: Option<Receipt>,
}
fn marker_path(guard: &Path) -> PathBuf {
    guard.with_extension("retirement.pending")
}
fn retired_receipt_path(guard: &Path) -> PathBuf {
    guard.with_extension("retirement-receipt.json")
}
fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    q::encode(value)
}
fn file_pin(file: &Captured) -> FilePin {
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
fn pins(live: &Sources) -> Vec<FilePin> {
    let mut pins: Vec<_> = live.files.iter().map(file_pin).collect();
    pins.sort_by(|a, b| a.path.cmp(&b.path));
    pins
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
        return Err("retirement authorization time or nonce is invalid");
    }
    Ok(())
}
fn original(draft: &Draft, source: &Source) -> Result<Guard> {
    draft
        .quiescence
        .receipts
        .iter()
        .find(|r| r.component == source.component)
        .map(|r| r.after.clone())
        .ok_or("retirement source lacks complete quiescence receipt")
}
fn retired_content(
    draft: &Draft,
    source: &Source,
    operation: &str,
) -> Result<crate::admission::Content> {
    let before = original(draft, source)?;
    let mut content = before.content.clone();
    content.phase = Phase::Retired;
    content.revision = content
        .revision
        .checked_add(1)
        .ok_or("admission revision exhausted")?;
    content.predecessor_sha384 = Some(crate::identity::fingerprint(&before.encode()?));
    content.operation_sha384 = Some(operation.into());
    Ok(content)
}
fn verify_retired(
    draft: &Draft,
    source: &Source,
    operation: &str,
    guard: &Guard,
    context: &Context,
) -> Result<()> {
    if guard.content != retired_content(draft, source, operation)?
        || guard.proof.node_id != source.component.node_id
    {
        return Err("retired guard differs from exact authorized predecessor");
    }
    guard.verify(&context.keys(&source.component.scope)?.current, true)
}
fn verify_quiescence(certificate: &q::Certificate, context: &Context) -> Result<()> {
    if certificate.version != q::VERSION
        || certificate.receipts.len() != certificate.permit.draft.sources.len()
        || certificate.receipts.is_empty()
        || certificate.receipts.len() > 32
    {
        return Err("retirement requires exact complete quiescence coverage");
    }
    certificate.permit.authorized(context)?;
    let operation = certificate.permit.fingerprint()?;
    for (source, receipt) in certificate
        .permit
        .draft
        .sources
        .iter()
        .zip(&certificate.receipts)
    {
        receipt.verify(source, &operation, context)?;
        if receipt.component != source.component || receipt.after.content.phase != Phase::Quiesced {
            return Err("retirement quiescence receipts are missing or reordered");
        }
    }
    Ok(())
}
impl Draft {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, q::LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn validate(&self, context: &Context) -> Result<()> {
        encoded(self)?;
        moment(self, self.created_at)?;
        verify_quiescence(&self.quiescence, context)?;
        let baseline = &self.quiescence.permit.draft;
        if self.created_at < baseline.created_at {
            return Err("retirement predates quiescence authorization");
        }

        if self.files.len() != baseline.files.len() + 2 * baseline.sources.len()
            || self.files.len() > MAX_FILES + 5 * 32 + 1
            || self.directories != baseline.directories
            || self.files.windows(2).any(|w| w[0].path >= w[1].path)
        {
            return Err("retirement file inventory or directory scope differs");
        }
        let mut expected: BTreeSet<_> = baseline.files.iter().map(|p| p.path.clone()).collect();
        for source in &baseline.sources {
            expected.insert(crate::admission::intent_path(&source.guard));
            expected.insert(q::receipt_path(&source.guard));
        }
        if self
            .files
            .iter()
            .map(|p| p.path.clone())
            .collect::<BTreeSet<_>>()
            != expected
        {
            return Err("retirement inventory contains undeclared or missing inputs");
        }
        for input in &self.files {
            if !staging::canonical_hash(&input.sha384)
                || input.bytes > MAX_FILE_BYTES
                || !matches!(input.permission_mask, 0o077 | 0o022)
            {
                return Err("retirement input exceeds supported bounds");
            }
        }
        let quiescence_operation = self.quiescence.permit.fingerprint()?;
        for (source, receipt) in baseline.sources.iter().zip(&self.quiescence.receipts) {
            let intent = q::Intent {
                version: q::VERSION,
                permit_sha384: quiescence_operation.clone(),
                component: source.component.clone(),
                before_sha384: source.before_sha384.clone(),
                after: receipt.after.clone(),
            };
            for (path, bytes) in [
                (
                    crate::admission::intent_path(&source.guard),
                    q::encode(&intent)?,
                ),
                (q::receipt_path(&source.guard), q::encode(receipt)?),
            ] {
                let pin = self
                    .files
                    .iter()
                    .find(|p| p.path == path)
                    .ok_or("retirement quiescence metadata missing")?;
                if pin.sha384 != crate::identity::fingerprint(&bytes)
                    || pin.bytes != bytes.len() as u64
                    || pin.permission_mask != 0o077
                    || pin.bytes > RECORD_BOUND
                {
                    return Err("retirement quiescence metadata differs from complete certificate");
                }
            }
        }
        for before in &baseline.files {
            let now = self
                .files
                .iter()
                .find(|p| p.path == before.path)
                .ok_or("retirement baseline missing")?;
            if let Some(source) = baseline.sources.iter().find(|s| s.guard == before.path) {
                let guard = original(self, source)?.encode()?;
                if now.sha384 != crate::identity::fingerprint(&guard)
                    || now.bytes != guard.len() as u64
                    || now.device != before.device
                    || now.uid != before.uid
                    || now.permission_mask != before.permission_mask
                {
                    return Err("retirement baseline guard differs from quiescence receipt");
                }
            } else if now != before {
                return Err("retirement changed a prepared payload or anchor pin");
            }
        }
        Ok(())
    }
    fn initial<T>(
        &self,
        installation: &Installation,
        finish: impl FnOnce(&Context, &mut Sources) -> Result<T>,
    ) -> Result<T> {
        self.quiescence.permit.with_live(
            installation,
            false,
            |context, live, sources, observations| {
                self.validate(context)?;
                let actual = q::Certificate::observed(
                    &self.quiescence.permit,
                    &sources,
                    &observations,
                    context,
                )?;
                if actual.fingerprint()? != self.quiescence.fingerprint()?
                    || pins(live) != self.files
                {
                    return Err("retirement source state differs from fresh authorization");
                }
                finish(context, live)
            },
        )
    }
    pub fn create(
        installation: &Installation,
        certificate: q::Certificate,
        seconds: u64,
    ) -> Result<Self> {
        if seconds == 0 || seconds > 900 {
            return Err("retirement duration must be 1..900 seconds");
        }
        certificate.permit.with_live(
            installation,
            false,
            |context, live, sources, observations| {
                let actual = q::Certificate::observed(
                    &certificate.permit,
                    &sources,
                    &observations,
                    context,
                )?;
                if actual.fingerprint()? != certificate.fingerprint()? {
                    return Err("retirement certificate differs from actual quiescence");
                }
                let now = crate::identity::now();
                let draft = Self {
                    version: VERSION,
                    quiescence: certificate.clone(),
                    nonce: crate::crypto::random::<32>()?
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect(),
                    created_at: now,
                    expires_at: now
                        .checked_add(seconds)
                        .ok_or("retirement expiry overflow")?,
                    files: pins(live),
                    directories: q::directories(live)?,
                };
                draft.validate(context)?;
                Ok(draft)
            },
        )
    }
}
fn approval_frame(
    draft: &Draft,
    scope: &str,
    epoch: u64,
    role: ApprovalRole,
    at: u64,
) -> Result<Vec<u8>> {
    encoded(&(
        APPROVAL_DOMAIN,
        VERSION,
        draft.fingerprint()?,
        scope,
        epoch,
        role,
        at,
    ))
}
fn epoch(draft: &Draft, scope: &str) -> Result<u64> {
    Ok(draft
        .quiescence
        .permit
        .draft
        .prepared
        .draft
        .permit
        .plan
        .capture
        .plan
        .witnesses
        .intent
        .authority(scope)?
        .epoch())
}
impl Approval {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, 32768)
    }
    pub fn issue(
        installation: &Installation,
        draft: &Draft,
        signer: &Identity,
        role: ApprovalRole,
    ) -> Result<Self> {
        draft.initial(installation, |context, _| {
            let keys = context.keys(signer.scope())?;
            let trust = if role == ApprovalRole::PreviousApproval {
                &keys.current
            } else {
                &keys.successor
            };
            if signer.verifier().trust_digest() != trust.trust_digest()
                || signer.audit_recipient().id() != keys.recipient_id
            {
                return Err("retirement signer differs from approved role");
            }
            let at = crate::identity::now();
            moment(draft, at)?;
            let epoch = epoch(draft, signer.scope())?;
            let approval = Self {
                version: VERSION,
                draft_sha384: draft.fingerprint()?,
                scope: signer.scope().into(),
                epoch,
                role,
                observed_at: at,
                proof: signer.sign(
                    Purpose::TrustTransition,
                    epoch,
                    &approval_frame(draft, signer.scope(), epoch, role, at)?,
                )?,
            };
            approval.verify(draft, context)?;
            moment(draft, crate::identity::now())?;
            Ok(approval)
        })
    }
    fn verify(&self, draft: &Draft, context: &Context) -> Result<()> {
        moment(draft, self.observed_at)?;
        if self.version != VERSION
            || self.draft_sha384 != draft.fingerprint()?
            || self.epoch != epoch(draft, &self.scope)?
        {
            return Err("retirement approval differs from exact authorization");
        }
        let keys = context.keys(&self.scope)?;
        let trust = if self.role == ApprovalRole::PreviousApproval {
            &keys.current
        } else {
            &keys.successor
        };
        let frame = approval_frame(draft, &self.scope, self.epoch, self.role, self.observed_at)?;
        trust.verify_current(Purpose::TrustTransition, self.epoch, &frame, &self.proof)?;
        if self.role == ApprovalRole::PreviousApproval {
            keys.successor
                .verify(Purpose::TrustTransition, self.epoch, &frame, &self.proof)?;
        }
        Ok(())
    }
}
impl Permit {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, q::LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn authorized(&self, context: &Context) -> Result<()> {
        self.draft.validate(context)?;
        if self.version != VERSION
            || self.approvals.is_empty()
            || self.approvals.len() > 128
            || encoded(self)?.len() as u64
                + self.draft.quiescence.receipts.len() as u64 * RECORD_BOUND
                > q::LIMIT
        {
            return Err("retirement authorization exceeds supported certificate bounds");
        }
        let mut seen = BTreeSet::new();
        let mut previous = None;
        for approval in &self.approvals {
            approval.verify(&self.draft, context)?;
            let key = (
                approval.scope.clone(),
                q::role(approval.role),
                approval.proof.node_id,
            );
            if previous.as_ref().is_some_and(|p| p >= &key) || !seen.insert(key.clone()) {
                return Err("retirement approvals must be unique and ordered");
            }
            previous = Some(key);
        }
        for scope in &self
            .draft
            .quiescence
            .permit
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
                        return Err("retirement requires complete current and successor rosters");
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
        approvals.sort_by_key(|a| (a.scope.clone(), q::role(a.role), a.proof.node_id));
        let permit = Self {
            version: VERSION,
            draft,
            approvals,
        };
        permit.draft.initial(installation, |context, _| {
            permit.authorized(context)?;
            moment(&permit.draft, crate::identity::now())
        })?;
        Ok(permit)
    }
}
impl Selection {
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            SELECTION_DOMAIN,
            self.version,
            &self.permit_sha384,
            &self.selector,
            self.selected_at,
        ))
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn issue(
        permit: &Permit,
        selector: &Component,
        signer: &Identity,
        context: &Context,
    ) -> Result<Self> {
        let selected_at = crate::identity::now();
        moment(&permit.draft, selected_at)?;
        let mut selection = Self {
            version: VERSION,
            permit_sha384: permit.fingerprint()?,
            selector: selector.clone(),
            selected_at,
            proof: permit.approvals[0].proof.clone(),
        };
        selection.proof = signer.sign(
            Purpose::TrustTransition,
            epoch(&permit.draft, &selector.scope)?,
            &selection.frame()?,
        )?;
        selection.verify(permit, context)?;
        moment(&permit.draft, crate::identity::now())?;
        Ok(selection)
    }
    fn verify(&self, permit: &Permit, context: &Context) -> Result<()> {
        moment(&permit.draft, self.selected_at)?;
        if self.version != VERSION
            || self.permit_sha384 != permit.fingerprint()?
            || !permit
                .draft
                .quiescence
                .permit
                .draft
                .sources
                .iter()
                .any(|s| s.component == self.selector)
            || self.proof.node_id != self.selector.node_id
        {
            return Err("retirement selection differs from authorized current source");
        }
        context.keys(&self.selector.scope)?.current.verify_current(
            Purpose::TrustTransition,
            epoch(&permit.draft, &self.selector.scope)?,
            &self.frame()?,
            &self.proof,
        )
    }
}
impl Marker {
    fn new(permit: &Permit, source: &Source, selection: Selection) -> Result<Self> {
        Ok(Self {
            version: VERSION,
            permit_sha384: permit.fingerprint()?,
            component: source.component.clone(),
            before_sha384: crate::identity::fingerprint(
                &original(&permit.draft, source)?.encode()?,
            ),
            selection,
        })
    }
    fn verify(&self, permit: &Permit, source: &Source, context: &Context) -> Result<()> {
        self.selection.verify(permit, context)?;
        if encoded(self)? != encoded(&Self::new(permit, source, self.selection.clone())?)? {
            return Err("retirement selection conflicts with authorized operation");
        }
        Ok(())
    }
}
impl Receipt {
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            RECEIPT_DOMAIN,
            self.version,
            &self.permit_sha384,
            &self.component,
            &self.before_sha384,
            &self.selection_sha384,
            crate::identity::fingerprint(&self.after.encode()?),
        ))
    }
    fn verify(
        &self,
        permit: &Permit,
        source: &Source,
        context: &Context,
        selection: &Selection,
    ) -> Result<()> {
        selection.verify(permit, context)?;
        let operation = permit.fingerprint()?;
        if self.version != VERSION
            || self.permit_sha384 != operation
            || self.component != source.component
            || self.selection_sha384 != selection.fingerprint()?
            || self.before_sha384
                != crate::identity::fingerprint(&original(&permit.draft, source)?.encode()?)
            || self.proof.node_id != source.component.node_id
        {
            return Err("retirement receipt differs from authorized source");
        }
        verify_retired(&permit.draft, source, &operation, &self.after, context)?;
        context.keys(&self.component.scope)?.current.verify_current(
            Purpose::TrustTransition,
            self.after.content.authority_epoch,
            &self.frame()?,
            &self.proof,
        )
    }
}
