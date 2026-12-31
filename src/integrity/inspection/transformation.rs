//! Separately authorized cold component transformation. Every published output
//! remains quarantined; these receipts neither retire sources nor activate state.
use super::{
    installation::{Installation, InstallationReport},
    staging, witness, *,
};
use crate::{
    audit_receiver::{Inspection as ReceiverInspection, ReceiverPreservation, ReceiverRollover},
    integrity::{rollover::ApprovalRole, Identity},
    local_audit::{LocalPreservation, LocalRollover},
};
use rustix::fs::Mode;
use std::ffi::CString;

pub mod preparation;

const LIMIT: u64 = 16 * 1024 * 1024;
const FORMAT: u32 = 4;
const APPROVAL_DOMAIN: &str = "keyloom:component-transformation-plan:v4";
const RECEIPT_DOMAIN: &str = "keyloom:component-transformation-receipt:v4";
const MANIFEST: &str = "manifest.json";
const LOCAL_FILES: [&str; 2] = ["denials.lock", "denials.json"];
const RECEIVER_FILES: [&str; 2] = ["archive.audit.lock", "archive.sqlite"];
fn payload_spec(preservation: &Preservation) -> Vec<(&'static str, u64)> {
    match preservation {
        Preservation::LocalAudit(_) => {
            vec![
                (LOCAL_FILES[0], 65536),
                (LOCAL_FILES[1], 5 * 1024 * 1024),
                ("denials.admission.json", crate::admission::MAX_BYTES),
            ]
        }
        Preservation::Receiver(_) => vec![
            (RECEIVER_FILES[0], 65536),
            (RECEIVER_FILES[1], MAX_FILE_BYTES),
            ("archive.admission.json", crate::admission::MAX_BYTES),
        ],
        Preservation::Service(details) => {
            let mut files = vec![
                ("store.sqlite.lock", 65536),
                ("store.sqlite", MAX_FILE_BYTES),
                ("store.admission.json", crate::admission::MAX_BYTES),
            ];
            if details.raft.is_some() {
                files.extend([
                    ("node.lock", 65536),
                    ("raft.sqlite", MAX_FILE_BYTES),
                    ("predecessor.snapshot", MAX_FILE_BYTES),
                ]);
            }
            files
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "details",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum Preservation {
    LocalAudit(LocalPreservation),
    Receiver(ReceiverPreservation),
    Service(Box<service_rollover::ServicePreservation>),
}
impl Preservation {
    fn kind(&self) -> Kind {
        match self {
            Self::LocalAudit(_) => Kind::LocalAudit,
            Self::Receiver(_) => Kind::Receiver,
            Self::Service(_) => Kind::Service,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Service,
    LocalAudit,
    Receiver,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub kind: Kind,
    pub scope: String,
    pub node_id: u64,
}
impl Component {
    fn artifact(artifact: &Artifact) -> Self {
        let (kind, scope, node_id) = match artifact {
            Artifact::Service { scope, node_id, .. } => (Kind::Service, scope, *node_id),
            Artifact::LocalAudit { scope, node_id, .. } => (Kind::LocalAudit, scope, *node_id),
            Artifact::Receiver {
                receiver_scope,
                receiver_node,
                ..
            } => (Kind::Receiver, receiver_scope, *receiver_node),
        };
        Self {
            kind,
            scope: scope.clone(),
            node_id,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestedOutput {
    pub component: Component,
    pub root: PathBuf,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outputs {
    pub version: u32,
    pub components: Vec<RequestedOutput>,
}
impl Outputs {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, 65536)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub component: Component,
    pub root: PathBuf,
    pub parent: staging::Parent,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub version: u32,
    pub capture: staging::Permit,
    pub outputs: Vec<Output>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub version: u32,
    pub plan_sha384: String,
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
    pub plan: Plan,
    pub approvals: Vec<Approval>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub name: String,
    pub bytes: u64,
    pub sha384: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub version: u32,
    pub component: Component,
    pub epoch: u64,
    pub plan_sha384: String,
    pub preservation: Preservation,
    pub payloads: Vec<Payload>,
    pub proof: Proof,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    TransformedComponentNotActivated,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u32,
    phase: Phase,
    permit_sha384: String,
    receipt_sha384: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    permit: Permit,
    receipt: Receipt,
}
#[derive(Serialize)]
pub struct Status {
    pub version: u32,
    pub result: &'static str,
    pub phase: Phase,
    pub root: PathBuf,
    pub component: Component,
    pub permit_sha384: String,
    pub receipt_sha384: String,
    pub source_freshness_verified: bool,
    pub source_fenced: bool,
    pub activated: bool,
}
fn bounded_encoding(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "transformation encoding failed")?;
    if bytes.len() as u64 > LIMIT {
        return Err("transformation artifact exceeds byte bounds");
    }
    Ok(bytes)
}
fn status(root: &Path, manifest: &Manifest, fresh: bool) -> Result<Status> {
    Ok(Status {
        version: FORMAT,
        result: if fresh {
            "component_transformed_not_activated"
        } else {
            "verified_transformed_component_not_activated"
        },
        phase: Phase::TransformedComponentNotActivated,
        root: root.into(),
        component: manifest.receipt.component.clone(),
        permit_sha384: manifest.permit.fingerprint()?,
        receipt_sha384: witness::digest(&manifest.receipt)?,
        source_freshness_verified: fresh,
        source_fenced: false,
        activated: false,
    })
}
impl Plan {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    pub fn create(
        installation: &Installation,
        capture_root: &Path,
        capture_sha384: &str,
        outputs: Outputs,
    ) -> Result<Self> {
        if outputs.version != 1 || outputs.components.is_empty() || outputs.components.len() > 32 {
            return Err("invalid transformation output specification");
        }
        installation.inspect_with(|report, context, _| {
            staging::inspect_with(
                installation,
                capture_root,
                capture_sha384,
                |capture, captured, _, _| {
                    capture.plan.witnesses.verify_locked(&report, context)?;
                    if witness::digest(&report)? != witness::digest(&captured)? {
                        return Err(
                            "transformation capture differs from current inspected sources",
                        );
                    }
                    let mut destinations = Vec::new();
                    for requested in outputs.components {
                        let (_, parent) = staging::parent(
                            requested
                                .root
                                .parent()
                                .ok_or("invalid transformation output parent")?,
                        )?;
                        let root = parent.path.join(
                            requested
                                .root
                                .file_name()
                                .ok_or("invalid transformation output root")?,
                        );
                        staging::absent_root(&root)?;
                        destinations.push(Output {
                            component: requested.component,
                            root,
                            parent,
                        });
                    }
                    destinations.sort_by(|a, b| a.component.cmp(&b.component));
                    let plan = Self {
                        version: FORMAT,
                        capture: capture.clone(),
                        outputs: destinations,
                    };
                    plan.current(&report, context)?;
                    bounded_encoding(&plan)?;
                    Ok(plan)
                },
            )
        })
    }
    fn shape(&self) -> Result<Context> {
        if self.version != FORMAT || self.outputs.is_empty() || self.outputs.len() > 32 {
            return Err("invalid transformation plan bounds");
        }
        let context = self.capture.plan.context()?;
        self.capture.authorized(&context)?;
        let mut last = None;
        for output in &self.outputs {
            if last.is_some_and(|id| id >= &output.component) {
                return Err("duplicate or unordered transformation component");
            }
            staging::root_name(&output.root, &output.parent)?;
            let keys = context.keys(&output.component.scope)?;
            if !keys.current.node_ids().contains(&output.component.node_id) {
                return Err("transformation component owner is not active");
            }
            if output.root.starts_with(&self.capture.plan.root)
                || self.capture.plan.root.starts_with(&output.root)
            {
                return Err("transformed roots must be separate from the approved capture");
            }
            for other in &self.outputs {
                if output.component != other.component
                    && (output.root.starts_with(&other.root)
                        || other.root.starts_with(&output.root))
                {
                    return Err("transformation output roots overlap");
                }
            }
            last = Some(&output.component);
        }
        Ok(context)
    }
    fn graph(&self, report: &InstallationReport) -> Result<()> {
        self.shape()?;
        let mut expected = report
            .derived_plan
            .artifacts
            .iter()
            .map(Component::artifact)
            .collect::<Vec<_>>();
        expected.sort();
        if self
            .outputs
            .iter()
            .map(|o| &o.component)
            .collect::<Vec<_>>()
            != expected.iter().collect::<Vec<_>>()
            || self.capture.plan.witnesses.intent.inspection_sha384 != witness::digest(report)?
        {
            return Err("transformation must bind the complete witnessed component graph");
        }
        Ok(())
    }
    fn current(&self, report: &InstallationReport, context: &Context) -> Result<()> {
        self.graph(report)?;
        self.capture.plan.witnesses.verify_locked(report, context)?;
        self.capture.authorized(context)?;
        for output in &self.outputs {
            if staging::parent(&output.parent.path)?.1 != output.parent {
                return Err("transformation output parent changed");
            }
            staging::overlaps(&output.root, report)?;
        }
        Ok(())
    }
    fn with_current<T>(
        &self,
        installation: &Installation,
        finish: impl FnOnce(&InstallationReport, &Context, &mut Sources, &mut Sources) -> Result<T>,
    ) -> Result<T> {
        installation.inspect_with(|report, context, originals| {
            self.current(&report, context)?;
            staging::inspect_with(
                installation,
                &self.capture.plan.root,
                &self.capture.fingerprint()?,
                |capture, captured, _, sources| {
                    if capture.fingerprint()? != self.capture.fingerprint()?
                        || witness::digest(&report)? != witness::digest(&captured)?
                    {
                        return Err("transformation input capture changed");
                    }
                    finish(&captured, context, sources, originals)
                },
            )
        })
    }
    fn output(&self, component: &Component) -> Result<&Output> {
        self.outputs
            .iter()
            .find(|o| &o.component == component)
            .ok_or("transformation component is absent from plan")
    }
}
fn approval_frame(
    plan: &Plan,
    scope: &str,
    epoch: u64,
    role: ApprovalRole,
    observed_at: u64,
) -> Result<Vec<u8>> {
    bounded_encoding(&(
        APPROVAL_DOMAIN,
        FORMAT,
        plan.fingerprint()?,
        scope,
        epoch,
        role,
        observed_at,
    ))
}
impl Approval {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, 32768)
    }
    pub fn issue(
        installation: &Installation,
        plan: &Plan,
        signer: &Identity,
        role: ApprovalRole,
    ) -> Result<Self> {
        plan.with_current(installation, |_, context, _, _| {
            let keys = context.keys(signer.scope())?;
            let trust = match role {
                ApprovalRole::PreviousApproval => &keys.current,
                ApprovalRole::SuccessorPossession => &keys.successor,
            };
            if signer.verifier().trust_digest() != trust.trust_digest()
                || signer.audit_recipient().id() != keys.recipient_id
            {
                return Err("transformation signer differs from planned authority");
            }
            let epoch = plan
                .capture
                .plan
                .witnesses
                .intent
                .authority(signer.scope())?
                .epoch();
            let observed_at = crate::identity::now();
            let proof = signer.sign(
                Purpose::TrustTransition,
                epoch,
                &approval_frame(plan, signer.scope(), epoch, role, observed_at)?,
            )?;
            let approval = Self {
                version: FORMAT,
                plan_sha384: plan.fingerprint()?,
                scope: signer.scope().into(),
                epoch,
                role,
                observed_at,
                proof,
            };
            approval.verify(plan, context)?;
            Ok(approval)
        })
    }
    fn verify(&self, plan: &Plan, context: &Context) -> Result<()> {
        let intent = &plan.capture.plan.witnesses.intent;
        let authority = intent.authority(&self.scope)?;
        if self.version != FORMAT
            || self.plan_sha384 != plan.fingerprint()?
            || self.epoch != authority.epoch()
            || self.observed_at < intent.created_at.saturating_sub(30)
            || self.observed_at >= intent.expires_at
            || self.observed_at > crate::identity::now().saturating_add(30)
        {
            return Err("transformation approval differs from exact plan");
        }
        let keys = context.keys(&self.scope)?;
        let trust = match self.role {
            ApprovalRole::PreviousApproval => &keys.current,
            ApprovalRole::SuccessorPossession => &keys.successor,
        };
        let message = approval_frame(plan, &self.scope, self.epoch, self.role, self.observed_at)?;
        trust.verify_current(Purpose::TrustTransition, self.epoch, &message, &self.proof)?;
        if self.role == ApprovalRole::PreviousApproval {
            keys.successor
                .verify(Purpose::TrustTransition, self.epoch, &message, &self.proof)?;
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
    pub fn collect(
        installation: &Installation,
        plan: Plan,
        approvals: Vec<Approval>,
    ) -> Result<Self> {
        let permit = Self {
            version: FORMAT,
            plan,
            approvals,
        };
        bounded_encoding(&permit)?;
        permit
            .plan
            .with_current(installation, |_, context, _, _| permit.authorized(context))?;
        Ok(permit)
    }
    fn authorized(&self, context: &Context) -> Result<()> {
        self.plan.shape()?;
        if self.version != FORMAT || self.approvals.is_empty() || self.approvals.len() > 128 {
            return Err("invalid transformation approval set");
        }
        let mut seen = BTreeSet::new();
        for approval in &self.approvals {
            approval.verify(&self.plan, context)?;
            let role = match approval.role {
                ApprovalRole::PreviousApproval => 0,
                ApprovalRole::SuccessorPossession => 1,
            };
            if !seen.insert((approval.scope.clone(), role, approval.proof.node_id)) {
                return Err("duplicate transformation approval");
            }
        }
        for scope in &self.plan.capture.plan.scopes {
            let keys = context.keys(&scope.scope)?;
            for (role, trust) in [(0, &keys.current), (1, &keys.successor)] {
                for node in trust.node_ids() {
                    if !seen.contains(&(scope.scope.clone(), role, node)) {
                        return Err("transformation requires exact old and successor rosters");
                    }
                }
            }
        }
        Ok(())
    }
    /// Transform the selected node-local audit component, never activate it.
    pub fn transform_local(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
    ) -> Result<Status> {
        self.transform_component(installation, component, signer, Kind::LocalAudit)
    }
    /// Transform the selected receiver archive, preserving its retained history.
    pub fn transform_receiver(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
    ) -> Result<Status> {
        self.transform_component(installation, component, signer, Kind::Receiver)
    }
    pub fn transform_service(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
    ) -> Result<Status> {
        self.transform_component(installation, component, signer, Kind::Service)
    }
    fn transform_component(
        &self,
        installation: &Installation,
        component: &Component,
        signer: &Identity,
        kind: Kind,
    ) -> Result<Status> {
        if component.kind != kind {
            return Err("transformation writer kind does not match component");
        }
        self.plan
            .with_current(installation, |report, context, captured, originals| {
                self.authorized(context)?;
                let artifact = report
                    .derived_plan
                    .artifacts
                    .iter()
                    .find(|a| Component::artifact(a) == *component)
                    .ok_or("transformation component is not in the inspected graph")?;
                let (payloads, preservation) = match artifact {
                    Artifact::LocalAudit {
                        descriptor,
                        scope,
                        node_id,
                        storage_cipher,
                    } => {
                        let anchor = captured
                            .captured_bytes(&descriptor.directory.join("denials.lock"), 65536)?;
                        let state = captured.captured_bytes(
                            &descriptor.directory.join("denials.json"),
                            5 * 1024 * 1024,
                        )?;
                        let guard = captured.captured_bytes(
                            &descriptor.directory.join("denials.admission.json"),
                            crate::admission::MAX_BYTES,
                        )?;
                        let transformed = LocalRollover {
                            descriptor,
                            scope,
                            node: *node_id,
                            cipher: *storage_cipher,
                            context,
                            anchor: &anchor,
                            guard: &guard,
                            operation: &self.fingerprint()?,
                            epoch: self
                                .plan
                                .capture
                                .plan
                                .witnesses
                                .intent
                                .authority(scope)?
                                .epoch(),
                            state: &state,
                        }
                        .transform(signer)?;
                        (
                            vec![
                                (LOCAL_FILES[0], transformed.anchor),
                                (LOCAL_FILES[1], transformed.state),
                                ("denials.admission.json", transformed.guard),
                            ],
                            Preservation::LocalAudit(transformed.preservation),
                        )
                    }
                    Artifact::Receiver {
                        database,
                        source_scope,
                        receiver_scope,
                        receiver_node,
                        limits,
                        retention,
                    } => {
                        let anchor = captured
                            .captured_bytes(&database.with_extension("audit.lock"), 65536)?;
                        let image = captured.captured_bytes(database, MAX_FILE_BYTES)?;
                        let guard = captured.captured_bytes(
                            &crate::admission::path(database),
                            crate::admission::MAX_BYTES,
                        )?;
                        let transformed = ReceiverRollover {
                            input: ReceiverInspection {
                                database,
                                source_scope,
                                receiver_scope,
                                receiver_node: *receiver_node,
                                limits: *limits,
                                retention: retention.as_ref(),
                                expected_database_id: context
                                    .expectations
                                    .receivers
                                    .get(database)
                                    .map(String::as_str),
                            },
                            context,
                            anchor: &anchor,
                            guard: &guard,
                            operation: &self.fingerprint()?,
                            epoch: self
                                .plan
                                .capture
                                .plan
                                .witnesses
                                .intent
                                .authority(receiver_scope)?
                                .epoch(),
                            database: &image,
                        }
                        .transform(signer)?;
                        (
                            vec![
                                (RECEIVER_FILES[0], transformed.anchor),
                                (RECEIVER_FILES[1], transformed.database),
                                ("archive.admission.json", transformed.guard),
                            ],
                            Preservation::Receiver(transformed.preservation),
                        )
                    }
                    Artifact::Service {
                        database,
                        scope,
                        node_id,
                        raft,
                    } => {
                        let anchor = captured
                            .captured_bytes(&database.with_extension("sqlite.lock"), 65536)?;
                        let image = captured.captured_bytes(database, MAX_FILE_BYTES)?;
                        let log = raft
                            .as_ref()
                            .map(|r| {
                                captured.captured_bytes(
                                    &r.config.directory.join("raft.sqlite"),
                                    MAX_FILE_BYTES,
                                )
                            })
                            .transpose()?;
                        let lock = raft
                            .as_ref()
                            .map(|r| {
                                captured
                                    .captured_bytes(&r.config.directory.join("node.lock"), 65536)
                            })
                            .transpose()?;
                        let guard = captured.captured_bytes(
                            &crate::admission::path(database),
                            crate::admission::MAX_BYTES,
                        )?;
                        let transformed = service_rollover::ServiceRollover {
                            scope,
                            node: *node_id,
                            context,
                            anchor: &anchor,
                            guard: &guard,
                            operation: &self.fingerprint()?,
                            epoch: self
                                .plan
                                .capture
                                .plan
                                .witnesses
                                .intent
                                .authority(scope)?
                                .epoch(),
                            database: &image,
                            raft: raft.as_ref().map(|files| service_rollover::RaftInput {
                                files,
                                log: log.as_deref().unwrap_or_default(),
                                node_lock: lock.as_deref().unwrap_or_default(),
                            }),
                        }
                        .transform(signer)?;
                        let mut payloads = vec![
                            ("store.sqlite.lock", transformed.anchor),
                            ("store.sqlite", transformed.database),
                            ("store.admission.json", transformed.guard),
                        ];
                        if let Some(r) = transformed.raft {
                            payloads.extend([
                                ("node.lock", r.node_lock),
                                ("raft.sqlite", r.log),
                                ("predecessor.snapshot", r.predecessor_snapshot),
                            ]);
                        }
                        (
                            payloads,
                            Preservation::Service(Box::new(transformed.preservation)),
                        )
                    }
                };
                let epoch = self
                    .plan
                    .capture
                    .plan
                    .witnesses
                    .intent
                    .authority(&component.scope)?
                    .epoch();
                let content = ReceiptContent {
                    component: component.clone(),
                    epoch,
                    plan_sha384: self.plan.fingerprint()?,
                    preservation,
                    payloads: payloads
                        .iter()
                        .map(|(name, bytes)| Payload {
                            name: (*name).into(),
                            bytes: bytes.len() as u64,
                            sha384: crate::identity::fingerprint(bytes),
                        })
                        .collect(),
                };
                let proof = signer.sign(Purpose::TrustTransition, epoch, &content.frame()?)?;
                let receipt = Receipt {
                    version: FORMAT,
                    component: content.component,
                    epoch,
                    plan_sha384: content.plan_sha384,
                    preservation: content.preservation,
                    payloads: content.payloads,
                    proof,
                };
                receipt.verify(self, context)?;
                let output = self.plan.output(component)?;
                publish_component(output, self, receipt, &payloads, || {
                    captured.finish()?;
                    originals.finish()?;
                    self.plan
                        .capture
                        .plan
                        .witnesses
                        .intent
                        .validate_at(crate::identity::now())?;
                    Ok(())
                })
            })
    }
}
struct ReceiptContent {
    component: Component,
    epoch: u64,
    plan_sha384: String,
    preservation: Preservation,
    payloads: Vec<Payload>,
}
impl ReceiptContent {
    fn frame(&self) -> Result<Vec<u8>> {
        bounded_encoding(&(
            RECEIPT_DOMAIN,
            FORMAT,
            &self.component,
            self.epoch,
            &self.plan_sha384,
            &self.preservation,
            &self.payloads,
        ))
    }
}
impl Receipt {
    fn verify(&self, permit: &Permit, context: &Context) -> Result<()> {
        if self.version != FORMAT
            || self.component.kind != self.preservation.kind()
            || self.plan_sha384 != permit.plan.fingerprint()?
            || self.proof.node_id != self.component.node_id
            || self.epoch
                != permit
                    .plan
                    .capture
                    .plan
                    .witnesses
                    .intent
                    .authority(&self.component.scope)?
                    .epoch()
        {
            return Err("invalid component transformation receipt");
        }
        permit.plan.output(&self.component)?;
        let specification = payload_spec(&self.preservation);
        if self.payloads.len() != specification.len() {
            return Err("invalid transformed payload count");
        }
        for (i, payload) in self.payloads.iter().enumerate() {
            if payload.name != specification[i].0
                || !staging::canonical_hash(&payload.sha384)
                || payload.bytes > specification[i].1
            {
                return Err("invalid transformed payload map");
            }
        }
        context
            .keys(&self.component.scope)?
            .successor
            .verify_current(
                Purpose::TrustTransition,
                self.epoch,
                &ReceiptContent {
                    component: self.component.clone(),
                    epoch: self.epoch,
                    plan_sha384: self.plan_sha384.clone(),
                    preservation: self.preservation.clone(),
                    payloads: self.payloads.clone(),
                }
                .frame()?,
                &self.proof,
            )
    }
}
fn publish_component(
    output: &Output,
    permit: &Permit,
    receipt: Receipt,
    payloads: &[(&str, Vec<u8>)],
    before_publish: impl FnOnce() -> Result<()>,
) -> Result<Status> {
    let (parent, observed) = staging::parent(&output.parent.path)?;
    if observed != output.parent {
        return Err("transformation output parent changed");
    }
    staging::absent_root(&output.root)?;
    let permit_sha384 = permit.fingerprint()?;
    let receipt_sha384 = witness::digest(&receipt)?;
    let random = crate::crypto::random::<16>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let name = CString::new(format!(
        ".keyloom-transform-{}-{random}",
        &permit_sha384[..16]
    ))
    .map_err(|_| "invalid transformation temporary name")?;
    rustix::fs::mkdirat(&parent, name.as_c_str(), Mode::from_raw_mode(0o700))
        .map_err(|_| "cannot create private transformation directory")?;
    let directory = staging::open_at(&parent, &name, true)?;
    let marker = Marker {
        version: FORMAT,
        phase: Phase::TransformedComponentNotActivated,
        permit_sha384: permit_sha384.clone(),
        receipt_sha384,
    };
    staging::write_new(
        &directory,
        crate::quarantine::MARKER,
        &bounded_encoding(&marker)?,
    )?;
    let ownership = staging::open_at(
        &directory,
        &staging::cstr(std::ffi::OsStr::new(crate::quarantine::MARKER))?,
        false,
    )?;
    ownership
        .try_lock_exclusive()
        .map_err(|_| "transformation directory is busy")?;
    directory
        .sync_all()
        .map_err(|_| "transformation marker directory durability unknown")?;
    parent
        .sync_all()
        .map_err(|_| "transformation temporary root durability unknown")?;
    for (name, bytes) in payloads {
        staging::write_new(&directory, name, bytes)?;
    }
    let manifest = Manifest {
        version: FORMAT,
        permit: permit.clone(),
        receipt,
    };
    staging::write_new(&directory, MANIFEST, &bounded_encoding(&manifest)?)?;
    directory
        .sync_all()
        .map_err(|_| "transformation directory durability unknown")?;
    before_publish()?;
    if staging::parent(&output.parent.path)?.1 != output.parent {
        return Err("transformation parent changed before publication");
    }
    staging::publish(
        &parent,
        &name,
        &staging::root_name(&output.root, &output.parent)?,
    )?;
    parent
        .sync_all()
        .map_err(|_| "transformation publication durability unknown; check recorded permit")?;
    inspect_output(
        &output.root,
        &permit_sha384,
        Some(&ownership),
        |observed, _| {
            if bounded_encoding(observed)? != bounded_encoding(&manifest)? {
                return Err("published transformed manifest changed");
            }
            status(&output.root, observed, true)
        },
    )
}
fn inspect_output<T>(
    root: &Path,
    expected_permit_sha384: &str,
    owned: Option<&File>,
    finish: impl FnOnce(&Manifest, &[Vec<u8>]) -> Result<T>,
) -> Result<T> {
    if !staging::canonical_hash(expected_permit_sha384) {
        return Err("transformation check requires recorded permit fingerprint");
    }
    let (parent, observed_parent) =
        staging::parent(root.parent().ok_or("invalid transformed root")?)?;
    let name = staging::cstr(root.file_name().ok_or("invalid transformed root")?)?;
    let root = observed_parent
        .path
        .join(root.file_name().ok_or("invalid transformed root")?);
    let directory = staging::open_at(&parent, &name, true)?;
    let meta = directory
        .metadata()
        .map_err(|_| "transformed directory metadata unavailable")?;
    if !meta.is_dir()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != rustix::process::geteuid().as_raw()
    {
        return Err("transformed directory must remain private and operator-owned");
    }
    let ownership = staging::open_at(
        &directory,
        &staging::cstr(std::ffi::OsStr::new(crate::quarantine::MARKER))?,
        false,
    )?;
    if let Some(owned) = owned {
        if !same_file(
            &owned
                .metadata()
                .map_err(|_| "transformation ownership unavailable")?,
            &ownership
                .metadata()
                .map_err(|_| "transformation ownership unavailable")?,
        ) {
            return Err("transformation ownership changed");
        }
    } else {
        ownership
            .try_lock_exclusive()
            .map_err(|_| "transformed component is busy")?;
    }
    let marker_bytes = staging::bounded(&directory, crate::quarantine::MARKER, 32768)?;
    let manifest_bytes = staging::bounded(&directory, MANIFEST, LIMIT)?;
    let marker: Marker = serde_json::from_slice(&marker_bytes)
        .map_err(|_| "invalid transformation quarantine marker")?;
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| "invalid transformed component manifest")?;
    if marker.version != FORMAT
        || marker.phase != Phase::TransformedComponentNotActivated
        || manifest.version != FORMAT
        || marker.permit_sha384 != expected_permit_sha384
        || manifest.permit.fingerprint()? != expected_permit_sha384
        || marker.receipt_sha384 != witness::digest(&manifest.receipt)?
    {
        return Err("transformed component differs from recorded permit or receipt");
    }
    let context = manifest.permit.plan.shape()?;
    manifest.permit.authorized(&context)?;
    manifest.receipt.verify(&manifest.permit, &context)?;
    let output = manifest.permit.plan.output(&manifest.receipt.component)?;
    if output.root != root || output.parent != observed_parent {
        return Err("transformed output location differs from approved binding");
    }
    let mut payloads = Vec::new();
    for payload in &manifest.receipt.payloads {
        let bytes = staging::bounded(&directory, &payload.name, payload.bytes)?;
        if bytes.len() as u64 != payload.bytes
            || crate::identity::fingerprint(&bytes) != payload.sha384
        {
            return Err("transformed payload differs from receipt");
        }
        payloads.push(bytes);
    }
    let result = finish(&manifest, &payloads)?;
    for payload in &manifest.receipt.payloads {
        let bytes = staging::bounded(&directory, &payload.name, payload.bytes)?;
        if bytes.len() as u64 != payload.bytes
            || crate::identity::fingerprint(&bytes) != payload.sha384
        {
            return Err("transformed payload changed during verification");
        }
    }
    let mut expected = BTreeSet::from([crate::quarantine::MARKER.to_owned(), MANIFEST.into()]);
    expected.extend(manifest.receipt.payloads.iter().map(|p| p.name.clone()));
    let entries = std::fs::read_dir(&root)
        .map_err(|_| "transformed directory listing unavailable")?
        .take(expected.len() + 1)
        .map(|e| {
            e.map_err(|_| "transformed directory entry unavailable")?
                .file_name()
                .into_string()
                .map_err(|_| "invalid transformed entry name")
        })
        .collect::<Result<BTreeSet<_>>>()?;
    let current = std::fs::symlink_metadata(&root).map_err(|_| "transformed output disappeared")?;
    if expected != entries
        || !same_file(&meta, &current)
        || !current.is_dir()
        || current.permissions().mode() & 0o077 != 0
        || current.uid() != meta.uid()
        || staging::bounded(&directory, crate::quarantine::MARKER, 32768)? != marker_bytes
        || staging::bounded(&directory, MANIFEST, LIMIT)? != manifest_bytes
        || staging::parent(&observed_parent.path)?.1 != observed_parent
        || !same_file(
            &ownership
                .metadata()
                .map_err(|_| "transformed ownership unavailable")?,
            &staging::open_at(
                &directory,
                &staging::cstr(std::ffi::OsStr::new(crate::quarantine::MARKER))?,
                false,
            )?
            .metadata()
            .map_err(|_| "transformed ownership unavailable")?,
        )
    {
        return Err("transformed output custody changed during verification");
    }
    Ok(result)
}
fn verify_component(
    report: &InstallationReport,
    context: &Context,
    sources: &mut Sources,
    manifest: &Manifest,
    payloads: &[Vec<u8>],
) -> Result<()> {
    let component = &manifest.receipt.component;
    let artifact = report
        .derived_plan
        .artifacts
        .iter()
        .find(|a| Component::artifact(a) == *component)
        .ok_or("transformed component missing from captured graph")?;
    let preserved = match artifact {
        Artifact::LocalAudit {
            descriptor,
            scope,
            node_id,
            storage_cipher,
        } => {
            let anchor =
                sources.captured_bytes(&descriptor.directory.join("denials.lock"), 65536)?;
            let state = sources
                .captured_bytes(&descriptor.directory.join("denials.json"), 5 * 1024 * 1024)?;
            let guard = sources.captured_bytes(
                &descriptor.directory.join("denials.admission.json"),
                crate::admission::MAX_BYTES,
            )?;
            Preservation::LocalAudit(
                LocalRollover {
                    descriptor,
                    scope,
                    node: *node_id,
                    cipher: *storage_cipher,
                    context,
                    anchor: &anchor,
                    guard: &guard,
                    operation: &manifest.permit.fingerprint()?,
                    epoch: manifest
                        .permit
                        .plan
                        .capture
                        .plan
                        .witnesses
                        .intent
                        .authority(scope)?
                        .epoch(),
                    state: &state,
                }
                .verify(&payloads[0], &payloads[2], &payloads[1])?,
            )
        }
        Artifact::Receiver {
            database,
            source_scope,
            receiver_scope,
            receiver_node,
            limits,
            retention,
        } => {
            let anchor = sources.captured_bytes(&database.with_extension("audit.lock"), 65536)?;
            let image = sources.captured_bytes(database, MAX_FILE_BYTES)?;
            let guard = sources.captured_bytes(
                &crate::admission::path(database),
                crate::admission::MAX_BYTES,
            )?;
            Preservation::Receiver(
                ReceiverRollover {
                    input: ReceiverInspection {
                        database,
                        source_scope,
                        receiver_scope,
                        receiver_node: *receiver_node,
                        limits: *limits,
                        retention: retention.as_ref(),
                        expected_database_id: context
                            .expectations
                            .receivers
                            .get(database)
                            .map(String::as_str),
                    },
                    context,
                    anchor: &anchor,
                    guard: &guard,
                    operation: &manifest.permit.fingerprint()?,
                    epoch: manifest
                        .permit
                        .plan
                        .capture
                        .plan
                        .witnesses
                        .intent
                        .authority(receiver_scope)?
                        .epoch(),
                    database: &image,
                }
                .verify(&payloads[0], &payloads[2], &payloads[1])?,
            )
        }
        Artifact::Service {
            database,
            scope,
            node_id,
            raft,
        } => {
            let anchor = sources.captured_bytes(&database.with_extension("sqlite.lock"), 65536)?;
            let image = sources.captured_bytes(database, MAX_FILE_BYTES)?;
            let log = raft
                .as_ref()
                .map(|r| {
                    sources.captured_bytes(&r.config.directory.join("raft.sqlite"), MAX_FILE_BYTES)
                })
                .transpose()?;
            let lock = raft
                .as_ref()
                .map(|r| sources.captured_bytes(&r.config.directory.join("node.lock"), 65536))
                .transpose()?;
            let guard = sources.captured_bytes(
                &crate::admission::path(database),
                crate::admission::MAX_BYTES,
            )?;
            let output = |index: usize| {
                payloads
                    .get(index)
                    .map(Vec::as_slice)
                    .ok_or("missing transformed service payload")
            };
            let Preservation::Service(details) = &manifest.receipt.preservation else {
                return Err("service preservation subtype mismatch");
            };
            if details.raft.is_some() != raft.is_some() {
                return Err("service cluster subtype mismatch");
            }
            Preservation::Service(Box::new(
                service_rollover::ServiceRollover {
                    scope,
                    node: *node_id,
                    context,
                    anchor: &anchor,
                    guard: &guard,
                    operation: &manifest.permit.fingerprint()?,
                    epoch: manifest
                        .permit
                        .plan
                        .capture
                        .plan
                        .witnesses
                        .intent
                        .authority(scope)?
                        .epoch(),
                    database: &image,
                    raft: raft.as_ref().map(|files| service_rollover::RaftInput {
                        files,
                        log: log.as_deref().unwrap_or_default(),
                        node_lock: lock.as_deref().unwrap_or_default(),
                    }),
                }
                .verify(
                    output(0)?,
                    output(2)?,
                    output(1)?,
                    if raft.is_some() {
                        Some(service_rollover::RaftOutput {
                            node_lock: output(3)?,
                            log: output(4)?,
                            predecessor_snapshot: output(5)?,
                        })
                    } else {
                        None
                    },
                )?,
            ))
        }
    };
    if preserved != manifest.receipt.preservation {
        return Err("transformed preservation receipt mismatch");
    }
    Ok(())
}
/// Historical verification requires the immutable predecessor capture, but no
/// original service files, original locks or private signing credentials.
pub fn check(
    installation: &Installation,
    root: &Path,
    expected_permit_sha384: &str,
) -> Result<Status> {
    inspect_output(root, expected_permit_sha384, None, |manifest, payloads| {
        let plan = &manifest.permit.plan;
        staging::inspect_with(
            installation,
            &plan.capture.plan.root,
            &plan.capture.fingerprint()?,
            |capture, report, context, sources| {
                if capture.fingerprint()? != plan.capture.fingerprint()? {
                    return Err("transformed predecessor capture changed");
                }
                plan.graph(&report)?;
                manifest.permit.authorized(context)?;
                manifest.receipt.verify(&manifest.permit, context)?;
                verify_component(&report, context, sources, manifest, payloads)?;
                let component = &manifest.receipt.component;
                status(
                    &manifest.permit.plan.output(component)?.root,
                    manifest,
                    false,
                )
            },
        )
    })
}
