//! Complete stopped-artifact graph preparation. Nothing is retired or activated.
use super::*;
use std::io::Write;
pub mod quiescence;
pub mod successor_configuration;
pub mod successor_layout;

const VERSION: u32 = 2;
const BOUND: u64 = 32 * 1024 * 1024;
const DOMAIN: &str = "keyloom:prepared-graph-approval:v2";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedComponent {
    pub component: Component,
    pub directory: staging::Parent,
    pub admission: crate::admission::Binding,
    pub receipt_sha384: String,
    pub manifest_sha384: String,
    pub marker_sha384: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub scope: String,
    pub epoch: u64,
    pub current_sha384: String,
    pub successor_sha384: String,
    pub recipient_id: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub components: Vec<PreparedComponent>,
    pub authorities: Vec<Authority>,
    pub common_checkpoints: Vec<checkpoint::CommonCheckpoint>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub version: u32,
    pub permit: Permit,
    pub observed_at: u64,
    pub evidence: Evidence,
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
pub struct Prepared {
    pub version: u32,
    pub draft: Draft,
    pub approvals: Vec<Approval>,
}
#[derive(Serialize)]
pub struct Verification {
    pub version: u32,
    pub phase: &'static str,
    pub prepared_sha384: String,
    pub components: usize,
    pub common_checkpoints: usize,
    pub source_freshness_verified: bool,
    pub source_fenced: bool,
    pub activated: bool,
    pub runtime_configuration_generated: bool,
}
fn encoding(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "preparation encoding failed")?;
    if bytes.len() as u64 > BOUND {
        return Err("preparation artifact exceeds byte bounds");
    }
    Ok(bytes)
}
fn role(role: ApprovalRole) -> u8 {
    match role {
        ApprovalRole::PreviousApproval => 0,
        ApprovalRole::SuccessorPossession => 1,
    }
}
fn moment(draft: &Draft, observed_at: u64) -> Result<()> {
    let intent = &draft.permit.plan.capture.plan.witnesses.intent;
    if observed_at < draft.observed_at
        || observed_at < intent.created_at.saturating_sub(30)
        || observed_at >= intent.expires_at
        || observed_at > crate::identity::now().saturating_add(30)
    {
        return Err("preparation observation is outside the witnessed operation");
    }
    Ok(())
}

// Hold every marker before reading any component. Sources keeps open payload
// descriptors and hashes for the final cross-component custody check.
fn graph<T>(
    permit: &Permit,
    report: &InstallationReport,
    context: &Context,
    captured: &mut Sources,
    finish: impl FnOnce(Evidence, &mut Sources) -> Result<T>,
) -> Result<T> {
    graph_with_outputs(
        permit,
        report,
        context,
        captured,
        |evidence, captured, _| finish(evidence, captured),
    )
}
fn graph_with_outputs<T>(
    permit: &Permit,
    report: &InstallationReport,
    context: &Context,
    captured: &mut Sources,
    finish: impl FnOnce(Evidence, &mut Sources, &mut Sources) -> Result<T>,
) -> Result<T> {
    permit.plan.graph(report)?;
    permit.authorized(context)?;
    let mut custody = Sources::prepared_outputs(
        permit
            .plan
            .outputs
            .iter()
            .map(|o| o.root.join(crate::quarantine::MARKER))
            .collect(),
    )?;
    let permit_hash = permit.fingerprint()?;
    let mut components = Vec::new();
    let mut observations = Vec::new();
    let mut directories = Vec::new();
    for output in &permit.plan.outputs {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&output.root)
            .map_err(|_| "prepared output directory unavailable")?;
        let metadata = directory
            .metadata()
            .map_err(|_| "prepared directory metadata unavailable")?;
        if metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != rustix::process::geteuid().as_raw()
        {
            return Err("prepared output directory custody is invalid");
        }
        let marker = output.root.join(crate::quarantine::MARKER);
        let owner = custody
            .locks
            .iter()
            .find(|l| l.path == marker)
            .ok_or("prepared output ownership missing")?
            .file
            .try_clone()
            .map_err(|_| "prepared output ownership unavailable")?;
        let component = inspect_output(
            &output.root,
            &permit_hash,
            Some(&owner),
            |manifest, payloads| {
                verify_component(report, context, captured, manifest, payloads)?;
                let marker_bytes = custody.read(&marker, 32768)?;
                let manifest_bytes = custody.read(&output.root.join(MANIFEST), LIMIT)?;
                for payload in &manifest.receipt.payloads {
                    let bytes = custody.read(&output.root.join(&payload.name), payload.bytes)?;
                    if bytes.len() as u64 != payload.bytes
                        || crate::identity::fingerprint(&bytes) != payload.sha384
                    {
                        return Err("prepared output changed while acquiring graph custody");
                    }
                }
                if let Preservation::Service(service) = &manifest.receipt.preservation {
                    if let Some(raft) = &service.raft {
                        let baseline = report
                            .inspection
                            .raft_observations
                            .iter()
                            .find(|r| {
                                r.scope == output.component.scope
                                    && r.node_id == output.component.node_id
                            })
                            .ok_or("prepared Raft component has no captured checkpoint")?;
                        observations.push(checkpoint::RaftObservation {
                            scope: baseline.scope.clone(),
                            node_id: baseline.node_id,
                            manifest_sha384: raft.after_manifest_sha384.clone(),
                            trust_sha384: context
                                .keys(&baseline.scope)?
                                .successor
                                .trust_digest()
                                .into(),
                            identity_policy: baseline.identity_policy.clone(),
                            applied_index: raft.applied_index,
                            commit_index: baseline.commit_index,
                            last_index: baseline.last_index,
                            applied_term: raft.applied_term,
                            hard_term: raft.hard_term,
                            state_version: baseline.state_version,
                            logical_sequence: service.logical_sequence,
                            logical_digest: service.after_content_sha384.clone(),
                        });
                    }
                }
                let admission = crate::admission::Guard::parse(
                    payloads
                        .get(2)
                        .ok_or("prepared admission payload missing")?,
                )?
                .content
                .binding;
                Ok(PreparedComponent {
                    admission,
                    component: output.component.clone(),
                    directory: staging::Parent {
                        path: output.root.clone(),
                        device: metadata.dev(),
                        inode: metadata.ino(),
                        uid: metadata.uid(),
                    },
                    receipt_sha384: witness::digest(&manifest.receipt)?,
                    manifest_sha384: crate::identity::fingerprint(&manifest_bytes),
                    marker_sha384: crate::identity::fingerprint(&marker_bytes),
                })
            },
        )?;
        directories.push((directory, metadata, output));
        components.push(component);
    }
    let instances = components
        .iter()
        .map(|c: &PreparedComponent| &c.admission.instance_id)
        .collect::<BTreeSet<_>>();
    if instances.len() != components.len() {
        return Err("prepared roots must have unique admission instances");
    }
    let common_checkpoints = checkpoint::common(&observations, &context.successor_view()?)?;
    if common_checkpoints.len() != report.inspection.common_checkpoints.len() {
        return Err("prepared graph lost a captured consensus cohort");
    }
    let mut authorities = Vec::new();
    for scope in &permit.plan.capture.plan.scopes {
        let keys = context.keys(&scope.scope)?;
        authorities.push(Authority {
            scope: scope.scope.clone(),
            epoch: permit
                .plan
                .capture
                .plan
                .witnesses
                .intent
                .authority(&scope.scope)?
                .epoch(),
            current_sha384: keys.current.trust_digest().into(),
            successor_sha384: keys.successor.trust_digest().into(),
            recipient_id: keys.recipient_id.clone(),
        });
    }
    authorities.sort_by(|a, b| a.scope.cmp(&b.scope));
    let evidence = Evidence {
        components,
        authorities,
        common_checkpoints,
    };
    let validate = |custody: &mut Sources| -> Result<()> {
        custody.finish()?;
        for input in &custody.files {
            if input
                .file
                .metadata()
                .map_err(|_| "prepared input unavailable")?
                .uid()
                != rustix::process::geteuid().as_raw()
            {
                return Err("prepared input ownership changed");
            }
        }
        for (directory, metadata, output) in &directories {
            let current = std::fs::symlink_metadata(&output.root)
                .map_err(|_| "prepared output disappeared")?;
            let held = directory
                .metadata()
                .map_err(|_| "prepared directory unavailable")?;
            if !same_file(metadata, &held)
                || !same_file(&held, &current)
                || !current.is_dir()
                || current.permissions().mode() & 0o077 != 0
                || current.uid() != metadata.uid()
                || staging::parent(&output.parent.path)?.1 != output.parent
            {
                return Err("prepared graph directory custody changed");
            }
        }
        Ok(())
    };
    validate(&mut custody)?;
    let result = finish(evidence, captured, &mut custody)?;
    validate(&mut custody)?;
    Ok(result)
}
impl Draft {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, BOUND)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn shape(&self, context: &Context) -> Result<()> {
        encoding(self)?;
        if self.version != VERSION
            || self.evidence.components.len() != self.permit.plan.outputs.len()
            || self.evidence.authorities.len() != self.permit.plan.capture.plan.scopes.len()
            || self.evidence.common_checkpoints.len() > 16
        {
            return Err("invalid prepared graph draft");
        }
        for (component, output) in self
            .evidence
            .components
            .iter()
            .zip(&self.permit.plan.outputs)
        {
            let kind = match output.component.kind {
                Kind::Service => crate::admission::Kind::Service,
                Kind::LocalAudit => crate::admission::Kind::LocalAudit,
                Kind::Receiver => crate::admission::Kind::Receiver,
            };
            component.admission.validate(
                kind,
                &output.component.scope,
                output.component.node_id,
            )?;
            if component.component != output.component
                || component.directory.path != output.root
                || !staging::canonical_hash(&component.receipt_sha384)
                || !staging::canonical_hash(&component.manifest_sha384)
                || !staging::canonical_hash(&component.marker_sha384)
            {
                return Err("prepared component binding differs from transformation plan");
            }
        }
        moment(self, self.observed_at)?;
        self.permit.authorized(context)
    }
    pub fn create(installation: &Installation, permit: Permit) -> Result<Self> {
        permit
            .plan
            .with_current(installation, |report, context, captured, _| {
                graph(&permit, report, context, captured, |evidence, _| {
                    let draft = Self {
                        version: VERSION,
                        permit: permit.clone(),
                        observed_at: crate::identity::now(),
                        evidence,
                    };
                    draft.shape(context)?;
                    Ok(draft)
                })
            })
    }
    fn with_current<T>(
        &self,
        installation: &Installation,
        finish: impl FnOnce(&Context, &InstallationReport) -> Result<T>,
    ) -> Result<T> {
        self.permit
            .plan
            .with_current(installation, |report, context, captured, _| {
                self.shape(context)?;
                graph(&self.permit, report, context, captured, |evidence, _| {
                    if evidence != self.evidence {
                        return Err("prepared graph differs from approved draft");
                    }
                    finish(context, report)
                })
            })
    }
}
fn approval_frame(
    draft: &Draft,
    scope: &str,
    epoch: u64,
    approval_role: ApprovalRole,
    observed_at: u64,
) -> Result<Vec<u8>> {
    encoding(&(
        DOMAIN,
        VERSION,
        draft.fingerprint()?,
        scope,
        epoch,
        approval_role,
        observed_at,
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
        draft.with_current(installation, |context, _| {
            let keys = context.keys(signer.scope())?;
            let trust = if approval_role == ApprovalRole::PreviousApproval {
                &keys.current
            } else {
                &keys.successor
            };
            if signer.verifier().trust_digest() != trust.trust_digest()
                || signer.audit_recipient().id() != keys.recipient_id
            {
                return Err("preparation signer differs from approved role");
            }
            let epoch = draft
                .permit
                .plan
                .capture
                .plan
                .witnesses
                .intent
                .authority(signer.scope())?
                .epoch();
            let observed_at = crate::identity::now();
            let frame = approval_frame(draft, signer.scope(), epoch, approval_role, observed_at)?;
            let approval = Self {
                version: VERSION,
                draft_sha384: draft.fingerprint()?,
                scope: signer.scope().into(),
                epoch,
                role: approval_role,
                observed_at,
                proof: signer.sign(Purpose::TrustTransition, epoch, &frame)?,
            };
            approval.verify(draft, context)?;
            Ok(approval)
        })
    }
    fn verify(&self, draft: &Draft, context: &Context) -> Result<()> {
        if self.version != VERSION
            || self.draft_sha384 != draft.fingerprint()?
            || self.epoch
                != draft
                    .permit
                    .plan
                    .capture
                    .plan
                    .witnesses
                    .intent
                    .authority(&self.scope)?
                    .epoch()
        {
            return Err("preparation approval differs from exact draft");
        }
        moment(draft, self.observed_at)?;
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
impl Prepared {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, BOUND)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn authorized(&self, context: &Context) -> Result<()> {
        self.draft.shape(context)?;
        if self.version != VERSION || self.approvals.is_empty() || self.approvals.len() > 128 {
            return Err("invalid prepared graph approval set");
        }
        let mut seen = BTreeSet::new();
        for approval in &self.approvals {
            approval.verify(&self.draft, context)?;
            if !seen.insert((
                approval.scope.clone(),
                role(approval.role),
                approval.proof.node_id,
            )) {
                return Err("duplicate prepared graph approval");
            }
        }
        for scope in &self.draft.permit.plan.capture.plan.scopes {
            let keys = context.keys(&scope.scope)?;
            for (role, trust) in [(0, &keys.current), (1, &keys.successor)] {
                for node in trust.node_ids() {
                    if !seen.contains(&(scope.scope.clone(), role, node)) {
                        return Err("prepared graph requires exact old and successor rosters");
                    }
                }
            }
        }
        Ok(())
    }
    pub fn finish(
        installation: &Installation,
        draft: Draft,
        mut approvals: Vec<Approval>,
        path: &Path,
    ) -> Result<Verification> {
        let (_, location) =
            staging::parent(path.parent().ok_or("invalid prepared record parent")?)?;
        let normalized = location
            .path
            .join(path.file_name().ok_or("invalid prepared record filename")?);
        let path = normalized.as_path();
        approvals.sort_by_key(|a| (a.scope.clone(), role(a.role), a.proof.node_id));
        let prepared = Self {
            version: VERSION,
            draft,
            approvals,
        };
        let bytes = encoding(&prepared)?;
        // A durable completed record can be reconciled after its witness expires
        // or originals are unavailable. This is historical verification only.
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err("existing prepared record must remain private");
                }
                let existing = Self::load(path)?;
                if existing.fingerprint()? != prepared.fingerprint()? {
                    return Err("existing prepared record differs from completed operation");
                }
                let (_, parent) =
                    staging::parent(path.parent().ok_or("invalid prepared record parent")?)?;
                if path.parent() != Some(parent.path.as_path()) {
                    return Err("prepared record parent must be canonical");
                }
                let verified = existing.check(installation, &prepared.fingerprint()?)?;
                File::open(path)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| "prepared record synchronization remains uncertain")?;
                File::open(&parent.path)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| "prepared record directory sync is uncertain")?;
                if staging::parent(&parent.path)?.1 != parent {
                    return Err("prepared record parent changed");
                }
                return Ok(verified);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("prepared record path unavailable"),
        }
        prepared
            .draft
            .with_current(installation, |context, report| {
                prepared.authorized(context)?;
                let (_, parent) =
                    staging::parent(path.parent().ok_or("invalid prepared record parent")?)?;
                if path.parent() != Some(parent.path.as_path()) {
                    return Err("prepared record parent must be canonical");
                }
                staging::overlaps(path, report)?;
                if path.starts_with(&prepared.draft.permit.plan.capture.plan.root)
                    || prepared
                        .draft
                        .permit
                        .plan
                        .outputs
                        .iter()
                        .any(|o| path.starts_with(&o.root))
                {
                    return Err("prepared record must be outside the artifact graph");
                }
                prepared
                    .draft
                    .permit
                    .plan
                    .capture
                    .plan
                    .witnesses
                    .intent
                    .validate_at(crate::identity::now())?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)
                    .map_err(|_| {
                        "prepared record publication refused existing or unavailable path"
                    })?;
                file.write_all(&bytes)
                    .and_then(|_| file.sync_all())
                    .map_err(|_| "prepared record publication is uncertain; preserve the file")?;
                File::open(&parent.path)
                    .and_then(|f| f.sync_all())
                    .map_err(|_| "prepared record directory sync is uncertain")?;
                if staging::parent(&parent.path)?.1 != parent {
                    return Err("prepared record parent changed");
                }
                prepared
                    .draft
                    .permit
                    .plan
                    .capture
                    .plan
                    .witnesses
                    .intent
                    .validate_at(crate::identity::now())?;
                Ok(())
            })?;
        prepared.verification(true)
    }
    pub fn check(
        &self,
        installation: &Installation,
        expected_sha384: &str,
    ) -> Result<Verification> {
        if !staging::canonical_hash(expected_sha384) || self.fingerprint()? != expected_sha384 {
            return Err("prepared graph differs from recorded fingerprint");
        }
        let permit = &self.draft.permit;
        staging::inspect_with(
            installation,
            &permit.plan.capture.plan.root,
            &permit.plan.capture.fingerprint()?,
            |capture, report, context, captured| {
                if capture.fingerprint()? != permit.plan.capture.fingerprint()? {
                    return Err("prepared predecessor capture changed");
                }
                self.authorized(context)?;
                graph(permit, &report, context, captured, |evidence, _| {
                    if evidence != self.draft.evidence {
                        return Err("prepared graph differs from approved draft");
                    }
                    self.verification(false)
                })
            },
        )
    }
    fn verification(&self, fresh: bool) -> Result<Verification> {
        Ok(Verification {
            version: VERSION,
            phase: "prepared-artifact-graph-not-retired",
            prepared_sha384: self.fingerprint()?,
            components: self.draft.evidence.components.len(),
            common_checkpoints: self.draft.evidence.common_checkpoints.len(),
            source_freshness_verified: fresh,
            source_fenced: false,
            activated: false,
            runtime_configuration_generated: false,
        })
    }
}
