//! Full-successor-roster approval of an exact public configuration observation.
//! Approval does not establish private credential possession or local readiness.
use super::*;
use quiescence::retirement::{public::PinnedRole, Certificate};

const VERSION: u32 = 1;
const LIMIT: u64 = 64 * 1024 * 1024;
const DOMAIN: &str = "keyloom:successor-configuration-approval:v1";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicFile {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha384: String,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialReference {
    pub component: PathBuf,
    pub role: String,
    pub path: PathBuf,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub configuration_sha384: String,
    pub files: Vec<PublicFile>,
    pub private_references_not_read: Vec<CredentialReference>,
}
impl Snapshot {
    fn observed(report: &ConfigurationInspection) -> Self {
        let mut files: Vec<_> = report
            .configuration
            .inspection
            .files
            .iter()
            .map(|f| PublicFile {
                path: f.path.clone(),
                bytes: f.bytes,
                sha384: f.sha384.clone(),
            })
            .collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let mut references: Vec<_> = report
            .configuration
            .private_references_not_read
            .iter()
            .map(|r| CredentialReference {
                component: r.component.clone(),
                role: r.role.into(),
                path: r.path.clone(),
            })
            .collect();
        references.sort();
        Self {
            configuration_sha384: report.configuration.installation_sha384.clone(),
            files,
            private_references_not_read: references,
        }
    }
    fn validate(&self, installation: &Installation) -> Result<()> {
        if self.configuration_sha384 != witness::digest(installation)?
            || self.files.is_empty()
            || self.files.len() > MAX_FILES
            || self.files.windows(2).any(|p| p[0].path >= p[1].path)
            || self.private_references_not_read.len() > 128
            || self
                .private_references_not_read
                .windows(2)
                .any(|p| p[0] >= p[1])
        {
            return Err("invalid successor configuration snapshot bounds or ordering");
        }
        let mut bytes = 0_u64;
        for file in &self.files {
            if !file.path.is_absolute()
                || !staging::canonical_hash(&file.sha384)
                || file.bytes > MAX_FILE_BYTES
            {
                return Err("invalid successor configuration public file pin");
            }
            bytes = bytes
                .checked_add(file.bytes)
                .filter(|b| *b <= MAX_TOTAL_BYTES)
                .ok_or("successor configuration public file budget exceeded")?;
        }
        for pin in installation.services.iter().chain(&installation.receivers) {
            if !self
                .files
                .iter()
                .any(|f| f.path == pin.file && f.sha384 == pin.sha384)
            {
                return Err(
                    "successor configuration snapshot omitted a component configuration pin",
                );
            }
        }
        for reference in &self.private_references_not_read {
            if !reference.component.is_absolute()
                || !reference.path.is_absolute()
                || !matches!(
                    reference.role.as_str(),
                    "machine-signing-key"
                        | "raft-tls-key"
                        | "publisher-tls-key"
                        | "receiver-tls-key"
                )
                || self.files.iter().any(|f| f.path == reference.path)
            {
                return Err("invalid successor private credential reference");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub version: u32,
    pub retirement: Certificate,
    pub proposed: Installation,
    pub snapshot: Snapshot,
    pub nonce: String,
    pub created_at: u64,
    pub expires_at: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub version: u32,
    pub draft_sha384: String,
    pub scope: String,
    pub node_id: u64,
    pub epoch: u64,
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
pub struct PublicVerification {
    pub result: &'static str,
    pub permit_sha384: String,
    pub approvals_verified: usize,
    pub configuration_authorized: bool,
    pub actual_sources_inspected: bool,
    pub private_credentials_verified: bool,
    pub ready: bool,
    pub activated: bool,
}
fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "successor configuration encoding failed")?;
    if bytes.len() as u64 > LIMIT {
        return Err("successor configuration artifact exceeds bounds");
    }
    Ok(bytes)
}
impl Draft {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    /// Resolve a new observation/approval artifact outside all lifecycle data
    /// roots and public/private configuration inputs. Does not create a file.
    pub fn artifact_path(&self, requested: &Path) -> Result<PathBuf> {
        let parent = staging::parent(
            requested
                .parent()
                .ok_or("invalid configuration artifact parent")?,
        )?
        .1;
        let path = parent.path.join(
            requested
                .file_name()
                .ok_or("invalid configuration artifact filename")?,
        );
        let prepared = self.prepared();
        let capture = &prepared.draft.permit.plan.capture.plan.root;
        let protected_roots = self
            .retirement
            .permit
            .draft
            .directories
            .iter()
            .map(|d| &d.path)
            .chain(
                prepared
                    .draft
                    .evidence
                    .components
                    .iter()
                    .map(|c| &c.directory.path),
            )
            .chain(std::iter::once(capture));
        for root in protected_roots {
            if path.starts_with(root)
                || std::fs::canonicalize(root).is_ok_and(|r| path.starts_with(r))
            {
                return Err("configuration artifacts must remain outside source, capture and successor roots");
            }
        }
        let same_location = |input: &Path| {
            input == path
                || input
                    .parent()
                    .and_then(|parent| parent.canonicalize().ok())
                    .zip(input.file_name())
                    .is_some_and(|(parent, name)| parent.join(name) == path)
        };
        if self.snapshot.files.iter().any(|f| same_location(&f.path))
            || self
                .snapshot
                .private_references_not_read
                .iter()
                .any(|r| same_location(&r.path))
        {
            return Err(
                "configuration artifacts cannot replace public or private configuration inputs",
            );
        }
        Ok(path)
    }
    pub(super) fn prepared(&self) -> &Prepared {
        &self
            .retirement
            .permit
            .draft
            .quiescence
            .permit
            .draft
            .prepared
    }
    pub(super) fn context(&self) -> Result<Context> {
        self.prepared().draft.permit.plan.capture.plan.context()
    }
    fn component(&self, scope: &str, node: u64) -> Result<&Component> {
        self.prepared()
            .draft
            .evidence
            .components
            .iter()
            .find(|c| c.component.scope == scope && c.component.node_id == node)
            .map(|c| &c.component)
            .ok_or("configuration approval identity has no prepared component")
    }
    fn validate(&self) -> Result<Context> {
        encoded(self)?;
        if self.version != VERSION
            || self.nonce.len() != 32
            || !self
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !self
                .expires_at
                .checked_sub(self.created_at)
                .is_some_and(|d| (60..=3600).contains(&d))
            || self.created_at > crate::identity::now().saturating_add(30)
        {
            return Err("invalid successor configuration approval window or nonce");
        }
        self.snapshot.validate(&self.proposed)?;
        let context = self.context()?;
        let hash = self.retirement.fingerprint()?;
        let (scope, keys) = context
            .scopes
            .first_key_value()
            .ok_or("empty successor configuration authority")?;
        let node = *keys
            .successor
            .node_ids()
            .first()
            .ok_or("empty successor configuration roster")?;
        // One call authenticates the complete historical chain and every scope,
        // not merely the locally pinned scope. External pins are checked below.
        self.retirement.check_public(
            &hash,
            &keys.successor,
            self.component(scope, node)?,
            &keys.recipient_id,
            PinnedRole::Successor,
        )?;
        Ok(context)
    }
    fn pin(
        &self,
        context: &Context,
        trust: &crate::integrity::Trust,
        component: &Component,
        recipient: &str,
    ) -> Result<()> {
        let keys = context.keys(&component.scope)?;
        if trust.scope() != component.scope
            || trust.trust_digest() != keys.successor.trust_digest()
            || recipient != keys.recipient_id
            || !trust.node_ids().contains(&component.node_id)
            || !self
                .prepared()
                .draft
                .evidence
                .components
                .iter()
                .any(|c| &c.component == component)
        {
            return Err("configuration authority differs from independent successor trust, component or recipient");
        }
        Ok(())
    }
    fn current(&self, original: &Installation) -> Result<Context> {
        let context = self.validate()?;
        let prepared = self.prepared();
        let report = prepared.inspect_successor_configuration(
            original,
            &self.proposed,
            &prepared.fingerprint()?,
        )?;
        if Snapshot::observed(&report) != self.snapshot {
            return Err("successor configuration observation differs from approved snapshot");
        }
        Ok(context)
    }
    pub fn create(
        original: &Installation,
        retirement: Certificate,
        expected_retirement: &str,
        proposed: Installation,
        seconds: u64,
    ) -> Result<Self> {
        if !staging::canonical_hash(expected_retirement)
            || retirement.fingerprint()? != expected_retirement
            || !(60..=3600).contains(&seconds)
        {
            return Err("invalid retirement pin or successor configuration duration");
        }
        let prepared = &retirement.permit.draft.quiescence.permit.draft.prepared;
        let observed = prepared.inspect_successor_configuration(
            original,
            &proposed,
            &prepared.fingerprint()?,
        )?;
        let now = crate::identity::now();
        let draft = Self {
            version: VERSION,
            retirement,
            proposed,
            snapshot: Snapshot::observed(&observed),
            nonce: crate::crypto::random::<16>()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            created_at: now,
            expires_at: now
                .checked_add(seconds)
                .ok_or("configuration expiry overflow")?,
        };
        draft.validate()?;
        Ok(draft)
    }
    fn moment(&self, at: u64) -> Result<()> {
        if at < self.created_at
            || at >= self.expires_at
            || at > crate::identity::now().saturating_add(30)
        {
            return Err("successor configuration approval is outside its fresh window");
        }
        Ok(())
    }
}
impl Approval {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, 32768)
    }
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            DOMAIN,
            VERSION,
            &self.draft_sha384,
            &self.scope,
            self.node_id,
            self.epoch,
            self.observed_at,
        ))
    }
    fn verify(&self, draft: &Draft, context: &Context) -> Result<()> {
        draft.moment(self.observed_at)?;
        let keys = context.keys(&self.scope)?;
        let authority = draft
            .prepared()
            .draft
            .evidence
            .authorities
            .iter()
            .find(|a| a.scope == self.scope)
            .ok_or("configuration approval authority is missing")?;
        if self.version != VERSION
            || self.draft_sha384 != draft.fingerprint()?
            || self.epoch != authority.epoch
            || self.node_id != self.proof.node_id
            || !keys.successor.node_ids().contains(&self.node_id)
        {
            return Err("successor configuration approval binding differs");
        }
        keys.successor.verify_current(
            Purpose::TrustTransition,
            self.epoch,
            &self.frame()?,
            &self.proof,
        )
    }
    /// Approve the exact immutable public proposal. This is not a current
    /// filesystem inspection or private runtime credential-possession receipt.
    pub fn issue(draft: &Draft, signer: &Identity) -> Result<Self> {
        let context = draft.validate()?;
        let keys = context.keys(signer.scope())?;
        draft.pin(
            &context,
            signer.verifier(),
            draft.component(signer.scope(), signer.node_id())?,
            signer.audit_recipient().id(),
        )?;
        if signer.verifier().trust_digest() != keys.successor.trust_digest()
            || signer.audit_recipient().id() != keys.recipient_id
        {
            return Err("configuration signer differs from pinned successor authority");
        }
        let observed_at = crate::identity::now();
        draft.moment(observed_at)?;
        let epoch = draft
            .prepared()
            .draft
            .evidence
            .authorities
            .iter()
            .find(|a| a.scope == signer.scope())
            .ok_or("configuration signer has no prepared authority")?
            .epoch;
        let draft_sha384 = draft.fingerprint()?;
        let frame = encoded(&(
            DOMAIN,
            VERSION,
            &draft_sha384,
            signer.scope(),
            signer.node_id(),
            epoch,
            observed_at,
        ))?;
        let approval = Self {
            version: VERSION,
            draft_sha384,
            scope: signer.scope().into(),
            node_id: signer.node_id(),
            epoch,
            observed_at,
            proof: signer.sign(Purpose::TrustTransition, epoch, &frame)?,
        };
        approval.verify(draft, &context)?;
        Ok(approval)
    }
}
impl Permit {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    pub(super) fn verify(&self) -> Result<Context> {
        encoded(self)?;
        let context = self.draft.validate()?;
        let required: BTreeSet<_> = context
            .scopes
            .iter()
            .flat_map(|(scope, keys)| {
                keys.successor
                    .node_ids()
                    .into_iter()
                    .map(|node| (scope.clone(), node))
            })
            .collect();
        if self.version != VERSION
            || self.approvals.len() != required.len()
            || self
                .approvals
                .iter()
                .map(|a| (a.scope.clone(), a.node_id))
                .collect::<Vec<_>>()
                != required.into_iter().collect::<Vec<_>>()
        {
            return Err("configuration authorization requires the exact complete successor roster");
        }
        for approval in &self.approvals {
            approval.verify(&self.draft, &context)?;
        }
        Ok(context)
    }
    pub fn collect(
        original: &Installation,
        draft: Draft,
        mut approvals: Vec<Approval>,
    ) -> Result<Self> {
        approvals.sort_by(|a, b| (&a.scope, a.node_id).cmp(&(&b.scope, b.node_id)));
        let permit = Self {
            version: VERSION,
            draft,
            approvals,
        };
        permit.verify()?;
        permit.draft.moment(crate::identity::now())?;
        permit.draft.current(original)?;
        Ok(permit)
    }
    pub fn inspect_current(
        &self,
        original: &Installation,
        expected: &str,
    ) -> Result<ConfigurationInspection> {
        if !staging::canonical_hash(expected) || self.fingerprint()? != expected {
            return Err(
                "configuration authorization differs from independently pinned fingerprint",
            );
        }
        self.verify()?;
        let prepared = self.draft.prepared();
        let report = prepared.inspect_successor_configuration(
            original,
            &self.draft.proposed,
            &prepared.fingerprint()?,
        )?;
        if Snapshot::observed(&report) != self.draft.snapshot {
            return Err("successor configuration observation differs from approved snapshot");
        }
        Ok(report)
    }
    /// Independent public verification opens no source, capture, output,
    /// configuration or private credential paths. It grants no admission.
    pub fn check_public(
        &self,
        expected: &str,
        locally_pinned: &crate::integrity::Trust,
        component: &Component,
        recipient: &str,
    ) -> Result<PublicVerification> {
        if !staging::canonical_hash(expected) || self.fingerprint()? != expected {
            return Err(
                "configuration authorization differs from independently pinned fingerprint",
            );
        }
        let context = self.verify()?;
        self.draft
            .pin(&context, locally_pinned, component, recipient)?;
        Ok(PublicVerification {
            result: "verified_configuration_authority_not_ready_or_activated",
            permit_sha384: expected.into(),
            approvals_verified: self.approvals.len(),
            configuration_authorized: true,
            actual_sources_inspected: false,
            private_credentials_verified: false,
            ready: false,
            activated: false,
        })
    }
}
