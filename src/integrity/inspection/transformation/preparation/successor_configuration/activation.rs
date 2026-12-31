//! Exact-set successor activation authorization. Public verification opens no
//! embedded paths; an authorization alone does not install local admission.
use super::*;
use authorization::Permit;
use readiness::Ready;
pub mod delivery;

const VERSION: u32 = 1;
const LIMIT: u64 = 64 * 1024 * 1024;
const DOMAIN: &str = "keyloom:successor-activation-approval:v1";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptPin {
    pub file: PathBuf,
    pub sha384: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessFiles {
    pub version: u32,
    pub receipts: Vec<ReceiptPin>,
}
impl ReadinessFiles {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, 262144)
    }
    /// Read only the receipt files explicitly supplied by the coordinator.
    pub fn read(&self) -> Result<Vec<Ready>> {
        if self.version != VERSION || self.receipts.is_empty() || self.receipts.len() > 48 {
            return Err("activation readiness input count or version invalid");
        }
        let mut seen = BTreeSet::new();
        for pin in &self.receipts {
            if !successor_layout::absolute_clean(&pin.file)
                || !staging::canonical_hash(&pin.sha384)
                || !seen.insert(&pin.file)
            {
                return Err("activation readiness input has duplicate or invalid pins");
            }
        }
        self.receipts
            .iter()
            .map(|pin| {
                let ready = Ready::load(&pin.file)?;
                if ready.fingerprint()? != pin.sha384 {
                    return Err("activation readiness input differs from recorded fingerprint");
                }
                Ok(ready)
            })
            .collect()
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub version: u32,
    pub permit: Permit,
    pub readiness: Vec<Ready>,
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
pub struct Commit {
    pub version: u32,
    pub draft: Draft,
    pub approvals: Vec<Approval>,
}
#[derive(Serialize)]
pub struct PublicVerification {
    pub result: &'static str,
    pub commit_sha384: String,
    pub readiness_receipts_verified: usize,
    pub successor_approvals_verified: usize,
    pub activation_authorized: bool,
    pub current_custody_verified: bool,
    pub private_files_opened: bool,
    pub activated: bool,
}
fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    let value =
        serde_json::to_vec(value).map_err(|_| "activation authorization encoding failed")?;
    if value.len() as u64 > LIMIT {
        return Err("activation authorization exceeds byte bounds");
    }
    Ok(value)
}
fn window(created: u64, expires: u64, observed: u64, now: u64) -> Result<()> {
    if !expires
        .checked_sub(created)
        .is_some_and(|s| (60..=3600).contains(&s))
        || created > now.saturating_add(30)
        || observed < created.saturating_sub(30)
        || observed >= expires
        || observed > now.saturating_add(30)
    {
        return Err("activation approval is outside its bounded collection window");
    }
    Ok(())
}
fn roster(context: &Context) -> BTreeSet<(String, u64)> {
    context
        .scopes
        .iter()
        .flat_map(|(scope, keys)| {
            keys.successor
                .node_ids()
                .into_iter()
                .map(|node| (scope.clone(), node))
        })
        .collect()
}
impl Draft {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    pub fn artifact_path(&self, path: &Path) -> Result<PathBuf> {
        self.permit.draft.artifact_path(path)
    }
    pub fn publish(&self, path: &Path) -> Result<PathBuf> {
        self.verify()?;
        publish_new(self, path, &encoded(self)?)
    }
    fn verify(&self) -> Result<Context> {
        encoded(self)?;
        let context = self.permit.verify()?;
        let prepared = self.permit.draft.prepared();
        window(
            self.created_at,
            self.expires_at,
            self.created_at,
            crate::identity::now(),
        )?;
        if self.version != VERSION
            || self.nonce.len() != 32
            || !self
                .nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.created_at < self.permit.draft.created_at
            || self.readiness.is_empty()
            || self.readiness.len() > 48
            || self.readiness.len() != prepared.draft.evidence.components.len()
            || self
                .readiness
                .windows(2)
                .any(|r| r[0].selection.content.component >= r[1].selection.content.component)
        {
            return Err("activation draft does not contain a canonical complete readiness set");
        }
        let expected: BTreeSet<_> = prepared
            .draft
            .evidence
            .components
            .iter()
            .map(|c| &c.component)
            .collect();
        let actual: BTreeSet<_> = self
            .readiness
            .iter()
            .map(|r| &r.selection.content.component)
            .collect();
        if expected != actual {
            return Err("activation readiness roster differs from preparation");
        }
        let ready_machines: BTreeSet<_> = actual
            .iter()
            .map(|c| (c.scope.clone(), c.node_id))
            .collect();
        if ready_machines != roster(&context) {
            return Err(
                "activation readiness does not cover the complete successor machine roster",
            );
        }
        let permit_sha384 = self.permit.fingerprint()?;
        let mut services = BTreeMap::new();
        let mut service_files = BTreeSet::new();
        let mut receiver_files = BTreeSet::new();
        for ready in &self.readiness {
            let c = &ready.selection.content;
            ready.verify(
                &self.permit,
                &permit_sha384,
                &context.keys(&c.component.scope)?.successor,
                &c.component,
            )?;
            if ready.ready_at > self.created_at.saturating_add(30) {
                return Err("activation draft predates its readiness observation");
            }
            let pin = (c.configuration_file.clone(), c.configuration_sha384.clone());
            match c.component.kind {
                Kind::Service => {
                    if services
                        .insert(
                            (c.component.scope.clone(), c.component.node_id),
                            pin.clone(),
                        )
                        .is_some()
                        || !service_files.insert(pin)
                    {
                        return Err("activation readiness repeats a service configuration");
                    }
                }
                Kind::Receiver => {
                    if !receiver_files.insert(pin) {
                        return Err("activation readiness repeats a receiver configuration");
                    }
                }
                Kind::LocalAudit => {}
            }
        }
        for ready in &self.readiness {
            let c = &ready.selection.content;
            if c.component.kind == Kind::LocalAudit
                && services.get(&(c.component.scope.clone(), c.component.node_id))
                    != Some(&(c.configuration_file.clone(), c.configuration_sha384.clone()))
            {
                return Err("activation service and local audit select different configurations");
            }
        }
        let pins = |p: &[installation::ConfigurationPin]| {
            p.iter()
                .map(|p| (p.file.clone(), p.sha384.clone()))
                .collect::<BTreeSet<_>>()
        };
        if service_files != pins(&self.permit.draft.proposed.services)
            || receiver_files != pins(&self.permit.draft.proposed.receivers)
            || service_files.len() != self.permit.draft.proposed.services.len()
            || receiver_files.len() != self.permit.draft.proposed.receivers.len()
        {
            return Err("activation readiness leaves an approved configuration unused");
        }
        Ok(context)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        permit: Permit,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        mut readiness: Vec<Ready>,
        seconds: u64,
    ) -> Result<Self> {
        permit.check_public(expected, pinned, component, recipient)?;
        if !(60..=3600).contains(&seconds) {
            return Err("activation collection duration must be 60 through 3600 seconds");
        }
        readiness.sort_by(|a, b| {
            a.selection
                .content
                .component
                .cmp(&b.selection.content.component)
        });
        let created_at = crate::identity::now();
        let draft = Self {
            version: VERSION,
            permit,
            readiness,
            nonce: crate::crypto::random::<16>()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            created_at,
            expires_at: created_at
                .checked_add(seconds)
                .ok_or("activation expiry overflow")?,
        };
        draft.verify()?;
        Ok(draft)
    }
}
impl Approval {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, 131072)
    }
    pub fn publish(&self, draft: &Draft, path: &Path) -> Result<PathBuf> {
        let context = draft.verify()?;
        self.verify(draft, &context)?;
        publish_new(draft, path, &encoded(self)?)
    }
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            DOMAIN,
            self.version,
            &self.draft_sha384,
            &self.scope,
            self.node_id,
            self.epoch,
            self.observed_at,
        ))
    }
    fn verify(&self, draft: &Draft, context: &Context) -> Result<()> {
        let keys = context.keys(&self.scope)?;
        let authority = draft
            .permit
            .draft
            .prepared()
            .draft
            .evidence
            .authorities
            .iter()
            .find(|a| a.scope == self.scope)
            .ok_or("activation approval has no prepared authority")?;
        window(
            draft.created_at,
            draft.expires_at,
            self.observed_at,
            crate::identity::now(),
        )?;
        if self.version != VERSION
            || self.draft_sha384 != draft.fingerprint()?
            || self.epoch != authority.epoch
            || self.node_id != self.proof.node_id
            || !keys.successor.node_ids().contains(&self.node_id)
        {
            return Err("activation approval binding differs from exact draft and successor");
        }
        keys.successor.verify_current(
            Purpose::TrustTransition,
            self.epoch,
            &self.frame()?,
            &self.proof,
        )
    }
    /// This signature authorizes only the complete immutable public decision.
    /// It is not operator headcount, private runtime custody or local admission.
    pub fn issue(draft: &Draft, owner: &Identity) -> Result<Self> {
        let context = draft.verify()?;
        let keys = context.keys(owner.scope())?;
        if owner.verifier().trust_digest() != keys.successor.trust_digest()
            || owner.audit_recipient().id() != keys.recipient_id
            || !roster(&context).contains(&(owner.scope().into(), owner.node_id()))
        {
            return Err("activation signer differs from complete successor authority");
        }
        let observed_at = crate::identity::now();
        window(draft.created_at, draft.expires_at, observed_at, observed_at)?;
        let epoch = draft
            .permit
            .draft
            .prepared()
            .draft
            .evidence
            .authorities
            .iter()
            .find(|a| a.scope == owner.scope())
            .ok_or("activation signer has no prepared epoch")?
            .epoch;
        let mut approval = Self {
            version: VERSION,
            draft_sha384: draft.fingerprint()?,
            scope: owner.scope().into(),
            node_id: owner.node_id(),
            epoch,
            observed_at,
            proof: draft.readiness[0].proof.clone(),
        };
        approval.proof = owner.sign(Purpose::TrustTransition, epoch, &approval.frame()?)?;
        approval.verify(draft, &context)?;
        Ok(approval)
    }
}
impl Commit {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn verify(&self) -> Result<()> {
        encoded(self)?;
        let context = self.draft.verify()?;
        let required = roster(&context);
        if self.version != VERSION
            || self.approvals.len() != required.len()
            || self
                .approvals
                .iter()
                .map(|a| (a.scope.clone(), a.node_id))
                .collect::<Vec<_>>()
                != required.into_iter().collect::<Vec<_>>()
        {
            return Err("activation commit requires the exact full successor approval roster");
        }
        for approval in &self.approvals {
            approval.verify(&self.draft, &context)?;
        }
        Ok(())
    }
    pub fn collect(
        draft: Draft,
        expected_draft: &str,
        mut approvals: Vec<Approval>,
    ) -> Result<Self> {
        if !staging::canonical_hash(expected_draft) || draft.fingerprint()? != expected_draft {
            return Err("activation draft differs from independently recorded fingerprint");
        }
        window(
            draft.created_at,
            draft.expires_at,
            crate::identity::now(),
            crate::identity::now(),
        )?;
        approvals.sort_by(|a, b| (&a.scope, a.node_id).cmp(&(&b.scope, b.node_id)));
        let commit = Self {
            version: VERSION,
            draft,
            approvals,
        };
        commit.verify()?;
        let now = crate::identity::now();
        window(commit.draft.created_at, commit.draft.expires_at, now, now)?;
        Ok(commit)
    }
    /// Publish once or reconcile this exact retained completed decision. Existing
    /// decisions remain historically valid after the collection window closes.
    pub fn finish(
        draft: Draft,
        expected: &str,
        approvals: Vec<Approval>,
        path: &Path,
    ) -> Result<Self> {
        Self::finish_inner(draft, expected, approvals, path, None)
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    pub fn finish_with_interruption(
        draft: Draft,
        expected: &str,
        approvals: Vec<Approval>,
        path: &Path,
        point: InterruptionPoint,
    ) -> Result<Self> {
        Self::finish_inner(draft, expected, approvals, path, Some(point))
    }
    fn finish_inner(
        draft: Draft,
        expected: &str,
        mut approvals: Vec<Approval>,
        requested: &Path,
        failure: Option<InterruptionPoint>,
    ) -> Result<Self> {
        if !staging::canonical_hash(expected) || draft.fingerprint()? != expected {
            return Err("activation draft differs from independently recorded fingerprint");
        }
        approvals.sort_by(|a, b| (&a.scope, a.node_id).cmp(&(&b.scope, b.node_id)));
        let path = draft.artifact_path(requested)?;
        let (directory, binding) = staging::parent(
            path.parent()
                .ok_or("invalid activation publication parent")?,
        )?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid activation publication filename")?;
        let existing =
            match rustix::fs::statat(&directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
                Err(rustix::io::Errno::NOENT) => None,
                Err(_) => return Err("activation publication metadata unavailable"),
                Ok(_) => Some(staging::bounded(&directory, name, LIMIT)?),
            };
        let create = existing.is_none();
        let commit = if let Some(retained) = existing {
            let commit: Self = serde_json::from_slice(&retained)
                .map_err(|_| "invalid retained activation commit; preserve evidence")?;
            commit.verify()?;
            if commit.draft.fingerprint()? != expected
                || encoded(&commit.approvals)? != encoded(&approvals)?
                || retained != encoded(&commit)?
            {
                return Err("activation publication conflicts with retained decision");
            }
            commit
        } else {
            Self::collect(draft, expected, approvals)?
        };
        let bytes = encoded(&commit)?;
        if create {
            let now = crate::identity::now();
            window(commit.draft.created_at, commit.draft.expires_at, now, now)?;
            staging::write_new(&directory, name, &bytes)?;
        } else if staging::bounded(&directory, name, LIMIT)? != bytes {
            return Err("retained activation commit changed before synchronization");
        }
        let file = staging::open_at(
            &directory,
            &staging::cstr(std::ffi::OsStr::new(name))?,
            false,
        )?;
        file.sync_all()
            .map_err(|_| "activation commit file durability uncertain; preserve evidence")?;
        interrupt(InterruptionPoint::FileDurable, failure)?;
        directory
            .sync_all()
            .map_err(|_| "activation commit directory durability uncertain; preserve evidence")?;
        interrupt(InterruptionPoint::DirectoryDurable, failure)?;
        if staging::bounded(&directory, name, LIMIT)? != bytes
            || staging::parent(&binding.path)?.1 != binding
        {
            return Err("activation publication custody changed; preserve evidence");
        }
        Ok(commit)
    }
    /// No embedded configuration, component or private credential paths are opened.
    pub fn check_public(
        &self,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
    ) -> Result<PublicVerification> {
        if !staging::canonical_hash(expected) || self.fingerprint()? != expected {
            return Err("activation commit differs from independently recorded fingerprint");
        }
        self.draft.permit.check_public(
            &self.draft.permit.fingerprint()?,
            pinned,
            component,
            recipient,
        )?;
        self.verify()?;
        Ok(PublicVerification {
            result: "complete_successor_activation_authorization_verified_not_installed",
            commit_sha384: expected.into(),
            readiness_receipts_verified: self.draft.readiness.len(),
            successor_approvals_verified: self.approvals.len(),
            activation_authorized: true,
            current_custody_verified: false,
            private_files_opened: false,
            activated: false,
        })
    }
}

fn publish_new(draft: &Draft, requested: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let path = draft.artifact_path(requested)?;
    let (directory, binding) =
        staging::parent(path.parent().ok_or("invalid activation artifact parent")?)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid activation artifact filename")?;
    staging::write_new(&directory, name, bytes)?;
    directory
        .sync_all()
        .map_err(|_| "activation artifact durability uncertain; preserve evidence")?;
    if staging::bounded(&directory, name, LIMIT)? != bytes
        || staging::parent(&binding.path)?.1 != binding
    {
        return Err("activation artifact custody changed; preserve evidence");
    }
    Ok(path)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum InterruptionPoint {
    FileDurable,
    DirectoryDurable,
}
fn interrupt(point: InterruptionPoint, failure: Option<InterruptionPoint>) -> Result<()> {
    if failure == Some(point) {
        Err("injected activation publication interruption; preserve evidence")
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readiness_input_rejects_unbounded_duplicate_or_invalid_paths_before_opening_files() {
        let pin = ReceiptPin {
            file: "/unavailable/explicit-readiness.json".into(),
            sha384: "a".repeat(96),
        };
        for input in [
            ReadinessFiles {
                version: 0,
                receipts: vec![pin.clone()],
            },
            ReadinessFiles {
                version: 1,
                receipts: vec![],
            },
            ReadinessFiles {
                version: 1,
                receipts: vec![pin.clone(); 49],
            },
            ReadinessFiles {
                version: 1,
                receipts: vec![pin.clone(), pin.clone()],
            },
            ReadinessFiles {
                version: 1,
                receipts: vec![ReceiptPin {
                    file: "relative.json".into(),
                    ..pin.clone()
                }],
            },
            ReadinessFiles {
                version: 1,
                receipts: vec![ReceiptPin {
                    sha384: "invalid".into(),
                    ..pin
                }],
            },
        ] {
            let error = input.read().err().unwrap();
            assert!(matches!(
                error,
                "activation readiness input count or version invalid"
                    | "activation readiness input has duplicate or invalid pins"
            ));
        }
    }
    #[test]
    fn issuance_window_is_bounded_and_completed_observations_remain_historical() {
        assert!(window(1000, 1060, 1000, 1000).is_ok());
        assert!(window(1000, 1060, 1059, 9000).is_ok());
        for (created, expires, observed, now) in [
            (1000, 1059, 1000, 1000),
            (1000, 4601, 1000, 1000),
            (1000, 1060, 1060, 1060),
            (1000, 1060, 969, 1000),
            (1000, 1060, 1000, 969),
        ] {
            assert!(window(created, expires, observed, now).is_err());
        }
    }
}
