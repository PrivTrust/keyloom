//! Signed local handoff preparation. A candidate active guard is a proposal:
//! this stage never publishes it or removes quarantine or grants admission.
use super::*;
use crate::admission::{Guard, Phase as AdmissionPhase};
pub mod completion;

pub(crate) const INTENT_FILE: &str = "successor-activation.intent.json";
const VERSION: u32 = 1;
const DOMAIN: &str = "keyloom:successor-local-delivery-preparation:v1";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub version: u32,
    pub commit: Commit,
    pub component: Component,
    pub ready_sha384: String,
    pub after: Guard,
    pub proposed_at: u64,
    pub proof: Proof,
}
#[derive(Serialize)]
pub struct Summary {
    pub result: &'static str,
    pub component: Component,
    pub commit_sha384: String,
    pub preparation_sha384: Option<String>,
    pub intent_file: PathBuf,
    pub candidate_guard_sha384: Option<String>,
    pub prepared: bool,
    pub startup_blocked: bool,
    pub current_custody_verified: bool,
    pub private_credentials_verified: bool,
    pub customer_unseal_performed: bool,
    pub activated: bool,
}
#[derive(Serialize)]
pub struct PublicVerification {
    pub result: &'static str,
    pub preparation_sha384: String,
    pub commit_sha384: String,
    pub candidate_guard_sha384: String,
    pub candidate_authorized: bool,
    pub current_custody_verified: bool,
    pub private_files_opened: bool,
    pub startup_permitted: bool,
    pub activated: bool,
}
fn ready<'a>(commit: &'a Commit, component: &Component) -> Result<&'a Ready> {
    commit
        .draft
        .readiness
        .iter()
        .find(|r| &r.selection.content.component == component)
        .ok_or("local delivery component is not in the complete activation decision")
}
fn after_content(commit: &Commit, ready: &Ready) -> Result<crate::admission::Content> {
    let mut content = ready.guard.content.clone();
    content.phase = AdmissionPhase::Active;
    content.revision = content
        .revision
        .checked_add(1)
        .ok_or("local activation revision exhausted")?;
    content.predecessor_sha384 = Some(witness::digest(&ready.guard)?);
    content.operation_sha384 = Some(commit.fingerprint()?);
    Ok(content)
}
impl Intent {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    fn frame(&self) -> Result<Vec<u8>> {
        encoded(&(
            DOMAIN,
            self.version,
            self.commit.fingerprint()?,
            &self.component,
            &self.ready_sha384,
            witness::digest(&self.after)?,
            self.proposed_at,
        ))
    }
    fn verify(
        &self,
        expected_commit: &str,
        trust: &Trust,
        component: &Component,
        recipient: &str,
    ) -> Result<()> {
        encoded(self)?;
        self.commit
            .check_public(expected_commit, trust, component, recipient)?;
        let ready = ready(&self.commit, component)?;
        if self.version != VERSION
            || &self.component != component
            || self.ready_sha384 != ready.fingerprint()?
            || self.after.content != after_content(&self.commit, ready)?
            || self.proposed_at < ready.ready_at
            || self.proposed_at > crate::identity::now().saturating_add(30)
            || self.proof.node_id != component.node_id
        {
            return Err("local delivery proposal differs from complete decision and selected root");
        }
        self.after.verify(trust, true)?;
        trust.verify_current(
            Purpose::TrustTransition,
            ready.guard.content.authority_epoch,
            &self.frame()?,
            &self.proof,
        )
    }
    pub fn check_public(
        &self,
        expected_preparation: &str,
        expected_commit: &str,
        trust: &Trust,
        component: &Component,
        recipient: &str,
    ) -> Result<PublicVerification> {
        if !staging::canonical_hash(expected_preparation)
            || self.fingerprint()? != expected_preparation
        {
            return Err(
                "local delivery preparation differs from independently recorded fingerprint",
            );
        }
        self.verify(expected_commit, trust, component, recipient)?;
        Ok(PublicVerification {
            result: "local_delivery_candidate_authorized_not_installed",
            preparation_sha384: expected_preparation.into(),
            commit_sha384: expected_commit.into(),
            candidate_guard_sha384: witness::digest(&self.after)?,
            candidate_authorized: true,
            current_custody_verified: false,
            private_files_opened: false,
            startup_permitted: false,
            activated: false,
        })
    }
}
// Not deserializable. The only constructor follows independent complete-commit
// verification and fresh local credential checks, preserving the exact proposal.
pub(crate) struct AuthorizedPreparation {
    record: Intent,
}
impl AuthorizedPreparation {
    pub(crate) fn component(&self) -> &Component {
        &self.record.component
    }
    pub(crate) fn permit(&self) -> &Permit {
        &self.record.commit.draft.permit
    }
    pub(crate) fn ready(&self) -> Result<&Ready> {
        ready(&self.record.commit, &self.record.component)
    }
    pub(crate) fn record_bytes(&self) -> Result<Vec<u8>> {
        encoded(&self.record)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum InterruptionPoint {
    IntentFile,
    IntentDirectory,
}
pub(crate) fn interrupt(at: InterruptionPoint, failure: Option<InterruptionPoint>) -> Result<()> {
    if failure == Some(at) {
        Err("injected local delivery preparation interruption; preserve evidence")
    } else {
        Ok(())
    }
}
fn summary(commit: &Commit, component: &Component, record: Option<&Intent>) -> Result<Summary> {
    let ready = ready(commit, component)?;
    Ok(Summary {
        result: if record.is_some() {
            "local_delivery_prepared_not_activated"
        } else {
            "local_delivery_not_prepared"
        },
        component: component.clone(),
        commit_sha384: commit.fingerprint()?,
        preparation_sha384: record.map(Intent::fingerprint).transpose()?,
        intent_file: ready.selection.content.directory.path.join(INTENT_FILE),
        candidate_guard_sha384: record.map(|r| witness::digest(&r.after)).transpose()?,
        prepared: record.is_some(),
        startup_blocked: true,
        current_custody_verified: true,
        private_credentials_verified: true,
        customer_unseal_performed: false,
        activated: false,
    })
}
impl Commit {
    pub fn inspect_local_delivery(
        &self,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration: &Path,
    ) -> Result<Summary> {
        self.local_delivery_inner(
            expected,
            pinned,
            component,
            recipient,
            configuration,
            false,
            None,
        )
    }
    pub fn prepare_local_delivery(
        &self,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration: &Path,
    ) -> Result<Summary> {
        self.local_delivery_inner(
            expected,
            pinned,
            component,
            recipient,
            configuration,
            true,
            None,
        )
    }
    #[cfg(feature = "test-faults")]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_local_delivery_with_interruption(
        &self,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration: &Path,
        point: InterruptionPoint,
    ) -> Result<Summary> {
        self.local_delivery_inner(
            expected,
            pinned,
            component,
            recipient,
            configuration,
            true,
            Some(point),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn local_delivery_inner(
        &self,
        expected: &str,
        pinned: &Trust,
        component: &Component,
        recipient: &str,
        configuration: &Path,
        publish: bool,
        failure: Option<InterruptionPoint>,
    ) -> Result<Summary> {
        if let Some(completed) = completion::completed_preparation(
            self,
            expected,
            pinned,
            component,
            recipient,
            configuration,
        )? {
            return Ok(completed);
        }
        let selected = ready(self, component)?;
        if selected.selection.content.configuration_file != configuration {
            return Err("local delivery must use the exact selected main configuration");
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
                let retained = readiness::read_delivery_record(selected)?
                    .map(|b| {
                        serde_json::from_slice::<Intent>(&b).map_err(|_| {
                            "invalid retained local delivery proposal; preserve evidence"
                        })
                    })
                    .transpose()?;
                if let Some(record) = &retained {
                    record.verify(expected, pinned, component, recipient)?;
                }
                if !publish {
                    let authority = retained
                        .clone()
                        .map(|record| AuthorizedPreparation { record });
                    readiness::inspect_delivery_preparation(
                        permit,
                        selected,
                        pinned,
                        authority.as_ref(),
                    )?;
                    endpoints.check()?;
                    return summary(self, component, retained.as_ref());
                }
                let record = if let Some(record) = retained {
                    record
                } else {
                    let after = Guard::sign(after_content(self, selected)?, owner)?;
                    let mut record = Intent {
                        version: VERSION,
                        commit: self.clone(),
                        component: component.clone(),
                        ready_sha384: selected.fingerprint()?,
                        after,
                        proposed_at: crate::identity::now(),
                        proof: selected.proof.clone(),
                    };
                    record.proof = owner.sign(
                        Purpose::TrustTransition,
                        selected.guard.content.authority_epoch,
                        &record.frame()?,
                    )?;
                    record.verify(expected, pinned, component, recipient)?;
                    record
                };
                let authority = AuthorizedPreparation { record };
                readiness::publish_delivery_preparation(
                    &authority,
                    pinned,
                    || {
                        public.finish()?;
                        endpoints.check()
                    },
                    failure,
                )?;
                endpoints.check()?;
                summary(self, component, Some(&authority.record))
            },
        )
    }
}
