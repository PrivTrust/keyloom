//! Component-local credential preflight. No data roots, listeners, readiness
//! pins or activation records are opened or created by this operation.
use super::*;
use crate::{audit_publisher, audit_transport, configuration};
use authorization::{Permit, PublicFile};

const VERSION: u32 = 1;
const DOMAIN: &str = "keyloom:successor-credential-observation:v1";
const WINDOW: u64 = 300;
const LIMIT: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    MachineSigning,
    RaftTls,
    AuditPublisherTls,
    AuditReceiverTls,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Content {
    pub version: u32,
    pub permit_sha384: String,
    pub prepared_sha384: String,
    pub component: Component,
    pub configuration_file: PathBuf,
    pub configuration_sha384: String,
    pub nonce: String,
    pub observed_at: u64,
    pub expires_at: u64,
    pub roles: Vec<Role>,
    pub public_files: Vec<PublicFile>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub content: Content,
    pub proof: Proof,
}
#[derive(Serialize)]
pub struct CredentialCheck {
    pub result: &'static str,
    pub observation: Observation,
    pub private_credentials_verified: bool,
    pub data_root_custody_established: bool,
    pub network_connectivity_verified: bool,
    pub ready: bool,
    pub activated: bool,
}
#[derive(Serialize)]
pub struct PublicVerification {
    pub result: &'static str,
    pub observation_sha384: String,
    pub roles_attested: Vec<Role>,
    pub private_files_opened: bool,
    pub data_root_custody_established: bool,
    pub ready: bool,
    pub activated: bool,
}
fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "credential observation encoding failed")?;
    if bytes.len() as u64 > LIMIT {
        return Err("credential observation exceeds bounds");
    }
    Ok(bytes)
}
fn configuration_pin<'a>(
    permit: &'a Permit,
    component: &Component,
    path: &Path,
) -> Result<&'a installation::ConfigurationPin> {
    let pins = match component.kind {
        Kind::Service | Kind::LocalAudit => &permit.draft.proposed.services,
        Kind::Receiver => &permit.draft.proposed.receivers,
    };
    pins.iter()
        .find(|p| p.file == path)
        .ok_or("local configuration is not an approved component configuration")
}
fn root(permit: &Permit, kind: Kind, scope: &str, node: u64) -> Result<PathBuf> {
    permit
        .draft
        .prepared()
        .draft
        .evidence
        .components
        .iter()
        .find(|c| {
            c.component.kind == kind && c.component.scope == scope && c.component.node_id == node
        })
        .map(|c| c.directory.path.clone())
        .ok_or("local credential component has no prepared root")
}
struct PublicInputs<'a> {
    permit: &'a Permit,
    sources: Sources,
    roots: Vec<PathBuf>,
}
impl<'a> PublicInputs<'a> {
    fn new(permit: &'a Permit) -> Result<Self> {
        let mut roots: Vec<_> = permit
            .draft
            .prepared()
            .draft
            .evidence
            .components
            .iter()
            .map(|c| c.directory.path.clone())
            .collect();
        roots.push(
            permit
                .draft
                .prepared()
                .draft
                .permit
                .plan
                .capture
                .plan
                .root
                .clone(),
        );
        Ok(Self {
            permit,
            sources: Sources::new(BTreeSet::new())?,
            roots,
        })
    }
    fn outside_data(&self, path: &Path) -> Result<()> {
        if !successor_layout::absolute_clean(path) {
            return Err("local credential inputs require clean absolute paths");
        }
        let resolved = path.canonicalize().ok();
        if self
            .roots
            .iter()
            .any(|r| path.starts_with(r) || resolved.as_ref().is_some_and(|p| p.starts_with(r)))
        {
            return Err("credential preflight cannot read capture or prepared data roots");
        }
        Ok(())
    }
    fn bytes(&mut self, path: &Path) -> Result<Vec<u8>> {
        self.outside_data(path)?;
        let pin = self
            .permit
            .draft
            .snapshot
            .files
            .iter()
            .find(|p| p.path == path)
            .ok_or("local public dependency is absent from the approved snapshot")?;
        let bytes = self.sources.control(path, 262144, false)?;
        if bytes.len() as u64 != pin.bytes || crate::identity::fingerprint(&bytes) != pin.sha384 {
            return Err("local public dependency differs from approved bytes");
        }
        Ok(bytes)
    }
    fn decode<T: serde::de::DeserializeOwned>(&mut self, path: &Path) -> Result<T> {
        serde_json::from_slice(&self.bytes(path)?).map_err(|_| "invalid local public configuration")
    }
    fn forbid(&mut self, paths: Vec<PathBuf>) -> Result<()> {
        for path in &paths {
            self.outside_data(path)?;
        }
        self.sources.forbid(paths)
    }
    fn trust(
        &mut self,
        context: &Context,
        scope: &str,
        path: &Path,
    ) -> Result<crate::integrity::Trust> {
        let trust = crate::integrity::Trust::from_document(scope, self.decode(path)?)?;
        if trust.trust_digest() != context.keys(scope)?.successor.trust_digest() {
            return Err("local public trust differs from approved successor authority");
        }
        Ok(trust)
    }
    fn machine(
        &mut self,
        config: &crate::integrity::Config,
        context: &Context,
        component: &Component,
        recipient: &str,
    ) -> Result<Identity> {
        if config.scope != component.scope || config.node_id != component.node_id {
            return Err("local configured machine differs from assigned component");
        }
        let trust = self.trust(context, &config.scope, &config.trusted_keys_file)?;
        let actual =
            crate::audit::Recipient::from_public_bytes(&self.bytes(&config.audit_recipient_file)?)?;
        if actual.id() != recipient {
            return Err("local recipient differs from independent pin");
        }
        let owner = Identity::load(config)?;
        if owner.verifier().trust_digest() != trust.trust_digest()
            || owner.audit_recipient().id() != recipient
        {
            return Err("loaded local signer differs from approved public identity");
        }
        Ok(owner)
    }
    fn client_public(&mut self, config: &audit_transport::ClientConfig) -> Result<()> {
        audit_transport::validate_public_client_config(config)?;
        for path in [&config.certificate_file, &config.server_ca_file] {
            audit_transport::public_certificate_fingerprints(&self.bytes(path)?)?;
        }
        Ok(())
    }
}
impl Permit {
    /// Local-only preflight. All public bytes must match the signed proposal;
    /// only this component's explicitly configured private roles are loaded.
    pub fn check_local_credentials(
        &self,
        expected: &str,
        pinned: &crate::integrity::Trust,
        component: &Component,
        recipient: &str,
        configuration_file: &Path,
    ) -> Result<CredentialCheck> {
        self.with_local_credentials(
            expected,
            pinned,
            component,
            recipient,
            configuration_file,
            |_, observation, _| {
                Ok(CredentialCheck {
                    result: "local_credentials_checked_not_ready",
                    observation: observation.clone(),
                    private_credentials_verified: true,
                    data_root_custody_established: false,
                    network_connectivity_verified: false,
                    ready: false,
                    activated: false,
                })
            },
        )
    }
    pub(super) fn with_local_credentials<T>(
        &self,
        expected: &str,
        pinned: &crate::integrity::Trust,
        component: &Component,
        recipient: &str,
        configuration_file: &Path,
        finish: impl FnOnce(&Identity, &Observation, &mut Sources) -> Result<T>,
    ) -> Result<T> {
        self.check_public(expected, pinned, component, recipient)?;
        let context = self.draft.context()?;
        let pin = configuration_pin(self, component, configuration_file)?;
        let mut inputs = PublicInputs::new(self)?;
        let mut roles = BTreeSet::from([Role::MachineSigning]);
        let owner = match component.kind {
            Kind::Service | Kind::LocalAudit => {
                let config: configuration::Service = inputs.decode(configuration_file)?;
                let machine = config
                    .integrity
                    .as_ref()
                    .ok_or("local service machine configuration missing")?;
                if config.operator_token_file.is_some()
                    || config.clients.iter().any(|c| c.token_file.is_some())
                    || config.identity_file.is_none()
                {
                    return Err("local successor service requires JWT identity mode");
                }
                let publisher: Option<audit_publisher::Config> = config
                    .audit_delivery_file
                    .as_ref()
                    .map(|p| inputs.decode(p))
                    .transpose()?;
                let mut private = vec![machine.secret_key_file.clone()];
                if let Some(cluster) = &config.cluster {
                    private.push(cluster.private_key_file.clone());
                }
                if let Some(publisher) = &publisher {
                    private.push(publisher.transport.private_key_file.clone());
                }
                inputs.forbid(private)?;
                if config.database
                    != root(self, Kind::Service, &component.scope, component.node_id)?
                        .join("store.sqlite")
                {
                    return Err("local service data reference differs from prepared root");
                }
                if let Some(path) = &config.local_audit_file {
                    let descriptor: crate::local_audit::Descriptor = inputs.decode(path)?;
                    if descriptor.directory
                        != root(self, Kind::LocalAudit, &component.scope, component.node_id)?
                    {
                        return Err("local audit reference differs from prepared root");
                    }
                } else if component.kind == Kind::LocalAudit {
                    return Err("local audit configuration is missing");
                }
                config.registry.validate()?;
                config.manual_unseal.validate()?;
                let workloads = config.clients.iter().map(|c| c.id.clone()).collect();
                crate::identity::IdentityManager::inspect_public_configuration_using(
                    config
                        .identity_file
                        .as_ref()
                        .ok_or("local identity policy missing")?,
                    &workloads,
                    config.manual_unseal.shares(),
                    config.manual_unseal.threshold(),
                    &mut |p| inputs.bytes(p),
                )?;
                let owner = inputs.machine(machine, &context, component, recipient)?;
                if let Some(cluster) = &config.cluster {
                    if cluster.cluster_id != component.scope
                        || cluster.node_id != component.node_id
                        || cluster.directory
                            != root(self, Kind::Service, &component.scope, component.node_id)?
                    {
                        return Err("local Raft identity or data reference differs");
                    }
                    for path in [&cluster.certificate_file, &cluster.ca_file] {
                        audit_transport::public_certificate_fingerprints(&inputs.bytes(path)?)?;
                    }
                    crate::cluster::verify_local_transport_credentials(cluster)?;
                    roles.insert(Role::RaftTls);
                }
                if let Some(publisher) = &publisher {
                    audit_publisher::validate_public_config(publisher)?;
                    inputs.trust(
                        &context,
                        &publisher.receiver.scope,
                        &publisher.receiver.trusted_keys_file,
                    )?;
                    inputs.client_public(&publisher.transport)?;
                    audit_transport::verify_local_client_credentials(&publisher.transport)?;
                    roles.insert(Role::AuditPublisherTls);
                }
                owner
            }
            Kind::Receiver => {
                let config: audit_transport::ReceiverConfiguration =
                    inputs.decode(configuration_file)?;
                inputs.forbid(vec![
                    config.identity.secret_key_file.clone(),
                    config.transport.private_key_file.clone(),
                ])?;
                if config.database
                    != root(self, Kind::Receiver, &component.scope, component.node_id)?
                        .join("archive.sqlite")
                {
                    return Err("local receiver data reference differs from prepared root");
                }
                let producer = inputs.trust(
                    &context,
                    &config.producers.scope,
                    &config.producers.trusted_keys_file,
                )?;
                audit_transport::validate_public_server_config(
                    &config.transport,
                    &producer.node_ids(),
                )?;
                for path in [
                    &config.transport.certificate_file,
                    &config.transport.client_ca_file,
                ] {
                    audit_transport::public_certificate_fingerprints(&inputs.bytes(path)?)?;
                }
                let owner = inputs.machine(&config.identity, &context, component, recipient)?;
                audit_transport::verify_local_server_credentials(&config.transport)?;
                roles.insert(Role::AuditReceiverTls);
                owner
            }
        };
        let mut public_files: Vec<_> = inputs
            .sources
            .finish()?
            .into_iter()
            .map(|f| PublicFile {
                path: f.path,
                bytes: f.bytes,
                sha384: f.sha384,
            })
            .collect();
        public_files.sort_by(|a, b| a.path.cmp(&b.path));
        let observed_at = crate::identity::now();
        let content = Content {
            version: VERSION,
            permit_sha384: expected.into(),
            prepared_sha384: self.draft.prepared().fingerprint()?,
            component: component.clone(),
            configuration_file: configuration_file.into(),
            configuration_sha384: pin.sha384.clone(),
            nonce: crate::crypto::random::<16>()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            observed_at,
            expires_at: observed_at
                .checked_add(WINDOW)
                .ok_or("credential observation expiry overflow")?,
            roles: roles.into_iter().collect(),
            public_files,
        };
        let epoch = self
            .draft
            .prepared()
            .draft
            .evidence
            .authorities
            .iter()
            .find(|a| a.scope == component.scope)
            .ok_or("credential observation epoch missing")?
            .epoch;
        let proof = owner.sign(
            Purpose::TrustTransition,
            epoch,
            &encoded(&(DOMAIN, &content))?,
        )?;
        inputs.sources.finish()?;
        let result = finish(&owner, &Observation { content, proof }, &mut inputs.sources)?;
        inputs.sources.finish()?;
        Ok(result)
    }
}
impl Observation {
    pub fn load(path: &Path) -> Result<Self> {
        witness::load(path, LIMIT)
    }
    pub fn fingerprint(&self) -> Result<String> {
        witness::digest(self)
    }
    pub fn check_public(
        &self,
        permit: &Permit,
        expected: &str,
        pinned: &crate::integrity::Trust,
        component: &Component,
        recipient: &str,
        nonce: &str,
    ) -> Result<PublicVerification> {
        encoded(self)?;
        permit.check_public(expected, pinned, component, recipient)?;
        let c = &self.content;
        let pin = configuration_pin(permit, component, &c.configuration_file)?;
        let now = crate::identity::now();
        if c.version != VERSION
            || &c.component != component
            || c.permit_sha384 != expected
            || c.prepared_sha384 != permit.draft.prepared().fingerprint()?
            || c.configuration_sha384 != pin.sha384
            || c.nonce != nonce
            || nonce.len() != 32
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || c.observed_at > now.saturating_add(30)
            || now >= c.expires_at
            || c.expires_at.checked_sub(c.observed_at) != Some(WINDOW)
            || c.roles.first() != Some(&Role::MachineSigning)
            || c.roles.windows(2).any(|r| r[0] >= r[1])
            || c.roles.len() > 4
            || c.public_files.is_empty()
            || c.public_files.len() > MAX_FILES
            || c.public_files.windows(2).any(|f| f[0].path >= f[1].path)
        {
            return Err("credential observation binding, freshness or ordering invalid");
        }
        let permitted_roles = match component.kind {
            Kind::Service | Kind::LocalAudit => {
                &[Role::MachineSigning, Role::RaftTls, Role::AuditPublisherTls][..]
            }
            Kind::Receiver => &[Role::MachineSigning, Role::AuditReceiverTls][..],
        };
        if c.roles.iter().any(|r| !permitted_roles.contains(r))
            || self.proof.node_id != component.node_id
        {
            return Err("credential observation role or signer invalid");
        }
        for file in &c.public_files {
            if !permit.draft.snapshot.files.iter().any(|p| p == file)
                || file
                    .path
                    .starts_with(&permit.draft.prepared().draft.permit.plan.capture.plan.root)
                || permit
                    .draft
                    .prepared()
                    .draft
                    .evidence
                    .components
                    .iter()
                    .any(|p| file.path.starts_with(&p.directory.path))
            {
                return Err("credential observation public file is not approved");
            }
        }
        if !c
            .public_files
            .iter()
            .any(|f| f.path == c.configuration_file && f.sha384 == c.configuration_sha384)
            || component.kind == Kind::Receiver
                && c.roles != [Role::MachineSigning, Role::AuditReceiverTls]
        {
            return Err(
                "credential observation lacks its main configuration or required receiver role",
            );
        }
        let epoch = permit
            .draft
            .prepared()
            .draft
            .evidence
            .authorities
            .iter()
            .find(|a| a.scope == component.scope)
            .ok_or("credential observation epoch missing")?
            .epoch;
        pinned.verify_current(
            Purpose::TrustTransition,
            epoch,
            &encoded(&(DOMAIN, c))?,
            &self.proof,
        )?;
        Ok(PublicVerification {
            result: "signed_local_credential_observation_verified_not_ready",
            observation_sha384: self.fingerprint()?,
            roles_attested: c.roles.clone(),
            private_files_opened: false,
            data_root_custody_established: false,
            ready: false,
            activated: false,
        })
    }
}
