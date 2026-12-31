//! Configuration-derived coverage within explicitly pinned machine-trust scopes.
//! This is preparation evidence, never an activation authorization.
use super::*;
use crate::{audit_publisher, audit_transport, configuration, envelope::StorageCipher};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub version: u32,
    pub scopes: Vec<Scope>,
    pub services: Vec<ConfigurationPin>,
    pub receivers: Vec<ConfigurationPin>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationPin {
    pub file: PathBuf,
    pub sha384: String,
}
impl ConfigurationPin {
    fn read<T: serde::de::DeserializeOwned>(&self, sources: &mut Sources) -> Result<T> {
        if !canonical_pin(&self.sha384) {
            return Err("installation configuration pin must be canonical SHA-384");
        }
        let bytes = sources.control(&self.file, 262144, false)?;
        if crate::identity::fingerprint(&bytes) != self.sha384 {
            return Err("installation configuration differs from independently pinned bytes");
        }
        serde_json::from_slice(&bytes).map_err(|_| "invalid installation component configuration")
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct PrivateReference {
    pub component: PathBuf,
    pub role: &'static str,
    pub path: PathBuf,
}
#[derive(Serialize)]
pub struct InstallationReport {
    pub version: u32,
    pub result: &'static str,
    pub coverage: &'static str,
    pub installation_sha384: String,
    pub derived_plan: Plan,
    pub inspection: Report,
    pub private_references_not_read: Vec<PrivateReference>,
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Destination {
    pub scope: String,
    pub trust: String,
    pub database: String,
    pub limits: crate::audit_outbox::Limits,
}
impl Destination {
    pub(super) fn check(&self, cursor: Option<&crate::audit_delivery::Cursor>) -> Result<()> {
        if !cursor.is_some_and(|c| {
            c.matches_destination(&self.scope, &self.trust, &self.database, self.limits)
        }) {
            return Err("installation configured audit destination differs from retained cursor");
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ServicePolicy {
    pub cipher: StorageCipher,
    pub profiles: Vec<(String, u32, String)>,
    pub identity_policy: String,
    pub identity_dependencies: BTreeMap<PathBuf, String>,
    pub delivery: Option<Destination>,
    pub startup: String,
}
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Expectations {
    pub common_raft: bool,
    pub services: BTreeMap<(String, u64), ServicePolicy>,
    pub local: BTreeMap<(String, u64), Option<Destination>>,
    pub receivers: BTreeMap<PathBuf, String>,
}
impl Expectations {
    pub(crate) fn delivery(
        cursor: Option<&crate::audit_delivery::Cursor>,
        expected: Option<&Destination>,
    ) -> Result<()> {
        if let Some(expected) = expected {
            expected.check(cursor)
        } else if cursor.is_some() {
            Err("installation omitted a provisioned audit publisher")
        } else {
            Ok(())
        }
    }
}
struct ServiceInput {
    config: configuration::Service,
    publisher: Option<audit_publisher::Config>,
    local: Option<crate::local_audit::Descriptor>,
}
struct ReceiverInput {
    config: audit_transport::ReceiverConfiguration,
    certificate: String,
}
fn decode<T: serde::de::DeserializeOwned>(sources: &mut Sources, path: &Path) -> Result<T> {
    serde_json::from_slice(&sources.control(path, 262144, false)?)
        .map_err(|_| "invalid installation public configuration")
}
fn private_reference(
    references: &mut Vec<PrivateReference>,
    component: &Path,
    role: &'static str,
    path: &Path,
) -> Result<()> {
    if !path.is_absolute() {
        return Err("installation private references must be absolute");
    }
    references.push(PrivateReference {
        component: component.into(),
        role,
        path: path.into(),
    });
    Ok(())
}
fn public_trust(
    sources: &mut Sources,
    scope: &str,
    path: &Path,
    pinned: &BTreeMap<String, (Trust, String)>,
) -> Result<Trust> {
    let trust = Trust::from_document(scope, decode(sources, path)?)?;
    let expected = pinned
        .get(scope)
        .ok_or("installation trust scope is not independently pinned")?;
    if trust.trust_digest() != expected.0.trust_digest() {
        return Err("installation configuration trust differs from pinned current bundle");
    }
    Ok(trust)
}
fn machine(
    sources: &mut Sources,
    config: &crate::integrity::Config,
    pinned: &BTreeMap<String, (Trust, String)>,
) -> Result<Trust> {
    let trust = public_trust(sources, &config.scope, &config.trusted_keys_file, pinned)?;
    if !trust.node_ids().contains(&config.node_id) {
        return Err("installation machine node is not active");
    }
    let recipient = crate::audit::Recipient::from_public_bytes(&sources.control(
        &config.audit_recipient_file,
        16384,
        false,
    )?)?;
    if recipient.id() != pinned[&config.scope].1 {
        return Err("installation public recipient differs from pinned recipient");
    }
    Ok(trust)
}
fn certificates(sources: &mut Sources, path: &Path) -> Result<Vec<String>> {
    audit_transport::public_certificate_fingerprints(&sources.control(path, 65536, false)?)
}
fn canonical_pin(value: &str) -> bool {
    value.len() == 96
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Installation {
    pub fn load(path: &Path) -> Result<Self> {
        serde_json::from_slice(&crate::integrity::read_file(path, false)?)
            .map_err(|_| "invalid installation declaration")
    }
    pub fn inspect(&self) -> Result<InstallationReport> {
        self.inspect_with(|report, _, _| Ok(report))
    }
    pub(super) fn inspect_with<T>(
        &self,
        finish: impl FnOnce(InstallationReport, &Context, &mut Sources) -> Result<T>,
    ) -> Result<T> {
        self.inspect_sources_with(Sources::new(BTreeSet::new())?, finish)
    }
    pub(super) fn inspect_sources_with<T>(
        &self,
        mut sources: Sources,
        finish: impl FnOnce(InstallationReport, &Context, &mut Sources) -> Result<T>,
    ) -> Result<T> {
        if self.version != 2
            || self.scopes.is_empty()
            || self.scopes.len() > 16
            || self.services.is_empty()
            || self.services.len() > 16
            || self.receivers.len() > 16
        {
            return Err("invalid installation declaration bounds");
        }
        let mut pinned = BTreeMap::new();
        for scope in &self.scopes {
            let bundle = Bundle::parse(
                &sources.control(
                    &scope.bundle_file,
                    super::super::rollover::MAX_BUNDLE_BYTES as u64,
                    true,
                )?,
                &scope.original_anchor_sha384,
            )?;
            let trust = bundle.verify(&scope.original_anchor_sha384)?;
            if !canonical_pin(&scope.recipient_id)
                || pinned
                    .insert(
                        trust.scope().to_owned(),
                        (trust, scope.recipient_id.clone()),
                    )
                    .is_some()
            {
                return Err("invalid or duplicate installation pinned scope");
            }
        }
        let mut references = Vec::new();
        let mut inputs = Vec::new();
        let mut receiver_inputs = Vec::new();
        let mut component_paths = BTreeSet::new();
        // Discover all private references before following public dependencies.
        for pin in &self.services {
            let path = &pin.file;
            if !component_paths.insert(path.clone()) {
                return Err("duplicate installation component configuration");
            }
            let config: configuration::Service = pin.read(&mut sources)?;
            if config.identity_file.is_none()
                || config.operator_token_file.is_some()
                || config.clients.iter().any(|c| c.token_file.is_some())
            {
                return Err(
                    "installation inspection requires JWT identity mode without static tokens",
                );
            }
            let identity = config
                .integrity
                .as_ref()
                .ok_or("installation service requires explicit machine configuration")?;
            private_reference(
                &mut references,
                path,
                "machine-signing-key",
                &identity.secret_key_file,
            )?;
            if let Some(cluster) = &config.cluster {
                private_reference(
                    &mut references,
                    path,
                    "raft-tls-key",
                    &cluster.private_key_file,
                )?;
            }
            let publisher: Option<audit_publisher::Config> = config
                .audit_delivery_file
                .as_ref()
                .map(|p| decode(&mut sources, p))
                .transpose()?;
            if let Some(publisher) = &publisher {
                private_reference(
                    &mut references,
                    path,
                    "publisher-tls-key",
                    &publisher.transport.private_key_file,
                )?;
            }
            let local = config
                .local_audit_file
                .as_ref()
                .map(|p| decode(&mut sources, p))
                .transpose()?;
            inputs.push(ServiceInput {
                config,
                publisher,
                local,
            });
        }
        for pin in &self.receivers {
            let path = &pin.file;
            if !component_paths.insert(path.clone()) {
                return Err("duplicate installation component configuration");
            }
            let config: audit_transport::ReceiverConfiguration = pin.read(&mut sources)?;
            private_reference(
                &mut references,
                path,
                "machine-signing-key",
                &config.identity.secret_key_file,
            )?;
            private_reference(
                &mut references,
                path,
                "receiver-tls-key",
                &config.transport.private_key_file,
            )?;
            receiver_inputs.push(ReceiverInput {
                config,
                certificate: String::new(),
            });
        }
        sources.forbid(references.iter().map(|r| r.path.clone()))?;
        let mut roster: BTreeMap<String, BTreeSet<u64>> = BTreeMap::new();
        let mut artifacts = Vec::new();
        let mut expectations = Expectations {
            common_raft: true,
            ..Default::default()
        };
        for receiver in &mut receiver_inputs {
            let config = &receiver.config;
            let trust = machine(&mut sources, &config.identity, &pinned)?;
            let source = public_trust(
                &mut sources,
                &config.producers.scope,
                &config.producers.trusted_keys_file,
                &pinned,
            )?;
            if trust.scope() == source.scope() || trust.shares_keys_with(&source) {
                return Err("installation audit custody is not independent");
            }
            if !roster
                .entry(trust.scope().into())
                .or_default()
                .insert(config.identity.node_id)
            {
                return Err("duplicate installation machine node");
            }
            config.limits.validate()?;
            if let Some(retention) = &config.retention {
                retention.validate(&source, config.limits)?;
            }
            audit_transport::validate_public_server_config(&config.transport, &source.node_ids())?;
            if config.transport.listen.port() == 0 {
                return Err("installation receiver requires a fixed configured port");
            }
            receiver.certificate =
                certificates(&mut sources, &config.transport.certificate_file)?.remove(0);
            certificates(&mut sources, &config.transport.client_ca_file)?;
            artifacts.push(Artifact::Receiver {
                database: config.database.clone(),
                source_scope: source.scope().into(),
                receiver_scope: trust.scope().into(),
                receiver_node: config.identity.node_id,
                limits: config.limits,
                retention: config.retention.clone(),
            });
        }
        let mut manifests: BTreeMap<String, String> = BTreeMap::new();
        let mut raft_certificates = BTreeMap::new();
        for input in &inputs {
            let config = &input.config;
            config.registry.validate()?;
            config.manual_unseal.validate()?;
            if !(4..=128).contains(&config.max_inflight)
                || config.clients.is_empty()
                || !config.socket.is_absolute()
                || !config.operator_socket.is_absolute()
                || config.socket == config.operator_socket
            {
                return Err("invalid installation service capacity or clients");
            }
            let identity = config
                .integrity
                .as_ref()
                .ok_or("installation service machine configuration missing")?;
            let trust = machine(&mut sources, identity, &pinned)?;
            if !roster
                .entry(trust.scope().into())
                .or_default()
                .insert(identity.node_id)
            {
                return Err("duplicate installation machine node");
            }
            let mut clients = Vec::new();
            let mut workloads = BTreeSet::new();
            for client in &config.clients {
                if !crate::profile::identifier(&client.id)
                    || !crate::profile::identifier(&client.tenant)
                    || !workloads.insert(client.id.clone())
                    || !(1..=100000).contains(&client.requests_per_minute)
                    || client.operations.is_empty()
                    || client
                        .operations
                        .iter()
                        .any(|o| !configuration::client_operation(o))
                    || client.profiles.is_empty()
                    || client
                        .profiles
                        .iter()
                        .any(|id| !config.registry.profiles.iter().any(|p| &p.id == id))
                {
                    return Err("invalid installation client policy");
                }
                clients.push(configuration::client_policy(
                    &client.id,
                    &client.tenant,
                    &[0; 48],
                    &client.operations,
                    &client.profiles,
                    client.requests_per_minute,
                ));
            }
            let identity_path = config
                .identity_file
                .as_ref()
                .ok_or("installation identity policy missing")?;
            let mut identity_dependencies = BTreeMap::new();
            let policy = crate::identity::IdentityManager::inspect_public_configuration_using(
                identity_path,
                &workloads,
                config.manual_unseal.shares(),
                config.manual_unseal.threshold(),
                &mut |p| {
                    let bytes = sources.control(p, 262144, false)?;
                    if p != identity_path {
                        identity_dependencies
                            .insert(p.to_owned(), crate::identity::fingerprint(&bytes));
                    }
                    Ok(bytes)
                },
            )?;
            let mut delivery = None;
            let mut public_delivery = None;
            if let Some(publisher) = &input.publisher {
                audit_publisher::validate_public_config(publisher)?;
                let receiver_trust = public_trust(
                    &mut sources,
                    &publisher.receiver.scope,
                    &publisher.receiver.trusted_keys_file,
                    &pinned,
                )?;
                let matches = receiver_inputs
                    .iter()
                    .filter(|r| {
                        r.config.identity.scope == publisher.receiver.scope
                            && r.config.producers.scope == identity.scope
                            && publisher.transport.address.port()
                                == r.config.transport.listen.port()
                            && (r.config.transport.listen.ip().is_unspecified()
                                || r.config.transport.listen.ip()
                                    == publisher.transport.address.ip())
                            && publisher.transport.server_sha384.contains(&r.certificate)
                    })
                    .collect::<Vec<_>>();
                if matches.len() != 1 {
                    return Err("installation publisher destination requires one matching configured receiver");
                }
                let receiver = matches[0];
                let client_certificate =
                    certificates(&mut sources, &publisher.transport.certificate_file)?.remove(0);
                certificates(&mut sources, &publisher.transport.server_ca_file)?;
                if !receiver.config.transport.clients.iter().any(|c| {
                    c.node_id == identity.node_id && c.sha384.contains(&client_certificate)
                }) {
                    return Err(
                        "installation publisher certificate is not pinned for its source node",
                    );
                }
                if publisher.receiver_database_id.len() != 32
                    || !publisher
                        .receiver_database_id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err("invalid installation receiver database id");
                }
                if expectations
                    .receivers
                    .insert(
                        receiver.config.database.clone(),
                        publisher.receiver_database_id.clone(),
                    )
                    .is_some_and(|id| id != publisher.receiver_database_id)
                {
                    return Err("installation publishers disagree on receiver archive identity");
                }
                public_delivery = Some(audit_publisher::public_policy(publisher, &receiver_trust));
                delivery = Some(Destination {
                    scope: publisher.receiver.scope.clone(),
                    trust: receiver_trust.trust_digest().into(),
                    database: publisher.receiver_database_id.clone(),
                    limits: publisher.outbox,
                });
            }
            let local_policy = input
                .local
                .as_ref()
                .map(|d| crate::local_audit::public_policy(d.limits, delivery.is_some()));
            if let Some(descriptor) = &input.local {
                let mut local_delivery = delivery.clone();
                if let Some(destination) = &mut local_delivery {
                    destination.limits = descriptor.limits;
                }
                expectations
                    .local
                    .insert((identity.scope.clone(), identity.node_id), local_delivery);
                artifacts.push(Artifact::LocalAudit {
                    descriptor: descriptor.clone(),
                    scope: identity.scope.clone(),
                    node_id: identity.node_id,
                    storage_cipher: config.storage_cipher,
                });
            }
            let startup = configuration::cluster_policy(
                &config.registry,
                config.storage_cipher,
                &config.manual_unseal,
                public_delivery,
                local_policy,
                clients,
            );
            let raft = config
                .cluster
                .as_ref()
                .map(|cluster| {
                    cluster.validate()?;
                    if cluster.cluster_id != identity.scope
                        || cluster.node_id != identity.node_id
                        || cluster.peers.iter().map(|p| p.id).collect::<BTreeSet<_>>()
                            != trust.node_ids()
                    {
                        return Err("installation cluster and machine rosters differ");
                    }
                    let manifest = cluster.manifest_with_trust(
                        &startup,
                        &trust,
                        &pinned[&identity.scope].1,
                    )?;
                    if manifests
                        .insert(identity.scope.clone(), manifest.clone())
                        .is_some_and(|old| old != manifest)
                    {
                        return Err("installation cluster startup policies differ");
                    }
                    let certificate =
                        certificates(&mut sources, &cluster.certificate_file)?.remove(0);
                    certificates(&mut sources, &cluster.ca_file)?;
                    raft_certificates
                        .insert((identity.scope.clone(), identity.node_id), certificate);
                    Ok(Box::new(RaftFiles {
                        config: cluster.clone(),
                        expected_manifest_sha384: manifest,
                        identity_policy: policy.clone(),
                    }))
                })
                .transpose()?;
            expectations.services.insert(
                (identity.scope.clone(), identity.node_id),
                ServicePolicy {
                    cipher: config.storage_cipher,
                    profiles: config
                        .registry
                        .profiles
                        .iter()
                        .map(|p| Ok((p.id.clone(), p.revision, p.definition_digest()?)))
                        .collect::<Result<_>>()?,
                    identity_policy: policy,
                    identity_dependencies,
                    delivery,
                    startup,
                },
            );
            artifacts.push(Artifact::Service {
                database: config.database.clone(),
                scope: identity.scope.clone(),
                node_id: identity.node_id,
                raft,
            });
        }
        for input in &inputs {
            if let Some(cluster) = &input.config.cluster {
                for peer in &cluster.peers {
                    let certificate = raft_certificates
                        .get(&(cluster.cluster_id.clone(), peer.id))
                        .ok_or("installation omitted a configured Raft voter")?;
                    if peer.certificate_sha384 != *certificate
                        && !peer.additional_certificate_sha384.contains(certificate)
                    {
                        return Err(
                            "installation Raft peer certificate differs from configured pin",
                        );
                    }
                }
            }
        }
        for (scope, (trust, _)) in &pinned {
            if roster.get(scope) != Some(&trust.node_ids()) {
                return Err("installation does not cover every active node in a pinned scope");
            }
        }
        let plan = Plan {
            version: 2,
            scopes: self.scopes.clone(),
            artifacts,
        };
        let derived_plan = plan.clone();
        plan.inspect_using_with(sources, expectations, |inspection, context, sources| {
            finish(
                InstallationReport {
                    version: 2,
                    result: "verified_configured_inventory_not_activated",
                    coverage: "configured-components-in-pinned-scopes-only",
                    installation_sha384: crate::identity::fingerprint(
                        &serde_json::to_vec(self).map_err(|_| "installation encoding failed")?,
                    ),
                    derived_plan,
                    inspection,
                    private_references_not_read: references,
                },
                context,
                sources,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_capture_reuses_exact_bytes_but_rejects_changed_custody_before_reporting() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("public.json");
        std::fs::write(&path, b"original").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut sources = Sources::new(BTreeSet::new()).unwrap();
        assert_eq!(sources.control(&path, 64, false).unwrap(), b"original");
        assert_eq!(sources.control(&path, 64, false).unwrap(), b"original");
        assert_eq!(sources.files.len(), 1);
        assert!(sources.read(&path, 64).is_err());
        std::fs::write(&path, b"changed").unwrap();
        assert_eq!(sources.control(&path, 64, false).unwrap(), b"original");
        assert!(sources.finish().is_err());
        let mut sources = Sources::new(BTreeSet::new()).unwrap();
        assert!(sources.control(&path, 64, true).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(sources.control(&path, 64, false).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let alias = root.path().join("public-link.json");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(sources.control(&path, 64, false).is_err());
        std::fs::remove_file(&alias).unwrap();
        let parent_alias = root.path().join("directory-link");
        std::os::unix::fs::symlink(root.path(), &parent_alias).unwrap();
        sources.forbid([parent_alias.join("public.json")]).unwrap();
        assert!(sources.control(&path, 64, false).is_err());
    }
}
