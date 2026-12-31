//! Authenticated, stopped-graph inspection of proposed successor settings.
//! This capability never authorizes readiness, activation or runtime admission.
use super::*;
pub mod activation;
pub mod authorization;
pub mod credentials;
pub mod generation;
pub mod readiness;

pub(crate) struct AuthorizedInspection {
    layout: successor_layout::Layout,
    roots: Vec<PathBuf>,
    guards: BTreeMap<PathBuf, String>,
    consumed: BTreeSet<PathBuf>,
    expected: Context,
    topologies: BTreeMap<Component, Option<String>>,
}

fn topology(artifact: &Artifact) -> Result<Option<String>> {
    match artifact {
        Artifact::Service { raft, .. } => raft
            .as_ref()
            .map(|raft| {
                let config = &raft.config;
                // The retained manifest binds logical membership, not endpoints.
                // Preserve captured transport policy separately for cold activation.
                serde_json::to_vec(&(
                    "keyloom:successor-captured-topology:v1",
                    &config.cluster_id,
                    config.node_id,
                    config.listen,
                    &config.peers,
                ))
                .map(|bytes| crate::identity::fingerprint(&bytes))
                .map_err(|_| "successor Raft topology encoding failed")
            })
            .transpose(),
        _ => Ok(None),
    }
}

impl AuthorizedInspection {
    // The only constructor is reached with all prepared staging locks held and
    // the complete output graph already authenticated. Never deserialize this.
    fn create(
        prepared: &Prepared,
        original: &InstallationReport,
        context: &Context,
        custody: &mut Sources,
    ) -> Result<Self> {
        let mut expected = context.successor_view()?;
        let mut receivers = BTreeMap::new();
        let mut guards = BTreeMap::new();
        let mut topologies = BTreeMap::new();
        for artifact in &original.derived_plan.artifacts {
            if matches!(artifact, Artifact::Service { .. }) {
                topologies.insert(Component::artifact(artifact), topology(artifact)?);
            }
        }
        for entry in &prepared.draft.evidence.components {
            let name = match entry.component.kind {
                Kind::Service => "store.admission.json",
                Kind::LocalAudit => "denials.admission.json",
                Kind::Receiver => "archive.admission.json",
            };
            let path = entry.directory.path.join(name);
            let bytes = custody.captured_bytes(&path, crate::admission::MAX_BYTES)?;
            let guard = crate::admission::Guard::parse(&bytes)?;
            if guard.content.binding != entry.admission
                || guard.content.phase != crate::admission::Phase::Staged
            {
                return Err("prepared successor guard differs from exact component binding");
            }
            guards.insert(path, crate::identity::fingerprint(&bytes));
            if entry.component.kind == Kind::Receiver {
                let database = original
                    .derived_plan
                    .artifacts
                    .iter()
                    .find_map(|a| {
                        if Component::artifact(a) != entry.component {
                            return None;
                        }
                        match a {
                            Artifact::Receiver { database, .. } => Some(database),
                            _ => None,
                        }
                    })
                    .ok_or("prepared receiver has no captured configured predecessor")?;
                if let Some(id) = expected.expectations.receivers.get(database) {
                    receivers.insert(entry.directory.path.join("archive.sqlite"), id.clone());
                }
            }
        }
        expected.expectations.receivers = receivers;
        Ok(Self {
            layout: successor_layout::Layout::from_evidence(&prepared.draft.evidence)?,
            roots: prepared
                .draft
                .evidence
                .components
                .iter()
                .map(|c| {
                    std::fs::canonicalize(&c.directory.path)
                        .map_err(|_| "prepared successor root unavailable")
                })
                .collect::<Result<Vec<_>>>()?,
            guards,
            consumed: BTreeSet::new(),
            expected,
            topologies,
        })
    }
    pub(crate) fn layout(&self, artifacts: &[Artifact]) -> Result<()> {
        self.layout.check_artifacts(artifacts)?;
        for artifact in artifacts {
            if matches!(artifact, Artifact::Service { .. })
                && self.topologies.get(&Component::artifact(artifact)) != Some(&topology(artifact)?)
            {
                return Err("successor Raft topology differs from captured transport policy");
            }
        }
        Ok(())
    }
    pub(crate) fn public_dependency(&self, path: &Path) -> Result<()> {
        let resolved =
            std::fs::canonicalize(path).map_err(|_| "successor public dependency unavailable")?;
        if self
            .roots
            .iter()
            .any(|root| path.starts_with(root) || resolved.starts_with(root))
        {
            return Err(
                "successor configuration dependencies must remain outside prepared payload roots",
            );
        }
        Ok(())
    }
    pub(crate) fn context(&self, actual: &Context) -> Result<()> {
        if actual.scopes.len() != self.expected.scopes.len()
            || actual.expectations != self.expected.expectations
            || actual.original_epoch_inventory
        {
            return Err(
                "successor configuration differs from preserved logical startup or identity policy",
            );
        }
        for (scope, expected) in &self.expected.scopes {
            let actual = actual.keys(scope)?;
            if actual.current.trust_digest() != expected.current.trust_digest()
                || actual.successor.trust_digest() != expected.current.trust_digest()
                || actual.recipient_id != expected.recipient_id
            {
                return Err("successor configuration trust differs from prepared authority");
            }
        }
        Ok(())
    }
    pub(crate) fn guard(
        &mut self,
        path: &Path,
        bytes: &[u8],
        guard: &crate::admission::Guard,
    ) -> Result<()> {
        if self.guards.get(path) != Some(&crate::identity::fingerprint(bytes))
            || guard.content.phase != crate::admission::Phase::Staged
            || !self.consumed.insert(path.to_owned())
        {
            return Err("successor inspection guard is changed, unexpected or repeated");
        }
        Ok(())
    }
    pub(crate) fn complete(&self) -> Result<()> {
        if self.consumed.len() != self.guards.len() {
            return Err("successor inspection did not cover the complete staged guard set");
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct ConfigurationInspection {
    pub version: u32,
    pub result: &'static str,
    pub prepared_sha384: String,
    pub configuration: InstallationReport,
    pub private_credentials_verified: bool,
    pub ready: bool,
    pub activated: bool,
}

impl Prepared {
    /// Authenticate the exact preparation and inspect candidate public settings
    /// while holding complete prepared-graph custody. Does not load private keys.
    pub fn inspect_successor_configuration(
        &self,
        original: &Installation,
        proposed: &Installation,
        expected_sha384: &str,
    ) -> Result<ConfigurationInspection> {
        if !staging::canonical_hash(expected_sha384) || self.fingerprint()? != expected_sha384 {
            return Err("successor preparation differs from independently pinned fingerprint");
        }
        quiescence::prepared_graph_with_outputs(original, self, |report, context, _, custody| {
            let mut sources = Sources::new(BTreeSet::new())?;
            sources.successor_admissions = Some(AuthorizedInspection::create(
                self, report, context, custody,
            )?);
            proposed.inspect_sources_with(sources, |configuration, _, _| {
                Ok(ConfigurationInspection {
                    version: 1,
                    result: "verified_successor_public_configuration_not_ready_or_activated",
                    prepared_sha384: expected_sha384.into(),
                    configuration,
                    private_credentials_verified: false,
                    ready: false,
                    activated: false,
                })
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact() -> Artifact {
        Artifact::Service {
            scope: "cluster".into(),
            node_id: 1,
            database: "/prepared/store.sqlite".into(),
            raft: Some(Box::new(RaftFiles {
                config: crate::cluster::Config {
                    authority: None,
                    cluster_id: "cluster".into(),
                    node_id: 1,
                    listen: "127.0.0.1:9000".parse().unwrap(),
                    directory: "/prepared".into(),
                    certificate_file: "/public/cert.pem".into(),
                    private_key_file: "/private/key.pem".into(),
                    ca_file: "/public/ca.pem".into(),
                    peers: vec![crate::cluster::Peer {
                        id: 1,
                        address: "127.0.0.1:9000".into(),
                        server_name: "node.test".into(),
                        certificate_sha384: "a".repeat(96),
                        additional_certificate_sha384: vec![],
                    }],
                },
                expected_manifest_sha384: "b".repeat(96),
                identity_policy: "c".repeat(96),
            })),
        }
    }
    #[test]
    fn captured_transport_checks_fields_not_bound_by_logical_manifest() {
        let original = artifact();
        let expected = topology(&original).unwrap();
        for field in 0..7 {
            let mut altered = original.clone();
            if let Artifact::Service {
                raft: Some(raft), ..
            } = &mut altered
            {
                let config = &mut raft.config;
                match field {
                    0 => config.listen = "127.0.0.1:9001".parse().unwrap(),
                    1 => config.peers[0].address = "127.0.0.1:9001".into(),
                    2 => config.peers[0].server_name = "different.test".into(),
                    3 => config.peers[0].certificate_sha384 = "d".repeat(96),
                    4 => config.peers[0]
                        .additional_certificate_sha384
                        .push("e".repeat(96)),
                    5 => config.node_id = 2,
                    _ => config.cluster_id = "other".into(),
                }
            }
            assert_ne!(topology(&altered).unwrap(), expected);
        }
        let mut relocated = original;
        if let Artifact::Service {
            raft: Some(raft), ..
        } = &mut relocated
        {
            raft.config.directory = "/other-prepared".into();
            raft.config.certificate_file = "/new-public/cert.pem".into();
            raft.config.private_key_file = "/new-private/key.pem".into();
            raft.config.ca_file = "/new-public/ca.pem".into();
        }
        // Root and public certificate checks remain separate from topology.
        assert_eq!(topology(&relocated).unwrap(), expected);
    }
}
