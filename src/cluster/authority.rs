//! Public-only founding-document preparation. A prepared document is not a
//! committed membership revision and is not accepted as a live join permit.
use super::{membership::Configuration, Config, Result};
use crate::integrity::{PublicIdentity, Purpose, TrustedKeys};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::Path};

const MAX_BYTES: usize = 262_144;
pub mod application;
pub mod approvals;
pub(crate) mod durable;
pub mod enrollment;
pub(crate) mod runtime;
pub mod successor;
pub(crate) mod view;
pub use view::Status as MembershipStatus;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub document_file: std::path::PathBuf,
    pub root_sha384: String,
}
impl Pin {
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.document_file.is_absolute() || !digest(&self.root_sha384) {
            return Err("invalid founding authority pin");
        }
        Ok(())
    }
}
pub fn verify_startup_identity(
    config: &Config,
    identity: &crate::integrity::Identity,
) -> Result<()> {
    runtime::Runtime::preflight(config, identity)
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preparation {
    pub version: u32,
    pub cluster: Config,
    pub founding_keys: TrustedKeys,
    pub identity_policy_sha384: String,
    pub minimum_distinct_approvers: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(count: u64) -> Preparation {
        let scope = "founding-authority-test";
        Preparation {
            version: 1,
            cluster: Config {
                authority: None,
                cluster_id: scope.into(),
                node_id: 1,
                listen: "127.0.0.1:10001".parse().unwrap(),
                directory: "/nonexistent/founding-state".into(),
                certificate_file: "/nonexistent/certificate".into(),
                private_key_file: "/nonexistent/private-key".into(),
                ca_file: "/nonexistent/ca".into(),
                peers: (1..=count)
                    .map(|id| super::super::Peer {
                        id,
                        address: format!("127.0.0.1:{}", 10000 + id),
                        server_name: format!("member-{id}.invalid"),
                        certificate_sha384: format!("{id:096x}"),
                        additional_certificate_sha384: vec![],
                    })
                    .collect(),
            },
            founding_keys: TrustedKeys {
                version: 1,
                scope: scope.into(),
                keys: (1..=count)
                    .map(|id| crate::integrity::generate(scope, id).unwrap().public)
                    .collect(),
            },
            identity_policy_sha384: "a".repeat(96),
            minimum_distinct_approvers: 2,
        }
    }

    #[test]
    fn founding_root_is_canonical_across_nodes_ordering_and_equivalent_pin_sets() {
        for count in [3, 5] {
            let mut input = input(count);
            input.cluster.peers[0].additional_certificate_sha384 =
                vec![format!("{:096x}", 50), format!("{:096x}", 51)];
            let root = FoundingRoot::prepare(input.clone()).unwrap();
            input.cluster.node_id = count;
            input.cluster.listen = "127.0.0.1:19999".parse().unwrap();
            input.cluster.directory = "/different/local-directory".into();
            input.cluster.private_key_file = "/different/unopened-key".into();
            input.cluster.peers[0]
                .additional_certificate_sha384
                .reverse();
            let other = input.cluster.peers[0].additional_certificate_sha384[0].clone();
            input.cluster.peers[0].additional_certificate_sha384[0] =
                input.cluster.peers[0].certificate_sha384.clone();
            input.cluster.peers[0].certificate_sha384 = other;
            input.cluster.peers.reverse();
            input.founding_keys.keys.reverse();
            let next = FoundingRoot::prepare(input).unwrap();
            assert_eq!(root.encode().unwrap(), next.encode().unwrap());
            let summary = root.summary().unwrap();
            assert_eq!(summary.runtime_installation, "not_checked");
            assert_eq!(summary.voters.len(), count as usize);
            FoundingRoot::parse(&root.encode().unwrap(), &summary.root_sha384).unwrap();
        }
    }

    #[test]
    fn founding_root_digest_binds_transport_keys_policy_and_approval_requirement() {
        let original = input(3);
        let digest = FoundingRoot::prepare(original.clone())
            .unwrap()
            .summary()
            .unwrap()
            .root_sha384;
        let changes: [fn(&mut Preparation); 6] = [
            |v| v.cluster.peers[0].address = "127.0.0.1:20001".into(),
            |v| v.cluster.peers[0].server_name = "other.invalid".into(),
            |v| v.cluster.peers[0].certificate_sha384 = "b".repeat(96),
            |v| {
                v.founding_keys.keys[0] = crate::integrity::generate("founding-authority-test", 1)
                    .unwrap()
                    .public
            },
            |v| v.identity_policy_sha384 = "c".repeat(96),
            |v| v.minimum_distinct_approvers = 7,
        ];
        for change in changes {
            let mut value = original.clone();
            change(&mut value);
            let root = FoundingRoot::prepare(value).unwrap();
            assert_ne!(root.summary().unwrap().root_sha384, digest);
            assert!(FoundingRoot::parse(&root.encode().unwrap(), &digest).is_err());
        }
    }

    #[test]
    fn founding_root_rejects_wrong_scope_missing_or_historical_keys_and_bad_quorum() {
        let original = input(3);
        let changes: [fn(&mut Preparation); 11] = [
            |v| v.version = 2,
            |v| v.founding_keys.scope = "other-scope".into(),
            |v| {
                v.founding_keys.keys.pop();
            },
            |v| v.founding_keys.keys[0].active = false,
            |v| v.minimum_distinct_approvers = 1,
            |v| v.minimum_distinct_approvers = 33,
            |v| v.cluster.peers[1].id = 1,
            |v| v.cluster.peers[0].address = "127.0.0.1:0".into(),
            |v| v.cluster.peers[0].address = "bad host:10001".into(),
            |v| v.cluster.peers[0].server_name = "bad name".into(),
            |v| v.founding_keys.keys[0].purposes = Some(BTreeSet::from([Purpose::Snapshot])),
        ];
        for change in changes {
            let mut value = original.clone();
            change(&mut value);
            assert!(FoundingRoot::prepare(value).is_err());
        }
    }

    #[test]
    fn founding_root_parser_rejects_noncanonical_metadata_unknown_fields_and_wrong_pins() {
        let root = FoundingRoot::prepare(input(3)).unwrap();
        let expected = root.summary().unwrap().root_sha384;
        let mut value = serde_json::to_value(&root).unwrap();
        value["unexpected"] = serde_json::json!(true);
        assert!(FoundingRoot::parse(&serde_json::to_vec(&value).unwrap(), &expected).is_err());
        let mut invalid = root.clone();
        invalid.descriptors.reverse();
        assert!(invalid.encode().is_err());
        let mut invalid = root.clone();
        invalid.descriptors[0].machine_key_id = "0".repeat(96);
        assert!(invalid.encode().is_err());
        let mut invalid = root.clone();
        invalid.founding_keys.keys[0].purposes = None;
        assert!(invalid.encode().is_err());
        assert!(FoundingRoot::parse(&vec![b' '; MAX_BYTES + 1], &expected).is_err());
        assert!(FoundingRoot::parse(&root.encode().unwrap(), &"0".repeat(96)).is_err());
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Role {
    Voter,
    Learner,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    node_id: u64,
    role: Role,
    address: String,
    server_name: String,
    certificate_sha384: Vec<String>,
    machine_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admission_instance_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FoundingRoot {
    version: u32,
    cluster_id: String,
    founding_keys: TrustedKeys,
    configuration: Configuration,
    descriptors: Vec<Descriptor>,
    identity_policy_sha384: String,
    minimum_distinct_approvers: u8,
}

#[derive(Serialize)]
pub struct Summary {
    pub root_sha384: String,
    pub cluster_id: String,
    pub voters: Vec<u64>,
    pub identity_policy_sha384: String,
    pub minimum_distinct_approvers: u8,
    pub runtime_installation: &'static str,
}

fn digest(value: &str) -> bool {
    value.len() == 96
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn endpoint(value: &str) -> bool {
    if let Ok(address) = value.parse::<std::net::SocketAddr>() {
        return address.port() != 0;
    }
    value.rsplit_once(':').is_some_and(|(host, port)| {
        !host.contains(':')
            && port.parse::<u16>().is_ok_and(|port| port != 0)
            && tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_owned()).is_ok()
    })
}

impl Preparation {
    pub fn load(path: &Path) -> Result<Self> {
        serde_json::from_slice(&crate::integrity::read_file(path, false)?)
            .map_err(|_| "invalid membership root preparation")
    }
}

impl FoundingRoot {
    pub fn encode_trust(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(&self.founding_keys).map_err(|_| "founding trust encoding failed")
    }
    pub fn prepare(input: Preparation) -> Result<Self> {
        if input.version != 1 {
            return Err("unsupported membership root preparation version");
        }
        input.cluster.validate()?;
        let mut keys = crate::integrity::combine_trust(vec![input.founding_keys])?;
        if keys.scope != input.cluster.cluster_id {
            return Err("membership root machine scope mismatch");
        }
        for key in &mut keys.keys {
            if key.purposes.is_none() {
                key.purposes = Some(crate::integrity::rollover::PURPOSES.into_iter().collect());
            }
        }
        let mut descriptors = Vec::new();
        for peer in &input.cluster.peers {
            let key = keys
                .keys
                .iter()
                .find(|key| key.node_id == peer.id && key.active)
                .ok_or("membership root missing founding key")?;
            let mut pins = vec![peer.certificate_sha384.clone()];
            pins.extend(peer.additional_certificate_sha384.clone());
            pins.sort();
            descriptors.push(Descriptor {
                node_id: peer.id,
                role: Role::Voter,
                address: peer.address.clone(),
                server_name: peer.server_name.clone(),
                certificate_sha384: pins,
                machine_key_id: key.key_id.clone(),
                admission_instance_id: None,
            });
        }
        descriptors.sort_by_key(|d| d.node_id);
        let root = Self {
            version: 1,
            cluster_id: input.cluster.cluster_id,
            founding_keys: keys,
            configuration: Configuration::fixed(descriptors.iter().map(|d| d.node_id))?,
            descriptors,
            identity_policy_sha384: input.identity_policy_sha384,
            minimum_distinct_approvers: input.minimum_distinct_approvers,
        };
        root.validate()?;
        Ok(root)
    }

    fn validate(&self) -> Result<()> {
        if self.version != 1
            || !crate::profile::identifier(&self.cluster_id)
            || self.founding_keys.scope != self.cluster_id
            || !digest(&self.identity_policy_sha384)
            || !(2..=32).contains(&self.minimum_distinct_approvers)
            || !matches!(self.descriptors.len(), 3 | 5)
        {
            return Err("invalid founding membership authority");
        }
        let canonical = crate::integrity::combine_trust(vec![self.founding_keys.clone()])?;
        if serde_json::to_vec(&canonical).map_err(|_| "invalid founding keys")?
            != serde_json::to_vec(&self.founding_keys).map_err(|_| "invalid founding keys")?
            || canonical.keys.len() != self.descriptors.len()
            || canonical
                .keys
                .iter()
                .any(|key| !key.active || !key.bounds.is_empty() || key.purposes.is_none())
        {
            return Err("founding keys must be canonical active keys with explicit permissions");
        }
        let ids: BTreeSet<_> = self.descriptors.iter().map(|d| d.node_id).collect();
        self.configuration.require_fixed(&ids)?;
        let mut previous = 0;
        let mut addresses = BTreeSet::new();
        let mut pins = BTreeSet::new();
        for descriptor in &self.descriptors {
            if descriptor.role != Role::Voter
                || descriptor.admission_instance_id.is_some()
                || descriptor.node_id <= previous
                || descriptor.address.is_empty()
                || descriptor.address.len() > 512
                || !endpoint(&descriptor.address)
                || !addresses.insert(&descriptor.address)
                || descriptor.server_name.is_empty()
                || descriptor.server_name.len() > 253
                || tokio_rustls::rustls::pki_types::ServerName::try_from(
                    descriptor.server_name.clone(),
                )
                .is_err()
                || !(1..=3).contains(&descriptor.certificate_sha384.len())
                || descriptor
                    .certificate_sha384
                    .windows(2)
                    .any(|p| p[0] >= p[1])
            {
                return Err("invalid or noncanonical founding descriptor");
            }
            previous = descriptor.node_id;
            for pin in &descriptor.certificate_sha384 {
                if !digest(pin) || !pins.insert(pin) {
                    return Err("invalid or duplicate founding certificate pin");
                }
            }
            let key: &PublicIdentity = canonical
                .keys
                .iter()
                .find(|key| key.node_id == descriptor.node_id)
                .ok_or("founding descriptor key missing")?;
            if key.key_id != descriptor.machine_key_id
                || !key.purposes.as_ref().is_some_and(|allowed| {
                    [
                        Purpose::ReplicatedMutation,
                        Purpose::RaftEntry,
                        Purpose::StateManifest,
                        Purpose::Snapshot,
                        Purpose::TrustTransition,
                        Purpose::MembershipTransition,
                        Purpose::MembershipPossession,
                    ]
                    .iter()
                    .all(|p| allowed.contains(p))
                })
            {
                return Err("founding descriptor key or cluster permissions mismatch");
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| "membership root encoding failed")?;
        if bytes.len() > MAX_BYTES {
            return Err("membership root exceeds byte bound");
        }
        Ok(bytes)
    }

    pub fn parse(bytes: &[u8], expected_sha384: &str) -> Result<Self> {
        if bytes.len() > MAX_BYTES || !digest(expected_sha384) {
            return Err("invalid membership root size or expected digest");
        }
        let root: Self = serde_json::from_slice(bytes).map_err(|_| "invalid membership root")?;
        if root.summary()?.root_sha384 != expected_sha384 {
            return Err("membership root digest mismatch");
        }
        Ok(root)
    }

    pub fn load(path: &Path, expected_sha384: &str) -> Result<Self> {
        Self::parse(&crate::integrity::read_file(path, false)?, expected_sha384)
    }

    pub fn summary(&self) -> Result<Summary> {
        let encoded = self.encode()?;
        let mut framed = b"keyloom:membership-root:v1\0".to_vec();
        framed.extend(encoded);
        Ok(Summary {
            root_sha384: crate::identity::fingerprint(&framed),
            cluster_id: self.cluster_id.clone(),
            voters: self.descriptors.iter().map(|d| d.node_id).collect(),
            identity_policy_sha384: self.identity_policy_sha384.clone(),
            minimum_distinct_approvers: self.minimum_distinct_approvers,
            runtime_installation: "not_checked",
        })
    }
}
