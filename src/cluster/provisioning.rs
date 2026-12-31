//! Bounded private-plane enrollment transport. Decoding is not authorization:
//! callers must still consume the existing pinned enrollment/grant verifiers.
use super::{authority::enrollment, service_activation, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use prost::Message;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SNAPSHOT_BYTES: usize = super::transport::MAX_FRAME;

#[derive(Clone, Serialize, Deserialize)]
enum Version {
    #[serde(rename = "v1")]
    V1,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    MembershipChain,
    Enrollment,
    LearnerActivation,
    ServiceRefresh,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainReply {
    api_version: Version,
    kind: Kind,
    pub root_sha384: String,
    pub manifest_sha384: String,
    pub chain_sha384: String,
    pub chain: super::authority::successor::Chain,
}
impl ChainReply {
    pub(crate) fn new(chain: super::authority::successor::Chain, manifest: &str) -> Result<Self> {
        let value = Self {
            api_version: Version::V1,
            kind: Kind::MembershipChain,
            root_sha384: chain.root().summary()?.root_sha384,
            manifest_sha384: manifest.into(),
            chain_sha384: chain.digest()?,
            chain,
        };
        value.verify(&value.root_sha384, manifest)?;
        Ok(value)
    }
    pub fn verify(&self, root: &str, manifest: &str) -> Result<()> {
        if self.kind != Kind::MembershipChain
            || self.root_sha384 != root
            || self.manifest_sha384 != manifest
            || self.chain.digest()? != self.chain_sha384
        {
            return Err("provisioning chain binding differs");
        }
        self.chain.verify(root)?;
        Ok(())
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        decode(bytes, 270_336)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotBundle<A> {
    api_version: Version,
    kind: Kind,
    authorization: A,
    snapshot_base64: String,
}
impl<A: Serialize + DeserializeOwned> SnapshotBundle<A> {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        decode(bytes, MAX_BUNDLE_BYTES)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| "provisioning bundle encoding failed")?;
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err("provisioning bundle exceeds byte bound");
        }
        Ok(bytes)
    }
    fn new(kind: Kind, authorization: A, snapshot: raft::eraftpb::Snapshot) -> Result<Self> {
        let bytes = snapshot.encode_to_vec();
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err("provisioning snapshot exceeds byte bound");
        }
        let value = Self {
            api_version: Version::V1,
            kind,
            authorization,
            snapshot_base64: B64.encode(bytes),
        };
        value.encode()?;
        Ok(value)
    }
    fn snapshot(&self, kind: Kind) -> Result<raft::eraftpb::Snapshot> {
        if self.kind != kind || self.snapshot_base64.len() > MAX_SNAPSHOT_BYTES.div_ceil(3) * 4 {
            return Err("provisioning bundle kind or size differs");
        }
        let bytes = B64
            .decode(&self.snapshot_base64)
            .map_err(|_| "invalid provisioning snapshot base64")?;
        if bytes.is_empty()
            || bytes.len() > MAX_SNAPSHOT_BYTES
            || B64.encode(&bytes) != self.snapshot_base64
        {
            return Err("provisioning snapshot encoding differs");
        }
        let snapshot = raft::eraftpb::Snapshot::decode(bytes.as_slice())
            .map_err(|_| "invalid provisioning snapshot")?;
        if snapshot.encode_to_vec() != bytes
            || snapshot.is_empty()
            || snapshot.data.len() > MAX_SNAPSHOT_BYTES - 4096
        {
            return Err("noncanonical provisioning snapshot");
        }
        super::membership::Configuration::from_raft(snapshot.get_metadata().get_conf_state())?;
        Ok(snapshot)
    }
}
pub type EnrollmentBundle = SnapshotBundle<enrollment::Enrollment>;
pub type ServiceBundle = SnapshotBundle<service_activation::Grant>;
impl EnrollmentBundle {
    pub fn from_export(export: enrollment::Export) -> Result<Self> {
        Self::new(Kind::Enrollment, export.enrollment, export.snapshot)
    }
    pub fn into_export(self) -> Result<enrollment::Export> {
        let snapshot = self.snapshot(Kind::Enrollment)?;
        Ok(enrollment::Export {
            enrollment: self.authorization,
            snapshot,
        })
    }
}
impl ServiceBundle {
    pub fn from_export(export: service_activation::Export) -> Result<Self> {
        Self::new(Kind::ServiceRefresh, export.grant, export.snapshot)
    }
    pub fn into_export(self) -> Result<service_activation::Export> {
        let snapshot = self.snapshot(Kind::ServiceRefresh)?;
        Ok(service_activation::Export {
            grant: self.authorization,
            snapshot,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationReply {
    api_version: Version,
    kind: Kind,
    grant: enrollment::activation::Grant,
}
impl ActivationReply {
    pub(crate) fn new(grant: enrollment::activation::Grant) -> Self {
        Self {
            api_version: Version::V1,
            kind: Kind::LearnerActivation,
            grant,
        }
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        decode(bytes, 4 * 1024 * 1024)
    }
    pub fn into_grant(self) -> Result<enrollment::activation::Grant> {
        if self.kind != Kind::LearnerActivation {
            return Err("provisioning activation kind differs");
        }
        self.grant.encode()?;
        Ok(self.grant)
    }
}
fn decode<T: DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T> {
    if bytes.is_empty() || bytes.len() > max {
        return Err("provisioning response exceeds byte bound");
    }
    serde_json::from_slice(bytes).map_err(|_| "invalid provisioning response")
}

pub fn target_binding(
    chain: &super::authority::successor::Chain,
    root: &str,
    identity: &crate::integrity::Identity,
) -> Result<crate::admission::Binding> {
    enrollment::committed_instance(chain, root, identity)
}
