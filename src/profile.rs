use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Algorithm {
    #[serde(rename = "ml-kem-1024")]
    MlKem1024,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
    #[serde(rename = "ml-kem-768")]
    MlKem768,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DataPolicy {
    ServerMessage,
    DigestOnly,
    LocalEncryption,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyCustody {
    Service,
    Customer,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DigestAlgorithm {
    #[serde(rename = "sha-384")]
    Sha384,
    #[serde(rename = "sha-512")]
    Sha512,
}
impl DigestAlgorithm {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha384 => "sha-384",
            Self::Sha512 => "sha-512",
        }
    }
    pub fn byte_len(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionKdf {
    #[serde(rename = "hkdf-sha384")]
    HkdfSha384,
    #[serde(rename = "hkdf-sha512")]
    HkdfSha512,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptionCipher {
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "chacha20-poly1305")]
    ChaCha20Poly1305,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionSuite {
    pub kdf: EncryptionKdf,
    pub cipher: EncryptionCipher,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EncryptionParameters {
    pub kem: Algorithm,
    pub kdf: EncryptionKdf,
    pub cipher: EncryptionCipher,
    pub key_bytes: usize,
    pub hkdf_salt_bytes: usize,
    pub nonce_bytes: usize,
    pub tag_bytes: usize,
    pub execution: &'static str,
    pub fresh_key_per_object_required: bool,
    pub protocol_context_binding_required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub id: String,
    pub revision: u32,
    pub algorithm: Algorithm,
    pub operations: BTreeSet<String>,
    pub context: String,
    pub max_message_bytes: usize,
    pub shared_secret_policy: String,
    // Skip absent fields so persisted historical profile definitions/AAD remain byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_policy: Option<DataPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_custody: Option<KeyCustody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_algorithm: Option<DigestAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_suite: Option<EncryptionSuite>,
}

/// Operator-authored advisory metadata, separate from immutable cryptographic profiles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileGuidance {
    pub profile_id: String,
    pub profile_revision: u32,
    pub summary: String,
    pub recommended_uses: Vec<String>,
    pub considerations: Vec<String>,
    pub operational_requirements: Vec<String>,
}
impl ProfileGuidance {
    fn validate(&self) -> bool {
        let text = |s: &str| !s.trim().is_empty() && s.len() <= 1024;
        text(&self.summary)
            && [
                &self.recommended_uses,
                &self.considerations,
                &self.operational_requirements,
            ]
            .iter()
            .all(|items| !items.is_empty() && items.len() <= 16 && items.iter().all(|s| text(s)))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_guidance: Vec<ProfileGuidance>,
    #[serde(default)]
    pub security_policy: SecurityPolicy,
    pub profiles: Vec<Profile>,
    pub active: BTreeMap<String, u32>,
}

/// Deployment policy is independent of whether an algorithm provider exists.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub enum SecurityPolicy {
    #[default]
    #[serde(rename = "cnsa-2.0-algorithms")]
    Cnsa2,
    #[serde(rename = "supported-algorithms")]
    Supported,
}
impl SecurityPolicy {
    pub fn allows(self, algorithm: &Algorithm) -> bool {
        algorithm.descriptor().implemented
            && (matches!(self, Self::Supported) || algorithm.is_cnsa2())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AlgorithmKind {
    Kem,
    Signature,
}
#[derive(Clone, Copy, Debug, Serialize)]
pub struct AlgorithmDescriptor {
    pub kind: AlgorithmKind,
    pub implemented: bool,
    pub public_key_bytes: usize,
    pub ciphertext_bytes: Option<usize>,
    pub signature_bytes: Option<usize>,
    pub description: &'static str,
}
pub fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Algorithm {
    /// Single capability table; a new provider must supply an explicit descriptor.
    pub fn descriptor(&self) -> AlgorithmDescriptor {
        use AlgorithmKind::*;
        let (kind, implemented, public_key_bytes, ciphertext_bytes, signature_bytes, description) =
            match self {
                Self::MlKem1024 => (
                    Kem,
                    true,
                    1568,
                    Some(1568),
                    None,
                    "ML-KEM-1024 post-quantum key encapsulation",
                ),
                Self::MlDsa87 => (
                    Signature,
                    true,
                    2592,
                    None,
                    Some(4627),
                    "ML-DSA-87 post-quantum signatures",
                ),
                Self::MlKem768 => (
                    Kem,
                    false,
                    1184,
                    Some(1088),
                    None,
                    "Archived ML-KEM-768 key encapsulation; provider unavailable",
                ),
                Self::MlDsa65 => (
                    Signature,
                    false,
                    1952,
                    None,
                    Some(3309),
                    "Archived ML-DSA-65 signatures; provider unavailable",
                ),
            };
        AlgorithmDescriptor {
            kind,
            implemented,
            public_key_bytes,
            ciphertext_bytes,
            signature_bytes,
            description,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Self::MlKem1024 => "ml-kem-1024",
            Self::MlDsa87 => "ml-dsa-87",
            Self::MlKem768 => "ml-kem-768",
            Self::MlDsa65 => "ml-dsa-65",
        }
    }
    pub fn is_kem(&self) -> bool {
        self.descriptor().kind == AlgorithmKind::Kem
    }

    pub fn is_cnsa2(&self) -> bool {
        matches!(self, Self::MlKem1024 | Self::MlDsa87)
    }
}

pub fn crypto_operation(operation: &str) -> bool {
    [
        "sign",
        "verify",
        "sign-digest",
        "verify-digest",
        "encapsulate",
        "decapsulate",
    ]
    .contains(&operation)
}
impl EncryptionCipher {
    /// Key, nonce and authentication-tag sizes for this exact cipher identifier.
    pub fn sizes(self) -> (usize, usize, usize) {
        match self {
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => (32, 12, 16),
        }
    }
}
impl Profile {
    /// Persistent definition fingerprint v1. Keep the typed serialization stable:
    /// absent extension fields are omitted and operation sets are ordered. New
    /// algorithms get new profile revisions without changing existing bytes.
    pub(crate) fn definition_digest(&self) -> Result<String, &'static str> {
        let encoded = serde_json::to_vec(&("keyloom:profile-definition:v1", self))
            .map_err(|_| "invalid profile")?;
        Ok(crate::identity::fingerprint(&encoded))
    }

    pub fn description(&self) -> &str {
        self.description
            .as_deref()
            .unwrap_or(self.algorithm.descriptor().description)
    }

    pub fn effective_data_policy(&self) -> DataPolicy {
        self.data_policy.unwrap_or(if self.algorithm.is_kem() {
            DataPolicy::LocalEncryption
        } else {
            DataPolicy::ServerMessage
        })
    }
    pub fn effective_key_custody(&self) -> KeyCustody {
        self.key_custody.unwrap_or(KeyCustody::Service)
    }
    pub fn encryption_parameters(&self) -> Option<EncryptionParameters> {
        self.encryption_suite.map(|suite| EncryptionParameters {
            kem: self.algorithm.clone(),
            kdf: suite.kdf,
            cipher: suite.cipher,
            key_bytes: suite.cipher.sizes().0,
            hkdf_salt_bytes: 32,
            nonce_bytes: suite.cipher.sizes().1,
            tag_bytes: suite.cipher.sizes().2,
            execution: "customer-side",
            fresh_key_per_object_required: true,
            protocol_context_binding_required: true,
        })
    }
    pub fn permits(&self, operation: &str) -> bool {
        self.operations.contains(operation)
            && match self.effective_data_policy() {
                DataPolicy::ServerMessage => ["sign", "verify"].contains(&operation),
                DataPolicy::DigestOnly => ["sign-digest", "verify-digest"].contains(&operation),
                DataPolicy::LocalEncryption => {
                    operation == "encapsulate"
                        || (operation == "decapsulate"
                            && self.effective_key_custody() == KeyCustody::Service)
                }
            }
    }
    pub fn validate_data_policy(&self) -> Result<(), &'static str> {
        if self.encryption_suite.is_some()
            && (!self.algorithm.is_kem()
                || !self.algorithm.descriptor().implemented
                || self.effective_data_policy() != DataPolicy::LocalEncryption)
        {
            return Err("encryption suites require a KEM and local-encryption policy");
        }

        match self.algorithm.descriptor().kind {
            AlgorithmKind::Signature => {
                if self.effective_key_custody() != KeyCustody::Service
                    || self.effective_data_policy() == DataPolicy::LocalEncryption
                {
                    return Err("invalid signing custody/data policy");
                }
                if (self.effective_data_policy() == DataPolicy::DigestOnly)
                    != self.digest_algorithm.is_some()
                {
                    return Err("digest-only profiles require a pinned digest algorithm");
                }
            }
            _ => {
                if self.effective_data_policy() != DataPolicy::LocalEncryption
                    || self.digest_algorithm.is_some()
                {
                    return Err("KEM profiles require local encryption policy");
                }
            }
        }
        if self.operations.iter().any(|op| !self.permits(op)) {
            return Err("operation violates profile data/custody policy");
        }
        Ok(())
    }
}

impl Registry {
    pub fn guidance_for(&self, profile: &Profile) -> Option<&ProfileGuidance> {
        self.profile_guidance
            .iter()
            .find(|g| g.profile_id == profile.id && g.profile_revision == profile.revision)
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        let mut seen = BTreeSet::new();
        for p in &self.profiles {
            if !identifier(&p.id)
                || p.revision == 0
                || !seen.insert((&p.id, p.revision))
                || p.context.is_empty()
                || p.context.len() > 255
                || p.max_message_bytes > 65_536
                || p.max_message_bytes == 0
                || p.operations.is_empty()
                || p.description
                    .as_ref()
                    .is_some_and(|d| d.trim().is_empty() || d.len() > 1024)
            {
                return Err("invalid profile");
            }
            p.validate_data_policy()?;
            let expected = if p.algorithm.is_kem() {
                "return-to-authorized-caller"
            } else {
                "none"
            };
            if p.shared_secret_policy != expected {
                return Err("invalid shared secret policy");
            }
        }
        let mut guidance_seen = BTreeSet::new();
        for guidance in &self.profile_guidance {
            if !guidance.validate()
                || self
                    .get(&guidance.profile_id, guidance.profile_revision)
                    .is_none()
                || !guidance_seen.insert((&guidance.profile_id, guidance.profile_revision))
            {
                return Err("invalid, duplicate or unbound profile guidance");
            }
        }
        for (id, revision) in &self.active {
            if self
                .get(id, *revision)
                .is_none_or(|p| !self.security_policy.allows(&p.algorithm))
            {
                return Err(
                    "active profiles must have an implemented algorithm allowed by security policy",
                );
            }
        }
        Ok(())
    }

    pub fn get(&self, id: &str, revision: u32) -> Option<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.id == id && p.revision == revision)
    }

    pub fn resolve(&self, id: &str, revision: Option<u32>) -> Option<&Profile> {
        self.get(id, revision.or_else(|| self.active.get(id).copied())?)
            .filter(|p| self.security_policy.allows(&p.algorithm))
    }
}

#[cfg(test)]
mod definition_digest_tests {
    use super::*;
    #[test]
    fn persistent_definition_encoding_has_a_stable_versioned_vector() {
        let profile: Profile = serde_json::from_value(serde_json::json!({
            "id":"digest-vector","revision":1,"algorithm":"ml-dsa-87",
            "operations":["verify","sign"],"context":"digest-vector.v1",
            "max_message_bytes":64,"shared_secret_policy":"none"
        }))
        .unwrap();
        assert_eq!(profile.definition_digest().unwrap(),"e03f59f02f4a0341cbf53b0c1eb69ecc6e6d08b8952796a07679e43c88d6f032f36f4ea904ba5dd80d7e3f79bff42887");
        let reordered:Profile=serde_json::from_str(r#"{"shared_secret_policy":"none","context":"digest-vector.v1","operations":["sign","verify"],"algorithm":"ml-dsa-87","revision":1,"id":"digest-vector","max_message_bytes":64,"description":null}"#).unwrap();
        assert_eq!(
            profile.definition_digest().unwrap(),
            reordered.definition_digest().unwrap()
        );
        for change in ["revision", "context", "description", "limit", "operations"] {
            let mut altered = profile.clone();
            match change {
                "revision" => altered.revision += 1,
                "context" => altered.context.push('x'),
                "description" => altered.description = Some("new description".into()),
                "limit" => altered.max_message_bytes += 1,
                "operations" => {
                    altered.operations.remove("verify");
                }
                _ => unreachable!(),
            }
            assert_ne!(
                profile.definition_digest().unwrap(),
                altered.definition_digest().unwrap()
            );
        }
    }
}
