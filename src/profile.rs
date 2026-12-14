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

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub profiles: Vec<Profile>,
    pub active: BTreeMap<String, u32>,
}

pub fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Algorithm {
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
impl Profile {
    pub fn effective_data_policy(&self) -> DataPolicy {
        self.data_policy.unwrap_or(match self.algorithm {
            Algorithm::MlDsa87 | Algorithm::MlDsa65 => DataPolicy::ServerMessage,
            _ => DataPolicy::LocalEncryption,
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
            key_bytes: 32,
            hkdf_salt_bytes: 32,
            nonce_bytes: 12,
            tag_bytes: 16,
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
            && (self.algorithm != Algorithm::MlKem1024
                || self.effective_data_policy() != DataPolicy::LocalEncryption)
        {
            return Err("encryption suites require ML-KEM-1024 and local-encryption policy");
        }

        match self.algorithm {
            Algorithm::MlDsa87 | Algorithm::MlDsa65 => {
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
            {
                return Err("invalid profile");
            }
            p.validate_data_policy()?;
            match p.algorithm {
                Algorithm::MlKem1024 | Algorithm::MlKem768
                    if p.shared_secret_policy != "return-to-authorized-caller" =>
                {
                    return Err("unsupported shared secret policy")
                }
                Algorithm::MlDsa87 | Algorithm::MlDsa65 if p.shared_secret_policy != "none" => {
                    return Err("invalid signing profile")
                }
                _ => (),
            }
        }
        for (id, revision) in &self.active {
            if self
                .get(id, *revision)
                .is_none_or(|p| !p.algorithm.is_cnsa2())
            {
                return Err("active profiles must use CNSA 2.0 algorithms");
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
            .filter(|p| p.algorithm.is_cnsa2())
    }
}
