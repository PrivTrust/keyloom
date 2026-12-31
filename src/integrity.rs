//! Explicit machine signing identities. These credentials authenticate state and
//! cannot decrypt customer records or reconstruct the manual unseal key.
use crate::{
    crypto,
    identity::fingerprint,
    profile::{self, Algorithm},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const CONTEXT: &[u8] = b"keyloom:machine-integrity:v1";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub audit_recipient_file: PathBuf,
    pub scope: String,
    pub node_id: u64,
    pub secret_key_file: PathBuf,
    pub trusted_keys_file: PathBuf,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationConfig {
    pub scope: String,
    pub trusted_keys_file: PathBuf,
}
#[derive(Clone, Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct PublicIdentity {
    pub node_id: u64,
    pub key_id: String,
    pub public_key: String,
    #[serde(default = "active_key")]
    pub active: bool,
    #[serde(default)]
    pub bounds: BTreeMap<Purpose, VersionRange>,
    /// Absent only for existing founding authority. An explicit set never grants
    /// a purpose through the active-key fallback or a historical version bound.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "restricted_purposes"
    )]
    pub purposes: Option<BTreeSet<Purpose>>,
}
fn restricted_purposes<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<BTreeSet<Purpose>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let list = Vec::<Purpose>::deserialize(deserializer)?;
    let purposes: BTreeSet<_> = list.iter().copied().collect();
    if list.is_empty() || list.len() > 64 || purposes.len() != list.len() {
        return Err(serde::de::Error::custom(
            "invalid machine purpose restriction",
        ));
    }
    Ok(Some(purposes))
}
fn active_key() -> bool {
    true
}
#[derive(Clone, Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct VersionRange {
    pub from: u64,
    pub through: Option<u64>,
}
#[derive(Clone, Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct TrustedKeys {
    pub version: u32,
    pub scope: String,
    pub keys: Vec<PublicIdentity>,
}
#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SecretDocument {
    #[zeroize(skip)]
    version: u32,
    #[zeroize(skip)]
    scope: String,
    #[zeroize(skip)]
    node_id: u64,
    #[zeroize(skip)]
    key_id: String,
    secret_key: String,
}
pub struct Provision {
    pub public: PublicIdentity,
    secret_document: Zeroizing<Vec<u8>>,
}
pub(crate) const MAX_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;
const CAPSULE_MAGIC: &[u8; 8] = b"KLMC0001";
const MAX_CAPSULE_HEADER: usize = 16384;
pub mod inspection;
pub mod rollover;
impl Provision {
    pub fn secret_document(&self) -> &[u8] {
        &self.secret_document
    }
}
pub fn generate(scope: &str, node_id: u64) -> Result<Provision> {
    if !profile::identifier(scope) || node_id == 0 {
        return Err("invalid machine identity scope or node");
    }
    let (public, secret) = crypto::generate(&Algorithm::MlDsa87)?;
    let key_id = fingerprint(&public);
    let encoded = Zeroizing::new(B64.encode(secret.as_slice()));
    #[derive(Serialize)]
    struct Output<'a> {
        version: u32,
        scope: &'a str,
        node_id: u64,
        key_id: &'a str,
        secret_key: &'a str,
    }
    let secret_document = Zeroizing::new(
        serde_json::to_vec(&Output {
            version: 1,
            scope,
            node_id,
            key_id: &key_id,
            secret_key: &encoded,
        })
        .map_err(|_| "machine identity encoding failed")?,
    );
    Ok(Provision {
        public: PublicIdentity {
            node_id,
            key_id,
            public_key: B64.encode(public),
            active: true,
            bounds: BTreeMap::new(),
            purposes: None,
        },
        secret_document,
    })
}
pub(crate) fn read_file(path: &Path, private: bool) -> Result<Zeroizing<Vec<u8>>> {
    if !path.is_absolute() {
        return Err("machine identity paths must be absolute");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "machine identity file unavailable")?;
    let metadata = file
        .metadata()
        .map_err(|_| "machine identity file unavailable")?;
    let limit = if private { 32768 } else { 262144 };
    if !metadata.is_file()
        || metadata.len() > limit
        || metadata.permissions().mode() & if private { 0o077 } else { 0o022 } != 0
    {
        return Err("machine identity must be a bounded regular file with protected permissions");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "machine identity read failed")?;
    if bytes.len() as u64 > limit {
        return Err("machine identity file too large");
    }
    Ok(bytes)
}
#[derive(Clone, Copy, Deserialize, Serialize, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    ReplicatedMutation,
    RaftEntry,
    RaftHardState,
    StateManifest,
    Snapshot,
    LocalAudit,
    LocalAuditState,
    AuditEvent,
    AuditDelivery,
    AuditAcknowledgement,
    AuditRejection,
    AuditReceiverState,
    AuditIntentChallenge,
    AuditIntent,
    AuditIntentResponse,
    KeyPreparationIntent,
    KeyPreparationChallenge,
    KeyPreparationRequest,
    KeyPreparationAcknowledgement,
    KeyPreparationControl,
    KeyPreparationControlResponse,
    ClusterCustodyRequest,
    ClusterCustodyResponse,
    TrustTransition,
    MembershipTransition,
    MembershipPossession,
}
#[derive(Clone, Deserialize, Serialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub version: u32,
    pub scope: String,
    pub node_id: u64,
    pub key_id: String,
    pub purpose: Purpose,
    pub sequence: u64,
    pub message_sha384: String,
    pub signature: String,
}
impl Proof {
    /// Load bounded public proof data. Loading alone does not authenticate it;
    /// the consuming protocol must verify its purpose, message and signer.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_file(path, false)?;
        if bytes.is_empty() || bytes.len() > 65536 {
            return Err("machine proof exceeds byte bound");
        }
        serde_json::from_slice(&bytes).map_err(|_| "invalid machine proof")
    }
}
#[derive(Clone)]
struct PublicKey {
    metadata: PublicIdentity,
    bytes: Vec<u8>,
}
/// Public-only verification context. Loading it never opens a private-key file.
#[derive(Clone)]
pub struct Trust {
    scope: String,
    trusted: BTreeMap<String, PublicKey>,
    trust_digest: String,
    observations: Option<inspection::Recorder>,
}
pub struct Identity {
    audit_recipient: crate::audit::Recipient,
    node_id: u64,
    key_id: String,
    secret: Zeroizing<Vec<u8>>,
    trust: Trust,
}
impl std::ops::Deref for Identity {
    type Target = Trust;
    fn deref(&self) -> &Trust {
        &self.trust
    }
}
fn validated_trust(mut trust: TrustedKeys) -> Result<(TrustedKeys, BTreeMap<String, PublicKey>)> {
    if trust.version != 1
        || !profile::identifier(&trust.scope)
        || trust.keys.is_empty()
        || trust.keys.len() > 64
    {
        return Err("invalid machine trust set");
    }
    trust
        .keys
        .sort_by(|a, b| (a.node_id, &a.key_id).cmp(&(b.node_id, &b.key_id)));
    let mut trusted = BTreeMap::new();
    let mut counts = BTreeMap::<u64, usize>::new();
    let mut active = BTreeMap::<u64, usize>::new();
    for public in &trust.keys {
        let bytes = B64
            .decode(&public.public_key)
            .map_err(|_| "invalid machine public key")?;
        if public.node_id == 0
            || bytes.len() != 2592
            || B64.encode(&bytes) != public.public_key
            || fingerprint(&bytes) != public.key_id
            || public.bounds.values().any(|range| {
                range.through.is_some_and(|end| end < range.from)
                    || (!public.active && range.through.is_none())
            })
            || public.purposes.as_ref().is_some_and(|purposes| {
                purposes.is_empty() || public.bounds.keys().any(|p| !purposes.contains(p))
            })
            || trusted.contains_key(&public.key_id)
        {
            return Err("invalid, duplicate or unbounded machine trust key");
        }
        crypto::validate_signing_public(&bytes)?;
        let count = counts.entry(public.node_id).or_default();
        *count += 1;
        if *count > 3 {
            return Err("too many machine key versions for node");
        }
        if public.active {
            *active.entry(public.node_id).or_default() += 1;
        }
        trusted.insert(
            public.key_id.clone(),
            PublicKey {
                metadata: public.clone(),
                bytes,
            },
        );
    }
    if counts
        .keys()
        .any(|id| active.get(id).copied().unwrap_or(0) > 1)
    {
        return Err("machine nodes cannot have multiple active keys");
    }
    Ok((trust, trusted))
}
pub fn combine_trust(documents: Vec<TrustedKeys>) -> Result<TrustedKeys> {
    let mut scope = None;
    let mut keys = Vec::new();
    for document in documents {
        if document.version != 1 || scope.as_ref().is_some_and(|s| s != &document.scope) {
            return Err("machine trust scopes differ");
        }
        scope = Some(document.scope);
        keys.extend(document.keys);
        if keys.len() > 64 {
            return Err("machine trust set exceeds limit");
        }
    }
    validated_trust(TrustedKeys {
        version: 1,
        scope: scope.ok_or("machine trust input required")?,
        keys,
    })
    .map(|(trust, _)| trust)
}
pub fn read_trust(path: &Path) -> Result<TrustedKeys> {
    let trust: TrustedKeys = serde_json::from_slice(&read_file(path, false)?)
        .map_err(|_| "invalid machine trust set")?;
    validated_trust(trust).map(|(trust, _)| trust)
}
impl Trust {
    pub fn load_configuration(path: &Path) -> Result<Self> {
        let config: VerificationConfig = serde_json::from_slice(&read_file(path, false)?)
            .map_err(|_| "invalid machine verification configuration")?;
        Self::load(&config.scope, &config.trusted_keys_file)
    }
    pub fn load(scope: &str, path: &Path) -> Result<Self> {
        Self::from_document(scope, read_trust(path)?)
    }
    pub(crate) fn from_document(scope: &str, trust: TrustedKeys) -> Result<Self> {
        if !profile::identifier(scope) || trust.scope != scope {
            return Err("machine trust scope mismatch");
        }
        let (trust, trusted) = validated_trust(trust)?;
        let trust_digest =
            fingerprint(&serde_json::to_vec(&trust).map_err(|_| "invalid machine trust set")?);
        Ok(Self {
            scope: scope.into(),
            trusted,
            trust_digest,
            observations: None,
        })
    }
    pub fn scope(&self) -> &str {
        &self.scope
    }
    pub fn trust_digest(&self) -> &str {
        &self.trust_digest
    }
    pub fn public_document(&self) -> Result<TrustedKeys> {
        validated_trust(TrustedKeys {
            version: 1,
            scope: self.scope.clone(),
            keys: self
                .trusted
                .values()
                .map(|key| key.metadata.clone())
                .collect(),
        })
        .map(|(document, _)| document)
    }
    pub(crate) fn contains_key_id(&self, key_id: &str) -> bool {
        self.trusted.contains_key(key_id)
    }
    pub(crate) fn shares_keys_with(&self, other: &Self) -> bool {
        self.trusted.keys().any(|key| other.contains_key_id(key))
    }
    pub fn node_ids(&self) -> BTreeSet<u64> {
        self.trusted
            .values()
            .filter(|k| k.metadata.active)
            .map(|k| k.metadata.node_id)
            .collect()
    }
    fn frame(proof: &Proof) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            proof.version,
            &proof.scope,
            proof.node_id,
            &proof.key_id,
            proof.purpose,
            proof.sequence,
            &proof.message_sha384,
        ))
        .map_err(|_| "machine signature frame unavailable")
    }
    fn key(&self, proof: &Proof, purpose: Purpose, version: u64) -> Result<&PublicKey> {
        if proof.version != 1
            || proof.scope != self.scope
            || proof.purpose != purpose
            || proof.sequence != version
        {
            return Err("machine signature context mismatch");
        }
        self.trusted
            .get(&proof.key_id)
            .filter(|key| {
                key.metadata.node_id == proof.node_id
                    && key
                        .metadata
                        .purposes
                        .as_ref()
                        .is_none_or(|allowed| allowed.contains(&purpose))
                    && match key.metadata.bounds.get(&purpose) {
                        Some(range) => {
                            version >= range.from && range.through.is_none_or(|end| version <= end)
                        }
                        None => key.metadata.active,
                    }
            })
            .ok_or("machine signature key not authorized for this version")
    }
    pub fn verify(
        &self,
        purpose: Purpose,
        version: u64,
        message: &[u8],
        proof: &Proof,
    ) -> Result<()> {
        let key = self.key(proof, purpose, version)?;
        if proof.message_sha384 != fingerprint(message) || proof.signature.len() > 8192 {
            return Err("machine signature content mismatch");
        }
        let signature = B64
            .decode(&proof.signature)
            .map_err(|_| "invalid machine signature encoding")?;
        if B64.encode(&signature) != proof.signature
            || !crypto::verify(&key.bytes, &Self::frame(proof)?, &signature, CONTEXT)?
        {
            return Err("machine signature verification failed");
        }
        if let Some(observations) = &self.observations {
            observations.record(proof)?;
        }
        Ok(())
    }
    pub fn verify_current(
        &self,
        purpose: Purpose,
        version: u64,
        message: &[u8],
        proof: &Proof,
    ) -> Result<()> {
        if !self.key(proof, purpose, version)?.metadata.active {
            return Err("inactive machine key cannot authorize new state");
        }
        self.verify(purpose, version, message, proof)
    }
    pub(crate) fn open_capsule<'a>(
        &self,
        purpose: Purpose,
        sequence: u64,
        associated: &[u8],
        encoded: &'a [u8],
    ) -> Result<(&'a [u8], u64)> {
        Identity::open_capsule_with(self, purpose, sequence, associated, encoded, false)
    }
    pub(crate) fn open_current_capsule<'a>(
        &self,
        purpose: Purpose,
        sequence: u64,
        associated: &[u8],
        encoded: &'a [u8],
    ) -> Result<(&'a [u8], u64)> {
        Identity::open_capsule_with(self, purpose, sequence, associated, encoded, true)
    }
}
impl Identity {
    pub fn load_configuration(path: &Path) -> Result<Self> {
        let config: Config = serde_json::from_slice(&read_file(path, false)?)
            .map_err(|_| "invalid machine identity configuration")?;
        Self::load(&config)
    }
    pub fn load(config: &Config) -> Result<Self> {
        let secret: SecretDocument =
            serde_json::from_slice(&read_file(&config.secret_key_file, true)?)
                .map_err(|_| "invalid private machine identity")?;
        let trust: TrustedKeys =
            serde_json::from_slice(&read_file(&config.trusted_keys_file, false)?)
                .map_err(|_| "invalid machine trust set")?;
        Self::from_documents(
            config,
            &secret,
            trust,
            crate::audit::Recipient::load(&config.audit_recipient_file)?,
        )
    }
    fn from_documents(
        config: &Config,
        secret: &SecretDocument,
        trust: TrustedKeys,
        audit_recipient: crate::audit::Recipient,
    ) -> Result<Self> {
        if !profile::identifier(&config.scope)
            || config.node_id == 0
            || trust.version != 1
            || trust.scope != config.scope
            || secret.version != 1
            || secret.scope != config.scope
            || secret.node_id != config.node_id
            || trust.keys.is_empty()
            || trust.keys.len() > 64
        {
            return Err("machine identity scope, version or node mismatch");
        }
        let trust = Trust::from_document(&config.scope, trust)?;
        let selected = trust
            .trusted
            .get(&secret.key_id)
            .filter(|k| k.metadata.node_id == config.node_id && k.metadata.active)
            .ok_or("private machine identity is not trusted")?;
        let private = Zeroizing::new(
            B64.decode(secret.secret_key.as_bytes())
                .map_err(|_| "invalid machine private key")?,
        );
        let canonical = Zeroizing::new(B64.encode(private.as_slice()));
        if private.len() != 4896 || canonical.as_str() != secret.secret_key {
            return Err("invalid machine private key");
        }
        let challenge = serde_json::to_vec(&(
            "keyloom:identity-possession:v1",
            &config.scope,
            config.node_id,
            &secret.key_id,
        ))
        .map_err(|_| "machine identity check failed")?;
        let signature = crypto::sign(&private, &challenge, CONTEXT)?;
        if !crypto::verify(&selected.bytes, &challenge, &signature, CONTEXT)? {
            return Err("machine private/public key mismatch");
        }
        Ok(Self {
            audit_recipient,
            node_id: config.node_id,
            key_id: secret.key_id.clone(),
            secret: private,
            trust,
        })
    }
    pub fn audit_recipient(&self) -> &crate::audit::Recipient {
        &self.audit_recipient
    }
    pub fn node_id(&self) -> u64 {
        self.node_id
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn verifier(&self) -> &Trust {
        &self.trust
    }
    pub fn sign(&self, purpose: Purpose, version: u64, message: &[u8]) -> Result<Proof> {
        self.sign_current_with(&self.trust, purpose, version, message)
    }
    pub(crate) fn sign_current_with(
        &self,
        trust: &Trust,
        purpose: Purpose,
        version: u64,
        message: &[u8],
    ) -> Result<Proof> {
        if trust.scope() != self.scope() {
            return Err("machine signing trust scope mismatch");
        }
        let mut proof = Proof {
            version: 1,
            scope: self.trust.scope.clone(),
            node_id: self.node_id,
            key_id: self.key_id.clone(),
            purpose,
            sequence: version,
            message_sha384: fingerprint(message),
            signature: String::new(),
        };
        if !trust.key(&proof, purpose, version)?.metadata.active {
            return Err("inactive machine key cannot sign new state");
        }
        proof.signature = B64.encode(crypto::sign(&self.secret, &Trust::frame(&proof)?, CONTEXT)?);
        Ok(proof)
    }
    pub fn verify(
        &self,
        purpose: Purpose,
        version: u64,
        message: &[u8],
        proof: &Proof,
    ) -> Result<()> {
        self.trust.verify(purpose, version, message, proof)
    }
    pub fn verify_current(
        &self,
        purpose: Purpose,
        version: u64,
        message: &[u8],
        proof: &Proof,
    ) -> Result<()> {
        self.trust.verify_current(purpose, version, message, proof)
    }
    fn capsule_frame(associated: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            "keyloom:machine-capsule:v1",
            fingerprint(associated),
            fingerprint(payload),
            payload.len(),
        ))
        .map_err(|_| "machine capsule frame unavailable")
    }
    pub(crate) fn seal_capsule(
        &self,
        purpose: Purpose,
        sequence: u64,
        associated: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal_capsule_current_with(self.verifier(), purpose, sequence, associated, payload)
    }
    pub(crate) fn seal_capsule_current_with(
        &self,
        trust: &Trust,
        purpose: Purpose,
        sequence: u64,
        associated: &[u8],
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        if payload.len() > MAX_ARTIFACT_BYTES - MAX_CAPSULE_HEADER - 12 {
            return Err("machine artifact exceeds size limit");
        }
        let proof = self.sign_current_with(
            trust,
            purpose,
            sequence,
            &Self::capsule_frame(associated, payload)?,
        )?;
        let header =
            serde_json::to_vec(&proof).map_err(|_| "machine capsule header unavailable")?;
        if header.len() > MAX_CAPSULE_HEADER {
            return Err("machine capsule header exceeds size limit");
        }
        let mut out = Vec::with_capacity(12 + header.len() + payload.len());
        out.extend_from_slice(CAPSULE_MAGIC);
        out.extend_from_slice(&(header.len() as u32).to_be_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(payload);
        Ok(out)
    }
    fn open_capsule_with<'a>(
        trust: &Trust,
        purpose: Purpose,
        sequence: u64,
        associated: &[u8],
        encoded: &'a [u8],
        current: bool,
    ) -> Result<(&'a [u8], u64)> {
        if encoded.len() < 12
            || encoded.len() > MAX_ARTIFACT_BYTES
            || &encoded[..8] != CAPSULE_MAGIC
        {
            return Err("unsupported machine artifact format");
        }
        let len = u32::from_be_bytes(
            encoded[8..12]
                .try_into()
                .map_err(|_| "invalid machine capsule header")?,
        ) as usize;
        if len > MAX_CAPSULE_HEADER || len > encoded.len() - 12 {
            return Err("invalid machine capsule header length");
        }
        let proof: Proof = serde_json::from_slice(&encoded[12..12 + len])
            .map_err(|_| "invalid machine capsule proof")?;
        let payload = &encoded[12 + len..];
        let message = Self::capsule_frame(associated, payload)?;
        if current {
            trust.verify_current(purpose, sequence, &message, &proof)?;
        } else {
            trust.verify(purpose, sequence, &message, &proof)?;
        }
        Ok((payload, proof.node_id))
    }
    #[cfg(test)]
    pub(crate) fn write_test_configuration(&self, directory: &Path) -> Config {
        use std::{
            io::Write,
            os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        };
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .unwrap();
        let config = Config {
            scope: self.scope().into(),
            node_id: self.node_id(),
            secret_key_file: directory.join("private.json"),
            trusted_keys_file: directory.join("trust.json"),
            audit_recipient_file: directory.join("audit.json"),
        };
        let secret=zeroize::Zeroizing::new(serde_json::to_vec(&serde_json::json!({"version":1,"scope":self.scope(),"node_id":self.node_id(),"key_id":self.key_id,"secret_key":B64.encode(self.secret.as_slice())})).unwrap());
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&config.secret_key_file)
            .unwrap();
        f.write_all(&secret).unwrap();
        std::fs::write(
            &config.trusted_keys_file,
            serde_json::to_vec(&self.public_document().unwrap()).unwrap(),
        )
        .unwrap();
        std::fs::write(
            &config.audit_recipient_file,
            self.audit_recipient.public_document().unwrap(),
        )
        .unwrap();
        config
    }
    #[cfg(test)]
    pub(crate) fn test_cluster(scope: &str, ids: &[u64]) -> Vec<std::sync::Arc<Self>> {
        Self::test_cluster_with_recipient(
            scope,
            ids,
            crate::audit::Recipient::generate().unwrap().recipient,
        )
    }
    #[cfg(test)]
    pub(crate) fn test_cluster_with_recipient(
        scope: &str,
        ids: &[u64],
        recipient: crate::audit::Recipient,
    ) -> Vec<std::sync::Arc<Self>> {
        Self::test_cluster_permissions(scope, ids, recipient, false)
    }
    #[cfg(test)]
    pub(crate) fn test_cluster_explicit(scope: &str, ids: &[u64]) -> Vec<std::sync::Arc<Self>> {
        Self::test_cluster_permissions(
            scope,
            ids,
            crate::audit::Recipient::generate().unwrap().recipient,
            true,
        )
    }
    #[cfg(test)]
    pub(crate) fn test_cluster_explicit_with_recipient(
        scope: &str,
        ids: &[u64],
        recipient: crate::audit::Recipient,
    ) -> Vec<std::sync::Arc<Self>> {
        Self::test_cluster_permissions(scope, ids, recipient, true)
    }
    #[cfg(test)]
    fn test_cluster_permissions(
        scope: &str,
        ids: &[u64],
        recipient: crate::audit::Recipient,
        explicit: bool,
    ) -> Vec<std::sync::Arc<Self>> {
        let mut generated = ids
            .iter()
            .map(|id| generate(scope, *id).unwrap())
            .collect::<Vec<_>>();
        if explicit {
            for material in &mut generated {
                material.public.purposes = Some(rollover::PURPOSES.into_iter().collect());
            }
        }
        let trust = TrustedKeys {
            version: 1,
            scope: scope.into(),
            keys: generated.iter().map(|g| g.public.clone()).collect(),
        };
        generated
            .iter()
            .map(|g| {
                let secret: SecretDocument = serde_json::from_slice(g.secret_document()).unwrap();
                std::sync::Arc::new(
                    Self::from_documents(
                        &Config {
                            scope: scope.into(),
                            node_id: g.public.node_id,
                            secret_key_file: PathBuf::new(),
                            trusted_keys_file: PathBuf::new(),
                            audit_recipient_file: PathBuf::new(),
                        },
                        &secret,
                        trust.clone(),
                        recipient.clone(),
                    )
                    .unwrap(),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restricted_machine_purposes_apply_to_signing_verification_and_capsules() {
        let scope = "restricted-machine-purpose";
        let generated = generate(scope, 1).unwrap();
        let mut document = TrustedKeys {
            version: 1,
            scope: scope.into(),
            keys: vec![generated.public.clone()],
        };
        let unrestricted = context(scope, &generated, document.clone());
        let denied = unrestricted
            .sign(Purpose::TrustTransition, 7, b"intent")
            .unwrap();
        let capsule = unrestricted
            .seal_capsule(Purpose::RaftEntry, 7, b"position", b"payload")
            .unwrap();
        document.keys[0].purposes = Some(BTreeSet::from([Purpose::Snapshot]));
        let signer = context(scope, &generated, document.clone());
        assert_ne!(signer.trust_digest(), unrestricted.trust_digest());
        let allowed = signer.sign(Purpose::Snapshot, 7, b"snapshot").unwrap();
        signer
            .verify_current(Purpose::Snapshot, 7, b"snapshot", &allowed)
            .unwrap();
        assert!(signer.sign(Purpose::TrustTransition, 7, b"intent").is_err());
        assert!(signer
            .verify(Purpose::TrustTransition, 7, b"intent", &denied)
            .is_err());
        assert!(signer
            .open_capsule(Purpose::RaftEntry, 7, b"position", &capsule)
            .is_err());
        assert!(signer
            .seal_capsule(Purpose::RaftEntry, 7, b"position", b"payload")
            .is_err());
        document.keys[0].active = false;
        document.keys[0].bounds.insert(
            Purpose::Snapshot,
            VersionRange {
                from: 2,
                through: Some(7),
            },
        );
        let historical = Trust::from_document(scope, document.clone()).unwrap();
        historical
            .verify(Purpose::Snapshot, 7, b"snapshot", &allowed)
            .unwrap();
        assert!(historical
            .verify_current(Purpose::Snapshot, 7, b"snapshot", &allowed)
            .is_err());
        document.keys[0].bounds.insert(
            Purpose::TrustTransition,
            VersionRange {
                from: 0,
                through: Some(7),
            },
        );
        assert!(Trust::from_document(scope, document).is_err());
    }

    #[test]
    fn machine_purpose_input_rejects_null_empty_duplicates_and_unknown_values() {
        let generated = generate("purpose-input", 1).unwrap();
        let mut value = serde_json::to_value(&generated.public).unwrap();
        assert!(value.get("purposes").is_none());
        let parsed: PublicIdentity = serde_json::from_value(value.clone()).unwrap();
        assert!(parsed.purposes.is_none());
        for invalid in [
            serde_json::Value::Null,
            serde_json::json!([]),
            serde_json::json!(["snapshot", "snapshot"]),
            serde_json::json!(["unknown"]),
        ] {
            value["purposes"] = invalid;
            assert!(serde_json::from_value::<PublicIdentity>(value.clone()).is_err());
        }
        value["purposes"] = serde_json::json!(["snapshot", "raft-entry"]);
        let parsed: PublicIdentity = serde_json::from_value(value).unwrap();
        assert_eq!(
            parsed.purposes.unwrap(),
            BTreeSet::from([Purpose::Snapshot, Purpose::RaftEntry])
        );
    }

    #[test]
    fn retired_receiver_keys_cannot_authorize_fresh_rejection_replies() {
        let source = Identity::test_cluster("retired-decline-source", &[1]).remove(0);
        let generated = generate("retired-decline-receiver", 9).unwrap();
        let mut document = TrustedKeys {
            version: 1,
            scope: "retired-decline-receiver".into(),
            keys: vec![generated.public.clone()],
        };
        let receiver = context("retired-decline-receiver", &generated, document.clone());
        let envelope = crate::audit::Envelope::seal(
            &source,
            source.audit_recipient(),
            crate::envelope::StorageCipher::default(),
            crate::audit::Stream::Standalone,
            1,
            &serde_json::json!({"operation":"fixture"}),
        )
        .unwrap();
        let request = crate::audit_delivery::DeliveryRequest::new(&source, envelope, 0).unwrap();
        let database = "a".repeat(32);
        let reply = crate::audit_rejection::Rejection::new(
            &receiver,
            &request,
            &database,
            2,
            crate::audit_rejection::Reason::Capacity,
        )
        .unwrap();
        reply
            .verify(receiver.verifier(), &request, Some(&database))
            .unwrap();
        document.keys[0].active = false;
        document.keys[0].bounds.insert(
            Purpose::AuditRejection,
            VersionRange {
                from: 0,
                through: Some(2),
            },
        );
        let retired = Trust::from_document("retired-decline-receiver", document).unwrap();
        assert!(reply.verify(&retired, &request, Some(&database)).is_err());
    }
    #[test]
    fn public_only_trust_verifies_without_any_private_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let generated = generate("public-verification", 1).unwrap();
        let trust = TrustedKeys {
            version: 1,
            scope: "public-verification".into(),
            keys: vec![generated.public.clone()],
        };
        let signer = context("public-verification", &generated, trust.clone());
        let proof = signer.sign(Purpose::StateManifest, 4, b"state").unwrap();
        let path = dir.path().join("public.json");
        std::fs::write(&path, serde_json::to_vec(&trust).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let verifier = Trust::load("public-verification", &path).unwrap();
        assert_eq!(verifier.trust_digest(), signer.trust_digest());
        verifier
            .verify_current(Purpose::StateManifest, 4, b"state", &proof)
            .unwrap();
        assert!(verifier
            .verify(Purpose::StateManifest, 4, b"changed", &proof)
            .is_err());
        assert!(Trust::load("wrong-scope", &path).is_err());
        let mut retired = trust;
        retired.keys[0].active = false;
        retired.keys[0].bounds.insert(
            Purpose::StateManifest,
            VersionRange {
                from: 0,
                through: Some(4),
            },
        );
        std::fs::write(&path, serde_json::to_vec(&retired).unwrap()).unwrap();
        let historical = Trust::load("public-verification", &path).unwrap();
        historical
            .verify(Purpose::StateManifest, 4, b"state", &proof)
            .unwrap();
        assert!(historical
            .verify_current(Purpose::StateManifest, 4, b"state", &proof)
            .is_err());
    }
    fn document(generated: &Provision) -> SecretDocument {
        serde_json::from_slice(generated.secret_document()).unwrap()
    }
    fn context(scope: &str, generated: &Provision, trust: TrustedKeys) -> Identity {
        Identity::from_documents(
            &Config {
                scope: scope.into(),
                node_id: generated.public.node_id,
                secret_key_file: PathBuf::new(),
                trusted_keys_file: PathBuf::new(),
                audit_recipient_file: PathBuf::new(),
            },
            &document(generated),
            trust,
            crate::audit::Recipient::generate().unwrap().recipient,
        )
        .unwrap()
    }
    #[test]
    fn identities_bind_scope_node_purpose_version_and_complete_content() {
        let identities = Identity::test_cluster("machine-test", &[1, 2]);
        let proof = identities[0]
            .sign(Purpose::ReplicatedMutation, 7, b"approved mutation")
            .unwrap();
        identities[1]
            .verify_current(Purpose::ReplicatedMutation, 7, b"approved mutation", &proof)
            .unwrap();
        assert!(identities[1]
            .verify(Purpose::Snapshot, 7, b"approved mutation", &proof)
            .is_err());
        assert!(identities[1]
            .verify(Purpose::ReplicatedMutation, 8, b"approved mutation", &proof)
            .is_err());
        assert!(identities[1]
            .verify(Purpose::ReplicatedMutation, 7, b"changed mutation", &proof)
            .is_err());
        let mut changed = proof.clone();
        changed.node_id = 2;
        assert!(identities[1]
            .verify(
                Purpose::ReplicatedMutation,
                7,
                b"approved mutation",
                &changed
            )
            .is_err());
        let other = Identity::test_cluster("different-scope", &[1, 2]);
        assert!(other[0]
            .verify(Purpose::ReplicatedMutation, 7, b"approved mutation", &proof)
            .is_err());
        assert_eq!(identities[0].trust_digest(), identities[1].trust_digest());
    }
    #[test]
    fn retired_keys_are_bounded_history_not_new_authority() {
        let first = generate("rollover", 1).unwrap();
        let second = generate("rollover", 1).unwrap();
        let before = context(
            "rollover",
            &first,
            TrustedKeys {
                version: 1,
                scope: "rollover".into(),
                keys: vec![first.public.clone()],
            },
        );
        let historical = before
            .sign(Purpose::ReplicatedMutation, 7, b"history")
            .unwrap();
        let too_new = before
            .sign(Purpose::ReplicatedMutation, 10, b"not admitted later")
            .unwrap();
        let mut retired = first.public.clone();
        retired.active = false;
        retired.bounds.insert(
            Purpose::ReplicatedMutation,
            VersionRange {
                from: 0,
                through: Some(9),
            },
        );
        let after = context(
            "rollover",
            &second,
            TrustedKeys {
                version: 1,
                scope: "rollover".into(),
                keys: vec![retired, second.public.clone()],
            },
        );
        after
            .verify(Purpose::ReplicatedMutation, 7, b"history", &historical)
            .unwrap();
        assert!(after
            .verify_current(Purpose::ReplicatedMutation, 7, b"history", &historical)
            .is_err());
        assert!(after
            .verify(
                Purpose::ReplicatedMutation,
                10,
                b"not admitted later",
                &too_new
            )
            .is_err());
        let fresh = after
            .sign(Purpose::ReplicatedMutation, 10, b"current")
            .unwrap();
        after
            .verify_current(Purpose::ReplicatedMutation, 10, b"current", &fresh)
            .unwrap();
    }
    #[test]
    fn capsules_authenticate_positions_metadata_and_bytes_before_payload_use() {
        let identities = Identity::test_cluster("capsule", &[1, 2]);
        let capsule = identities[0]
            .seal_capsule(Purpose::RaftEntry, 9, b"metadata", b"opaque durable bytes")
            .unwrap();
        let (payload, owner) = identities[1]
            .open_capsule(Purpose::RaftEntry, 9, b"metadata", &capsule)
            .unwrap();
        assert_eq!(payload, b"opaque durable bytes");
        assert_eq!(owner, 1);
        assert!(identities[1]
            .open_capsule(Purpose::RaftEntry, 10, b"metadata", &capsule)
            .is_err());
        assert!(identities[1]
            .open_capsule(Purpose::RaftEntry, 9, b"other metadata", &capsule)
            .is_err());
        assert!(identities[1]
            .open_capsule(Purpose::Snapshot, 9, b"metadata", &capsule)
            .is_err());
        let mut altered = capsule.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(identities[1]
            .open_capsule(Purpose::RaftEntry, 9, b"metadata", &altered)
            .is_err());
        let mut oversized_header = capsule.clone();
        oversized_header[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(identities[1]
            .open_capsule(Purpose::RaftEntry, 9, b"metadata", &oversized_header)
            .is_err());
        assert!(identities[1]
            .open_capsule(Purpose::RaftEntry, 9, b"metadata", b"not a capsule")
            .is_err());
    }
    #[test]
    fn protected_files_and_explicit_trust_are_required() {
        let dir = tempfile::tempdir().unwrap();
        let generated = generate("files", 1).unwrap();
        let trust = TrustedKeys {
            version: 1,
            scope: "files".into(),
            keys: vec![generated.public.clone()],
        };
        let secret = dir.path().join("secret.json");
        let public = dir.path().join("trust.json");
        std::fs::write(&secret, generated.secret_document()).unwrap();
        std::fs::write(&public, serde_json::to_vec(&trust).unwrap()).unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o600)).unwrap();
        let audit = dir.path().join("audit-public.json");
        std::fs::write(
            &audit,
            crate::audit::Recipient::generate()
                .unwrap()
                .recipient
                .public_document()
                .unwrap(),
        )
        .unwrap();
        let config = Config {
            audit_recipient_file: audit,
            scope: "files".into(),
            node_id: 1,
            secret_key_file: secret.clone(),
            trusted_keys_file: public.clone(),
        };
        Identity::load(&config).unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Identity::load(&config).is_err());
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let mut changed = config.clone();
        changed.secret_key_file = link;
        assert!(Identity::load(&changed).is_err());
        changed = config.clone();
        changed.scope = "other".into();
        assert!(Identity::load(&changed).is_err());
        changed = config.clone();
        changed.node_id = 2;
        assert!(Identity::load(&changed).is_err());
        let mut bad_trust = trust.clone();
        bad_trust.keys[0].key_id = "a".repeat(96);
        std::fs::write(&public, serde_json::to_vec(&bad_trust).unwrap()).unwrap();
        assert!(Identity::load(&config).is_err());
        assert!(combine_trust(vec![trust.clone(), trust]).is_err());
    }
}
