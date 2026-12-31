//! Offline JWT verification and local identity policy. No discovery, redirects,
//! token-controlled key URLs, IdP requests, or automatic unsealing.
use crate::store::Store;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        RwLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn fingerprint(value: &[u8]) -> String {
    Sha384::digest(value)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn subject_key(issuer: &str, subject: &str) -> String {
    fingerprint(
        serde_json::to_string(&(issuer, subject))
            .unwrap()
            .as_bytes(),
    )
}
fn policy_file(path: &Path) -> Result<Vec<u8>, &'static str> {
    if !path.is_absolute() {
        return Err("identity policy paths must be absolute");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "identity policy unavailable")?;
    let metadata = file.metadata().map_err(|_| "identity policy unavailable")?;
    if !metadata.is_file() || metadata.len() > 262144 || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(
            "identity policy must be a bounded regular file without group/world write access",
        );
    }
    let mut bytes = Vec::new();
    file.take(262145)
        .read_to_end(&mut bytes)
        .map_err(|_| "identity policy unavailable")?;
    if bytes.len() > 262144 {
        return Err("identity policy too large");
    }
    Ok(bytes)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub enum JwtAlgorithm {
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
    RS256,
    ES256,
    ES384,
}
impl JwtAlgorithm {
    fn classical(self) -> Option<Algorithm> {
        match self {
            Self::MlDsa87 => None,
            Self::RS256 => Some(Algorithm::RS256),
            Self::ES256 => Some(Algorithm::ES256),
            Self::ES384 => Some(Algorithm::ES384),
        }
    }
}
fn default_algorithms() -> BTreeSet<JwtAlgorithm> {
    [JwtAlgorithm::MlDsa87].into()
}
enum VerificationKey {
    Classical(JwtAlgorithm, DecodingKey),
    MlDsa87(Vec<u8>),
}
impl VerificationKey {
    fn algorithm(&self) -> JwtAlgorithm {
        match self {
            Self::Classical(a, _) => *a,
            Self::MlDsa87(_) => JwtAlgorithm::MlDsa87,
        }
    }
}
fn segment(value: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| "invalid base64url")?;
    if URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err("noncanonical base64url");
    }
    Ok(bytes)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JwtHeader {
    alg: JwtAlgorithm,
    kid: String,
    typ: String,
}
fn verification_keys(
    path: &Path,
) -> Result<(BTreeMap<String, VerificationKey>, String), &'static str> {
    verification_keys_bytes(&policy_file(path)?)
}
fn verification_keys_bytes(
    raw: &[u8],
) -> Result<(BTreeMap<String, VerificationKey>, String), &'static str> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| "invalid verification keys")?;
    let array = value
        .get("keys")
        .and_then(|v| v.as_array())
        .filter(|a| !a.is_empty() && a.len() <= 16)
        .ok_or("invalid verification keys")?;
    let mut keys = BTreeMap::new();
    for key in array {
        let kid = key["kid"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .ok_or("invalid verification key id")?;
        if ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"]
            .iter()
            .any(|field| key.get(field).is_some())
            || key.get("use").is_some_and(|v| v != "sig")
            || key
                .get("key_ops")
                .is_some_and(|v| v != &serde_json::json!(["verify"]))
        {
            return Err("verification keys must be public signing keys");
        }
        let string = |name: &str| {
            key[name]
                .as_str()
                .ok_or("missing verification key parameter")
        };
        let decoded = match string("kty")? {
            "RSA" => {
                if key.get("alg").is_some_and(|a| a != "RS256") {
                    return Err("RSA algorithm mismatch");
                }
                let n = string("n")?;
                let e = string("e")?;
                let modulus = segment(n)?;
                if !(256..=1024).contains(&modulus.len()) || modulus[0] < 128 || e != "AQAB" {
                    return Err("unsupported RSA verification key parameters");
                }
                VerificationKey::Classical(
                    JwtAlgorithm::RS256,
                    DecodingKey::from_rsa_components(n, e).map_err(|_| "invalid RSA key")?,
                )
            }
            "EC" => {
                let (algorithm, size) = match string("crv")? {
                    "P-256" => (JwtAlgorithm::ES256, 32),
                    "P-384" => (JwtAlgorithm::ES384, 48),
                    _ => return Err("unsupported EC curve"),
                };
                if key.get("alg").is_some_and(|a| {
                    serde_json::from_value::<JwtAlgorithm>(a.clone()).ok() != Some(algorithm)
                }) {
                    return Err("EC algorithm mismatch");
                }
                let x = string("x")?;
                let y = string("y")?;
                if segment(x)?.len() != size || segment(y)?.len() != size {
                    return Err("invalid EC coordinates");
                }
                VerificationKey::Classical(
                    algorithm,
                    DecodingKey::from_ec_components(x, y).map_err(|_| "invalid EC key")?,
                )
            }
            "AKP" => {
                if string("alg")? != "ML-DSA-87" {
                    return Err("unsupported AKP algorithm");
                }
                let public = segment(string("pub")?)?;
                if public.len() != 2592 {
                    return Err("invalid ML-DSA-87 public key");
                }
                VerificationKey::MlDsa87(public)
            }
            _ => return Err("unsupported verification key type"),
        };
        if keys.insert(kid.into(), decoded).is_some() {
            return Err("duplicate verification key id");
        }
    }
    Ok((keys, fingerprint(raw)))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Human,
    Workload,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Status,
    Unseal,
    Seal,
    Rekey,
    RotateStorage,
    IdentityAdmin,
    MembershipAdmin,
    ClusterSeal,
    ClusterUnseal,
    Backup,
}
fn ttl() -> u64 {
    900
}
// OAuth 2.0 scope-token: printable ASCII except quote and backslash.
fn scope_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}
// Optional means absent, not a JSON null or a value of another type.
fn present_claim<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    id: String,
    kind: Kind,
    issuer: String,
    audience: String,
    jwks_file: PathBuf,
    #[serde(default = "ttl")]
    max_token_lifetime_seconds: u64,
    #[serde(default = "default_algorithms")]
    allowed_algorithms: BTreeSet<JwtAlgorithm>,
    #[serde(default)]
    require_access_token_profile: bool,
    #[serde(default)]
    required_scopes: BTreeSet<String>,
    #[serde(default)]
    required_acr: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    id: String,
    provider: String,
    subject: String,
    #[serde(default)]
    roles: BTreeSet<Role>,
    #[serde(default)]
    share_index: Option<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    allow_classical_algorithms: bool,
    providers: Vec<Provider>,
    operators: Vec<Binding>,
    workloads: Vec<Binding>,
}
struct LoadedProvider {
    config: Provider,
    keys: BTreeMap<String, VerificationKey>,
    key_hash: String,
}
struct Identity {
    binding: Binding,
    kind: Kind,
    provider: usize,
    canonical: String,
}
struct Trust {
    policy_hash: String,
    cluster_applied: u64,
    providers: Vec<LoadedProvider>,
    identities: Vec<Identity>,
}
#[derive(Clone)]
pub struct Authorization {
    pub id: String,
    pub canonical: String,
    pub kind: Kind,
    pub roles: BTreeSet<Role>,
    pub share_index: Option<u8>,
    pub expires_at: Option<u64>,
    pub credential_id: String,
    revision: u64,
    authorization_generation: u64,
}
impl Authorization {
    pub fn development_operator() -> Self {
        Self {
            id: "development-operator".into(),
            canonical: "development-operator".into(),
            kind: Kind::Human,
            roles: [
                Role::Status,
                Role::Unseal,
                Role::Seal,
                Role::Rekey,
                Role::RotateStorage,
                Role::IdentityAdmin,
            ]
            .into(),
            share_index: None,
            expires_at: None,
            credential_id: String::new(),
            revision: 0,
            authorization_generation: 0,
        }
    }
    pub fn development_workload(id: &str) -> Self {
        Self {
            id: id.into(),
            canonical: id.into(),
            kind: Kind::Workload,
            roles: BTreeSet::new(),
            share_index: None,
            expires_at: None,
            credential_id: String::new(),
            revision: 0,
            authorization_generation: 0,
        }
    }
    pub fn has(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }
}
#[derive(Default)]
struct Revocations {
    cluster_applied: u64,
    generation: u64,
    identities: BTreeSet<String>,
    tokens: BTreeMap<String, u64>,
}
/// Clones share current policy, denials, revision and fault state. They are live
/// observation handles, not independent snapshots of earlier authorization.
#[derive(Clone, Default)]
pub struct IdentityManager {
    trust: std::sync::Arc<RwLock<Option<Trust>>>,
    revocations: std::sync::Arc<RwLock<Revocations>>,
    revision: std::sync::Arc<AtomicU64>,
    faulted: std::sync::Arc<AtomicBool>,
    source: Option<PathBuf>,
    workload_ids: BTreeSet<String>,
    shares: u8,
    threshold: u8,
}
#[derive(Clone, Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    sub: String,
    exp: u64,
    iat: u64,
    #[serde(default, deserialize_with = "present_claim")]
    nbf: Option<u64>,
    #[serde(default)]
    amr: Vec<String>,
    #[serde(default, deserialize_with = "present_claim")]
    auth_time: Option<u64>,
    #[serde(default, deserialize_with = "present_claim")]
    client_id: Option<String>,
    #[serde(default, deserialize_with = "present_claim")]
    jti: Option<String>,
    #[serde(default, deserialize_with = "present_claim")]
    scope: Option<String>,
    #[serde(default, deserialize_with = "present_claim")]
    acr: Option<String>,
    #[serde(default, deserialize_with = "present_claim")]
    cnf: Option<serde_json::Value>,
}
#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}
impl Audience {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::One(v) => v == expected,
            Self::Many(v) => !v.is_empty() && v.iter().any(|a| a == expected),
        }
    }
}
impl IdentityManager {
    pub fn public_configuration_dependencies(raw: &[u8]) -> Result<Vec<PathBuf>, &'static str> {
        let config: Config = serde_json::from_slice(raw).map_err(|_| "invalid identity policy")?;
        Ok(config.providers.into_iter().map(|p| p.jwks_file).collect())
    }
    pub fn inspect_public_configuration(
        path: &Path,
        workloads: &BTreeSet<String>,
        shares: u8,
        threshold: u8,
    ) -> Result<String, &'static str> {
        Self::inspect_public_configuration_using(
            path,
            workloads,
            shares,
            threshold,
            &mut policy_file,
        )
    }
    /// Validate captured public policy and key files without loading private credentials.
    /// The caller must enforce file custody and unchanged captured bytes; this
    /// function validates content and bounds, not filesystem evidence.
    pub fn inspect_public_configuration_using(
        path: &Path,
        workloads: &BTreeSet<String>,
        shares: u8,
        threshold: u8,
        reader: &mut impl FnMut(&Path) -> Result<Vec<u8>, &'static str>,
    ) -> Result<String, &'static str> {
        Ok(Self::read_using(path, workloads, shares, threshold, reader)?.policy_hash)
    }
    pub fn load(
        path: PathBuf,
        workload_ids: BTreeSet<String>,
        shares: u8,
        threshold: u8,
        store: &Store,
    ) -> Result<Self, &'static str> {
        let trust = Self::read(&path, &workload_ids, shares, threshold)?;
        let result = Self {
            trust: std::sync::Arc::new(RwLock::new(Some(trust))),
            source: Some(path),
            workload_ids,
            shares,
            threshold,
            revision: std::sync::Arc::new(AtomicU64::new(1)),
            ..Default::default()
        };
        let mut revoked = result
            .revocations
            .write()
            .map_err(|_| "identity state unavailable")?;
        let (generation, denials) = store.identity_denials()?;
        revoked.generation = generation;
        for (kind, id, until) in denials {
            match kind.as_str() {
                "identity" => {
                    revoked.identities.insert(id);
                }
                "token" => {
                    if until > now() {
                        revoked.tokens.insert(id, until);
                    }
                }
                _ => return Err("invalid identity denial state"),
            }
        }
        drop(revoked);
        Ok(result)
    }
    fn read(
        path: &Path,
        workloads: &BTreeSet<String>,
        shares: u8,
        threshold: u8,
    ) -> Result<Trust, &'static str> {
        Self::read_using(path, workloads, shares, threshold, &mut policy_file)
    }
    fn read_using(
        path: &Path,
        workloads: &BTreeSet<String>,
        shares: u8,
        threshold: u8,
        reader: &mut impl FnMut(&Path) -> Result<Vec<u8>, &'static str>,
    ) -> Result<Trust, &'static str> {
        let mut bounded_reader = |path: &Path| {
            if !path.is_absolute() {
                return Err("identity policy paths must be absolute");
            }
            let bytes = reader(path)?;
            if bytes.len() > 262144 {
                return Err("identity policy too large");
            }
            Ok(bytes)
        };
        let raw = bounded_reader(path)?;
        let config: Config = serde_json::from_slice(&raw).map_err(|_| "invalid identity policy")?;
        if config.providers.is_empty()
            || config.providers.len() > 16
            || config.operators.len() > 64
            || config.workloads.len() > 1024
        {
            return Err("identity policy limits exceeded");
        }
        let mut providers = Vec::new();
        let mut ids = BTreeSet::new();
        let mut audiences = BTreeSet::new();
        for mut provider in config.providers {
            if !config.allow_classical_algorithms {
                provider
                    .allowed_algorithms
                    .retain(|a| a.classical().is_none());
            }
            if provider.allowed_algorithms.is_empty() {
                return Err("provider has no enabled JWT algorithms");
            }
            if !crate::profile::identifier(&provider.id)
                || !ids.insert(provider.id.clone())
                || !provider.issuer.starts_with("https://")
                || provider.issuer.len() > 512
                || provider.audience.is_empty()
                || provider.audience.len() > 256
                || !audiences.insert((provider.issuer.clone(), provider.audience.clone()))
                || !(60..=3600).contains(&provider.max_token_lifetime_seconds)
                || provider.required_scopes.iter().any(|s| !scope_token(s))
                || provider.required_acr.as_ref().is_some_and(|s| s.is_empty())
            {
                return Err("invalid or ambiguous identity provider");
            }
            let (keys, key_hash) = verification_keys_bytes(&bounded_reader(&provider.jwks_file)?)?;
            if !keys
                .values()
                .any(|k| provider.allowed_algorithms.contains(&k.algorithm()))
            {
                return Err("provider has no usable verification keys for enabled algorithms");
            }
            providers.push(LoadedProvider {
                config: provider,
                keys,
                key_hash,
            });
        }
        let mut identities = Vec::new();
        let mut ids = BTreeSet::new();
        let mut canonical = BTreeSet::new();
        let mut slots = BTreeSet::new();
        for (kind, bindings) in [
            (Kind::Human, config.operators),
            (Kind::Workload, config.workloads),
        ] {
            for binding in bindings {
                let provider = providers
                    .iter()
                    .position(|p| p.config.id == binding.provider && p.config.kind == kind)
                    .ok_or("identity provider purpose mismatch")?;
                let subject = subject_key(&providers[provider].config.issuer, &binding.subject);
                if !crate::profile::identifier(&binding.id)
                    || !ids.insert(binding.id.clone())
                    || binding.subject.is_empty()
                    || binding.subject.len() > 512
                    || !canonical.insert(subject.clone())
                {
                    return Err("duplicate or invalid identity binding");
                }
                if kind == Kind::Workload
                    && (!workloads.contains(&binding.id)
                        || !binding.roles.is_empty()
                        || binding.share_index.is_some())
                {
                    return Err("workloads cannot have operator privileges");
                }
                if kind == Kind::Human {
                    if binding.roles.is_empty() {
                        return Err("operator requires explicit roles");
                    }
                    if let Some(index) = binding.share_index {
                        if index == 0 || index > shares || !slots.insert(index) {
                            return Err("duplicate or invalid custodian slot");
                        }
                    }
                    if binding.roles.iter().any(|r| {
                        matches!(
                            r,
                            Role::Unseal
                                | Role::Backup
                                | Role::ClusterUnseal
                                | Role::Rekey
                                | Role::RotateStorage
                                | Role::MembershipAdmin
                        )
                    }) && binding.share_index.is_none()
                    {
                        return Err("custodian ceremony roles require a slot");
                    }
                }
                identities.push(Identity {
                    binding,
                    kind,
                    provider,
                    canonical: subject,
                });
            }
        }
        let backup_count = identities
            .iter()
            .filter(|i| i.kind == Kind::Human && i.binding.roles.contains(&Role::Backup))
            .count();
        if backup_count > 0 && backup_count < threshold as usize {
            return Err("backup role requires a full operator quorum");
        }
        let central = identities
            .iter()
            .filter(|i| i.kind == Kind::Human && i.binding.roles.contains(&Role::ClusterUnseal))
            .count();
        if central > 0 && central < threshold as usize {
            return Err("cluster unseal requires a full configured operator quorum");
        }
        if identities
            .iter()
            .filter(|i| {
                i.kind == Kind::Human
                    && i.binding.roles.contains(&Role::Unseal)
                    && i.binding.share_index.is_some()
            })
            .count()
            < threshold as usize
            || !identities
                .iter()
                .any(|i| i.kind == Kind::Human && i.binding.roles.contains(&Role::IdentityAdmin))
            || workloads.iter().any(|id| {
                !identities
                    .iter()
                    .any(|i| i.kind == Kind::Workload && &i.binding.id == id)
            })
        {
            return Err("identity policy lacks required custodians, administrator or workloads");
        }
        Ok(Trust {
            policy_hash: fingerprint(&raw),
            cluster_applied: 0,
            providers,
            identities,
        })
    }
    pub fn refresh_keys(&self) -> Result<(), &'static str> {
        if !self.enabled() {
            return Ok(());
        }
        let revision = self.revision.load(Ordering::Acquire);
        let paths = self
            .trust
            .read()
            .map_err(|_| "identity policy unavailable")?
            .as_ref()
            .ok_or("identity policy unavailable")?
            .providers
            .iter()
            .map(|p| (p.config.id.clone(), p.config.jwks_file.clone()))
            .collect::<Vec<_>>();
        let mut replacements = Vec::new();
        for (id, path) in paths {
            let (keys, hash) = verification_keys(&path)?;
            replacements.push((id, keys, hash));
        }
        let mut trust = self
            .trust
            .write()
            .map_err(|_| "identity policy unavailable")?;
        if revision != self.revision.load(Ordering::Acquire) {
            return Ok(());
        }
        let trust = trust.as_mut().ok_or("identity policy unavailable")?;
        for (id, keys, _) in &replacements {
            let provider = trust
                .providers
                .iter()
                .find(|p| &p.config.id == id)
                .ok_or("identity policy changed")?;
            if !keys
                .values()
                .any(|k| provider.config.allowed_algorithms.contains(&k.algorithm()))
            {
                return Err("key refresh has no usable keys for enabled algorithms");
            }
        }
        let changed = replacements.iter().any(|(id, _, hash)| {
            trust
                .providers
                .iter()
                .any(|p| &p.config.id == id && &p.key_hash != hash)
        });
        if changed {
            for (id, keys, hash) in replacements {
                let provider = trust
                    .providers
                    .iter_mut()
                    .find(|p| p.config.id == id)
                    .ok_or("identity policy changed")?;
                provider.keys = keys;
                provider.key_hash = hash;
            }
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }
    pub fn start_key_refresh(app: &std::sync::Arc<crate::api::App>) {
        if !app.identities.enabled() {
            return;
        }
        let weak = std::sync::Arc::downgrade(app);
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                timer.tick().await;
                let Some(app) = weak.upgrade() else {
                    break;
                };
                if !matches!(
                    tokio::task::spawn_blocking(move || app.identities.refresh_keys()).await,
                    Ok(Ok(()))
                ) {
                    eprintln!("identity verification-key refresh worker failed");
                }
            }
        });
    }
    pub fn status(&self) -> serde_json::Value {
        let Ok(trust) = self.trust.read() else {
            return serde_json::Value::Null;
        };
        let Ok(state) = self.revocations.read() else {
            return serde_json::Value::Null;
        };
        serde_json::Value::Array(trust.as_ref().map(|t|t.identities.iter().map(|i|serde_json::json!({"id":i.binding.id,"kind":i.kind,"roles":i.binding.roles,"share_index":i.binding.share_index,"disabled":state.identities.contains(&i.canonical)})).collect()).unwrap_or_default())
    }
    pub fn enabled(&self) -> bool {
        self.source.is_some()
    }
    pub fn policy_sha384(&self) -> Result<Option<String>, &'static str> {
        if self.faulted.load(Ordering::Acquire) {
            return Err("identity unavailable");
        }
        Ok(self
            .trust
            .read()
            .map_err(|_| "identity unavailable")?
            .as_ref()
            .map(|t| t.policy_hash.clone()))
    }
    pub(crate) fn maintenance_binding(&self) -> Result<String, &'static str> {
        if self.faulted.load(Ordering::Acquire) {
            return Err("identity policy unavailable");
        }
        let trust = self
            .trust
            .read()
            .map_err(|_| "identity policy unavailable")?;
        if self.enabled() && trust.is_none() {
            return Err("identity policy unavailable");
        }
        let policy = trust.as_ref().map(|t| {
            (
                &t.policy_hash,
                t.providers
                    .iter()
                    .map(|p| (&p.config.id, &p.key_hash))
                    .collect::<Vec<_>>(),
            )
        });
        let encoded = serde_json::to_vec(&(
            "keyloom:maintenance-identity-policy:v1",
            self.enabled(),
            self.revision.load(Ordering::Acquire),
            self.authorization_generation()?,
            policy,
        ))
        .map_err(|_| "identity policy binding unavailable")?;
        Ok(fingerprint(&encoded))
    }
    /// Latest verified local observation; this does not establish fresh quorum.
    pub fn authorization_generation(&self) -> Result<u64, &'static str> {
        Ok(self
            .revocations
            .read()
            .map_err(|_| "identity unavailable")?
            .generation)
    }
    pub fn authenticate(&self, token: &str, kind: Kind) -> Option<Authorization> {
        if !(1..=16384).contains(&token.len()) || !token.bytes().all(|b| (33..=126).contains(&b)) {
            return None;
        }
        let parts: Vec<_> = token.split('.').collect();
        if parts.len() != 3 {
            return None;
        }
        let header: JwtHeader = serde_json::from_slice(&segment(parts[0]).ok()?).ok()?;
        let access_token = matches!(header.typ.as_str(), "at+jwt" | "application/at+jwt");
        if (header.typ != "JWT" && !access_token) || header.kid.is_empty() || header.kid.len() > 128
        {
            return None;
        }
        let payload = segment(parts[1]).ok()?;
        let signature = segment(parts[2]).ok()?;
        let kid = header.kid.as_str();
        let trust = self.trust.read().ok()?;
        let trust = trust.as_ref()?;
        for (index, provider) in trust
            .providers
            .iter()
            .enumerate()
            .filter(|(_, p)| p.config.kind == kind)
        {
            let Some(key) = provider.keys.get(kid) else {
                continue;
            };
            if key.algorithm() != header.alg
                || !provider.config.allowed_algorithms.contains(&header.alg)
            {
                continue;
            }
            let claims = match key {
                VerificationKey::Classical(algorithm, key) => {
                    let mut validation = Validation::new(algorithm.classical()?);
                    validation.set_issuer(&[provider.config.issuer.as_str()]);
                    validation.set_audience(&[provider.config.audience.as_str()]);
                    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub", "iat"]);
                    validation.validate_nbf = true;
                    validation.leeway = 5;
                    let Ok(data) = decode::<Claims>(token, key, &validation) else {
                        continue;
                    };
                    data.claims
                }
                VerificationKey::MlDsa87(public) => {
                    let input = &token.as_bytes()[..parts[0].len() + 1 + parts[1].len()];
                    if !crate::crypto::verify(public, input, &signature, b"").unwrap_or(false) {
                        continue;
                    }
                    let Ok(claims) = serde_json::from_slice::<Claims>(&payload) else {
                        continue;
                    };
                    claims
                }
            };
            let time = now();
            if claims.iss != provider.config.issuer
                || !claims.aud.contains(&provider.config.audience)
                || claims.cnf.is_some()
                || claims
                    .scope
                    .as_ref()
                    .is_some_and(|s| !s.split(' ').all(scope_token))
                || claims.nbf.is_some_and(|n| n > time.saturating_add(5))
                || (provider.config.require_access_token_profile && !access_token)
                || (access_token
                    && (claims.client_id.as_ref().is_none_or(|v| v.is_empty())
                        || claims.jti.as_ref().is_none_or(|v| v.is_empty())))
                || provider
                    .config
                    .required_acr
                    .as_ref()
                    .is_some_and(|a| claims.acr.as_ref() != Some(a))
                || provider.config.required_scopes.iter().any(|scope| {
                    !claims
                        .scope
                        .as_deref()
                        .unwrap_or("")
                        .split(' ')
                        .any(|v| v == scope)
                })
                || claims.iat > time.saturating_add(5)
                || claims.exp <= time
                || claims.exp <= claims.iat
                || claims.exp - claims.iat > provider.config.max_token_lifetime_seconds
                || claims.nbf.is_some_and(|n| n >= claims.exp)
            {
                continue;
            }
            if kind == Kind::Human
                && (!claims.amr.iter().any(|v| v == "mfa")
                    || claims.auth_time.is_none_or(|t| {
                        t > time.saturating_add(5)
                            || t > claims.iat.saturating_add(5)
                            || time.saturating_sub(t) > 900
                    }))
            {
                continue;
            }
            let Some(identity) = trust
                .identities
                .iter()
                .find(|i| i.provider == index && i.kind == kind && i.binding.subject == claims.sub)
            else {
                continue;
            };
            let auth = Authorization {
                id: identity.binding.id.clone(),
                canonical: identity.canonical.clone(),
                kind,
                roles: identity.binding.roles.clone(),
                share_index: identity.binding.share_index,
                expires_at: Some(if kind == Kind::Human {
                    claims
                        .exp
                        .min(claims.auth_time.unwrap_or(0).saturating_add(900))
                } else {
                    claims.exp
                }),
                credential_id: fingerprint(token.as_bytes()),
                revision: self.revision.load(Ordering::Acquire),
                authorization_generation: if kind == Kind::Human {
                    self.authorization_generation().ok()?
                } else {
                    0
                },
            };
            return self.revalidate(&auth).then_some(auth);
        }
        None
    }
    /// A live human role must still match its configured binding. Public
    /// authorization fields are not a source of additional role grants.
    pub fn revalidate_human_role(&self, auth: &Authorization, role: Role) -> bool {
        if auth.kind != Kind::Human || !auth.has(role) || !self.revalidate(auth) {
            return false;
        }
        let Ok(trust) = self.trust.read() else {
            return false;
        };
        trust.as_ref().is_some_and(|trust| {
            trust.identities.iter().any(|identity| {
                identity.kind == Kind::Human
                    && identity.canonical == auth.canonical
                    && identity.binding.id == auth.id
                    && identity.binding.share_index == auth.share_index
                    && identity.binding.roles.contains(&role)
            })
        })
    }
    pub fn revalidate(&self, auth: &Authorization) -> bool {
        if !self.enabled() {
            return auth.revision == 0;
        }
        if self.faulted.load(Ordering::Acquire) {
            return false;
        }
        if auth.revision != self.revision.load(Ordering::Acquire)
            || auth.expires_at.is_none_or(|t| t <= now())
        {
            return false;
        }
        let Ok(state) = self.revocations.read() else {
            return false;
        };
        if auth.kind == Kind::Human && auth.authorization_generation != state.generation {
            return false;
        }
        !state.identities.contains(&auth.canonical)
            && state
                .tokens
                .get(&auth.credential_id)
                .is_none_or(|t| *t <= now())
    }
    pub(crate) fn sync_cluster(&self, store: &Store) -> Result<(), &'static str> {
        self.sync_cluster_inner(store, true)
    }
    pub(crate) fn sync_cluster_local(&self, store: &Store) -> Result<(), &'static str> {
        self.sync_cluster_inner(store, false)
    }
    fn sync_cluster_inner(&self, store: &Store, bootstrap: bool) -> Result<(), &'static str> {
        if !self.enabled() {
            return Ok(());
        }
        let local = self
            .trust
            .read()
            .map_err(|_| "identity unavailable")?
            .as_ref()
            .ok_or("identity unavailable")?
            .policy_hash
            .clone();
        let (mut committed, mut applied, mut generation, mut denials) =
            store.cluster_identity_view()?;
        if bootstrap && committed.is_empty() {
            store.publish_identity_policy(&local, "cluster-bootstrap")?;
            (committed, applied, generation, denials) = store.cluster_identity_view()?;
        }
        let prepared = if !committed.is_empty() && local != committed {
            let mut next = Self::read(
                self.source.as_ref().ok_or("identity unavailable")?,
                &self.workload_ids,
                self.shares,
                self.threshold,
            )?;
            if next.policy_hash != committed {
                return Err("local identity file differs from committed cluster policy");
            }
            next.cluster_applied = applied;
            Some(next)
        } else {
            None
        };
        {
            let mut trust = self.trust.write().map_err(|_| "identity unavailable")?;
            if trust.as_ref().is_none_or(|t| t.cluster_applied <= applied) {
                if let Some(next) = prepared {
                    if trust
                        .as_ref()
                        .is_none_or(|t| t.policy_hash != next.policy_hash)
                    {
                        *trust = Some(next);
                        self.revision.fetch_add(1, Ordering::AcqRel);
                    }
                }
                if let Some(t) = trust.as_mut() {
                    t.cluster_applied = applied;
                }
            }
        }
        let mut next = Revocations {
            cluster_applied: applied,
            generation,
            ..Default::default()
        };
        for (kind, subject, until) in denials {
            match kind.as_str() {
                "identity" => {
                    next.identities.insert(subject);
                }
                "token" if until > now() => {
                    next.tokens.insert(subject, until);
                }
                "token" => (),
                _ => return Err("invalid replicated revocation state"),
            }
        }
        self.install_revocations(next)?;
        Ok(())
    }
    fn install_revocations(&self, next: Revocations) -> Result<(), &'static str> {
        let mut current = self
            .revocations
            .write()
            .map_err(|_| "identity unavailable")?;
        if current.cluster_applied <= next.cluster_applied {
            if next.generation < current.generation {
                return Err("authorization generation moved backward");
            }
            *current = next;
        }
        Ok(())
    }
    pub fn reload(&self, store: &Store, actor: &str) -> Result<(), &'static str> {
        self.reload_inner(store, actor, None)
    }
    fn reload_plan(trust: &Trust) -> Result<crate::authorization_recovery::Plan, &'static str> {
        let mut keys = trust
            .providers
            .iter()
            .map(|p| (p.config.id.clone(), p.key_hash.clone()))
            .collect::<Vec<_>>();
        keys.sort();
        let bytes = serde_json::to_vec(&(
            "keyloom:authorization-recovery:v1",
            &trust.policy_hash,
            &keys,
        ))
        .map_err(|_| "identity intent unavailable")?;
        Ok(crate::authorization_recovery::Plan {
            intent_sha384: fingerprint(&bytes),
            policy_sha384: trust.policy_hash.clone(),
            verification_keys: keys,
        })
    }
    pub fn recovery_plan(&self) -> Result<crate::authorization_recovery::Plan, &'static str> {
        let path = self.source.as_ref().ok_or("identity mode not enabled")?;
        Self::reload_plan(&Self::read(
            path,
            &self.workload_ids,
            self.shares,
            self.threshold,
        )?)
    }
    pub(crate) fn recover_policy(
        &self,
        store: &Store,
        receipt: &crate::authorization_recovery::Receipt,
    ) -> Result<(), &'static str> {
        self.reload_inner(store, "recovery-quorum", Some(receipt))
    }
    fn reload_inner(
        &self,
        store: &Store,
        actor: &str,
        recovery: Option<&crate::authorization_recovery::Receipt>,
    ) -> Result<(), &'static str> {
        let path = self.source.as_ref().ok_or("identity mode not enabled")?;
        let mut trust = Self::read(path, &self.workload_ids, self.shares, self.threshold)?;
        if let Some(receipt) = recovery {
            let plan = Self::reload_plan(&trust)?;
            if plan.intent_sha384 != receipt.intent_sha384
                || plan.policy_sha384 != receipt.policy_sha384
            {
                return Err("identity recovery intent changed");
            }
            store.commit_authorization_recovery(receipt)?;
        }
        if store.cluster().is_some() {
            if recovery.is_none() {
                store.publish_identity_policy(&trust.policy_hash, actor)?;
            }
            let (committed, applied, _, _) = store.cluster_identity_view()?;
            if committed != trust.policy_hash {
                return Err("cluster identity policy advanced during reload");
            }
            trust.cluster_applied = applied;
        } else if recovery.is_none() {
            store.publish_identity_policy(&trust.policy_hash, actor)?;
        }
        let (generation, _) = store.identity_denials()?;
        let mut revocations = self
            .revocations
            .write()
            .map_err(|_| "identity unavailable")?;
        revocations.generation = revocations.generation.max(generation);
        drop(revocations);
        let mut current = self
            .trust
            .write()
            .map_err(|_| "identity policy unavailable")?;
        if current
            .as_ref()
            .is_none_or(|t| t.cluster_applied <= trust.cluster_applied)
        {
            *current = Some(trust);
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }
    pub fn change(
        &self,
        store: &Store,
        actor: &str,
        id: &str,
        disabled: bool,
    ) -> Result<(), &'static str> {
        let trust = self
            .trust
            .read()
            .map_err(|_| "identity policy unavailable")?;
        let identity = trust
            .as_ref()
            .and_then(|t| t.identities.iter().find(|i| i.binding.id == id))
            .ok_or("unknown identity")?;
        let canonical = identity.canonical.clone();
        drop(trust);
        let persisted = store.identity_denial("identity", &canonical, 0, !disabled, actor, id);
        if store.cluster().is_some() {
            if persisted.is_ok() {
                return self.sync_cluster_local(store);
            }
            self.faulted.store(true, Ordering::Release);
        }
        let generation = if persisted.is_ok() {
            Some(store.identity_denials()?.0)
        } else {
            None
        };
        let mut state = self
            .revocations
            .write()
            .map_err(|_| "identity state unavailable")?;
        if let Some(generation) = generation {
            state.generation = state.generation.max(generation);
        }
        state.tokens.retain(|_, expiry| *expiry > now());
        if disabled
            && state.identities.len() + state.tokens.len() >= 10000
            && !state.identities.contains(&canonical)
        {
            self.faulted.store(true, Ordering::Release);
            return Err("identity denial cache exhausted");
        }
        if disabled {
            state.identities.insert(canonical.clone());
        } else if persisted.is_ok() {
            state.identities.remove(&canonical);
        }
        persisted
    }
    pub fn revoke_token(
        &self,
        store: &Store,
        actor: &str,
        id: &str,
        until: u64,
    ) -> Result<(), &'static str> {
        if id.len() != 96
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || until <= now()
            || until > now().saturating_add(86400)
        {
            return Err("invalid credential revocation");
        }
        let until = until.max(now().saturating_add(3605));
        let id = id.to_ascii_lowercase();
        let persisted = store.identity_denial("token", &id, until, false, actor, "credential");
        if store.cluster().is_some() {
            if persisted.is_ok() {
                return self.sync_cluster_local(store);
            }
            self.faulted.store(true, Ordering::Release);
        }
        let generation = if persisted.is_ok() {
            Some(store.identity_denials()?.0)
        } else {
            None
        };
        let mut state = self
            .revocations
            .write()
            .map_err(|_| "identity state unavailable")?;
        if let Some(generation) = generation {
            state.generation = state.generation.max(generation);
        }
        state.tokens.retain(|_, expiry| *expiry > now());
        if state.identities.len() + state.tokens.len() >= 10000 && !state.tokens.contains_key(&id) {
            self.faulted.store(true, Ordering::Release);
            return Err("identity denial cache exhausted");
        }
        state.tokens.insert(id, until);
        persisted
    }
}

#[cfg(test)]
mod cluster_cache_tests {
    use super::*;
    #[test]
    fn authorization_generation_cache_cannot_regress_after_late_replica_observations() {
        let manager = IdentityManager::default();
        manager
            .install_revocations(Revocations {
                cluster_applied: 8,
                generation: 3,
                ..Default::default()
            })
            .unwrap();
        manager
            .install_revocations(Revocations {
                cluster_applied: 7,
                generation: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(manager.authorization_generation().unwrap(), 3);
        assert!(manager
            .install_revocations(Revocations {
                cluster_applied: 9,
                generation: 2,
                ..Default::default()
            })
            .is_err());
        assert_eq!(manager.authorization_generation().unwrap(), 3);
    }
    #[test]
    fn delayed_replica_snapshot_cannot_undo_a_newer_revocation_or_enable() {
        let manager = IdentityManager::default();
        let mut revoked = Revocations {
            cluster_applied: 8,
            ..Default::default()
        };
        revoked.identities.insert("operator".into());
        revoked.tokens.insert("credential".into(), now() + 600);
        manager.install_revocations(revoked).unwrap();
        manager
            .install_revocations(Revocations {
                cluster_applied: 7,
                ..Default::default()
            })
            .unwrap();
        assert!(manager
            .revocations
            .read()
            .unwrap()
            .identities
            .contains("operator"));
        assert!(manager
            .revocations
            .read()
            .unwrap()
            .tokens
            .contains_key("credential"));
        manager
            .install_revocations(Revocations {
                cluster_applied: 9,
                ..Default::default()
            })
            .unwrap();
        let mut stale = Revocations {
            cluster_applied: 8,
            ..Default::default()
        };
        stale.identities.insert("operator".into());
        manager.install_revocations(stale).unwrap();
        assert!(manager.revocations.read().unwrap().identities.is_empty());
    }
}
