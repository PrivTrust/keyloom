//! Versioned, origin-authenticated audit envelopes for an external recipient.
//! This is an application format built from established primitives, not JWT/JWE.
//! Runtime persistence pins the recipient and cipher; external delivery is separate.
use crate::{
    crypto,
    envelope::{self, StorageCipher},
    identity::fingerprint,
    integrity::{self, Identity, Proof, Purpose, Trust},
    profile::Algorithm,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

type Result<T> = std::result::Result<T, &'static str>;
const VERSION: u32 = 1;
const MAX_EVENT_BYTES: usize = 32768;
pub const MAX_ENVELOPE_BYTES: usize = 65536;
const DOMAIN: &str = "keyloom:audit-envelope:v1";

/// Request-local evidence that a successful completion entered the same durable
/// transaction as its key mutation. This never contains key material or bodies.
pub(crate) struct Completion {
    template: serde_json::Value,
    committed: std::cell::Cell<bool>,
}
impl Completion {
    pub(crate) fn new(template: serde_json::Value) -> Result<Self> {
        let template = redact(&template)?;
        if template["state"] != "completed"
            || template["status"] != 200
            || template["tenant"].as_str().is_none()
        {
            return Err("invalid mutation completion context");
        }
        Ok(Self {
            template,
            committed: std::cell::Cell::new(false),
        })
    }
    pub(crate) fn service(operation: &str, tenant: &str) -> Result<Self> {
        Self::new(
            serde_json::json!({"operation":operation,"tenant":tenant,"state":"completed","status":200}),
        )
    }
    pub(crate) fn require_operation(&self, allowed: &[&str]) -> Result<()> {
        if self.template["operation"]
            .as_str()
            .is_some_and(|operation| allowed.contains(&operation))
        {
            Ok(())
        } else {
            Err("mutation completion operation mismatch")
        }
    }
    pub(crate) fn event(
        &self,
        tenant: &str,
        id: &str,
        profile: Option<&crate::profile::Profile>,
        replaces: Option<&str>,
    ) -> Result<serde_json::Value> {
        if self.committed.get() || self.template["tenant"].as_str() != Some(tenant) {
            return Err("mutation completion context reused or tenant mismatch");
        }
        let mut event = self.template.clone();
        event["timestamp"] = crate::identity::now().into();
        event["key_id"] = id.into();
        event["key_version"] = 1.into();
        if let Some(profile) = profile {
            event["profile_id"] = profile.id.clone().into();
            event["profile_revision"] = profile.revision.into();
        }
        if let Some(replaces) = replaces {
            event["replaces"] = replaces.into();
        }
        redact(&event)
    }
    pub(crate) fn mark_committed(&self) {
        self.committed.set(true);
    }
    pub(crate) fn committed(&self) -> bool {
        self.committed.get()
    }
}

/// Bootstrap policy is authenticated by the logical-state manifest. It cannot
/// be changed through ordinary configuration or an audit append.
pub(crate) fn pin_policy(
    db: &rusqlite::Connection,
    identity: &Identity,
    cipher: StorageCipher,
    fresh: bool,
) -> Result<bool> {
    use rusqlite::OptionalExtension;
    if db.is_autocommit() {
        return Err("audit policy requires a pinned transaction");
    }
    let existing: Option<(u32, String, String)> = db
        .query_row(
            "SELECT version,recipient_id,cipher FROM audit_policy WHERE singleton=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|_| "audit policy unavailable")?;
    match existing {
        Some((VERSION, recipient, stored_cipher))
            if recipient == identity.audit_recipient().id() && stored_cipher == cipher.format() =>
        {
            Ok(false)
        }
        Some(_) => Err("configured audit recipient or cipher differs from pinned policy"),
        None if fresh => {
            db.execute(
                "INSERT INTO audit_policy VALUES(1,?1,?2,?3)",
                rusqlite::params![VERSION, identity.audit_recipient().id(), cipher.format()],
            )
            .map_err(|_| "audit policy persistence failed")?;
            Ok(true)
        }
        None => Err("audit policy missing; explicit recovery required"),
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicDocument {
    version: u32,
    recipient_id: String,
    public_key: String,
}
#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SecretDocument {
    #[zeroize(skip)]
    version: u32,
    #[zeroize(skip)]
    recipient_id: String,
    #[zeroize(skip)]
    public_key: String,
    secret_key: String,
}
/// Public encryption material only. The service must never load RecipientKeys.
#[derive(Clone)]
pub struct Recipient {
    document: PublicDocument,
    public: Vec<u8>,
}
pub struct Provision {
    pub recipient: Recipient,
    secret_document: Zeroizing<Vec<u8>>,
}
impl Provision {
    pub fn secret_document(&self) -> &[u8] {
        &self.secret_document
    }
}
impl Recipient {
    pub fn id(&self) -> &str {
        &self.document.recipient_id
    }
    pub fn public_document(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&self.document).map_err(|_| "audit recipient encoding failed")
    }
    fn from_document(document: PublicDocument) -> Result<Self> {
        if document.version != VERSION {
            return Err("unsupported audit recipient version");
        }
        let public = decode(&document.public_key, 1568)?;
        if document.recipient_id != fingerprint(&public) {
            return Err("audit recipient fingerprint mismatch");
        }
        crypto::validate_kem_public(&public)?;
        Ok(Self { document, public })
    }
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = integrity::read_file(path, false)?;
        if bytes.len() > 16384 {
            return Err("audit recipient document exceeds bounds");
        }
        Self::from_public_bytes(&bytes)
    }
    pub(crate) fn from_public_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 16384 {
            return Err("audit recipient document exceeds bounds");
        }
        Self::from_document(
            serde_json::from_slice(bytes).map_err(|_| "invalid audit recipient document")?,
        )
    }
    pub fn generate() -> Result<Provision> {
        let (public, secret) = crypto::generate(&Algorithm::MlKem1024)?;
        let document = PublicDocument {
            version: VERSION,
            recipient_id: fingerprint(&public),
            public_key: B64.encode(&public),
        };
        let encoded_secret = Zeroizing::new(B64.encode(secret.as_slice()));
        #[derive(Serialize)]
        struct Output<'a> {
            version: u32,
            recipient_id: &'a str,
            public_key: &'a str,
            secret_key: &'a str,
        }
        let encoded = Zeroizing::new(
            serde_json::to_vec(&Output {
                version: VERSION,
                recipient_id: &document.recipient_id,
                public_key: &document.public_key,
                secret_key: &encoded_secret,
            })
            .map_err(|_| "audit recipient encoding failed")?,
        );
        Ok(Provision {
            recipient: Self::from_document(document)?,
            secret_document: encoded,
        })
    }
}
/// Decryption custody belongs to the external recipient, never the service.
pub struct RecipientKeys {
    recipient: Recipient,
    secret: Zeroizing<Vec<u8>>,
}
impl RecipientKeys {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = integrity::read_file(path, true)?;
        if bytes.len() > 16384 {
            return Err("audit recipient document exceeds bounds");
        }
        Self::from_bytes(&bytes)
    }
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let document: SecretDocument =
            serde_json::from_slice(bytes).map_err(|_| "invalid private audit recipient")?;
        let recipient = Recipient::from_document(PublicDocument {
            version: document.version,
            recipient_id: document.recipient_id.clone(),
            public_key: document.public_key.clone(),
        })?;
        let secret = Zeroizing::new(decode(&document.secret_key, 3168)?);
        let (ciphertext, expected) = crypto::encapsulate(&recipient.public)?;
        let actual = crypto::decapsulate(&secret, &ciphertext)?;
        if !bool::from(actual.as_slice().ct_eq(expected.as_slice())) {
            return Err("audit recipient keypair mismatch");
        }
        Ok(Self { recipient, secret })
    }
    pub fn recipient(&self) -> &Recipient {
        &self.recipient
    }
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Stream {
    Standalone,
    Replicated,
    Local,
}
fn signing_purpose(stream: Stream) -> Purpose {
    if stream == Stream::Local {
        Purpose::LocalAudit
    } else {
        Purpose::AuditEvent
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub version: u32,
    pub scope: String,
    pub node_id: u64,
    pub stream: Stream,
    pub sequence: u64,
    pub recipient_id: String,
    pub event_id: String,
    pub timestamp: u64,
    pub cipher: StorageCipher,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub header: Header,
    kem_ciphertext: String,
    salt: String,
    nonce: String,
    ciphertext: String,
    proof: Proof,
}
fn decode(value: &str, expected: usize) -> Result<Vec<u8>> {
    if value.len() != expected.div_ceil(3) * 4 {
        return Err("invalid audit encoding length");
    }
    let bytes = B64.decode(value).map_err(|_| "invalid audit encoding")?;
    if bytes.len() != expected || B64.encode(&bytes) != value {
        return Err("noncanonical audit encoding");
    }
    Ok(bytes)
}
fn aad(header: &Header, kem: &str, salt: &str) -> Result<Vec<u8>> {
    serde_json::to_vec(&(DOMAIN, header, kem, salt)).map_err(|_| "audit context unavailable")
}
fn key(shared: &[u8], salt: &[u8], context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha384>::new(Some(salt), shared);
    let mut key = Zeroizing::new([0; 32]);
    hkdf.expand(context, key.as_mut())
        .map_err(|_| "audit key derivation failed")?;
    Ok(key)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
impl Envelope {
    pub(crate) fn verify_current(&self, trust: &Trust) -> Result<()> {
        self.verify(trust)?;
        trust.verify_current(
            signing_purpose(self.header.stream),
            self.header.sequence,
            &self.message()?,
            &self.proof,
        )
    }
    fn message(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            DOMAIN,
            &self.header,
            &self.kem_ciphertext,
            &self.salt,
            &self.nonce,
            &self.ciphertext,
        ))
        .map_err(|_| "audit signature frame unavailable")
    }
    pub fn parse(encoded: &[u8]) -> Result<Self> {
        if encoded.len() > MAX_ENVELOPE_BYTES {
            return Err("audit envelope exceeds bounds");
        }
        serde_json::from_slice(encoded).map_err(|_| "invalid audit envelope")
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let encoded = serde_json::to_vec(self).map_err(|_| "audit envelope unavailable")?;
        if encoded.len() > MAX_ENVELOPE_BYTES {
            return Err("audit envelope exceeds bounds");
        }
        Ok(encoded)
    }
    pub fn verify(&self, trust: &Trust) -> Result<()> {
        let header = &self.header;
        if header.version != VERSION
            || header.scope != trust.scope()
            || header.node_id == 0
            || header.node_id != self.proof.node_id
            || header.sequence == 0
            || header.sequence > i64::MAX as u64
            || header.timestamp > i64::MAX as u64
            || header.recipient_id.len() != 96
            || !header
                .recipient_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || header.event_id.len() != 32
            || !header
                .event_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.kem_ciphertext.len() != crypto::KEM_CIPHERTEXT_BYTES.div_ceil(3) * 4
            || self.salt.len() != 44
            || self.nonce.len() != 16
            || self.ciphertext.len() > ((MAX_EVENT_BYTES + 16).div_ceil(3)) * 4
        {
            return Err("invalid audit envelope header or bounds");
        }
        // Authenticate origin before KEM decapsulation or payload parsing.
        trust.verify(
            signing_purpose(header.stream),
            header.sequence,
            &self.message()?,
            &self.proof,
        )?;
        decode(&self.kem_ciphertext, crypto::KEM_CIPHERTEXT_BYTES)?;
        decode(&self.salt, 32)?;
        decode(&self.nonce, 12)?;
        let ciphertext = B64
            .decode(&self.ciphertext)
            .map_err(|_| "invalid audit ciphertext")?;
        if ciphertext.len() < 16 || B64.encode(&ciphertext) != self.ciphertext {
            return Err("invalid audit ciphertext");
        }
        Ok(())
    }
    pub fn seal(
        identity: &Identity,
        recipient: &Recipient,
        cipher: StorageCipher,
        stream: Stream,
        sequence: u64,
        event: &serde_json::Value,
    ) -> Result<Self> {
        Self::seal_with_trust(
            identity,
            identity.verifier(),
            recipient,
            cipher,
            stream,
            sequence,
            event,
        )
    }
    pub(crate) fn seal_with_trust(
        identity: &Identity,
        trust: &Trust,
        recipient: &Recipient,
        cipher: StorageCipher,
        stream: Stream,
        sequence: u64,
        event: &serde_json::Value,
    ) -> Result<Self> {
        if sequence == 0 || sequence > i64::MAX as u64 {
            return Err("invalid audit sequence");
        }
        let event = redact(event)?;
        let timestamp = event
            .get("timestamp")
            .and_then(|v| v.as_u64())
            .unwrap_or_else(crate::identity::now);
        let plaintext =
            Zeroizing::new(serde_json::to_vec(&event).map_err(|_| "audit event unavailable")?);
        if plaintext.len() > MAX_EVENT_BYTES {
            return Err("audit event exceeds bounds");
        }
        let header = Header {
            version: VERSION,
            scope: identity.scope().into(),
            node_id: identity.node_id(),
            stream,
            sequence,
            recipient_id: recipient.id().into(),
            event_id: hex(&crypto::random::<16>()?),
            timestamp,
            cipher,
        };
        let (kem_ciphertext, shared) = crypto::encapsulate(&recipient.public)?;
        let kem_ciphertext = B64.encode(kem_ciphertext);
        let salt = crypto::random::<32>()?;
        let encoded_salt = B64.encode(salt);
        let context = aad(&header, &kem_ciphertext, &encoded_salt)?;
        let key = key(&shared, &salt, &context)?;
        let (nonce, ciphertext) = envelope::seal_with_cipher(cipher, &key, &plaintext, &context)?;
        let message = serde_json::to_vec(&(
            DOMAIN,
            &header,
            &kem_ciphertext,
            &encoded_salt,
            B64.encode(nonce),
            B64.encode(&ciphertext),
        ))
        .map_err(|_| "audit signature frame unavailable")?;
        let proof =
            identity.sign_current_with(trust, signing_purpose(stream), sequence, &message)?;
        let result = Self {
            header,
            kem_ciphertext,
            salt: encoded_salt,
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
            proof,
        };
        result.verify(trust)?;
        Ok(result)
    }
    pub fn open(&self, trust: &Trust, keys: &RecipientKeys) -> Result<Zeroizing<Vec<u8>>> {
        self.verify(trust)?;
        if self.header.recipient_id != keys.recipient.id() {
            return Err("audit recipient mismatch");
        }
        let ciphertext = decode(&self.kem_ciphertext, crypto::KEM_CIPHERTEXT_BYTES)?;
        let shared = crypto::decapsulate(&keys.secret, &ciphertext)?;
        let salt = decode(&self.salt, 32)?;
        let context = aad(&self.header, &self.kem_ciphertext, &self.salt)?;
        let key = key(&shared, &salt, &context)?;
        envelope::open_with_cipher(
            self.header.cipher,
            &key,
            &decode(&self.nonce, 12)?,
            &B64.decode(&self.ciphertext)
                .map_err(|_| "invalid audit ciphertext")?,
            &context,
        )
    }
}
/// Keep producer metadata only. Unknown fields and secret/body fields are not
/// audit payloads, even when encryption is available. Typed receipts are parsed
/// then reserialized so arbitrary nested fields cannot enter through them.
pub fn redact(event: &serde_json::Value) -> Result<serde_json::Value> {
    let event = event.as_object().ok_or("audit event must be an object")?;
    let mut result = serde_json::Map::new();
    for field in [
        "timestamp",
        "plane",
        "request_id",
        "caller",
        "actor",
        "tenant",
        "key_id",
        "replaces",
        "operation",
        "state",
        "status",
        "key_version",
        "profile_id",
        "profile_revision",
        "progress",
        "initialize",
        "session_id",
        "kind",
        "identity",
        "intent_sha384",
        "policy_hash",
        "storage_version",
        "duration_us",
        "origin_node",
        "target_node",
        "expires_at",
    ] {
        let Some(value) = event.get(field) else {
            continue;
        };
        // Optional API metadata uses null when no key/profile is selected yet.
        // Absence carries no payload; the required operation is checked below.
        if value.is_null() {
            continue;
        }
        if matches!(
            field,
            "timestamp"
                | "status"
                | "key_version"
                | "profile_revision"
                | "progress"
                | "storage_version"
                | "duration_us"
                | "origin_node"
                | "target_node"
                | "expires_at"
        ) {
            let number = value
                .as_u64()
                .filter(|v| *v <= i64::MAX as u64)
                .ok_or("invalid audit numeric metadata")?;
            result.insert(field.into(), number.into());
        } else if field == "initialize" {
            result.insert(
                field.into(),
                value
                    .as_bool()
                    .ok_or("invalid audit boolean metadata")?
                    .into(),
            );
        } else {
            let text = value
                .as_str()
                .filter(|v| v.len() <= 256 && !v.chars().any(char::is_control))
                .ok_or("invalid audit string metadata")?;
            result.insert(field.into(), text.into());
        }
    }
    if let Some(receipt) = event.get("receipt") {
        let fields = receipt.as_object().ok_or("invalid audit receipt")?;
        if fields.len() > 8
            || fields.values().any(|value| match value {
                serde_json::Value::String(value) => {
                    value.len() > 256 || value.chars().any(char::is_control)
                }
                serde_json::Value::Number(value) => {
                    value.as_u64().is_none_or(|v| v > i64::MAX as u64)
                }
                _ => true,
            })
        {
            return Err("invalid audit receipt bounds");
        }
        let encoded = match event.get("operation").and_then(|v| v.as_str()) {
            Some("key_maintenance") => {
                let receipt =
                    serde_json::from_value::<crate::key_lifecycle::AuditReceipt>(receipt.clone())
                        .map_err(|_| "invalid audit receipt")?;
                receipt.validate()?;
                serde_json::to_value(receipt)
            }
            Some("authorization_recovery") => serde_json::to_value(
                serde_json::from_value::<crate::authorization_recovery::Receipt>(receipt.clone())
                    .map_err(|_| "invalid audit receipt")?,
            ),
            _ => return Err("unrecognized audit receipt"),
        }
        .map_err(|_| "invalid audit receipt")?;
        result.insert("receipt".into(), encoded);
    }
    if let Some(targets) = event.get("targets") {
        if event.get("operation").and_then(|v| v.as_str()) != Some("key_maintenance") {
            return Err("unrecognized target audit operation");
        }
        if targets.as_array().is_none_or(|v| v.len() > 5) {
            return Err("target audit metadata exceeds bounds");
        }
        if event
            .get("intent_sha384")
            .and_then(|v| v.as_str())
            .is_none_or(|v| {
                v.len() != 96
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err("invalid target audit intent");
        }
        let targets: Vec<crate::key_lifecycle::TargetObservation> =
            serde_json::from_value(targets.clone()).map_err(|_| "invalid target audit metadata")?;
        if targets.len() > 5
            || targets.iter().any(|v| v.target_node == 0)
            || targets
                .windows(2)
                .any(|v| v[0].target_node >= v[1].target_node)
        {
            return Err("target audit metadata exceeds bounds");
        }
        for target in &targets {
            if let Some(observation) = &target.observation {
                observation.validate_structure()?;
                if observation.target_node != target.target_node
                    || event.get("intent_sha384").and_then(|v| v.as_str())
                        != Some(observation.intent_sha384.as_str())
                {
                    return Err("target audit intent mismatch");
                }
            }
        }
        result.insert(
            "targets".into(),
            serde_json::to_value(targets).map_err(|_| "invalid target audit metadata")?,
        );
    }
    if let Some(batch) = event.get("denials") {
        if event.get("operation").and_then(|v| v.as_str()) != Some("denial_aggregate") {
            return Err("invalid denial audit operation");
        }
        let batch: crate::denial_audit::Batch =
            serde_json::from_value(batch.clone()).map_err(|_| "invalid denial audit batch")?;
        batch.validate()?;
        result.insert(
            "denials".into(),
            serde_json::to_value(batch).map_err(|_| "invalid denial audit batch")?,
        );
    }
    let operation = result
        .get("operation")
        .and_then(|v| v.as_str())
        .filter(|v| v.len() <= 64 && crate::profile::identifier(v))
        .ok_or("audit operation is required")?;
    let _ = operation;
    let actor_class = if result.get("plane").and_then(|v| v.as_str()) == Some("operator") {
        if result.contains_key("caller") || result.contains_key("actor") {
            "operator"
        } else {
            "service"
        }
    } else if result.contains_key("caller") {
        "client"
    } else {
        "service"
    };
    result.insert("actor_class".into(), actor_class.into());
    result.insert("event_version".into(), VERSION.into());
    Ok(result.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    fn setup() -> (std::sync::Arc<Identity>, Provision, RecipientKeys) {
        let provision = Recipient::generate().unwrap();
        let identity = Identity::test_cluster_with_recipient(
            "audit-test",
            &[1, 2, 3],
            provision.recipient.clone(),
        )
        .remove(0);
        let keys = RecipientKeys::from_bytes(provision.secret_document()).unwrap();
        (identity, provision, keys)
    }
    fn seal(identity: &Identity, recipient: &Recipient, cipher: StorageCipher) -> Envelope {
        Envelope::seal(identity,recipient,cipher,Stream::Replicated,7,&json!({"timestamp":1000,
            "operation":"key_maintenance","caller":"ACTOR_MARKER","state":"committed",
            "receipt":{"version":2,"session_id":"a".repeat(32),"operation":"rekey","generation":2,"storage_key_version":1,"intent_sha384":"b".repeat(96)},
            "token":"FORBIDDEN_TOKEN_MARKER","share":"FORBIDDEN_SHARE_MARKER",
            "body":{"payload":"FORBIDDEN_BODY_MARKER"}})).unwrap()
    }
    fn resign(identity: &Identity, event: &mut Envelope) {
        event.proof = identity
            .sign(
                Purpose::AuditEvent,
                event.header.sequence,
                &event.message().unwrap(),
            )
            .unwrap();
    }
    #[test]
    fn encrypted_transaction_persists_only_envelopes_and_retains_sequence_after_pruning() {
        let (identity, provision, keys) = setup();
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("audit.sqlite");
            let connection = rusqlite::Connection::open(&path).unwrap();
            crate::schema::initialize(&connection).unwrap();
            connection.execute_batch("BEGIN IMMEDIATE").unwrap();
            let head = crate::state::genesis(&connection, &identity).unwrap();
            pin_policy(&connection, &identity, cipher, true).unwrap();
            crate::state::advance(&connection, &identity, &head).unwrap();
            connection.execute_batch("COMMIT").unwrap();
            let mut database =
                crate::cluster::database::Database::new(connection, identity.clone());
            let event = json!({"operation":"seal","caller":"PRIVATE_AUDIT_ACTOR_MARKER",
                "token":"FORBIDDEN_TOKEN_MARKER","state":"sealed"});
            for expected in 1..=2 {
                let transaction = database.transaction().unwrap();
                let sequence = transaction
                    .append_encrypted_audit(&provision.recipient, cipher, &event)
                    .unwrap();
                assert_eq!(sequence, expected);
                transaction.commit().unwrap();
                let encoded: String = database
                    .query_row(
                        "SELECT event FROM audit WHERE sequence=?1",
                        [expected as i64],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(!encoded.contains("PRIVATE_AUDIT_ACTOR_MARKER"));
                assert!(!encoded.contains("FORBIDDEN_TOKEN_MARKER"));
                let envelope = Envelope::parse(encoded.as_bytes()).unwrap();
                assert_eq!(envelope.header.sequence, expected);
                assert_eq!(envelope.header.stream, Stream::Standalone);
                let plaintext = envelope.open(identity.verifier(), &keys).unwrap();
                let decoded: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
                assert_eq!(decoded["caller"], "PRIVATE_AUDIT_ACTOR_MARKER");
                assert!(decoded.get("token").is_none());
                let pruning = database.transaction().unwrap();
                rusqlite::Connection::execute(&pruning, "DELETE FROM audit", []).unwrap();
                pruning.commit().unwrap();
            }
            drop(database);
            let disk = std::fs::read(&path).unwrap();
            for marker in [
                b"PRIVATE_AUDIT_ACTOR_MARKER".as_slice(),
                b"FORBIDDEN_TOKEN_MARKER".as_slice(),
            ] {
                assert!(!disk.windows(marker.len()).any(|window| window == marker));
            }
        }
    }
    #[test]
    fn encrypted_audit_sequence_exhaustion_refuses_commit() {
        let (identity, provision, _) = setup();
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        crate::schema::initialize(&connection).unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let head = crate::state::genesis(&connection, &identity).unwrap();
        pin_policy(&connection, &identity, StorageCipher::default(), true).unwrap();
        crate::state::advance(&connection, &identity, &head).unwrap();
        connection.execute_batch("COMMIT").unwrap();
        let mut database = crate::cluster::database::Database::new(connection, identity);
        database
            .execute(
                "INSERT INTO sqlite_sequence(name,seq) VALUES('audit',?1)",
                [i64::MAX],
            )
            .unwrap();
        let transaction = database.transaction().unwrap();
        transaction
            .execute(
                "INSERT INTO identity_denials VALUES('token','test-token',100)",
                [],
            )
            .unwrap();
        assert!(transaction
            .append_encrypted_audit(
                &provision.recipient,
                StorageCipher::default(),
                &json!({"operation":"seal"})
            )
            .is_err());
        assert!(transaction.commit().is_err());
        let count: i64 = database
            .query_row("SELECT count(*) FROM identity_denials", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
        let retained: i64 = database
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name='audit'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(retained, i64::MAX);
    }
    #[test]
    fn invalid_encrypted_audit_prevents_associated_mutation_commit() {
        let (identity, provision, _) = setup();
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        crate::schema::initialize(&connection).unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let head = crate::state::genesis(&connection, &identity).unwrap();
        pin_policy(&connection, &identity, StorageCipher::default(), true).unwrap();
        let before = crate::state::advance(&connection, &identity, &head)
            .unwrap()
            .after;
        connection.execute_batch("COMMIT").unwrap();
        let mut database = crate::cluster::database::Database::new(connection, identity.clone());
        let transaction = database.transaction().unwrap();
        transaction
            .execute(
                "INSERT INTO identity_denials VALUES('token','test-token',100)",
                [],
            )
            .unwrap();
        assert!(transaction
            .append_encrypted_audit(
                &provision.recipient,
                StorageCipher::default(),
                &json!({"operation":7})
            )
            .is_err());
        assert!(transaction.commit().is_err());
        let count: i64 = database
            .query_row("SELECT count(*) FROM identity_denials", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        database.begin_read().unwrap();
        let after = crate::state::verify(&database, identity.verifier()).unwrap();
        database.end_read();
        assert_eq!(
            serde_json::to_value(before).unwrap(),
            serde_json::to_value(after).unwrap()
        );
        let transaction = database.transaction().unwrap();
        assert_eq!(
            transaction
                .append_encrypted_audit(
                    &provision.recipient,
                    StorageCipher::default(),
                    &json!({"operation":"seal"})
                )
                .unwrap(),
            1
        );
        transaction.commit().unwrap();
    }
    #[test]
    fn both_ciphers_roundtrip_to_separate_recipient_and_redact_before_encryption() {
        let (identity, provision, keys) = setup();
        let trust = identity.verifier().clone();
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let event = seal(&identity, &provision.recipient, cipher);
            let encoded = event.encode().unwrap();
            let text = String::from_utf8(encoded.clone()).unwrap();
            assert!(!text.contains("ACTOR_MARKER"));
            assert!(!text.contains("FORBIDDEN_"));
            let parsed = Envelope::parse(&encoded).unwrap();
            let plaintext = parsed.open(&trust, &keys).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
            assert_eq!(value["caller"], "ACTOR_MARKER");
            assert_eq!(value["event_version"], 1);
            assert_eq!(value["receipt"]["generation"], 2);
            assert!(
                value.get("token").is_none()
                    && value.get("share").is_none()
                    && value.get("body").is_none()
            );
            assert!(Envelope::parse(&vec![b' '; MAX_ENVELOPE_BYTES + 1]).is_err());
        }
        let event = seal(&identity, &provision.recipient, StorageCipher::default());
        drop(identity);
        event.open(&trust, &keys).unwrap();
    }
    #[test]
    fn origin_proofs_bind_every_header_field_and_reject_unknown_keys_or_scopes() {
        let (identity, provision, _keys) = setup();
        let original = seal(&identity, &provision.recipient, StorageCipher::default());
        for field in 0..9 {
            let mut event = original.clone();
            match field {
                0 => event.header.version += 1,
                1 => event.header.scope = "other".into(),
                2 => event.header.node_id += 1,
                3 => event.header.stream = Stream::Local,
                4 => event.header.sequence += 1,
                5 => event.header.recipient_id = "0".repeat(96),
                6 => event.header.event_id = "0".repeat(32),
                7 => event.header.timestamp += 1,
                _ => event.header.cipher = StorageCipher::Aes256Gcm,
            }
            assert!(
                event.verify(identity.verifier()).is_err(),
                "accepted field {field}"
            );
        }
        let unknown = Identity::test_cluster("audit-test", &[1, 2, 3]);
        assert!(original.verify(unknown[0].verifier()).is_err());
        let wrong = Identity::test_cluster("wrong-audit-test", &[1, 2, 3]);
        assert!(original.verify(wrong[0].verifier()).is_err());
        let mut purpose = original.clone();
        purpose.proof = identity
            .sign(
                Purpose::Snapshot,
                purpose.header.sequence,
                &purpose.message().unwrap(),
            )
            .unwrap();
        assert!(purpose.verify(identity.verifier()).is_err());
    }
    #[test]
    fn authenticated_but_inconsistent_ciphertext_or_context_never_decrypts() {
        let (identity, provision, keys) = setup();
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let original = seal(&identity, &provision.recipient, cipher);
            for field in 0..6 {
                let mut event = original.clone();
                let selected = match field {
                    0 => Some(&mut event.kem_ciphertext),
                    1 => Some(&mut event.salt),
                    2 => Some(&mut event.nonce),
                    3 => Some(&mut event.ciphertext),
                    4 => {
                        event.header.event_id = "0".repeat(32);
                        None
                    }
                    _ => {
                        event.header.cipher = if cipher == StorageCipher::Aes256Gcm {
                            StorageCipher::ChaCha20Poly1305
                        } else {
                            StorageCipher::Aes256Gcm
                        };
                        None
                    }
                };
                if let Some(encoded) = selected {
                    let mut bytes = B64.decode(encoded.as_bytes()).unwrap();
                    bytes[0] ^= 1;
                    *encoded = B64.encode(bytes);
                }
                resign(&identity, &mut event);
                event.verify(identity.verifier()).unwrap();
                assert!(
                    event.open(identity.verifier(), &keys).is_err(),
                    "decrypted inconsistent field {field}"
                );
            }
        }
        let other = Recipient::generate().unwrap();
        let other_keys = RecipientKeys::from_bytes(other.secret_document()).unwrap();
        assert!(
            seal(&identity, &provision.recipient, StorageCipher::default())
                .open(identity.verifier(), &other_keys)
                .is_err()
        );
    }
    #[test]
    fn provisioning_checks_keypair_canonical_encoding_and_file_custody() {
        let (_identity, provision, _keys) = setup();
        let dir = tempfile::tempdir().unwrap();
        let public = dir.path().join("public.json");
        let private = dir.path().join("private.json");
        std::fs::write(&public, provision.recipient.public_document().unwrap()).unwrap();
        std::fs::write(&private, provision.secret_document()).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            Recipient::load(&public).unwrap().id(),
            provision.recipient.id()
        );
        RecipientKeys::load(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(RecipientKeys::load(&private).is_err());
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        let alias = dir.path().join("alias.json");
        std::os::unix::fs::symlink(&private, &alias).unwrap();
        assert!(RecipientKeys::load(&alias).is_err());
        let other = Recipient::generate().unwrap();
        let mut mixed: serde_json::Value =
            serde_json::from_slice(provision.secret_document()).unwrap();
        let other: serde_json::Value = serde_json::from_slice(other.secret_document()).unwrap();
        mixed["secret_key"] = other["secret_key"].clone();
        assert!(RecipientKeys::from_bytes(&serde_json::to_vec(&mixed).unwrap()).is_err());
    }
    #[test]
    fn redaction_drops_unknown_payloads_and_rejects_malformed_receipts_or_metadata() {
        let value = redact(
            &json!({"operation":"seal","caller":"operator","credential":"secret",
            "authorization":"secret","plaintext":"secret","unexpected":{"token":"secret"}}),
        )
        .unwrap();
        assert_eq!(
            value,
            json!({"operation":"seal","caller":"operator","event_version":1,"actor_class":"client"})
        );
        assert!(redact(&json!({"caller":"a".repeat(257)})).is_err());
        assert!(redact(&json!({"caller":"contains\ncontrol"})).is_err());
        assert!(redact(&json!({"operation":"seal","receipt":{"token":"secret"}})).is_err());
        assert!(redact(&json!({"operation":"key_maintenance","receipt":{"session_id":"a","operation":"rekey","generation":1,"storage_key_version":1,"token":"secret"}})).is_err());
        assert!(redact(&json!({"timestamp":-1})).is_err());
        assert!(redact(&json!({"operation":"seal","caller":true})).is_err());
        assert!(redact(&json!({"operation":"seal","initialize":"yes"})).is_err());
        assert!(redact(&json!({"operation":"contains spaces"})).is_err());
    }

    #[test]
    fn cancellation_audit_targets_are_bounded_typed_and_bound_to_the_exact_intent() {
        let mut event = json!({"operation":"key_maintenance","state":"cancelled","intent_sha384":"a".repeat(96),
            "targets":[{"target_node":2,"observation":{"intent_sha384":"a".repeat(96),"target_node":2,
                "phase":"retired","committed":false,"expires_at":null}}]});
        assert_eq!(redact(&event).unwrap()["targets"], event["targets"]);
        event["targets"][0]["observation"]["secret_key"] = "MUST_NOT_BE_STORED".into();
        assert!(redact(&event).is_err());
        event["targets"][0]["observation"]
            .as_object_mut()
            .unwrap()
            .remove("secret_key");
        event["targets"][0]["observation"]["intent_sha384"] = "b".repeat(96).into();
        assert!(redact(&event).is_err());
        event["targets"] = json!((1..=6)
            .map(|target_node| json!({"target_node":target_node,"observation":null}))
            .collect::<Vec<_>>());
        assert!(redact(&event).is_err());
    }
    #[test]
    fn local_sequence_space_uses_a_distinct_signature_purpose() {
        let (identity, provision, keys) = setup();
        let mut event = Envelope::seal(
            &identity,
            &provision.recipient,
            StorageCipher::default(),
            Stream::Local,
            7,
            &json!({"operation":"authentication","state":"denied"}),
        )
        .unwrap();
        assert_eq!(event.proof.purpose, Purpose::LocalAudit);
        event.open(identity.verifier(), &keys).unwrap();
        event.header.stream = Stream::Replicated;
        assert!(event.verify(identity.verifier()).is_err());
        resign(&identity, &mut event);
        event.verify(identity.verifier()).unwrap();
        assert!(event.open(identity.verifier(), &keys).is_err());
    }
}
