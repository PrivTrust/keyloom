//! Single-use, signed peer audit intents. Planning and encryption occur under
//! the leader's application database mutex, never in the consensus event loop.
use super::{
    database::Database,
    peer_authority::{Capture, Handle},
    transport, Result, Status,
};
use crate::{
    envelope::StorageCipher,
    integrity::{Identity, Proof, Purpose},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub(super) const MAX_INTENT: usize = 65536;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub event: serde_json::Value,
    pub proof: Proof,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Response {
    pub reference: Option<(u64, String)>,
    pub proof: Proof,
}
fn message(context: &[u8], value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(&(context, value)).map_err(|_| "invalid peer audit frame")
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Challenge {
    pub nonce: [u8; 32],
    pub public_key: Vec<u8>,
    pub cipher: StorageCipher,
    pub proof: Proof,
}
impl Challenge {
    #[cfg(test)]
    pub fn verify(&self, identity: &Identity, peer: u64, base: &[u8]) -> Result<Vec<u8>> {
        self.verify_with_trust(identity.verifier(), peer, base)
    }
    pub fn binding(&self, base: &[u8]) -> Result<Vec<u8>> {
        message(
            base,
            &("keyloom:peer-audit-kem:v1", &self.public_key, self.cipher),
        )
    }
    pub fn verify_with_trust(
        &self,
        trust: &crate::integrity::Trust,
        peer: u64,
        base: &[u8],
    ) -> Result<Vec<u8>> {
        if self.proof.node_id != peer {
            return Err("peer audit challenge identity mismatch");
        }
        crate::crypto::validate_kem_public(&self.public_key)?;
        let context = self.binding(base)?;
        trust.verify_current(Purpose::AuditIntentChallenge, 0, &context, &self.proof)?;
        Ok(context)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedIntent {
    kem_ciphertext: String,
    nonce: [u8; 12],
    ciphertext: String,
}
fn intent_key(domain: &[u8], shared: &[u8], context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<sha2::Sha384>::new(Some(domain), shared)
        .expand(context, key.as_mut())
        .map_err(|_| "peer audit key unavailable")?;
    Ok(key)
}
pub(super) fn protect(
    public: &[u8],
    cipher: StorageCipher,
    context: &[u8],
    request: &[u8],
) -> Result<Vec<u8>> {
    protect_domain(
        b"keyloom:peer-audit-kem:v1",
        public,
        cipher,
        context,
        request,
    )
}
pub(super) fn protect_domain(
    domain: &[u8],
    public: &[u8],
    cipher: StorageCipher,
    context: &[u8],
    request: &[u8],
) -> Result<Vec<u8>> {
    let (kem, shared) = crate::crypto::encapsulate(public)?;
    let key = intent_key(domain, &shared, context)?;
    let (nonce, ciphertext) = crate::envelope::seal_with_cipher(cipher, &key, request, context)?;
    serde_json::to_vec(&ProtectedIntent {
        kem_ciphertext: B64.encode(kem),
        nonce,
        ciphertext: B64.encode(ciphertext),
    })
    .map_err(|_| "peer audit protected frame unavailable")
}
pub(super) fn unprotect(
    secret: &[u8],
    cipher: StorageCipher,
    context: &[u8],
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    unprotect_domain(b"keyloom:peer-audit-kem:v1", secret, cipher, context, raw)
}
pub(super) fn unprotect_domain(
    domain: &[u8],
    secret: &[u8],
    cipher: StorageCipher,
    context: &[u8],
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let frame: ProtectedIntent =
        serde_json::from_slice(raw).map_err(|_| "invalid protected peer audit frame")?;
    if frame.kem_ciphertext.len() > 2200 || frame.ciphertext.len() > MAX_INTENT {
        return Err("protected peer audit frame exceeds bounds");
    }
    let kem = B64
        .decode(frame.kem_ciphertext)
        .map_err(|_| "invalid peer audit encapsulation")?;
    let shared = crate::crypto::decapsulate(secret, &kem)?;
    let key = intent_key(domain, &shared, context)?;
    let ciphertext = B64
        .decode(frame.ciphertext)
        .map_err(|_| "invalid peer audit ciphertext")?;
    crate::envelope::open_with_cipher(cipher, &key, &frame.nonce, &ciphertext, context)
}
struct Client {
    authority: Handle,
    tls: transport::Tls,
}
pub(super) struct Endpoint {
    identity: Arc<Identity>,
    denials: Arc<crate::denial_audit::Collector>,
    status: Arc<Mutex<Status>>,
    database: OnceLock<(Weak<Mutex<Database>>, StorageCipher)>,
    client: OnceLock<Client>,
    outgoing: Arc<Semaphore>,
    #[cfg(test)]
    planning_pause: Mutex<
        Option<(
            std::sync::mpsc::SyncSender<()>,
            std::sync::mpsc::Receiver<()>,
        )>,
    >,
    #[cfg(test)]
    lose_confirmation: std::sync::atomic::AtomicBool,
}
impl Endpoint {
    pub fn new(
        identity: Arc<Identity>,
        status: Arc<Mutex<Status>>,
        denials: Arc<crate::denial_audit::Collector>,
    ) -> Self {
        Self {
            identity,
            denials,
            status,
            database: OnceLock::new(),
            client: OnceLock::new(),
            outgoing: Arc::new(Semaphore::new(8)),
            #[cfg(test)]
            planning_pause: Mutex::new(None),
            #[cfg(test)]
            lose_confirmation: std::sync::atomic::AtomicBool::new(false),
        }
    }
    #[cfg(test)]
    pub fn pause_planning_for_test(
        &self,
        started: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self.planning_pause.lock().unwrap() = Some((started, release));
    }
    #[cfg(test)]
    pub fn lose_next_confirmation(&self) {
        self.lose_confirmation
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub fn record_peer(&self, kind: crate::denial_audit::Kind) {
        self.denials.record(crate::denial_audit::Plane::Peer, kind);
    }
    fn observe<T>(&self, result: Result<T>, kind: crate::denial_audit::Kind) -> Result<T> {
        if result.is_err() {
            self.record_peer(kind);
        }
        result
    }
    pub fn configure(&self, authority: Handle, tls: transport::Tls) -> Result<()> {
        self.client
            .set(Client { authority, tls })
            .map_err(|_| "peer audit already configured")
    }
    pub fn attach(&self, db: Weak<Mutex<Database>>, cipher: StorageCipher) -> Result<()> {
        self.database
            .set((db, cipher))
            .map_err(|_| "peer audit database already attached")
    }
    pub fn challenge(&self, capture: &Capture) -> Result<(Challenge, Zeroizing<Vec<u8>>, Vec<u8>)> {
        capture.revalidate()?;
        let (_, cipher) = self
            .database
            .get()
            .ok_or("peer audit database unavailable")?;
        let nonce = crate::crypto::random::<32>()?;
        let (public_key, secret) = crate::crypto::generate(&crate::profile::Algorithm::MlKem1024)?;
        let base = capture.bind(&context(
            &capture.view.config.cluster_id,
            &capture.view.manifest,
            capture.peer,
            self.identity.node_id(),
            &nonce,
        )?)?;
        let context = message(&base, &("keyloom:peer-audit-kem:v1", &public_key, *cipher))?;
        let proof = capture.sign(&self.identity, Purpose::AuditIntentChallenge, 0, &context)?;
        Ok((
            Challenge {
                nonce,
                public_key,
                cipher: *cipher,
                proof,
            },
            secret,
            context,
        ))
    }
    pub fn handle(
        &self,
        peer: u64,
        capture: &Capture,
        context: &[u8],
        raw: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        capture.revalidate()?;
        if capture.peer != peer {
            return Err("peer audit capture identity mismatch");
        }
        let request: Request = self.observe(
            serde_json::from_slice(raw).map_err(|_| "invalid peer audit request"),
            crate::denial_audit::Kind::PeerProtocol,
        )?;
        if request.proof.node_id != peer {
            self.record_peer(crate::denial_audit::Kind::PeerIdentity);
            return Err("peer audit identity mismatch");
        }
        self.observe(
            capture.verify(
                Purpose::AuditIntent,
                0,
                &message(context, &request.event)?,
                &request.proof,
            ),
            crate::denial_audit::Kind::PeerIdentity,
        )?;
        let mut event = self.observe(
            crate::audit::redact(&request.event),
            crate::denial_audit::Kind::PeerProtocol,
        )?;
        // The transport-authenticated source replaces caller-supplied provenance.
        event
            .as_object_mut()
            .ok_or("invalid peer audit event")?
            .insert("origin_node".into(), peer.into());
        let reference = self.commit(capture, &event, deadline).ok();
        let binding = (crate::identity::fingerprint(raw), &reference);
        let proof = capture.sign(
            &self.identity,
            Purpose::AuditIntentResponse,
            0,
            &message(context, &binding)?,
        )?;
        #[cfg(test)]
        if reference.is_some()
            && self
                .lose_confirmation
                .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            // Commit happened, but the source sees a closed connection. This
            // failure point is unavailable in any production build.
            return Err("test peer audit confirmation lost");
        }
        serde_json::to_vec(&Response { reference, proof })
            .map_err(|_| "peer audit response unavailable")
    }
    fn commit(
        &self,
        capture: &Capture,
        event: &serde_json::Value,
        deadline: Instant,
    ) -> Result<(u64, String)> {
        let (weak, cipher) = self
            .database
            .get()
            .ok_or("peer audit database unavailable")?;
        let db = weak.upgrade().ok_or("peer audit database closed")?;
        let mut db = loop {
            if Instant::now() >= deadline {
                return Err("peer audit planning expired");
            }
            match db.try_lock() {
                Ok(db) => break db,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err("peer audit database unavailable")
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(5))
                }
            }
        };
        if !self
            .status
            .lock()
            .map_err(|_| "cluster unavailable")?
            .is_leader
        {
            return Err("peer audit requires leader");
        }
        #[cfg(test)]
        if let Some((started, release)) = self.planning_pause.lock().unwrap().take() {
            started.send(()).map_err(|_| "test audit observer closed")?;
            release
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| "test audit pause expired")?;
        }
        db.begin_read()?;
        let outcome = (|| {
            capture.require_application(&db)?;
            let tx = db
                .transaction()
                .map_err(|_| "peer audit transaction unavailable")?;
            // Planning retains a verified snapshot. Revalidate after capturing
            // it; a later membership commit also changes its version/head, so
            // consensus refuses the stale model instead of appending its audit.
            capture.require_application(&tx)?;
            let sequence = tx
                .append_encrypted_audit(self.identity.audit_recipient(), *cipher, event)
                .map_err(|_| "peer audit encryption unavailable")?;
            let encoded: String = tx
                .query_row(
                    "SELECT event FROM audit WHERE sequence=?1",
                    [sequence as i64],
                    |r| r.get(0),
                )
                .map_err(|_| "peer audit reference unavailable")?;
            if Instant::now() >= deadline {
                return Err("peer audit planning expired");
            }
            capture.revalidate()?;
            tx.commit().map_err(|_| "peer audit commit unconfirmed")?;
            Ok((sequence, crate::identity::fingerprint(encoded.as_bytes())))
        })();
        db.end_read();
        outcome
    }
    pub fn forward(self: &Arc<Self>, event: &serde_json::Value) -> Result<()> {
        let permit = self
            .outgoing
            .clone()
            .try_acquire_owned()
            .map_err(|_| "peer audit admission unavailable")?;
        let event = crate::audit::redact(event)?;
        if serde_json::to_vec(&event)
            .map_err(|_| "invalid peer audit event")?
            .len()
            > 16384
        {
            return Err("peer audit event too large");
        }
        let this = self.clone();
        // Synchronous callers may themselves run inside a Tokio runtime. Isolate
        // the bounded RPC runtime; never nest block_on or block Raft workers.
        std::thread::Builder::new()
            .name("keyloom-peer-audit".into())
            .spawn(move || {
                let _permit = permit;
                let client = this.client.get().ok_or("peer audit unavailable")?;
                let leader = this
                    .status
                    .lock()
                    .map_err(|_| "cluster unavailable")?
                    .leader_id
                    .ok_or("peer audit leader unavailable")?;
                let capture = client.authority.capture(leader)?;
                if leader == capture.view.config.node_id {
                    return Err("peer audit leader unavailable");
                }
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| "peer audit runtime unavailable")?;
                runtime.block_on(async {
                    tokio::time::timeout(
                        Duration::from_secs(9),
                        capture.run(transport::audit_call(
                            &client.tls,
                            &this.identity,
                            &event,
                            &this.denials,
                            &capture,
                        )),
                    )
                    .await
                    .map_err(|_| {
                        this.record_peer(crate::denial_audit::Kind::PeerTimeout);
                        "peer audit outcome unknown"
                    })?
                })
            })
            .map_err(|_| "peer audit worker unavailable")?
            .join()
            .map_err(|_| "peer audit worker failed")?
    }
}
pub(super) fn context(
    cluster: &str,
    manifest: &str,
    source: u64,
    target: u64,
    nonce: &[u8],
) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        "keyloom:peer-audit:v1",
        cluster,
        manifest,
        source,
        target,
        nonce,
    ))
    .map_err(|_| "invalid peer audit context")
}
pub(super) fn request_with_trust(
    identity: &Identity,
    trust: &crate::integrity::Trust,
    context: &[u8],
    event: &serde_json::Value,
) -> Result<Vec<u8>> {
    let proof =
        identity.sign_current_with(trust, Purpose::AuditIntent, 0, &message(context, event)?)?;
    serde_json::to_vec(&Request {
        event: event.clone(),
        proof,
    })
    .map_err(|_| "invalid peer audit request")
}
pub(super) fn verify_response_with_trust(
    trust: &crate::integrity::Trust,
    peer: u64,
    context: &[u8],
    request: &[u8],
    raw: &[u8],
) -> Result<()> {
    let response: Response =
        serde_json::from_slice(raw).map_err(|_| "invalid peer audit response")?;
    if response.proof.node_id != peer {
        return Err("peer audit response identity mismatch");
    }
    trust.verify_current(
        Purpose::AuditIntentResponse,
        0,
        &message(
            context,
            &(crate::identity::fingerprint(request), &response.reference),
        )?,
        &response.proof,
    )?;
    match response.reference {
        Some((sequence, hash))
            if sequence > 0 && hash.len() == 96 && hash.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Ok(())
        }
        _ => Err("peer audit commit unconfirmed"),
    }
}

#[cfg(test)]
fn request(identity: &Identity, context: &[u8], event: &serde_json::Value) -> Result<Vec<u8>> {
    request_with_trust(identity, identity.verifier(), context, event)
}
#[cfg(test)]
fn verify_response(
    identity: &Identity,
    peer: u64,
    context: &[u8],
    request: &[u8],
    raw: &[u8],
) -> Result<()> {
    verify_response_with_trust(identity.verifier(), peer, context, request, raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ephemeral_channel_authenticates_keys_and_protects_intents_with_both_ciphers() {
        let identities = Identity::test_cluster("audit-rpc-kem", &[1, 2]);
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (public, secret) =
                crate::crypto::generate(&crate::profile::Algorithm::MlKem1024).unwrap();
            let nonce = crate::crypto::random::<32>().unwrap();
            let base = context("audit-rpc-kem", "manifest", 1, 2, &nonce).unwrap();
            let binding = message(&base, &("keyloom:peer-audit-kem:v1", &public, cipher)).unwrap();
            let proof = identities[1]
                .sign(Purpose::AuditIntentChallenge, 0, &binding)
                .unwrap();
            let mut challenge = Challenge {
                nonce,
                public_key: public,
                cipher,
                proof,
            };
            let binding = challenge.verify(&identities[0], 2, &base).unwrap();
            assert!(challenge.verify(&identities[0], 1, &base).is_err());
            let raw = request(
                &identities[0],
                &binding,
                &serde_json::json!({"operation":"unseal","caller":"PEER_WIRE_PRIVATE_ACTOR"}),
            )
            .unwrap();
            let protected = protect(&challenge.public_key, cipher, &binding, &raw).unwrap();
            assert!(!protected
                .windows(b"PEER_WIRE_PRIVATE_ACTOR".len())
                .any(|w| w == b"PEER_WIRE_PRIVATE_ACTOR"));
            assert_eq!(
                unprotect(&secret, cipher, &binding, &protected)
                    .unwrap()
                    .as_slice(),
                raw.as_slice()
            );
            assert!(unprotect(&secret, cipher, b"different-context", &protected).is_err());
            let mut modified: ProtectedIntent = serde_json::from_slice(&protected).unwrap();
            modified.nonce[0] ^= 1;
            assert!(unprotect(
                &secret,
                cipher,
                &binding,
                &serde_json::to_vec(&modified).unwrap()
            )
            .is_err());
            challenge.cipher = if cipher == StorageCipher::Aes256Gcm {
                StorageCipher::ChaCha20Poly1305
            } else {
                StorageCipher::Aes256Gcm
            };
            assert!(challenge.verify(&identities[0], 2, &base).is_err());
            challenge.cipher = cipher;
            challenge.public_key = crate::crypto::generate(&crate::profile::Algorithm::MlKem1024)
                .unwrap()
                .0;
            assert!(challenge.verify(&identities[0], 2, &base).is_err());
        }
    }
    #[test]
    fn intents_bind_challenge_membership_payload_and_source() {
        let identities = Identity::test_cluster("audit-rpc-test", &[1, 2, 3]);
        let source = &identities[0];
        let (_owner, authority) = super::super::peer_authority::test_handle(&identities[1]);
        let capture = authority.capture(1).unwrap();
        let other_capture = authority.capture(3).unwrap();
        let endpoint = Endpoint::new(
            identities[1].clone(),
            Arc::new(Mutex::new(Status::default())),
            Arc::new(Default::default()),
        );
        let original = context("audit-rpc-test", "manifest", 1, 2, &[7; 32]).unwrap();
        let event = serde_json::json!({"operation":"unseal","caller":"operator"});
        let raw = request(source, &original, &event).unwrap();
        // Valid intent, but no attached database: a signed negative result.
        let response = endpoint
            .handle(
                1,
                &capture,
                &original,
                &raw,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
        assert!(verify_response(source, 2, &original, &raw, &response).is_err());
        for changed in [
            context("audit-rpc-test", "manifest", 1, 2, &[8; 32]).unwrap(),
            context("other-scope", "manifest", 1, 2, &[7; 32]).unwrap(),
            context("audit-rpc-test", "other-manifest", 1, 2, &[7; 32]).unwrap(),
            context("audit-rpc-test", "manifest", 1, 3, &[7; 32]).unwrap(),
        ] {
            assert!(endpoint
                .handle(
                    1,
                    &capture,
                    &changed,
                    &raw,
                    Instant::now() + Duration::from_secs(1)
                )
                .is_err());
        }
        assert!(endpoint
            .handle(
                3,
                &other_capture,
                &original,
                &raw,
                Instant::now() + Duration::from_secs(1)
            )
            .is_err());
        let mut changed: Request = serde_json::from_slice(&raw).unwrap();
        changed.event["caller"] = "different-operator".into();
        assert!(endpoint
            .handle(
                1,
                &capture,
                &original,
                &serde_json::to_vec(&changed).unwrap(),
                Instant::now() + Duration::from_secs(1)
            )
            .is_err());
    }
    #[test]
    fn confirmations_bind_exact_intent_challenge_leader_and_reference() {
        let identities = Identity::test_cluster("audit-rpc-response", &[1, 2, 3]);
        let context = context("audit-rpc-response", "manifest", 1, 2, &[4; 32]).unwrap();
        let raw = request(
            &identities[0],
            &context,
            &serde_json::json!({"operation":"unseal"}),
        )
        .unwrap();
        let reference = Some((5, "a".repeat(96)));
        let binding = (crate::identity::fingerprint(&raw), &reference);
        let proof = identities[1]
            .sign(
                Purpose::AuditIntentResponse,
                0,
                &message(&context, &binding).unwrap(),
            )
            .unwrap();
        let response = serde_json::to_vec(&Response { reference, proof }).unwrap();
        assert!(verify_response(&identities[0], 2, &context, &raw, &response).is_ok());
        assert!(verify_response(&identities[0], 3, &context, &raw, &response).is_err());
        assert!(verify_response(&identities[0], 2, b"changed challenge", &raw, &response).is_err());
        assert!(
            verify_response(&identities[0], 2, &context, b"changed intent", &response).is_err()
        );
        let mut altered: Response = serde_json::from_slice(&response).unwrap();
        altered.reference.as_mut().unwrap().0 += 1;
        assert!(verify_response(
            &identities[0],
            2,
            &context,
            &raw,
            &serde_json::to_vec(&altered).unwrap()
        )
        .is_err());
    }
}
