//! Dedicated single-use storage-key preparation exchange; never unseals a node.
use super::{
    peer_authority::{Capture, Handle},
    transport, Result,
};
use crate::{
    envelope::StorageCipher,
    integrity::{Identity, Proof, Purpose},
    key_lifecycle::Intent,
    store::standby::{Admission, Custody},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;
pub(super) mod control;

pub(super) const MAX_CONTROL: usize = 32768;
const EXCHANGE_SECONDS: u64 = 5;
const DOMAIN: &str = "keyloom:peer-storage-preparation:v2";
const KDF_DOMAIN: &[u8] = b"keyloom:peer-storage-preparation-kem:v2";
#[cfg(test)]
type DecodePause = (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);

fn message(domain: &str, value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(&(DOMAIN, domain, value)).map_err(|_| "invalid storage preparation frame")
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    intent: Intent,
    proof: Proof,
}
fn intent_binding(intent: &Intent, target: u64) -> Result<Vec<u8>> {
    message("intent", &(intent, target))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Challenge {
    nonce: [u8; 32],
    public_key: Vec<u8>,
    cipher: StorageCipher,
    admission: Admission,
    expires_at: u64,
    proof: Proof,
}
impl Challenge {
    fn binding(&self, begin: &[u8]) -> Result<Vec<u8>> {
        message(
            "challenge",
            &(
                crate::identity::fingerprint(begin),
                self.nonce,
                &self.public_key,
                self.cipher,
                self.admission,
                self.expires_at,
            ),
        )
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    kem_ciphertext: String,
    nonce: [u8; 12],
    ciphertext: String,
    proof: Proof,
}
impl Request {
    fn binding(&self, context: &[u8]) -> Result<Vec<u8>> {
        message(
            "request",
            &(
                context,
                &self.kem_ciphertext,
                self.nonce,
                crate::identity::fingerprint(self.ciphertext.as_bytes()),
            ),
        )
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Phase {
    Prepared,
    Declined,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Observation {
    pub(crate) intent_sha384: String,
    pub(crate) target_node: u64,
    pub(crate) phase: Phase,
    pub(crate) expires_at: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    observation: Observation,
    proof: Proof,
}
fn response_binding(context: &[u8], request: &[u8], observation: &Observation) -> Result<Vec<u8>> {
    message(
        "acknowledgement",
        &(context, crate::identity::fingerprint(request), observation),
    )
}
fn key(shared: &[u8], context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<sha2::Sha384>::new(Some(KDF_DOMAIN), shared)
        .expand(context, key.as_mut())
        .map_err(|_| "storage preparation key unavailable")?;
    Ok(key)
}
pub(super) struct Exchange {
    authority: Capture,
    intent: Intent,
    peer: u64,
    admission: Admission,
    context: Vec<u8>,
    secret: crate::store::standby::KeyLease,
    deadline: Instant,
}
#[cfg(test)]
impl Exchange {
    pub(super) fn test_secret_present(&self) -> bool {
        self.secret.test_present()
    }
}
pub(super) struct Endpoint {
    client: OnceLock<Client>,
    outgoing: Arc<Semaphore>,
    stopped: std::sync::atomic::AtomicBool,
    identity: Arc<Identity>,
    custody: OnceLock<Arc<Custody>>,
    incoming: Arc<Semaphore>,
    denials: Arc<crate::denial_audit::Collector>,
    #[cfg(test)]
    pause_decode: std::sync::Mutex<Option<DecodePause>>,
    #[cfg(test)]
    pause_prepared: std::sync::Mutex<Option<DecodePause>>,
}
struct Client {
    authority: Handle,

    tls: transport::Tls,
}
impl Endpoint {
    pub(in crate::cluster) fn learner_readiness_epoch(&self) -> Result<u64> {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err("readiness service callbacks closed");
        }
        self.custody
            .get()
            .ok_or("readiness service custody is not attached")?
            .learner_readiness_epoch()
    }
    pub(in crate::cluster) fn observe_authority(
        &self,
    ) -> Result<super::peer_authority::Observation> {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err("storage preparation stopped");
        }
        self.client
            .get()
            .ok_or("storage peer authority unavailable")?
            .authority
            .observe()
    }
    pub(in crate::cluster) fn capture_authority(&self, peer: u64) -> Result<Capture> {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err("storage preparation stopped");
        }
        self.client
            .get()
            .ok_or("storage peer authority unavailable")?
            .authority
            .capture(peer)
    }
    pub(in crate::cluster) fn observe_targets(
        self: &Arc<Self>,
        intent: &Intent,
        action: crate::key_lifecycle::PreparationAction,
        revalidate: &(impl Fn() -> bool + Sync),
    ) -> Result<Vec<crate::key_lifecycle::TargetObservation>> {
        intent.validate()?;
        let permit = self
            .outgoing
            .clone()
            .try_acquire_owned()
            .map_err(|_| "storage control source overloaded")?;
        let client = self
            .client
            .get()
            .ok_or("storage control source unavailable")?;
        let source = self.capture_authority(self.identity.node_id())?;
        source.require_control_intent(intent)?;
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) || !revalidate() {
            return Err("storage control source authority mismatch");
        }
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _permit = permit;
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| "storage control runtime unavailable")?;
                    runtime.block_on(async {
                        let deadline = Instant::now() + Duration::from_secs(15);
                        let mut outcomes = Vec::new();
                        for target in &intent.target_nodes {
                            source.require_control_intent(intent)?;
                            let capture = match self.capture_authority(*target) {
                                Ok(capture) => capture,
                                Err(_) => {
                                    source.revalidate()?;
                                    outcomes.push(crate::key_lifecycle::TargetObservation {
                                        target_node: *target,
                                        observation: None,
                                    });
                                    continue;
                                }
                            };
                            source.revalidate()?;
                            if self.stopped.load(std::sync::atomic::Ordering::Acquire)
                                || !revalidate()
                            {
                                return Err("storage control authorization changed");
                            }
                            let remaining = deadline
                                .saturating_duration_since(Instant::now())
                                .min(Duration::from_secs(7));
                            let observation = if remaining.is_zero() {
                                None
                            } else if *target == self.identity.node_id() {
                                let request =
                                    control::request(&self.identity, &capture, intent, action)?;
                                self.control_captured(&capture, &request).ok().and_then(
                                    |response| {
                                        control::verify_response(
                                            &capture, *target, &request, &response,
                                        )
                                        .ok()
                                    },
                                )
                            } else {
                                tokio::time::timeout(
                                    remaining,
                                    transport::key_control_call(
                                        &client.tls,
                                        &self.identity,
                                        intent,
                                        action,
                                        &capture,
                                    ),
                                )
                                .await
                                .ok()
                                .and_then(|result| result.ok())
                            };
                            source.revalidate()?;
                            if !revalidate() {
                                return Err("storage control authorization changed");
                            }
                            outcomes.push(crate::key_lifecycle::TargetObservation {
                                target_node: *target,
                                observation,
                            });
                        }
                        Ok(outcomes)
                    })
                })
                .join()
                .map_err(|_| "storage control source worker failed")?
        })
    }
    pub fn is_open(&self) -> bool {
        !self.stopped.load(std::sync::atomic::Ordering::Acquire)
            && self.custody.get().is_some_and(|c| c.is_open())
    }
    #[cfg(test)]
    pub(super) fn test_pause_decode(
        &self,
        started: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self.pause_decode.lock().unwrap() = Some((started, release));
    }
    #[cfg(test)]
    pub(super) fn test_pending(&self) -> Option<(String, u64)> {
        self.custody.get().and_then(|c| c.test_pending())
    }
    #[cfg(test)]
    pub(super) fn test_pause_prepared(
        &self,
        started: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self.pause_prepared.lock().unwrap() = Some((started, release));
    }
    #[cfg(test)]
    pub(super) fn test_cleanup(&self) {
        if let Some(custody) = self.custody.get() {
            custody.cleanup();
        }
    }
    pub fn new(identity: Arc<Identity>, denials: Arc<crate::denial_audit::Collector>) -> Self {
        Self {
            client: OnceLock::new(),
            outgoing: Arc::new(Semaphore::new(1)),
            stopped: std::sync::atomic::AtomicBool::new(false),
            identity,
            custody: OnceLock::new(),
            incoming: Arc::new(Semaphore::new(4)),
            denials,
            #[cfg(test)]
            pause_decode: std::sync::Mutex::new(None),
            #[cfg(test)]
            pause_prepared: std::sync::Mutex::new(None),
        }
    }
    pub fn attach(&self, custody: Arc<Custody>) -> Result<()> {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err("storage preparation stopped");
        }
        if !custody.matches_identity(&self.identity) {
            return Err("storage preparation identity mismatch");
        }
        self.custody
            .set(custody.clone())
            .map_err(|_| "storage preparation custody already attached")?;
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            custody.invalidate();
            return Err("storage preparation stopped");
        }
        Ok(())
    }
    pub fn invalidate(&self) {
        if !self.stopped.swap(true, std::sync::atomic::Ordering::AcqRel) {
            if let Some(custody) = self.custody.get() {
                custody.invalidate();
            }
        }
    }
    pub fn configure(self: &Arc<Self>, authority: Handle, tls: transport::Tls) -> Result<()> {
        self.client
            .set(Client { authority, tls })
            .map_err(|_| "storage peer client already configured")?;
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(100));
            loop {
                interval.tick().await;
                let Some(endpoint) = weak.upgrade() else {
                    break;
                };
                if let Some(custody) = endpoint.custody.get() {
                    custody.cleanup();
                }
            }
        });
        Ok(())
    }
    pub fn distribute(
        self: &Arc<Self>,
        transfer: &crate::store::AuthorizedTransfer,
        revalidate: &(impl Fn() -> bool + Sync),
    ) -> Result<Vec<Observation>> {
        let permit = self
            .outgoing
            .clone()
            .try_acquire_owned()
            .map_err(|_| "storage distribution overloaded")?;
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) || !revalidate() {
            return Err("storage distribution unavailable");
        }
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _permit = permit;
                    let client = self.client.get().ok_or("storage peer client unavailable")?;
                    let intent = transfer.intent();
                    let source = self.capture_authority(self.identity.node_id())?;
                    source.require_intent(intent)?;
                    if intent.initiating_node != self.identity.node_id() {
                        return Err("storage distribution identity mismatch");
                    }
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| "storage peer runtime unavailable")?;
                    runtime.block_on(async {
                        let deadline = Instant::now() + Duration::from_secs(15);
                        let outcome = async {
                            let mut observations = Vec::new();
                            for target in &intent.target_nodes {
                                if !revalidate()
                                    || self.stopped.load(std::sync::atomic::Ordering::Acquire)
                                {
                                    return Err("storage distribution authorization changed");
                                }
                                source.require_intent(intent)?;
                                let capture = self.capture_authority(*target)?;
                                source.revalidate()?;
                                if *target == self.identity.node_id() {
                                    return Err("storage distribution target unavailable");
                                }
                                let remaining = deadline
                                    .saturating_duration_since(Instant::now())
                                    .min(Duration::from_secs(9));
                                if remaining.is_zero() {
                                    return Err("storage distribution deadline reached");
                                }
                                let observed = tokio::time::timeout(
                                    remaining,
                                    transport::key_preparation_call(
                                        &client.tls,
                                        &self.identity,
                                        intent,
                                        transfer.payload(),
                                        &capture,
                                    ),
                                )
                                .await
                                .map_err(|_| "storage preparation outcome unknown")??;
                                source.revalidate()?;
                                if observed.phase != Phase::Prepared || !revalidate() {
                                    return Err("required storage preparation declined or expired");
                                }
                                observations.push(observed);
                                #[cfg(test)]
                                {
                                    let pause = self.pause_prepared.lock().unwrap().take();
                                    if let Some((started, release)) = pause {
                                        started
                                            .send(())
                                            .map_err(|_| "test preparation observer closed")?;
                                        release
                                            .recv_timeout(Duration::from_secs(20))
                                            .map_err(|_| "test preparation pause expired")?;
                                    }
                                }
                            }
                            Ok(observations)
                        }
                        .await;
                        // A failed preparation is not a rollback assertion. Best-effort
                        // retirement shares the original overall time budget; failures
                        // leave exact candidates bounded by their original leases.
                        if outcome.is_err() {
                            for target in &intent.target_nodes {
                                if !revalidate()
                                    || self.stopped.load(std::sync::atomic::Ordering::Acquire)
                                {
                                    break;
                                }
                                let remaining = deadline.saturating_duration_since(Instant::now());
                                if remaining.is_zero() {
                                    break;
                                }
                                if source.require_intent(intent).is_err() {
                                    break;
                                }
                                let Ok(capture) = self.capture_authority(*target) else {
                                    continue;
                                };
                                let _observation = tokio::time::timeout(
                                    remaining.min(Duration::from_secs(7)),
                                    transport::key_control_call(
                                        &client.tls,
                                        &self.identity,
                                        intent,
                                        crate::key_lifecycle::PreparationAction::Cancel,
                                        &capture,
                                    ),
                                )
                                .await;
                            }
                        }
                        outcome
                    })
                })
                .join()
                .map_err(|_| "storage peer worker failed")?
        })
    }
    pub fn admit(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err("storage preparation stopped");
        }
        self.incoming
            .clone()
            .try_acquire_owned()
            .map_err(|_| "storage preparation overloaded")
    }
    fn deny(&self, kind: crate::denial_audit::Kind) {
        self.denials.record(crate::denial_audit::Plane::Peer, kind);
    }
    #[cfg(test)]
    pub fn challenge(&self, peer: u64, raw: &[u8]) -> Result<(Vec<u8>, Exchange)> {
        let capture = self.capture_authority(peer)?;
        self.challenge_captured(&capture, raw)
    }
    pub fn challenge_captured(
        &self,
        authority: &Capture,
        raw: &[u8],
    ) -> Result<(Vec<u8>, Exchange)> {
        let peer = authority.peer;
        authority.revalidate()?;
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err("storage preparation stopped");
        }
        if raw.len() > MAX_CONTROL {
            return Err("storage preparation frame too large");
        }
        let begin: Begin =
            serde_json::from_slice(raw).map_err(|_| "invalid storage preparation intent")?;
        if begin.proof.node_id != peer || begin.intent.initiating_node != peer {
            self.deny(crate::denial_audit::Kind::PeerIdentity);
            return Err("storage preparation source mismatch");
        }
        authority.require_intent(&begin.intent)?;
        let binding = authority.bind(&intent_binding(&begin.intent, self.identity.node_id())?)?;
        authority
            .verify(
                Purpose::KeyPreparationIntent,
                begin.intent.current_generation,
                &binding,
                &begin.proof,
            )
            .inspect_err(|_| self.deny(crate::denial_audit::Kind::PeerIdentity))?;
        let custody = self
            .custody
            .get()
            .ok_or("storage preparation custody unavailable")?;
        let admission = custody.capture(
            authority,
            &begin.intent,
            peer,
            Instant::now() + Duration::from_secs(EXCHANGE_SECONDS),
        )?;
        let now = crate::identity::now();
        let remaining = begin
            .intent
            .expires_at
            .saturating_sub(now)
            .min(EXCHANGE_SECONDS);
        if remaining == 0 {
            return Err("storage preparation expired");
        }
        let deadline = Instant::now() + Duration::from_secs(remaining);
        let (public_key, secret) = crate::crypto::generate(&crate::profile::Algorithm::MlKem1024)?;
        let mut challenge = Challenge {
            nonce: crate::crypto::random::<32>()?,
            public_key,
            cipher: begin.intent.cipher,
            admission,
            expires_at: now + remaining,
            proof: begin.proof.clone(),
        };
        let context = authority.bind(&challenge.binding(raw)?)?;
        challenge.proof = authority.sign(
            &self.identity,
            Purpose::KeyPreparationChallenge,
            begin.intent.current_generation,
            &context,
        )?;
        if Instant::now() >= deadline {
            return Err("storage preparation expired");
        }
        let secret = custody.register_challenge(
            authority,
            &begin.intent,
            admission,
            challenge.nonce,
            secret,
            deadline,
        )?;
        let encoded = serde_json::to_vec(&challenge)
            .map_err(|_| "storage preparation challenge unavailable")?;
        Ok((
            encoded,
            Exchange {
                authority: authority.clone(),
                intent: begin.intent,
                peer,
                admission,
                context,
                secret,
                deadline,
            },
        ))
    }
    /// Consuming Exchange makes even a failed attempt single-use. No cleartext
    /// storage key enters JSON, diagnostics, SQLite, Raft or a snapshot.
    pub fn finish(&self, exchange: Exchange, raw: &[u8]) -> Result<Vec<u8>> {
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err("storage preparation stopped");
        }
        if raw.len() > MAX_CONTROL || Instant::now() >= exchange.deadline {
            return Err("storage preparation frame expired or oversized");
        }
        let request: Request =
            serde_json::from_slice(raw).map_err(|_| "invalid storage preparation request")?;
        if request.proof.node_id != exchange.peer
            || request.kem_ciphertext.len() > 2200
            || request.ciphertext.len() > 512
        {
            return Err("invalid storage preparation request bounds");
        }
        exchange
            .authority
            .verify(
                Purpose::KeyPreparationRequest,
                exchange.intent.current_generation,
                &request.binding(&exchange.context)?,
                &request.proof,
            )
            .inspect_err(|_| self.deny(crate::denial_audit::Kind::PeerIdentity))?;
        let custody = self
            .custody
            .get()
            .ok_or("storage preparation custody unavailable")?;
        let outcome = custody.stage(
            &exchange.authority,
            &exchange.intent,
            exchange.peer,
            exchange.admission,
            || {
                let secret = exchange.secret.take()?;
                #[cfg(test)]
                {
                    let pause = self.pause_decode.lock().unwrap().take();
                    if let Some((started, release)) = pause {
                        started
                            .send(())
                            .map_err(|_| "test decode observer closed")?;
                        release
                            .recv_timeout(Duration::from_secs(5))
                            .map_err(|_| "test decode pause expired")?;
                    }
                }
                let kem = B64
                    .decode(&request.kem_ciphertext)
                    .map_err(|_| "invalid storage preparation encapsulation")?;
                let shared = crate::crypto::decapsulate(&secret, &kem)?;
                let key = key(&shared, &exchange.context)?;
                let ciphertext = B64
                    .decode(&request.ciphertext)
                    .map_err(|_| "invalid storage preparation ciphertext")?;
                let plaintext = crate::envelope::open_with_cipher(
                    exchange.intent.cipher,
                    &key,
                    &request.nonce,
                    &ciphertext,
                    &exchange.context,
                )?;
                crate::hierarchy::ResidentKeys::from_transfer_bytes(&plaintext)
            },
            exchange.deadline,
        );
        let observation = Observation {
            intent_sha384: exchange.intent.digest()?,
            target_node: self.identity.node_id(),
            phase: if outcome.is_ok() {
                Phase::Prepared
            } else {
                Phase::Declined
            },
            expires_at: outcome.ok(),
        };
        let proof = exchange.authority.sign(
            &self.identity,
            Purpose::KeyPreparationAcknowledgement,
            exchange.intent.current_generation,
            &response_binding(&exchange.context, raw, &observation)?,
        )?;
        serde_json::to_vec(&Response { observation, proof })
            .map_err(|_| "storage preparation response unavailable")
    }
}

// Private wire helpers. Production sending requires an AuthorizedTransfer made
// by the store after it verifies the current unseal quorum and live proposal.
pub(super) fn begin(identity: &Identity, capture: &Capture, intent: &Intent) -> Result<Vec<u8>> {
    intent.validate()?;
    let target = capture.peer;
    let proof = capture.sign(
        identity,
        Purpose::KeyPreparationIntent,
        intent.current_generation,
        &capture.bind(&intent_binding(intent, target)?)?,
    )?;
    serde_json::to_vec(&Begin {
        intent: intent.clone(),
        proof,
    })
    .map_err(|_| "storage preparation intent unavailable")
}
pub(super) fn request(
    identity: &Identity,
    capture: &Capture,
    intent: &Intent,
    begin: &[u8],
    raw_challenge: &[u8],
    payload: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let target = capture.peer;
    capture.revalidate()?;
    if raw_challenge.len() > MAX_CONTROL || payload.len() != crate::hierarchy::TRANSFER_BYTES {
        return Err("invalid storage preparation client bounds");
    }
    let challenge: Challenge = serde_json::from_slice(raw_challenge)
        .map_err(|_| "invalid storage preparation challenge")?;
    if challenge.proof.node_id != target
        || challenge.cipher != intent.cipher
        || challenge.expires_at <= crate::identity::now()
        || challenge.expires_at > intent.expires_at
        || challenge.expires_at > crate::identity::now().saturating_add(EXCHANGE_SECONDS + 2)
    {
        return Err("storage preparation challenge mismatch");
    }
    crate::crypto::validate_kem_public(&challenge.public_key)?;
    let context = capture.bind(&challenge.binding(begin)?)?;
    capture.verify(
        Purpose::KeyPreparationChallenge,
        intent.current_generation,
        &context,
        &challenge.proof,
    )?;
    let (kem, shared) = crate::crypto::encapsulate(&challenge.public_key)?;
    let key = key(&shared, &context)?;
    let (nonce, ciphertext) =
        crate::envelope::seal_with_cipher(intent.cipher, &key, payload, &context)?;
    let mut request = Request {
        kem_ciphertext: B64.encode(kem),
        nonce,
        ciphertext: B64.encode(ciphertext),
        proof: challenge.proof,
    };
    request.proof = capture.sign(
        identity,
        Purpose::KeyPreparationRequest,
        intent.current_generation,
        &request.binding(&context)?,
    )?;
    let encoded =
        serde_json::to_vec(&request).map_err(|_| "storage preparation request unavailable")?;
    Ok((encoded, context))
}
pub(super) fn verify_response(
    capture: &Capture,
    target: u64,
    intent: &Intent,
    context: &[u8],
    request: &[u8],
    raw: &[u8],
) -> Result<Observation> {
    if raw.len() > MAX_CONTROL {
        return Err("storage preparation response too large");
    }
    capture.require_bound(context)?;
    let response: Response =
        serde_json::from_slice(raw).map_err(|_| "invalid storage preparation response")?;
    if response.proof.node_id != target
        || response.observation.target_node != target
        || response.observation.intent_sha384 != intent.digest()?
    {
        return Err("storage preparation acknowledgement mismatch");
    }
    capture.verify(
        Purpose::KeyPreparationAcknowledgement,
        intent.current_generation,
        &response_binding(context, request, &response.observation)?,
        &response.proof,
    )?;
    match (response.observation.phase, response.observation.expires_at) {
        (Phase::Prepared, Some(expiry))
            if expiry > crate::identity::now()
                && expiry <= intent.expires_at
                && expiry
                    <= crate::identity::now()
                        .saturating_add(crate::store::standby::MAX_PENDING_SECONDS + 2) => {}
        (Phase::Declined, None) => {}
        _ => return Err("invalid storage preparation acknowledgement expiry"),
    }
    Ok(response.observation)
}
