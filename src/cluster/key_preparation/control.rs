//! Signed bounded control observations; these messages never contain key bytes.
use super::*;
use crate::key_lifecycle::{PreparationAction, PreparationObservation, PreparationPhase};

const SECONDS: u64 = 10;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    intent: Intent,
    action: PreparationAction,
    target: u64,
    nonce: [u8; 32],
    expires_at: u64,
    proof: Proof,
}
impl Request {
    fn binding(&self) -> Result<Vec<u8>> {
        message(
            "control-request",
            &(
                &self.intent,
                self.action,
                self.target,
                self.nonce,
                self.expires_at,
            ),
        )
    }
    fn live(&self) -> bool {
        let now = crate::identity::now();
        now < self.expires_at && self.expires_at.saturating_sub(now) <= SECONDS
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    observation: PreparationObservation,
    proof: Proof,
}

fn response_binding(request: &[u8], observation: &PreparationObservation) -> Result<Vec<u8>> {
    message(
        "control-response",
        &(crate::identity::fingerprint(request), observation),
    )
}

pub(in crate::cluster) fn request(
    identity: &Identity,
    capture: &Capture,
    intent: &Intent,
    action: PreparationAction,
) -> Result<Vec<u8>> {
    intent.validate()?;
    let target = capture.peer;
    let nonce = crate::crypto::random::<32>()?;
    let expires_at = crate::identity::now()
        .checked_add(SECONDS)
        .ok_or("storage control clock invalid")?;
    let binding = message(
        "control-request",
        &(intent, action, target, nonce, expires_at),
    )?;
    let proof = capture.sign(
        identity,
        Purpose::KeyPreparationControl,
        intent.current_generation,
        &capture.bind(&binding)?,
    )?;
    serde_json::to_vec(&Request {
        intent: intent.clone(),
        action,
        target,
        nonce,
        expires_at,
        proof,
    })
    .map_err(|_| "storage control request unavailable")
}

impl Endpoint {
    #[cfg(test)]
    pub(in crate::cluster) fn control(&self, peer: u64, raw: &[u8]) -> Result<Vec<u8>> {
        let capture = self.capture_authority(peer)?;
        self.control_captured(&capture, raw)
    }
    pub(in crate::cluster) fn control_captured(
        &self,
        authority: &Capture,
        raw: &[u8],
    ) -> Result<Vec<u8>> {
        let peer = authority.peer;
        authority.revalidate()?;
        if self.stopped.load(std::sync::atomic::Ordering::Acquire) || raw.len() > MAX_CONTROL {
            return Err("storage control unavailable");
        }
        let request: Request =
            serde_json::from_slice(raw).map_err(|_| "invalid storage control request")?;
        if request.proof.node_id != peer
            || request.target != self.identity.node_id()
            || !request.live()
        {
            self.deny(crate::denial_audit::Kind::PeerIdentity);
            return Err("storage control context mismatch");
        }
        authority.require_control_intent(&request.intent)?;
        authority
            .verify(
                Purpose::KeyPreparationControl,
                request.intent.current_generation,
                &authority.bind(&request.binding()?)?,
                &request.proof,
            )
            .inspect_err(|_| self.deny(crate::denial_audit::Kind::PeerIdentity))?;
        let custody = self
            .custody
            .get()
            .ok_or("storage control custody unavailable")?;
        let observation = custody.control(
            authority,
            &request.intent,
            peer,
            request.action,
            Instant::now() + Duration::from_secs(5),
        )?;
        if !request.live() || self.stopped.load(std::sync::atomic::Ordering::Acquire) {
            return Err("storage control outcome unknown");
        }
        let proof = authority.sign(
            &self.identity,
            Purpose::KeyPreparationControlResponse,
            request.intent.current_generation,
            &authority.bind(&response_binding(raw, &observation)?)?,
        )?;
        serde_json::to_vec(&Response { observation, proof })
            .map_err(|_| "storage control response unavailable")
    }
}

pub(in crate::cluster) fn verify_response(
    capture: &Capture,
    target: u64,
    raw_request: &[u8],
    raw_response: &[u8],
) -> Result<PreparationObservation> {
    if raw_request.len() > MAX_CONTROL || raw_response.len() > MAX_CONTROL {
        return Err("storage control frame too large");
    }
    let request: Request =
        serde_json::from_slice(raw_request).map_err(|_| "invalid storage control request")?;
    let response: Response =
        serde_json::from_slice(raw_response).map_err(|_| "invalid storage control response")?;
    if !request.live()
        || request.target != target
        || response.proof.node_id != target
        || response.observation.target_node != target
        || response.observation.intent_sha384 != request.intent.digest()?
    {
        return Err("storage control response mismatch");
    }
    capture.verify(
        Purpose::KeyPreparationControlResponse,
        request.intent.current_generation,
        &capture.bind(&response_binding(raw_request, &response.observation)?)?,
        &response.proof,
    )?;
    let observation = &response.observation;
    observation.validate_structure()?;
    match (
        observation.phase,
        observation.committed,
        observation.expires_at,
    ) {
        (PreparationPhase::Prepared, false, Some(expiry))
            if expiry > crate::identity::now()
                && expiry <= request.intent.expires_at
                && expiry
                    <= crate::identity::now()
                        .saturating_add(crate::store::standby::MAX_PENDING_SECONDS + 2) => {}
        (
            PreparationPhase::Committed | PreparationPhase::Adopted | PreparationPhase::Superseded,
            true,
            None,
        )
        | (PreparationPhase::Sealed, _, None)
        | (
            PreparationPhase::Retired | PreparationPhase::Expired | PreparationPhase::Unknown,
            false,
            None,
        ) => {}
        _ => return Err("invalid storage control observation"),
    }
    Ok(response.observation)
}
