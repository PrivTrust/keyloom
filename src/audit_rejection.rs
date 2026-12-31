//! Signed, request-bound audit declines. A decline never authorizes cursor advance.
use crate::{
    audit_delivery::{DeliveryRequest, Reference, MAX_ACK_BYTES},
    identity::fingerprint,
    integrity::{Identity, Proof, Purpose, Trust},
};
use serde::{Deserialize, Serialize};
type Result<T> = std::result::Result<T, &'static str>;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    Capacity,
    MaintenanceRequired,
    HistoryPruned,
    InitialFloor,
    SequenceGap,
    ReceiverBehind,
    StreamNotAdmitted,
    ConflictingEvent,
}
impl Reason {
    pub(crate) fn from_error(error: &str) -> Option<Self> {
        Some(match error {
            "audit archive capacity reached"=>Self::Capacity,
            "audit pruning budget exhausted; bounded maintenance required"=>Self::MaintenanceRequired,
            "audit history pruned; explicit reconciliation required"=>Self::HistoryPruned,
            "audit sequence precedes configured first sequence; explicit reconciliation required"=>Self::InitialFloor,
            "audit stream sequence gap; explicit reconciliation required"=>Self::SequenceGap,
            "receiver behind producer checkpoint; explicit reconciliation required"=>Self::ReceiverBehind,
            "audit stream not admitted by retention policy"=>Self::StreamNotAdmitted,
            "conflicting contents for archived event identity"=>Self::ConflictingEvent,
            _=>return None,
        })
    }
    pub fn message(self) -> &'static str {
        match self {
            Self::Capacity => "audit receiver capacity reached",
            Self::MaintenanceRequired => "audit receiver bounded maintenance required",
            Self::HistoryPruned => {
                "audit receiver history pruned; explicit reconciliation required"
            }
            Self::InitialFloor => {
                "audit receiver initial floor mismatch; explicit reconciliation required"
            }
            Self::SequenceGap => "audit receiver sequence gap; explicit reconciliation required",
            Self::ReceiverBehind => {
                "audit receiver behind source checkpoint; explicit reconciliation required"
            }
            Self::StreamNotAdmitted => "audit receiver stream not admitted",
            Self::ConflictingEvent => {
                "audit receiver conflicting event; explicit reconciliation required"
            }
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rejection {
    version: u32,
    pub reason: Reason,
    receiver_scope: String,
    receiver_node: u64,
    receiver_database_id: String,
    counter: u64,
    request_sha384: String,
    nonce: String,
    reference: Reference,
    proof: Proof,
}
fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl Rejection {
    fn message(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            "keyloom:audit-rejection:v1",
            self.version,
            self.reason,
            &self.receiver_scope,
            self.receiver_node,
            &self.receiver_database_id,
            self.counter,
            &self.request_sha384,
            &self.nonce,
            &self.reference,
        ))
        .map_err(|_| "audit decline frame unavailable")
    }
    pub(crate) fn new(
        receiver: &Identity,
        request: &DeliveryRequest,
        database: &str,
        counter: u64,
        reason: Reason,
    ) -> Result<Self> {
        // Produce the final proof only after all fields are assembled. This
        // temporary proof is never serialized or returned.
        let mut reply = Self {
            version: 1,
            reason,
            receiver_scope: receiver.scope().into(),
            receiver_node: receiver.node_id(),
            receiver_database_id: database.into(),
            counter,
            request_sha384: fingerprint(&request.encode()?),
            nonce: request.nonce.clone(),
            reference: request.reference()?,
            proof: request.proof.clone(),
        };
        reply.proof = receiver.sign(Purpose::AuditRejection, counter, &reply.message()?)?;
        reply.verify(receiver.verifier(), request, Some(database))?;
        Ok(reply)
    }
    fn shape(&self) -> Result<()> {
        if self.version != 1
            || !crate::profile::identifier(&self.receiver_scope)
            || self.receiver_node == 0
            || self.receiver_node != self.proof.node_id
            || self.counter > i64::MAX as u64
            || !hex(&self.receiver_database_id, 32)
            || !hex(&self.request_sha384, 96)
            || !hex(&self.nonce, 64)
        {
            return Err("invalid audit decline metadata");
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.shape()?;
        let bytes = serde_json::to_vec(self).map_err(|_| "audit decline encoding unavailable")?;
        if bytes.len() > MAX_ACK_BYTES {
            return Err("audit decline exceeds bounds");
        }
        Ok(bytes)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ACK_BYTES {
            return Err("audit decline exceeds bounds");
        }
        let reply: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid audit decline document")?;
        reply.shape()?;
        Ok(reply)
    }
    pub fn verify(
        &self,
        receiver: &Trust,
        request: &DeliveryRequest,
        database: Option<&str>,
    ) -> Result<()> {
        self.shape()?;
        if self.receiver_scope != receiver.scope()
            || database.is_some_and(|id| id != self.receiver_database_id)
            || self.nonce != request.nonce
            || self.reference != request.reference()?
            || self.request_sha384 != fingerprint(&request.encode()?)
        {
            return Err("audit decline request or receiver binding mismatch");
        }
        receiver.verify_current(
            Purpose::AuditRejection,
            self.counter,
            &self.message()?,
            &self.proof,
        )
    }
}
pub(crate) enum Response {
    Accepted(crate::audit_delivery::Acknowledgement),
    Rejected(Rejection),
}
impl Response {
    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            Self::Accepted(reply) => reply.encode(),
            Self::Rejected(reply) => reply.encode(),
        }
    }
    pub fn accepted(&self) -> bool {
        matches!(self, Self::Accepted(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        audit::{Envelope, Stream},
        envelope::StorageCipher,
    };
    #[test]
    fn declines_are_bound_to_exact_request_receiver_and_separate_purpose() {
        let source = Identity::test_cluster("decline-source", &[1]).remove(0);
        let receiver = Identity::test_cluster_with_recipient(
            "decline-receiver",
            &[9],
            source.audit_recipient().clone(),
        )
        .remove(0);
        let envelope = Envelope::seal(
            &source,
            source.audit_recipient(),
            StorageCipher::default(),
            Stream::Replicated,
            1,
            &serde_json::json!({"operation":"fixture"}),
        )
        .unwrap();
        let request = DeliveryRequest::new(&source, envelope.clone(), 50).unwrap();
        let database = "a".repeat(32);
        let reply =
            Rejection::new(&receiver, &request, &database, 2, Reason::ReceiverBehind).unwrap();
        let bytes = reply.encode().unwrap();
        let parsed = Rejection::parse(&bytes).unwrap();
        parsed
            .verify(receiver.verifier(), &request, Some(&database))
            .unwrap();
        assert!(crate::audit_delivery::Acknowledgement::parse(&bytes).is_err());
        let renewed = DeliveryRequest::new(&source, envelope, 50).unwrap();
        assert!(parsed
            .verify(receiver.verifier(), &renewed, Some(&database))
            .is_err());
        assert!(parsed
            .verify(receiver.verifier(), &request, Some(&"b".repeat(32)))
            .is_err());
        for (field, value) in [
            ("reason", serde_json::json!("history-pruned")),
            ("counter", serde_json::json!(3)),
            ("nonce", serde_json::json!("b".repeat(64))),
            ("receiver_database_id", serde_json::json!("b".repeat(32))),
            ("receiver_node", serde_json::json!(8)),
            ("request_sha384", serde_json::json!("b".repeat(96))),
        ] {
            let mut changed = serde_json::to_value(&reply).unwrap();
            changed[field] = value;
            let encoded = serde_json::to_vec(&changed).unwrap();
            assert!(
                Rejection::parse(&encoded)
                    .and_then(|r| r.verify(receiver.verifier(), &request, Some(&database)))
                    .is_err(),
                "accepted changed {field}"
            );
        }
        let mut changed = serde_json::to_value(&reply).unwrap();
        changed["proof"]["purpose"] = serde_json::json!("audit-acknowledgement");
        assert!(Rejection::parse(&serde_json::to_vec(&changed).unwrap())
            .and_then(|r| r.verify(receiver.verifier(), &request, Some(&database)))
            .is_err());
        assert!(Rejection::parse(&vec![b' '; MAX_ACK_BYTES + 1]).is_err());
    }
}
