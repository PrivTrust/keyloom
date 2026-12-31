//! Authenticated delivery messages and exact, nonce-bound receiver receipts.
//! These are protocol building blocks, not a running sender, receiver or outbox.
use crate::{
    audit::{Envelope, Stream},
    crypto,
    identity::fingerprint,
    integrity::{Identity, Proof, Purpose, Trust},
};
use serde::{Deserialize, Serialize};

type Result<T> = std::result::Result<T, &'static str>;
pub const MAX_REQUEST_BYTES: usize = 98304;
pub const MAX_ACK_BYTES: usize = 16384;
/// A publisher handoff from one authenticated application read snapshot.
/// This is never supplied by a remote caller or serialized as wire authority.
pub(crate) struct Pending {
    pub(crate) cursor: Cursor,
    pub(crate) request: DeliveryRequest,
    pub(crate) event_trust: Trust,
}
pub(crate) const MAX_CURSOR_BYTES: usize = 4096;
const VERSION: u32 = 1;
const REQUEST_DOMAIN: &str = "keyloom:audit-delivery:v1";
const ACK_DOMAIN: &str = "keyloom:audit-acknowledgement:v1";
const MAX_AGE: u64 = 120;
const FUTURE_SKEW: u64 = 30;
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn canonical_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub source_scope: String,
    pub stream: Stream,
    /// Replicated order is shared across leaders. Other streams are per node.
    pub stream_node: u64,
    pub sequence: u64,
    pub event_id: String,
    pub envelope_sha384: String,
}
impl Reference {
    pub fn from_envelope(envelope: &Envelope) -> Result<Self> {
        Ok(Self {
            source_scope: envelope.header.scope.clone(),
            stream: envelope.header.stream,
            stream_node: if envelope.header.stream == Stream::Replicated {
                0
            } else {
                envelope.header.node_id
            },
            sequence: envelope.header.sequence,
            event_id: envelope.header.event_id.clone(),
            envelope_sha384: fingerprint(&envelope.encode()?),
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryRequest {
    version: u32,
    pub nonce: String,
    pub issued_at: u64,
    /// Previously durable receiver counter: a receiver reset must not erase it.
    pub minimum_receiver_counter: u64,
    pub envelope: Envelope,
    pub proof: Proof,
}
impl DeliveryRequest {
    fn message(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            REQUEST_DOMAIN,
            self.version,
            &self.nonce,
            self.issued_at,
            self.minimum_receiver_counter,
            Reference::from_envelope(&self.envelope)?,
        ))
        .map_err(|_| "audit delivery frame unavailable")
    }
    fn shape(&self) -> Result<()> {
        if self.version != VERSION
            || !canonical_hex(&self.nonce, 64)
            || self.issued_at == 0
            || self.issued_at > i64::MAX as u64
            || self.minimum_receiver_counter > i64::MAX as u64
        {
            return Err("invalid audit delivery metadata");
        }
        if serde_json::to_vec(self)
            .map_err(|_| "audit delivery encoding failed")?
            .len()
            > MAX_REQUEST_BYTES
        {
            return Err("audit delivery exceeds bounds");
        }
        self.envelope.encode()?;
        Ok(())
    }
    pub fn new(
        identity: &Identity,
        envelope: Envelope,
        minimum_receiver_counter: u64,
    ) -> Result<Self> {
        Self::at(
            identity,
            envelope,
            minimum_receiver_counter,
            crate::identity::now(),
        )
    }
    fn at(
        identity: &Identity,
        envelope: Envelope,
        minimum_receiver_counter: u64,
        issued_at: u64,
    ) -> Result<Self> {
        Self::at_with_event_trust(
            identity,
            identity.verifier(),
            envelope,
            minimum_receiver_counter,
            issued_at,
        )
    }
    /// Event origin follows the verified application snapshot. Delivery rights
    /// remain independently provisioned on the sender's machine identity.
    pub(crate) fn new_with_event_trust(
        identity: &Identity,
        event_trust: &Trust,
        envelope: Envelope,
        minimum_receiver_counter: u64,
    ) -> Result<Self> {
        Self::at_with_event_trust(
            identity,
            event_trust,
            envelope,
            minimum_receiver_counter,
            crate::identity::now(),
        )
    }
    fn at_with_event_trust(
        identity: &Identity,
        event_trust: &Trust,
        envelope: Envelope,
        minimum_receiver_counter: u64,
        issued_at: u64,
    ) -> Result<Self> {
        envelope.verify(event_trust)?;
        if envelope.header.recipient_id != identity.audit_recipient().id() {
            return Err("audit delivery recipient differs from configured recipient");
        }
        // Construct the signature frame without manufacturing a placeholder proof.
        let nonce = hex(&crypto::random::<32>()?);
        let message = serde_json::to_vec(&(
            REQUEST_DOMAIN,
            VERSION,
            &nonce,
            issued_at,
            minimum_receiver_counter,
            Reference::from_envelope(&envelope)?,
        ))
        .map_err(|_| "audit delivery frame unavailable")?;
        let proof = identity.sign(Purpose::AuditDelivery, issued_at, &message)?;
        let request = Self {
            version: VERSION,
            nonce,
            issued_at,
            minimum_receiver_counter,
            envelope,
            proof,
        };
        request.verify_with_event_trust(
            identity.verifier(),
            event_trust,
            identity.audit_recipient().id(),
            issued_at,
        )?;
        Ok(request)
    }
    pub fn parse(encoded: &[u8]) -> Result<Self> {
        if encoded.len() > MAX_REQUEST_BYTES {
            return Err("audit delivery exceeds bounds");
        }
        let request: Self =
            serde_json::from_slice(encoded).map_err(|_| "invalid audit delivery document")?;
        request.shape()?;
        Ok(request)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.shape()?;
        serde_json::to_vec(self).map_err(|_| "audit delivery encoding failed")
    }
    pub fn reference(&self) -> Result<Reference> {
        Reference::from_envelope(&self.envelope)
    }
    pub fn verify(&self, source: &Trust, recipient_id: &str, now: u64) -> Result<()> {
        self.verify_with_event_trust(source, source, recipient_id, now)
    }
    pub(crate) fn verify_with_event_trust(
        &self,
        source: &Trust,
        event_trust: &Trust,
        recipient_id: &str,
        now: u64,
    ) -> Result<()> {
        self.shape()?;
        if now > i64::MAX as u64
            || self.issued_at > now.saturating_add(FUTURE_SKEW)
            || now.saturating_sub(self.issued_at) > MAX_AGE
            || self.envelope.header.scope != source.scope()
            || event_trust.scope() != source.scope()
            || self.envelope.header.recipient_id != recipient_id
        {
            return Err("audit delivery scope, recipient or freshness mismatch");
        }
        // Fresh sender authority is independent of historical event origin.
        source.verify_current(
            Purpose::AuditDelivery,
            self.issued_at,
            &self.message()?,
            &self.proof,
        )?;
        self.envelope.verify(event_trust)
    }
    /// Offline retained evidence only. Never use this for receiver admission.
    pub(crate) fn verify_retained(&self, source: &Trust, recipient_id: &str) -> Result<()> {
        self.shape()?;
        if self.envelope.header.scope != source.scope()
            || self.envelope.header.recipient_id != recipient_id
        {
            return Err("retained audit request scope or recipient mismatch");
        }
        source.verify(
            Purpose::AuditDelivery,
            self.issued_at,
            &self.message()?,
            &self.proof,
        )?;
        self.envelope.verify(source)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    version: u32,
    pub receiver_scope: String,
    pub receiver_node: u64,
    pub receiver_database_id: String,
    pub counter: u64,
    pub record_index: u64,
    pub request_sha384: String,
    pub nonce: String,
    pub reference: Reference,
    pub proof: Proof,
}
impl Acknowledgement {
    fn message(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            ACK_DOMAIN,
            self.version,
            &self.receiver_scope,
            self.receiver_node,
            &self.receiver_database_id,
            self.counter,
            self.record_index,
            &self.request_sha384,
            &self.nonce,
            &self.reference,
        ))
        .map_err(|_| "audit acknowledgement frame unavailable")
    }
    /// The receiver must expose this only after the corresponding durable commit.
    /// An acknowledgement is the trusted receiver's assertion, not a disk proof.
    pub(crate) fn committed(
        receiver: &Identity,
        request: &DeliveryRequest,
        receiver_database_id: &str,
        record_index: u64,
        counter: u64,
    ) -> Result<Self> {
        let reference = request.reference()?;
        let request_sha384 = fingerprint(&request.encode()?);
        let message = serde_json::to_vec(&(
            ACK_DOMAIN,
            VERSION,
            receiver.scope(),
            receiver.node_id(),
            receiver_database_id,
            counter,
            record_index,
            &request_sha384,
            &request.nonce,
            &reference,
        ))
        .map_err(|_| "audit acknowledgement frame unavailable")?;
        let proof = receiver.sign(Purpose::AuditAcknowledgement, counter, &message)?;
        let acknowledgement = Self {
            version: VERSION,
            receiver_scope: receiver.scope().into(),
            receiver_node: receiver.node_id(),
            receiver_database_id: receiver_database_id.into(),
            counter,
            record_index,
            request_sha384,
            nonce: request.nonce.clone(),
            reference,
            proof,
        };
        acknowledgement.verify_for(receiver.verifier(), request, Some(receiver_database_id))?;
        Ok(acknowledgement)
    }
    fn shape(&self) -> Result<()> {
        if self.version != VERSION
            || !crate::profile::identifier(&self.receiver_scope)
            || self.receiver_node == 0
            || self.counter == 0
            || self.counter > i64::MAX as u64
            || self.record_index == 0
            || self.record_index > self.counter
            || !canonical_hex(&self.receiver_database_id, 32)
            || !canonical_hex(&self.request_sha384, 96)
            || !canonical_hex(&self.nonce, 64)
        {
            return Err("invalid audit acknowledgement metadata");
        }
        if serde_json::to_vec(self)
            .map_err(|_| "audit acknowledgement encoding failed")?
            .len()
            > MAX_ACK_BYTES
        {
            return Err("audit acknowledgement exceeds bounds");
        }
        Ok(())
    }
    pub fn parse(encoded: &[u8]) -> Result<Self> {
        if encoded.len() > MAX_ACK_BYTES {
            return Err("audit acknowledgement exceeds bounds");
        }
        let acknowledgement: Self = serde_json::from_slice(encoded)
            .map_err(|_| "invalid audit acknowledgement document")?;
        acknowledgement.shape()?;
        Ok(acknowledgement)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.shape()?;
        serde_json::to_vec(self).map_err(|_| "audit acknowledgement encoding failed")
    }
    pub fn verify_for(
        &self,
        receiver: &Trust,
        request: &DeliveryRequest,
        expected_database_id: Option<&str>,
    ) -> Result<()> {
        self.shape()?;
        request.shape()?;
        if self.receiver_scope != receiver.scope()
            || self.receiver_node != self.proof.node_id
            || expected_database_id.is_some_and(|id| id != self.receiver_database_id)
            || self.counter <= request.minimum_receiver_counter
            || self.nonce != request.nonce
            || self.request_sha384 != fingerprint(&request.encode()?)
            || self.reference != request.reference()?
        {
            return Err("audit acknowledgement does not match pending delivery");
        }
        receiver.verify_current(
            Purpose::AuditAcknowledgement,
            self.counter,
            &self.message()?,
            &self.proof,
        )
    }
}

/// A contiguous delivery checkpoint. This value must be persisted inside the
/// source's authenticated state; serialization alone does not provide integrity.
/// Construct only for an explicitly provisioned receiver archive, never from an
/// unsolicited receipt. An advance is speculative until its source commit succeeds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    version: u32,
    source_scope: String,
    stream: Stream,
    stream_node: u64,
    recipient_id: String,
    receiver_scope: String,
    receiver_trust_sha384: String,
    receiver_database_id: String,
    limits: crate::audit_outbox::Limits,
    acknowledged_sequence: u64,
    receiver_counter: u64,
    pruned_through: u64,
}
pub(crate) struct RetainedCursorContext<'a> {
    pub source: &'a Trust,
    pub receiver: &'a Trust,
    pub current_receiver_digest: &'a str,
    pub recipient_id: &'a str,
    pub stream: Stream,
    pub stream_node: u64,
}
impl Cursor {
    /// Authority-only change for a separately authorized cold transformation.
    /// The caller verifies the transition chain and containing authenticated
    /// component. Delivery positions and destination identity are never reset.
    pub(crate) fn rollover_receiver(&self, current: &Trust, successor: &Trust) -> Result<Self> {
        self.validate()?;
        if self.receiver_scope != current.scope()
            || self.receiver_trust_sha384 != current.trust_digest()
            || successor.scope() != current.scope()
            || successor.node_ids() != current.node_ids()
        {
            return Err("audit cursor rollover authority mismatch");
        }
        let mut next = self.clone();
        next.receiver_trust_sha384 = successor.trust_digest().into();
        next.validate()?;
        Ok(next)
    }
    pub(crate) fn matches_destination(
        &self,
        scope: &str,
        digest: &str,
        database: &str,
        limits: crate::audit_outbox::Limits,
    ) -> bool {
        self.receiver_scope == scope
            && self.receiver_trust_sha384 == digest
            && self.receiver_database_id == database
            && self.limits == limits
    }
    pub(crate) fn receiver_scope(&self) -> &str {
        &self.receiver_scope
    }
    pub(crate) fn inspect_retained(
        &self,
        context: RetainedCursorContext<'_>,
        receipt: Option<&Acknowledgement>,
    ) -> Result<()> {
        let RetainedCursorContext {
            source,
            receiver,
            current_receiver_digest,
            recipient_id,
            stream,
            stream_node,
        } = context;
        self.validate()?;
        if self.source_scope != source.scope()
            || self.receiver_scope != receiver.scope()
            || self.receiver_trust_sha384 != current_receiver_digest
            || self.recipient_id != recipient_id
            || self.stream != stream
            || self.stream_node != stream_node
            || source.shares_keys_with(receiver)
        {
            return Err("retained audit cursor context mismatch");
        }
        match receipt {
            Some(receipt) => {
                receipt.shape()?;
                if self.acknowledged_sequence == 0
                    || receipt.receiver_scope != self.receiver_scope
                    || receipt.receiver_node != receipt.proof.node_id
                    || receipt.receiver_database_id != self.receiver_database_id
                    || receipt.counter != self.receiver_counter
                    || receipt.reference.source_scope != self.source_scope
                    || receipt.reference.stream != self.stream
                    || receipt.reference.stream_node != self.stream_node
                    || receipt.reference.sequence != self.acknowledged_sequence
                {
                    return Err("retained audit receipt checkpoint mismatch");
                }
                receiver.verify(
                    Purpose::AuditAcknowledgement,
                    receipt.counter,
                    &receipt.message()?,
                    &receipt.proof,
                )?;
            }
            None if self.acknowledged_sequence != 0 => {
                return Err("retained audit receipt missing")
            }
            None => {}
        }
        Ok(())
    }
    pub fn new(
        source: &Identity,
        stream: Stream,
        receiver: &Trust,
        receiver_database_id: &str,
    ) -> Result<Self> {
        Self::with_limits(
            source,
            stream,
            receiver,
            receiver_database_id,
            Default::default(),
        )
    }
    pub fn with_limits(
        source: &Identity,
        stream: Stream,
        receiver: &Trust,
        receiver_database_id: &str,
        limits: crate::audit_outbox::Limits,
    ) -> Result<Self> {
        if receiver.scope() == source.scope() || receiver.shares_keys_with(source.verifier()) {
            return Err("audit source and receiver signing trust overlap");
        }
        let value = Self {
            version: VERSION,
            source_scope: source.scope().into(),
            stream,
            stream_node: if stream == Stream::Replicated {
                0
            } else {
                source.node_id()
            },
            recipient_id: source.audit_recipient().id().into(),
            receiver_scope: receiver.scope().into(),
            receiver_trust_sha384: receiver.trust_digest().into(),
            receiver_database_id: receiver_database_id.into(),
            limits,
            acknowledged_sequence: 0,
            receiver_counter: 0,
            pruned_through: 0,
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn validate(&self) -> Result<()> {
        self.limits.validate()?;
        if self.version != VERSION
            || !crate::profile::identifier(&self.source_scope)
            || !crate::profile::identifier(&self.receiver_scope)
            || self.receiver_scope == self.source_scope
            || !canonical_hex(&self.recipient_id, 96)
            || !canonical_hex(&self.receiver_database_id, 32)
            || !canonical_hex(&self.receiver_trust_sha384, 96)
            || (self.stream == Stream::Replicated) != (self.stream_node == 0)
            || self.acknowledged_sequence > i64::MAX as u64
            || self.receiver_counter > i64::MAX as u64
            || self.receiver_counter < self.acknowledged_sequence
            || self.pruned_through > self.acknowledged_sequence
            || (self.acknowledged_sequence == 0) != (self.receiver_counter == 0)
        {
            return Err("invalid audit delivery cursor");
        }
        Ok(())
    }
    pub fn acknowledged_sequence(&self) -> u64 {
        self.acknowledged_sequence
    }
    pub fn receiver_counter(&self) -> u64 {
        self.receiver_counter
    }
    pub fn pruned_through(&self) -> u64 {
        self.pruned_through
    }
    pub fn limits(&self) -> crate::audit_outbox::Limits {
        self.limits
    }
    pub(crate) fn prune_through(&self, sequence: u64) -> Result<Self> {
        if sequence < self.pruned_through || sequence > self.acknowledged_sequence {
            return Err("invalid audit prune watermark");
        }
        let mut next = self.clone();
        next.pruned_through = sequence;
        next.validate()?;
        Ok(next)
    }
    pub(crate) fn require_policy(&self, expected: &Self) -> Result<()> {
        self.validate()?;
        let mut initial = self.clone();
        initial.acknowledged_sequence = 0;
        initial.receiver_counter = 0;
        initial.pruned_through = 0;
        if &initial != expected {
            return Err("audit delivery cursor policy mismatch");
        }
        Ok(())
    }
    /// Pure checked transition. The caller must compare the previously read
    /// cursor and pending event in the same transaction that stores this result.
    /// Never prune or report durable delivery before that transaction commits.
    pub fn advance(
        &self,
        source: &Trust,
        receiver: &Trust,
        request: &DeliveryRequest,
        acknowledgement: &Acknowledgement,
    ) -> Result<Self> {
        self.advance_with_event_trust(source, source, receiver, request, acknowledgement)
    }
    pub(crate) fn advance_with_event_trust(
        &self,
        source: &Trust,
        event_trust: &Trust,
        receiver: &Trust,
        request: &DeliveryRequest,
        acknowledgement: &Acknowledgement,
    ) -> Result<Self> {
        self.validate()?;
        if source.scope() != self.source_scope
            || receiver.scope() != self.receiver_scope
            || receiver.trust_digest() != self.receiver_trust_sha384
            || receiver.shares_keys_with(source)
            || receiver.shares_keys_with(event_trust)
            || request.minimum_receiver_counter != self.receiver_counter
        {
            return Err("audit delivery cursor policy mismatch");
        }
        // Admission freshness is enforced at the receiver. A durable receipt
        // may legitimately reach its source after that admission window closes.
        request.verify_with_event_trust(
            source,
            event_trust,
            &self.recipient_id,
            request.issued_at,
        )?;
        let reference = request.reference()?;
        if reference.source_scope != self.source_scope
            || reference.stream != self.stream
            || reference.stream_node != self.stream_node
            || self.acknowledged_sequence.checked_add(1) != Some(reference.sequence)
        {
            return Err("audit delivery is not the next contiguous event");
        }
        acknowledgement.verify_for(receiver, request, Some(&self.receiver_database_id))?;
        let mut next = self.clone();
        next.acknowledged_sequence = reference.sequence;
        next.receiver_counter = acknowledgement.counter;
        next.validate()?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{audit::Recipient, envelope::StorageCipher};
    use serde_json::json;
    use std::sync::Arc;
    #[test]
    fn cursor_advances_only_contiguously_and_rejects_stale_or_wrong_receipts() {
        let (senders, receiver, _) = fixture();
        let source = &senders[0];
        let database = "11".repeat(16);
        let initial =
            Cursor::new(source, Stream::Replicated, receiver.verifier(), &database).unwrap();
        let event = |sequence| {
            Envelope::seal(
                source,
                source.audit_recipient(),
                StorageCipher::default(),
                Stream::Replicated,
                sequence,
                &json!({"operation":"fixture"}),
            )
            .unwrap()
        };
        let first = DeliveryRequest::new(source, event(1), 0).unwrap();
        let receipt = Acknowledgement::committed(&receiver, &first, &database, 1, 1).unwrap();
        let replacement = Identity::test_cluster_with_recipient(
            receiver.scope(),
            &[9],
            source.audit_recipient().clone(),
        )
        .remove(0);
        let replacement_receipt =
            Acknowledgement::committed(&replacement, &first, &database, 1, 1).unwrap();
        assert!(initial
            .advance(
                source.verifier(),
                replacement.verifier(),
                &first,
                &replacement_receipt
            )
            .is_err());
        let next = initial
            .advance(source.verifier(), receiver.verifier(), &first, &receipt)
            .unwrap();
        assert_eq!(initial.acknowledged_sequence(), 0);
        assert_eq!(next.acknowledged_sequence(), 1);
        assert_eq!(next.receiver_counter(), 1);
        assert!(next
            .advance(source.verifier(), receiver.verifier(), &first, &receipt)
            .is_err());
        let skipped = DeliveryRequest::new(source, event(3), 1).unwrap();
        let skipped_receipt =
            Acknowledgement::committed(&receiver, &skipped, &database, 2, 2).unwrap();
        assert!(next
            .advance(
                source.verifier(),
                receiver.verifier(),
                &skipped,
                &skipped_receipt
            )
            .is_err());
        let stale_floor = DeliveryRequest::new(source, event(2), 0).unwrap();
        let stale_receipt =
            Acknowledgement::committed(&receiver, &stale_floor, &database, 2, 2).unwrap();
        assert!(next
            .advance(
                source.verifier(),
                receiver.verifier(),
                &stale_floor,
                &stale_receipt
            )
            .is_err());
        let second = DeliveryRequest::new(&senders[1], event(2), 1).unwrap();
        let reset = Acknowledgement::committed(&receiver, &second, &"22".repeat(16), 2, 2).unwrap();
        assert!(next
            .advance(source.verifier(), receiver.verifier(), &second, &reset)
            .is_err());
        let valid = Acknowledgement::committed(&receiver, &second, &database, 2, 2).unwrap();
        assert!(next
            .advance(source.verifier(), receiver.verifier(), &second, &receipt)
            .is_err());
        let final_cursor = next
            .advance(source.verifier(), receiver.verifier(), &second, &valid)
            .unwrap();
        assert_eq!(final_cursor.acknowledged_sequence(), 2);
        assert_eq!(final_cursor.receiver_counter(), 2);
    }
    #[test]
    fn cursor_pins_stream_node_recipient_and_independent_receiver() {
        let (senders, receiver, _) = fixture();
        let source = &senders[0];
        let database = "11".repeat(16);
        assert!(Cursor::new(source, Stream::Replicated, source.verifier(), &database).is_err());
        assert!(Cursor::new(source, Stream::Replicated, receiver.verifier(), "invalid").is_err());
        for stream in [Stream::Standalone, Stream::Local, Stream::Replicated] {
            for cipher in [StorageCipher::default(), StorageCipher::Aes256Gcm] {
                let cursor = Cursor::new(source, stream, receiver.verifier(), &database).unwrap();
                let event = Envelope::seal(
                    source,
                    source.audit_recipient(),
                    cipher,
                    stream,
                    1,
                    &json!({"operation":"fixture"}),
                )
                .unwrap();
                let request = DeliveryRequest::new(source, event, 0).unwrap();
                let receipt =
                    Acknowledgement::committed(&receiver, &request, &database, 1, 1).unwrap();
                cursor
                    .advance(source.verifier(), receiver.verifier(), &request, &receipt)
                    .unwrap();
                let mut changed = cursor.clone();
                changed.stream = if stream == Stream::Local {
                    Stream::Standalone
                } else {
                    Stream::Local
                };
                assert!(changed
                    .advance(source.verifier(), receiver.verifier(), &request, &receipt)
                    .is_err());
                let mut changed = cursor.clone();
                changed.recipient_id = "00".repeat(48);
                assert!(changed
                    .advance(source.verifier(), receiver.verifier(), &request, &receipt)
                    .is_err());
                let mut changed = cursor;
                changed.stream_node = 999;
                assert!(changed
                    .advance(source.verifier(), receiver.verifier(), &request, &receipt)
                    .is_err());
            }
        }
    }
    fn fixture() -> (Vec<Arc<Identity>>, Arc<Identity>, Envelope) {
        let recipient = Recipient::generate().unwrap().recipient;
        let senders =
            Identity::test_cluster_with_recipient("delivery-source", &[1, 2], recipient.clone());
        let receiver =
            Identity::test_cluster_with_recipient("delivery-receiver", &[9], recipient.clone())
                .remove(0);
        let envelope = Envelope::seal(
            &senders[0],
            &recipient,
            StorageCipher::default(),
            Stream::Replicated,
            7,
            &json!({"operation":"fixture","caller":"PRIVATE_DELIVERY_ACTOR"}),
        )
        .unwrap();
        (senders, receiver, envelope)
    }
    #[test]
    fn historical_event_trust_does_not_grant_delivery_authority() {
        let recipient = Recipient::generate().unwrap().recipient;
        let sender =
            Identity::test_cluster_with_recipient("split-delivery", &[1], recipient.clone())
                .remove(0);
        let origin =
            Identity::test_cluster_with_recipient("split-delivery", &[4], recipient.clone())
                .remove(0);
        let receiver =
            Identity::test_cluster_with_recipient("split-receiver", &[9], recipient).remove(0);
        let mut public = origin.public_document().unwrap();
        public.keys[0].active = false;
        public.keys[0].purposes = Some([Purpose::AuditEvent].into());
        public.keys[0].bounds.insert(
            Purpose::AuditEvent,
            crate::integrity::VersionRange {
                from: 1,
                through: Some(1),
            },
        );
        let historical = Trust::from_document("split-delivery", public).unwrap();
        let event = |sequence| {
            Envelope::seal(
                &origin,
                origin.audit_recipient(),
                StorageCipher::default(),
                Stream::Replicated,
                sequence,
                &json!({"operation":"historical"}),
            )
            .unwrap()
        };
        assert!(DeliveryRequest::at(&sender, event(1), 0, 1000).is_err());
        let request =
            DeliveryRequest::at_with_event_trust(&sender, &historical, event(1), 0, 1000).unwrap();
        assert!(request
            .verify(sender.verifier(), sender.audit_recipient().id(), 1000)
            .is_err());
        request
            .verify_with_event_trust(
                sender.verifier(),
                &historical,
                sender.audit_recipient().id(),
                1000,
            )
            .unwrap();
        assert!(request
            .verify_with_event_trust(
                &historical,
                &historical,
                sender.audit_recipient().id(),
                1000
            )
            .is_err());
        assert!(
            DeliveryRequest::at_with_event_trust(&sender, &historical, event(2), 0, 1000).is_err()
        );
        let database = "11".repeat(16);
        let cursor =
            Cursor::new(&sender, Stream::Replicated, receiver.verifier(), &database).unwrap();
        let receipt = Acknowledgement::committed(&receiver, &request, &database, 1, 1).unwrap();
        assert!(cursor
            .advance(sender.verifier(), receiver.verifier(), &request, &receipt)
            .is_err());
        let advanced = cursor
            .advance_with_event_trust(
                sender.verifier(),
                &historical,
                receiver.verifier(),
                &request,
                &receipt,
            )
            .unwrap();
        assert_eq!(advanced.acknowledged_sequence(), 1);
        assert_eq!(advanced.receiver_counter(), 1);
    }

    #[test]
    fn current_sender_can_forward_another_nodes_event_and_receipt_is_exact() {
        let (senders, receiver, envelope) = fixture();
        let request = DeliveryRequest::at(&senders[1], envelope, 10, 1000).unwrap();
        assert_eq!(request.proof.node_id, 2);
        assert_eq!(request.envelope.header.node_id, 1);
        request
            .verify(
                senders[0].verifier(),
                senders[0].audit_recipient().id(),
                1000,
            )
            .unwrap();
        let encoded = request.encode().unwrap();
        assert!(!String::from_utf8_lossy(&encoded).contains("PRIVATE_DELIVERY_ACTOR"));
        let request = DeliveryRequest::parse(&encoded).unwrap();
        let acknowledgement =
            Acknowledgement::committed(&receiver, &request, &"11".repeat(16), 3, 11).unwrap();
        let acknowledgement = Acknowledgement::parse(&acknowledgement.encode().unwrap()).unwrap();
        acknowledgement
            .verify_for(receiver.verifier(), &request, Some(&"11".repeat(16)))
            .unwrap();
        assert!(acknowledgement
            .verify_for(receiver.verifier(), &request, Some(&"22".repeat(16)))
            .is_err());
        let next = DeliveryRequest::at(&senders[1], request.envelope.clone(), 10, 1000).unwrap();
        assert_ne!(request.nonce, next.nonce);
        assert!(acknowledgement
            .verify_for(receiver.verifier(), &next, None)
            .is_err());
    }
    #[test]
    fn delivery_freshness_recipient_scope_purpose_and_complete_event_are_checked() {
        let (senders, receiver, envelope) = fixture();
        let request = DeliveryRequest::at(&senders[0], envelope, 0, 1000).unwrap();
        let trust = senders[0].verifier();
        let recipient = senders[0].audit_recipient().id();
        assert!(request.verify(trust, recipient, 1120).is_ok());
        assert!(request.verify(trust, recipient, 1121).is_err());
        assert!(request.verify(trust, recipient, 970).is_ok());
        assert!(request.verify(trust, recipient, 969).is_err());
        assert!(request
            .verify(receiver.verifier(), recipient, 1000)
            .is_err());
        assert!(request.verify(trust, &"00".repeat(48), 1000).is_err());
        let mut altered = request.clone();
        altered.minimum_receiver_counter = 1;
        assert!(altered.verify(trust, recipient, 1000).is_err());
        let mut altered = request.clone();
        altered.envelope.header.sequence += 1;
        assert!(altered.verify(trust, recipient, 1000).is_err());
        let mut altered = request.clone();
        altered.proof = senders[0]
            .sign(Purpose::AuditEvent, 1000, &altered.message().unwrap())
            .unwrap();
        assert!(altered.verify(trust, recipient, 1000).is_err());
    }
    #[test]
    fn even_correctly_signed_acknowledgements_cannot_change_reference_or_rewind_counter() {
        let (senders, receiver, envelope) = fixture();
        let request = DeliveryRequest::at(&senders[0], envelope, 10, 1000).unwrap();
        assert!(Acknowledgement::committed(&receiver, &request, &"11".repeat(16), 3, 10).is_err());
        let valid =
            Acknowledgement::committed(&receiver, &request, &"11".repeat(16), 3, 11).unwrap();
        let variants: [fn(&mut Acknowledgement); 10] = [
            |ack| ack.reference.sequence += 1,
            |ack| ack.reference.event_id = "22".repeat(16),
            |ack| ack.reference.envelope_sha384 = "33".repeat(48),
            |ack| ack.reference.stream = Stream::Local,
            |ack| ack.reference.stream_node = 1,
            |ack| ack.reference.source_scope = "another-source".into(),
            |ack| ack.nonce = "44".repeat(32),
            |ack| ack.request_sha384 = "55".repeat(48),
            |ack| ack.counter = 10,
            |ack| ack.record_index = 0,
        ];
        for change in variants {
            let mut ack = valid.clone();
            change(&mut ack);
            ack.proof = receiver
                .sign(
                    Purpose::AuditAcknowledgement,
                    ack.counter,
                    &ack.message().unwrap(),
                )
                .unwrap();
            assert!(ack.verify_for(receiver.verifier(), &request, None).is_err());
        }
    }
    #[test]
    fn bounded_documents_reject_unknown_fields_and_noncanonical_metadata() {
        let (senders, receiver, envelope) = fixture();
        let request = DeliveryRequest::at(&senders[0], envelope, 0, 1000).unwrap();
        assert!(DeliveryRequest::parse(&vec![b' '; MAX_REQUEST_BYTES + 1]).is_err());
        let mut value = serde_json::to_value(&request).unwrap();
        value["extra"] = true.into();
        assert!(DeliveryRequest::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = serde_json::to_value(&request).unwrap();
        value["nonce"] = "AB".repeat(32).into();
        assert!(DeliveryRequest::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        let ack = Acknowledgement::committed(&receiver, &request, &"11".repeat(16), 1, 1).unwrap();
        assert!(Acknowledgement::parse(&vec![b' '; MAX_ACK_BYTES + 1]).is_err());
        let mut value = serde_json::to_value(&ack).unwrap();
        value["extra"] = true.into();
        assert!(Acknowledgement::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    #[test]
    fn historical_event_and_receipt_verification_do_not_grant_current_delivery_authority() {
        use crate::integrity::{Config, TrustedKeys, VersionRange};
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let root = tempfile::tempdir().unwrap();
        let source_config = crate::test_support::config(&root.path().join("source.sqlite"));
        let source = Identity::load(&source_config).unwrap();
        let envelope = Envelope::seal(
            &source,
            source.audit_recipient(),
            StorageCipher::default(),
            Stream::Replicated,
            7,
            &json!({"operation":"fixture"}),
        )
        .unwrap();
        let old_request = DeliveryRequest::at(&source, envelope.clone(), 0, 1000).unwrap();
        let mut trust: TrustedKeys =
            serde_json::from_slice(&std::fs::read(&source_config.trusted_keys_file).unwrap())
                .unwrap();
        trust.keys[0].active = false;
        trust.keys[0].bounds.insert(
            Purpose::AuditEvent,
            VersionRange {
                from: 0,
                through: Some(7),
            },
        );
        trust.keys[0].bounds.insert(
            Purpose::AuditDelivery,
            VersionRange {
                from: 0,
                through: Some(1000),
            },
        );
        let generated = crate::integrity::generate(&source_config.scope, 2).unwrap();
        trust.keys.push(generated.public.clone());
        std::fs::write(
            &source_config.trusted_keys_file,
            serde_json::to_vec(&trust).unwrap(),
        )
        .unwrap();
        let public = Trust::load(&source_config.scope, &source_config.trusted_keys_file).unwrap();
        envelope.verify(&public).unwrap();
        public
            .verify(
                Purpose::AuditDelivery,
                1000,
                &old_request.message().unwrap(),
                &old_request.proof,
            )
            .unwrap();
        assert!(old_request
            .verify(&public, source.audit_recipient().id(), 1000)
            .is_err());
        let new_private = root.path().join("new-source-private.json");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new_private)
            .unwrap();
        file.write_all(generated.secret_document()).unwrap();
        let current = Identity::load(&Config {
            node_id: 2,
            secret_key_file: new_private,
            ..source_config.clone()
        })
        .unwrap();
        let request = DeliveryRequest::at(&current, envelope, 0, 1000).unwrap();
        request
            .verify(&public, source.audit_recipient().id(), 1000)
            .unwrap();

        let directory = root.path().join("receiver");
        std::fs::create_dir(&directory).unwrap();
        let mut receiver_config = crate::test_support::config(&directory.join("receiver.sqlite"));
        receiver_config.audit_recipient_file = source_config.audit_recipient_file;
        let receiver = Identity::load(&receiver_config).unwrap();
        let acknowledgement =
            Acknowledgement::committed(&receiver, &request, &"11".repeat(16), 1, 1).unwrap();
        let mut receiver_trust: TrustedKeys =
            serde_json::from_slice(&std::fs::read(&receiver_config.trusted_keys_file).unwrap())
                .unwrap();
        receiver_trust.keys[0].active = false;
        receiver_trust.keys[0].bounds.insert(
            Purpose::AuditAcknowledgement,
            VersionRange {
                from: 1,
                through: Some(1),
            },
        );
        std::fs::write(
            &receiver_config.trusted_keys_file,
            serde_json::to_vec(&receiver_trust).unwrap(),
        )
        .unwrap();
        let historical =
            Trust::load(&receiver_config.scope, &receiver_config.trusted_keys_file).unwrap();
        historical
            .verify(
                Purpose::AuditAcknowledgement,
                1,
                &acknowledgement.message().unwrap(),
                &acknowledgement.proof,
            )
            .unwrap();
        assert!(acknowledgement
            .verify_for(&historical, &request, None)
            .is_err());
    }
}
