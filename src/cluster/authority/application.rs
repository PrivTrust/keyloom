//! Atomic SQLite application of an already committed configuration entry.
//! This module does not establish consensus or enable a live membership route.
use super::{
    approvals::{Assertion, Intent},
    digest, durable, runtime,
    successor::{Boundary, Candidate, Chain, Effective, Revision},
    view::Current,
};
use crate::{
    audit::{Envelope, Stream},
    audit_outbox::Limits,
    cluster::{membership::Applied, Result},
    integrity::{Identity, Proof},
    state::{Head, Stamp, Transition},
};
use prost::Message;
use raft::eraftpb::{ConfChangeV2, Entry, EntryType};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

const MAX_PACKET: usize = 262_144;
const MAX_RECEIPT: usize = 8192;
const MAX_RECEIPTS: usize = 16;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preparation {
    pub candidate: Candidate,
    pub intent: Intent,
    pub approvals: Vec<Assertion>,
    pub possession: Option<Proof>,
    pub learner_readiness: Vec<crate::cluster::LearnerReadiness>,
    pub raft_term: u64,
    pub audit_limits: Option<Limits>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    version: u32,
    revision: Revision,
    audit: String,
    limits: Limits,
    transition: Transition,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    version: u32,
    operation_id: String,
    intent_sha384: String,
    candidate_sha384: String,
    record_sha384: String,
    root_sha384: String,
    revision: u64,
    applied_index: u64,
    raft_term: u64,
    application_version: u64,
    state_sequence: u64,
    audit_sequence: u64,
    audit_sha384: String,
    before: Stamp,
    limits: Limits,
    request_sha384: String,
}
struct Source {
    root: super::FoundingRoot,
    chain: Chain,
    stored: durable::Stored,
    effective: Effective,
    head: Head,
    version: u64,
    applied: u64,
    policy: String,
    generation: u64,
    authorization_generation: u64,
    receipts: Vec<Receipt>,
}
fn sql<T>(value: rusqlite::Result<T>) -> Result<T> {
    value.map_err(|_| "membership application storage failed")
}
fn encode<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "membership application encoding failed")?;
    if bytes.len() > limit {
        return Err("membership application exceeds byte bound");
    }
    Ok(bytes)
}
fn audit_sequence(db: &Connection) -> Result<u64> {
    let last:i64=sql(db.query_row("SELECT max(COALESCE((SELECT seq FROM sqlite_sequence WHERE name='audit'),0),COALESCE((SELECT max(sequence) FROM audit),0))",[],|r|r.get(0)))?;
    u64::try_from(last)
        .ok()
        .and_then(|v| v.checked_add(1))
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or("membership audit sequence exhausted")
}
fn audit_policy(db: &Connection) -> Result<(String, crate::envelope::StorageCipher)> {
    let (recipient, cipher): (String, String) = sql(db.query_row(
        "SELECT recipient_id,cipher FROM audit_policy WHERE singleton=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ))?;
    Ok((
        recipient,
        crate::envelope::StorageCipher::from_format(&cipher)?,
    ))
}
fn verify_shared_audit(db: &Connection, trust: &crate::integrity::Trust) -> Result<()> {
    let mut query = sql(db.prepare(
        "SELECT length(CAST(event AS BLOB)),event,sequence FROM audit ORDER BY sequence LIMIT 110001",
    ))?;
    let rows = sql(query.query_map([], |r| {
        if !(1..=crate::audit::MAX_ENVELOPE_BYTES as i64).contains(&r.get::<_, i64>(0)?) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok((r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
    }))?;
    let mut count = 0_u64;
    let mut bytes = 0_usize;
    for row in rows {
        let (event, sequence) = sql(row)?;
        count += 1;
        bytes = bytes
            .checked_add(event.len())
            .ok_or("membership audit verification byte overflow")?;
        if count > 110_000 || bytes > 12 * 1024 * 1024 {
            return Err("membership audit verification exceeds bound");
        }
        let envelope = Envelope::parse(event.as_bytes())?;
        if u64::try_from(sequence).ok() != Some(envelope.header.sequence) {
            return Err("membership historical audit sequence mismatch");
        }
        envelope.verify(trust)?;
    }
    Ok(())
}
impl Source {
    fn load(db: &Connection, pin: &str) -> Result<Self> {
        if db.is_autocommit() {
            return Err("membership application requires a pinned transaction");
        }
        crate::schema::verify_signed(db)?;
        let root = runtime::Stored::load(db)?
            .ok_or("membership application requires rooted state")?
            .verified_root(pin)?;
        let view = Current::load(db)?.ok_or("current membership view missing")?;
        let stored = durable::Stored::load(db)?.ok_or("membership authority chain missing")?;
        let effective = stored.verify(&root, &view)?;
        let chain = stored.chain(&root)?;
        let head = crate::state::verify(db, effective.verifier())?;
        let (version, applied, policy, count): (i64, i64, String, i64) = sql(db.query_row(
            "SELECT version,applied,identity_policy,(SELECT count(*) FROM cluster_state) FROM cluster_state WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ))?;
        if count != 1 {
            return Err("invalid membership application state singleton");
        }
        let version =
            u64::try_from(version).map_err(|_| "invalid membership application version")?;
        let applied = u64::try_from(applied).map_err(|_| "invalid membership application index")?;
        if version > applied || version.checked_add(2) != Some(head.stamp().sequence) {
            return Err("membership logical sequence invariant mismatch");
        }
        Applied::load(db)?.require_authority(
            &root.configuration,
            &view.configuration,
            view.configuration_index,
        )?;
        let generation: Option<i64> = sql(db
            .query_row(
                "SELECT generation FROM storage_policy WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional())?;
        let generation = u64::try_from(generation.unwrap_or(0))
            .map_err(|_| "invalid membership hierarchy generation")?;
        let receipts = receipt_inventory(db)?;
        if receipts.len() as u64 != effective.revision() {
            return Err("membership receipt inventory is incomplete");
        }
        for receipt in &receipts {
            if receipt.application_version > version
                || receipt.applied_index > applied
                || receipt.state_sequence > head.stamp().sequence
            {
                return Err("membership receipt exceeds the current application boundary");
            }
            receipt.require_record(
                chain
                    .operation(&receipt.operation_id)
                    .ok_or("membership receipt has no rooted record")?,
            )?;
        }
        let policy = if policy.is_empty() {
            root.identity_policy_sha384.clone()
        } else {
            policy
        };
        Ok(Self {
            root,
            chain,
            stored,
            effective,
            head,
            version,
            applied,
            policy,
            generation,
            authorization_generation: crate::authorization_state::generation(db)?,
            receipts,
        })
    }
}
impl Receipt {
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }
    pub fn intent_sha384(&self) -> &str {
        &self.intent_sha384
    }
    pub fn request_sha384(&self) -> &str {
        &self.request_sha384
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        encode(self, MAX_RECEIPT)
    }
    fn validate(&self) -> Result<()> {
        self.limits.validate()?;
        if self.version != 1
            || self.revision == 0
            || self.applied_index == 0
            || self.raft_term == 0
            || self.audit_sequence == 0
            || self.application_version.checked_add(2) != Some(self.state_sequence)
            || self.before.sequence.checked_add(1) != Some(self.state_sequence)
            || [
                &self.operation_id,
                &self.intent_sha384,
                &self.candidate_sha384,
                &self.record_sha384,
                &self.root_sha384,
                &self.audit_sha384,
                &self.before.digest,
                &self.request_sha384,
            ]
            .iter()
            .any(|v| !digest(v))
        {
            return Err("invalid membership receipt");
        }
        if self.request_sha384
            != request_digest(
                &self.before,
                &self.record_sha384,
                &self.audit_sha384,
                self.audit_sequence,
                self.limits,
            )?
        {
            return Err("membership receipt request binding mismatch");
        }
        Ok(())
    }
    fn require_record(&self, record: &Revision) -> Result<()> {
        self.validate()?;
        let boundary = record.boundary();
        if self.operation_id != record.intent().operation_id()
            || self.intent_sha384 != record.intent().digest()?
            || self.candidate_sha384 != record.candidate().digest()?
            || self.record_sha384 != record.digest()?
            || self.root_sha384 != record.intent().context().root_sha384
            || self.revision
                != record
                    .intent()
                    .context()
                    .membership_revision
                    .checked_add(1)
                    .ok_or("membership receipt revision exhausted")?
            || self.applied_index != boundary.applied_index
            || self.raft_term != boundary.raft_term
            || self.application_version != boundary.application_version
            || self.state_sequence != boundary.state_sequence
            || self.audit_sequence != boundary.audit_sequence
            || self.audit_sha384 != boundary.completion_audit_sha384
        {
            return Err("membership receipt and rooted record disagree");
        }
        Ok(())
    }
}
fn request_digest(
    before: &Stamp,
    record: &str,
    audit: &str,
    sequence: u64,
    limits: Limits,
) -> Result<String> {
    // The receipt participates in the resulting signed head. Bind the semantic
    // request and predecessor here, without creating a hash cycle through that head.
    let mut frame = b"keyloom:membership-application-request:v1\0".to_vec();
    frame.extend(encode(
        &(1_u32, before, record, audit, sequence, limits),
        MAX_PACKET,
    )?);
    Ok(crate::identity::fingerprint(&frame))
}
pub(crate) fn receipt_inventory(db: &Connection) -> Result<Vec<Receipt>> {
    if db.is_autocommit() {
        return Err("membership receipt read requires a pinned transaction");
    }
    let mut query=sql(db.prepare("SELECT length(operation_id),length(intent_sha384),length(request_sha384),length(receipt),operation_id,intent_sha384,request_sha384,revision,applied_index,receipt,format FROM cluster_membership_receipts ORDER BY revision LIMIT 17"))?;
    let rows = sql(query.query_map([], |r| {
        if r.get::<_, i64>(0)? != 96
            || r.get::<_, i64>(1)? != 96
            || r.get::<_, i64>(2)? != 96
            || !(1..=MAX_RECEIPT as i64).contains(&r.get::<_, i64>(3)?)
            || r.get::<_, i64>(7)? <= 0
            || r.get::<_, i64>(8)? <= 0
            || r.get::<_, i64>(10)? != 1
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Ok((
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, i64>(7)? as u64,
            r.get::<_, i64>(8)? as u64,
            r.get::<_, Vec<u8>>(9)?,
        ))
    }))?;
    let mut result = vec![];
    for row in rows {
        let (id, intent, request, revision, index, bytes) = sql(row)?;
        let receipt: Receipt =
            serde_json::from_slice(&bytes).map_err(|_| "invalid membership receipt record")?;
        if receipt.encode()? != bytes
            || receipt.operation_id != id
            || receipt.intent_sha384 != intent
            || receipt.request_sha384 != request
            || receipt.revision != revision
            || receipt.applied_index != index
        {
            return Err("membership receipt row binding mismatch");
        }
        result.push(receipt);
    }
    if result.len() > MAX_RECEIPTS {
        return Err("membership receipt inventory exceeds bound");
    }
    Ok(result)
}
/// A local verified retained outcome. Absence is not proof of rollback or of
/// cluster-wide absence; an operator API must establish its consistency level.
pub fn retained_outcome(db: &Connection, pin: &str, operation_id: &str) -> Result<Option<Receipt>> {
    if !digest(operation_id) {
        return Err("invalid membership operation ID");
    }
    let source = Source::load(db, pin)?;
    Ok(source
        .receipts
        .into_iter()
        .find(|r| r.operation_id == operation_id))
}
/// Capture from verified live state, never from client-supplied coordinates.
pub(crate) fn approval_context(
    db: &Connection,
    pin: &str,
    candidate: &Candidate,
    seal_epoch: u64,
) -> Result<super::approvals::Context> {
    let source = Source::load(db, pin)?;
    source.effective.approval_context(
        candidate,
        source.policy,
        source.generation,
        seal_epoch,
        source.authorization_generation,
    )
}
/// Verify complete durable authority and receipt inventory without granting
/// permission to publish it as this process's live transport authority.
pub(crate) fn committed_state(db: &Connection, pin: &str) -> Result<(Effective, Head)> {
    let source = Source::load(db, pin)?;
    Ok((source.effective, source.head))
}
impl Prepared {
    pub(crate) fn readiness(&self) -> &[crate::cluster::LearnerReadiness] {
        self.revision.readiness()
    }
    pub(crate) fn verify_frame(&self, trust: &crate::integrity::Trust) -> Result<()> {
        let receipt = self.receipt()?;
        receipt.require_record(&self.revision)?;
        self.transition.authenticate(trust, false)?;
        let envelope = Envelope::parse(self.audit.as_bytes())?;
        envelope.verify(trust)?;
        if self.transition.after.stamp().sequence != receipt.state_sequence
            || envelope.encode()? != self.audit.as_bytes()
            || envelope.header.stream != Stream::Replicated
            || envelope.header.node_id != self.revision.issuer()
            || envelope.header.sequence != self.revision.boundary().audit_sequence
            || envelope.header.timestamp < self.revision.intent().validity().0
            || envelope.header.timestamp > self.revision.approved_at()
            || crate::identity::fingerprint(self.audit.as_bytes()) != receipt.audit_sha384
        {
            return Err("membership retained packet frame mismatch");
        }
        Ok(())
    }
    pub(crate) fn verify_receipt(
        &self,
        trust: &crate::integrity::Trust,
        receipt: &Receipt,
    ) -> Result<()> {
        self.verify_frame(trust)?;
        if &self.receipt()? != receipt {
            return Err("membership retained packet differs from receipt");
        }
        Ok(())
    }
    pub(crate) fn revision(&self) -> &Revision {
        &self.revision
    }
    #[cfg(test)]
    pub(crate) fn configuration(&self) -> crate::cluster::membership::Configuration {
        self.revision.candidate().plan().configuration().clone()
    }
    /// The model must be an isolated speculative copy in a pinned transaction.
    /// Assertions must come from the live collector under the final writer fence.
    pub fn prepare_in_model(
        model: &Connection,
        pin: &str,
        identity: &Identity,
        input: Preparation,
    ) -> Result<Self> {
        let source = Source::load(model, pin)?;
        source.effective.verify_candidate(&input.candidate)?;
        if input.intent.plan() != input.candidate.plan() {
            return Err("membership intent plan mismatch");
        }
        let context = input.intent.context();
        if context.identity_policy_sha384 != source.policy
            || context.hierarchy_generation != source.generation
            || context.authorization_generation != source.authorization_generation
        {
            return Err("membership policy or hierarchy changed");
        }
        if source
            .receipts
            .iter()
            .any(|r| r.operation_id == input.intent.operation_id())
        {
            return Err("membership operation already has a retained outcome");
        }
        let (recipient, cipher) = audit_policy(model)?;
        if recipient != identity.audit_recipient().id() {
            return Err("membership audit recipient mismatch");
        }
        let sequence = audit_sequence(model)?;
        let event = serde_json::json!({"timestamp":crate::identity::now(),"plane":"operator","operation":"cluster_membership",
            "state":"completed","request_id":input.intent.operation_id(),"session_id":input.intent.operation_id(),
            "intent_sha384":input.intent.digest()?,"identity":input.candidate.digest()?,"origin_node":identity.node_id()});
        let audit = String::from_utf8(
            Envelope::seal(
                identity,
                identity.audit_recipient(),
                cipher,
                Stream::Replicated,
                sequence,
                &event,
            )?
            .encode()?,
        )
        .map_err(|_| "membership audit encoding failed")?;
        let boundary = Boundary {
            applied_index: source
                .applied
                .checked_add(1)
                .ok_or("membership index exhausted")?,
            raft_term: input.raft_term,
            application_version: source
                .version
                .checked_add(1)
                .ok_or("membership version exhausted")?,
            state_sequence: source
                .head
                .stamp()
                .sequence
                .checked_add(1)
                .ok_or("membership sequence exhausted")?,
            audit_sequence: sequence,
            completion_audit_sha384: crate::identity::fingerprint(audit.as_bytes()),
        };
        let revision = Revision::authorize(
            &source.effective,
            input.candidate,
            input.intent,
            input.approvals,
            boundary,
            input.possession,
            input.learner_readiness,
            identity,
        )?;
        let (limits, _) = crate::audit_outbox::policy(model, input.audit_limits)?;
        let placeholder = Transition {
            before: source.head.stamp(),
            after: source.head.clone(),
        };
        let mut packet = Self {
            version: 1,
            revision,
            audit,
            limits,
            transition: placeholder,
        };
        let after = packet.mutate(model, pin, &source)?;
        packet.transition = crate::state::advance_with_trust(
            model,
            identity,
            source.effective.verifier(),
            &source.head,
        )?;
        packet
            .transition
            .after
            .authenticate(after.verifier(), false)?;
        packet.encode()?;
        Source::load(model, pin)?;
        Ok(packet)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.version != 1
            || self.transition.before.sequence.checked_add(1)
                != Some(self.transition.after.stamp().sequence)
            || self.transition.after.stamp().sequence != self.revision.boundary().state_sequence
        {
            return Err("invalid membership application transition");
        }
        self.limits.validate()?;
        self.revision.candidate().encode()?;
        self.revision.intent().encode()?;
        let envelope = Envelope::parse(self.audit.as_bytes())?;
        if envelope.encode()? != self.audit.as_bytes() {
            return Err("noncanonical membership completion audit");
        }
        encode(self, MAX_PACKET)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PACKET {
            return Err("membership application exceeds byte bound");
        }
        let packet: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid membership application packet")?;
        if packet.encode()? != bytes {
            return Err("noncanonical membership application packet");
        }
        Ok(packet)
    }
    pub fn entry(&self) -> Result<Entry> {
        let mut change = ConfChangeV2::decode(
            self.revision
                .candidate()
                .plan()
                .encoded_change()?
                .as_slice(),
        )
        .map_err(|_| "membership change unavailable")?;
        change.context = self.encode()?;
        let data = change.encode_to_vec();
        if data.len() > MAX_PACKET {
            return Err("membership entry exceeds byte bound");
        }
        Ok(Entry {
            entry_type: EntryType::EntryConfChangeV2 as i32,
            index: self.revision.boundary().applied_index,
            term: self.revision.boundary().raft_term,
            data,
            ..Default::default()
        })
    }
    pub fn from_entry(entry: &Entry) -> Result<Self> {
        if entry.entry_type != EntryType::EntryConfChangeV2 as i32
            || entry.data.len() > MAX_PACKET
            || entry.index == 0
            || entry.term == 0
            || !entry.context.is_empty()
        {
            return Err("invalid membership configuration entry");
        }
        let mut change = ConfChangeV2::decode(entry.data.as_slice())
            .map_err(|_| "invalid membership change encoding")?;
        if change.encode_to_vec() != entry.data {
            return Err("noncanonical membership change encoding");
        }
        let packet = Self::parse(&change.context)?;
        change.context.clear();
        if change.encode_to_vec() != packet.revision.candidate().plan().encoded_change()?
            || entry.index != packet.revision.boundary().applied_index
            || entry.term != packet.revision.boundary().raft_term
        {
            return Err("membership entry and signed boundary disagree");
        }
        Ok(packet)
    }
    fn receipt(&self) -> Result<Receipt> {
        let b = self.revision.boundary();
        let envelope = Envelope::parse(self.audit.as_bytes())?;
        let record = self.revision.digest()?;
        Ok(Receipt {
            version: 1,
            operation_id: self.revision.intent().operation_id().into(),
            intent_sha384: self.revision.intent().digest()?,
            candidate_sha384: self.revision.candidate().digest()?,
            record_sha384: record.clone(),
            root_sha384: self.revision.intent().context().root_sha384.clone(),
            revision: self
                .revision
                .intent()
                .context()
                .membership_revision
                .checked_add(1)
                .ok_or("membership receipt revision exhausted")?,
            applied_index: b.applied_index,
            raft_term: b.raft_term,
            application_version: b.application_version,
            state_sequence: b.state_sequence,
            audit_sequence: envelope.header.sequence,
            audit_sha384: b.completion_audit_sha384.clone(),
            before: self.transition.before.clone(),
            limits: self.limits,
            request_sha384: request_digest(
                &self.transition.before,
                &record,
                &b.completion_audit_sha384,
                envelope.header.sequence,
                self.limits,
            )?,
        })
    }
    fn mutate(&self, db: &Connection, pin: &str, source: &Source) -> Result<Effective> {
        let b = self.revision.boundary();
        let context = self.revision.intent().context();
        if b.applied_index
            != source
                .applied
                .checked_add(1)
                .ok_or("membership index exhausted")?
            || b.application_version != source.version + 1
            || b.state_sequence != source.head.stamp().sequence + 1
            || self.transition.before != source.head.stamp()
            || !self.revision.readiness_matches_head(&source.head.stamp())
            || context.identity_policy_sha384 != source.policy
            || context.hierarchy_generation != source.generation
            || context.authorization_generation != source.authorization_generation
        {
            return Err("membership application precondition changed");
        }
        let after = self.revision.verify_successor(&source.effective)?;
        let envelope = Envelope::parse(self.audit.as_bytes())?;
        envelope.verify_current(source.effective.verifier())?;
        envelope.verify(after.verifier())?;
        verify_shared_audit(db, after.verifier())?;
        let (recipient, cipher) = audit_policy(db)?;
        if envelope.encode()? != self.audit.as_bytes()
            || envelope.header.stream != Stream::Replicated
            || envelope.header.node_id != self.revision.issuer()
            || envelope.header.sequence != audit_sequence(db)?
            || envelope.header.sequence != b.audit_sequence
            || envelope.header.recipient_id != recipient
            || envelope.header.cipher != cipher
            || envelope.header.timestamp < self.revision.intent().validity().0
            || envelope.header.timestamp > self.revision.approved_at()
            || crate::identity::fingerprint(self.audit.as_bytes()) != b.completion_audit_sha384
        {
            return Err("membership completion audit binding mismatch");
        }
        let (limits, cursor) = crate::audit_outbox::policy(db, Some(self.limits))?;
        let counts = crate::audit_outbox::counts(db, limits, cursor.as_ref())?;
        if counts.pending_events >= limits.max_pending_events
            || counts
                .pending_bytes
                .checked_add(self.audit.len() as u64)
                .is_none_or(|v| v > limits.max_pending_bytes)
        {
            return Err("membership completion audit capacity unavailable");
        }
        let mut chain = source.chain.clone();
        chain.append(self.revision.clone(), pin)?;
        let receipt = self.receipt()?;
        receipt.require_record(&self.revision)?;
        sql(db.execute(
            "INSERT INTO audit(sequence,event) VALUES(?1,?2)",
            rusqlite::params![envelope.header.sequence as i64, self.audit],
        ))?;
        sql(db.execute(
            "UPDATE cluster_state SET version=?1,applied=?2 WHERE singleton=1",
            rusqlite::params![b.application_version as i64, b.applied_index as i64],
        ))?;
        Applied::replace(db, &after.current_view().configuration, b.applied_index)?;
        source
            .effective
            .current_view()
            .replace(db, after.current_view())?;
        source.stored.replace(db, &source.root, &chain)?;
        sql(db.execute(
            "INSERT INTO cluster_membership_receipts VALUES(?1,?2,?3,?4,?5,?6,1)",
            rusqlite::params![
                receipt.operation_id,
                receipt.intent_sha384,
                receipt.revision as i64,
                receipt.applied_index as i64,
                receipt.request_sha384,
                receipt.encode()?
            ],
        ))?;
        Ok(after)
    }
    /// The caller must establish Raft commitment and own the surrounding
    /// transaction. Return data may be published only after that owner commits.
    pub fn apply_committed_in(db: &Connection, pin: &str, entry: &Entry) -> Result<Receipt> {
        let packet = Self::from_entry(entry)?;
        let source = Source::load(db, pin)?;
        let receipt = packet.receipt()?;
        if let Some(old) = source
            .receipts
            .iter()
            .find(|r| r.operation_id == receipt.operation_id)
        {
            if old != &receipt || entry.index > source.applied {
                return Err("membership operation ID already has another outcome");
            }
            packet.verify_receipt(source.effective.verifier(), old)?;
            return Ok(old.clone());
        }
        let mut savepoint = AtomicScope::new(db)?;
        let after = packet.mutate(db, pin, &source)?;
        crate::state::accept(
            db,
            after.verifier(),
            &source.head,
            &packet.transition,
            false,
        )?;
        Source::load(db, pin)?;
        savepoint.release()?;
        Ok(receipt)
    }
}
struct AtomicScope<'a> {
    db: &'a Connection,
    released: bool,
}
impl<'a> AtomicScope<'a> {
    fn new(db: &'a Connection) -> Result<Self> {
        sql(db.execute_batch("SAVEPOINT membership_application"))?;
        Ok(Self {
            db,
            released: false,
        })
    }
    fn release(&mut self) -> Result<()> {
        sql(self.db.execute_batch("RELEASE membership_application"))?;
        self.released = true;
        Ok(())
    }
}
impl Drop for AtomicScope<'_> {
    fn drop(&mut self) {
        if !self.released {
            let _ = self
                .db
                .execute_batch("ROLLBACK TO membership_application;RELEASE membership_application");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        audit::RecipientKeys,
        cluster::{
            authority::{Descriptor, Role},
            membership::{planning::Action, Configuration},
        },
        envelope::StorageCipher,
        integrity::Purpose,
    };
    use std::{os::unix::fs::PermissionsExt, sync::Arc};
    struct Fixture {
        db: Connection,
        identities: Vec<Arc<Identity>>,
        pin: String,
        keys: RecipientKeys,
        _directory: tempfile::TempDir,
    }
    fn fixture(count: u64, cipher: StorageCipher) -> Fixture {
        let scope = "atomic-membership-test";
        let directory = tempfile::tempdir().unwrap();
        let recipient = crate::audit::Recipient::generate().unwrap();
        let private = directory.path().join("audit-private.json");
        std::fs::write(&private, recipient.secret_document()).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        let keys = RecipientKeys::load(&private).unwrap();
        let identities = Identity::test_cluster_explicit_with_recipient(
            scope,
            &(1..=count + 2).collect::<Vec<_>>(),
            recipient.recipient,
        );
        let mut trust = identities[0].verifier().public_document().unwrap();
        trust.keys.retain(|k| k.node_id <= count);
        let root = super::super::FoundingRoot {
            version: 1,
            cluster_id: scope.into(),
            founding_keys: trust.clone(),
            configuration: Configuration::fixed(1..=count).unwrap(),
            descriptors: trust
                .keys
                .iter()
                .map(|k| Descriptor {
                    node_id: k.node_id,
                    role: Role::Voter,
                    address: format!("127.0.0.1:{}", 10000 + k.node_id),
                    server_name: format!("node-{}.invalid", k.node_id),
                    certificate_sha384: vec![format!("{:096x}", k.node_id)],
                    machine_key_id: k.key_id.clone(),
                    admission_instance_id: None,
                })
                .collect(),
            identity_policy_sha384: "a".repeat(96),
            minimum_distinct_approvers: 2,
        };
        let pin = root.summary().unwrap().root_sha384;
        let db = Connection::open_in_memory().unwrap();
        crate::schema::initialize(&db).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let initial = crate::state::genesis(&db, &identities[0]).unwrap();
        crate::audit::pin_policy(&db, &identities[0], cipher, true).unwrap();
        let policy = crate::state::advance(&db, &identities[0], &initial)
            .unwrap()
            .after;
        db.execute_batch(crate::schema::CLUSTER).unwrap();
        db.execute("INSERT INTO cluster_state VALUES(1,0,0,'')", [])
            .unwrap();
        Applied::initialize(&db, &root.configuration).unwrap();
        db.execute(
            "INSERT INTO cluster_authority VALUES(1,1,?1,?2)",
            rusqlite::params![pin, root.encode().unwrap()],
        )
        .unwrap();
        Current::initialize(&db, &root).unwrap();
        durable::Stored::initialize_genesis(&db, &root).unwrap();
        crate::state::advance(&db, &identities[0], &policy).unwrap();
        db.execute_batch("COMMIT").unwrap();
        Fixture {
            db,
            identities,
            pin,
            keys,
            _directory: directory,
        }
    }
    #[test]
    fn authorization_generation_membership_preparation_refuses_stale_intents() {
        let f = fixture(3, StorageCipher::default());
        f.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let stale = input(
            &f.db,
            &f.pin,
            &f.identities,
            Action::AdmitLearner { node_id: 4 },
        );
        let before = crate::state::verify(&f.db, f.identities[0].verifier()).unwrap();
        let event = serde_json::json!({"operation":"identity_policy","state":"revoked","authorization_generation":1});
        let envelope = Envelope::seal(
            &f.identities[0],
            f.identities[0].audit_recipient(),
            StorageCipher::default(),
            Stream::Replicated,
            1,
            &event,
        )
        .unwrap();
        f.db.execute(
            "INSERT INTO audit(sequence,event) VALUES(1,?1)",
            [String::from_utf8(envelope.encode().unwrap()).unwrap()],
        )
        .unwrap();
        f.db.execute_batch("UPDATE authorization_state SET generation=1;UPDATE cluster_state SET version=1,applied=1").unwrap();
        crate::state::advance(&f.db, &f.identities[0], &before).unwrap();
        f.db.execute_batch("COMMIT").unwrap();
        let model = copy(&f.db);
        model.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(Prepared::prepare_in_model(&model, &f.pin, &f.identities[0], stale).is_err());
        let fresh = copy(&f.db);
        fresh.execute_batch("BEGIN IMMEDIATE").unwrap();
        let input = input(
            &fresh,
            &f.pin,
            &f.identities,
            Action::AdmitLearner { node_id: 4 },
        );
        let packet = Prepared::prepare_in_model(&fresh, &f.pin, &f.identities[0], input).unwrap();
        assert_eq!(
            packet.revision.intent().context().authorization_generation,
            1
        );
    }
    fn copy(db: &Connection) -> Connection {
        let mut model = Connection::open_in_memory().unwrap();
        rusqlite::backup::Backup::new(db, &mut model)
            .unwrap()
            .run_to_completion(128, std::time::Duration::ZERO, None)
            .unwrap();
        model
    }
    pub(crate) fn input(
        db: &Connection,
        pin: &str,
        ids: &[Arc<Identity>],
        action: Action,
    ) -> Preparation {
        let source = Source::load(db, pin).unwrap();
        let candidate = super::super::successor::tests::candidate(&source.effective, action, ids);
        input_candidate(db, pin, ids, candidate)
    }
    pub(crate) fn input_candidate(
        db: &Connection,
        pin: &str,
        ids: &[Arc<Identity>],
        candidate: super::super::successor::Candidate,
    ) -> Preparation {
        let source = Source::load(db, pin).unwrap();
        let context = source
            .effective
            .approval_context(
                &candidate,
                source.policy.clone(),
                source.generation,
                1,
                source.authorization_generation,
            )
            .unwrap();
        let intent = Intent::prepare(context, candidate.plan().clone()).unwrap();
        let approvals = (1..=2)
            .map(|id| Assertion {
                operator_id: format!("operator-{id}"),
                subject_sha384: format!("{id:096x}"),
                credential_id_sha384: format!("{:096x}", id + 32),
                custodian_slot: id,
                credential_expires_at: crate::identity::now() + 900,
                intent_sha384: intent.digest().unwrap(),
            })
            .collect();
        let possession = match candidate.plan().input().action {
            Action::AdmitLearner { node_id } => Some(
                candidate
                    .possession(ids.iter().find(|i| i.node_id() == node_id).unwrap())
                    .unwrap(),
            ),
            _ => None,
        };
        Preparation {
            candidate,
            intent,
            approvals,
            possession,
            learner_readiness: vec![],
            raft_term: 2,
            audit_limits: None,
        }
    }
    fn packet(f: &Fixture, action: Action, signer: usize) -> Prepared {
        let model = copy(&f.db);
        model.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut request = input(&model, &f.pin, &f.identities, action);
        if !request
            .candidate
            .plan()
            .input()
            .action
            .learner_targets()
            .is_empty()
        {
            let source = Source::load(&model, &f.pin).unwrap();
            request.learner_readiness = super::super::successor::tests::promotion_readiness(
                &source.effective,
                &request.candidate,
                &request.intent,
                &Boundary {
                    applied_index: source.applied + 1,
                    raft_term: request.raft_term,
                    application_version: source.version + 1,
                    state_sequence: source.head.stamp().sequence + 1,
                    audit_sequence: audit_sequence(&model).unwrap(),
                    completion_audit_sha384: "a".repeat(96),
                },
                source.head.stamp(),
                &f.identities,
                &f.identities[signer],
            );
        }
        Prepared::prepare_in_model(&model, &f.pin, &f.identities[signer], request).unwrap()
    }
    pub(crate) fn staged_learner_entry() -> Entry {
        let f = fixture(3, StorageCipher::default());
        packet(&f, Action::AdmitLearner { node_id: 4 }, 0)
            .entry()
            .unwrap()
    }
    fn apply(f: &Fixture, packet: &Prepared) -> Receipt {
        f.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let result = Prepared::apply_committed_in(&f.db, &f.pin, &packet.entry().unwrap()).unwrap();
        f.db.execute_batch("COMMIT").unwrap();
        result
    }
    #[test]
    fn typed_removal_and_replacement_converge_with_derived_revocations() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            for count in [3, 5] {
                let f = fixture(count, cipher);
                let replica = copy(&f.db);
                let actions = if count == 3 {
                    vec![
                        Action::AdmitLearner { node_id: 4 },
                        Action::ReplaceVoter {
                            old_node_id: 1,
                            learner_node_id: 4,
                        },
                        Action::CompleteReplacement {},
                    ]
                } else {
                    vec![
                        Action::RemoveVoters {
                            node_ids: vec![4, 5],
                        },
                        Action::CompleteRemoval {},
                    ]
                };
                for action in actions {
                    let packet = packet(&f, action, 0);
                    let receipt = apply(&f, &packet);
                    replica.execute_batch("BEGIN IMMEDIATE").unwrap();
                    let other =
                        Prepared::apply_committed_in(&replica, &f.pin, &packet.entry().unwrap())
                            .unwrap();
                    replica.execute_batch("COMMIT").unwrap();
                    assert_eq!(receipt, other);
                    f.db.execute_batch("BEGIN DEFERRED").unwrap();
                    replica.execute_batch("BEGIN DEFERRED").unwrap();
                    let current = Source::load(&f.db, &f.pin).unwrap();
                    let copied = Source::load(&replica, &f.pin).unwrap();
                    assert_eq!(current.head.stamp(), copied.head.stamp());
                    assert_eq!(
                        receipt.audit_sequence,
                        packet.revision.boundary().audit_sequence
                    );
                    verify_shared_audit(&f.db, current.effective.verifier()).unwrap();
                    f.db.execute_batch("ROLLBACK").unwrap();
                    replica.execute_batch("ROLLBACK").unwrap();
                }
                f.db.execute_batch("BEGIN DEFERRED").unwrap();
                let current = Source::load(&f.db, &f.pin).unwrap();
                let public = current.effective.verifier().public_document().unwrap();
                let expected = if count == 3 { vec![1] } else { vec![4, 5] };
                assert_eq!(current.effective.current_view().retired_node_ids, expected);
                for node in expected {
                    let key = public.keys.iter().find(|key| key.node_id == node).unwrap();
                    assert!(!key.active);
                    assert!(!key
                        .purposes
                        .as_ref()
                        .unwrap()
                        .contains(&Purpose::LocalAudit));
                    assert!(key.bounds.values().all(|range| range.through.is_some()));
                }
                f.db.execute_batch("ROLLBACK").unwrap();
            }
        }
    }

    #[test]
    fn atomic_promotion_records_converge_and_preserve_the_pinned_head() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let f = fixture(3, cipher);
            let follower = copy(&f.db);
            for action in [
                Action::AdmitLearner { node_id: 4 },
                Action::AdmitLearner { node_id: 5 },
                Action::PromoteLearners {
                    node_ids: vec![4, 5],
                },
                Action::CompletePromotion {},
            ] {
                let packet = packet(&f, action, 0);
                let receipt = apply(&f, &packet);
                follower.execute_batch("BEGIN IMMEDIATE").unwrap();
                let other =
                    Prepared::apply_committed_in(&follower, &f.pin, &packet.entry().unwrap())
                        .unwrap();
                assert_eq!(receipt, other);
                follower.execute_batch("COMMIT").unwrap();
                f.db.execute_batch("BEGIN DEFERRED").unwrap();
                follower.execute_batch("BEGIN DEFERRED").unwrap();
                let source = Source::load(&f.db, &f.pin).unwrap();
                let replica = Source::load(&follower, &f.pin).unwrap();
                assert_eq!(source.head.stamp(), replica.head.stamp());
                assert!(source.effective.current_view().retired_node_ids.is_empty());
                f.db.execute_batch("ROLLBACK").unwrap();
                follower.execute_batch("ROLLBACK").unwrap();
            }
            f.db.execute_batch("BEGIN DEFERRED").unwrap();
            let source = Source::load(&f.db, &f.pin).unwrap();
            let roles = source.effective.current_view().configuration.to_raft();
            assert_eq!(roles.voters, [1, 2, 3, 4, 5]);
            assert!(roles.voters_outgoing.is_empty());
            f.db.execute_batch("ROLLBACK").unwrap();
        }
    }

    #[test]
    fn retained_membership_packet_rejects_audit_substitution_on_retry() {
        let f = fixture(3, StorageCipher::default());
        let packet = packet(&f, Action::AdmitLearner { node_id: 4 }, 0);
        let model = copy(&f.db);
        model.execute_batch("BEGIN IMMEDIATE").unwrap();
        let input = input(
            &model,
            &f.pin,
            &f.identities,
            Action::AdmitLearner { node_id: 4 },
        );
        let other = Prepared::prepare_in_model(&model, &f.pin, &f.identities[0], input).unwrap();
        let receipt = apply(&f, &packet);
        let mut altered = packet.clone();
        altered.audit = other.audit;
        f.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(Prepared::apply_committed_in(&f.db, &f.pin, &altered.entry().unwrap()).is_err());
        assert_eq!(
            retained_outcome(&f.db, &f.pin, receipt.operation_id()).unwrap(),
            Some(receipt)
        );
        f.db.execute_batch("ROLLBACK").unwrap();
    }
    pub(crate) fn example_receipt() -> Receipt {
        let f = fixture(3, StorageCipher::default());
        let packet = packet(&f, Action::AdmitLearner { node_id: 4 }, 0);
        apply(&f, &packet)
    }
    fn stamp(f: &Fixture) -> Stamp {
        f.db.execute_batch("BEGIN DEFERRED").unwrap();
        let source = Source::load(&f.db, &f.pin).unwrap();
        f.db.execute_batch("ROLLBACK").unwrap();
        source.head.stamp()
    }
    #[test]
    fn atomic_replacement_converges_across_replicas_ciphers_and_joint_phases() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            for count in [3, 5] {
                let f = fixture(count, cipher);
                let follower = copy(&f.db);
                let config = raft::Config {
                    id: 2,
                    election_tick: 10,
                    heartbeat_tick: 1,
                    ..Default::default()
                };
                let storage = raft::storage::MemStorage::new_with_conf_state(
                    Configuration::fixed(1..=count).unwrap().to_raft(),
                );
                let mut raft = raft::RawNode::new(
                    &config,
                    storage,
                    &slog::Logger::root(slog::Discard, slog::o!()),
                )
                .unwrap();
                for (phase, action) in [
                    Action::AdmitLearner { node_id: count + 1 },
                    Action::EnterJoint {
                        voters: (2..=count + 1).collect(),
                    },
                    Action::LeaveJoint {},
                ]
                .into_iter()
                .enumerate()
                {
                    let packet = packet(&f, action, 0);
                    let before = stamp(&f);
                    let receipt = apply(&f, &packet);
                    follower.execute_batch("BEGIN IMMEDIATE").unwrap();
                    let replicated =
                        Prepared::apply_committed_in(&follower, &f.pin, &packet.entry().unwrap())
                            .unwrap();
                    follower.execute_batch("COMMIT").unwrap();
                    assert_eq!(receipt, replicated);
                    assert_eq!(receipt.revision, phase as u64 + 1);
                    assert_eq!(receipt.before, before);
                    let change =
                        ConfChangeV2::decode(packet.entry().unwrap().data.as_slice()).unwrap();
                    let applied =
                        Configuration::from_raft(&raft.apply_conf_change(&change).unwrap())
                            .unwrap();
                    f.db.execute_batch("BEGIN DEFERRED").unwrap();
                    follower.execute_batch("BEGIN DEFERRED").unwrap();
                    let source = Source::load(&f.db, &f.pin).unwrap();
                    let other = Source::load(&follower, &f.pin).unwrap();
                    assert_eq!(source.head.stamp(), other.head.stamp());
                    assert_eq!(source.effective.current_view().configuration, applied);
                    assert_eq!(source.version + 2, source.head.stamp().sequence);
                    let encoded: String =
                        f.db.query_row(
                            "SELECT event FROM audit WHERE sequence=?1",
                            [receipt.audit_sequence as i64],
                            |r| r.get(0),
                        )
                        .unwrap();
                    let plaintext = Envelope::parse(encoded.as_bytes())
                        .unwrap()
                        .open(source.effective.verifier(), &f.keys)
                        .unwrap();
                    let event: serde_json::Value = serde_json::from_slice(&plaintext).unwrap();
                    assert_eq!(event["operation"], "cluster_membership");
                    assert_eq!(event["intent_sha384"], receipt.intent_sha384);
                    assert_eq!(
                        retained_outcome(&f.db, &f.pin, receipt.operation_id()).unwrap(),
                        Some(receipt.clone())
                    );
                    f.db.execute_batch("ROLLBACK").unwrap();
                    follower.execute_batch("ROLLBACK").unwrap();
                    let committed = stamp(&f);
                    assert_eq!(apply(&f, &packet), receipt);
                    assert_eq!(stamp(&f), committed);
                    assert_eq!(
                        f.db.query_row("SELECT count(*) FROM audit", [], |r| r.get::<_, i64>(0))
                            .unwrap(),
                        phase as i64 + 1
                    );
                }
                f.db.execute_batch("BEGIN DEFERRED").unwrap();
                let source = Source::load(&f.db, &f.pin).unwrap();
                assert_eq!(source.effective.current_view().retired_node_ids, [1]);
                assert!(source
                    .effective
                    .current_view()
                    .require_genesis(&source.root)
                    .is_err());
                f.db.execute_batch("ROLLBACK").unwrap();
            }
        }
    }
    #[test]
    fn apply_failure_rolls_back_audit_receipt_configuration_chain_view_and_head() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        for failed in ["cluster_membership_receipts", "logical_state"] {
            let mut f = fixture(3, StorageCipher::default());
            let packet = packet(&f, Action::AdmitLearner { node_id: 4 }, 0);
            let original = stamp(&f);
            f.db.authorizer(Some(move |context: AuthContext<'_>| match context.action {
                AuthAction::Insert { table_name } | AuthAction::Update { table_name, .. }
                    if table_name == failed =>
                {
                    Authorization::Deny
                }
                _ => Authorization::Allow,
            }))
            .unwrap();
            f.db.execute_batch("BEGIN IMMEDIATE").unwrap();
            assert!(Prepared::apply_committed_in(&f.db, &f.pin, &packet.entry().unwrap()).is_err());
            let restored = Source::load(&f.db, &f.pin).unwrap();
            assert_eq!(restored.head.stamp(), original);
            assert_eq!(restored.effective.revision(), 0);
            assert_eq!(restored.applied, 0);
            assert_eq!(
                f.db.query_row("SELECT count(*) FROM audit", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                0
            );
            f.db.execute_batch("COMMIT").unwrap();
            f.db.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
                .unwrap();
            assert_eq!(stamp(&f), original);
        }
    }
    #[test]
    fn outer_commit_failure_keeps_the_operation_unpublished_and_retryable() {
        let mut f = fixture(3, StorageCipher::default());
        let packet = packet(&f, Action::AdmitLearner { node_id: 4 }, 0);
        let original = stamp(&f);
        f.db.commit_hook(Some(|| true)).unwrap();
        f.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let staged = Prepared::apply_committed_in(&f.db, &f.pin, &packet.entry().unwrap()).unwrap();
        assert!(f.db.execute_batch("COMMIT").is_err());
        f.db.commit_hook(None::<fn() -> bool>).unwrap();
        if !f.db.is_autocommit() {
            f.db.execute_batch("ROLLBACK").unwrap();
        }
        assert_eq!(stamp(&f), original);
        f.db.execute_batch("BEGIN DEFERRED").unwrap();
        assert!(retained_outcome(&f.db, &f.pin, staged.operation_id())
            .unwrap()
            .is_none());
        f.db.execute_batch("ROLLBACK").unwrap();
        assert_eq!(apply(&f, &packet), staged);
    }
    #[test]
    fn entry_binding_rejects_changed_term_index_configuration_and_stale_state() {
        let f = fixture(3, StorageCipher::default());
        let packet = packet(&f, Action::AdmitLearner { node_id: 4 }, 0);
        let entry = packet.entry().unwrap();
        for kind in 0..5 {
            let mut bad = entry.clone();
            match kind {
                0 => bad.term += 1,
                1 => bad.index += 1,
                2 => bad.entry_type = EntryType::EntryNormal as i32,
                3 => bad.context = vec![1],
                _ => {
                    let mut cc = ConfChangeV2::decode(bad.data.as_slice()).unwrap();
                    cc.changes[0].node_id = 99;
                    bad.data = cc.encode_to_vec();
                }
            }
            assert!(Prepared::from_entry(&bad).is_err());
        }
        let mut value = serde_json::to_value(&packet).unwrap();
        value["revision"]["intent"]["context"]["membership_revision"] = u64::MAX.into();
        let oversized: Prepared = serde_json::from_value(value).unwrap();
        f.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(Prepared::apply_committed_in(&f.db, &f.pin, &oversized.entry().unwrap()).is_err());
        f.db.execute_batch("COMMIT").unwrap();
        f.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let source = Source::load(&f.db, &f.pin).unwrap();
        f.db.execute(
            "UPDATE cluster_state SET version=1,applied=1,identity_policy=?1",
            ["f".repeat(96)],
        )
        .unwrap();
        crate::state::advance_with_trust(
            &f.db,
            &f.identities[0],
            source.effective.verifier(),
            &source.head,
        )
        .unwrap();
        f.db.execute_batch("COMMIT").unwrap();
        let changed = stamp(&f);
        f.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(Prepared::apply_committed_in(&f.db, &f.pin, &entry).is_err());
        f.db.execute_batch("COMMIT").unwrap();
        assert_eq!(stamp(&f), changed);
    }
    #[test]
    fn removal_cannot_invalidate_retained_shared_audit_history() {
        let f = fixture(3, StorageCipher::default());
        for action in [
            Action::AdmitLearner { node_id: 4 },
            Action::EnterJoint {
                voters: vec![2, 3, 4],
            },
        ] {
            let packet = packet(&f, action, 0);
            apply(&f, &packet);
        }
        let model = copy(&f.db);
        model.execute_batch("BEGIN IMMEDIATE").unwrap();
        let input = input(&model, &f.pin, &f.identities, Action::LeaveJoint {});
        let packet = Prepared::prepare_in_model(&model, &f.pin, &f.identities[1], input).unwrap();
        let current = Source::load(&model, &f.pin).unwrap();
        let keys = current.effective.verifier().public_document().unwrap();
        let retired = keys.keys.iter().find(|key| key.node_id == 1).unwrap();
        assert!(!retired.active);
        assert_eq!(
            retired.bounds[&Purpose::AuditEvent].through,
            Some(packet.revision.boundary().audit_sequence)
        );
        assert!(!retired.bounds.contains_key(&Purpose::LocalAudit));
        assert!(!retired.bounds.contains_key(&Purpose::LocalAuditState));
        verify_shared_audit(&model, current.effective.verifier()).unwrap();
        let local = f.identities[0]
            .sign(Purpose::LocalAudit, 1_000_000, b"independent archive")
            .unwrap();
        f.identities[0]
            .verifier()
            .verify(
                Purpose::LocalAudit,
                1_000_000,
                b"independent archive",
                &local,
            )
            .unwrap();
        assert!(current
            .effective
            .verifier()
            .verify(
                Purpose::LocalAudit,
                1_000_000,
                b"independent archive",
                &local
            )
            .is_err());
    }
    #[test]
    fn missing_retained_receipt_is_not_reported_as_rollback_even_with_a_new_head() {
        let backwards = fixture(3, StorageCipher::default());
        backwards.db.execute_batch("BEGIN DEFERRED").unwrap();
        let genesis = Source::load(&backwards.db, &backwards.pin).unwrap().head;
        backwards.db.execute_batch("ROLLBACK").unwrap();
        let first = packet(&backwards, Action::AdmitLearner { node_id: 4 }, 0);
        let committed = apply(&backwards, &first);
        backwards.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        backwards
            .db
            .execute("UPDATE cluster_state SET version=0", [])
            .unwrap();
        backwards
            .db
            .execute(
                "UPDATE logical_state SET head=?1 WHERE singleton=1",
                [serde_json::to_string(&genesis).unwrap()],
            )
            .unwrap();
        crate::state::reattest(&backwards.db, &backwards.identities[0], &genesis).unwrap();
        backwards.db.execute_batch("COMMIT;BEGIN DEFERRED").unwrap();
        assert!(retained_outcome(&backwards.db, &backwards.pin, committed.operation_id()).is_err());
        backwards.db.execute_batch("ROLLBACK").unwrap();
        let f = fixture(3, StorageCipher::default());
        let packet = packet(&f, Action::AdmitLearner { node_id: 4 }, 0);
        let receipt = apply(&f, &packet);
        f.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let source = Source::load(&f.db, &f.pin).unwrap();
        f.db.execute("DELETE FROM cluster_membership_receipts", [])
            .unwrap();
        f.db.execute(
            "UPDATE cluster_state SET version=version+1,applied=applied+1",
            [],
        )
        .unwrap();
        crate::state::advance_with_trust(
            &f.db,
            &f.identities[0],
            source.effective.verifier(),
            &source.head,
        )
        .unwrap();
        f.db.execute_batch("COMMIT").unwrap();
        f.db.execute_batch("BEGIN DEFERRED").unwrap();
        assert!(retained_outcome(&f.db, &f.pin, receipt.operation_id()).is_err());
        f.db.execute_batch("ROLLBACK").unwrap();
    }
}
