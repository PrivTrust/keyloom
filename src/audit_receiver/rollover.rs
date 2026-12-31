//! Exact, authority-only transformation of a captured receiver archive.
//! The caller supplies separate graph authorization and publishes quarantine.
use super::*;
use crate::integrity::inspection::{memory_database, Context as InspectionContext, MAX_FILE_BYTES};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiverPreservation {
    pub before_instance_id: String,
    pub after_instance_id: String,
    pub before_guard_sha384: String,
    pub before_counter: u64,
    pub after_counter: u64,
    pub records: u64,
    pub envelope_bytes: u64,
    pub inventory_sha384: String,
    pub predecessor_head_sha384: String,
}
pub(crate) struct ReceiverTransformation {
    pub anchor: Vec<u8>,
    pub guard: Vec<u8>,
    pub database: Vec<u8>,
    pub preservation: ReceiverPreservation,
}
pub(crate) struct ReceiverRollover<'a> {
    pub input: Inspection<'a>,
    pub context: &'a InspectionContext,
    pub anchor: &'a [u8],
    pub guard: &'a [u8],
    pub operation: &'a str,
    pub epoch: u64,
    pub database: &'a [u8],
}
impl ReceiverRollover<'_> {
    fn predecessor(&self) -> Result<(Connection, Anchor, Head)> {
        let anchor = inspection_anchor(self.input, self.context, self.anchor)?;
        anchor.admission.validate(
            crate::admission::Kind::Receiver,
            self.input.receiver_scope,
            self.input.receiver_node,
        )?;
        let guard = crate::admission::Guard::parse(self.guard)?;
        let keys = self.context.keys(self.input.receiver_scope)?;
        guard.bind(
            &anchor.admission,
            self.anchor,
            &keys.current,
            &keys.recipient_id,
        )?;
        guard.verify(&keys.successor, false)?;
        guard.require_active_predecessor()?;
        let db = memory_database(self.database.to_vec())?;
        let head = inspection_database(self.input, self.context, &anchor, &db)?;
        Ok((db, anchor, head))
    }
    fn expected(
        &self,
        mut anchor: Anchor,
        before: &Head,
        binding: crate::admission::Binding,
    ) -> Result<(Anchor, Head, ReceiverPreservation)> {
        let source = self.context.keys(self.input.source_scope)?;
        let receiver = self.context.keys(self.input.receiver_scope)?;
        binding.validate(
            crate::admission::Kind::Receiver,
            self.input.receiver_scope,
            self.input.receiver_node,
        )?;
        let before_instance_id = anchor.admission.instance_id.clone();
        let after_instance_id = binding.instance_id.clone();
        anchor.admission = binding;
        anchor.source_trust_sha384 = source.successor.trust_digest().into();
        anchor.receiver_trust_sha384 = receiver.successor.trust_digest().into();
        let mut head = before.clone();
        head.anchor = anchor.clone();
        head.counter = before
            .counter
            .checked_add(1)
            .filter(|v| *v <= i64::MAX as u64)
            .ok_or("receiver rollover counter exhausted")?;
        // A transformation consumes a head counter, not an event allocation or
        // a pruning operation. In particular last_prune remains historical.
        head.continuity.shape(
            anchor.retention.as_ref(),
            head.counter,
            head.records,
            head.envelope_bytes,
        )?;
        let preservation = ReceiverPreservation {
            before_instance_id,
            after_instance_id,
            before_guard_sha384: fingerprint(self.guard),
            before_counter: before.counter,
            after_counter: head.counter,
            records: before.records,
            envelope_bytes: before.envelope_bytes,
            inventory_sha384: before.digest.clone(),
            predecessor_head_sha384: fingerprint(
                &serde_json::to_vec(&("keyloom:receiver-rollover-predecessor-head:v1", before))
                    .map_err(|_| "receiver rollover predecessor encoding failed")?,
            ),
        };
        Ok((anchor, head, preservation))
    }
    pub(crate) fn transform(&self, signer: &Identity) -> Result<ReceiverTransformation> {
        let keys = self.context.keys(self.input.receiver_scope)?;
        if signer.scope() != self.input.receiver_scope
            || signer.node_id() != self.input.receiver_node
            || signer.verifier().trust_digest() != keys.successor.trust_digest()
            || signer.audit_recipient().id() != keys.recipient_id
        {
            return Err("receiver rollover signer differs from successor component owner");
        }
        let (anchor, image) = {
            let (before_db, before_anchor, before_head) = self.predecessor()?;
            let binding = crate::admission::Binding::new(crate::admission::Kind::Receiver, signer)?;
            let (anchor, mut head, _) = self.expected(before_anchor, &before_head, binding)?;
            let mut changed = Connection::open_in_memory()
                .map_err(|_| "receiver rollover memory database unavailable")?;
            {
                let backup = rusqlite::backup::Backup::new(&before_db, &mut changed)
                    .map_err(|_| "receiver rollover memory copy unavailable")?;
                if backup
                    .step(-1)
                    .map_err(|_| "receiver rollover memory copy failed")?
                    != rusqlite::backup::StepResult::Done
                {
                    return Err("receiver rollover memory copy incomplete");
                }
            }
            changed.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=MEMORY; PRAGMA secure_delete=ON; BEGIN IMMEDIATE")
                .map_err(|_| "receiver rollover memory transaction unavailable")?;
            verify_schema(&changed)?;
            let inventory = inventory(&changed, self.input.limits, &head.continuity)?;
            head.proof = signer.sign(
                Purpose::AuditReceiverState,
                head.counter,
                &frame(&anchor, head.counter, &inventory, &head.continuity)?,
            )?;
            let encoded = serde_json::to_string(&head)
                .map_err(|_| "receiver rollover head encoding failed")?;
            if encoded.len() > MAX_HEAD_BYTES {
                return Err("receiver rollover head exceeds byte bounds");
            }
            let rows = changed
                .execute(
                    "UPDATE receiver_state SET head=?1 WHERE singleton=1",
                    [encoded],
                )
                .map_err(|_| "receiver rollover head update failed")?;
            if rows != 1 {
                return Err("receiver rollover head is missing");
            }
            verify_head(&changed, &anchor, self.input.limits, &keys.successor)?;
            changed
                .execute_batch("COMMIT")
                .map_err(|_| "receiver rollover memory commit failed")?;
            let image = changed
                .serialize("main")
                .map_err(|_| "receiver rollover serialization failed")?
                .to_vec();
            if image.len() as u64 > MAX_FILE_BYTES {
                return Err("receiver rollover image exceeds byte bounds");
            }
            (
                serde_json::to_vec(&anchor)
                    .map_err(|_| "receiver rollover anchor encoding failed")?,
                image,
            )
        };
        let header: Anchor =
            serde_json::from_slice(&anchor).map_err(|_| "transformed receiver anchor invalid")?;
        let guard = crate::admission::Guard::staged(
            header.admission,
            &anchor,
            signer,
            self.epoch,
            self.operation,
            self.guard,
        )?
        .encode()?;
        let preservation = self.verify(&anchor, &guard, &image)?;
        Ok(ReceiverTransformation {
            anchor,
            guard,
            database: image,
            preservation,
        })
    }
    pub(crate) fn verify(
        &self,
        anchor_bytes: &[u8],
        guard: &[u8],
        image: &[u8],
    ) -> Result<ReceiverPreservation> {
        if anchor_bytes.len() > 65536 {
            return Err("receiver rollover anchor exceeds byte bounds");
        }
        let (_, before_anchor, before_head) = self.predecessor()?;
        let header: Anchor = serde_json::from_slice(anchor_bytes)
            .map_err(|_| "transformed receiver anchor invalid")?;
        let next = crate::admission::Guard::parse(guard)?;
        if next.content.binding != header.admission {
            return Err("receiver successor guard binding mismatch");
        }
        let keys = self.context.keys(self.input.receiver_scope)?;
        next.verify_staged(
            self.guard,
            anchor_bytes,
            &keys.successor,
            &keys.recipient_id,
            self.epoch,
            self.operation,
        )?;
        let (expected_anchor, expected_head, preservation) =
            self.expected(before_anchor, &before_head, header.admission)?;
        if serde_json::to_vec(&expected_anchor)
            .map_err(|_| "receiver rollover anchor encoding failed")?
            != anchor_bytes
        {
            return Err("receiver rollover changed immutable anchor fields");
        }
        let changed = memory_database(image.to_vec())?;
        let receiver = self.context.keys(self.input.receiver_scope)?;
        let actual = verify_head(
            &changed,
            &expected_anchor,
            self.input.limits,
            &receiver.successor,
        )?;
        if actual.counter != expected_head.counter
            || actual.records != expected_head.records
            || actual.envelope_bytes != expected_head.envelope_bytes
            || actual.digest != expected_head.digest
            || serde_json::to_vec(&actual.continuity)
                .map_err(|_| "receiver rollover continuity encoding failed")?
                != serde_json::to_vec(&expected_head.continuity)
                    .map_err(|_| "receiver rollover continuity encoding failed")?
        {
            return Err("receiver rollover changed preserved archive state");
        }
        receiver.successor.verify_current(
            Purpose::AuditReceiverState,
            actual.counter,
            &frame(
                &actual.anchor,
                actual.counter,
                &Inventory {
                    records: actual.records,
                    envelope_bytes: actual.envelope_bytes,
                    digest: actual.digest.clone(),
                },
                &actual.continuity,
            )?,
            &actual.proof,
        )?;
        inspection_requests(
            &changed,
            self.context.keys(self.input.source_scope)?,
            actual.counter,
        )?;
        crate::integrity::inspection::quick_check(&changed)?;
        Ok(preservation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exhausted_counter_refuses_transformation_without_modifying_captured_bytes() {
        let root = tempfile::tempdir().unwrap();
        let source = Identity::test_cluster("rollover-counter-source", &[1]).remove(0);
        let receiver = Identity::test_cluster_with_recipient(
            "rollover-counter-receiver",
            &[1],
            source.audit_recipient().clone(),
        )
        .remove(0);
        let path = root.path().join("archive.sqlite");
        let limits = Limits {
            records: 4,
            envelope_bytes: 4 * 1024 * 1024,
        };
        let archive =
            Receiver::create(&path, receiver.clone(), source.verifier().clone(), limits).unwrap();
        let database_id = archive.context.anchor.database_id.clone();
        archive.db.execute_batch("BEGIN IMMEDIATE").unwrap();
        archive
            .context
            .write_head(&archive.db, i64::MAX as u64, RetentionState::initial(None))
            .unwrap();
        archive.db.execute_batch("COMMIT").unwrap();
        drop(archive);
        let context = InspectionContext::test_scopes(
            [&source, &receiver]
                .into_iter()
                .map(|identity| crate::integrity::inspection::ScopeKeys {
                    current: identity.verifier().clone(),
                    successor: identity.verifier().clone(),
                    recipient_id: identity.audit_recipient().id().into(),
                })
                .collect(),
        );
        let bytes = std::fs::read(&path).unwrap();
        let anchor = std::fs::read(path.with_extension("audit.lock")).unwrap();
        let guard = std::fs::read(crate::admission::path(&path)).unwrap();
        let operation = "d".repeat(96);
        let rollover = ReceiverRollover {
            input: Inspection {
                database: &path,
                source_scope: source.scope(),
                receiver_scope: receiver.scope(),
                receiver_node: 1,
                limits,
                retention: None,
                expected_database_id: Some(&database_id),
            },
            context: &context,
            anchor: &anchor,
            guard: &guard,
            operation: &operation,
            epoch: 0,
            database: &bytes,
        };
        assert_eq!(
            rollover.transform(&receiver).err(),
            Some("receiver rollover counter exhausted")
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::read(path.with_extension("audit.lock")).unwrap(),
            anchor
        );
    }
}
