//! Service-image authority transformation with independent permitted-change
//! verification. No customer unseal key, storage key or retained SQL is used.
use super::*;
use crate::{
    cluster::{RaftPreservation, RaftRollover},
    integrity::Identity,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePreservation {
    pub before_guard_sha384: String,
    pub after_guard_sha384: String,
    pub before_instance_id: String,
    pub after_instance_id: String,
    pub logical_sequence: u64,
    pub before_content_sha384: String,
    pub after_content_sha384: String,
    pub predecessor_head_sha384: String,
    pub raft: Option<RaftPreservation>,
}
pub(crate) struct RaftInput<'a> {
    pub files: &'a RaftFiles,
    pub log: &'a [u8],
    pub node_lock: &'a [u8],
}
pub(crate) struct RaftOutput<'a> {
    pub log: &'a [u8],
    pub node_lock: &'a [u8],
    pub predecessor_snapshot: &'a [u8],
}
pub(crate) struct ServiceRollover<'a> {
    pub scope: &'a str,
    pub node: u64,
    pub context: &'a Context,
    pub anchor: &'a [u8],
    pub guard: &'a [u8],
    pub operation: &'a str,
    pub epoch: u64,
    pub database: &'a [u8],
    pub raft: Option<RaftInput<'a>>,
}
pub(crate) struct ServiceTransformation {
    pub anchor: Vec<u8>,
    pub guard: Vec<u8>,
    pub database: Vec<u8>,
    pub raft: Option<crate::cluster::ServiceRaftTransformation>,
    pub preservation: ServicePreservation,
}
impl ServiceRollover<'_> {
    fn predecessor(
        &self,
    ) -> Result<(
        Connection,
        crate::state::Head,
        crate::admission::ServiceAnchor,
    )> {
        let header = crate::admission::parse_service_anchor(self.anchor, self.scope, self.node)?;
        let guard = crate::admission::Guard::parse(self.guard)?;
        let keys = self.context.keys(self.scope)?;
        guard.bind(
            &header.admission,
            self.anchor,
            &keys.current,
            &keys.recipient_id,
        )?;
        guard.verify(&keys.successor, false)?;
        guard.require_active_predecessor()?;
        if let Some(raft) = &self.raft {
            if raft.node_lock != crate::admission::node_anchor(&header.admission)? {
                return Err("service transformation predecessor Raft anchor mismatch");
            }
        }
        let before = memory_database(self.database.to_vec())?;
        let head = service(
            &before,
            self.context,
            self.scope,
            self.node,
            self.raft.is_some(),
            true,
        )?;
        Ok((before, head, header))
    }
    fn rebind_cursor(&self, db: &Connection) -> Result<()> {
        if let Some(cursor) = crate::audit_outbox::cursor(db)? {
            let receiver = self.context.keys(cursor.receiver_scope())?;
            let next = cursor.rollover_receiver(&receiver.current, &receiver.successor)?;
            let mut encoded =
                serde_json::to_string(&next).map_err(|_| "transformed cursor encoding failed")?;
            let padding = crate::audit_delivery::MAX_CURSOR_BYTES
                .checked_sub(encoded.len())
                .ok_or("transformed cursor exceeds bounds")?;
            encoded.extend(std::iter::repeat_n(' ', padding));
            let changed = db
                .execute(
                    "UPDATE audit_delivery_cursor SET cursor=?1 WHERE singleton=1",
                    [encoded],
                )
                .map_err(|_| "transformed cursor update failed")?;
            if changed != 1 {
                return Err("transformed cursor is missing");
            }
        }
        Ok(())
    }
    pub(crate) fn transform(&self, signer: &Identity) -> Result<ServiceTransformation> {
        let keys = self.context.keys(self.scope)?;
        if signer.scope() != self.scope
            || signer.node_id() != self.node
            || signer.verifier().trust_digest() != keys.successor.trust_digest()
            || signer.audit_recipient().id() != keys.recipient_id
        {
            return Err("service transformation signer is not the successor node owner");
        }
        let (before, head, before_header) = self.predecessor()?;
        let binding = crate::admission::Binding::new(crate::admission::Kind::Service, signer)?;
        let header = crate::admission::ServiceAnchor {
            version: 2,
            admission: binding.clone(),
        };
        let anchor = serde_json::to_vec(&header)
            .map_err(|_| "transformed service anchor encoding failed")?;
        let guard = crate::admission::Guard::staged(
            binding,
            &anchor,
            signer,
            self.epoch,
            self.operation,
            self.guard,
        )?
        .encode()?;
        let image = {
            let mut changed = writable_copy(&before)?;
            self.rebind_cursor(&changed)?;
            crate::state::reattest(&changed, signer, &head)?;
            service(
                &changed,
                &self.context.successor_view()?,
                self.scope,
                self.node,
                self.raft.is_some(),
                true,
            )?;
            changed
                .execute_batch("COMMIT")
                .map_err(|_| "service transformation memory commit failed")?;
            let image = changed
                .serialize("main")
                .map_err(|_| "service transformation serialization failed")?
                .to_vec();
            if image.len() as u64 > MAX_FILE_BYTES {
                return Err("transformed service image exceeds byte bounds");
            }
            image
        };
        let raft = self
            .raft
            .as_ref()
            .map(|input| {
                RaftRollover {
                    application_before: &before,
                    head_before: &head,
                    application_after: &image,
                    log_before: input.log,
                    files: input.files,
                    context: self.context,
                    scope: self.scope,
                    node: self.node,
                    before_binding: &before_header.admission,
                    after_binding: &header.admission,
                }
                .transform(signer)
            })
            .transpose()?;
        let preservation = self.verify(
            &anchor,
            &guard,
            &image,
            raft.as_ref().map(|r| RaftOutput {
                log: &r.log,
                node_lock: &r.node_lock,
                predecessor_snapshot: &r.predecessor_snapshot,
            }),
        )?;
        if raft.as_ref().map(|r| &r.preservation) != preservation.raft.as_ref() {
            return Err("service and Raft preservation results differ");
        }
        Ok(ServiceTransformation {
            anchor,
            guard,
            database: image,
            raft,
            preservation,
        })
    }
    pub(crate) fn verify(
        &self,
        anchor: &[u8],
        guard: &[u8],
        image: &[u8],
        raft: Option<RaftOutput<'_>>,
    ) -> Result<ServicePreservation> {
        let (before, before_head, before_header) = self.predecessor()?;
        let header = crate::admission::parse_service_anchor(anchor, self.scope, self.node)?;
        let next = crate::admission::Guard::parse(guard)?;
        if next.content.binding != header.admission {
            return Err("transformed service guard binding mismatch");
        }
        next.verify_staged(
            self.guard,
            anchor,
            &self.context.keys(self.scope)?.successor,
            &self.context.keys(self.scope)?.recipient_id,
            self.epoch,
            self.operation,
        )?;
        let expected = writable_copy(&before)?;
        self.rebind_cursor(&expected)?;
        let expected_digest = crate::state::content_digest(&expected)?;
        let after = memory_database(image.to_vec())?;
        let context = self.context.successor_view()?;
        let after_head = crate::state::verify_reattested(
            &after,
            &context.keys(self.scope)?.current,
            self.node,
            &before_head,
            &expected_digest,
        )?;
        service(
            &after,
            &context,
            self.scope,
            self.node,
            self.raft.is_some(),
            true,
        )?;
        let raft = match (&self.raft, raft) {
            (None, None) => None,
            (Some(input), Some(output)) => {
                if output.node_lock != crate::admission::node_anchor(&header.admission)? {
                    return Err("service transformation successor Raft anchor mismatch");
                }
                let before_applied: i64 = before
                    .query_row(
                        "SELECT applied FROM cluster_state WHERE singleton=1",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|_| "service applied index unavailable")?;
                let after_applied: i64 = after
                    .query_row(
                        "SELECT applied FROM cluster_state WHERE singleton=1",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|_| "transformed service applied index unavailable")?;
                if before_applied != after_applied {
                    return Err("service transformation changed applied index");
                }
                Some(
                    RaftRollover {
                        application_before: &before,
                        head_before: &before_head,
                        application_after: image,
                        log_before: input.log,
                        files: input.files,
                        context: self.context,
                        scope: self.scope,
                        node: self.node,
                        before_binding: &before_header.admission,
                        after_binding: &header.admission,
                    }
                    .verify(output.log, output.predecessor_snapshot)?,
                )
            }
            _ => return Err("service transformation cluster artifact set mismatch"),
        };
        Ok(ServicePreservation {
            before_guard_sha384: crate::identity::fingerprint(self.guard),
            after_guard_sha384: crate::identity::fingerprint(guard),
            before_instance_id: before_header.admission.instance_id,
            after_instance_id: header.admission.instance_id,
            logical_sequence: before_head.stamp().sequence,
            before_content_sha384: before_head.stamp().digest,
            after_content_sha384: after_head.stamp().digest,
            predecessor_head_sha384: witness::digest(&(
                "keyloom:service-rollover-predecessor-head:v1",
                &before_head,
            ))?,
            raft,
        })
    }
}
