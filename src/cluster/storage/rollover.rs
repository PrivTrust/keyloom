//! Cold same-position checkpoint transformation. Retained entries and voting
//! state values are preserved, not replayed or reinitialized. Local hard-state
//! binding is re-signed by the successor owner. Publication is quarantined.
use super::*;
use crate::integrity::{
    inspection::{memory_database, writable_copy, Context, RaftFiles},
    Identity, Purpose,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaftPreservation {
    pub before_manifest_sha384: String,
    pub before_node_anchor_sha384: String,
    pub after_node_anchor_sha384: String,
    pub after_manifest_sha384: String,
    pub applied_index: u64,
    pub applied_term: u64,
    pub hard_term: u64,
    pub voters: Vec<u64>,
    /// Canonical term/vote/commit protobuf, independent of its local signature.
    pub hard_state_sha384: String,
    pub retained_entries_sha384: String,
    pub predecessor_snapshot_sha384: Option<String>,
    pub checkpoint_snapshot_sha384: String,
}
pub(crate) struct RaftTransformation {
    pub log: Vec<u8>,
    pub node_lock: Vec<u8>,
    pub predecessor_snapshot: Vec<u8>,
    pub preservation: RaftPreservation,
}
pub(crate) struct RaftRollover<'a> {
    pub application_before: &'a Connection,
    pub head_before: &'a crate::state::Head,
    pub application_after: &'a [u8],
    pub log_before: &'a [u8],
    pub files: &'a RaftFiles,
    pub context: &'a Context,
    pub scope: &'a str,
    pub node: u64,
    pub before_binding: &'a crate::admission::Binding,
    pub after_binding: &'a crate::admission::Binding,
}
fn meta(db: &Connection, key: &str, limit: usize) -> Result<Option<Vec<u8>>> {
    sql(db
        .query_row(
            "SELECT length(value),value FROM meta WHERE key=?1",
            [key],
            |r| {
                let len: i64 = r.get(0)?;
                if !(0..=limit as i64).contains(&len) {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                r.get(1)
            },
        )
        .optional())
}
fn entries_digest(db: &Connection) -> Result<String> {
    let mut digest = Sha384::new();
    digest.update(b"keyloom:raft-rollover-retained-entries:v1\0");
    let mut query = sql(db.prepare("SELECT idx,length(data),data FROM entries ORDER BY idx"))?;
    let mut rows = sql(query.query([]))?;
    let mut count = 0u64;
    while let Some(row) = sql(rows.next())? {
        count += 1;
        let length: i64 = sql(row.get(1))?;
        if count > 1_000_000 || !(1..=crate::integrity::MAX_ARTIFACT_BYTES as i64).contains(&length)
        {
            return Err("retained Raft entries exceed bounds");
        }
        let bytes: Vec<u8> = sql(row.get(2))?;
        digest.update(sql(read_index(row))?.to_be_bytes());
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    }
    digest.update(count.to_be_bytes());
    Ok(format!("{:x}", digest.finalize()))
}
impl RaftRollover<'_> {
    fn predecessor(
        &self,
    ) -> Result<(
        Connection,
        crate::integrity::inspection::checkpoint::RaftObservation,
    )> {
        if self.files.config.authority.is_some() {
            return Err("rooted machine transformation requires a verified authority revision");
        }
        let log = memory_database(self.log_before.to_vec())?;
        let observed = inspect_database(
            self.application_before,
            self.head_before,
            self.files,
            self.context,
            &log,
            self.before_binding,
        )?;
        if observed.applied_index == 0
            || observed.applied_term == 0
            || observed.applied_index != observed.commit_index
            || observed.commit_index != observed.last_index
        {
            return Err(
                "Raft transformation requires a positive fully applied checkpoint without a tail",
            );
        }
        Ok((log, observed))
    }
    fn next_files(&self) -> Result<RaftFiles> {
        let mut next = self.files.clone();
        let keys = self.context.keys(self.scope)?;
        next.expected_manifest_sha384 = next.config.manifest_with_trust(
            &self.context.successor_startup(self.scope, self.node)?,
            &keys.successor,
            &keys.recipient_id,
        )?;
        Ok(next)
    }
    fn metadata(&self, index: u64, term: u64) -> Result<raft::eraftpb::SnapshotMetadata> {
        let mut metadata = raft::eraftpb::SnapshotMetadata {
            index,
            term,
            ..Default::default()
        };
        let membership = super::super::membership::Applied::load(self.application_before)?;
        metadata.set_conf_state(membership.configuration().to_raft());
        Ok(metadata)
    }
    pub(crate) fn transform(&self, signer: &Identity) -> Result<RaftTransformation> {
        let keys = self.context.keys(self.scope)?;
        if signer.scope() != self.scope
            || signer.node_id() != self.node
            || signer.verifier().trust_digest() != keys.successor.trust_digest()
            || signer.audit_recipient().id() != keys.recipient_id
        {
            return Err("Raft transformation signer is not the successor node owner");
        }
        if self.application_after.len() > super::super::transport::MAX_FRAME - 4096 {
            return Err("transformed application exceeds snapshot limit");
        }
        let (log, predecessor_snapshot) = {
            let (before, observed) = self.predecessor()?;
            let prior = meta(
                &before,
                "snapshot",
                crate::integrity::MAX_ARTIFACT_BYTES + 65536,
            )?
            .unwrap_or_default();
            let next = self.next_files()?;
            let encoded = meta(&before, "hard", super::super::hard_state::MAX_BYTES)?
                .ok_or("Raft transformation requires signed voting state")?;
            let hard = super::super::hard_state::open(
                &keys.current,
                self.before_binding,
                &self.files.expected_manifest_sha384,
                observed.applied_index,
                &encoded,
            )?
            .state;
            let mut snapshot = Snapshot::default();
            snapshot.set_metadata(self.metadata(observed.applied_index, observed.applied_term)?);
            snapshot.set_data(signer.seal_capsule(
                Purpose::Snapshot,
                observed.applied_index,
                &snapshot.get_metadata().encode_to_vec(),
                self.application_after,
            )?);
            if snapshot.data.len() > super::super::transport::MAX_FRAME - 4096 {
                return Err("transformed snapshot capsule exceeds transport limit");
            }
            let mut changed = writable_copy(&before)?;
            if sql(changed.execute(
                "UPDATE meta SET value=?1 WHERE key='identity'",
                [crate::admission::raft_identity(
                    self.node,
                    &next.expected_manifest_sha384,
                    self.after_binding,
                )?],
            ))? != 1
            {
                return Err("transformed Raft identity is missing");
            }
            sql(changed.execute("INSERT INTO meta(key,value) VALUES('snapshot',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [snapshot.encode_to_vec()]))?;
            sql(changed.execute(
                "UPDATE meta SET value=?1 WHERE key='hard'",
                [super::super::hard_state::seal(
                    signer,
                    &keys.successor,
                    self.after_binding,
                    &next.expected_manifest_sha384,
                    observed.applied_index,
                    &hard,
                )?],
            ))?;
            sql(changed.execute_batch("COMMIT"))?;
            let bytes = sql(changed.serialize("main"))?.to_vec();
            if bytes.len() as u64 > crate::integrity::inspection::MAX_FILE_BYTES {
                return Err("transformed Raft image exceeds byte bounds");
            }
            (bytes, prior)
        };
        let preservation = self.verify(&log, &predecessor_snapshot)?;
        Ok(RaftTransformation {
            log,
            node_lock: crate::admission::node_anchor(self.after_binding)?,
            predecessor_snapshot,
            preservation,
        })
    }
    pub(crate) fn verify(
        &self,
        log_image: &[u8],
        predecessor_snapshot: &[u8],
    ) -> Result<RaftPreservation> {
        let (before, observed) = self.predecessor()?;
        let next = self.next_files()?;
        let context = self.context.successor_view()?;
        let application = memory_database(self.application_after.to_vec())?;
        let head = crate::integrity::inspection::service(
            &application,
            &context,
            self.scope,
            self.node,
            true,
            true,
        )?;
        let after = memory_database(log_image.to_vec())?;
        let verified = inspect_database(
            &application,
            &head,
            &next,
            &context,
            &after,
            self.after_binding,
        )?;
        if verified.applied_index != observed.applied_index
            || verified.commit_index != observed.commit_index
            || verified.last_index != observed.last_index
            || verified.applied_term != observed.applied_term
            || verified.hard_term != observed.hard_term
            || verified.state_version != observed.state_version
            || verified.logical_sequence != observed.logical_sequence
            || verified.logical_digest != head.stamp().digest
        {
            return Err("Raft transformation changed consensus position or application version");
        }
        let hard = meta(&before, "hard", super::super::hard_state::MAX_BYTES)?
            .ok_or("Raft transformation requires durable voting state")?;
        let before_hard = super::super::hard_state::open(
            &self.context.keys(self.scope)?.current,
            self.before_binding,
            &self.files.expected_manifest_sha384,
            observed.applied_index,
            &hard,
        )?
        .state;
        let after_hard = meta(&after, "hard", super::super::hard_state::MAX_BYTES)?
            .ok_or("transformed signed voting state missing")?;
        let after_hard = super::super::hard_state::open_current(
            &self.context.keys(self.scope)?.successor,
            self.after_binding,
            &next.expected_manifest_sha384,
            verified.applied_index,
            &after_hard,
        )?;
        if after_hard.state != before_hard
            || after_hard.authorization_index != observed.applied_index
        {
            return Err("Raft transformation changed durable voting state");
        }
        let retained_entries_sha384 = entries_digest(&before)?;
        if entries_digest(&after)? != retained_entries_sha384 {
            return Err("Raft transformation changed retained entries");
        }
        let prior = meta(
            &before,
            "snapshot",
            crate::integrity::MAX_ARTIFACT_BYTES + 65536,
        )?;
        if prior.as_deref().unwrap_or_default() != predecessor_snapshot {
            return Err("Raft transformation did not preserve predecessor snapshot");
        }
        let encoded = meta(
            &after,
            "snapshot",
            crate::integrity::MAX_ARTIFACT_BYTES + 65536,
        )?
        .ok_or("transformed checkpoint snapshot missing")?;
        let snapshot = Snapshot::decode(encoded.as_slice())
            .map_err(|_| "invalid transformed checkpoint snapshot")?;
        let metadata = self.metadata(observed.applied_index, observed.applied_term)?;
        if snapshot.encode_to_vec() != encoded
            || snapshot.get_metadata() != &metadata
            || snapshot.data.len() > super::super::transport::MAX_FRAME - 4096
        {
            return Err("transformed checkpoint metadata or bounds mismatch");
        }
        let (payload, owner) = self
            .context
            .keys(self.scope)?
            .successor
            .open_current_capsule(
                Purpose::Snapshot,
                metadata.index,
                &metadata.encode_to_vec(),
                &snapshot.data,
            )?;
        if owner != self.node || payload != self.application_after {
            return Err("transformed checkpoint owner or application image mismatch");
        }
        Ok(RaftPreservation {
            before_manifest_sha384: self.files.expected_manifest_sha384.clone(),
            before_node_anchor_sha384: crate::identity::fingerprint(
                &crate::admission::node_anchor(self.before_binding)?,
            ),
            after_node_anchor_sha384: crate::identity::fingerprint(&crate::admission::node_anchor(
                self.after_binding,
            )?),
            after_manifest_sha384: next.expected_manifest_sha384,
            applied_index: observed.applied_index,
            applied_term: observed.applied_term,
            hard_term: observed.hard_term,
            voters: self
                .context
                .keys(self.scope)?
                .successor
                .node_ids()
                .into_iter()
                .collect(),
            hard_state_sha384: crate::identity::fingerprint(&before_hard.encode_to_vec()),
            retained_entries_sha384,
            predecessor_snapshot_sha384: prior.as_ref().map(|v| crate::identity::fingerprint(v)),
            checkpoint_snapshot_sha384: crate::identity::fingerprint(&encoded),
        })
    }
}
