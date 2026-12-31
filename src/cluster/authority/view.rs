//! Durable current membership, distinct from its immutable founding document.
//! Online transition capabilities are reported separately from stored state.
use super::{Descriptor, FoundingRoot, MAX_BYTES};
use crate::cluster::{membership::Configuration, Result};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Current {
    pub(super) format: u32,
    pub(super) root_sha384: String,
    pub(super) revision: u64,
    pub(super) predecessor_sha384: Option<String>,
    pub(super) machine_trust_sha384: String,
    pub(super) transition_sha384: Option<String>,
    pub(super) key_epoch: u64,
    pub(super) minimum_distinct_approvers: u8,
    pub(super) configuration: Configuration,
    pub(super) configuration_index: u64,
    pub(super) members: Vec<Descriptor>,
    pub(super) retired_node_ids: Vec<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub cluster_id: String,
    pub mode: String,
    pub snapshot: String,
    pub local_node: u64,
    pub applied_index: u64,
    pub online_changes_available: bool,
    pub online_actions: Vec<String>,
    pub authority: Option<serde_json::Value>,
    pub configuration: serde_json::Value,
}

impl Current {
    pub(crate) fn readiness_target(&self, node: u64) -> Result<crate::cluster::readiness::Target> {
        let member = self
            .members
            .iter()
            .find(|m| m.node_id == node)
            .ok_or("readiness target is not admitted")?;
        if member.role != super::Role::Learner
            || !self.configuration.to_raft().learners.contains(&node)
        {
            return Err("readiness target is not a learner");
        }
        Ok(crate::cluster::readiness::Target {
            node_id: node,
            machine_key_id: member.machine_key_id.clone(),
            instance_id: member
                .admission_instance_id
                .clone()
                .ok_or("readiness target has no admitted instance")?,
            revision: self.revision,
        })
    }
    pub(super) fn replace(&self, db: &Connection, next: &Self) -> Result<()> {
        if db.is_autocommit()
            || next.format != 2
            || self.root_sha384 != next.root_sha384
            || self.revision.checked_add(1) != Some(next.revision)
            || next.predecessor_sha384.as_ref() != Some(&self.digest()?)
        {
            return Err("membership view replacement context mismatch");
        }
        let changed=db.execute("UPDATE cluster_membership_view SET revision=?1,view_sha384=?2,document=?3 WHERE singleton=1 AND view_sha384=?4",
            rusqlite::params![i64::try_from(next.revision).map_err(|_|"membership revision exhausted")?,next.digest()?,next.encoded()?,self.digest()?])
            .map_err(|_|"membership view replacement failed")?;
        if changed != 1 {
            return Err("membership view replacement inventory mismatch");
        }
        Ok(())
    }
    pub(super) fn genesis(root: &FoundingRoot) -> Result<Self> {
        Ok(Self {
            format: 2,
            root_sha384: root.summary()?.root_sha384,
            revision: 0,
            predecessor_sha384: None,
            machine_trust_sha384: crate::identity::fingerprint(&root.encode_trust()?),
            transition_sha384: None,
            key_epoch: 0,
            minimum_distinct_approvers: root.minimum_distinct_approvers,
            configuration: root.configuration.clone(),
            configuration_index: 0,
            members: root.descriptors.clone(),
            retired_node_ids: vec![],
        })
    }
    pub(crate) fn encoded(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| "membership view encoding unavailable")?;
        if bytes.len() > MAX_BYTES {
            return Err("membership view exceeds byte bound");
        }
        Ok(bytes)
    }
    pub(crate) fn digest(&self) -> Result<String> {
        let mut bytes = b"keyloom:membership-view:v2\0".to_vec();
        bytes.extend(self.encoded()?);
        Ok(crate::identity::fingerprint(&bytes))
    }
    pub(crate) fn initialize(db: &Connection, root: &FoundingRoot) -> Result<()> {
        if db.is_autocommit() {
            return Err("membership initialization requires a transaction");
        }
        let view = Self::genesis(root)?;
        db.execute(
            "INSERT INTO cluster_membership_view VALUES(1,2,0,?1,?2)",
            rusqlite::params![view.digest()?, view.encoded()?],
        )
        .map_err(|_| "membership view initialization failed")?;
        Ok(())
    }
    pub(crate) fn load(db: &Connection) -> Result<Option<Self>> {
        if db.is_autocommit() {
            return Err("membership view read requires a pinned transaction");
        }
        let count: i64 = db
            .query_row("SELECT count(*) FROM cluster_membership_view", [], |r| {
                r.get(0)
            })
            .map_err(|_| "membership view missing")?;
        if !(0..=1).contains(&count) {
            return Err("invalid membership view inventory");
        }
        let row=db.query_row("SELECT format,revision,view_sha384,length(document),document FROM cluster_membership_view WHERE singleton=1",[],|r| {
            if r.get::<_,i64>(0)?!=2 || r.get::<_,i64>(1)?<0 || !(1..=MAX_BYTES as i64).contains(&r.get::<_,i64>(3)?) {return Err(rusqlite::Error::InvalidQuery);}
            Ok((r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,Vec<u8>>(4)?))
        }).optional().map_err(|_|"invalid membership view record")?;
        if row.is_some() != (count == 1) {
            return Err("invalid membership view singleton");
        }
        row.map(|(revision, digest, bytes)| {
            let view: Self =
                serde_json::from_slice(&bytes).map_err(|_| "invalid membership view document")?;
            if view.format != 2
                || view.revision != revision as u64
                || view.encoded() != Ok(bytes)
                || view.digest() != Ok(digest)
            {
                return Err("membership view binding mismatch");
            }
            Ok(view)
        })
        .transpose()
    }
    pub(crate) fn require_genesis(&self, root: &FoundingRoot) -> Result<()> {
        if self != &Self::genesis(root)? {
            return Err("online membership authority revisions are not enabled");
        }
        Ok(())
    }
    pub(crate) fn peers(&self) -> Vec<crate::cluster::Peer> {
        self.members
            .iter()
            .map(|d| crate::cluster::Peer {
                id: d.node_id,
                address: d.address.clone(),
                server_name: d.server_name.clone(),
                certificate_sha384: d.certificate_sha384[0].clone(),
                additional_certificate_sha384: d.certificate_sha384[1..].to_vec(),
            })
            .collect()
    }
    pub(crate) fn status(&self) -> Result<serde_json::Value> {
        let mut value = serde_json::to_value(self).map_err(|_| "membership view unavailable")?;
        value["view_sha384"] = self.digest()?.into();
        Ok(value)
    }
}
