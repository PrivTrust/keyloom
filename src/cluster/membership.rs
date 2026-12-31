//! Complete configuration shape, separate from admission and transition policy.
//! Parsing a valid shape grants no permission to join or change the live roster.
use super::Result;
use prost::Message;
use raft::eraftpb::ConfState;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_MEMBERS: usize = 16;
pub mod planning;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    voters: Vec<u64>,
    learners: Vec<u64>,
    voters_outgoing: Vec<u64>,
    learners_next: Vec<u64>,
    auto_leave: bool,
}

fn set(ids: &[u64]) -> Result<BTreeSet<u64>> {
    if ids.len() > MAX_MEMBERS || ids.contains(&0) {
        return Err("invalid Raft membership identifiers");
    }
    let set = ids.iter().copied().collect::<BTreeSet<_>>();
    if set.len() != ids.len() {
        return Err("duplicate Raft membership identifier");
    }
    Ok(set)
}

impl Configuration {
    pub(super) fn contains(&self, node: u64) -> bool {
        self.voters.contains(&node)
            || self.voters_outgoing.contains(&node)
            || self.learners.contains(&node)
            || self.learners_next.contains(&node)
    }

    fn encoded(&self) -> Vec<u8> {
        self.to_raft().encode_to_vec()
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 1024 {
            return Err("Raft configuration exceeds byte bound");
        }
        let decoded =
            ConfState::decode(bytes).map_err(|_| "invalid Raft configuration encoding")?;
        let configuration = Self::from_raft(&decoded)?;
        if configuration.encoded() != bytes {
            return Err("noncanonical Raft configuration encoding");
        }
        Ok(configuration)
    }
    pub(super) fn from_raft(state: &ConfState) -> Result<Self> {
        let voters = set(&state.voters)?;
        let learners = set(&state.learners)?;
        let outgoing = set(&state.voters_outgoing)?;
        let next = set(&state.learners_next)?;
        let members = voters
            .union(&outgoing)
            .copied()
            .chain(learners.iter().copied())
            .chain(next.iter().copied())
            .collect::<BTreeSet<_>>();
        if voters.is_empty()
            || members.len() > MAX_MEMBERS
            || !voters.is_disjoint(&learners)
            || !outgoing.is_disjoint(&learners)
            || !next.is_disjoint(&voters)
            || !next.is_disjoint(&learners)
            || !next.is_subset(&outgoing)
            || (outgoing.is_empty() && (state.auto_leave || !next.is_empty()))
        {
            return Err("inconsistent Raft membership roles");
        }
        Ok(Self {
            voters: voters.into_iter().collect(),
            learners: learners.into_iter().collect(),
            voters_outgoing: outgoing.into_iter().collect(),
            learners_next: next.into_iter().collect(),
            auto_leave: state.auto_leave,
        })
    }

    pub(super) fn fixed(voters: impl IntoIterator<Item = u64>) -> Result<Self> {
        let state = ConfState {
            voters: voters.into_iter().collect(),
            ..Default::default()
        };
        let configuration = Self::from_raft(&state)?;
        if !matches!(configuration.voters.len(), 3 | 5) {
            return Err("fixed Raft roster requires three or five voters");
        }
        Ok(configuration)
    }

    pub(super) fn to_raft(&self) -> ConfState {
        ConfState {
            voters: self.voters.clone(),
            learners: self.learners.clone(),
            voters_outgoing: self.voters_outgoing.clone(),
            learners_next: self.learners_next.clone(),
            auto_leave: self.auto_leave,
        }
    }

    /// The existing runtime must not accept joint/learner states merely because
    /// the complete model can represent them. Durable authorization comes first.
    pub(super) fn require_fixed(&self, expected: &BTreeSet<u64>) -> Result<()> {
        if !matches!(expected.len(), 3 | 5)
            || !self.voters.iter().copied().eq(expected.iter().copied())
            || !self.learners.is_empty()
            || !self.voters_outgoing.is_empty()
            || !self.learners_next.is_empty()
            || self.auto_leave
        {
            return Err("unsupported fixed Raft membership");
        }
        Ok(())
    }
}

/// Protected by the enclosing signed logical-state head. Loading this record
/// does not verify that head or authorize a transition; callers retain its
/// verified transaction and apply the current admission policy separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Applied {
    bootstrap: Configuration,
    current: Configuration,
    changed_at: u64,
}
impl Applied {
    pub(crate) fn require_authority(
        &self,
        bootstrap: &Configuration,
        current: &Configuration,
        index: u64,
    ) -> Result<()> {
        if &self.bootstrap != bootstrap || &self.current != current || self.changed_at != index {
            return Err("applied configuration disagrees with rooted authority");
        }
        Ok(())
    }
    pub(crate) fn replace(db: &Connection, current: &Configuration, index: u64) -> Result<()> {
        if db.is_autocommit()
            || index == 0
            || Configuration::from_raft(&current.to_raft())? != *current
        {
            return Err("membership replacement requires a pinned valid boundary");
        }
        let changed=db.execute("UPDATE cluster_membership SET configuration=?1,configuration_index=?2 WHERE singleton=1",
            rusqlite::params![current.encoded(),i64::try_from(index).map_err(|_|"membership index exhausted")?])
            .map_err(|_|"membership replacement failed")?;
        if changed != 1 {
            return Err("membership replacement inventory mismatch");
        }
        Ok(())
    }
    pub(super) fn initialize(db: &Connection, configuration: &Configuration) -> Result<()> {
        if db.is_autocommit() {
            return Err("membership initialization requires transaction");
        }
        db.execute(
            "INSERT INTO cluster_membership VALUES(1,1,?1,?1,0)",
            [configuration.encoded()],
        )
        .map_err(|_| "membership initialization failed")?;
        Ok(())
    }
    pub(crate) fn load(db: &Connection) -> Result<Self> {
        if db.is_autocommit() {
            return Err("membership read requires pinned transaction");
        }
        let row = db.query_row("SELECT format,length(bootstrap),bootstrap,length(configuration),configuration,configuration_index,(SELECT applied FROM cluster_state WHERE singleton=1),(SELECT count(*) FROM cluster_membership) FROM cluster_membership WHERE singleton=1", [], |r| {
            if r.get::<_,i64>(0)? != 1 || !(1..=1024).contains(&r.get::<_,i64>(1)?)
                || !(1..=1024).contains(&r.get::<_,i64>(3)?) || r.get::<_,i64>(7)? != 1 {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok((r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(4)?,r.get::<_,i64>(5)?,r.get::<_,i64>(6)?))
        }).map_err(|_| "applied Raft membership missing or invalid")?;
        let changed_at = u64::try_from(row.2).map_err(|_| "invalid membership index")?;
        let applied = u64::try_from(row.3).map_err(|_| "invalid applied Raft index")?;
        if changed_at > applied {
            return Err("membership exceeds applied Raft boundary");
        }
        let bootstrap = Configuration::decode(&row.0)?;
        if !matches!(bootstrap.voters.len(), 3 | 5)
            || !bootstrap.learners.is_empty()
            || !bootstrap.voters_outgoing.is_empty()
            || !bootstrap.learners_next.is_empty()
            || bootstrap.auto_leave
        {
            return Err("invalid bootstrap Raft membership");
        }
        let current = Configuration::decode(&row.1)?;
        if changed_at == 0 && current != bootstrap {
            return Err("unapplied Raft membership change");
        }
        Ok(Self {
            bootstrap,
            current,
            changed_at,
        })
    }
    pub(super) fn configuration(&self) -> &Configuration {
        &self.current
    }
    pub(crate) fn change_index(&self) -> u64 {
        self.changed_at
    }
    pub(super) fn require_fixed(&self, expected: &BTreeSet<u64>) -> Result<()> {
        self.bootstrap.require_fixed(expected)?;
        self.current.require_fixed(expected)?;
        if self.changed_at != 0 {
            return Err("dynamic Raft membership is not enabled");
        }
        Ok(())
    }
    pub(crate) fn copy_genesis(&self, model: &Connection) -> Result<()> {
        Self::initialize(model, &self.bootstrap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applied_record_requires_complete_canonical_data_and_a_pinned_boundary() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::schema::CLUSTER).unwrap();
        assert!(Applied::load(&db).is_err());
        db.execute_batch("BEGIN IMMEDIATE; INSERT INTO cluster_state VALUES(1,0,0,'')")
            .unwrap();
        assert!(Applied::load(&db).is_err());
        let configuration = Configuration::fixed([3, 2, 1]).unwrap();
        Applied::initialize(&db, &configuration).unwrap();
        let before = Applied::load(&db).unwrap();
        assert_eq!(before.configuration(), &configuration);
        assert!(Applied::initialize(&db, &configuration).is_err());
        db.execute("UPDATE cluster_membership SET configuration_index=1", [])
            .unwrap();
        assert!(Applied::load(&db).is_err());
        db.execute("UPDATE cluster_membership SET configuration_index=0", [])
            .unwrap();
        let unordered = ConfState {
            voters: vec![3, 2, 1],
            ..Default::default()
        }
        .encode_to_vec();
        db.execute(
            "UPDATE cluster_membership SET configuration=?1",
            [unordered],
        )
        .unwrap();
        assert!(Applied::load(&db).is_err());
        db.execute(
            "UPDATE cluster_membership SET configuration=?1",
            [configuration.encoded()],
        )
        .unwrap();
        assert_eq!(Applied::load(&db).unwrap(), before);
        db.execute_batch("COMMIT").unwrap();
        assert!(Applied::load(&db).is_err());
    }

    #[test]
    fn genesis_reconstruction_uses_immutable_bootstrap_not_current_configuration() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(crate::schema::CLUSTER).unwrap();
        db.execute_batch("BEGIN IMMEDIATE; INSERT INTO cluster_state VALUES(1,0,8,'')")
            .unwrap();
        let bootstrap = Configuration::fixed([1, 2, 3]).unwrap();
        Applied::initialize(&db, &bootstrap).unwrap();
        let changed = Configuration::from_raft(&ConfState {
            voters: vec![2, 3, 4],
            voters_outgoing: vec![1, 2, 3],
            auto_leave: true,
            ..Default::default()
        })
        .unwrap();
        db.execute(
            "UPDATE cluster_membership SET configuration=?1,configuration_index=7",
            [changed.encoded()],
        )
        .unwrap();
        let applied = Applied::load(&db).unwrap();
        assert_eq!(applied.configuration(), &changed);
        assert!(applied.require_fixed(&BTreeSet::from([1, 2, 3])).is_err());
        let model = Connection::open_in_memory().unwrap();
        model.execute_batch(crate::schema::CLUSTER).unwrap();
        model
            .execute_batch("BEGIN IMMEDIATE;INSERT INTO cluster_state VALUES(1,0,0,'')")
            .unwrap();
        applied.copy_genesis(&model).unwrap();
        let genesis = Applied::load(&model).unwrap();
        assert_eq!(genesis.configuration(), &bootstrap);
        assert_eq!(genesis.changed_at, 0);
    }

    #[test]
    fn complete_joint_state_roundtrips_without_flattening_roles_or_exit_policy() {
        let input = ConfState {
            voters: vec![4, 2, 3],
            voters_outgoing: vec![3, 1, 2],
            learners: vec![5],
            learners_next: vec![1],
            auto_leave: true,
        };
        let state = Configuration::from_raft(&input).unwrap();
        let canonical = state.to_raft();
        assert_eq!(canonical.voters, vec![2, 3, 4]);
        assert_eq!(canonical.voters_outgoing, vec![1, 2, 3]);
        assert_eq!(canonical.learners, vec![5]);
        assert_eq!(canonical.learners_next, vec![1]);
        assert!(canonical.auto_leave);
        assert_eq!(Configuration::from_raft(&canonical).unwrap(), state);
        assert!(state.require_fixed(&BTreeSet::from([2, 3, 4])).is_err());
    }

    #[test]
    fn malformed_complete_roles_and_unbounded_rosters_are_rejected() {
        let base = ConfState {
            voters: vec![1, 2, 3],
            ..Default::default()
        };
        let mut invalid = Vec::new();
        let mut v = base.clone();
        v.voters.push(1);
        invalid.push(v);
        let mut v = base.clone();
        v.voters[0] = 0;
        invalid.push(v);
        let mut v = base.clone();
        v.voters.clear();
        invalid.push(v);
        let mut v = base.clone();
        v.auto_leave = true;
        invalid.push(v);
        let mut v = base.clone();
        v.learners = vec![2];
        invalid.push(v);
        let mut v = base.clone();
        v.learners = vec![4, 4];
        invalid.push(v);
        let mut v = base.clone();
        v.learners_next = vec![4];
        invalid.push(v);
        let mut v = base.clone();
        v.voters_outgoing = vec![1, 2, 3];
        v.learners_next = vec![2];
        invalid.push(v);
        let mut v = base.clone();
        v.voters_outgoing = vec![1, 2, 3];
        v.learners = vec![1];
        invalid.push(v);
        let mut v = base.clone();
        v.learners = (4..=18).collect();
        invalid.push(v);
        let mut v = base;
        v.learners = (4..=20).collect();
        invalid.push(v);
        for state in invalid {
            assert!(Configuration::from_raft(&state).is_err(), "{state:?}");
        }
    }

    #[test]
    fn fixed_policy_is_stricter_than_configuration_shape() {
        for voters in [vec![3, 1, 2], vec![5, 4, 3, 2, 1]] {
            let fixed = Configuration::fixed(voters.clone()).unwrap();
            fixed.require_fixed(&voters.into_iter().collect()).unwrap();
            assert!(!fixed.to_raft().auto_leave);
        }
        assert!(Configuration::fixed([1, 2, 3, 4]).is_err());
        assert!(Configuration::fixed([1, 1, 2]).is_err());
        let with_learner = Configuration::from_raft(&ConfState {
            voters: vec![1, 2, 3],
            learners: vec![4],
            ..Default::default()
        })
        .unwrap();
        assert!(with_learner
            .require_fixed(&BTreeSet::from([1, 2, 3]))
            .is_err());
    }
}
