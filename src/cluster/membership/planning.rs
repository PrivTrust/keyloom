//! Deterministic configuration planning, without admission or mutation authority.
use super::{Configuration, MAX_MEMBERS};
use crate::cluster::Result;
use prost::Message;
use raft::{
    eraftpb::{ConfChangeSingle, ConfChangeTransition, ConfChangeType, ConfChangeV2},
    Changer,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

pub use super::Configuration as CompleteConfiguration;
const MAX_BYTES: usize = 262_144;
const MAX_RETIRED: usize = 4096;
pub const ONLINE_ACTIONS: &[&str] = &[
    "admit-learner",
    "remove-learner",
    "promote-learners",
    "complete-promotion",
    "replace-voter",
    "complete-replacement",
    "remove-voters",
    "complete-removal",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Action {
    AdmitLearner {
        node_id: u64,
    },
    RemoveLearner {
        node_id: u64,
    },
    EnterJoint {
        voters: Vec<u64>,
    },
    LeaveJoint {},
    PromoteLearners {
        node_ids: Vec<u64>,
    },
    CompletePromotion {},
    ReplaceVoter {
        old_node_id: u64,
        learner_node_id: u64,
    },
    CompleteReplacement {},
    RemoveVoters {
        node_ids: Vec<u64>,
    },
    CompleteRemoval {},
}
impl Action {
    /// Capability discovery only; authorization still needs live approvals,
    /// target possession and the worker-owned proposal reservation.
    pub fn available_online(&self) -> bool {
        matches!(
            self,
            Self::AdmitLearner { .. }
                | Self::RemoveLearner { .. }
                | Self::PromoteLearners { .. }
                | Self::CompletePromotion { .. }
                | Self::ReplaceVoter { .. }
                | Self::CompleteReplacement { .. }
                | Self::RemoveVoters { .. }
                | Self::CompleteRemoval { .. }
        )
    }
    pub(crate) fn learner_targets(&self) -> &[u64] {
        match self {
            Self::PromoteLearners { node_ids } => node_ids,
            Self::ReplaceVoter {
                learner_node_id, ..
            } => std::slice::from_ref(learner_node_id),
            _ => &[],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub version: u32,
    pub configuration: Configuration,
    pub retired_node_ids: Vec<u64>,
    pub action: Action,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    version: u32,
    input: Input,
    configuration: Configuration,
    retired_node_ids: Vec<u64>,
    raft_change: Vec<u8>,
}

fn members(configuration: &Configuration) -> BTreeSet<u64> {
    let c = configuration.to_raft();
    c.voters
        .into_iter()
        .chain(c.learners)
        .chain(c.voters_outgoing)
        .chain(c.learners_next)
        .collect()
}

fn change(node_id: u64, kind: ConfChangeType) -> ConfChangeSingle {
    ConfChangeSingle {
        node_id,
        change_type: kind as i32,
    }
}

impl Input {
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&crate::integrity::read_file(path, false)?)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err("membership planning input exceeds byte bound");
        }
        serde_json::from_slice(bytes).map_err(|_| "invalid membership planning input")
    }
    pub fn prepare(self) -> Result<Plan> {
        let before = &self.configuration;
        let active = members(before);
        let retired: BTreeSet<_> = self.retired_node_ids.iter().copied().collect();
        if self.version != 1
            || before.voters.len() < 3
            || Configuration::from_raft(&before.to_raft())? != *before
            || self.retired_node_ids.len() > MAX_RETIRED
            || self.retired_node_ids.contains(&0)
            || !self
                .retired_node_ids
                .iter()
                .copied()
                .eq(retired.iter().copied())
            || !active.is_disjoint(&retired)
        {
            return Err("invalid membership planning context");
        }
        let mut cc = ConfChangeV2::default();
        if !matches!(
            self.action,
            Action::LeaveJoint { .. }
                | Action::CompletePromotion { .. }
                | Action::CompleteReplacement { .. }
                | Action::CompleteRemoval { .. }
        ) && !before.voters_outgoing.is_empty()
        {
            return Err("joint membership must finish before another change");
        }
        match &self.action {
            Action::AdmitLearner { node_id } => {
                if *node_id == 0
                    || active.contains(node_id)
                    || retired.contains(node_id)
                    || active.len() >= MAX_MEMBERS
                {
                    return Err("learner identity is active, retired, invalid or over capacity");
                }
                cc.changes
                    .push(change(*node_id, ConfChangeType::AddLearnerNode));
            }
            Action::RemoveLearner { node_id } => {
                if !before.learners.contains(node_id) {
                    return Err("removal requires a current learner");
                }
                cc.changes
                    .push(change(*node_id, ConfChangeType::RemoveNode));
            }
            Action::EnterJoint { voters } => {
                let next = super::set(voters)?;
                if next.len() < 3
                    || !voters.iter().copied().eq(next.iter().copied())
                    || *voters == before.voters
                    || !next.is_subset(&active)
                {
                    return Err(
                        "joint target requires canonical admitted voters and at least three voters",
                    );
                }
                for node_id in before.voters.iter().filter(|id| !next.contains(id)) {
                    cc.changes
                        .push(change(*node_id, ConfChangeType::RemoveNode));
                }
                for node_id in next.iter().filter(|id| !before.voters.contains(id)) {
                    if !before.learners.contains(node_id) {
                        return Err("promotion requires an admitted learner");
                    }
                    cc.changes.push(change(*node_id, ConfChangeType::AddNode));
                }
                cc.transition = ConfChangeTransition::Explicit as i32;
            }
            Action::LeaveJoint { .. } => {
                if before.voters_outgoing.is_empty() {
                    return Err("membership is not joint");
                }
            }
            Action::PromoteLearners { node_ids } => {
                let learners = super::set(node_ids)?;
                if before.voters.len() != 3
                    || learners.len() != 2
                    || !node_ids.iter().copied().eq(learners.iter().copied())
                    || !learners.is_subset(&before.learners.iter().copied().collect())
                {
                    return Err("promotion requires two canonical admitted learners and three stable voters");
                }
                for node_id in node_ids {
                    cc.changes.push(change(*node_id, ConfChangeType::AddNode));
                }
                cc.transition = ConfChangeTransition::Explicit as i32;
            }
            Action::CompletePromotion { .. } => {
                let outgoing: BTreeSet<_> = before.voters_outgoing.iter().copied().collect();
                let incoming: BTreeSet<_> = before.voters.iter().copied().collect();
                if outgoing.len() != 3
                    || incoming.len() != 5
                    || !outgoing.is_subset(&incoming)
                    || !before.learners_next.is_empty()
                    || before.auto_leave
                {
                    return Err("promotion completion requires the explicit three-to-five joint configuration");
                }
            }
            Action::ReplaceVoter {
                old_node_id,
                learner_node_id,
            } => {
                if !matches!(before.voters.len(), 3 | 5)
                    || !before.voters.contains(old_node_id)
                    || !before.learners.contains(learner_node_id)
                {
                    return Err("replacement requires a current voter and an admitted learner");
                }
                cc.changes
                    .push(change(*old_node_id, ConfChangeType::RemoveNode));
                cc.changes
                    .push(change(*learner_node_id, ConfChangeType::AddNode));
                cc.transition = ConfChangeTransition::Explicit as i32;
            }
            Action::CompleteReplacement { .. } => {
                let old: BTreeSet<_> = before.voters_outgoing.iter().copied().collect();
                let next: BTreeSet<_> = before.voters.iter().copied().collect();
                if !matches!(old.len(), 3 | 5)
                    || old.len() != next.len()
                    || old.difference(&next).count() != 1
                    || next.difference(&old).count() != 1
                    || !before.learners_next.is_empty()
                    || before.auto_leave
                {
                    return Err(
                        "replacement completion requires an explicit one-voter joint replacement",
                    );
                }
            }
            Action::RemoveVoters { node_ids } => {
                let targets = super::set(node_ids)?;
                if before.voters.len() != 5
                    || targets.len() != 2
                    || !node_ids.iter().copied().eq(targets.iter().copied())
                    || !targets.is_subset(&before.voters.iter().copied().collect())
                {
                    return Err(
                        "voter removal requires two canonical targets and five stable voters",
                    );
                }
                for node in node_ids {
                    cc.changes.push(change(*node, ConfChangeType::RemoveNode));
                }
                cc.transition = ConfChangeTransition::Explicit as i32;
            }
            Action::CompleteRemoval { .. } => {
                let old: BTreeSet<_> = before.voters_outgoing.iter().copied().collect();
                let next: BTreeSet<_> = before.voters.iter().copied().collect();
                if old.len() != 5
                    || next.len() != 3
                    || !next.is_subset(&old)
                    || !before.learners_next.is_empty()
                    || before.auto_leave
                {
                    return Err("removal completion requires the explicit five-to-three joint configuration");
                }
            }
        }
        let storage = raft::storage::MemStorage::new_with_conf_state(before.to_raft());
        let config = raft::Config {
            id: before.voters[0],
            election_tick: 10,
            heartbeat_tick: 1,
            ..Default::default()
        };
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let node = raft::RawNode::new(&config, storage, &logger)
            .map_err(|_| "membership planning restore failed")?;
        let mut changer = Changer::new(node.raft.prs());
        let (configuration, _) = match &self.action {
            Action::LeaveJoint { .. }
            | Action::CompletePromotion { .. }
            | Action::CompleteReplacement { .. }
            | Action::CompleteRemoval { .. } => changer.leave_joint(),
            Action::EnterJoint { .. }
            | Action::PromoteLearners { .. }
            | Action::ReplaceVoter { .. }
            | Action::RemoveVoters { .. } => changer.enter_joint(false, &cc.changes),
            _ => changer.simple(&cc.changes),
        }
        .map_err(|_| "Raft rejected membership plan")?;
        let configuration = Configuration::from_raft(&configuration.to_conf_state())?;
        let after = members(&configuration);
        let retired_node_ids: Vec<_> = retired
            .union(&active.difference(&after).copied().collect())
            .copied()
            .collect();
        if retired_node_ids.len() > MAX_RETIRED {
            return Err("retired membership inventory is full");
        }
        Ok(Plan {
            version: 1,
            input: self,
            configuration,
            retired_node_ids,
            raft_change: cc.encode_to_vec(),
        })
    }
}

impl Plan {
    pub(crate) fn encoded_change(&self) -> Result<Vec<u8>> {
        self.encode()?;
        Ok(self.raft_change.clone())
    }
    pub fn input(&self) -> &Input {
        &self.input
    }
    pub fn configuration(&self) -> &Configuration {
        &self.configuration
    }
    pub fn retired_node_ids(&self) -> &[u64] {
        &self.retired_node_ids
    }
    pub fn predecessor_configuration_sha384(&self) -> Result<String> {
        let mut bytes = b"keyloom:membership-planning-state:v1\0".to_vec();
        bytes.extend(
            serde_json::to_vec(&(&self.input.configuration, &self.input.retired_node_ids))
                .map_err(|_| "membership planning state encoding failed")?,
        );
        Ok(crate::identity::fingerprint(&bytes))
    }
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&crate::integrity::read_file(path, false)?)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err("membership plan exceeds byte bound");
        }
        let plan: Self = serde_json::from_slice(bytes).map_err(|_| "invalid membership plan")?;
        if plan.encode()? != bytes {
            return Err("noncanonical membership plan");
        }
        Ok(plan)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.input.clone().prepare()? != *self {
            return Err("membership plan does not match its input");
        }
        let bytes = serde_json::to_vec(self).map_err(|_| "membership plan encoding failed")?;
        if bytes.len() > MAX_BYTES {
            return Err("membership plan exceeds byte bound");
        }
        Ok(bytes)
    }
    pub fn digest(&self) -> Result<String> {
        let mut bytes = b"keyloom:membership-plan:v1\0".to_vec();
        bytes.extend(self.encode()?);
        Ok(crate::identity::fingerprint(&bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(voters: u64, action: Action) -> Input {
        Input {
            version: 1,
            configuration: Configuration::fixed(1..=voters).unwrap(),
            retired_node_ids: vec![],
            action,
        }
    }
    fn next(plan: &Plan, action: Action) -> Input {
        Input {
            version: 1,
            configuration: plan.configuration.clone(),
            retired_node_ids: plan.retired_node_ids.clone(),
            action,
        }
    }
    fn actual_raft(plan: &Plan) {
        let storage =
            raft::storage::MemStorage::new_with_conf_state(plan.input.configuration.to_raft());
        let config = raft::Config {
            id: 1,
            election_tick: 10,
            heartbeat_tick: 1,
            ..Default::default()
        };
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let mut node = raft::RawNode::new(&config, storage, &logger).unwrap();
        let cc = ConfChangeV2::decode(plan.raft_change.as_slice()).unwrap();
        let applied = node.apply_conf_change(&cc).unwrap();
        assert_eq!(
            Configuration::from_raft(&applied).unwrap(),
            plan.configuration
        );
        let encoded = plan.encode().unwrap();
        assert_eq!(Plan::parse(&encoded).unwrap(), *plan);
        assert_eq!(Plan::parse(&encoded).unwrap().digest(), plan.digest());
    }

    #[test]
    fn typed_replacement_preserves_quorum_and_retires_only_after_explicit_completion() {
        for count in [3, 5] {
            let admitted = input(count, Action::AdmitLearner { node_id: count + 1 })
                .prepare()
                .unwrap();
            let joint = next(
                &admitted,
                Action::ReplaceVoter {
                    old_node_id: 1,
                    learner_node_id: count + 1,
                },
            )
            .prepare()
            .unwrap();
            actual_raft(&joint);
            assert_eq!(
                joint.configuration.voters,
                (2..=count + 1).collect::<Vec<_>>()
            );
            assert_eq!(
                joint.configuration.voters_outgoing,
                (1..=count).collect::<Vec<_>>()
            );
            assert!(joint.retired_node_ids.is_empty());
            assert_eq!(joint.input.action.learner_targets(), [count + 1]);
            let complete = next(&joint, Action::CompleteReplacement {})
                .prepare()
                .unwrap();
            actual_raft(&complete);
            assert_eq!(complete.retired_node_ids, [1]);
            assert!(complete.configuration.voters_outgoing.is_empty());
            assert!(next(&joint, Action::CompletePromotion {})
                .prepare()
                .is_err());
            assert!(next(&joint, Action::CompleteRemoval {}).prepare().is_err());
            assert!(next(&complete, Action::AdmitLearner { node_id: 1 })
                .prepare()
                .is_err());
            for (old_node_id, learner_node_id) in [(0, count + 1), (count + 1, 1), (1, 2), (1, 1)] {
                assert!(next(
                    &admitted,
                    Action::ReplaceVoter {
                        old_node_id,
                        learner_node_id
                    }
                )
                .prepare()
                .is_err());
            }
        }
    }

    #[test]
    fn typed_voter_removal_requires_five_to_three_joint_consensus() {
        let joint = input(
            5,
            Action::RemoveVoters {
                node_ids: vec![1, 5],
            },
        )
        .prepare()
        .unwrap();
        actual_raft(&joint);
        assert_eq!(joint.configuration.voters, [2, 3, 4]);
        assert_eq!(joint.configuration.voters_outgoing, [1, 2, 3, 4, 5]);
        assert!(joint.retired_node_ids.is_empty());
        let complete = next(&joint, Action::CompleteRemoval {}).prepare().unwrap();
        actual_raft(&complete);
        assert_eq!(complete.retired_node_ids, [1, 5]);
        assert!(complete.configuration.voters_outgoing.is_empty());
        assert!(next(&joint, Action::CompleteReplacement {})
            .prepare()
            .is_err());
        assert!(next(&joint, Action::CompletePromotion {})
            .prepare()
            .is_err());
        for node_ids in [
            vec![],
            vec![1],
            vec![1, 1],
            vec![5, 1],
            vec![1, 6],
            vec![0, 1],
        ] {
            assert!(input(5, Action::RemoveVoters { node_ids })
                .prepare()
                .is_err());
        }
        assert!(input(
            3,
            Action::RemoveVoters {
                node_ids: vec![1, 2]
            }
        )
        .prepare()
        .is_err());
        assert!(input(5, Action::CompleteRemoval {}).prepare().is_err());
        assert!(!Action::EnterJoint {
            voters: vec![2, 3, 4]
        }
        .available_online());
        assert!(!Action::LeaveJoint {}.available_online());
    }

    #[test]
    fn explicit_promotion_adds_two_learners_without_removing_voters() {
        let first = input(3, Action::AdmitLearner { node_id: 4 })
            .prepare()
            .unwrap();
        let second = next(&first, Action::AdmitLearner { node_id: 5 })
            .prepare()
            .unwrap();
        let promoted = next(
            &second,
            Action::PromoteLearners {
                node_ids: vec![4, 5],
            },
        )
        .prepare()
        .unwrap();
        actual_raft(&promoted);
        assert_eq!(promoted.configuration.voters, [1, 2, 3, 4, 5]);
        assert_eq!(promoted.configuration.voters_outgoing, [1, 2, 3]);
        assert!(promoted.configuration.learners.is_empty());
        assert!(!promoted.configuration.auto_leave);
        assert!(promoted.retired_node_ids.is_empty());
        let complete = next(&promoted, Action::CompletePromotion {})
            .prepare()
            .unwrap();
        actual_raft(&complete);
        assert_eq!(complete.configuration.voters, [1, 2, 3, 4, 5]);
        assert!(complete.configuration.voters_outgoing.is_empty());
        assert!(complete.retired_node_ids.is_empty());
        assert!(promoted.input.action.available_online());
        assert!(complete.input.action.available_online());
        for node_ids in [
            vec![],
            vec![4],
            vec![5, 4],
            vec![4, 4],
            vec![1, 4],
            vec![4, 6],
        ] {
            assert!(next(&second, Action::PromoteLearners { node_ids })
                .prepare()
                .is_err());
        }
        assert!(next(&second, Action::CompletePromotion {})
            .prepare()
            .is_err());
        let replacement = next(
            &second,
            Action::EnterJoint {
                voters: vec![2, 3, 4],
            },
        )
        .prepare()
        .unwrap();
        assert!(next(&replacement, Action::CompletePromotion {})
            .prepare()
            .is_err());
    }

    #[test]
    fn learner_replacement_uses_joint_consensus_and_retires_only_after_exit() {
        for voters in [3, 5] {
            let replacement = voters + 1;
            let learner = input(
                voters,
                Action::AdmitLearner {
                    node_id: replacement,
                },
            )
            .prepare()
            .unwrap();
            actual_raft(&learner);
            assert_eq!(learner.configuration.learners, [replacement]);
            let joint = next(
                &learner,
                Action::EnterJoint {
                    voters: (2..=replacement).collect(),
                },
            )
            .prepare()
            .unwrap();
            actual_raft(&joint);
            assert_eq!(
                joint.configuration.voters_outgoing,
                (1..=voters).collect::<Vec<_>>()
            );
            assert!(joint.retired_node_ids.is_empty());
            assert!(!joint.configuration.auto_leave);
            assert!(next(
                &joint,
                Action::AdmitLearner {
                    node_id: replacement + 1
                }
            )
            .prepare()
            .is_err());
            let final_plan = next(&joint, Action::LeaveJoint {}).prepare().unwrap();
            actual_raft(&final_plan);
            assert!(final_plan.configuration.voters_outgoing.is_empty());
            assert_eq!(final_plan.retired_node_ids, [1]);
            assert!(next(&final_plan, Action::AdmitLearner { node_id: 1 })
                .prepare()
                .is_err());
        }
    }

    #[test]
    fn expansion_and_learner_removal_preserve_complete_state() {
        let first = input(3, Action::AdmitLearner { node_id: 4 })
            .prepare()
            .unwrap();
        let second = next(&first, Action::AdmitLearner { node_id: 5 })
            .prepare()
            .unwrap();
        let joint = next(
            &second,
            Action::EnterJoint {
                voters: (1..=5).collect(),
            },
        )
        .prepare()
        .unwrap();
        actual_raft(&joint);
        let final_plan = next(&joint, Action::LeaveJoint {}).prepare().unwrap();
        actual_raft(&final_plan);
        assert_eq!(final_plan.configuration.voters, [1, 2, 3, 4, 5]);
        assert!(final_plan.retired_node_ids.is_empty());
        let removed = next(&first, Action::RemoveLearner { node_id: 4 })
            .prepare()
            .unwrap();
        actual_raft(&removed);
        assert_eq!(removed.retired_node_ids, [4]);
        assert_eq!(removed.configuration.voters, [1, 2, 3]);
    }

    #[test]
    fn joint_restart_preserves_deferred_learner_demotion() {
        let configuration = Configuration::from_raft(&raft::eraftpb::ConfState {
            voters: vec![2, 3, 4],
            voters_outgoing: vec![1, 2, 3],
            learners: vec![5],
            learners_next: vec![1],
            auto_leave: true,
        })
        .unwrap();
        let plan = Input {
            version: 1,
            configuration,
            retired_node_ids: vec![6],
            action: Action::LeaveJoint {},
        }
        .prepare()
        .unwrap();
        actual_raft(&plan);
        assert_eq!(plan.configuration.learners, [1, 5]);
        assert_eq!(plan.retired_node_ids, [6]);
        assert!(!plan.configuration.auto_leave);
    }

    #[test]
    fn planner_rejects_unadmitted_voters_noops_noncanonical_and_unsafe_targets() {
        let invalid = [
            Action::AdmitLearner { node_id: 0 },
            Action::AdmitLearner { node_id: 1 },
            Action::RemoveLearner { node_id: 1 },
            Action::RemoveLearner { node_id: 4 },
            Action::EnterJoint {
                voters: vec![1, 2, 3],
            },
            Action::EnterJoint {
                voters: vec![1, 2, 4],
            },
            Action::EnterJoint { voters: vec![1, 2] },
            Action::EnterJoint {
                voters: vec![3, 2, 1],
            },
            Action::LeaveJoint {},
        ];
        for action in invalid {
            assert!(input(3, action).prepare().is_err());
        }
        for retired in [
            vec![1],
            vec![0],
            vec![5, 4],
            vec![4, 4],
            (4..=4100).collect(),
        ] {
            let mut i = input(3, Action::AdmitLearner { node_id: 9 });
            i.retired_node_ids = retired;
            assert!(i.prepare().is_err());
        }
        let mut i = input(3, Action::AdmitLearner { node_id: 4 });
        i.configuration.voters.reverse();
        assert!(i.prepare().is_err());
    }

    #[test]
    fn canonical_plan_detects_tampering_unknown_fields_and_bounds() {
        let plan = input(3, Action::AdmitLearner { node_id: 4 })
            .prepare()
            .unwrap();
        for field in [
            "version",
            "configuration",
            "retired_node_ids",
            "raft_change",
        ] {
            let mut value = serde_json::to_value(&plan).unwrap();
            value[field] = match field {
                "version" => 2.into(),
                "configuration" => serde_json::json!({
                "voters":[1,2,3],"learners":[5],"voters_outgoing":[],"learners_next":[],"auto_leave":false}),
                "retired_node_ids" => serde_json::json!([9]),
                _ => serde_json::json!([]),
            };
            assert!(Plan::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        let mut value = serde_json::to_value(&plan.input).unwrap();
        value["action"]["authority"] = true.into();
        assert!(Input::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        value["action"] = serde_json::json!({"operation":"leave-joint","authority":true});
        assert!(Input::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(Input::parse(&vec![b' '; MAX_BYTES + 1]).is_err());
        assert!(Plan::parse(&vec![b' '; MAX_BYTES + 1]).is_err());
        let mut bytes = plan.encode().unwrap();
        bytes.push(b'\n');
        assert!(Plan::parse(&bytes).is_err());
    }
    #[test]
    fn capacity_and_retirement_exhaustion_are_refused_without_reusing_ids() {
        let mut i = input(3, Action::AdmitLearner { node_id: 17 });
        i.configuration.learners = (4..=16).collect();
        assert!(i.prepare().is_err());
        let learner = input(3, Action::AdmitLearner { node_id: 4 })
            .prepare()
            .unwrap();
        let mut i = next(&learner, Action::RemoveLearner { node_id: 4 });
        i.retired_node_ids = (10..10 + MAX_RETIRED as u64).collect();
        assert!(i.prepare().is_err());
    }
}
