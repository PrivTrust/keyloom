//! Consistent stopped-state evidence. This is not a live quorum certificate.
use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaftObservation {
    pub scope: String,
    pub node_id: u64,
    pub manifest_sha384: String,
    pub trust_sha384: String,
    pub identity_policy: String,
    pub applied_index: u64,
    pub commit_index: u64,
    pub last_index: u64,
    pub applied_term: u64,
    pub hard_term: u64,
    pub state_version: u64,
    pub logical_sequence: u64,
    pub logical_digest: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommonCheckpoint {
    pub scope: String,
    pub voters: Vec<u64>,
    pub manifest_sha384: String,
    pub trust_sha384: String,
    pub identity_policy: String,
    pub applied_index: u64,
    pub applied_term: u64,
    pub highest_hard_term: u64,
    pub state_version: u64,
    pub logical_sequence: u64,
    pub logical_digest: String,
}
pub(super) fn common(
    observations: &[RaftObservation],
    context: &Context,
) -> Result<Vec<CommonCheckpoint>> {
    let mut groups: BTreeMap<&str, Vec<&RaftObservation>> = BTreeMap::new();
    for observation in observations {
        groups
            .entry(&observation.scope)
            .or_default()
            .push(observation);
    }
    let mut result = Vec::new();
    for (scope, mut nodes) in groups {
        nodes.sort_by_key(|n| n.node_id);
        let expected = context.keys(scope)?.current.node_ids();
        let roster = nodes.iter().map(|n| n.node_id).collect::<BTreeSet<_>>();
        if roster.len() != nodes.len() || roster != expected {
            return Err("checkpoint requires every active voter exactly once");
        }
        let first = nodes[0];
        if first.trust_sha384 != context.keys(scope)?.current.trust_digest() {
            return Err("checkpoint trust does not match pinned scope");
        }
        for node in &nodes {
            if node.applied_index == 0
                || node.applied_term == 0
                || node.applied_index != node.commit_index
                || node.last_index != node.commit_index
                || node.hard_term < node.applied_term
            {
                return Err(
                    "checkpoint requires a positive fully applied log without an uncommitted tail",
                );
            }
            if node.manifest_sha384 != first.manifest_sha384
                || node.trust_sha384 != first.trust_sha384
                || node.identity_policy != first.identity_policy
                || node.applied_index != first.applied_index
                || node.applied_term != first.applied_term
                || node.state_version != first.state_version
                || node.logical_sequence != first.logical_sequence
                || node.logical_digest != first.logical_digest
            {
                return Err("checkpoint replicas do not share one applied state");
            }
        }
        result.push(CommonCheckpoint {
            scope: scope.into(),
            voters: roster.into_iter().collect(),
            manifest_sha384: first.manifest_sha384.clone(),
            trust_sha384: first.trust_sha384.clone(),
            identity_policy: first.identity_policy.clone(),
            applied_index: first.applied_index,
            applied_term: first.applied_term,
            highest_hard_term: nodes
                .iter()
                .map(|n| n.hard_term)
                .max()
                .ok_or("checkpoint voters missing")?,
            state_version: first.state_version,
            logical_sequence: first.logical_sequence,
            logical_digest: first.logical_digest.clone(),
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Context, Vec<RaftObservation>) {
        let identity =
            crate::integrity::Identity::test_cluster("checkpoint-test", &[1, 2, 3]).remove(0);
        let trust = identity.verifier().clone();
        let context = Context {
            original_epoch_inventory: false,
            scopes: BTreeMap::from([(
                "checkpoint-test".into(),
                ScopeKeys {
                    current: trust.clone(),
                    successor: trust.clone(),
                    recipient_id: identity.audit_recipient().id().into(),
                },
            )]),
            expectations: Default::default(),
        };
        let nodes = (1..=3)
            .map(|node_id| RaftObservation {
                scope: "checkpoint-test".into(),
                node_id,
                manifest_sha384: "a".repeat(96),
                trust_sha384: trust.trust_digest().into(),
                identity_policy: "b".repeat(96),
                applied_index: 10,
                commit_index: 10,
                last_index: 10,
                applied_term: 3,
                hard_term: 3,
                state_version: 4,
                logical_sequence: 6,
                logical_digest: "c".repeat(96),
            })
            .collect();
        (context, nodes)
    }
    #[test]
    fn common_checkpoint_requires_complete_positive_fully_applied_matching_state() {
        let (context, baseline) = fixture();
        let result = common(&baseline, &context).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].voters, [1, 2, 3]);
        let mut changed = baseline.clone();
        changed[1].hard_term = 5;
        assert_eq!(common(&changed, &context).unwrap()[0].highest_hard_term, 5);
        assert!(common(&baseline[..2], &context).is_err());
        changed = baseline.clone();
        changed.push(changed[0].clone());
        assert!(common(&changed, &context).is_err());
        let mutations: [fn(&mut RaftObservation); 12] = [
            |n| n.applied_index = 0,
            |n| n.applied_term = 0,
            |n| n.applied_index -= 1,
            |n| n.commit_index += 1,
            |n| n.last_index += 1,
            |n| n.hard_term = 2,
            |n| n.manifest_sha384 = "d".repeat(96),
            |n| n.trust_sha384 = "d".repeat(96),
            |n| n.identity_policy = "d".repeat(96),
            |n| n.state_version += 1,
            |n| n.logical_sequence += 1,
            |n| n.logical_digest = "d".repeat(96),
        ];
        for mutate in mutations {
            let mut nodes = baseline.clone();
            mutate(&mut nodes[1]);
            assert!(common(&nodes, &context).is_err());
        }
        changed = baseline.clone();
        for node in &mut changed {
            node.trust_sha384 = "d".repeat(96);
        }
        assert!(common(&changed, &context).is_err());
        changed = baseline.clone();
        changed[1].applied_term = 4;
        changed[1].hard_term = 4;
        assert!(common(&changed, &context).is_err());
    }
}
