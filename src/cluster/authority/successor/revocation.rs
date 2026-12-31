//! Deterministic cluster revocation. Independent local audit/delivery clocks
//! are deliberately outside this derived historical verification context.
use super::*;

fn frontier(purpose: Purpose, candidate: &Candidate, boundary: &Boundary) -> Option<u64> {
    match purpose {
        Purpose::RaftEntry | Purpose::RaftHardState | Purpose::Snapshot => {
            Some(boundary.applied_index)
        }
        Purpose::StateManifest => Some(boundary.state_sequence),
        Purpose::ReplicatedMutation => boundary.application_version.checked_sub(1),
        Purpose::AuditEvent => Some(boundary.audit_sequence),
        Purpose::MembershipTransition | Purpose::MembershipPossession => Some(candidate.revision),
        purpose if PEER_RPC.contains(&purpose) => Some(0),
        _ => None,
    }
}

pub(super) fn derive(
    previous: &Effective,
    candidate: &Candidate,
    boundary: &Boundary,
) -> Result<Vec<Retirement>> {
    let public = previous.trust.public_document()?;
    previous
        .view
        .members
        .iter()
        .filter(|old| {
            candidate
                .members
                .iter()
                .all(|next| next.node_id != old.node_id)
        })
        .map(|old| {
            let key = public
                .keys
                .iter()
                .find(|key| key.key_id == old.machine_key_id)
                .ok_or("revoked cluster key missing")?;
            let purposes = key
                .purposes
                .as_ref()
                .ok_or("revoked cluster purposes missing")?;
            let through = purposes
                .iter()
                .filter_map(|purpose| {
                    frontier(*purpose, candidate, boundary).map(|end| (*purpose, end))
                })
                .collect::<BTreeMap<_, _>>();
            if through.is_empty() {
                return Err("revoked member has no cluster historical permissions");
            }
            Ok(Retirement {
                node_id: old.node_id,
                key_id: key.key_id.clone(),
                through,
            })
        })
        .collect()
}
