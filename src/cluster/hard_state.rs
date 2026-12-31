//! Locally signed voting metadata, bound to one physical application admission.
//! Historical verification permits a last write before membership retirement;
//! it is not an external monotonic counter against complete checkpoint replay.
use super::Result;
use crate::{
    admission::Binding,
    integrity::{Identity, Purpose, Trust},
};
use prost::Message;
use raft::eraftpb::HardState;
use rusqlite::{Connection, OptionalExtension};

const MAGIC: &[u8; 8] = b"KLMH0001";
const DOMAIN: &str = "keyloom:raft-hard-state:v1";
pub(super) const MAX_BYTES: usize = 32768;

pub(super) struct Opened {
    pub state: HardState,
    pub authorization_index: u64,
}
fn frame(binding: &Binding, manifest: &str, index: u64, trust: &Trust) -> Result<Vec<u8>> {
    binding.validate(
        crate::admission::Kind::Service,
        trust.scope(),
        binding.node_id,
    )?;
    if manifest.is_empty() || manifest.len() > 16384 {
        return Err("invalid hard-state manifest binding");
    }
    serde_json::to_vec(&(DOMAIN, binding, manifest, index))
        .map_err(|_| "hard-state binding unavailable")
}
fn require_boundary(state: &HardState, index: u64) -> Result<()> {
    if index > state.commit || (state.term == 0 && (state.vote != 0 || state.commit != 0)) {
        return Err("invalid hard-state authorization boundary");
    }
    Ok(())
}
pub(super) fn seal(
    identity: &Identity,
    trust: &Trust,
    binding: &Binding,
    manifest: &str,
    authorization_index: u64,
    state: &HardState,
) -> Result<Vec<u8>> {
    if identity.node_id() != binding.node_id || identity.scope() != binding.scope {
        return Err("hard-state signer differs from local admission");
    }
    require_boundary(state, authorization_index)?;
    let capsule = identity.seal_capsule_current_with(
        trust,
        Purpose::RaftHardState,
        authorization_index,
        &frame(binding, manifest, authorization_index, trust)?,
        &state.encode_to_vec(),
    )?;
    let mut bytes = Vec::with_capacity(16 + capsule.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&authorization_index.to_be_bytes());
    bytes.extend_from_slice(&capsule);
    if bytes.len() > MAX_BYTES {
        return Err("hard-state capsule exceeds bounds");
    }
    Ok(bytes)
}
fn open_with(
    trust: &Trust,
    binding: &Binding,
    manifest: &str,
    applied: u64,
    bytes: &[u8],
    current: bool,
) -> Result<Opened> {
    if bytes.len() < 16 || bytes.len() > MAX_BYTES || &bytes[..8] != MAGIC {
        return Err("unsupported signed hard-state format");
    }
    let index = u64::from_be_bytes(
        bytes[8..16]
            .try_into()
            .map_err(|_| "invalid hard-state boundary")?,
    );
    if index > applied {
        return Err("hard-state authority exceeds local applied state");
    }
    let associated = frame(binding, manifest, index, trust)?;
    let (payload, owner) = if current {
        trust.open_current_capsule(Purpose::RaftHardState, index, &associated, &bytes[16..])?
    } else {
        trust.open_capsule(Purpose::RaftHardState, index, &associated, &bytes[16..])?
    };
    if owner != binding.node_id || payload.len() > 128 {
        return Err("hard-state owner or payload bounds invalid");
    }
    let state = HardState::decode(payload).map_err(|_| "invalid signed hard state")?;
    if state.encode_to_vec() != payload {
        return Err("noncanonical signed hard state");
    }
    require_boundary(&state, index)?;
    Ok(Opened {
        state,
        authorization_index: index,
    })
}
pub(super) fn open(
    trust: &Trust,
    binding: &Binding,
    manifest: &str,
    applied: u64,
    bytes: &[u8],
) -> Result<Opened> {
    open_with(trust, binding, manifest, applied, bytes, false)
}
pub(super) fn open_current(
    trust: &Trust,
    binding: &Binding,
    manifest: &str,
    applied: u64,
    bytes: &[u8],
) -> Result<Opened> {
    open_with(trust, binding, manifest, applied, bytes, true)
}
pub(super) fn read(
    db: &Connection,
    trust: &Trust,
    binding: &Binding,
    manifest: &str,
    applied: u64,
) -> Result<Option<HardState>> {
    let encoded: Option<Vec<u8>> = db
        .query_row(
            "SELECT length(value),value FROM meta WHERE key='hard'",
            [],
            |row| {
                let length: i64 = row.get(0)?;
                if !(16..=MAX_BYTES as i64).contains(&length) {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                row.get(1)
            },
        )
        .optional()
        .map_err(|_| "signed hard state unavailable")?;
    encoded
        .map(|value| open(trust, binding, manifest, applied, &value).map(|v| v.state))
        .transpose()
}
pub(super) fn require_progress(previous: &HardState, next: &HardState) -> Result<()> {
    if next.term < previous.term
        || next.commit < previous.commit
        || (next.term == previous.term && previous.vote != 0 && next.vote != previous.vote)
    {
        return Err("hard-state update would regress term, vote or commit");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::VersionRange;
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn signed_hard_state_binds_owner_instance_manifest_index_and_historical_authority() {
        let identities = Identity::test_cluster_explicit("signed-hard-state", &[1, 2]);
        let identity = &identities[0];
        let binding = Binding {
            version: 1,
            kind: crate::admission::Kind::Service,
            scope: identity.scope().into(),
            node_id: 1,
            instance_id: "a".repeat(32),
        };
        let manifest = "b".repeat(96);
        let state = HardState {
            term: 4,
            vote: 2,
            commit: 12,
        };
        let bytes = seal(
            identity,
            identity.verifier(),
            &binding,
            &manifest,
            9,
            &state,
        )
        .unwrap();
        let opened = open(identity.verifier(), &binding, &manifest, 9, &bytes).unwrap();
        assert_eq!(opened.state, state);
        assert_eq!(opened.authorization_index, 9);
        assert!(open(identity.verifier(), &binding, &manifest, 8, &bytes).is_err());
        assert!(open(identity.verifier(), &binding, &"c".repeat(96), 9, &bytes).is_err());
        let mut wrong = binding.clone();
        wrong.instance_id = "d".repeat(32);
        assert!(open(identity.verifier(), &wrong, &manifest, 9, &bytes).is_err());
        wrong.node_id = 2;
        assert!(open(identity.verifier(), &wrong, &manifest, 9, &bytes).is_err());
        assert!(seal(
            &identities[1],
            identity.verifier(),
            &binding,
            &manifest,
            9,
            &state
        )
        .is_err());
        assert!(open(
            identity.verifier(),
            &binding,
            &manifest,
            9,
            &state.encode_to_vec()
        )
        .is_err());
        assert!(open(identity.verifier(), &binding, &manifest, 9, &bytes[..15]).is_err());
        assert!(open(
            identity.verifier(),
            &binding,
            &manifest,
            9,
            &vec![0; MAX_BYTES + 1]
        )
        .is_err());
        for position in [0, 8, 16, bytes.len() - 1] {
            let mut altered = bytes.clone();
            altered[position] ^= 1;
            assert!(open(identity.verifier(), &binding, &manifest, 20, &altered).is_err());
        }
        let mut document = identity.verifier().public_document().unwrap();
        let key = document
            .keys
            .iter_mut()
            .find(|key| key.node_id == 1)
            .unwrap();
        key.active = false;
        key.bounds = BTreeMap::from([(
            Purpose::RaftHardState,
            VersionRange {
                from: 0,
                through: Some(9),
            },
        )]);
        let historical = Trust::from_document(identity.scope(), document.clone()).unwrap();
        open(&historical, &binding, &manifest, 12, &bytes).unwrap();
        assert!(open_current(&historical, &binding, &manifest, 12, &bytes).is_err());
        assert!(seal(identity, &historical, &binding, &manifest, 9, &state).is_err());
        document
            .keys
            .iter_mut()
            .find(|key| key.node_id == 1)
            .unwrap()
            .bounds
            .get_mut(&Purpose::RaftHardState)
            .unwrap()
            .through = Some(8);
        let expired = Trust::from_document(identity.scope(), document).unwrap();
        assert!(open(&expired, &binding, &manifest, 12, &bytes).is_err());
        let mut restricted = identity.verifier().public_document().unwrap();
        restricted
            .keys
            .iter_mut()
            .find(|key| key.node_id == 1)
            .unwrap()
            .purposes = Some(BTreeSet::from([Purpose::RaftEntry]));
        let restricted = Trust::from_document(identity.scope(), restricted).unwrap();
        assert!(seal(identity, &restricted, &binding, &manifest, 9, &state).is_err());
        assert!(open(&restricted, &binding, &manifest, 9, &bytes).is_err());
        let mut next = state.clone();
        next.vote = 1;
        assert!(require_progress(&state, &next).is_err());
        next.vote = 0;
        assert!(require_progress(&state, &next).is_err());
        next.term += 1;
        require_progress(&state, &next).unwrap();
        next.commit -= 1;
        assert!(require_progress(&state, &next).is_err());
        next = state.clone();
        next.term -= 1;
        assert!(require_progress(&state, &next).is_err());
        next = state.clone();
        next.commit = 8;
        assert!(seal(identity, identity.verifier(), &binding, &manifest, 9, &next).is_err());
    }
}
