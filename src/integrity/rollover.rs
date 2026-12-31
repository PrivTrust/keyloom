//! Public, signed machine-trust transitions. This module never activates files
//! or changes a running identity. Activation requires separate artifact checks.
use super::{Identity, Proof, PublicIdentity, Purpose, Result, Trust, TrustedKeys};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

pub const MAX_TRANSITIONS: usize = 16;
pub const MAX_BUNDLE_BYTES: usize = 262_144;
const MAX_APPROVALS: usize = 64;

/// Version domains are independent: a log index is not an audit counter.
pub const PURPOSES: [Purpose; 26] = [
    Purpose::ReplicatedMutation,
    Purpose::RaftEntry,
    Purpose::RaftHardState,
    Purpose::StateManifest,
    Purpose::Snapshot,
    Purpose::LocalAudit,
    Purpose::LocalAuditState,
    Purpose::AuditEvent,
    Purpose::AuditDelivery,
    Purpose::AuditAcknowledgement,
    Purpose::AuditRejection,
    Purpose::AuditReceiverState,
    Purpose::AuditIntentChallenge,
    Purpose::AuditIntent,
    Purpose::AuditIntentResponse,
    Purpose::KeyPreparationIntent,
    Purpose::KeyPreparationChallenge,
    Purpose::KeyPreparationRequest,
    Purpose::KeyPreparationAcknowledgement,
    Purpose::KeyPreparationControl,
    Purpose::KeyPreparationControlResponse,
    Purpose::TrustTransition,
    Purpose::MembershipTransition,
    Purpose::MembershipPossession,
    Purpose::ClusterCustodyRequest,
    Purpose::ClusterCustodyResponse,
];

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalRole {
    PreviousApproval,
    SuccessorPossession,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub version: u32,
    pub epoch: u64,
    pub previous_sha384: String,
    pub next: TrustedKeys,
    pub previous_approvals: Vec<Proof>,
    pub successor_possessions: Vec<Proof>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub version: u32,
    pub genesis: TrustedKeys,
    pub transitions: Vec<Transition>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endorsement {
    pub version: u32,
    pub role: ApprovalRole,
    pub proof: Proof,
}
impl Endorsement {
    pub fn load(path: &Path) -> Result<Self> {
        serde_json::from_slice(&super::read_file(path, false)?)
            .map_err(|_| "invalid machine transition endorsement")
    }
}
impl Transition {
    pub fn load(path: &Path) -> Result<Self> {
        serde_json::from_slice(&super::read_file(path, false)?)
            .map_err(|_| "invalid machine transition draft")
    }
}

fn same_metadata(a: &PublicIdentity, b: &PublicIdentity) -> Result<bool> {
    Ok(
        serde_json::to_vec(a).map_err(|_| "invalid machine key metadata")?
            == serde_json::to_vec(b).map_err(|_| "invalid machine key metadata")?,
    )
}
fn successors(previous: &Trust, next: &TrustedKeys) -> Result<Trust> {
    let next = Trust::from_document(previous.scope(), next.clone())?;
    if next.node_ids() != previous.node_ids() {
        return Err("machine rollover cannot change the active node roster");
    }
    let mut changed = false;
    for (id, old) in &previous.trusted {
        let new = next
            .trusted
            .get(id)
            .ok_or("machine rollover must retain historical keys")?;
        if old.metadata.node_id != new.metadata.node_id
            || old.bytes != new.bytes
            || old.metadata.purposes != new.metadata.purposes
        {
            return Err("machine rollover changed a retained key identity");
        }
        if !old.metadata.active || new.metadata.active {
            if !same_metadata(&old.metadata, &new.metadata)? {
                return Err("machine rollover changed retained key authority");
            }
        } else {
            changed = true;
            for purpose in PURPOSES {
                if old
                    .metadata
                    .purposes
                    .as_ref()
                    .is_some_and(|allowed| !allowed.contains(&purpose))
                {
                    continue;
                }
                let range = new
                    .metadata
                    .bounds
                    .get(&purpose)
                    .ok_or("retired machine key requires every purpose boundary")?;
                let end = range
                    .through
                    .ok_or("retired machine key requires finite boundaries")?;
                let old_range = old.metadata.bounds.get(&purpose);
                if range.from != old_range.map_or(0, |r| r.from)
                    || old_range
                        .and_then(|r| r.through)
                        .is_some_and(|old_end| end > old_end)
                {
                    return Err("machine rollover widened historical key authority");
                }
            }
        }
    }
    for (id, new) in &next.trusted {
        if !previous.trusted.contains_key(id) && !new.metadata.active {
            return Err("machine rollover cannot introduce unrelated historical keys");
        }
        if !previous.trusted.contains_key(id) {
            let predecessor = previous
                .trusted
                .values()
                .find(|old| old.metadata.active && old.metadata.node_id == new.metadata.node_id)
                .ok_or("machine rollover requires an active predecessor")?;
            if predecessor.metadata.purposes != new.metadata.purposes {
                return Err("machine rollover cannot change signing purposes");
            }
        }
    }
    if !changed {
        return Err("machine rollover must replace an active signing key");
    }
    Ok(next)
}
fn frame(anchor: &str, transition: &Transition, role: ApprovalRole) -> Result<Vec<u8>> {
    let next = Trust::from_document(&transition.next.scope, transition.next.clone())?;
    serde_json::to_vec(&(
        "keyloom:machine-trust-transition:v1",
        anchor,
        transition.version,
        transition.epoch,
        &transition.previous_sha384,
        next.trust_digest(),
        role,
    ))
    .map_err(|_| "machine transition frame unavailable")
}
fn approvals(
    trust: &Trust,
    anchor: &str,
    transition: &Transition,
    role: ApprovalRole,
    proofs: &[Proof],
) -> Result<()> {
    let expected: BTreeSet<_> = trust
        .trusted
        .iter()
        .filter(|(_, key)| key.metadata.active)
        .map(|(id, _)| id.as_str())
        .collect();
    if proofs.len() != expected.len() || proofs.len() > MAX_APPROVALS {
        return Err("machine transition requires the exact active signer set");
    }
    let mut seen = BTreeSet::new();
    let message = frame(anchor, transition, role)?;
    for proof in proofs {
        if !expected.contains(proof.key_id.as_str()) || !seen.insert(proof.key_id.as_str()) {
            return Err("duplicate or unexpected machine transition approval");
        }
        trust.verify_current(Purpose::TrustTransition, transition.epoch, &message, proof)?;
    }
    Ok(())
}
impl Bundle {
    pub(crate) fn inspect_history(&self, trust: &Trust) -> Result<()> {
        let anchor = self.anchor_digest()?;
        for transition in &self.transitions {
            for (role, proofs) in [
                (
                    ApprovalRole::PreviousApproval,
                    &transition.previous_approvals,
                ),
                (
                    ApprovalRole::SuccessorPossession,
                    &transition.successor_possessions,
                ),
            ] {
                let message = frame(&anchor, transition, role)?;
                for proof in proofs {
                    trust.verify(Purpose::TrustTransition, transition.epoch, &message, proof)?;
                }
            }
        }
        Ok(())
    }
    pub fn load(path: &Path, expected_anchor: &str) -> Result<Self> {
        Self::parse(&super::read_file(path, false)?, expected_anchor)
    }
    pub fn new(genesis: TrustedKeys) -> Result<Self> {
        let (genesis, _) = super::validated_trust(genesis)?;
        Ok(Self {
            version: 2,
            genesis,
            transitions: Vec::new(),
        })
    }
    pub fn anchor_digest(&self) -> Result<String> {
        Ok(
            Trust::from_document(&self.genesis.scope, self.genesis.clone())?
                .trust_digest()
                .into(),
        )
    }
    pub fn parse(bytes: &[u8], expected_anchor: &str) -> Result<Self> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err("machine trust bundle exceeds file limit");
        }
        let bundle: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid machine trust bundle")?;
        bundle.verify(expected_anchor)?;
        Ok(bundle)
    }
    pub fn encode(&self, expected_anchor: &str) -> Result<Vec<u8>> {
        self.verify(expected_anchor)?;
        let bytes = serde_json::to_vec(self).map_err(|_| "machine trust bundle encoding failed")?;
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err("machine trust bundle exceeds file limit");
        }
        Ok(bytes)
    }
    /// The caller supplies the independently pinned original anchor.
    pub fn verify(&self, expected_anchor: &str) -> Result<Trust> {
        if self.version != 2 || self.transitions.len() > MAX_TRANSITIONS {
            return Err("unsupported machine trust bundle version or history length");
        }
        let mut previous = Trust::from_document(&self.genesis.scope, self.genesis.clone())?;
        if previous.trust_digest() != expected_anchor {
            return Err("machine trust bundle original anchor mismatch");
        }
        for (index, transition) in self.transitions.iter().enumerate() {
            let next = self.validate_next(&previous, index as u64 + 1, transition)?;
            approvals(
                &previous,
                expected_anchor,
                transition,
                ApprovalRole::PreviousApproval,
                &transition.previous_approvals,
            )?;
            approvals(
                &next,
                expected_anchor,
                transition,
                ApprovalRole::SuccessorPossession,
                &transition.successor_possessions,
            )?;
            previous = next;
        }
        Ok(previous)
    }
    fn validate_next(
        &self,
        previous: &Trust,
        epoch: u64,
        transition: &Transition,
    ) -> Result<Trust> {
        if transition.version != 1
            || transition.epoch != epoch
            || transition.previous_sha384 != previous.trust_digest()
        {
            return Err("machine transition predecessor or epoch mismatch");
        }
        successors(previous, &transition.next)
    }
    pub fn prepare(&self, expected_anchor: &str, next: TrustedKeys) -> Result<Transition> {
        let previous = self.verify(expected_anchor)?;
        if self.transitions.len() >= MAX_TRANSITIONS {
            return Err("machine transition history limit reached");
        }
        let (next, _) = super::validated_trust(next)?;
        successors(&previous, &next)?;
        Ok(Transition {
            version: 1,
            epoch: self.transitions.len() as u64 + 1,
            previous_sha384: previous.trust_digest().into(),
            next,
            previous_approvals: Vec::new(),
            successor_possessions: Vec::new(),
        })
    }
    /// Node-local endorsement; the resulting proof contains no private material.
    pub fn endorse(
        &self,
        expected_anchor: &str,
        transition: &Transition,
        signer: &Identity,
        role: ApprovalRole,
    ) -> Result<Proof> {
        let previous = self.verify(expected_anchor)?;
        let next = self.validate_next(&previous, self.transitions.len() as u64 + 1, transition)?;
        let authority = match role {
            ApprovalRole::PreviousApproval => &previous,
            ApprovalRole::SuccessorPossession => &next,
        };
        let proof = signer.sign(
            Purpose::TrustTransition,
            transition.epoch,
            &frame(expected_anchor, transition, role)?,
        )?;
        authority.verify_current(
            Purpose::TrustTransition,
            transition.epoch,
            &frame(expected_anchor, transition, role)?,
            &proof,
        )?;
        Ok(proof)
    }
    pub fn append(&self, expected_anchor: &str, transition: Transition) -> Result<Self> {
        let mut bundle = self.clone();
        bundle.transitions.push(transition);
        bundle.encode(expected_anchor)?;
        Ok(bundle)
    }
    pub fn collect(
        &self,
        expected_anchor: &str,
        mut transition: Transition,
        endorsements: Vec<Endorsement>,
    ) -> Result<Self> {
        if !transition.previous_approvals.is_empty()
            || !transition.successor_possessions.is_empty()
            || endorsements.len() > 2 * MAX_APPROVALS
        {
            return Err("machine draft must be unsigned with a bounded endorsement set");
        }
        for endorsement in endorsements {
            if endorsement.version != 1 {
                return Err("unsupported machine transition endorsement version");
            }
            match endorsement.role {
                ApprovalRole::PreviousApproval => {
                    transition.previous_approvals.push(endorsement.proof)
                }
                ApprovalRole::SuccessorPossession => {
                    transition.successor_possessions.push(endorsement.proof)
                }
            }
        }
        self.append(expected_anchor, transition)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::{Config, Provision, SecretDocument, VersionRange};
    use std::path::PathBuf;

    fn identity(provision: &Provision, trust: TrustedKeys) -> Identity {
        Identity::from_documents(
            &Config {
                audit_recipient_file: PathBuf::new(),
                scope: trust.scope.clone(),
                node_id: provision.public.node_id,
                secret_key_file: PathBuf::new(),
                trusted_keys_file: PathBuf::new(),
            },
            &serde_json::from_slice::<SecretDocument>(provision.secret_document()).unwrap(),
            trust,
            crate::audit::Recipient::generate().unwrap().recipient,
        )
        .unwrap()
    }
    fn retire(key: &mut PublicIdentity) {
        key.active = false;
        key.bounds = PURPOSES
            .into_iter()
            .map(|p| {
                (
                    p,
                    VersionRange {
                        from: 0,
                        through: Some(1000),
                    },
                )
            })
            .collect();
    }
    struct Fixture {
        bundle: Bundle,
        next: TrustedKeys,
        old: Vec<Identity>,
        new: Vec<Identity>,
        generated: Vec<Provision>,
        anchor: String,
    }
    impl Fixture {
        fn new() -> Self {
            let scope = "machine-rollover-test";
            let generated: Vec<_> = [1, 2, 1, 2]
                .into_iter()
                .map(|id| crate::integrity::generate(scope, id).unwrap())
                .collect();
            let genesis = TrustedKeys {
                version: 1,
                scope: scope.into(),
                keys: generated[..2].iter().map(|p| p.public.clone()).collect(),
            };
            let mut next = genesis.clone();
            next.keys.iter_mut().for_each(retire);
            next.keys
                .extend(generated[2..].iter().map(|p| p.public.clone()));
            let old = generated[..2]
                .iter()
                .map(|p| identity(p, genesis.clone()))
                .collect();
            let new = generated[2..]
                .iter()
                .map(|p| identity(p, next.clone()))
                .collect();
            let bundle = Bundle::new(genesis).unwrap();
            let anchor = bundle.anchor_digest().unwrap();
            Self {
                bundle,
                next,
                old,
                new,
                generated,
                anchor,
            }
        }
        fn approved(&self) -> Transition {
            let mut transition = self
                .bundle
                .prepare(&self.anchor, self.next.clone())
                .unwrap();
            transition.previous_approvals = self
                .old
                .iter()
                .map(|s| {
                    self.bundle
                        .endorse(&self.anchor, &transition, s, ApprovalRole::PreviousApproval)
                        .unwrap()
                })
                .collect();
            transition.successor_possessions = self
                .new
                .iter()
                .map(|s| {
                    self.bundle
                        .endorse(
                            &self.anchor,
                            &transition,
                            s,
                            ApprovalRole::SuccessorPossession,
                        )
                        .unwrap()
                })
                .collect();
            transition
        }
    }
    #[test]
    fn signed_rollover_preserves_the_anchor_and_historical_verification_without_current_authority()
    {
        let fixture = Fixture::new();
        let mut transition = fixture.approved();
        // Approval order is irrelevant; the exact distinct signer set is required.
        transition.previous_approvals.reverse();
        let bundle = fixture.bundle.append(&fixture.anchor, transition).unwrap();
        let current = bundle.verify(&fixture.anchor).unwrap();
        assert_eq!(bundle.anchor_digest().unwrap(), fixture.anchor);
        assert_ne!(current.trust_digest(), fixture.anchor);
        let old = fixture.old[0]
            .sign(Purpose::StateManifest, 12, b"historical-state")
            .unwrap();
        current
            .verify(Purpose::StateManifest, 12, b"historical-state", &old)
            .unwrap();
        assert!(current
            .verify_current(Purpose::StateManifest, 12, b"historical-state", &old)
            .is_err());
        let late = fixture.old[0]
            .sign(Purpose::StateManifest, 1001, b"outside-boundary")
            .unwrap();
        assert!(current
            .verify(Purpose::StateManifest, 1001, b"outside-boundary", &late)
            .is_err());
        let new = fixture.new[0]
            .sign(Purpose::StateManifest, 1001, b"new-state")
            .unwrap();
        current
            .verify_current(Purpose::StateManifest, 1001, b"new-state", &new)
            .unwrap();
        let bytes = bundle.encode(&fixture.anchor).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("secret_key"));
        let parsed = Bundle::parse(&bytes, &fixture.anchor).unwrap();
        assert_eq!(
            parsed.verify(&fixture.anchor).unwrap().trust_digest(),
            current.trust_digest()
        );
        assert!(Bundle::parse(&bytes, &"0".repeat(96)).is_err());
    }
    #[test]
    fn missing_duplicate_transplanted_or_altered_approvals_cannot_publish_a_transition() {
        let fixture = Fixture::new();
        let valid = fixture.approved();
        let rejects = |t| assert!(fixture.bundle.append(&fixture.anchor, t).is_err());
        let mut missing = valid.clone();
        missing.previous_approvals.pop();
        rejects(missing);
        let mut missing = valid.clone();
        missing.successor_possessions.pop();
        rejects(missing);
        let mut duplicate = valid.clone();
        duplicate.previous_approvals[1] = duplicate.previous_approvals[0].clone();
        rejects(duplicate);
        let mut role = valid.clone();
        role.successor_possessions = role.previous_approvals.clone();
        rejects(role);
        let mut wrong_content = valid.clone();
        wrong_content
            .next
            .keys
            .iter_mut()
            .find(|key| !key.active)
            .unwrap()
            .bounds
            .get_mut(&Purpose::Snapshot)
            .unwrap()
            .through = Some(999);
        rejects(wrong_content);
        let mut wrong_predecessor = valid.clone();
        wrong_predecessor.previous_sha384 = "0".repeat(96);
        rejects(wrong_predecessor);
        let mut wrong_epoch = valid.clone();
        wrong_epoch.epoch += 1;
        rejects(wrong_epoch);
        let mut wrong_role = valid.clone();
        wrong_role.previous_approvals[0] = fixture
            .bundle
            .endorse(
                &fixture.anchor,
                &valid,
                &fixture.new[0],
                ApprovalRole::SuccessorPossession,
            )
            .unwrap();
        rejects(wrong_role);
        let mut wrong_signature = valid.clone();
        wrong_signature.successor_possessions[0].signature =
            wrong_signature.previous_approvals[0].signature.clone();
        rejects(wrong_signature);
        let mut wrong_version = valid.clone();
        wrong_version.version = 2;
        rejects(wrong_version);
        assert!(fixture
            .bundle
            .endorse(
                &fixture.anchor,
                &valid,
                &fixture.new[0],
                ApprovalRole::PreviousApproval
            )
            .is_err());
        assert!(fixture
            .bundle
            .endorse(
                &fixture.anchor,
                &valid,
                &fixture.old[0],
                ApprovalRole::SuccessorPossession
            )
            .is_err());
        let bundle = fixture
            .bundle
            .append(&fixture.anchor, valid.clone())
            .unwrap();
        assert!(bundle.append(&fixture.anchor, valid).is_err());
    }
    #[test]
    fn restricted_purposes_survive_rollover_and_cannot_be_expanded() {
        let mut fixture = Fixture::new();
        let allowed =
            std::collections::BTreeSet::from([Purpose::Snapshot, Purpose::TrustTransition]);
        for key in &mut fixture.bundle.genesis.keys {
            key.purposes = Some(allowed.clone());
        }
        for key in &mut fixture.next.keys {
            key.purposes = Some(allowed.clone());
            key.bounds.retain(|purpose, _| allowed.contains(purpose));
        }
        fixture.anchor = Trust::from_document(
            &fixture.bundle.genesis.scope,
            fixture.bundle.genesis.clone(),
        )
        .unwrap()
        .trust_digest()
        .into();
        fixture.old = fixture.generated[..2]
            .iter()
            .map(|material| identity(material, fixture.bundle.genesis.clone()))
            .collect();
        fixture.new = fixture.generated[2..]
            .iter()
            .map(|material| identity(material, fixture.next.clone()))
            .collect();
        let transition = fixture.approved();
        let bundle = fixture.bundle.append(&fixture.anchor, transition).unwrap();
        let verified = bundle.verify(&fixture.anchor).unwrap();
        let proof = fixture.new[0]
            .sign(Purpose::Snapshot, 1, b"snapshot")
            .unwrap();
        verified
            .verify_current(Purpose::Snapshot, 1, b"snapshot", &proof)
            .unwrap();
        assert!(fixture.new[0]
            .sign(Purpose::AuditReceiverState, 1, b"receiver")
            .is_err());
        for retained in [true, false] {
            let mut expanded = fixture.next.clone();
            expanded
                .keys
                .iter_mut()
                .find(|key| key.active != retained)
                .unwrap()
                .purposes = None;
            assert!(fixture.bundle.prepare(&fixture.anchor, expanded).is_err());
        }
    }

    #[test]
    fn roster_history_and_every_retirement_boundary_are_enforced() {
        let fixture = Fixture::new();
        let rejects = |next| assert!(fixture.bundle.prepare(&fixture.anchor, next).is_err());
        let mut narrowed_retained = fixture.next.clone();
        narrowed_retained.keys[0].purposes =
            Some(std::collections::BTreeSet::from([Purpose::Snapshot]));
        rejects(narrowed_retained);
        let mut changed_successor = fixture.next.clone();
        changed_successor
            .keys
            .iter_mut()
            .find(|key| key.active)
            .unwrap()
            .purposes = Some(std::collections::BTreeSet::from([Purpose::TrustTransition]));
        rejects(changed_successor);
        rejects(fixture.bundle.genesis.clone());
        let mut changed = fixture.next.clone();
        changed.scope = "different-scope".into();
        rejects(changed);
        let mut changed = fixture.next.clone();
        changed
            .keys
            .retain(|k| k.key_id != fixture.generated[0].public.key_id);
        rejects(changed);
        let mut changed = fixture.next.clone();
        changed.keys[2].node_id = 3;
        rejects(changed);
        let mut changed = fixture.next.clone();
        changed.keys[0].bounds.remove(&Purpose::AuditRejection);
        rejects(changed);
        let mut changed = fixture.next.clone();
        changed.keys[0]
            .bounds
            .get_mut(&Purpose::Snapshot)
            .unwrap()
            .through = None;
        rejects(changed);
        let mut original = fixture.bundle.genesis.clone();
        original.keys[0].bounds.insert(
            Purpose::Snapshot,
            VersionRange {
                from: 0,
                through: Some(25),
            },
        );
        let bounded = Bundle::new(original).unwrap();
        assert!(bounded
            .prepare(&bounded.anchor_digest().unwrap(), fixture.next.clone())
            .is_err());
        let bundle = fixture
            .bundle
            .append(&fixture.anchor, fixture.approved())
            .unwrap();
        let mut resurrect = fixture.next.clone();
        resurrect.keys[0].active = true;
        resurrect.keys[2].active = false;
        retire(&mut resurrect.keys[2]);
        assert!(bundle.prepare(&fixture.anchor, resurrect).is_err());
        let mut removed = fixture.next.clone();
        removed.keys.remove(0);
        assert!(bundle.prepare(&fixture.anchor, removed).is_err());
        let mut widened = fixture.next.clone();
        widened.keys[0]
            .bounds
            .get_mut(&Purpose::Snapshot)
            .unwrap()
            .through = Some(1001);
        assert!(bundle.prepare(&fixture.anchor, widened).is_err());
    }
    #[test]
    fn sequential_partial_rollovers_bind_each_epoch_and_cannot_reorder_history() {
        let fixture = Fixture::new();
        let first = fixture.approved();
        let bundle = fixture
            .bundle
            .append(&fixture.anchor, first.clone())
            .unwrap();
        let material = crate::integrity::generate("machine-rollover-test", 1).unwrap();
        let mut next = fixture.next.clone();
        retire(&mut next.keys[2]);
        next.keys.push(material.public.clone());
        let replacement = identity(&material, next.clone());
        let mut second = bundle.prepare(&fixture.anchor, next).unwrap();
        second.previous_approvals = fixture
            .new
            .iter()
            .map(|s| {
                bundle
                    .endorse(&fixture.anchor, &second, s, ApprovalRole::PreviousApproval)
                    .unwrap()
            })
            .collect();
        second.successor_possessions = [&replacement, &fixture.new[1]]
            .into_iter()
            .map(|s| {
                bundle
                    .endorse(
                        &fixture.anchor,
                        &second,
                        s,
                        ApprovalRole::SuccessorPossession,
                    )
                    .unwrap()
            })
            .collect();
        let final_bundle = bundle.append(&fixture.anchor, second.clone()).unwrap();
        final_bundle.verify(&fixture.anchor).unwrap();
        let mut reordered = final_bundle.clone();
        reordered.transitions.reverse();
        assert!(reordered.verify(&fixture.anchor).is_err());
        let mut missing = final_bundle.clone();
        missing.transitions.remove(0);
        assert!(missing.verify(&fixture.anchor).is_err());
        let mut replayed = final_bundle;
        replayed.transitions[1] = first;
        assert!(replayed.verify(&fixture.anchor).is_err());
        assert!(fixture.bundle.append(&fixture.anchor, second).is_err());
    }
    #[test]
    fn public_bundle_parsing_is_bounded_and_rejects_unrecognized_fields() {
        let fixture = Fixture::new();
        let bundle = fixture
            .bundle
            .append(&fixture.anchor, fixture.approved())
            .unwrap();
        let encoded = bundle.encode(&fixture.anchor).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        value["private_key"] = "FORBIDDEN_PRIVATE_FIELD".into();
        assert!(Bundle::parse(&serde_json::to_vec(&value).unwrap(), &fixture.anchor).is_err());
        assert!(Bundle::parse(&vec![b' '; MAX_BUNDLE_BYTES + 1], &fixture.anchor).is_err());
        let mut too_many = bundle.clone();
        too_many.transitions = vec![bundle.transitions[0].clone(); MAX_TRANSITIONS + 1];
        assert!(too_many.verify(&fixture.anchor).is_err());
        let mut version = bundle;
        version.version = 3;
        assert!(version.verify(&fixture.anchor).is_err());
    }
}
