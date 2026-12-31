//! Rooted public successor verification. Verification is not live installation,
//! a catch-up check, or evidence that an application transaction committed.
use super::{
    approvals::{Assertion, Context, Intent},
    digest, endpoint,
    view::Current,
    Descriptor, FoundingRoot, Role, MAX_BYTES,
};
use crate::{
    cluster::{
        membership::planning::{Action, Plan},
        Result,
    },
    integrity::{Identity, Proof, Purpose, Trust, TrustedKeys, VersionRange},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const MAX_REVISIONS: usize = 16;
const LEARNER: [Purpose; 8] = [
    Purpose::RaftEntry,
    Purpose::RaftHardState,
    Purpose::StateManifest,
    Purpose::Snapshot,
    Purpose::LocalAudit,
    Purpose::LocalAuditState,
    Purpose::AuditEvent,
    Purpose::MembershipPossession,
];
// These exchanges use fresh nonce/intent binding at protocol sequence zero,
// rather than a Raft-index frontier. They become available only to voters.
const PEER_RPC: [Purpose; 11] = [
    Purpose::AuditIntentChallenge,
    Purpose::AuditIntent,
    Purpose::AuditIntentResponse,
    Purpose::KeyPreparationIntent,
    Purpose::KeyPreparationChallenge,
    Purpose::KeyPreparationRequest,
    Purpose::KeyPreparationAcknowledgement,
    Purpose::KeyPreparationControl,
    Purpose::KeyPreparationControlResponse,
    Purpose::ClusterCustodyRequest,
    Purpose::ClusterCustodyResponse,
];
const PROMOTION: [Purpose; 13] = [
    Purpose::ReplicatedMutation,
    Purpose::MembershipTransition,
    Purpose::AuditIntentChallenge,
    Purpose::AuditIntent,
    Purpose::AuditIntentResponse,
    Purpose::KeyPreparationIntent,
    Purpose::KeyPreparationChallenge,
    Purpose::KeyPreparationRequest,
    Purpose::KeyPreparationAcknowledgement,
    Purpose::KeyPreparationControl,
    Purpose::KeyPreparationControlResponse,
    Purpose::ClusterCustodyRequest,
    Purpose::ClusterCustodyResponse,
];

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    version: u32,
    plan: Plan,
    members: Vec<Descriptor>,
    active_keys: TrustedKeys,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    version: u32,
    cluster_id: String,
    root_sha384: String,
    predecessor_sha384: String,
    revision: u64,
    key_epoch: u64,
    plan: Plan,
    members: Vec<Descriptor>,
    active_keys: TrustedKeys,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub(super) node_id: u64,
    pub(super) key_id: String,
    pub(super) through: BTreeMap<Purpose, u64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Boundary {
    pub applied_index: u64,
    pub raft_term: u64,
    pub application_version: u64,
    pub state_sequence: u64,
    pub audit_sequence: u64,
    pub completion_audit_sha384: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    version: u32,
    candidate: Candidate,
    intent: Intent,
    approved_at: u64,
    boundary: Boundary,
    retirements: Vec<Retirement>,
    new_member_possession: Option<Proof>,
    learner_readiness: Vec<crate::cluster::LearnerReadiness>,
    approvals: Vec<Assertion>,
    authorization: Proof,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    version: u32,
    root: FoundingRoot,
    revisions: Vec<Revision>,
}

/// Constructed only by rooted verification; never deserialize an effective view.
#[derive(Clone)]
pub struct Effective {
    cluster_id: String,
    view: Current,
    trust: Trust,
    application_version: u64,
    raft_term: u64,
    retired_pins: BTreeSet<String>,
    retired_addresses: BTreeSet<String>,
}
mod revocation;
mod verification_cache;

fn bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| "membership successor encoding failed")?;
    if bytes.len() > MAX_BYTES {
        return Err("membership successor exceeds byte bound");
    }
    Ok(bytes)
}
fn same<T: Serialize>(a: &T, b: &T) -> Result<bool> {
    Ok(bytes(a)? == bytes(b)?)
}
fn hash<T: Serialize>(domain: &[u8], value: &T) -> Result<String> {
    let mut frame = domain.to_vec();
    frame.extend(bytes(value)?);
    Ok(crate::identity::fingerprint(&frame))
}
fn parse<T: for<'de> Deserialize<'de>>(input: &[u8]) -> Result<T> {
    if input.len() > MAX_BYTES {
        return Err("membership successor exceeds byte bound");
    }
    serde_json::from_slice(input).map_err(|_| "invalid membership successor document")
}
fn roles(plan: &Plan) -> BTreeMap<u64, Role> {
    let c = plan.configuration().to_raft();
    c.learners
        .into_iter()
        .map(|id| (id, Role::Learner))
        .chain(c.learners_next.into_iter().map(|id| (id, Role::Voter)))
        .chain(
            c.voters_outgoing
                .into_iter()
                .chain(c.voters)
                .map(|id| (id, Role::Voter)),
        )
        .collect()
}

impl Proposal {
    pub fn load(path: &Path) -> Result<Self> {
        parse(&crate::integrity::read_file(path, false)?)
    }
}
impl Candidate {
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&crate::integrity::read_file(path, false)?)
    }
    pub fn parse(input: &[u8]) -> Result<Self> {
        let candidate: Self = parse(input)?;
        if candidate.encode()? != input {
            return Err("noncanonical membership candidate");
        }
        Ok(candidate)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.version != 1
            || !digest(&self.root_sha384)
            || !digest(&self.predecessor_sha384)
            || self.revision == 0
            || self.revision > i64::MAX as u64
            || !crate::profile::identifier(&self.cluster_id)
        {
            return Err("invalid membership candidate context");
        }
        self.plan.encode()?;
        bytes(self)
    }
    pub fn digest(&self) -> Result<String> {
        self.encode()?;
        hash(b"keyloom:membership-successor:v1\0", self)
    }
    pub fn plan(&self) -> &Plan {
        &self.plan
    }
    pub fn possession(&self, identity: &Identity) -> Result<Proof> {
        let node_id = match self.plan.input().action {
            Action::AdmitLearner { node_id } => node_id,
            _ => return Err("only a new learner needs a membership possession proof"),
        };
        if identity.node_id() != node_id
            || self
                .active_keys
                .keys
                .iter()
                .all(|k| k.node_id != node_id || k.key_id != identity.key_id())
        {
            return Err("membership possession identity mismatch");
        }
        identity.sign(
            Purpose::MembershipPossession,
            self.revision,
            &self.possession_frame()?,
        )
    }
    fn possession_frame(&self) -> Result<Vec<u8>> {
        let mut frame = b"keyloom:membership-possession:v1\0".to_vec();
        frame.extend(self.digest()?.as_bytes());
        Ok(frame)
    }
    fn verify(&self, previous: &Effective) -> Result<()> {
        self.encode()?;
        if self.cluster_id != previous.cluster_id
            || self.root_sha384 != previous.view.root_sha384
            || self.predecessor_sha384 != previous.view.digest()?
            || self.revision
                != previous
                    .view
                    .revision
                    .checked_add(1)
                    .ok_or("membership revision exhausted")?
            || self.key_epoch != previous.view.key_epoch
            || self.plan.input().configuration != previous.view.configuration
            || self.plan.input().retired_node_ids != previous.view.retired_node_ids
        {
            return Err("membership candidate does not extend the current rooted view");
        }
        let canonical = crate::integrity::combine_trust(vec![self.active_keys.clone()])?;
        if self.active_keys.scope != previous.cluster_id
            || !same(&canonical, &self.active_keys)?
            || canonical
                .keys
                .iter()
                .any(|k| !k.active || k.purposes.is_none())
        {
            return Err("membership active keys must be canonical and explicitly restricted");
        }
        let expected = roles(&self.plan);
        if self.members.len() != expected.len() || canonical.keys.len() != expected.len() {
            return Err("membership descriptors and active keys must match complete configuration");
        }
        let old_trust = previous.trust.public_document()?;
        let mut last = 0;
        let mut addresses = BTreeSet::new();
        let mut pins = BTreeSet::new();
        let mut instances = BTreeSet::new();
        for member in &self.members {
            if member.node_id <= last
                || member
                    .admission_instance_id
                    .as_ref()
                    .is_some_and(|instance| {
                        instance.len() != 32
                            || !instance
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                            || !instances.insert(instance.clone())
                    })
                || expected.get(&member.node_id) != Some(&member.role)
                || member.address.len() > 512
                || !endpoint(&member.address)
                || !addresses.insert(&member.address)
                || member.server_name.is_empty()
                || member.server_name.len() > 253
                || tokio_rustls::rustls::pki_types::ServerName::try_from(member.server_name.clone())
                    .is_err()
                || !(1..=3).contains(&member.certificate_sha384.len())
                || member.certificate_sha384.windows(2).any(|w| w[0] >= w[1])
                || member
                    .certificate_sha384
                    .iter()
                    .any(|pin| !digest(pin) || !pins.insert(pin))
            {
                return Err("invalid membership successor descriptor");
            }
            last = member.node_id;
            let key = canonical
                .keys
                .iter()
                .find(|k| k.node_id == member.node_id)
                .ok_or("membership active key missing")?;
            if key.key_id != member.machine_key_id {
                return Err("membership descriptor key mismatch");
            }
            let allowed = key.purposes.as_ref().ok_or("membership purposes missing")?;
            if let Some(old) = previous
                .view
                .members
                .iter()
                .find(|d| d.node_id == member.node_id)
            {
                if old.role == Role::Voter && member.role == Role::Learner {
                    return Err(
                        "voter demotion requires a separate historical-permission transition",
                    );
                }
                let mut expected_member = old.clone();
                expected_member.role = member.role.clone();
                if member != &expected_member {
                    return Err(
                        "membership operation cannot change an existing transport descriptor",
                    );
                }
                let old_key = old_trust
                    .keys
                    .iter()
                    .find(|k| k.key_id == old.machine_key_id)
                    .ok_or("previous membership key missing")?;
                let mut expected_key = old_key.clone();
                if old.role == Role::Learner && member.role == Role::Voter {
                    expected_key
                        .purposes
                        .as_mut()
                        .ok_or("previous permissions missing")?
                        .extend(PROMOTION);
                }
                if !same(key, &expected_key)? {
                    return Err(
                        "membership operation cannot replace keys or widen unrelated purposes",
                    );
                }
            } else if member.role != Role::Learner
                || member.admission_instance_id.is_none()
                || !key.bounds.is_empty()
                || old_trust.keys.iter().any(|old| old.key_id == key.key_id)
                || previous.retired_addresses.contains(&member.address)
                || member.certificate_sha384.iter().any(|pin| {
                    previous.retired_pins.contains(pin)
                        || previous
                            .view
                            .members
                            .iter()
                            .any(|old| old.certificate_sha384.contains(pin))
                })
                || previous
                    .view
                    .members
                    .iter()
                    .any(|old| old.address == member.address)
                || *allowed != LEARNER.into_iter().collect()
            {
                return Err("new learner requires fresh transport and narrowly restricted key");
            }
        }
        Ok(())
    }
}

impl Effective {
    /// Public proposal preparation only. Live approval and fresh learner
    /// readiness remain requirements of the server-owned submission path.
    pub fn prepare_promotion(&self, mut node_ids: Vec<u64>) -> Result<Candidate> {
        node_ids.sort_unstable();
        self.prepare_member_transition(Action::PromoteLearners { node_ids })
    }
    pub fn prepare_promotion_completion(&self) -> Result<Candidate> {
        self.prepare_member_transition(Action::CompletePromotion {})
    }
    pub fn prepare_learner_removal(&self, node_id: u64) -> Result<Candidate> {
        self.prepare_member_transition(Action::RemoveLearner { node_id })
    }
    pub fn prepare_voter_removal(&self, mut node_ids: Vec<u64>) -> Result<Candidate> {
        node_ids.sort_unstable();
        self.prepare_member_transition(Action::RemoveVoters { node_ids })
    }
    pub fn prepare_removal_completion(&self) -> Result<Candidate> {
        self.prepare_member_transition(Action::CompleteRemoval {})
    }
    pub fn prepare_replacement(&self, old_node_id: u64, learner_node_id: u64) -> Result<Candidate> {
        self.prepare_member_transition(Action::ReplaceVoter {
            old_node_id,
            learner_node_id,
        })
    }
    pub fn prepare_replacement_completion(&self) -> Result<Candidate> {
        self.prepare_member_transition(Action::CompleteReplacement {})
    }
    fn prepare_member_transition(&self, action: Action) -> Result<Candidate> {
        let plan = crate::cluster::membership::planning::Input {
            version: 1,
            configuration: self.view.configuration.clone(),
            retired_node_ids: self.view.retired_node_ids.clone(),
            action,
        }
        .prepare()?;
        let target_roles = roles(&plan);
        let mut members = self.view.members.clone();
        members.retain(|member| target_roles.contains_key(&member.node_id));
        let mut active_keys = self.trust.public_document()?;
        active_keys
            .keys
            .retain(|key| key.active && target_roles.contains_key(&key.node_id));
        for member in &mut members {
            let role = target_roles
                .get(&member.node_id)
                .ok_or("membership target descriptor missing")?;
            if member.role == Role::Learner && *role == Role::Voter {
                active_keys
                    .keys
                    .iter_mut()
                    .find(|key| key.key_id == member.machine_key_id)
                    .ok_or("promotion target machine key missing")?
                    .purposes
                    .as_mut()
                    .ok_or("promotion target purposes missing")?
                    .extend(PROMOTION);
            }
            member.role = role.clone();
        }
        self.prepare(Proposal {
            version: 1,
            plan,
            members,
            active_keys,
        })
    }
    pub fn verifier(&self) -> &Trust {
        &self.trust
    }
    pub fn revision(&self) -> u64 {
        self.view.revision
    }
    pub fn root_sha384(&self) -> &str {
        &self.view.root_sha384
    }
    pub(super) fn current_view(&self) -> &Current {
        &self.view
    }
    fn founding(root: &FoundingRoot) -> Result<Self> {
        root.encode()?;
        Ok(Self {
            cluster_id: root.cluster_id.clone(),
            view: Current::genesis(root)?,
            trust: Trust::from_document(&root.cluster_id, root.founding_keys.clone())?,
            application_version: 0,
            raft_term: 0,
            retired_pins: BTreeSet::new(),
            retired_addresses: BTreeSet::new(),
        })
    }
    pub fn prepare(&self, mut proposal: Proposal) -> Result<Candidate> {
        if proposal.version != 1 {
            return Err("unsupported membership proposal format");
        }
        proposal.members.sort_by_key(|d| d.node_id);
        for d in &mut proposal.members {
            d.certificate_sha384.sort();
        }
        let candidate = Candidate {
            version: 1,
            cluster_id: self.cluster_id.clone(),
            root_sha384: self.view.root_sha384.clone(),
            predecessor_sha384: self.view.digest()?,
            revision: self
                .view
                .revision
                .checked_add(1)
                .ok_or("membership revision exhausted")?,
            key_epoch: self.view.key_epoch,
            plan: proposal.plan,
            members: proposal.members,
            active_keys: crate::integrity::combine_trust(vec![proposal.active_keys])?,
        };
        candidate.verify(self)?;
        Ok(candidate)
    }
    pub fn verify_candidate(&self, candidate: &Candidate) -> Result<()> {
        candidate.verify(self)
    }
    pub fn approval_context(
        &self,
        candidate: &Candidate,
        policy: String,
        hierarchy_generation: u64,
        seal_epoch: u64,
        authorization_generation: u64,
    ) -> Result<Context> {
        candidate.verify(self)?;
        if !digest(&policy) {
            return Err("membership identity policy digest invalid");
        }
        Ok(Context {
            cluster_id: self.cluster_id.clone(),
            root_sha384: self.view.root_sha384.clone(),
            membership_sha384: self.view.digest()?,
            membership_revision: self.view.revision,
            machine_key_epoch: self.view.key_epoch,
            configuration_index: self.view.configuration_index,
            predecessor_configuration_sha384: candidate.plan.predecessor_configuration_sha384()?,
            target_authority_sha384: candidate.digest()?,
            identity_policy_sha384: policy,
            authorization_generation,
            hierarchy_generation,
            seal_epoch,
            minimum_distinct_approvers: self.view.minimum_distinct_approvers,
        })
    }
    pub fn status(&self) -> Result<serde_json::Value> {
        Ok(
            serde_json::json!({"cluster_id":self.cluster_id,"authority":self.view.status()?,
            "runtime_authorization":"none","online_changes_available":false}),
        )
    }
    pub fn encode_trust(&self) -> Result<Vec<u8>> {
        bytes(&self.trust.public_document()?)
    }
}

impl Revision {
    pub(crate) fn readiness(&self) -> &[crate::cluster::LearnerReadiness] {
        &self.learner_readiness
    }
    pub(crate) fn readiness_matches_head(&self, head: &crate::state::Stamp) -> bool {
        self.learner_readiness
            .iter()
            .all(|evidence| evidence.before() == head)
    }
    fn verify_readiness(&self, previous: &Effective) -> Result<()> {
        use crate::cluster::{peer_authority, readiness::MembershipBoundary};
        let node_ids = self.candidate.plan.input().action.learner_targets();
        if node_ids.is_empty() {
            return if self.learner_readiness.is_empty() {
                Ok(())
            } else {
                Err("unexpected learner readiness evidence")
            };
        }
        if self.learner_readiness.len() != node_ids.len() {
            return Err("promotion requires fresh readiness from every target learner");
        }
        let view_digest = previous.view.digest()?;
        let intent_sha384 = self.intent.digest()?;
        for (node_id, evidence) in node_ids.iter().zip(&self.learner_readiness) {
            if evidence.node_id() != *node_id {
                return Err("promotion readiness inventory differs from target learners");
            }
            let target = previous.view.readiness_target(*node_id)?;
            let authority = peer_authority::shared_binding(
                &previous.cluster_id,
                Some(&previous.view.root_sha384),
                evidence.manifest(),
                Some(&view_digest),
                previous.view.configuration_index,
                &previous.view.configuration,
                &previous.trust,
            )?;
            evidence.verify_membership(MembershipBoundary {
                root: &previous.view.root_sha384,
                authority: &authority,
                trust: &previous.trust,
                source_node: self.issuer(),
                target: &target,
                operation_id: self.intent.operation_id(),
                intent_sha384: &intent_sha384,
                index: self.boundary.applied_index,
                state_sequence: self.boundary.state_sequence,
                term: self.boundary.raft_term,
                approved_at: self.approved_at,
            })?;
        }
        if self.learner_readiness.windows(2).any(|pair| {
            pair[0].manifest() != pair[1].manifest() || pair[0].before() != pair[1].before()
        }) {
            return Err("promotion learners disagree on manifest or logical head");
        }
        Ok(())
    }
    pub fn candidate(&self) -> &Candidate {
        &self.candidate
    }
    pub fn intent(&self) -> &Intent {
        &self.intent
    }
    pub fn boundary(&self) -> &Boundary {
        &self.boundary
    }
    pub fn approved_at(&self) -> u64 {
        self.approved_at
    }
    pub fn issuer(&self) -> u64 {
        self.authorization.node_id
    }
    pub(super) fn verify_successor(&self, previous: &Effective) -> Result<Effective> {
        self.advance(previous)
    }
    fn frame(&self) -> Result<Vec<u8>> {
        let mut frame = b"keyloom:membership-revision:v3\0".to_vec();
        frame.extend(bytes(&(
            self.version,
            &self.candidate,
            &self.intent,
            self.approved_at,
            &self.boundary,
            &self.retirements,
            &self.new_member_possession,
            &self.learner_readiness,
            &self.approvals,
        ))?);
        Ok(frame)
    }
    pub fn digest(&self) -> Result<String> {
        hash(b"keyloom:membership-revision-record:v1\0", self)
    }
    /// Trusted-server boundary. The caller must obtain approvals from the live
    /// collector and revalidate all coordinates under the final commit fence.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize(
        previous: &Effective,
        candidate: Candidate,
        intent: Intent,
        mut approvals: Vec<Assertion>,
        boundary: Boundary,
        new_member_possession: Option<Proof>,
        learner_readiness: Vec<crate::cluster::LearnerReadiness>,
        identity: &Identity,
    ) -> Result<Self> {
        approvals.sort_by(|a, b| a.operator_id.cmp(&b.operator_id));
        let approved_at = crate::identity::now();
        let retirements = revocation::derive(previous, &candidate, &boundary)?;
        let mut frame = b"keyloom:membership-revision:v3\0".to_vec();
        frame.extend(bytes(&(
            3_u32,
            &candidate,
            &intent,
            approved_at,
            &boundary,
            &retirements,
            &new_member_possession,
            &learner_readiness,
            &approvals,
        ))?);
        let authorization = identity.sign_current_with(
            previous.verifier(),
            Purpose::MembershipTransition,
            candidate.revision,
            &frame,
        )?;
        let revision = Self {
            version: 3,
            candidate,
            intent,
            approved_at,
            boundary,
            retirements,
            new_member_possession,
            learner_readiness,
            approvals,
            authorization,
        };
        revision.advance(previous)?;
        Ok(revision)
    }
    fn advance(&self, previous: &Effective) -> Result<Effective> {
        self.candidate.verify(previous)?;
        let c = &self.candidate;
        let context = self.intent.context();
        let (created, expires) = self.intent.validity();
        let expected = previous.approval_context(
            c,
            context.identity_policy_sha384.clone(),
            context.hierarchy_generation,
            context.seal_epoch,
            context.authorization_generation,
        )?;
        if self.version != 3
            || context != &expected
            || self.intent.plan() != &c.plan
            || self.approved_at < created
            || self.approved_at >= expires
            || self.boundary.applied_index <= previous.view.configuration_index
            || self.boundary.applied_index > i64::MAX as u64
            || self.boundary.raft_term == 0
            || self.boundary.raft_term > i64::MAX as u64
            || self.boundary.raft_term < previous.raft_term
            || self.boundary.applied_index < self.boundary.application_version
            || self.boundary.application_version <= previous.application_version
            || self.boundary.application_version > i64::MAX as u64 - 2
            || self.boundary.state_sequence != self.boundary.application_version + 2
            || self.boundary.audit_sequence == 0
            || self.boundary.audit_sequence > i64::MAX as u64
            || !digest(&self.boundary.completion_audit_sha384)
            || self.approvals.len() < previous.view.minimum_distinct_approvers as usize
            || self.approvals.len() > 32
        {
            return Err("membership revision context, approvals or application boundary invalid");
        }
        let intent_sha384 = self.intent.digest()?;
        let mut operators = BTreeSet::new();
        let mut subjects = BTreeSet::new();
        let mut slots = BTreeSet::new();
        let mut credentials = BTreeSet::new();
        let mut last = "";
        for approval in &self.approvals {
            if !crate::profile::identifier(&approval.operator_id)
                || approval.operator_id.as_str() <= last
                || !digest(&approval.subject_sha384)
                || !digest(&approval.credential_id_sha384)
                || approval.custodian_slot == 0
                || approval.credential_expires_at <= self.approved_at
                || approval.intent_sha384 != intent_sha384
                || !operators.insert(&approval.operator_id)
                || !subjects.insert(&approval.subject_sha384)
                || !slots.insert(approval.custodian_slot)
                || !credentials.insert(&approval.credential_id_sha384)
            {
                return Err("membership approval assertions invalid or duplicate");
            }
            last = &approval.operator_id;
        }
        let issuer = previous
            .view
            .members
            .iter()
            .find(|d| {
                d.node_id == self.authorization.node_id
                    && d.role == Role::Voter
                    && d.machine_key_id == self.authorization.key_id
            })
            .ok_or("membership issuer is not a current voter")?;
        previous.trust.verify_current(
            Purpose::MembershipTransition,
            c.revision,
            &self.frame()?,
            &self.authorization,
        )?;
        let _ = issuer;
        self.verify_readiness(previous)?;
        let active = Trust::from_document(&previous.cluster_id, c.active_keys.clone())?;
        match (&c.plan.input().action, &self.new_member_possession) {
            (Action::AdmitLearner { node_id }, Some(proof)) if proof.node_id == *node_id => active
                .verify_current(
                    Purpose::MembershipPossession,
                    c.revision,
                    &c.possession_frame()?,
                    proof,
                )?,
            (Action::AdmitLearner { .. }, _) => return Err("new learner possession proof missing"),
            (_, None) => (),
            _ => return Err("unexpected membership possession proof"),
        }
        let mut trust = previous.trust.public_document()?;
        let removed: Vec<_> = previous
            .view
            .members
            .iter()
            .filter(|old| c.members.iter().all(|d| d.node_id != old.node_id))
            .collect();
        if self.retirements != revocation::derive(previous, c, &self.boundary)? {
            return Err("cluster revocation differs from the committed purpose boundaries");
        }
        for old in &removed {
            let retirement = self
                .retirements
                .iter()
                .find(|r| r.node_id == old.node_id && r.key_id == old.machine_key_id)
                .ok_or("membership retirement missing")?;
            let key = trust
                .keys
                .iter_mut()
                .find(|k| k.key_id == old.machine_key_id)
                .ok_or("retiring key missing")?;
            // This is the cluster's historical verification context. Local
            // archives retain their separately pinned machine-key context.
            key.purposes = Some(retirement.through.keys().copied().collect());
            key.active = false;
            let previous_bounds = key.bounds.clone();
            key.bounds = retirement
                .through
                .iter()
                .map(|(p, end)| {
                    (
                        *p,
                        VersionRange {
                            from: previous_bounds.get(p).map_or(0, |range| range.from),
                            through: Some(*end),
                        },
                    )
                })
                .collect();
        }
        for key in &c.active_keys.keys {
            let mut next_key = key.clone();
            if let Some(old_member) = previous
                .view
                .members
                .iter()
                .find(|d| d.node_id == key.node_id)
            {
                if old_member.role == Role::Learner
                    && c.members
                        .iter()
                        .any(|d| d.node_id == key.node_id && d.role == Role::Voter)
                {
                    next_key.bounds.insert(
                        Purpose::MembershipTransition,
                        VersionRange {
                            from: c
                                .revision
                                .checked_add(1)
                                .ok_or("membership grant revision exhausted")?,
                            through: None,
                        },
                    );
                    next_key.bounds.insert(
                        Purpose::ReplicatedMutation,
                        VersionRange {
                            from: self.boundary.application_version,
                            through: None,
                        },
                    );
                    for purpose in PEER_RPC {
                        next_key.bounds.insert(
                            purpose,
                            VersionRange {
                                from: 0,
                                through: None,
                            },
                        );
                    }
                }
            } else {
                for purpose in LEARNER {
                    let from = match purpose {
                        Purpose::RaftEntry | Purpose::RaftHardState | Purpose::Snapshot => {
                            self.boundary.applied_index
                        }
                        Purpose::StateManifest => self.boundary.state_sequence,
                        Purpose::MembershipPossession => c.revision,
                        _ => 0,
                    };
                    next_key.bounds.insert(
                        purpose,
                        VersionRange {
                            from,
                            through: None,
                        },
                    );
                }
            }
            if let Some(old) = trust.keys.iter_mut().find(|k| k.key_id == key.key_id) {
                *old = next_key;
            } else {
                trust.keys.push(next_key);
            }
        }
        let trust = Trust::from_document(
            &previous.cluster_id,
            crate::integrity::combine_trust(vec![trust])?,
        )?;
        let mut retired_pins = previous.retired_pins.clone();
        let mut retired_addresses = previous.retired_addresses.clone();
        for old in removed {
            retired_pins.extend(old.certificate_sha384.clone());
            retired_addresses.insert(old.address.clone());
        }
        let view = Current {
            format: 2,
            root_sha384: previous.view.root_sha384.clone(),
            revision: c.revision,
            predecessor_sha384: Some(previous.view.digest()?),
            machine_trust_sha384: trust.trust_digest().into(),
            transition_sha384: Some(self.digest()?),
            key_epoch: c.key_epoch,
            minimum_distinct_approvers: previous.view.minimum_distinct_approvers,
            configuration: c.plan.configuration().clone(),
            configuration_index: self.boundary.applied_index,
            members: c.members.clone(),
            retired_node_ids: c.plan.retired_node_ids().to_vec(),
        };
        Ok(Effective {
            cluster_id: previous.cluster_id.clone(),
            view,
            trust,
            application_version: self.boundary.application_version,
            raft_term: self.boundary.raft_term,
            retired_pins,
            retired_addresses,
        })
    }
}

impl Chain {
    pub(crate) fn require_extension(&self, next: &Self, pin: &str) -> Result<()> {
        self.verify(pin)?;
        next.verify(pin)?;
        if self.revisions.len() > next.revisions.len() {
            return Err("membership chain would roll back known authority");
        }
        for (before, after) in self.revisions.iter().zip(&next.revisions) {
            if before.digest()? != after.digest()? {
                return Err("membership chain forks known authority");
            }
        }
        Ok(())
    }
    pub fn operation(&self, id: &str) -> Option<&Revision> {
        self.revisions
            .iter()
            .find(|r| r.intent.operation_id() == id)
    }
    pub fn root(&self) -> &FoundingRoot {
        &self.root
    }
    pub(super) fn matches_root(&self, root: &FoundingRoot) -> Result<bool> {
        Ok(self.root.encode()? == root.encode()?)
    }
    pub fn digest(&self) -> Result<String> {
        let mut frame = b"keyloom:membership-chain:v1\0".to_vec();
        frame.extend(self.encode()?);
        Ok(crate::identity::fingerprint(&frame))
    }
    pub fn founding(root: FoundingRoot) -> Result<Self> {
        root.encode()?;
        Ok(Self {
            version: 1,
            root,
            revisions: vec![],
        })
    }
    pub fn load(path: &Path, expected_root_sha384: &str) -> Result<Self> {
        Self::parse(
            &crate::integrity::read_file(path, false)?,
            expected_root_sha384,
        )
    }
    pub fn parse(input: &[u8], expected_root_sha384: &str) -> Result<Self> {
        let chain: Self = parse(input)?;
        if bytes(&chain)? != input {
            return Err("noncanonical membership authority chain");
        }
        chain.verify(expected_root_sha384)?;
        Ok(chain)
    }
    pub fn verify(&self, expected_root_sha384: &str) -> Result<Effective> {
        if self.version != 1
            || self.revisions.len() > MAX_REVISIONS
            || !digest(expected_root_sha384)
            || self.root.summary()?.root_sha384 != expected_root_sha384
        {
            return Err("membership authority root or chain bound mismatch");
        }
        let document = bytes(self)?;
        if let Some(effective) = verification_cache::get(expected_root_sha384, &document) {
            return Ok(effective);
        }
        let mut effective = Effective::founding(&self.root)?;
        let mut operations = BTreeSet::new();
        for revision in &self.revisions {
            if !operations.insert(revision.intent.operation_id()) {
                return Err("membership operation ID reused");
            }
            effective = revision.advance(&effective)?;
        }
        verification_cache::retain(expected_root_sha384, document, &effective);
        Ok(effective)
    }
    pub fn append(&mut self, revision: Revision, expected_root_sha384: &str) -> Result<()> {
        if self.operation(revision.intent.operation_id()).is_some() {
            return Err("membership operation ID reused");
        }
        if self.revisions.len() >= MAX_REVISIONS {
            return Err("membership authority revision retention is full");
        }
        let previous = self.verify(expected_root_sha384)?;
        revision.advance(&previous)?;
        let mut candidate = self.clone();
        candidate.revisions.push(revision);
        bytes(&candidate)?;
        *self = candidate;
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.verify(&self.root.summary()?.root_sha384)?;
        bytes(self)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        cluster::membership::{planning::Input, Configuration},
        integrity::PublicIdentity,
    };
    use std::sync::Arc;

    fn descriptor(id: u64) -> Descriptor {
        Descriptor {
            node_id: id,
            role: Role::Voter,
            address: format!("127.0.0.1:{}", 10000 + id),
            server_name: format!("node-{id}.invalid"),
            certificate_sha384: vec![format!("{id:096x}")],
            machine_key_id: String::new(),
            admission_instance_id: None,
        }
    }
    pub(crate) fn fixture(count: u64) -> (Chain, Vec<Arc<Identity>>, String) {
        let scope = "membership-successor-test";
        let identities =
            Identity::test_cluster_explicit(scope, &(1..=count + 2).collect::<Vec<_>>());
        let mut keys = identities[0].verifier().public_document().unwrap();
        keys.keys.retain(|k| k.node_id <= count);
        let members = keys
            .keys
            .iter()
            .map(|k| {
                let mut d = descriptor(k.node_id);
                d.machine_key_id = k.key_id.clone();
                d
            })
            .collect();
        let root = FoundingRoot {
            version: 1,
            cluster_id: scope.into(),
            founding_keys: keys,
            configuration: Configuration::fixed(1..=count).unwrap(),
            descriptors: members,
            identity_policy_sha384: "a".repeat(96),
            minimum_distinct_approvers: 2,
        };
        let pin = root.summary().unwrap().root_sha384;
        (Chain::founding(root).unwrap(), identities, pin)
    }
    pub(crate) fn candidate(
        previous: &Effective,
        action: Action,
        identities: &[Arc<Identity>],
    ) -> Candidate {
        let plan = Input {
            version: 1,
            configuration: previous.view.configuration.clone(),
            retired_node_ids: previous.view.retired_node_ids.clone(),
            action,
        }
        .prepare()
        .unwrap();
        let expected = roles(&plan);
        let mut members = vec![];
        let mut keys = vec![];
        let old_keys = previous.trust.public_document().unwrap();
        for (id, role) in expected {
            let mut member = previous
                .view
                .members
                .iter()
                .find(|d| d.node_id == id)
                .cloned()
                .unwrap_or_else(|| descriptor(id));
            let mut key = old_keys
                .keys
                .iter()
                .find(|k| k.node_id == id && k.active)
                .cloned()
                .unwrap_or_else(|| {
                    let mut key = identities
                        .iter()
                        .find(|i| i.node_id() == id)
                        .unwrap()
                        .verifier()
                        .public_document()
                        .unwrap()
                        .keys
                        .into_iter()
                        .find(|k| k.node_id == id)
                        .unwrap();
                    key.purposes = Some(LEARNER.into_iter().collect());
                    key
                });
            if member.role == Role::Learner && role == Role::Voter {
                key.purposes.as_mut().unwrap().extend(PROMOTION);
            }
            member.role = role;
            if previous.view.members.iter().all(|old| old.node_id != id) {
                member.admission_instance_id = Some(format!("{id:032x}"));
            }
            member.machine_key_id = key.key_id.clone();
            members.push(member);
            keys.push(key);
        }
        previous
            .prepare(Proposal {
                version: 1,
                plan,
                members,
                active_keys: TrustedKeys {
                    version: 1,
                    scope: previous.cluster_id.clone(),
                    keys,
                },
            })
            .unwrap()
    }
    #[test]
    fn learner_admission_instance_is_required_unique_and_cannot_change_on_promotion() {
        let (mut chain, ids, pin) = fixture(3);
        let previous = chain.verify(&pin).unwrap();
        let admitted = candidate(&previous, Action::AdmitLearner { node_id: 4 }, &ids);
        for value in [
            serde_json::Value::Null,
            "".into(),
            "a".repeat(31).into(),
            "A".repeat(32).into(),
        ] {
            let mut raw = serde_json::to_value(&admitted).unwrap();
            raw["members"][3]["admission_instance_id"] = value;
            let invalid: Candidate = serde_json::from_value(raw).unwrap();
            assert!(invalid.verify(&previous).is_err());
        }
        chain
            .append(record(&previous, admitted, &ids), &pin)
            .unwrap();
        let previous = chain.verify(&pin).unwrap();
        let another = candidate(&previous, Action::AdmitLearner { node_id: 5 }, &ids);
        let mut raw = serde_json::to_value(&another).unwrap();
        raw["members"][4]["admission_instance_id"] =
            raw["members"][3]["admission_instance_id"].clone();
        assert!(serde_json::from_value::<Candidate>(raw)
            .unwrap()
            .verify(&previous)
            .is_err());
        let promote = candidate(
            &previous,
            Action::EnterJoint {
                voters: vec![2, 3, 4],
            },
            &ids,
        );
        let mut raw = serde_json::to_value(promote).unwrap();
        let member = raw["members"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|m| m["node_id"] == 4)
            .unwrap();
        member["admission_instance_id"] = "f".repeat(32).into();
        assert!(serde_json::from_value::<Candidate>(raw)
            .unwrap()
            .verify(&previous)
            .is_err());
    }
    pub(crate) fn record(
        previous: &Effective,
        candidate: Candidate,
        identities: &[Arc<Identity>],
    ) -> Revision {
        let context = previous
            .approval_context(&candidate, "a".repeat(96), 1, 1, 0)
            .unwrap();
        let intent = Intent::prepare(context, candidate.plan.clone()).unwrap();
        let approvals = (1..=2)
            .map(|id| Assertion {
                operator_id: format!("operator-{id}"),
                subject_sha384: format!("{id:096x}"),
                credential_id_sha384: format!("{:096x}", id + 32),
                custodian_slot: id,
                credential_expires_at: crate::identity::now() + 900,
                intent_sha384: intent.digest().unwrap(),
            })
            .collect();
        let boundary = Boundary {
            applied_index: previous.view.configuration_index + 10,
            raft_term: 1,
            application_version: previous.application_version + 1,
            state_sequence: previous.application_version + 3,
            audit_sequence: previous.application_version + 2,
            completion_audit_sha384: "b".repeat(96),
        };
        let possession = match candidate.plan.input().action {
            Action::AdmitLearner { node_id } => Some(
                candidate
                    .possession(identities.iter().find(|i| i.node_id() == node_id).unwrap())
                    .unwrap(),
            ),
            _ => None,
        };
        let signer = identities
            .iter()
            .find(|i| {
                previous
                    .view
                    .members
                    .iter()
                    .any(|d| d.node_id == i.node_id() && d.role == Role::Voter)
            })
            .unwrap();
        let readiness = promotion_readiness(
            previous,
            &candidate,
            &intent,
            &boundary,
            crate::state::Stamp {
                sequence: boundary.state_sequence - 1,
                digest: "c".repeat(96),
            },
            identities,
            signer,
        );
        Revision::authorize(
            previous, candidate, intent, approvals, boundary, possession, readiness, signer,
        )
        .unwrap()
    }
    pub(crate) fn promotion_readiness(
        previous: &Effective,
        candidate: &Candidate,
        intent: &Intent,
        boundary: &Boundary,
        head: crate::state::Stamp,
        identities: &[Arc<Identity>],
        source: &Identity,
    ) -> Vec<crate::cluster::LearnerReadiness> {
        use crate::cluster::{peer_authority, readiness};
        let node_ids = candidate.plan.input().action.learner_targets();
        if node_ids.is_empty() {
            return vec![];
        }
        let manifest = "e".repeat(96);
        let view_digest = previous.view.digest().unwrap();
        let authority = peer_authority::shared_binding(
            &previous.cluster_id,
            Some(&previous.view.root_sha384),
            &manifest,
            Some(&view_digest),
            previous.view.configuration_index,
            &previous.view.configuration,
            &previous.trust,
        )
        .unwrap();
        let intent_sha384 = intent.digest().unwrap();
        node_ids
            .iter()
            .map(|id| {
                let target = previous.view.readiness_target(*id).unwrap();
                readiness::test_membership_evidence(
                    readiness::MembershipBoundary {
                        root: &previous.view.root_sha384,
                        authority: &authority,
                        trust: &previous.trust,
                        source_node: source.node_id(),
                        target: &target,
                        operation_id: intent.operation_id(),
                        intent_sha384: &intent_sha384,
                        index: boundary.applied_index,
                        state_sequence: boundary.state_sequence,
                        term: boundary.raft_term,
                        approved_at: crate::identity::now(),
                    },
                    &manifest,
                    head.clone(),
                    source,
                    identities.iter().find(|i| i.node_id() == *id).unwrap(),
                )
            })
            .collect()
    }
    fn resign(record: &mut Revision, identity: &Identity) {
        record.authorization = identity
            .sign(
                Purpose::MembershipTransition,
                record.candidate.revision,
                &record.frame().unwrap(),
            )
            .unwrap();
    }
    pub(crate) fn replaced(count: u64) -> (Chain, Vec<Arc<Identity>>, String) {
        let (mut chain, identities, pin) = fixture(count);
        for action in [
            Action::AdmitLearner { node_id: count + 1 },
            Action::EnterJoint {
                voters: (2..=count + 1).collect(),
            },
            Action::LeaveJoint {},
        ] {
            let previous = chain.verify(&pin).unwrap();
            let candidate = candidate(&previous, action, &identities);
            let revision = record(&previous, candidate, &identities);
            chain.append(revision, &pin).unwrap();
        }
        (chain, identities, pin)
    }
    #[test]
    fn promotion_records_require_exact_fresh_signed_learner_inventory() {
        let (mut chain, identities, pin) = fixture(3);
        for node_id in [4, 5] {
            let previous = chain.verify(&pin).unwrap();
            let candidate = candidate(&previous, Action::AdmitLearner { node_id }, &identities);
            let record = record(&previous, candidate, &identities);
            chain.append(record, &pin).unwrap();
        }
        let previous = chain.verify(&pin).unwrap();
        let promotion = candidate(
            &previous,
            Action::PromoteLearners {
                node_ids: vec![4, 5],
            },
            &identities,
        );
        assert_eq!(
            previous
                .prepare_promotion(vec![5, 4])
                .unwrap()
                .digest()
                .unwrap(),
            promotion.digest().unwrap()
        );
        assert!(previous.prepare_promotion(vec![4, 4]).is_err());
        assert!(previous.prepare_promotion(vec![4]).is_err());
        assert!(previous.prepare_promotion_completion().is_err());
        let good = record(&previous, promotion, &identities);
        assert_eq!(good.learner_readiness.len(), 2);
        assert!(good.advance(&previous).is_ok());
        for mutation in 0..6 {
            let mut bad = good.clone();
            match mutation {
                0 => {
                    bad.learner_readiness.pop();
                }
                1 => bad.learner_readiness.swap(0, 1),
                2 => bad.boundary.applied_index += 1,
                3 => bad.boundary.raft_term += 1,
                4 => bad.approved_at += 5,
                _ => bad.boundary.state_sequence += 1,
            }
            resign(&mut bad, &identities[0]);
            assert!(
                bad.advance(&previous).is_err(),
                "accepted readiness mutation {mutation}"
            );
        }
        chain.append(good, &pin).unwrap();
        let joint = chain.verify(&pin).unwrap();
        assert_eq!(joint.view.configuration.to_raft().voters, [1, 2, 3, 4, 5]);
        assert_eq!(
            joint.view.configuration.to_raft().voters_outgoing,
            [1, 2, 3]
        );
        let complete = candidate(&joint, Action::CompletePromotion {}, &identities);
        assert_eq!(
            joint
                .prepare_promotion_completion()
                .unwrap()
                .digest()
                .unwrap(),
            complete.digest().unwrap()
        );
        let completion = record(&joint, complete, &identities);
        assert!(completion.learner_readiness.is_empty());
        chain.append(completion, &pin).unwrap();
        let stable = chain.verify(&pin).unwrap();
        assert!(stable
            .view
            .configuration
            .to_raft()
            .voters_outgoing
            .is_empty());
        assert!(stable.view.retired_node_ids.is_empty());
        for node_id in [4, 5] {
            assert!(stable
                .view
                .members
                .iter()
                .any(|m| m.node_id == node_id && m.role == Role::Voter));
        }
    }

    #[test]
    fn rooted_replacement_preserves_root_joint_state_and_finite_history() {
        for count in [3, 5] {
            let (chain, identities, pin) = replaced(count);
            let effective = chain.verify(&pin).unwrap();
            assert_eq!(effective.view.root_sha384, pin);
            assert_eq!(effective.view.revision, 3);
            assert_eq!(effective.view.retired_node_ids, [1]);
            assert_eq!(
                effective.view.machine_trust_sha384,
                effective.trust.trust_digest()
            );
            assert_eq!(
                effective.view.transition_sha384,
                Some(chain.revisions[2].digest().unwrap())
            );
            assert_eq!(
                effective.view.configuration.to_raft().voters_outgoing,
                Vec::<u64>::new()
            );
            assert_eq!(effective.trust.node_ids(), (2..=count + 1).collect());
            let old = identities[0]
                .sign(Purpose::StateManifest, 3, b"old state")
                .unwrap();
            effective
                .trust
                .verify(Purpose::StateManifest, 3, b"old state", &old)
                .unwrap();
            assert!(effective
                .trust
                .verify_current(Purpose::StateManifest, 3, b"old state", &old)
                .is_err());
            let late = identities[0]
                .sign(Purpose::StateManifest, 6, b"late state")
                .unwrap();
            assert!(effective
                .trust
                .verify(Purpose::StateManifest, 6, b"late state", &late)
                .is_err());
            let late_mutation = identities[0]
                .sign(Purpose::ReplicatedMutation, 3, b"after retirement")
                .unwrap();
            assert!(effective
                .trust
                .verify(
                    Purpose::ReplicatedMutation,
                    3,
                    b"after retirement",
                    &late_mutation
                )
                .is_err());
            let final_record = &chain.revisions[2];
            effective
                .trust
                .verify(
                    Purpose::MembershipTransition,
                    3,
                    &final_record.frame().unwrap(),
                    &final_record.authorization,
                )
                .unwrap();
            let promoted = &identities[count as usize];
            for (purpose, sequence) in [
                (Purpose::MembershipTransition, 2),
                (Purpose::ReplicatedMutation, 1),
                (Purpose::StateManifest, 2),
                (Purpose::RaftEntry, 9),
                (Purpose::Snapshot, 9),
                (Purpose::MembershipPossession, 0),
            ] {
                let premature = promoted.sign(purpose, sequence, b"before grant").unwrap();
                assert!(effective
                    .trust
                    .verify(purpose, sequence, b"before grant", &premature)
                    .is_err());
            }
            let current = promoted
                .sign(Purpose::ReplicatedMutation, 2, b"after promotion")
                .unwrap();
            effective
                .trust
                .verify_current(Purpose::ReplicatedMutation, 2, b"after promotion", &current)
                .unwrap();
            Chain::parse(&chain.encode().unwrap(), &pin).unwrap();
            let first = chain.revisions[0]
                .advance(&Effective::founding(&chain.root).unwrap())
                .unwrap();
            for purpose in PEER_RPC {
                let proof = promoted.sign(purpose, 0, b"fresh peer exchange").unwrap();
                assert!(first
                    .trust
                    .verify_current(purpose, 0, b"fresh peer exchange", &proof)
                    .is_err());
                effective
                    .trust
                    .verify_current(purpose, 0, b"fresh peer exchange", &proof)
                    .unwrap();
            }
            for purpose in [
                Purpose::AuditDelivery,
                Purpose::AuditAcknowledgement,
                Purpose::AuditRejection,
                Purpose::AuditReceiverState,
                Purpose::TrustTransition,
            ] {
                let proof = promoted.sign(purpose, 0, b"unrelated purpose").unwrap();
                assert!(effective
                    .trust
                    .verify_current(purpose, 0, b"unrelated purpose", &proof)
                    .is_err());
            }
            assert_eq!(first.view.members.last().unwrap().role, Role::Learner);
            let learner = first
                .trust
                .public_document()
                .unwrap()
                .keys
                .into_iter()
                .find(|k| k.node_id == count + 1)
                .unwrap();
            assert!(!learner
                .purposes
                .unwrap()
                .contains(&Purpose::MembershipTransition));
            let joint = chain.revisions[1].advance(&first).unwrap();
            assert!(joint.view.members.iter().any(|d| d.node_id == 1));
            assert!(joint.view.retired_node_ids.is_empty());
            assert!(!joint
                .view
                .configuration
                .to_raft()
                .voters_outgoing
                .is_empty());
        }
    }
    #[test]
    fn candidate_verification_rejects_transplants_unrelated_grants_and_descriptor_changes() {
        let (chain, identities, pin) = fixture(3);
        let previous = chain.verify(&pin).unwrap();
        let good = candidate(&previous, Action::AdmitLearner { node_id: 4 }, &identities);
        for field in [
            "cluster_id",
            "root_sha384",
            "predecessor_sha384",
            "revision",
            "key_epoch",
        ] {
            let mut value = serde_json::to_value(&good).unwrap();
            value[field] = match field {
                "cluster_id" => "another-cluster".into(),
                "revision" | "key_epoch" => 9.into(),
                _ => "f".repeat(96).into(),
            };
            let wrong: Candidate = serde_json::from_value(value).unwrap();
            assert!(previous.verify_candidate(&wrong).is_err(), "{field}");
        }
        let mut wrong = good.clone();
        wrong.members[0].address = "127.0.0.1:19999".into();
        assert!(wrong.verify(&previous).is_err());
        let mut wrong = good.clone();
        wrong.members.last_mut().unwrap().certificate_sha384 =
            good.members[0].certificate_sha384.clone();
        assert!(wrong.verify(&previous).is_err());
        let mut wrong = good.clone();
        wrong.active_keys.keys.last_mut().unwrap().purposes = None;
        assert!(wrong.verify(&previous).is_err());
        let mut wrong = good.clone();
        wrong
            .active_keys
            .keys
            .last_mut()
            .unwrap()
            .purposes
            .as_mut()
            .unwrap()
            .insert(Purpose::TrustTransition);
        assert!(wrong.verify(&previous).is_err());
        let mut wrong = good.clone();
        wrong.active_keys.keys[0]
            .purposes
            .as_mut()
            .unwrap()
            .remove(&Purpose::AuditEvent);
        assert!(wrong.verify(&previous).is_err());
        let mut wrong = good.clone();
        wrong.active_keys.keys.reverse();
        assert!(wrong.verify(&previous).is_err());
        let mut root = chain.root.clone();
        root.descriptors[0].role = Role::Learner;
        assert!(root.encode().is_err());
    }
    #[test]
    fn retiring_a_promoted_key_preserves_its_original_grant_starts() {
        let (mut chain, identities, pin) = replaced(3);
        let promoted_before = chain
            .verify(&pin)
            .unwrap()
            .trust
            .public_document()
            .unwrap()
            .keys
            .into_iter()
            .find(|k| k.node_id == 4)
            .unwrap();
        for action in [
            Action::AdmitLearner { node_id: 5 },
            Action::EnterJoint {
                voters: vec![2, 3, 5],
            },
            Action::LeaveJoint {},
        ] {
            let previous = chain.verify(&pin).unwrap();
            let candidate = candidate(&previous, action, &identities);
            let revision = record(&previous, candidate, &identities);
            chain.append(revision, &pin).unwrap();
        }
        let effective = chain.verify(&pin).unwrap();
        let retired = effective
            .trust
            .public_document()
            .unwrap()
            .keys
            .into_iter()
            .find(|k| k.node_id == 4)
            .unwrap();
        assert!(!retired.active);
        for (purpose, old) in promoted_before.bounds {
            if let Some(bound) = retired.bounds.get(&purpose) {
                assert_eq!(bound.from, old.from);
                assert!(bound.through.is_some());
            } else {
                assert!(!retired.purposes.as_ref().unwrap().contains(&purpose));
                assert!(matches!(
                    purpose,
                    Purpose::LocalAudit | Purpose::LocalAuditState
                ));
            }
        }
        assert!(retired.bounds.contains_key(&Purpose::MembershipTransition));
        assert!(retired.bounds.contains_key(&Purpose::ReplicatedMutation));
        let early = identities[3]
            .sign(Purpose::MembershipTransition, 2, b"before promotion")
            .unwrap();
        assert!(effective
            .trust
            .verify(
                Purpose::MembershipTransition,
                2,
                b"before promotion",
                &early
            )
            .is_err());
        let historical = identities[3]
            .sign(Purpose::MembershipTransition, 3, b"after promotion")
            .unwrap();
        effective
            .trust
            .verify(
                Purpose::MembershipTransition,
                3,
                b"after promotion",
                &historical,
            )
            .unwrap();
        assert!(effective
            .trust
            .verify_current(
                Purpose::MembershipTransition,
                3,
                b"after promotion",
                &historical
            )
            .is_err());
    }
    #[test]
    fn predecessor_voter_authorization_is_separate_from_possession_and_human_assertions() {
        let (chain, identities, pin) = fixture(3);
        let previous = chain.verify(&pin).unwrap();
        let good = record(
            &previous,
            candidate(&previous, Action::AdmitLearner { node_id: 4 }, &identities),
            &identities,
        );
        let mut wrong = good.clone();
        resign(&mut wrong, &identities[3]);
        assert!(wrong.advance(&previous).is_err());
        let mut wrong = good.clone();
        wrong.new_member_possession = None;
        resign(&mut wrong, &identities[0]);
        assert!(wrong.advance(&previous).is_err());
        let mut wrong = good.clone();
        wrong.new_member_possession.as_mut().unwrap().purpose = Purpose::TrustTransition;
        resign(&mut wrong, &identities[0]);
        assert!(wrong.advance(&previous).is_err());
        for kind in 0..8 {
            let mut wrong = good.clone();
            match kind {
                0 => wrong.approvals[1].subject_sha384 = wrong.approvals[0].subject_sha384.clone(),
                1 => wrong.approvals[1].custodian_slot = wrong.approvals[0].custodian_slot,
                2 => wrong.approvals[0].credential_expires_at = wrong.approved_at,
                3 => wrong.boundary.state_sequence += 1,
                4 => wrong.boundary.applied_index = 0,
                5 => wrong.approved_at = wrong.intent.validity().1,
                6 => {
                    wrong.approvals[1].credential_id_sha384 =
                        wrong.approvals[0].credential_id_sha384.clone()
                }
                _ => wrong.approvals[0].intent_sha384 = "f".repeat(96),
            }
            resign(&mut wrong, &identities[0]);
            assert!(wrong.advance(&previous).is_err(), "{kind}");
        }
    }
    #[test]
    fn retired_id_key_pin_and_endpoint_cannot_be_reintroduced() {
        let (chain, identities, pin) = replaced(3);
        let previous = chain.verify(&pin).unwrap();
        assert!(Input {
            version: 1,
            configuration: previous.view.configuration.clone(),
            retired_node_ids: previous.view.retired_node_ids.clone(),
            action: Action::AdmitLearner { node_id: 1 }
        }
        .prepare()
        .is_err());
        let good = candidate(&previous, Action::AdmitLearner { node_id: 5 }, &identities);
        let mut wrong = good.clone();
        wrong.members.last_mut().unwrap().certificate_sha384 =
            chain.root.descriptors[0].certificate_sha384.clone();
        assert!(wrong.verify(&previous).is_err());
        let mut wrong = good.clone();
        wrong.members.last_mut().unwrap().address = chain.root.descriptors[0].address.clone();
        assert!(wrong.verify(&previous).is_err());
        let old: PublicIdentity = chain.root.founding_keys.keys[0].clone();
        let mut wrong = good.clone();
        let key = wrong.active_keys.keys.last_mut().unwrap();
        key.key_id = old.key_id.clone();
        key.public_key = old.public_key;
        wrong.members.last_mut().unwrap().machine_key_id = old.key_id;
        assert!(wrong.verify(&previous).is_err());
        let before = chain.revisions[1]
            .advance(
                &chain.revisions[0]
                    .advance(&Effective::founding(&chain.root).unwrap())
                    .unwrap(),
            )
            .unwrap();
        for purpose in [
            Purpose::AuditEvent,
            Purpose::StateManifest,
            Purpose::MembershipTransition,
        ] {
            let mut wrong = chain.revisions[2].clone();
            wrong.retirements[0].through.remove(&purpose);
            resign(&mut wrong, &identities[0]);
            assert!(wrong.advance(&before).is_err());
        }
        for purpose in [
            Purpose::LocalAudit,
            Purpose::AuditDelivery,
            Purpose::TrustTransition,
        ] {
            let mut wrong = chain.revisions[2].clone();
            wrong.retirements[0].through.insert(purpose, 0);
            resign(&mut wrong, &identities[0]);
            assert!(wrong.advance(&before).is_err());
        }
        let mut wrong = chain.revisions[2].clone();
        *wrong.retirements[0]
            .through
            .get_mut(&Purpose::AuditEvent)
            .unwrap() += 1;
        resign(&mut wrong, &identities[0]);
        assert!(wrong.advance(&before).is_err());
    }
    #[test]
    fn canonical_chain_refuses_gaps_reordering_wrong_pins_and_failed_append() {
        let (mut chain, identities, pin) = replaced(3);
        let encoded = chain.encode().unwrap();
        assert!(Chain::parse(&encoded, &"f".repeat(96)).is_err());
        let mut wrong = chain.clone();
        wrong.revisions.remove(0);
        assert!(wrong.verify(&pin).is_err());
        let mut wrong = chain.clone();
        wrong.revisions.swap(0, 1);
        assert!(wrong.verify(&pin).is_err());
        let mut wrong = chain.clone();
        wrong.revisions[0].authorization.message_sha384 = "f".repeat(96);
        assert!(wrong.verify(&pin).is_err());
        let mut wrong = chain.clone();
        wrong.revisions = vec![chain.revisions[0].clone(); MAX_REVISIONS + 1];
        assert!(wrong.verify(&pin).is_err());
        let mut noncanonical = encoded.clone();
        noncanonical.push(b'\n');
        assert!(Chain::parse(&noncanonical, &pin).is_err());
        assert!(Chain::parse(&vec![b' '; MAX_BYTES + 1], &pin).is_err());
        assert!(chain.append(chain.revisions[0].clone(), &pin).is_err());
        assert_eq!(chain.encode().unwrap(), encoded);
        let previous = chain.verify(&pin).unwrap();
        let mut duplicate = record(
            &previous,
            candidate(&previous, Action::AdmitLearner { node_id: 5 }, &identities),
            &identities,
        );
        let mut intent = serde_json::to_value(&duplicate.intent).unwrap();
        intent["operation_id"] = chain.revisions[0].intent.operation_id().into();
        duplicate.intent = serde_json::from_value(intent).unwrap();
        let digest = duplicate.intent.digest().unwrap();
        for assertion in &mut duplicate.approvals {
            assertion.intent_sha384 = digest.clone();
        }
        resign(&mut duplicate, &identities[1]);
        duplicate.advance(&previous).unwrap();
        let mut wrong = chain.clone();
        wrong.revisions.push(duplicate.clone());
        assert!(wrong.verify(&pin).is_err());
        assert!(chain.append(duplicate, &pin).is_err());
        assert_eq!(chain.encode().unwrap(), encoded);
    }
}
