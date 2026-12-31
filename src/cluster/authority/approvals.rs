//! Human approval collection. Assertions are trusted-server observations, not
//! independently signed human proofs or permission to apply a Raft entry.
use super::digest;
use crate::{
    cluster::{membership::planning::Plan, Result},
    identity::{Authorization, IdentityManager, Kind, Role},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_APPROVERS: usize = 32;
const MAX_SECONDS: u64 = 600;
const MAX_BYTES: usize = 262_144;

/// The server must obtain these coordinates from verified pinned live state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub cluster_id: String,
    pub root_sha384: String,
    pub membership_sha384: String,
    pub membership_revision: u64,
    pub machine_key_epoch: u64,
    pub configuration_index: u64,
    pub predecessor_configuration_sha384: String,
    pub target_authority_sha384: String,
    pub identity_policy_sha384: String,
    pub authorization_generation: u64,
    pub hierarchy_generation: u64,
    pub seal_epoch: u64,
    pub minimum_distinct_approvers: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    version: u32,
    operation_id: String,
    context: Context,
    created_at: u64,
    expires_at: u64,
    plan: Plan,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub operator_id: String,
    pub subject_sha384: String,
    pub credential_id_sha384: String,
    pub custodian_slot: u8,
    pub credential_expires_at: u64,
    pub intent_sha384: String,
}

/// Local collection diagnostics, never a committed operation receipt.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingProgress {
    pub operation_id: String,
    pub intent: Intent,
    pub intent_sha384: String,
    pub operators: Vec<String>,
    pub approval_count: usize,
    pub required_approvals: u8,
    pub approval_quorum_met: bool,
    pub locally_valid: bool,
    pub leadership_term: u64,
    pub expires_in_seconds: u64,
    pub snapshot: String,
    pub authorization_freshness: String,
    pub commit_available: bool,
}
impl PendingProgress {
    pub fn validate(&self) -> Result<()> {
        if self.operation_id != self.intent.operation_id()
            || self.intent_sha384 != self.intent.digest()?
            || self.operators.len() > MAX_APPROVERS
            || self.operators.windows(2).any(|w| w[0] >= w[1])
            || self
                .operators
                .iter()
                .any(|id| !crate::profile::identifier(id))
            || self.approval_count != self.operators.len()
            || self.required_approvals != self.intent.context().minimum_distinct_approvers
            || self.approval_quorum_met != (self.approval_count >= self.required_approvals as usize)
            || self.leadership_term == 0
            || self.expires_in_seconds > MAX_SECONDS
            || self.snapshot != "node_local_pending"
            || self.authorization_freshness != "not_revalidated_against_consensus"
            || (self.commit_available
                && (!self.locally_valid
                    || !self.approval_quorum_met
                    || !self.intent.plan().input().action.available_online()))
        {
            return Err("invalid membership pending response");
        }
        Ok(())
    }
}

/// Intentionally neither serializable nor debuggable. No bearer token is held.
#[derive(Clone)]
pub struct Collection {
    intent: Intent,
    authorizations: Vec<Authorization>,
}

impl Context {
    fn validate(&self) -> Result<()> {
        if !crate::profile::identifier(&self.cluster_id)
            || !digest(&self.root_sha384)
            || !digest(&self.membership_sha384)
            || !digest(&self.predecessor_configuration_sha384)
            || !digest(&self.target_authority_sha384)
            || !digest(&self.identity_policy_sha384)
            || !(2..=MAX_APPROVERS as u8).contains(&self.minimum_distinct_approvers)
        {
            return Err("invalid membership approval context");
        }
        Ok(())
    }
}

impl Intent {
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }
    pub fn context(&self) -> &Context {
        &self.context
    }
    pub fn plan(&self) -> &Plan {
        &self.plan
    }
    pub fn validity(&self) -> (u64, u64) {
        (self.created_at, self.expires_at)
    }
    pub fn prepare(context: Context, plan: Plan) -> Result<Self> {
        let created_at = crate::identity::now();
        let intent = Self {
            version: 2,
            operation_id: crate::identity::fingerprint(&crate::crypto::random::<32>()?),
            context,
            created_at,
            expires_at: created_at
                .checked_add(MAX_SECONDS)
                .ok_or("membership expiry overflow")?,
            plan,
        };
        intent.validate()?;
        Ok(intent)
    }
    fn validate(&self) -> Result<()> {
        self.context.validate()?;
        if self.version != 2
            || self.context.authorization_generation > i64::MAX as u64
            || !digest(&self.operation_id)
            || self.created_at == 0
            || self.expires_at <= self.created_at
            || self.expires_at - self.created_at > MAX_SECONDS
            || self.plan.predecessor_configuration_sha384()?
                != self.context.predecessor_configuration_sha384
        {
            return Err("invalid membership intent");
        }
        self.plan.encode()?;
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| "membership intent encoding failed")?;
        if bytes.len() > MAX_BYTES {
            return Err("membership intent exceeds byte bound");
        }
        Ok(bytes)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err("membership intent exceeds byte bound");
        }
        let intent: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid membership intent")?;
        if intent.encode()? != bytes {
            return Err("noncanonical membership intent");
        }
        Ok(intent)
    }
    pub fn digest(&self) -> Result<String> {
        let mut bytes = b"keyloom:membership-intent:v2\0".to_vec();
        bytes.extend(self.encode()?);
        Ok(crate::identity::fingerprint(&bytes))
    }
}

impl Collection {
    pub(crate) fn intent(&self) -> &Intent {
        &self.intent
    }
    pub(crate) fn operators(&self) -> Vec<String> {
        let mut ids: Vec<_> = self.authorizations.iter().map(|a| a.id.clone()).collect();
        ids.sort();
        ids
    }
    pub(crate) fn revalidate(&self, manager: &IdentityManager, current: &Context) -> Result<()> {
        self.check(manager, current)?;
        if self
            .authorizations
            .iter()
            .any(|auth| !Self::permitted(manager, auth))
        {
            return Err("membership approval authorization changed");
        }
        Ok(())
    }
    pub fn new(intent: Intent, manager: &IdentityManager, current: &Context) -> Result<Self> {
        let collection = Self {
            intent,
            authorizations: vec![],
        };
        collection.check(manager, current)?;
        Ok(collection)
    }
    fn check(&self, manager: &IdentityManager, current: &Context) -> Result<()> {
        self.intent.validate()?;
        let now = crate::identity::now();
        if &self.intent.context != current
            || manager.authorization_generation()? != current.authorization_generation
            || self.intent.created_at > now
            || self.intent.expires_at <= now
            || manager.policy_sha384()?.as_deref() != Some(current.identity_policy_sha384.as_str())
        {
            return Err("membership approval context changed or expired");
        }
        Ok(())
    }
    fn permitted(manager: &IdentityManager, auth: &Authorization) -> bool {
        auth.kind == Kind::Human
            && auth.has(Role::MembershipAdmin)
            && auth.share_index.is_some_and(|slot| slot != 0)
            && auth
                .expires_at
                .is_some_and(|expiry| expiry > crate::identity::now())
            && manager.revalidate_human_role(auth, Role::MembershipAdmin)
    }
    pub fn approve(
        &mut self,
        manager: &IdentityManager,
        current: &Context,
        intent_sha384: &str,
        auth: &Authorization,
    ) -> Result<()> {
        self.check(manager, current)?;
        if self.intent.digest()? != intent_sha384 || !Self::permitted(manager, auth) {
            return Err("membership approval authorization rejected");
        }
        if self.authorizations.len() >= MAX_APPROVERS
            || self.authorizations.iter().any(|old| {
                old.id == auth.id
                    || old.canonical == auth.canonical
                    || old.share_index == auth.share_index
                    || old.credential_id == auth.credential_id
            })
        {
            return Err("membership approval must use a distinct operator and custodian slot");
        }
        self.authorizations.push(auth.clone());
        Ok(())
    }
    /// Revalidate under the final commit fence; this method commits nothing.
    pub fn assertions(
        &self,
        manager: &IdentityManager,
        current: &Context,
    ) -> Result<Vec<Assertion>> {
        self.check(manager, current)?;
        if self.authorizations.len() < current.minimum_distinct_approvers as usize {
            return Err("membership approval quorum incomplete");
        }
        let intent_sha384 = self.intent.digest()?;
        let mut ids = BTreeSet::new();
        let mut subjects = BTreeSet::new();
        let mut slots = BTreeSet::new();
        let mut credentials = BTreeSet::new();
        let mut assertions = vec![];
        for auth in &self.authorizations {
            if !Self::permitted(manager, auth)
                || !ids.insert(&auth.id)
                || !subjects.insert(&auth.canonical)
                || !slots.insert(auth.share_index)
                || !credentials.insert(&auth.credential_id)
            {
                return Err("membership approval authorization changed");
            }
            assertions.push(Assertion {
                operator_id: auth.id.clone(),
                credential_id_sha384: auth.credential_id.clone(),
                subject_sha384: crate::identity::fingerprint(auth.canonical.as_bytes()),
                custodian_slot: auth
                    .share_index
                    .ok_or("membership custodian slot missing")?,
                credential_expires_at: auth
                    .expires_at
                    .ok_or("membership credential expiry missing")?,
                intent_sha384: intent_sha384.clone(),
            });
        }
        assertions.sort_by(|a, b| a.operator_id.cmp(&b.operator_id));
        Ok(assertions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn prepared() -> Intent {
        let plan = crate::cluster::membership::planning::Input::parse(br#"{"version":1,"configuration":{"voters":[1,2,3],"learners":[],"voters_outgoing":[],"learners_next":[],"auto_leave":false},"retired_node_ids":[],"action":{"operation":"admit-learner","node_id":4}}"#).unwrap().prepare().unwrap();
        let context = Context {
            cluster_id: "approval-intent-test".into(),
            root_sha384: "a".repeat(96),
            membership_sha384: "b".repeat(96),
            membership_revision: 0,
            machine_key_epoch: 0,
            configuration_index: 0,
            predecessor_configuration_sha384: plan.predecessor_configuration_sha384().unwrap(),
            target_authority_sha384: "d".repeat(96),
            identity_policy_sha384: "c".repeat(96),
            authorization_generation: 0,
            hierarchy_generation: 1,
            seal_epoch: 1,
            minimum_distinct_approvers: 2,
        };
        Intent::prepare(context, plan).unwrap()
    }
    #[test]
    fn intents_bind_exact_configuration_and_random_operation_identity() {
        let intent = prepared();
        assert_ne!(prepared().operation_id, intent.operation_id);
        assert_ne!(prepared().digest(), intent.digest());
        assert_eq!(Intent::parse(&intent.encode().unwrap()).unwrap(), intent);
        let mut wrong = intent.clone();
        wrong.context.predecessor_configuration_sha384 = "d".repeat(96);
        assert!(wrong.encode().is_err());
        for minimum in [0, 1, 33, 255] {
            let mut wrong = intent.clone();
            wrong.context.minimum_distinct_approvers = minimum;
            assert!(wrong.encode().is_err());
        }
        let mut wrong = intent.clone();
        wrong.expires_at = wrong.created_at + MAX_SECONDS + 1;
        assert!(wrong.encode().is_err());
        let mut wrong = intent.clone();
        wrong.expires_at = wrong.created_at;
        assert!(wrong.encode().is_err());
        let mut wrong = intent.clone();
        wrong.context.root_sha384 = "A".repeat(96);
        assert!(wrong.encode().is_err());
    }
    #[test]
    fn intents_require_bounded_canonical_known_fields() {
        let intent = prepared();
        let mut bytes = intent.encode().unwrap();
        bytes.push(b'\n');
        assert!(Intent::parse(&bytes).is_err());
        let mut value = serde_json::to_value(&intent).unwrap();
        value["approved"] = true.into();
        assert!(Intent::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(Intent::parse(&vec![b' '; MAX_BYTES + 1]).is_err());
    }
}
