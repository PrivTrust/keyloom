//! Fresh managed-learner observations. These are never voting or custody permits.
use super::{peer_authority, transport, Node, Result};
use crate::{
    integrity::{Proof, Purpose},
    state::Stamp,
};
use serde::{Deserialize, Serialize};
use std::{
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

pub(super) const MAX_BYTES: usize = 32768;
const DOMAIN: &str = "keyloom:learner-readiness:v1";
const SECONDS: u64 = 5;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Target {
    pub node_id: u64,
    pub machine_key_id: String,
    pub instance_id: String,
    pub revision: u64,
}
pub(super) struct State {
    pub applied_index: u64,
    pub head: Stamp,
    pub target: Target,
}
pub(super) struct Client {
    pub authority: peer_authority::Handle,
    pub tls: transport::Tls,
    pub incoming: Arc<Semaphore>,
    outgoing: Arc<Semaphore>,
}
impl Client {
    pub fn new(authority: peer_authority::Handle, tls: transport::Tls) -> Self {
        Self {
            authority,
            tls,
            incoming: Arc::new(Semaphore::new(2)),
            outgoing: Arc::new(Semaphore::new(2)),
        }
    }
}
fn frame(kind: &str, value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(&(DOMAIN, kind, value)).map_err(|_| "readiness frame unavailable")
}
fn digest(value: &str) -> bool {
    value.len() == 96
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    version: u32,
    root_sha384: String,
    manifest_sha384: String,
    authority_sha384: String,
    source_node: u64,
    target: Target,
    operation_id: String,
    intent_sha384: String,
    nonce: String,
    minimum_index: u64,
    head: Stamp,
    term: u64,
    issued_at: u64,
    expires_at: u64,
}
impl Context {
    fn validate(&self, now: u64) -> Result<()> {
        if self.version != 1
            || self.source_node == self.target.node_id
            || self.source_node == 0
            || self.minimum_index == 0
            || self.minimum_index > i64::MAX as u64
            || self.term == 0
            || self.term > i64::MAX as u64
            || self.target.revision > i64::MAX as u64
            || self.target.instance_id.len() != 32
            || !self
                .target
                .instance_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || [
                &self.root_sha384,
                &self.manifest_sha384,
                &self.authority_sha384,
                &self.operation_id,
                &self.intent_sha384,
                &self.nonce,
                &self.head.digest,
                &self.target.machine_key_id,
            ]
            .into_iter()
            .any(|d| !digest(d))
            || now < self.issued_at
            || now >= self.expires_at
            || self.expires_at.checked_sub(self.issued_at) != Some(SECONDS)
            || self.expires_at > i64::MAX as u64
        {
            return Err("readiness context or deadline differs");
        }
        Ok(())
    }
    fn check(&self, view: &peer_authority::View, now: u64) -> Result<()> {
        self.validate(now)?;
        if view
            .config
            .authority
            .as_ref()
            .map(|p| p.root_sha384.as_str())
            != Some(self.root_sha384.as_str())
            || view.manifest != self.manifest_sha384
            || view.shared_binding != self.authority_sha384
        {
            return Err("readiness context, authority or deadline differs");
        }
        view.require_member(self.source_node, true)?;
        view.require_learner(self.target.node_id)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    content: Context,
    proof: Proof,
}
impl Request {
    fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| "readiness request unavailable")?;
        if bytes.len() > MAX_BYTES {
            return Err("readiness request exceeds bound");
        }
        Ok(bytes)
    }
    fn parse(raw: &[u8]) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_BYTES {
            return Err("readiness request exceeds bound");
        }
        let request: Self = serde_json::from_slice(raw).map_err(|_| "invalid readiness request")?;
        if request.encode()? != raw {
            return Err("noncanonical readiness request");
        }
        Ok(request)
    }
    fn verify(&self, view: &peer_authority::View, now: u64) -> Result<()> {
        self.content.check(view, now)?;
        if self.proof.node_id != self.content.source_node {
            return Err("readiness source identity differs");
        }
        view.trust.verify_current(
            Purpose::MembershipPossession,
            self.content.target.revision,
            &frame("request", &self.content)?,
            &self.proof,
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    request_sha384: String,
    applied_index: u64,
    head: Stamp,
    term: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    report: Report,
    proof: Proof,
}

/// Signed point-in-time evidence only. Deserialization grants no runtime rights.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearnerReadiness {
    request: Request,
    response: Response,
}
impl LearnerReadiness {
    pub fn node_id(&self) -> u64 {
        self.request.content.target.node_id
    }
    pub fn expires_at(&self) -> u64 {
        self.request.content.expires_at
    }
    pub(super) fn manifest(&self) -> &str {
        &self.request.content.manifest_sha384
    }
    pub(super) fn before(&self) -> &Stamp {
        &self.request.content.head
    }
    pub(crate) fn require_fresh(&self, node: &Node) -> Result<()> {
        if node.stop.load(Ordering::Acquire) || node.status().faulted {
            return Err("readiness source owner closed");
        }
        let client = node
            .readiness
            .get()
            .ok_or("readiness transport unavailable")?;
        self.verify(&client.authority.observe()?, crate::identity::now())
    }
    pub fn digest(&self) -> Result<String> {
        Ok(crate::identity::fingerprint(
            &serde_json::to_vec(self).map_err(|_| "readiness evidence unavailable")?,
        ))
    }
    fn verify(&self, observation: &peer_authority::Observation, now: u64) -> Result<()> {
        observation.revalidate()?;
        self.request.verify(&observation.view, now)?;
        self.verify_response(&observation.view.trust)?;
        observation.revalidate()
    }
    fn verify_response(&self, trust: &crate::integrity::Trust) -> Result<()> {
        let c = &self.request.content;
        let report = &self.response.report;
        if report.request_sha384 != crate::identity::fingerprint(&self.request.encode()?)
            || report.applied_index < c.minimum_index
            || report.applied_index > i64::MAX as u64
            || report.head != c.head
            || report.term != c.term
            || self.response.proof.node_id != c.target.node_id
            || self.response.proof.key_id != c.target.machine_key_id
        {
            return Err("readiness response differs from challenge or minimum");
        }
        trust.verify_current(
            Purpose::MembershipPossession,
            c.target.revision,
            &frame("response", report)?,
            &self.response.proof,
        )
    }
    pub(super) fn verify_membership(&self, expected: MembershipBoundary<'_>) -> Result<()> {
        let c = &self.request.content;
        c.validate(expected.approved_at)?;
        if c.root_sha384 != expected.root
            || c.authority_sha384 != expected.authority
            || c.source_node != expected.source_node
            || c.target != *expected.target
            || c.operation_id != expected.operation_id
            || c.intent_sha384 != expected.intent_sha384
            || c.minimum_index.checked_add(1) != Some(expected.index)
            || c.head.sequence.checked_add(1) != Some(expected.state_sequence)
            || c.term != expected.term
            || self.request.proof.node_id != c.source_node
        {
            return Err("promotion readiness differs from the signed membership boundary");
        }
        expected.trust.verify_current(
            Purpose::MembershipPossession,
            c.target.revision,
            &frame("request", c)?,
            &self.request.proof,
        )?;
        self.verify_response(expected.trust)
    }
}
/// Replay-time verification coordinates, never a live admission permit.
pub(super) struct MembershipBoundary<'a> {
    pub root: &'a str,
    pub authority: &'a str,
    pub trust: &'a crate::integrity::Trust,
    pub source_node: u64,
    pub target: &'a Target,
    pub operation_id: &'a str,
    pub intent_sha384: &'a str,
    pub index: u64,
    pub state_sequence: u64,
    pub term: u64,
    pub approved_at: u64,
}
#[cfg(test)]
pub(super) fn test_membership_evidence(
    expected: MembershipBoundary<'_>,
    manifest: &str,
    before: Stamp,
    source: &crate::integrity::Identity,
    target: &crate::integrity::Identity,
) -> LearnerReadiness {
    let content = Context {
        version: 1,
        root_sha384: expected.root.into(),
        manifest_sha384: manifest.into(),
        authority_sha384: expected.authority.into(),
        source_node: source.node_id(),
        target: expected.target.clone(),
        operation_id: expected.operation_id.into(),
        intent_sha384: expected.intent_sha384.into(),
        nonce: "a".repeat(96),
        minimum_index: expected.index - 1,
        head: before,
        term: expected.term,
        issued_at: expected.approved_at,
        expires_at: expected.approved_at + SECONDS,
    };
    let proof = source
        .sign_current_with(
            expected.trust,
            Purpose::MembershipPossession,
            content.target.revision,
            &frame("request", &content).unwrap(),
        )
        .unwrap();
    let request = Request { content, proof };
    let report = Report {
        request_sha384: crate::identity::fingerprint(&request.encode().unwrap()),
        applied_index: request.content.minimum_index,
        head: request.content.head.clone(),
        term: request.content.term,
    };
    let proof = target
        .sign_current_with(
            expected.trust,
            Purpose::MembershipPossession,
            expected.target.revision,
            &frame("response", &report).unwrap(),
        )
        .unwrap();
    LearnerReadiness {
        request,
        response: Response { report, proof },
    }
}
impl Node {
    /// Blocking observation under a fresh leader reservation. Promotion must
    /// recollect evidence for its own operation while retaining that reservation.
    pub fn learner_readiness(
        &self,
        target: u64,
        operation_id: &str,
        intent_sha384: &str,
    ) -> Result<LearnerReadiness> {
        self.with_membership_fence(|position| {
            self.learner_readiness_at(position, target, operation_id, intent_sha384)
        })
    }
    /// The caller retains the worker reservation through proposal acceptance.
    pub(crate) fn learner_readiness_at(
        &self,
        position: super::MembershipPosition,
        target: u64,
        operation_id: &str,
        intent_sha384: &str,
    ) -> Result<LearnerReadiness> {
        if !digest(operation_id) || !digest(intent_sha384) {
            return Err("invalid readiness operation binding");
        }
        let client = self
            .readiness
            .get()
            .ok_or("readiness transport unavailable")?;
        let _permit = client
            .outgoing
            .clone()
            .try_acquire_owned()
            .map_err(|_| "readiness sender overloaded")?;
        let observation = client.authority.observe()?;
        observation
            .view
            .require_member(self.integrity.node_id(), true)?;
        observation.view.require_learner(target)?;
        self.application_lease.require_current()?;
        let state = self
            .application
            .get()
            .ok_or("readiness application owner unavailable")?
            .readiness_state(
                Instant::now() + Duration::from_secs(2),
                &observation,
                target,
            )?;
        if state.applied_index.checked_add(1) != Some(position.next_index) {
            return Err("readiness source boundary changed");
        }
        let now = crate::identity::now();
        let content = Context {
            version: 1,
            root_sha384: self.authority.root_pin()?.into(),
            manifest_sha384: self.manifest.clone(),
            authority_sha384: observation.view.shared_binding.clone(),
            source_node: self.integrity.node_id(),
            target: state.target,
            operation_id: operation_id.into(),
            intent_sha384: intent_sha384.into(),
            nonce: crate::identity::fingerprint(&crate::crypto::random::<32>()?),
            minimum_index: state.applied_index,
            head: state.head,
            term: position.term,
            issued_at: now,
            expires_at: now
                .checked_add(SECONDS)
                .ok_or("readiness clock exhausted")?,
        };
        content.check(&observation.view, now)?;
        let proof = self.integrity.sign_current_with(
            &observation.view.trust,
            Purpose::MembershipPossession,
            content.target.revision,
            &frame("request", &content)?,
        )?;
        let request = Request { content, proof };
        let raw = request.encode()?;
        let mut changes = client.authority.exchange()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "readiness client runtime unavailable")?;
        let bytes=runtime.block_on(async {
                tokio::select! {biased;
                    _=changes.changed()=>Err("readiness authority changed during exchange"),
                    value=tokio::time::timeout(Duration::from_secs(3),transport::readiness_call(&client.tls,&observation.view,target,&raw))=>{
                        value.map_err(|_|"readiness exchange timed out")?
                    }
                }
            })?;
        if bytes.len() > MAX_BYTES {
            return Err("readiness response exceeds bound");
        }
        let response: Response =
            serde_json::from_slice(&bytes).map_err(|_| "invalid readiness response")?;
        let evidence = LearnerReadiness { request, response };
        evidence.verify(&observation, crate::identity::now())?;
        self.application_lease.require_current()?;
        Ok(evidence)
    }
    pub(super) fn answer_readiness(
        &self,
        peer: u64,
        captured: &Arc<peer_authority::View>,
        raw: &[u8],
    ) -> Result<Vec<u8>> {
        let client = self
            .readiness
            .get()
            .ok_or("readiness transport unavailable")?;
        client.authority.require_current(captured)?;
        let request = Request::parse(raw)?;
        request.verify(captured, crate::identity::now())?;
        let c = &request.content;
        if c.source_node != peer
            || c.target.node_id != self.integrity.node_id()
            || c.target.machine_key_id != self.integrity.key_id()
        {
            return Err("readiness participant differs from transport");
        }
        let permit = self
            .runtime_permit
            .as_ref()
            .ok_or("readiness requires a managed enrolled service")?;
        permit.require_active()?;
        let custody_epoch = self.key_preparation.learner_readiness_epoch()?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            client.authority.require_current(captured)?;
            if self.stop.load(Ordering::Acquire)
                || self.status().faulted
                || self.key_version.load(Ordering::Acquire) != 0
            {
                return Err("readiness learner lifecycle or key state differs");
            }
            if self.status().applied_index >= c.minimum_index {
                break;
            }
            if Instant::now() >= deadline {
                return Err("readiness learner has not caught up");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.application_lease.require_current()?;
        let observation = client.authority.observe()?;
        if !Arc::ptr_eq(&observation.view, captured) {
            return Err("readiness authority changed");
        }
        let state = self
            .application
            .get()
            .ok_or("readiness application owner unavailable")?
            .readiness_state(deadline, &observation, self.integrity.node_id())?;
        let status = self.status();
        if state.applied_index < c.minimum_index
            || state.head != c.head
            || state.target != c.target
            || status.term != c.term
            || status.leader_id != Some(peer)
            || status.key_ready
        {
            return Err("readiness learner boundary or leader differs");
        }
        let report = Report {
            request_sha384: crate::identity::fingerprint(raw),
            applied_index: state.applied_index,
            head: state.head,
            term: status.term,
        };
        let proof = self.integrity.sign_current_with(
            &captured.trust,
            Purpose::MembershipPossession,
            c.target.revision,
            &frame("response", &report)?,
        )?;
        request.verify(captured, crate::identity::now())?;
        observation.revalidate()?;
        permit.require_active()?;
        if self.key_preparation.learner_readiness_epoch()? != custody_epoch {
            return Err("readiness service custody changed during observation");
        }
        self.application_lease.require_current()?;
        let encoded = serde_json::to_vec(&Response { report, proof })
            .map_err(|_| "readiness response unavailable")?;
        if encoded.len() > MAX_BYTES {
            return Err("readiness response exceeds bound");
        }
        Ok(encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::Identity;
    struct Fixture {
        identities: Vec<Arc<Identity>>,
        publisher: tokio::sync::watch::Sender<Option<Arc<peer_authority::View>>>,
        observation: peer_authority::Observation,
    }
    impl Fixture {
        fn new() -> Self {
            let identities =
                Identity::test_cluster_explicit("learner-readiness-test", &[1, 2, 3, 4, 5]);
            let (publisher, handle) = peer_authority::test_handle(&identities[0]);
            let before = handle.current().unwrap();
            let mut config = before.config.clone();
            config.authority = Some(super::super::authority::Pin {
                document_file: "/test-only/root.json".into(),
                root_sha384: "a".repeat(96),
            });
            let configuration =
                super::super::membership::Configuration::from_raft(&raft::eraftpb::ConfState {
                    voters: vec![1, 2, 3],
                    learners: vec![4, 5],
                    ..Default::default()
                })
                .unwrap();
            publisher.send_replace(Some(Arc::new(peer_authority::View {
                config,
                manifest: "b".repeat(96),
                trust: before.trust.clone(),
                configuration,
                binding: "c".repeat(96),
                shared_binding: "d".repeat(96),
            })));
            let observation = handle.observe().unwrap();
            Self {
                identities,
                publisher,
                observation,
            }
        }
        fn request(&self) -> Request {
            let content = Context {
                version: 1,
                root_sha384: "a".repeat(96),
                manifest_sha384: "b".repeat(96),
                authority_sha384: "d".repeat(96),
                source_node: 1,
                target: Target {
                    node_id: 4,
                    machine_key_id: self.identities[3].key_id().into(),
                    instance_id: format!("{:032x}", 4),
                    revision: 1,
                },
                operation_id: "1".repeat(96),
                intent_sha384: "2".repeat(96),
                nonce: "3".repeat(96),
                minimum_index: 12,
                head: Stamp {
                    sequence: 6,
                    digest: "4".repeat(96),
                },
                term: 7,
                issued_at: 1000,
                expires_at: 1005,
            };
            let proof = self.identities[0]
                .sign_current_with(
                    &self.observation.view.trust,
                    Purpose::MembershipPossession,
                    1,
                    &frame("request", &content).unwrap(),
                )
                .unwrap();
            Request { content, proof }
        }
        fn evidence(&self) -> LearnerReadiness {
            let request = self.request();
            let report = Report {
                request_sha384: crate::identity::fingerprint(&request.encode().unwrap()),
                applied_index: 12,
                head: request.content.head.clone(),
                term: 7,
            };
            let proof = self.identities[3]
                .sign_current_with(
                    &self.observation.view.trust,
                    Purpose::MembershipPossession,
                    1,
                    &frame("response", &report).unwrap(),
                )
                .unwrap();
            LearnerReadiness {
                request,
                response: Response { report, proof },
            }
        }
        fn sign_report(&self, evidence: &mut LearnerReadiness, signer: usize) {
            evidence.response.proof = self.identities[signer]
                .sign_current_with(
                    &self.observation.view.trust,
                    Purpose::MembershipPossession,
                    1,
                    &frame("response", &evidence.response.report).unwrap(),
                )
                .unwrap();
        }
    }
    #[test]
    fn readiness_evidence_binds_deadline_request_boundary_and_target_signature() {
        let f = Fixture::new();
        let evidence = f.evidence();
        assert!(evidence.verify(&f.observation, 1000).is_ok());
        assert!(evidence.verify(&f.observation, 1004).is_ok());
        assert!(evidence.verify(&f.observation, 999).is_err());
        assert!(evidence.verify(&f.observation, 1005).is_err());
        for change in 0..6 {
            let mut altered = evidence.clone();
            match change {
                0 => altered.response.report.applied_index = 11,
                1 => altered.response.report.head.digest = "5".repeat(96),
                2 => altered.response.report.term = 8,
                3 => altered.response.report.request_sha384 = "6".repeat(96),
                4 => altered.request.content.nonce = "7".repeat(96),
                _ => altered.request.content.operation_id = "8".repeat(96),
            }
            f.sign_report(&mut altered, 3);
            assert!(altered.verify(&f.observation, 1001).is_err());
        }
        let mut wrong = evidence.clone();
        f.sign_report(&mut wrong, 4);
        assert!(wrong.verify(&f.observation, 1001).is_err());
        let encoded = evidence.request.encode().unwrap();
        assert!(Request::parse(&encoded).is_ok());
        let mut noncanonical = encoded;
        noncanonical.push(b' ');
        assert!(Request::parse(&noncanonical).is_err());
        assert!(Request::parse(&vec![b'x'; MAX_BYTES + 1]).is_err());
    }
    #[test]
    fn readiness_context_rejects_wrong_roles_authority_and_closed_owner() {
        let f = Fixture::new();
        let evidence = f.evidence();
        for change in 0..5 {
            let mut context = evidence.request.content.clone();
            match change {
                0 => context.source_node = 5,
                1 => context.target.node_id = 3,
                2 => context.authority_sha384 = "e".repeat(96),
                3 => context.expires_at = 1006,
                _ => context.target.instance_id.clear(),
            }
            assert!(context.check(&f.observation.view, 1001).is_err());
        }
        f.publisher.send_replace(None);
        assert!(evidence.verify(&f.observation, 1001).is_err());
        let f = Fixture::new();
        let evidence = f.evidence();
        drop(f.publisher);
        assert!(evidence.verify(&f.observation, 1001).is_err());
    }
}
