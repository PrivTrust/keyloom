//! Fresh receipt-bound service authorization with a consistent current snapshot.
//! Accepting it updates owned sealed storage; it does not release quarantine.
use super::*;
use crate::cluster::authority::enrollment::{Enrollment, Verified as Known};
use crate::cluster::authority::{runtime::Persisted, successor::Effective};
use opening::Opening;

const REQUEST: &str = "keyloom:service-activation-request:v1";
const GRANT: &str = "keyloom:service-activation-grant:v1";
const MAX_REQUEST: usize = 3 * 1024 * 1024;
const MAX_GRANT: usize = 8 * 1024 * 1024;
pub mod receipt;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestData {
    version: u32,
    enrollment: Enrollment,
    pin: Pin,
    prepared_at: u64,
    local_index: u64,
    local_head: crate::state::Head,
    local_chain: Chain,
    nonce: String,
    issued_at: u64,
    expires_at: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    content: RequestData,
    proof: Proof,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantData {
    version: u32,
    request: Request,
    chain: Chain,
    head: crate::state::Head,
    source_node: u64,
    index: u64,
    snapshot_term: u64,
    raft_term: u64,
    snapshot_sha384: String,
    issued_at: u64,
    expires_at: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    content: GrantData,
    proof: Proof,
}
pub struct Export {
    pub grant: Grant,
    pub snapshot: Snapshot,
}
pub(in crate::cluster) struct Source<'a> {
    pub persisted: &'a Persisted,
    pub snapshot: &'a Snapshot,
    pub raft_term: u64,
    pub identity: &'a Identity,
    pub root: &'a str,
    pub manifest: &'a str,
}
pub struct Pending {
    opening: Opening,
    request: Request,
}
/// A freshly authorized, updated sealed owner. It still exposes no Store/Node,
/// network, keys or quarantine-release method.
pub struct Authorized {
    opening: Opening,
    verified: Verified,
}
/// Only constructed after independent issuer authentication and exact challenge
/// matching. It cannot be deserialized or supplied with caller-chosen trust.
pub(in crate::cluster) struct Verified {
    grant: Grant,
    snapshot: Snapshot,
    trust: Trust,
}
fn is_voter(current: &Effective, node: u64) -> bool {
    let roles = current.current_view().configuration.to_raft();
    roles.voters.contains(&node) || roles.voters_outgoing.contains(&node)
}
fn locally_known_source(chain: &Chain, root: &str, node: u64) -> Result<Effective> {
    let known = chain.verify(root)?;
    if !is_voter(&known, node) {
        return Err("service activation issuer is not a locally known voter");
    }
    Ok(known)
}
fn require_target(current: &Effective, target: &Binding, key: &str) -> Result<()> {
    target.validate(
        crate::admission::Kind::Service,
        current.verifier().scope(),
        target.node_id,
    )?;
    let roles = current.current_view().configuration.to_raft();
    let descriptor = current
        .current_view()
        .members
        .iter()
        .find(|m| m.node_id == target.node_id)
        .ok_or("service activation target is not active")?;
    if (!roles.voters.contains(&target.node_id)
        && !roles.voters_outgoing.contains(&target.node_id)
        && !roles.learners.contains(&target.node_id))
        || descriptor.machine_key_id != key
        || descriptor.admission_instance_id.as_deref() != Some(target.instance_id.as_str())
    {
        return Err("service activation local key or instance is no longer authorized");
    }
    Ok(())
}
impl Opening {
    pub fn activation_request(self) -> Result<Pending> {
        let observation = self.observe()?;
        let (record, _) = super::super::certificate(
            &read(
                &self
                    .certificate
                    .application_path()
                    .with_extension("admission.json"),
                super::super::MAX_RECORD,
            )?,
            &self.certificate.pin,
            &self.identity,
        )?;
        let now = crate::identity::now();
        let content = RequestData {
            version: 1,
            enrollment: record.content.current.enrollment,
            pin: self.certificate.pin.clone(),
            prepared_at: record.content.current.prepared_at,
            local_index: observation.applied_index,
            local_head: observation.head,
            local_chain: observation.chain,
            nonce: crate::crypto::random::<32>()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            issued_at: now,
            expires_at: now
                .checked_add(60)
                .ok_or("service activation clock exhausted")?,
        };
        let effective = content.local_chain.verify(&content.pin.root_sha384)?;
        let proof = self.identity.sign_current_with(
            effective.verifier(),
            Purpose::MembershipPossession,
            effective.revision(),
            &frame(REQUEST, &content)?,
        )?;
        let request = Request { content, proof };
        request.encode()?;
        Ok(Pending {
            opening: self,
            request,
        })
    }
}
impl Request {
    pub(in crate::cluster) fn require_source(
        &self,
        persisted: &Persisted,
        source_node: u64,
        root: &str,
        manifest: &str,
        index: u64,
    ) -> Result<()> {
        let known = self.known(root, manifest, crate::identity::now())?;
        let chain = persisted
            .chain
            .as_ref()
            .ok_or("service activation requires rooted authority")?;
        self.content.local_chain.require_extension(chain, root)?;
        let current = chain.verify(root)?;
        require_target(
            &current,
            &self.content.pin.target,
            &known.enrollment.content.request.content.machine_key_id,
        )?;
        locally_known_source(&self.content.local_chain, root, source_node)?;
        let old = self.content.local_head.stamp();
        let next = persisted.head.stamp();
        if !is_voter(&current, source_node)
            || index < self.content.local_index
            || next.sequence < old.sequence
            || (next.sequence == old.sequence && next.digest != old.digest)
            || (index == self.content.local_index && next != old)
        {
            return Err("service activation source is unauthorized, older or forked");
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes =
            serde_json::to_vec(self).map_err(|_| "service activation request encoding failed")?;
        if bytes.len() > MAX_REQUEST {
            return Err("service activation request exceeds bounds");
        }
        Ok(bytes)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_REQUEST {
            return Err("service activation request size invalid");
        }
        let value: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid service activation request")?;
        if value.encode()? != bytes {
            return Err("noncanonical service activation request");
        }
        Ok(value)
    }
    fn known(&self, root: &str, manifest: &str, now: u64) -> Result<Known> {
        self.encode()?;
        let c = &self.content;
        window(c.issued_at, c.expires_at, now)?;
        if c.version != 1
            || c.pin.root_sha384 != root
            || c.pin.manifest_sha384 != manifest
            || !digest(&c.pin.receipt_sha384)
            || !hex(&c.nonce, 64)
            || c.local_index > i64::MAX as u64
        {
            return Err("service activation request coordinates invalid");
        }
        let known = Enrollment::parse_verified(
            &c.enrollment.encode()?,
            &c.pin.enrollment_sha384,
            root,
            manifest,
            &c.pin.target,
            c.prepared_at,
        )?;
        known
            .enrollment
            .content
            .chain
            .require_extension(&c.local_chain, root)?;
        let local = c.local_chain.verify(root)?;
        require_target(
            &local,
            &c.pin.target,
            &known.enrollment.content.request.content.machine_key_id,
        )?;
        if self.proof.node_id != c.pin.target.node_id
            || self.proof.key_id != known.enrollment.content.request.content.machine_key_id
        {
            return Err("service activation request signer mismatch");
        }
        c.local_head.authenticate(local.verifier(), false)?;
        if c.local_index < known.enrollment.content.index
            || c.local_head.stamp().sequence > c.local_index.saturating_add(2)
        {
            return Err("service activation local boundary invalid");
        }
        if let Some(minimum) = &known.enrollment.content.minimum_head {
            let minimum = minimum.stamp();
            let local = c.local_head.stamp();
            if local.sequence < minimum.sequence
                || (local.sequence == minimum.sequence && local.digest != minimum.digest)
            {
                return Err("service activation request predates its enrollment minimum");
            }
        }
        for trust in [&known.trust, local.verifier()] {
            trust.verify_current(
                Purpose::MembershipPossession,
                local.revision(),
                &frame(REQUEST, c)?,
                &self.proof,
            )?;
        }
        Ok(known)
    }
}
impl Grant {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes =
            serde_json::to_vec(self).map_err(|_| "service activation grant encoding failed")?;
        if bytes.len() > MAX_GRANT {
            return Err("service activation grant exceeds bounds");
        }
        Ok(bytes)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_GRANT {
            return Err("service activation grant size invalid");
        }
        let value: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid service activation grant")?;
        if value.encode()? != bytes {
            return Err("noncanonical service activation grant");
        }
        Ok(value)
    }
    pub(in crate::cluster) fn issue(request: Request, source: Source<'_>) -> Result<Self> {
        let now = crate::identity::now();
        let known = request.known(source.root, source.manifest, now)?;
        let chain = source
            .persisted
            .chain
            .as_ref()
            .ok_or("service activation requires rooted authority")?;
        request
            .content
            .local_chain
            .require_extension(chain, source.root)?;
        let current = chain.verify(source.root)?;
        require_target(
            &current,
            &request.content.pin.target,
            &known.enrollment.content.request.content.machine_key_id,
        )?;
        let locally_known = locally_known_source(
            &request.content.local_chain,
            source.root,
            source.identity.node_id(),
        )?;
        if !is_voter(&current, source.identity.node_id()) {
            return Err("service activation issuer requires locally known current voter authority");
        }
        let metadata = source.snapshot.get_metadata();
        let old = request.content.local_head.stamp();
        let actual = source.persisted.head.stamp();
        if metadata.index < request.content.local_index
            || metadata.term == 0
            || source.raft_term < metadata.term
            || actual.sequence < old.sequence
            || (actual.sequence == old.sequence && actual.digest != old.digest)
            || (metadata.index == request.content.local_index && actual != old)
            || metadata.get_conf_state() != &current.current_view().configuration.to_raft()
        {
            return Err("service activation source would roll back or fork local state");
        }
        let content = GrantData {
            version: 1,
            request,
            chain: chain.clone(),
            head: source.persisted.head.clone(),
            source_node: source.identity.node_id(),
            index: metadata.index,
            snapshot_term: metadata.term,
            raft_term: source.raft_term,
            snapshot_sha384: crate::identity::fingerprint(&source.snapshot.encode_to_vec()),
            issued_at: now,
            expires_at: now
                .checked_add(60)
                .ok_or("service activation clock exhausted")?,
        };
        let mut content = content;
        content.expires_at = content.expires_at.min(content.request.content.expires_at);
        let proof = source.identity.sign_current_with(
            current.verifier(),
            Purpose::Snapshot,
            content.index,
            &frame(GRANT, &content)?,
        )?;
        locally_known.verifier().verify_current(
            Purpose::Snapshot,
            content.index,
            &frame(GRANT, &content)?,
            &proof,
        )?;
        let grant = Grant { content, proof };
        grant.encode()?;
        window(
            grant.content.issued_at,
            grant.content.expires_at,
            crate::identity::now(),
        )?;
        Ok(grant)
    }
}
impl Pending {
    pub fn request(&self) -> &Request {
        &self.request
    }
    pub fn accept(self, export: Export) -> Result<Authorized> {
        self.accept_with(export, |opening, verified| {
            opening.log.install_service_snapshot(
                verified,
                &opening.registry,
                opening.cipher,
                &opening.identity_policy,
            )
        })
    }
    #[cfg(test)]
    pub(in crate::cluster) fn accept_after_log_fault(self, export: Export) -> Result<Authorized> {
        self.accept_with(export, |opening, verified| {
            opening.log.install_service_snapshot_fault(
                verified,
                &opening.registry,
                opening.cipher,
                &opening.identity_policy,
            )
        })
    }
    #[cfg(test)]
    pub(in crate::cluster) fn opening_for_test(&self) -> &Opening {
        &self.opening
    }
    fn accept_with(
        self,
        export: Export,
        install: impl FnOnce(&Opening, &Verified) -> Result<()>,
    ) -> Result<Authorized> {
        let now = crate::identity::now();
        let pin = &self.opening.certificate.pin;
        let current = export.grant.authenticate(
            &self.request,
            &pin.root_sha384,
            &pin.manifest_sha384,
            now,
        )?;
        let c = &export.grant.content;
        if export.snapshot.data.len() > crate::cluster::transport::MAX_FRAME - 4096
            || export.snapshot.get_metadata().index != c.index
            || export.snapshot.get_metadata().term != c.snapshot_term
            || export.snapshot.get_metadata().get_conf_state()
                != &current.current_view().configuration.to_raft()
            || crate::identity::fingerprint(&export.snapshot.encode_to_vec()) != c.snapshot_sha384
        {
            return Err("service activation snapshot or source boundary differs");
        }
        let (_, owner) = current.verifier().open_capsule(
            Purpose::Snapshot,
            c.index,
            &export.snapshot.get_metadata().encode_to_vec(),
            &export.snapshot.data,
        )?;
        if owner != c.source_node {
            return Err("service activation snapshot signer differs from issuer");
        }
        let verified = Verified {
            trust: current.verifier().clone(),
            grant: export.grant,
            snapshot: export.snapshot,
        };
        install(&self.opening, &verified)?;
        let result = Authorized {
            opening: self.opening,
            verified,
        };
        result.observe()?;
        Ok(result)
    }
}
impl Grant {
    /// Authenticate the signed grant before inspecting snapshot bytes. Receipt
    /// recovery uses the same checks at its signed preparation time; doing so
    /// authenticates history and never establishes fresh startup authority.
    fn authenticate(
        &self,
        request: &Request,
        root: &str,
        manifest: &str,
        now: u64,
    ) -> Result<Effective> {
        self.encode()?;
        if self.content.request.encode()? != request.encode()? {
            return Err("service activation grant differs from local challenge");
        }
        let c = &self.content;
        let known = request.known(root, manifest, now)?;
        window(c.issued_at, c.expires_at, now)?;
        // Locally owned history must already authorize the source as a voter.
        // A chain arriving in this reply cannot introduce its own live issuer
        // authority. Applied promotion can authorize a source absent from the
        // original enrollment snapshot.
        let locally_known =
            locally_known_source(&request.content.local_chain, root, c.source_node)?;
        locally_known.verifier().verify_current(
            Purpose::Snapshot,
            c.index,
            &frame(GRANT, c)?,
            &self.proof,
        )?;
        request
            .content
            .local_chain
            .require_extension(&c.chain, root)?;
        let current = c.chain.verify(root)?;
        require_target(
            &current,
            &request.content.pin.target,
            &known.enrollment.content.request.content.machine_key_id,
        )?;
        if c.version != 1
            || c.source_node != self.proof.node_id
            || !is_voter(&current, c.source_node)
            || c.expires_at > request.content.expires_at
            || c.raft_term < c.snapshot_term
            || c.snapshot_term == 0
            || c.index < request.content.local_index
            || c.index > i64::MAX as u64
            || c.raft_term > i64::MAX as u64
            || !digest(&c.snapshot_sha384)
        {
            return Err("service activation snapshot or source boundary differs");
        }
        current.verifier().verify_current(
            Purpose::Snapshot,
            c.index,
            &frame(GRANT, c)?,
            &self.proof,
        )?;
        c.head.authenticate(current.verifier(), false)?;
        let old = request.content.local_head.stamp();
        let next = c.head.stamp();
        if next.sequence < old.sequence
            || (next.sequence == old.sequence && next.digest != old.digest)
            || (c.index == request.content.local_index && next != old)
        {
            return Err("service activation head would roll back or fork local state");
        }
        Ok(current)
    }
}
impl Verified {
    pub(in crate::cluster) fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }
    pub(in crate::cluster) fn raft_term(&self) -> u64 {
        self.grant.content.raft_term
    }
    pub(in crate::cluster) fn recheck(&self) -> Result<()> {
        let c = &self.grant.content;
        let now = crate::identity::now();
        window(c.issued_at, c.expires_at, now)
    }
    pub(in crate::cluster) fn require_prior(
        &self,
        certificate: &Certificate,
        state: &Persisted,
        applied: u64,
    ) -> Result<()> {
        self.recheck()?;
        let r = &self.grant.content.request.content;
        if r.pin.receipt_sha384 != certificate.pin.receipt_sha384
            || r.pin.target != certificate.pin.target
            || applied != r.local_index
            || state.head != r.local_head
            || state
                .chain
                .as_ref()
                .ok_or("service activation local chain missing")?
                .digest()?
                != r.local_chain.digest()?
        {
            return Err("service activation local owner changed after challenge");
        }
        Ok(())
    }
    pub(in crate::cluster) fn require_incoming(&self, state: &Persisted) -> Result<()> {
        let c = &self.grant.content;
        if state.head != c.head
            || state
                .chain
                .as_ref()
                .ok_or("service activation incoming chain missing")?
                .digest()?
                != c.chain.digest()?
            || state.trust.trust_digest() != self.trust.trust_digest()
        {
            return Err("service activation image differs from granted state");
        }
        Ok(())
    }
}

impl Authorized {
    /// Start only a quarantined, sealed learner. No customer, voting, proposal
    /// or key-custody owner is returned. A fresh grant is required for restart.
    pub fn start_learner(self) -> Result<crate::cluster::quarantined::Learner> {
        self.observe()?;
        crate::cluster::quarantined::start(self.opening.into_learner()?, self.verified, None)
    }
    #[cfg(test)]
    pub(in crate::cluster) fn start_learner_with_listener(
        self,
        listener: std::net::TcpListener,
    ) -> Result<crate::cluster::quarantined::Learner> {
        self.observe()?;
        crate::cluster::quarantined::start(
            self.opening.into_learner()?,
            self.verified,
            Some(listener),
        )
    }
    pub fn observe(&self) -> Result<Observation> {
        self.verified.recheck()?;
        let actual = self.opening.observe()?;
        let c = &self.verified.grant.content;
        if actual.applied_index != c.index
            || actual.head != c.head
            || actual.chain.digest()? != c.chain.digest()?
        {
            return Err("service activation installed boundary differs from grant");
        }
        Ok(actual)
    }
    pub fn into_opening(self) -> Opening {
        self.opening
    }
}

#[cfg(test)]
mod source_history_tests {
    use super::*;
    use crate::cluster::{
        authority::successor::tests::{candidate, fixture, record},
        membership::planning::Action,
    };
    #[test]
    fn promoted_source_requires_promotion_in_the_independent_local_history() {
        let (mut local, identities, root) = fixture(3);
        let old = local.clone();
        for node_id in [4, 5] {
            let previous = local.verify(&root).unwrap();
            let next = candidate(&previous, Action::AdmitLearner { node_id }, &identities);
            local
                .append(record(&previous, next, &identities), &root)
                .unwrap();
        }
        let learners = local.clone();
        assert!(locally_known_source(&learners, &root, 5).is_err());
        for action in [
            Action::PromoteLearners {
                node_ids: vec![4, 5],
            },
            Action::CompletePromotion {},
        ] {
            let previous = local.verify(&root).unwrap();
            let next = candidate(&previous, action, &identities);
            local
                .append(record(&previous, next, &identities), &root)
                .unwrap();
            assert!(locally_known_source(&local, &root, 5).is_ok());
        }
        // The source's newer chain does not retroactively authorize its key
        // in either independently held older view.
        assert!(locally_known_source(&old, &root, 5).is_err());
        assert!(locally_known_source(&learners, &root, 5).is_err());
        assert!(locally_known_source(&local, &"a".repeat(96), 5).is_err());
    }
}
