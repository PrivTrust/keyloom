//! Fresh leader authorization for a prepared learner; no runtime activation here.
use super::*;
use crate::cluster::authority::successor::{Chain, Effective};
const REQUEST_DOMAIN: &str = "keyloom:learner-activation-request:v1";
const GRANT_DOMAIN: &str = "keyloom:learner-activation-grant:v1";
const MAX_REQUEST: usize = 2 * 1024 * 1024;
const MAX_GRANT: usize = 3 * 1024 * 1024;
const LIFETIME: u64 = 60;
pub mod snapshot;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestData {
    version: u32,
    enrollment: Enrollment,
    enrollment_sha384: String,
    receipt_sha384: String,
    prepared_at: u64,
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
    source_node: u64,
    applied_index: u64,
    raft_term: u64,
    issued_at: u64,
    expires_at: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    content: GrantData,
    proof: Proof,
}
/// One local challenge and its actual component ownership. Not deserializable.
pub struct Pending {
    recovered: Recovered,
    request: Request,
}
/// Fresh authorization evidence, still quarantined and without runtime rights.
pub struct Authorized {
    recovered: Recovered,
    grant: Grant,
    current: Effective,
}
fn window(issued: u64, expires: u64, now: u64) -> Result<()> {
    lifetime(issued, expires, now)?;
    if expires.checked_sub(issued).is_none_or(|age| age > LIFETIME) {
        return Err("learner activation exceeds freshness bound");
    }
    Ok(())
}
fn voter(effective: &Effective, node: u64) -> bool {
    let roles = effective.current_view().configuration.to_raft();
    roles.voters.contains(&node) || roles.voters_outgoing.contains(&node)
}
impl Recovered {
    /// Keep both component locks while obtaining a one-shot, receipt-bound
    /// challenge. Past enrollment may support inspection, never freshness.
    pub fn activation_request(self, identity: &Identity) -> Result<Pending> {
        self.require_files()?;
        let known = &self.application.enrollment;
        let c = &known.enrollment.content;
        let target = &c.request.content.target;
        if identity.scope() != target.scope
            || identity.node_id() != target.node_id
            || identity.key_id() != c.request.content.machine_key_id
        {
            return Err("learner activation local machine mismatch");
        }
        let receipt: Receipt = serde_json::from_slice(&read(
            &self.prepared.directory.join("application.admission.json"),
            MAX_RECEIPT,
        )?)
        .map_err(|_| "learner activation receipt unavailable")?;
        let now = crate::identity::now();
        let content = RequestData {
            version: 1,
            enrollment: known.enrollment.clone(),
            enrollment_sha384: self.prepared.pin.enrollment_sha384.clone(),
            receipt_sha384: self.prepared.pin.receipt_sha384.clone(),
            prepared_at: receipt.content.prepared_at,
            nonce: crate::crypto::random::<32>()?
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            issued_at: now,
            expires_at: now
                .checked_add(LIFETIME)
                .ok_or("activation clock exhausted")?,
        };
        let proof = identity.sign_current_with(
            &known.trust,
            Purpose::MembershipPossession,
            c.request.content.revision,
            &frame(REQUEST_DOMAIN, &content)?,
        )?;
        let request = Request { content, proof };
        request.encode()?;
        Ok(Pending {
            recovered: self,
            request,
        })
    }
}
impl Request {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes =
            serde_json::to_vec(self).map_err(|_| "learner activation request encoding failed")?;
        if bytes.len() > MAX_REQUEST {
            return Err("learner activation request exceeds bounds");
        }
        Ok(bytes)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_REQUEST {
            return Err("learner activation request size invalid");
        }
        let request: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid learner activation request")?;
        if request.encode()? != bytes {
            return Err("noncanonical learner activation request");
        }
        Ok(request)
    }
    fn verify(
        &self,
        current: &Chain,
        root: &str,
        manifest: &str,
        now: u64,
    ) -> Result<(Verified, Effective)> {
        self.encode()?;
        let c = &self.content;
        window(c.issued_at, c.expires_at, now)?;
        if c.version != 1 || !digest(&c.receipt_sha384) || !hex(&c.nonce, 64) {
            return Err("learner activation request coordinates invalid");
        }
        let old = &c.enrollment.content;
        let request = &old.request.content;
        let known = Enrollment::parse_verified(
            &c.enrollment.encode()?,
            &c.enrollment_sha384,
            root,
            manifest,
            &request.target,
            c.prepared_at,
        )?;
        old.chain.require_extension(current, root)?;
        let effective = current.verify(root)?;
        target(&effective, &request.target, &request.machine_key_id)?;
        if self.proof.node_id != request.target.node_id
            || self.proof.key_id != request.machine_key_id
        {
            return Err("learner activation challenge owner mismatch");
        }
        for trust in [&known.trust, effective.verifier()] {
            trust.verify_current(
                Purpose::MembershipPossession,
                request.revision,
                &frame(REQUEST_DOMAIN, c)?,
                &self.proof,
            )?;
        }
        Ok((known, effective))
    }
}
impl Grant {
    /// Only the owned drained leader producer calls this. Chain parsing and
    /// operator approval alone are not proof of a committed/live application.
    pub(in crate::cluster) fn issue(
        request: Request,
        chain: Chain,
        source: &Identity,
        boundary: (u64, u64),
        root: &str,
        manifest: &str,
    ) -> Result<Self> {
        let now = crate::identity::now();
        let (known, effective) = request.verify(&chain, root, manifest, now)?;
        let before = known.enrollment.content.chain.verify(root)?;
        if !voter(&before, source.node_id()) || !voter(&effective, source.node_id()) {
            return Err("activation issuer requires an independently known current voter");
        }
        let (applied_index, raft_term) = boundary;
        if applied_index < known.enrollment.content.index
            || raft_term < known.enrollment.content.term
            || applied_index < effective.current_view().configuration_index
            || applied_index > i64::MAX as u64
            || raft_term == 0
            || raft_term > i64::MAX as u64
        {
            return Err("activation committed boundary invalid");
        }
        let expires_at = request.content.expires_at.min(
            now.checked_add(LIFETIME)
                .ok_or("activation clock exhausted")?,
        );
        let content = GrantData {
            version: 1,
            request,
            chain,
            source_node: source.node_id(),
            applied_index,
            raft_term,
            issued_at: now,
            expires_at,
        };
        let proof = source.sign_current_with(
            effective.verifier(),
            Purpose::Snapshot,
            applied_index,
            &frame(GRANT_DOMAIN, &content)?,
        )?;
        // Do not issue evidence which needs a newly supplied signer/key to
        // authenticate itself. Refresh independent enrollment in that case.
        known.trust.verify_current(
            Purpose::Snapshot,
            applied_index,
            &frame(GRANT_DOMAIN, &content)?,
            &proof,
        )?;
        let grant = Self { content, proof };
        window(
            grant.content.issued_at,
            grant.content.expires_at,
            crate::identity::now(),
        )?;
        grant.encode()?;
        Ok(grant)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes =
            serde_json::to_vec(self).map_err(|_| "learner activation grant encoding failed")?;
        if bytes.len() > MAX_GRANT {
            return Err("learner activation grant exceeds bounds");
        }
        Ok(bytes)
    }
    fn verify(&self, now: u64) -> Result<Effective> {
        let c = &self.content;
        let original = &c.request.content.enrollment.content;
        let root = &original.request.content.root_sha384;
        let (known, effective) = c.request.verify(
            &c.chain,
            root,
            &original.request.content.manifest_sha384,
            now,
        )?;
        window(c.issued_at, c.expires_at, now)?;
        let before = original.chain.verify(root)?;
        if c.version != 1
            || c.expires_at > c.request.content.expires_at
            || c.source_node != self.proof.node_id
            || !voter(&before, c.source_node)
            || !voter(&effective, c.source_node)
            || c.applied_index < original.index
            || c.applied_index < effective.current_view().configuration_index
            || c.applied_index > i64::MAX as u64
            || c.raft_term < original.term
            || c.raft_term > i64::MAX as u64
        {
            return Err("learner activation grant authority or boundary mismatch");
        }
        for trust in [&known.trust, effective.verifier()] {
            trust.verify_current(
                Purpose::Snapshot,
                c.applied_index,
                &frame(GRANT_DOMAIN, c)?,
                &self.proof,
            )?;
        }
        Ok(effective)
    }
}
impl Pending {
    pub fn request(&self) -> &Request {
        &self.request
    }
    pub fn accept(self, bytes: &[u8], now: u64) -> Result<Authorized> {
        if bytes.is_empty() || bytes.len() > MAX_GRANT {
            return Err("learner activation grant size invalid");
        }
        let grant: Grant =
            serde_json::from_slice(bytes).map_err(|_| "invalid learner activation grant")?;
        if grant.encode()? != bytes || grant.content.request.encode()? != self.request.encode()? {
            return Err("learner activation grant differs from local challenge");
        }
        let current = grant.verify(now)?;
        self.recovered.require_files()?;
        Ok(Authorized {
            recovered: self.recovered,
            grant,
            current,
        })
    }
}
impl Authorized {
    pub fn prepared(&self) -> &Prepared {
        self.recovered.prepared()
    }
    pub fn recheck(&self, now: u64) -> Result<()> {
        // The certificate is immutable and this owner is constructed only by
        // Pending::accept after full cryptographic verification. Recheck its
        // temporal authorization and actual files, rather than revalidating an
        // unchanged proof graph on every local operation.
        let c = &self.grant.content;
        window(c.issued_at, c.expires_at, now)?;
        window(
            c.request.content.issued_at,
            c.request.content.expires_at,
            now,
        )?;
        self.recovered.require_files()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::{
        authority::successor::tests::{candidate, fixture, record},
        membership::planning::Action,
    };
    #[test]
    fn learner_activation_transcript_requires_known_current_issuer_and_extending_authority() {
        let (mut chain, identities, pin) = fixture(3);
        for action in [
            Action::AdmitLearner { node_id: 4 },
            Action::AdmitLearner { node_id: 5 },
        ] {
            let previous = chain.verify(&pin).unwrap();
            let next = candidate(&previous, action, &identities);
            chain
                .append(record(&previous, next, &identities), &pin)
                .unwrap();
        }
        let known = chain.verify(&pin).unwrap();
        let manifest = "a".repeat(96);
        let target = Binding {
            version: 1,
            kind: crate::admission::Kind::Service,
            scope: identities[0].scope().into(),
            node_id: 5,
            instance_id: format!("{:032x}", 5),
        };
        let request = crate::cluster::authority::enrollment::Request::prepare(
            &chain,
            &pin,
            &manifest,
            target,
            &identities[4],
            600,
        )
        .unwrap();
        let mut snapshot = Snapshot::default();
        snapshot.mut_metadata().index = 40;
        snapshot.mut_metadata().term = 1;
        snapshot
            .mut_metadata()
            .set_conf_state(known.current_view().configuration.to_raft());
        snapshot.set_data(
            identities[0]
                .seal_capsule_current_with(
                    known.verifier(),
                    Purpose::Snapshot,
                    40,
                    &snapshot.get_metadata().encode_to_vec(),
                    b"public authorization transcript model",
                )
                .unwrap(),
        );
        let now = crate::identity::now();
        let enrollment = Enrollment::issue(
            request,
            chain.clone(),
            &snapshot,
            &identities[0],
            &pin,
            &manifest,
            now,
        )
        .unwrap();
        let content = RequestData {
            version: 1,
            enrollment_sha384: enrollment.digest().unwrap(),
            enrollment,
            receipt_sha384: "b".repeat(96),
            prepared_at: now,
            nonce: "c".repeat(64),
            issued_at: now,
            expires_at: now + 60,
        };
        let proof = identities[4]
            .sign_current_with(
                known.verifier(),
                Purpose::MembershipPossession,
                known.revision(),
                &frame(REQUEST_DOMAIN, &content).unwrap(),
            )
            .unwrap();
        let request = Request { content, proof };
        let mut fork = Chain::founding(chain.root().clone()).unwrap();
        for action in [
            Action::AdmitLearner { node_id: 5 },
            Action::AdmitLearner { node_id: 4 },
        ] {
            let previous = fork.verify(&pin).unwrap();
            let next = candidate(&previous, action, &identities);
            fork.append(record(&previous, next, &identities), &pin)
                .unwrap();
        }
        assert!(chain.require_extension(&fork, &pin).is_err());
        let previous = chain.verify(&pin).unwrap();
        let next = candidate(
            &previous,
            Action::EnterJoint {
                voters: vec![2, 3, 4],
            },
            &identities,
        );
        let mut joint = chain.clone();
        joint
            .append(record(&previous, next, &identities), &pin)
            .unwrap();
        assert!(joint.require_extension(&chain, &pin).is_err());
        // The newly promoted voter is not authorized to bootstrap trust in
        // itself through the extension it supplies. Independent enrollment must
        // be refreshed before accepting that issuer.
        assert!(Grant::issue(
            request.clone(),
            joint.clone(),
            &identities[3],
            (50, 2),
            &pin,
            &manifest
        )
        .is_err());
        let grant = Grant::issue(
            request.clone(),
            joint.clone(),
            &identities[0],
            (50, 2),
            &pin,
            &manifest,
        )
        .unwrap();
        grant.verify(now).unwrap();
        assert!(grant.verify(now + 61).is_err());
        let previous = joint.verify(&pin).unwrap();
        let next = candidate(&previous, Action::LeaveJoint {}, &identities);
        joint
            .append(record(&previous, next, &identities), &pin)
            .unwrap();
        assert!(Grant::issue(request, joint, &identities[0], (60, 2), &pin, &manifest).is_err());
    }
}
