//! Independently pinned learner enrollment for one authenticated snapshot.
//! A verified artifact authenticates bytes; it does not install or unseal a node.
use super::{
    digest,
    successor::{Chain, Effective},
    Role,
};
use crate::{
    admission::{Binding, Kind},
    cluster::Result,
    integrity::{Identity, Proof, Purpose, Trust},
};
use prost::Message;
use raft::eraftpb::Snapshot;
use serde::{Deserialize, Serialize};

pub mod application;
pub use application::installation::recovery::activation;

const REQUEST_DOMAIN: &str = "keyloom:learner-enrollment-request:v1";
const ENROLLMENT_DOMAIN: &str = "keyloom:learner-snapshot-enrollment:v1";
const MAX_REQUEST: usize = 32 * 1024;
const MAX_ENROLLMENT: usize = 1024 * 1024;
const MAX_LIFETIME: u64 = 900;

/// Prepare a public logical instance for the membership proposal. This creates
/// no files, admission guard, voting state or permission to serve customers.
pub fn prepare_instance(identity: &Identity) -> Result<Binding> {
    Binding::new(Kind::Service, identity)
}
/// Resolve only the exact committed learner instance for this machine key.
pub fn committed_instance(chain: &Chain, root: &str, identity: &Identity) -> Result<Binding> {
    let current = chain.verify(root)?;
    let member = current
        .current_view()
        .members
        .iter()
        .find(|m| m.node_id == identity.node_id())
        .ok_or("provisioning target is not committed")?;
    let binding = Binding {
        version: 1,
        kind: Kind::Service,
        scope: identity.scope().into(),
        node_id: identity.node_id(),
        instance_id: member
            .admission_instance_id
            .clone()
            .ok_or("provisioning target instance missing")?,
    };
    target(&current, &binding, identity.key_id())?;
    Ok(binding)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestData {
    version: u32,
    root_sha384: String,
    chain_sha384: String,
    manifest_sha384: String,
    revision: u64,
    target: Binding,
    machine_key_id: String,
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
struct Statement {
    version: u32,
    request: Request,
    chain: Chain,
    source_node: u64,
    snapshot_sha384: String,
    metadata_sha384: String,
    index: u64,
    term: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    minimum_head: Option<crate::state::Head>,
    issued_at: u64,
    expires_at: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    content: Statement,
    proof: Proof,
}
impl Enrollment {
    /// Bind a transport reply to the exact fresh request sent by its caller.
    pub fn require_request(&self, request: &Request) -> Result<()> {
        if self.content.request.encode()? != request.encode()? {
            return Err("enrollment reply differs from requested challenge");
        }
        Ok(())
    }
}
/// An explicit independent pin is required to create this process-local verifier.
/// It carries no voting owner, storage key or permission to install a database.
pub struct Verified {
    enrollment: Enrollment,
    trust: Trust,
}
pub struct Export {
    pub enrollment: Enrollment,
    pub snapshot: Snapshot,
}
fn frame<T: Serialize>(domain: &str, content: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(&(domain, content)).map_err(|_| "enrollment frame unavailable")
}
fn hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn lifetime(issued: u64, expires: u64, now: u64) -> Result<()> {
    if issued == 0
        || issued > now.saturating_add(30)
        || expires <= now
        || expires
            .checked_sub(issued)
            .is_none_or(|age| age == 0 || age > MAX_LIFETIME)
    {
        return Err("enrollment validity expired or outside bounds");
    }
    Ok(())
}
pub(in crate::cluster) fn target(
    effective: &Effective,
    binding: &Binding,
    key_id: &str,
) -> Result<()> {
    let view = effective.current_view();
    binding.validate(Kind::Service, effective.verifier().scope(), binding.node_id)?;
    let descriptor = view
        .members
        .iter()
        .find(|member| member.node_id == binding.node_id)
        .ok_or("enrollment target is not a committed member")?;
    let roles = view.configuration.to_raft();
    if descriptor.role != Role::Learner
        || !roles.learners.contains(&binding.node_id)
        || roles.voters.contains(&binding.node_id)
        || roles.voters_outgoing.contains(&binding.node_id)
        || roles.learners_next.contains(&binding.node_id)
        || descriptor.machine_key_id != key_id
        || descriptor.admission_instance_id.as_deref() != Some(binding.instance_id.as_str())
    {
        return Err("enrollment requires the exact committed learner instance and key");
    }
    Ok(())
}
impl Request {
    pub fn prepare(
        chain: &Chain,
        root_pin: &str,
        manifest: &str,
        binding: Binding,
        identity: &Identity,
        lifetime_seconds: u64,
    ) -> Result<Self> {
        if !(60..=MAX_LIFETIME).contains(&lifetime_seconds) || !digest(manifest) {
            return Err("invalid learner enrollment request policy");
        }
        let effective = chain.verify(root_pin)?;
        if identity.scope() != effective.verifier().scope() || identity.node_id() != binding.node_id
        {
            return Err("enrollment request machine identity mismatch");
        }
        target(&effective, &binding, identity.key_id())?;
        let now = crate::identity::now();
        let content = RequestData {
            version: 1,
            root_sha384: root_pin.into(),
            chain_sha384: chain.digest()?,
            manifest_sha384: manifest.into(),
            revision: effective.revision(),
            target: binding,
            machine_key_id: identity.key_id().into(),
            nonce: crate::crypto::random::<32>()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            issued_at: now,
            expires_at: now
                .checked_add(lifetime_seconds)
                .ok_or("enrollment lifetime exhausted")?,
        };
        let proof = identity.sign_current_with(
            effective.verifier(),
            Purpose::MembershipPossession,
            effective.revision(),
            &frame(REQUEST_DOMAIN, &content)?,
        )?;
        let request = Self { content, proof };
        request.verify(chain, &effective, manifest, now)?;
        Ok(request)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| "enrollment request encoding failed")?;
        if bytes.len() > MAX_REQUEST {
            return Err("enrollment request exceeds size limit");
        }
        Ok(bytes)
    }
    pub fn parse(input: &[u8]) -> Result<Self> {
        if input.is_empty() || input.len() > MAX_REQUEST {
            return Err("invalid enrollment request size");
        }
        let request: Self =
            serde_json::from_slice(input).map_err(|_| "invalid enrollment request")?;
        if request.encode()? != input {
            return Err("noncanonical enrollment request");
        }
        Ok(request)
    }
    pub(crate) fn verify(
        &self,
        chain: &Chain,
        effective: &Effective,
        manifest: &str,
        now: u64,
    ) -> Result<()> {
        self.encode()?;
        let c = &self.content;
        if c.version != 1
            || !digest(&c.root_sha384)
            || !digest(&c.manifest_sha384)
            || c.root_sha384 != effective.root_sha384()
            || c.chain_sha384 != chain.digest()?
            || c.manifest_sha384 != manifest
            || c.revision != effective.revision()
            || !hex(&c.nonce, 64)
            || !digest(&c.machine_key_id)
            || self.proof.node_id != c.target.node_id
            || self.proof.key_id != c.machine_key_id
        {
            return Err("enrollment request differs from current rooted authority");
        }
        lifetime(c.issued_at, c.expires_at, now)?;
        target(effective, &c.target, &c.machine_key_id)?;
        effective.verifier().verify_current(
            Purpose::MembershipPossession,
            c.revision,
            &frame(REQUEST_DOMAIN, c)?,
            &self.proof,
        )
    }
}
impl Enrollment {
    // Only the owned, committed storage path calls this producer. A parsed Chain
    // alone is not a permit to claim that a prepared revision was committed.
    #[cfg(test)]
    pub(crate) fn issue(
        request: Request,
        chain: Chain,
        snapshot: &Snapshot,
        source: &Identity,
        root_pin: &str,
        manifest: &str,
        now: u64,
    ) -> Result<Self> {
        Self::issue_with_head(
            request, chain, snapshot, source, root_pin, manifest, now, None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issue_with_head(
        request: Request,
        chain: Chain,
        snapshot: &Snapshot,
        source: &Identity,
        root_pin: &str,
        manifest: &str,
        now: u64,
        minimum_head: Option<crate::state::Head>,
    ) -> Result<Self> {
        let effective = chain.verify(root_pin)?;
        request.verify(&chain, &effective, manifest, now)?;
        let roles = effective.current_view().configuration.to_raft();
        if !roles.voters.contains(&source.node_id())
            && !roles.voters_outgoing.contains(&source.node_id())
        {
            return Err("enrollment source must be a current voter");
        }
        let metadata = snapshot.get_metadata();
        if metadata.index == 0
            || metadata.term == 0
            || metadata.index > i64::MAX as u64
            || metadata.term > i64::MAX as u64
            || metadata.index < effective.current_view().configuration_index
            || metadata.get_conf_state() != &effective.current_view().configuration.to_raft()
        {
            return Err("enrollment snapshot boundary differs from committed membership");
        }
        let (_, producer) = effective.verifier().open_current_capsule(
            Purpose::Snapshot,
            metadata.index,
            &metadata.encode_to_vec(),
            &snapshot.data,
        )?;
        if producer != source.node_id() {
            return Err("enrollment snapshot source mismatch");
        }
        let expires_at = request.content.expires_at;
        let content = Statement {
            version: 2,
            request,
            chain,
            source_node: source.node_id(),
            snapshot_sha384: crate::identity::fingerprint(&snapshot.data),
            metadata_sha384: crate::identity::fingerprint(&metadata.encode_to_vec()),
            index: metadata.index,
            term: metadata.term,
            minimum_head,
            issued_at: now,
            expires_at,
        };
        let proof = source.sign_current_with(
            effective.verifier(),
            Purpose::Snapshot,
            metadata.index,
            &frame(ENROLLMENT_DOMAIN, &content)?,
        )?;
        let enrollment = Self { content, proof };
        enrollment.encode()?;
        Ok(enrollment)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| "enrollment encoding failed")?;
        if bytes.len() > MAX_ENROLLMENT {
            return Err("enrollment exceeds size limit");
        }
        Ok(bytes)
    }
    pub fn digest(&self) -> Result<String> {
        let mut bytes = ENROLLMENT_DOMAIN.as_bytes().to_vec();
        bytes.extend(self.encode()?);
        Ok(crate::identity::fingerprint(&bytes))
    }
    /// expected_digest must be provisioned independently, never taken from the
    /// same untrusted transfer. The immutable cluster root is independently pinned too.
    pub fn parse_verified(
        input: &[u8],
        expected_digest: &str,
        root_pin: &str,
        manifest: &str,
        expected_target: &Binding,
        now: u64,
    ) -> Result<Verified> {
        if input.is_empty()
            || input.len() > MAX_ENROLLMENT
            || !digest(expected_digest)
            || !digest(root_pin)
            || !digest(manifest)
        {
            return Err("invalid enrollment input or independent pins");
        }
        let mut framed = ENROLLMENT_DOMAIN.as_bytes().to_vec();
        framed.extend(input);
        if crate::identity::fingerprint(&framed) != expected_digest {
            return Err("enrollment independent pin mismatch");
        }
        let enrollment: Self = serde_json::from_slice(input).map_err(|_| "invalid enrollment")?;
        if enrollment.encode()? != input {
            return Err("noncanonical enrollment");
        }
        enrollment.verify_contents(root_pin, manifest, expected_target, now)
    }
    // Structural verification is private. Callers must first establish either
    // an independent artifact pin or independently authenticated source trust.
    fn verify_contents(
        self,
        root_pin: &str,
        manifest: &str,
        expected_target: &Binding,
        now: u64,
    ) -> Result<Verified> {
        let enrollment = self;
        let c = &enrollment.content;
        let effective = c.chain.verify(root_pin)?;
        c.request.verify(&c.chain, &effective, manifest, now)?;
        let roles = effective.current_view().configuration.to_raft();
        if c.version != 2
            || c.request.content.target != *expected_target
            || c.expires_at != c.request.content.expires_at
            || c.issued_at < c.request.content.issued_at
            || c.index == 0
            || c.term == 0
            || c.index > i64::MAX as u64
            || c.term > i64::MAX as u64
            || c.index < effective.current_view().configuration_index
            || !digest(&c.snapshot_sha384)
            || !digest(&c.metadata_sha384)
            || c.source_node != enrollment.proof.node_id
            || (!roles.voters.contains(&c.source_node)
                && !roles.voters_outgoing.contains(&c.source_node))
        {
            return Err("enrollment target, source or committed boundary mismatch");
        }
        lifetime(c.issued_at, c.expires_at, now)?;
        if let Some(head) = &c.minimum_head {
            head.authenticate(effective.verifier(), true)?;
            if head.stamp().sequence
                > c.index
                    .checked_add(2)
                    .ok_or("enrollment boundary exhausted")?
            {
                return Err("enrollment logical head exceeds snapshot boundary");
            }
        }
        effective.verifier().verify_current(
            Purpose::Snapshot,
            c.index,
            &frame(ENROLLMENT_DOMAIN, c)?,
            &enrollment.proof,
        )?;
        Ok(Verified {
            trust: effective.verifier().clone(),
            enrollment,
        })
    }
}
impl Verified {
    /// Authenticate exact metadata and capsule before any SQLite parsing.
    /// Installation still requires full state/schema/admission verification.
    pub fn snapshot_payload<'a>(&self, snapshot: &'a Snapshot, now: u64) -> Result<&'a [u8]> {
        let c = &self.enrollment.content;
        lifetime(c.issued_at, c.expires_at, now)?;
        let metadata = snapshot.get_metadata();
        if snapshot.data.len() > crate::integrity::MAX_ARTIFACT_BYTES
            || metadata.encoded_len() > 4096
            || metadata.index != c.index
            || metadata.term != c.term
            || crate::identity::fingerprint(&metadata.encode_to_vec()) != c.metadata_sha384
            || crate::identity::fingerprint(&snapshot.data) != c.snapshot_sha384
        {
            return Err("enrollment snapshot bytes or metadata mismatch");
        }
        let (payload, producer) = self.trust.open_current_capsule(
            Purpose::Snapshot,
            c.index,
            &metadata.encode_to_vec(),
            &snapshot.data,
        )?;
        if producer != c.source_node {
            return Err("enrollment snapshot source mismatch");
        }
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::super::successor::tests::{candidate, fixture, record};
    use super::*;
    use crate::cluster::membership::planning::Action;

    #[test]
    fn independently_pinned_enrollment_authenticates_unknown_signer_without_sqlite_parsing() {
        let (mut chain, identities, pin) = fixture(3);
        let founding = chain.verify(&pin).unwrap().verifier().clone();
        for action in [
            Action::AdmitLearner { node_id: 4 },
            Action::AdmitLearner { node_id: 5 },
            Action::EnterJoint {
                voters: vec![2, 3, 4],
            },
        ] {
            let before = chain.verify(&pin).unwrap();
            let next = candidate(&before, action, &identities);
            chain
                .append(record(&before, next, &identities), &pin)
                .unwrap();
        }
        let effective = chain.verify(&pin).unwrap();
        let manifest = "a".repeat(96);
        let binding = Binding {
            version: 1,
            kind: Kind::Service,
            scope: identities[0].scope().into(),
            node_id: 5,
            instance_id: format!("{:032x}", 5),
        };
        let request = Request::prepare(
            &chain,
            &pin,
            &manifest,
            binding.clone(),
            &identities[4],
            600,
        )
        .unwrap();
        let mut snapshot = Snapshot::default();
        snapshot.mut_metadata().index = 40;
        snapshot.mut_metadata().term = 1;
        snapshot
            .mut_metadata()
            .set_conf_state(effective.current_view().configuration.to_raft());
        // This public transcript model deliberately uses non-SQLite bytes. It
        // proves authentication order, not committed ownership or installation.
        snapshot.set_data(
            identities[3]
                .seal_capsule_current_with(
                    effective.verifier(),
                    Purpose::Snapshot,
                    40,
                    &snapshot.get_metadata().encode_to_vec(),
                    b"authenticated opaque snapshot fixture",
                )
                .unwrap(),
        );
        assert!(founding
            .open_capsule(
                Purpose::Snapshot,
                40,
                &snapshot.get_metadata().encode_to_vec(),
                &snapshot.data
            )
            .is_err());
        let now = crate::identity::now();
        let enrollment = Enrollment::issue(
            request.clone(),
            chain.clone(),
            &snapshot,
            &identities[3],
            &pin,
            &manifest,
            now,
        )
        .unwrap();
        let bytes = enrollment.encode().unwrap();
        let independent = enrollment.digest().unwrap();
        let verify = |data: &[u8],
                      fingerprint: &str,
                      root: &str,
                      compatibility: &str,
                      target: &Binding,
                      time: u64| {
            Enrollment::parse_verified(data, fingerprint, root, compatibility, target, time)
        };
        let trusted = verify(&bytes, &independent, &pin, &manifest, &binding, now).unwrap();
        assert_eq!(
            trusted.snapshot_payload(&snapshot, now).unwrap(),
            b"authenticated opaque snapshot fixture"
        );
        assert!(verify(&bytes, &"b".repeat(96), &pin, &manifest, &binding, now).is_err());
        assert!(verify(
            &bytes,
            &independent,
            &"b".repeat(96),
            &manifest,
            &binding,
            now
        )
        .is_err());
        assert!(verify(&bytes, &independent, &pin, &"b".repeat(96), &binding, now).is_err());
        let mut wrong = binding.clone();
        wrong.instance_id = "b".repeat(32);
        assert!(verify(&bytes, &independent, &pin, &manifest, &wrong, now).is_err());
        assert!(verify(&bytes, &independent, &pin, &manifest, &binding, now + 901).is_err());
        assert!(trusted.snapshot_payload(&snapshot, now + 901).is_err());
        let mut altered = snapshot.clone();
        altered.mut_metadata().term += 1;
        assert!(trusted.snapshot_payload(&altered, now).is_err());
        altered = snapshot.clone();
        let mut data = altered.data.to_vec();
        data[0] ^= 1;
        altered.set_data(data);
        assert!(trusted.snapshot_payload(&altered, now).is_err());
        let mut json = serde_json::to_value(&enrollment).unwrap();
        json["content"]["snapshot_sha384"] = "b".repeat(96).into();
        let tampered: Enrollment = serde_json::from_value(json).unwrap();
        assert!(verify(
            &tampered.encode().unwrap(),
            &tampered.digest().unwrap(),
            &pin,
            &manifest,
            &binding,
            now
        )
        .is_err());
        assert!(Enrollment::issue(
            request,
            chain.clone(),
            &snapshot,
            &identities[4],
            &pin,
            &manifest,
            now
        )
        .is_err());
        let voter = Binding {
            node_id: 2,
            instance_id: format!("{:032x}", 2),
            ..binding
        };
        assert!(Request::prepare(&chain, &pin, &manifest, voter, &identities[1], 600).is_err());
    }
}
