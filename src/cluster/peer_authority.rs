//! Owner-published peer admission, separate from storage verification publication.
use super::{membership::Configuration, Config, Result};
use crate::integrity::Trust;
use std::sync::Arc;
use tokio::sync::watch;

/// Never deserialized or constructed from a network/configuration-change packet.
pub(crate) struct View {
    pub(super) config: Config,
    pub(super) manifest: String,
    pub(super) trust: Trust,
    pub(super) configuration: Configuration,
    pub(super) binding: String,
    pub(super) shared_binding: String,
}
impl View {
    pub(super) fn require_learner(&self, node: u64) -> Result<()> {
        self.require_member(node, false)?;
        let roles = self.configuration.to_raft();
        if !roles.voters_outgoing.is_empty()
            || !roles.learners_next.is_empty()
            || roles.auto_leave
            || !roles.learners.contains(&node)
        {
            return Err("readiness requires a stable admitted learner");
        }
        Ok(())
    }
    pub fn require_member(&self, node: u64, voter: bool) -> Result<()> {
        let roles = self.configuration.to_raft();
        let is_voter = roles.voters.contains(&node) || roles.voters_outgoing.contains(&node);
        if !self.config.peers.iter().any(|p| p.id == node)
            || !self.trust.node_ids().contains(&node)
            || (!is_voter && (voter || !roles.learners.contains(&node)))
        {
            return Err("peer role is not authorized by live authority");
        }
        Ok(())
    }
}

/// Bind metadata only after the caller has verified the pinned application read.
pub(super) fn application_binding(
    db: &rusqlite::Connection,
    config: &Config,
    manifest: &str,
    trust: &Trust,
) -> Result<String> {
    let applied = super::membership::Applied::load(db)?;
    let current = super::authority::view::Current::load(db)?;
    let view_digest = current.as_ref().map(|view| view.digest()).transpose()?;
    shared_binding(
        &config.cluster_id,
        config
            .authority
            .as_ref()
            .map(|pin| pin.root_sha384.as_str()),
        manifest,
        view_digest.as_deref(),
        applied.change_index(),
        applied.configuration(),
        trust,
    )
}
/// Deterministic historical binding only; this never publishes live authority.
pub(super) fn shared_binding(
    scope: &str,
    root: Option<&str>,
    manifest: &str,
    view_digest: Option<&str>,
    configuration_index: u64,
    configuration: &Configuration,
    trust: &Trust,
) -> Result<String> {
    Ok(crate::identity::fingerprint(
        &serde_json::to_vec(&(
            "keyloom:live-peer-authority:v1",
            scope,
            root,
            manifest,
            view_digest,
            configuration_index,
            configuration,
            trust.trust_digest(),
        ))
        .map_err(|_| "live peer authority binding unavailable")?,
    ))
}

/// Receivers retain public data, never the sender or the voting storage owner.
#[derive(Clone)]
pub(super) struct Handle {
    receiver: watch::Receiver<Option<Arc<View>>>,
}
impl Handle {
    /// Local read authority includes learners, but grants no RPC or mutation rights.
    pub fn observe(&self) -> Result<Observation> {
        let observation = Observation {
            handle: self.exchange()?,
            view: self.current()?,
        };
        observation.revalidate()?;
        Ok(observation)
    }
    pub fn new(sender: &watch::Sender<Option<Arc<View>>>) -> Self {
        Self {
            receiver: sender.subscribe(),
        }
    }
    pub fn is_closed(&self) -> bool {
        self.receiver.has_changed().is_err()
    }
    pub fn current(&self) -> Result<Arc<View>> {
        self.receiver
            .has_changed()
            .map_err(|_| "live peer authority owner closed")?;
        self.receiver
            .borrow()
            .clone()
            .ok_or("live peer authority is not reconciled")
    }
    pub fn capture(&self, peer: u64) -> Result<Capture> {
        let capture = Capture {
            handle: self.exchange()?,
            view: self.current()?,
            peer,
        };
        capture.revalidate()?;
        Ok(capture)
    }
    pub fn exchange(&self) -> Result<Self> {
        let mut next = self.clone();
        next.receiver.borrow_and_update();
        next.current()?;
        Ok(next)
    }
    pub fn require_current(&self, captured: &Arc<View>) -> Result<()> {
        if !Arc::ptr_eq(&self.current()?, captured) {
            return Err("live peer authority changed during exchange");
        }
        Ok(())
    }
    /// A publication, suspension or owner closure cancels even an idle session.
    pub async fn changed(&mut self) {
        let _ = self.receiver.changed().await;
    }
}

/// A current local membership observation, never a signing/adoption permit.
pub(crate) struct Observation {
    handle: Handle,
    pub(super) view: Arc<View>,
}
impl Observation {
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.handle.require_current(&self.view)?;
        self.view.require_member(self.view.config.node_id, false)
    }
    pub(crate) fn require_application(&self, db: &rusqlite::Connection) -> Result<()> {
        self.revalidate()?;
        if application_binding(db, &self.view.config, &self.view.manifest, &self.view.trust)?
            != self.view.shared_binding
        {
            return Err("local observation differs from pinned application authority");
        }
        self.revalidate()
    }
}

/// A fresh RPC authorization, never an authorization to retain historical state.
#[derive(Clone)]
pub(crate) struct Capture {
    handle: Handle,
    pub view: Arc<View>,
    pub peer: u64,
}
impl Capture {
    /// Call inside the verified pinned read/model, before any side effect.
    pub(crate) fn require_application(&self, db: &rusqlite::Connection) -> Result<()> {
        self.revalidate()?;
        if application_binding(db, &self.view.config, &self.view.manifest, &self.view.trust)?
            != self.view.shared_binding
        {
            return Err("peer capture differs from pinned application authority");
        }
        self.revalidate()
    }
    pub(crate) fn members(&self) -> Result<Vec<u64>> {
        self.revalidate()?;
        let roles = self.view.configuration.to_raft();
        if !roles.voters_outgoing.is_empty()
            || !roles.learners_next.is_empty()
            || roles.auto_leave
            || !matches!(roles.voters.len(), 3 | 5)
        {
            return Err("key maintenance requires a stable supported voter configuration");
        }
        Ok(roles.voters)
    }
    pub(crate) fn trust_digest(&self) -> &str {
        self.view.trust.trust_digest()
    }
    pub(crate) fn require_local(&self, node: u64) -> Result<()> {
        self.revalidate()?;
        if self.view.config.node_id != node {
            return Err("peer capture local identity mismatch");
        }
        Ok(())
    }
    /// Authorize current RPC participants, not the historical intent itself.
    /// Only a verified receipt may turn an older authority into a known outcome.
    pub(crate) fn require_control_intent(
        &self,
        intent: &crate::key_lifecycle::Intent,
    ) -> Result<()> {
        intent.validate()?;
        self.revalidate()?;
        if intent.scope != self.view.config.cluster_id
            || intent.cluster_manifest_sha384.as_deref() != Some(self.view.manifest.as_str())
        {
            return Err("historical control scope mismatch");
        }
        Ok(())
    }
    pub(crate) fn require_intent(&self, intent: &crate::key_lifecycle::Intent) -> Result<()> {
        intent.validate()?;
        if intent.scope != self.view.config.cluster_id
            || intent.machine_authority_sha384 != self.trust_digest()
            || intent.cluster_manifest_sha384.as_deref() != Some(self.view.manifest.as_str())
            || intent.members != self.members()?
        {
            return Err("key-maintenance intent differs from live authority");
        }
        self.revalidate()
    }
    pub fn revalidate(&self) -> Result<()> {
        self.handle.require_current(&self.view)?;
        self.view.require_member(self.view.config.node_id, true)?;
        self.view.require_member(self.peer, true)
    }
    pub fn bind(&self, context: &[u8]) -> Result<Vec<u8>> {
        self.revalidate()?;
        serde_json::to_vec(&(
            "keyloom:peer-authority-context:v1",
            &self.view.shared_binding,
            context,
        ))
        .map_err(|_| "peer authority context unavailable")
    }
    pub(super) fn require_bound(&self, encoded: &[u8]) -> Result<()> {
        self.revalidate()?;
        if encoded.len() > crate::integrity::MAX_ARTIFACT_BYTES {
            return Err("peer authority context exceeds bound");
        }
        let (domain, digest, base): (&str, &str, Vec<u8>) =
            serde_json::from_slice(encoded).map_err(|_| "invalid peer authority context")?;
        if domain != "keyloom:peer-authority-context:v1"
            || digest != self.view.shared_binding
            || self.bind(&base)? != encoded
        {
            return Err("peer authority context mismatch");
        }
        Ok(())
    }
    pub fn sign(
        &self,
        identity: &crate::integrity::Identity,
        purpose: crate::integrity::Purpose,
        sequence: u64,
        message: &[u8],
    ) -> Result<crate::integrity::Proof> {
        self.revalidate()?;
        if identity.node_id() != self.view.config.node_id {
            return Err("peer RPC local identity mismatch");
        }
        let proof = identity.sign_current_with(&self.view.trust, purpose, sequence, message)?;
        self.revalidate()?;
        Ok(proof)
    }
    pub fn verify(
        &self,
        purpose: crate::integrity::Purpose,
        sequence: u64,
        message: &[u8],
        proof: &crate::integrity::Proof,
    ) -> Result<()> {
        self.revalidate()?;
        if proof.node_id != self.peer {
            return Err("peer RPC remote identity mismatch");
        }
        self.view
            .trust
            .verify_current(purpose, sequence, message, proof)?;
        self.revalidate()
    }
    pub async fn run<T>(&self, work: impl std::future::Future<Output = Result<T>>) -> Result<T> {
        let mut changes = self.handle.exchange()?;
        self.revalidate()?;
        tokio::select! {
            biased;
            _ = changes.changed() => Err("peer RPC authority changed; outcome unknown"),
            result = work => { self.revalidate()?; result }
        }
    }
}

#[cfg(test)]
pub(super) fn test_handle(
    identity: &crate::integrity::Identity,
) -> (watch::Sender<Option<Arc<View>>>, Handle) {
    let ids = identity.node_ids();
    let config = Config {
        cluster_id: identity.scope().into(),
        node_id: identity.node_id(),
        listen: "127.0.0.1:10001".parse().unwrap(),
        directory: "/test-only/state".into(),
        certificate_file: "/test-only/certificate".into(),
        private_key_file: "/test-only/key".into(),
        ca_file: "/test-only/ca".into(),
        authority: None,
        peers: ids
            .iter()
            .map(|id| super::Peer {
                id: *id,
                address: format!("127.0.0.1:{}", 10000 + id),
                server_name: format!("node-{id}.invalid"),
                certificate_sha384: format!("{id:096x}"),
                additional_certificate_sha384: vec![],
            })
            .collect(),
    };
    let view = Arc::new(View {
        config,
        manifest: "manifest".into(),
        trust: identity.verifier().clone(),
        configuration: Configuration::fixed(ids).unwrap(),
        shared_binding: crate::identity::fingerprint(identity.trust_digest().as_bytes()),
        binding: crate::identity::fingerprint(&identity.node_id().to_be_bytes()),
    });
    let sender = watch::channel(Some(view)).0;
    let handle = Handle::new(&sender);
    (sender, handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn peer_rpc_context_is_shared_across_nodes_and_cancels_in_flight_exchange() {
        let identities = crate::integrity::Identity::test_cluster("peer-rpc-capture", &[1, 2, 3]);
        let (owner, first) = test_handle(&identities[0]);
        let (_other_owner, second) = test_handle(&identities[1]);
        let a = first.capture(2).unwrap();
        let b = second.capture(1).unwrap();
        assert_eq!(
            a.bind(b"nonce-bound").unwrap(),
            b.bind(b"nonce-bound").unwrap()
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let outcome = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                a.run(async {
                    owner.send_replace(None);
                    std::future::pending::<Result<()>>().await
                }),
            )
            .await
            .unwrap();
            assert_eq!(outcome, Err("peer RPC authority changed; outcome unknown"));
        });
        assert!(a.revalidate().is_err());
    }
}
