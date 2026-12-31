//! Storage-only custody delivery to admitted voters under a committed open epoch.
use super::{audit_rpc, peer_authority::Capture, transport, Node, Result};
use crate::{
    integrity::{Proof, Purpose},
    store::SealState,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
const DOMAIN: &[u8] = b"keyloom:cluster-custody-kem:v1";
pub(super) const MAX_FRAME: usize = 24000;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    state: SealState,
    nonce: [u8; 32],
    public: Vec<u8>,
    proof: Proof,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    protected: Vec<u8>,
    proof: Proof,
}
fn context(
    capture: &Capture,
    donor: u64,
    recipient: u64,
    state: &SealState,
    nonce: &[u8; 32],
    public: &[u8],
) -> Result<Vec<u8>> {
    capture.bind(
        &serde_json::to_vec(&(DOMAIN, donor, recipient, state, nonce, public))
            .map_err(|_| "custody context unavailable")?,
    )
}
impl Node {
    pub(super) async fn answer_custody(
        self: &Arc<Self>,
        peer: u64,
        raw: &[u8],
        slot: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<Vec<u8>> {
        let client = self.customer.get().ok_or("custody transport unavailable")?;
        let app = client.app()?;
        let request: Request =
            serde_json::from_slice(raw).map_err(|_| "invalid custody request")?;
        crate::crypto::validate_kem_public(&request.public)?;
        let capture = client.authority.capture(peer)?;
        let context = context(
            &capture,
            self.integrity.node_id(),
            peer,
            &request.state,
            &request.nonce,
            &request.public,
        )?;
        capture.verify(Purpose::ClusterCustodyRequest, 0, &context, &request.proof)?;
        super::preflight(app.clone(), false).await?;
        let public = request.public;
        let state = request.state;
        let cipher = app.store.storage_cipher();
        let exporting = capture.clone();
        let payload = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let _panic = app.store.panic_guard();
            let _gate = app
                .operation_lock
                .write()
                .map_err(|_| "operation gate unavailable")?;
            if !app.store.is_available()
                || !app.store.cluster_customer_allowed()
                || app.store.cluster_seal_state()?.as_ref() != Some(&state)
            {
                return Ok(None);
            }
            app.store.cluster_export(&state, &exporting).map(Some)
        })
        .await
        .map_err(|_| "custody export unavailable")??;
        let protected = match payload {
            Some(payload) => {
                audit_rpc::protect_domain(DOMAIN, &public, cipher, &context, &payload)?
            }
            None => Vec::new(),
        };
        let signed = serde_json::to_vec(&(&context, &protected))
            .map_err(|_| "custody response unavailable")?;
        let proof = capture.sign(&self.integrity, Purpose::ClusterCustodyResponse, 0, &signed)?;
        serde_json::to_vec(&Reply { protected, proof }).map_err(|_| "custody response unavailable")
    }
    async fn fetch_custody(
        self: &Arc<Self>,
        app: Arc<crate::api::App>,
        state: SealState,
        peer: u64,
    ) -> Result<()> {
        let client = self.customer.get().ok_or("custody transport unavailable")?;
        let _permit = client
            .custody_outgoing
            .clone()
            .try_acquire_owned()
            .map_err(|_| "custody overloaded")?;
        let capture = client.authority.capture(peer)?;
        let (public, secret) = crate::crypto::generate(&crate::profile::Algorithm::MlKem1024)?;
        let nonce = crate::crypto::random::<32>()?;
        let context = context(
            &capture,
            peer,
            self.integrity.node_id(),
            &state,
            &nonce,
            &public,
        )?;
        let proof = capture.sign(&self.integrity, Purpose::ClusterCustodyRequest, 0, &context)?;
        let raw = serde_json::to_vec(&Request {
            state: state.clone(),
            nonce,
            public,
            proof,
        })
        .map_err(|_| "custody request unavailable")?;
        let raw = tokio::time::timeout(
            std::time::Duration::from_secs(6),
            transport::custody_call(&client.tls, &capture, &raw),
        )
        .await
        .map_err(|_| "custody request timed out")??;
        let reply: Reply = serde_json::from_slice(&raw).map_err(|_| "invalid custody response")?;
        capture.verify(
            Purpose::ClusterCustodyResponse,
            0,
            &serde_json::to_vec(&(&context, &reply.protected))
                .map_err(|_| "custody response unavailable")?,
            &reply.proof,
        )?;
        if reply.protected.is_empty() {
            return Err("cluster custody holder unavailable");
        }
        let payload = audit_rpc::unprotect_domain(
            DOMAIN,
            &secret,
            app.store.storage_cipher(),
            &context,
            &reply.protected,
        )?;
        if payload.len() != crate::hierarchy::TRANSFER_BYTES {
            return Err("invalid custody payload");
        }
        super::preflight(app.clone(), false).await?;
        tokio::task::spawn_blocking(move || {
            let _permit = _permit;
            let _panic = app.store.panic_guard();
            let _gate = app
                .operation_lock
                .write()
                .map_err(|_| "operation gate unavailable")?;
            capture.revalidate()?;
            app.store.audit(&serde_json::json!({"timestamp":crate::identity::now(),"plane":"cluster","operation":"cluster_key_delivery","state":"started","epoch":state.epoch,"donor":capture.peer}))?;
            app.store.cluster_import(&state, &payload,&capture)?;
            if let Err(error)=app.store.audit(&serde_json::json!({"timestamp":crate::identity::now(),"plane":"cluster","operation":"cluster_key_delivery","state":"completed","epoch":state.epoch,"donor":capture.peer})) {
                app.store.begin_seal();
                app.store.finish_seal();
                return Err(error);
            }
            Ok(())
        })
        .await
        .map_err(|_| "custody install unavailable")?
    }
    pub(super) async fn reconcile_custody(self: &Arc<Self>, app: Arc<crate::api::App>) {
        if app.store.cluster_seal_state().ok().flatten().is_none() {
            return;
        }
        let fresh = super::preflight(app.clone(), false).await.is_ok();
        if app.store.is_available() && !app.store.cluster_customer_allowed() {
            app.store.begin_seal();
            let owner = app.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _gate = owner
                    .operation_lock
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                owner.store.finish_seal();
            })
            .await;
        }
        if !fresh || app.store.state() != "sealed" {
            return;
        }
        let Ok(Some(state)) = app.store.cluster_seal_state() else {
            return;
        };
        if !state.opened || app.store.cluster_unlock_inhibited(state.epoch) {
            return;
        }
        let Some(client) = self.customer.get() else {
            return;
        };
        let Ok(view) = client.authority.current() else {
            return;
        };
        for peer in &view.config.peers {
            if peer.id != self.integrity.node_id()
                && self
                    .fetch_custody(app.clone(), state.clone(), peer.id)
                    .await
                    .is_ok()
            {
                break;
            }
        }
    }
}
