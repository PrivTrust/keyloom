//! Startup of an enrolled, sealed service under original component ownership.
use super::*;
use raft::Storage;

pub(crate) struct Parts {
    pub(crate) store: crate::store::Store,
    pub(crate) starter: Starter,
}
pub(crate) struct Starter {
    config: Config,
    certificate: Arc<quarantined::Certificate>,
    identity_policy: String,
    identity: Arc<crate::integrity::Identity>,
    log: storage::Persistent,
    lease: crate::admission::ApplicationLease,
    permit: Arc<service_activation::receipt::RuntimePermit>,
}
impl Starter {
    pub(in crate::cluster) fn new(
        config: Config,
        certificate: Arc<quarantined::Certificate>,
        identity_policy: String,
        identity: Arc<crate::integrity::Identity>,
        log: storage::Persistent,
        lease: crate::admission::ApplicationLease,
        permit: Arc<service_activation::receipt::RuntimePermit>,
    ) -> Self {
        Self {
            config,
            certificate,
            identity_policy,
            identity,
            log,
            lease,
            permit,
        }
    }
    pub(crate) fn start(
        self,
        store: &crate::store::Store,
        policy: &str,
        identity_policy: &str,
        configured_identity: &crate::integrity::Identity,
    ) -> Result<Arc<Node>> {
        if self.identity_policy != identity_policy
            || configured_identity.scope() != self.identity.scope()
            || configured_identity.node_id() != self.identity.node_id()
            || configured_identity.key_id() != self.identity.key_id()
            || configured_identity.trust_digest() != self.identity.trust_digest()
            || configured_identity.audit_recipient().id() != self.identity.audit_recipient().id()
            || self.config.manifest_with_trust(
                policy,
                self.certificate.founding_seed(),
                self.identity.audit_recipient().id(),
            )? != self.certificate.manifest()
        {
            return Err("managed service policy or configured identity differs from activation");
        }
        self.permit.check_start()?;
        self.log.require_admitted_owner()?;
        let config = self.log.transport_config(self.config)?;
        let state = self
            .log
            .initial_state()
            .map_err(|_| "managed Raft state unavailable")?;
        config.validate_effective(&membership::Configuration::from_raft(&state.conf_state)?)?;
        let slot = Arc::new(application_lease::Slot::from_lease(self.lease));
        let manifest = self.certificate.manifest().to_owned();
        let permit = self.permit.clone();
        let node = Node::launch(
            config,
            manifest,
            self.identity,
            store.denial_collector(),
            Launch {
                listener: None,
                application_lease: slot,
                runtime: Some(self.permit),
            },
            move |control| {
                control.check()?;
                permit.check_start()?;
                self.log.require_admitted_owner()?;
                Ok(self.log)
            },
        )?;
        if let Err(error) = store.attach_enrolled_cluster(node.clone()) {
            node.shutdown();
            return Err(error);
        }
        Ok(node)
    }
}
