//! Own the actual sealed application while retaining quarantine. This stage
//! exposes no Store, listener, consensus worker or key-custody activation method.
use super::*;
use crate::{envelope::StorageCipher, profile::Registry, store::Store};
use std::sync::Arc;

/// Locally loaded policy inputs, never values supplied by the imported image.
pub struct Policies<'a> {
    pub cluster: &'a str,
    pub identity_sha384: &'a str,
}

/// Both real component locks and a sealed, cluster-required application Store.
/// Dropping this owner closes the Store and releases the locks. No clone,
/// deserialization or public access to the encapsulated Store is provided.
pub struct Opening {
    pub(super) certificate: Arc<Certificate>,
    pub(super) store: Store,
    pub(super) config: Config,
    pub(super) identity_policy: String,
    pub(super) log: crate::cluster::storage::Persistent,
    pub(super) identity: Arc<Identity>,
    pub(super) registry: Registry,
    pub(super) cipher: StorageCipher,
}

impl Certificate {
    /// Prepare sealed application and persistent-log ownership. The supplied
    /// policy must match the enrolled manifest and the actual current identity
    /// policy. Quarantine is deliberately retained, including after success.
    pub fn prepare_opening(
        self,
        config: Config,
        registry: &Registry,
        cipher: StorageCipher,
        identity: Arc<Identity>,
        policies: Policies<'_>,
    ) -> Result<Opening> {
        self.require_context(&identity, &config)?;
        self.require_pending_quarantine()?;
        if config.manifest_with_trust(
            policies.cluster,
            &self.founding,
            identity.audit_recipient().id(),
        )? != self.pin.manifest_sha384
        {
            return Err("role opening policy differs from enrolled cluster manifest");
        }
        let application_lock = recovery::lock(&self.root.path().with_extension("sqlite.lock"))?;
        let node_path = config.directory.join("node.lock");
        let node_lock = recovery::lock(&node_path)?;
        // Both component locks precede any mutable SQLite connection or startup
        // PRAGMA. The Store takes this exact application lock, never a reopened
        // descriptor whose flock could refer to a different file.
        self.require_context(&identity, &config)?;
        self.require_pending_quarantine()?;
        recovery::require_lock(&node_path, &node_lock)?;
        let certificate = Arc::new(self);
        let store = Store::sealed_admitted(
            registry,
            cipher,
            identity.clone(),
            &config,
            &certificate,
            policies.identity_sha384,
            application_lock,
        )?;
        let log = crate::cluster::storage::Persistent::open_admitted(
            &config,
            identity.clone(),
            &store,
            crate::cluster::storage::AdmittedOpen {
                certificate: certificate.clone(),
                node_lock,
                identity_policy: policies.identity_sha384,
            },
        )?;
        let opening = Opening {
            certificate,
            store,
            config,
            identity_policy: policies.identity_sha384.into(),
            log,
            identity,
            registry: registry.clone(),
            cipher,
        };
        opening.observe()?;
        Ok(opening)
    }

    pub(in crate::cluster) fn require_pending_quarantine(&self) -> Result<()> {
        let parent = self
            .root
            .path()
            .parent()
            .ok_or("role opening parent unavailable")?;
        if read(&parent.join(crate::quarantine::MARKER), 128)? != DOMAIN.as_bytes() {
            return Err("role opening requires its current-root quarantine marker");
        }
        Ok(())
    }
}

impl Opening {
    pub(in crate::cluster) fn into_learner(self) -> Result<crate::cluster::quarantined::Owned> {
        let observation = self.observe()?;
        if observation.role() != LocalRole::Learner {
            return Err("quarantined runtime requires a learner");
        }
        Ok(crate::cluster::quarantined::Owned {
            certificate: self.certificate,
            store: self.store,
            config: observation.effective_config,
            log: self.log,
            identity: self.identity,
        })
    }
    /// Recheck actual ownership and protected state rather than returning a
    /// cached role. A resulting observation still grants no service authority.
    pub fn observe(&self) -> Result<Observation> {
        self.certificate.require_pending_quarantine()?;
        self.log.require_admitted_owner()?;
        let observation = self.store.admitted_opening_observation(
            &self.certificate,
            &self.config,
            &self.identity_policy,
        )?;
        self.log.require_admitted_owner()?;
        self.certificate.require_pending_quarantine()?;
        Ok(observation)
    }

    #[cfg(test)]
    pub(in crate::cluster) fn pending_store(&self) -> &Store {
        &self.store
    }
    #[cfg(test)]
    pub(in crate::cluster) fn pending_log(&self) -> &crate::cluster::storage::Persistent {
        &self.log
    }
}
