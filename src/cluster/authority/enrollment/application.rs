//! Complete read-only application validation before learner installation.
use super::*;
use crate::{envelope::StorageCipher, profile::Registry};
use rusqlite::Connection;

pub mod installation;

/// Process-local validated image, with no persistent ownership or voting rights.
/// The connection is an isolated, query-only memory image, never a live database.
pub struct Application {
    source: Connection,
    enrollment: Verified,
    cache: super::super::runtime::Cached,
    snapshot: Snapshot,
    registry: Registry,
    cipher: StorageCipher,
}

impl Verified {
    /// Authenticate bytes before parsing SQLite, then verify the exact committed
    /// application, local learner possession and configured storage policy.
    /// This consumes no persistent path and cannot initialize a service root.
    pub fn validate_application(
        self,
        snapshot: &Snapshot,
        identity: &Identity,
        registry: &Registry,
        cipher: StorageCipher,
        now: u64,
    ) -> Result<Application> {
        let payload = self.snapshot_payload(snapshot, now)?;
        if snapshot.data.len() > crate::cluster::transport::MAX_FRAME - 4096 {
            return Err("learner application snapshot exceeds storage limit");
        }
        let c = &self.enrollment.content;
        let binding = &c.request.content.target;
        if identity.scope() != binding.scope
            || identity.node_id() != binding.node_id
            || identity.key_id() != c.request.content.machine_key_id
        {
            return Err("learner application local identity mismatch");
        }
        registry.validate()?;
        let source = crate::integrity::inspection::memory_database(payload.to_vec())?;
        if !crate::schema::verify(&source)? {
            return Err("learner application requires exact cluster schema");
        }
        let expected = super::super::runtime::Expected::pinned(
            &binding.scope,
            &c.request.content.root_sha384,
        )?;
        // The independently pinned enrollment established this current rooted
        // verifier. A freshly provisioned learner's local identity may only
        // carry its own machine key, never the founding verification roster.
        let persisted = expected.persisted(&source, &self.trust, None)?;
        if c.minimum_head
            .as_ref()
            .is_some_and(|head| head != &persisted.head)
        {
            return Err("learner application differs from source-attested logical head");
        }
        let chain = persisted
            .chain
            .as_ref()
            .ok_or("learner application rooted chain missing")?;
        if chain.digest()? != c.chain.digest()? {
            return Err("learner application chain differs from enrollment");
        }
        persisted.require_local(&source, identity)?;
        let membership = crate::cluster::membership::Applied::load(&source)?;
        if membership.configuration().to_raft() != *snapshot.get_metadata().get_conf_state() {
            return Err("learner application membership differs from snapshot");
        }
        let (version, applied): (i64, i64) = source
            .query_row(
                "SELECT version,applied FROM cluster_state WHERE singleton=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|_| "learner application boundary unavailable")?;
        let version = u64::try_from(version).map_err(|_| "invalid learner application version")?;
        if u64::try_from(applied).ok() != Some(c.index)
            || version > c.index
            || version.checked_add(2) != Some(persisted.head.stamp().sequence)
        {
            return Err("learner application snapshot boundary mismatch");
        }
        let check: String = source
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(|_| "learner application integrity check unavailable")?;
        let page_size: i64 = source
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .map_err(|_| "learner application page size unavailable")?;
        if check != "ok" || page_size != 4096 || payload.len() > 8186 * 4096 {
            return Err("invalid learner application database image");
        }
        crate::store::Store::verify_opening_configuration(&source, registry, cipher, identity)?;
        let cache = persisted.cache(&source)?;
        let application = Application {
            source,
            enrollment: self,
            cache,
            snapshot: snapshot.clone(),
            registry: registry.clone(),
            cipher,
        };
        application.recheck(now)?;
        Ok(application)
    }
}

impl Application {
    /// Recheck the pinned image and enrollment validity before a later installer
    /// consumes it. This remains read-only and grants no runtime admission.
    pub fn recheck(&self, now: u64) -> Result<()> {
        let c = &self.enrollment.enrollment.content;
        lifetime(c.issued_at, c.expires_at, now)?;
        self.cache.verify(&self.source)?;
        Ok(())
    }
}
