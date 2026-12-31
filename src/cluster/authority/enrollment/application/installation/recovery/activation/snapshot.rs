//! Authenticate a current application/log boundary under fresh authorization.
use super::*;
use crate::cluster::authority::enrollment::{Export, Request as EnrollmentRequest};
pub mod publication;

/// A locally owned request under an already accepted activation grant.
/// Serializing its public request does not serialize local ownership.
pub struct Refresh {
    authorized: Authorized,
    request: EnrollmentRequest,
}
/// Both original custody and the authenticated current image remain held.
/// This does not publish files, remove quarantine or grant runtime admission.
pub struct Current {
    authorized: Authorized,
    application: Application,
}
impl Authorized {
    pub fn snapshot_request(self, identity: &Identity) -> Result<Refresh> {
        self.recheck(crate::identity::now())?;
        let c = &self.grant.content;
        let original = &c.request.content.enrollment.content.request.content;
        let request = EnrollmentRequest::prepare(
            &c.chain,
            &original.root_sha384,
            &original.manifest_sha384,
            original.target.clone(),
            identity,
            60,
        )?;
        Ok(Refresh {
            authorized: self,
            request,
        })
    }
}
impl Refresh {
    pub fn request(&self) -> &EnrollmentRequest {
        &self.request
    }
    /// The grant's independently authenticated CURRENT verifier authenticates
    /// the source before SQLite parsing. The exported artifact cannot supply
    /// its own new trust or digest as an independent pin.
    pub fn accept(
        self,
        export: Export,
        identity: &Identity,
        registry: &Registry,
        cipher: StorageCipher,
    ) -> Result<Current> {
        let now = crate::identity::now();
        self.authorized.recheck(now)?;
        let grant = &self.authorized.grant.content;
        let expected = &grant.request.content.enrollment.content.request.content;
        let effective = &self.authorized.current;
        export.enrollment.encode()?;
        let c = &export.enrollment.content;
        if c.chain.digest()? != grant.chain.digest()?
            || c.minimum_head.is_none()
            || c.request.encode()? != self.request.encode()?
            || c.index < grant.applied_index
            || c.term < grant.raft_term
            || !voter(effective, c.source_node)
            || c.source_node != export.enrollment.proof.node_id
        {
            return Err(
                "activation snapshot differs from authorized request, source or minimum boundary",
            );
        }
        effective.verifier().verify_current(
            Purpose::Snapshot,
            c.index,
            &frame(crate::cluster::authority::enrollment::ENROLLMENT_DOMAIN, c)?,
            &export.enrollment.proof,
        )?;
        // Only AFTER independent source authentication use private structural
        // validation; never pass a bundle-derived digest as an independent pin.
        let verified = export.enrollment.verify_contents(
            &expected.root_sha384,
            &expected.manifest_sha384,
            &expected.target,
            now,
        )?;
        let application =
            verified.validate_application(&export.snapshot, identity, registry, cipher, now)?;
        let current = Current {
            authorized: self.authorized,
            application,
        };
        current.recheck(crate::identity::now())?;
        Ok(current)
    }
}
impl Current {
    pub fn prepared(&self) -> &Prepared {
        self.authorized.prepared()
    }
    pub fn boundary(&self) -> (u64, u64) {
        let metadata = self.application.snapshot.get_metadata();
        (metadata.index, metadata.term)
    }
    pub fn recheck(&self, now: u64) -> Result<()> {
        self.authorized.recheck(now)?;
        self.application.recheck(now)
    }
}
