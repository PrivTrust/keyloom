//! Live authorization and isolated preparation under the all-source writer fence.
//! Supported actions still require worker admission and committed publication.
use super::{Store, StoreResult};
use crate::{
    cluster::authority::{
        application::{Preparation, Prepared},
        approvals::Collection,
        successor::Candidate,
    },
    identity::IdentityManager,
    integrity::Proof,
};

/// Server-owned collection and proposed public authority. Serialized assertions
/// supplied by a client are never accepted as a substitute for this collection.
pub struct Request {
    pub candidate: Candidate,
    pub collection: Collection,
    pub leadership_term: u64,
    pub possession: Option<Proof>,
}

impl Store {
    /// Invoke the coordinator with a freshly authorized packet while the next
    /// log position remains reserved. The callback must not publish speculative
    /// application state. A returned packet is not a durable commit or a permit
    /// to submit after this scope exits. Use the worker-owned submission method.
    pub fn with_membership_preparation<T>(
        &self,
        identities: &IdentityManager,
        request: &Request,
        inspect: impl FnOnce(&Prepared) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let node = self
            .cluster()
            .ok_or("membership preparation requires a cluster")?;
        node.with_membership_fence(|position| {
            self.prepare_membership_at(&node, position, identities, request, inspect)
        })
    }

    /// Attempt worker-owned proposal acceptance under the same reservation as
    /// preparation. Acceptance is not commitment; preserve the operation ID on
    /// every error or timeout. The live guard allows only explicitly supported
    /// actions; the operator route supplies the server-owned collection.
    pub fn submit_membership(
        &self,
        identities: &IdentityManager,
        request: &Request,
    ) -> StoreResult<crate::cluster::MembershipAccepted> {
        let node = self
            .cluster()
            .ok_or("membership submission requires a cluster")?;
        node.submit_membership(|position| {
            self.prepare_membership_at(&node, position, identities, request, |packet| {
                let identities = identities.clone();
                let collection = request.collection.clone();
                let context = collection.intent().context().clone();
                let binding = identities.maintenance_binding()?;
                let phase = self.phase.clone();
                let epoch = self.epoch.clone();
                let generation = self.hierarchy_generation.clone();
                let node = node.clone();
                let readiness = packet.readiness().to_vec();
                Ok(crate::cluster::MembershipSubmission {
                    entry: packet.entry()?,
                    revalidate: Box::new(move || {
                        use std::sync::atomic::Ordering;
                        if phase.load(Ordering::Acquire) != super::OPEN
                            || epoch.load(Ordering::Acquire) != context.seal_epoch
                            || generation.load(Ordering::Acquire) != context.hierarchy_generation
                            || identities.maintenance_binding()? != binding
                        {
                            return Err("membership submission lifecycle or identity changed");
                        }
                        collection.assertions(&identities, &context)?;
                        for evidence in &readiness {
                            evidence.require_fresh(&node)?;
                        }
                        Ok(())
                    }),
                })
            })
        })
    }

    fn prepare_membership_at<T>(
        &self,
        node: &crate::cluster::Node,
        position: crate::cluster::MembershipPosition,
        identities: &IdentityManager,
        request: &Request,
        inspect: impl FnOnce(&Prepared) -> StoreResult<T>,
    ) -> StoreResult<T> {
        if position.term != request.leadership_term || !self.is_available() {
            return Err("membership preparation leadership or custody changed");
        }
        identities.sync_cluster_local(self)?;
        let binding = identities.maintenance_binding()?;
        let node_ids = request.candidate.plan().input().action.learner_targets();
        let learner_readiness = if !node_ids.is_empty() {
            let intent = request.collection.intent();
            let digest = intent.digest()?;
            std::thread::scope(|scope| {
                let workers: Vec<_> = node_ids
                    .iter()
                    .map(|target| {
                        scope.spawn(|| {
                            node.learner_readiness_at(
                                position,
                                *target,
                                intent.operation_id(),
                                &digest,
                            )
                        })
                    })
                    .collect();
                workers
                    .into_iter()
                    .map(|worker| {
                        worker
                            .join()
                            .map_err(|_| "promotion readiness worker failed")?
                    })
                    .collect::<StoreResult<Vec<_>>>()
            })?
        } else {
            vec![]
        };
        let (context, mut model, audit_limits) = {
            let db = self.lock_db()?;
            let context =
                node.membership_approval_context(&db, &request.candidate, self.epoch())?;
            request.collection.assertions(identities, &context)?;
            let mut model = rusqlite::Connection::open_in_memory()
                .map_err(|_| "membership preparation model unavailable")?;
            rusqlite::backup::Backup::new(&db, &mut model)
                .and_then(|backup| backup.run_to_completion(128, std::time::Duration::ZERO, None))
                .map_err(|_| "membership preparation model capture failed")?;
            (context, model, db.audit_limits)
        };
        let model_tx = model
            .transaction()
            .map_err(|_| "membership preparation transaction unavailable")?;
        let packet = Prepared::prepare_in_model(
            &model_tx,
            &context.root_sha384,
            &self.integrity,
            Preparation {
                candidate: request.candidate.clone(),
                intent: request.collection.intent().clone(),
                approvals: request.collection.assertions(identities, &context)?,
                possession: request.possession.clone(),
                learner_readiness,
                raft_term: position.term,
                audit_limits,
            },
        )?;
        let entry = packet.entry()?;
        if entry.index != position.next_index || entry.term != position.term {
            return Err("membership preparation differs from reserved log position");
        }
        let revalidate = || {
            if !self.is_available()
                || self.epoch() != context.seal_epoch
                || self.hierarchy_generation() != context.hierarchy_generation
                || identities.maintenance_binding()? != binding
            {
                return Err("membership preparation lifecycle or identity changed");
            }
            request.collection.assertions(identities, &context)?;
            Ok(())
        };
        revalidate()?;
        let result = inspect(&packet)?;
        revalidate()?;
        // The model is rolled back on every path, including callback error.
        // The worker also checks the reservation after this closure returns.
        Ok(result)
    }
}
