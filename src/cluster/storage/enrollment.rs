//! Read-only export from owned committed storage; caller must hold leader reservation.
use super::*;
use crate::cluster::authority::enrollment::{Enrollment, Export, Request};
struct Read<'a>(&'a mut Connection);
impl Drop for Read<'_> {
    fn drop(&mut self) {
        let _ = self.0.execute_batch("ROLLBACK");
    }
}

impl Persistent {
    pub(in crate::cluster) fn authorize_service(
        &self,
        request: &crate::cluster::service_activation::Request,
    ) -> Result<crate::cluster::service_activation::Export> {
        self.application_root.require_current()?;
        let capture = self.peer_authority().capture(self.integrity.node_id())?;
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let Inner {
            state,
            log,
            verification,
            ..
        } = &mut *inner;
        sql(state.execute_batch("BEGIN DEFERRED"))?;
        let read = Read(state);
        let tx = &mut *read.0;
        verification.verify(tx)?;
        capture.require_application(tx)?;
        let persisted = self.verified(tx)?;
        let applied = sql(tx.query_row(
            "SELECT applied FROM cluster_state WHERE singleton=1",
            [],
            read_index,
        ))?;
        let hard = self.durable_hard_state(log, &persisted.trust, applied)?;
        let membership = super::super::membership::Applied::load(tx)?
            .configuration()
            .to_raft();
        if applied == 0
            || hard.commit != applied
            || self
                .mem
                .initial_state()
                .map_err(|_| "service activation consensus unavailable")?
                .conf_state
                != membership
        {
            return Err("service activation requires exact durable reconciled application");
        }
        let term = self
            .mem
            .term(applied)
            .map_err(|_| "service activation committed term unavailable")?;
        if term == 0 || hard.term < term {
            return Err("service activation committed term differs");
        }
        request.require_source(
            &persisted,
            self.integrity.node_id(),
            self.authority.root_pin()?,
            &self.peer_manifest,
            applied,
        )?;
        let mut snapshot = Snapshot::default();
        snapshot.mut_metadata().index = applied;
        snapshot.mut_metadata().term = term;
        snapshot.mut_metadata().set_conf_state(membership);
        let payload = sql(tx.serialize("main"))?.to_vec();
        snapshot.set_data(self.integrity.seal_capsule_current_with(
            &persisted.trust,
            crate::integrity::Purpose::Snapshot,
            applied,
            &bytes(snapshot.get_metadata())?,
            &payload,
        )?);
        if snapshot.data.len() > super::super::transport::MAX_FRAME - 4096 {
            return Err("service activation snapshot exceeds bounds");
        }
        let grant = crate::cluster::service_activation::Grant::issue(
            request.clone(),
            crate::cluster::service_activation::Source {
                persisted: &persisted,
                snapshot: &snapshot,
                raft_term: hard.term,
                identity: &self.integrity,
                root: self.authority.root_pin()?,
                manifest: &self.peer_manifest,
            },
        )?;
        capture.require_application(tx)?;
        self.application_root.require_current()?;
        Ok(crate::cluster::service_activation::Export { grant, snapshot })
    }
    pub(in crate::cluster) fn authorize_learner(
        &self,
        request: &crate::cluster::authority::enrollment::activation::Request,
    ) -> Result<crate::cluster::authority::enrollment::activation::Grant> {
        self.application_root.require_current()?;
        let capture = self.peer_authority().capture(self.integrity.node_id())?;
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let tx = sql(inner.state.unchecked_transaction())?;
        inner.verification.verify(&tx)?;
        capture.require_application(&tx)?;
        let persisted = self.verified(&tx)?;
        let chain = persisted
            .chain
            .ok_or("learner activation requires rooted committed authority")?;
        let applied: u64 = sql(tx.query_row(
            "SELECT applied FROM cluster_state WHERE singleton=1",
            [],
            read_index,
        ))?;
        let hard = self.durable_hard_state(&inner.log, &persisted.trust, applied)?;
        let configuration = super::super::membership::Applied::load(&tx)?
            .configuration()
            .to_raft();
        if applied == 0
            || hard.commit != applied
            || self
                .mem
                .initial_state()
                .map_err(|_| "learner activation consensus configuration unavailable")?
                .conf_state
                != configuration
            || self
                .mem
                .term(applied)
                .map_err(|_| "learner activation committed term unavailable")?
                > hard.term
        {
            return Err("learner activation requires exact durable reconciled application");
        }
        let grant = crate::cluster::authority::enrollment::activation::Grant::issue(
            request.clone(),
            chain,
            &self.integrity,
            (applied, hard.term),
            self.authority.root_pin()?,
            &self.peer_manifest,
        )?;
        capture.require_application(&tx)?;
        self.application_root.require_current()?;
        Ok(grant)
    }
    pub(in crate::cluster) fn export_enrollment(&self, request: &Request) -> Result<Export> {
        self.application_root.require_current()?;
        let capture = self.peer_authority().capture(self.integrity.node_id())?;
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        let Inner {
            state,
            log,
            verification,
            ..
        } = &mut *inner;
        sql(state.execute_batch("BEGIN DEFERRED"))?;
        let read = Read(state);
        let tx = &mut *read.0;
        verification.verify(tx)?;
        capture.require_application(tx)?;
        let persisted = self.verified(tx)?;
        let chain = persisted
            .chain
            .ok_or("learner enrollment requires rooted committed authority")?;
        let root = self.authority.root_pin()?;
        let effective = chain.verify(root)?;
        let now = crate::identity::now();
        request.verify(&chain, &effective, &self.peer_manifest, now)?;
        let applied: u64 = sql(tx.query_row(
            "SELECT applied FROM cluster_state WHERE singleton=1",
            [],
            read_index,
        ))?;
        let hard = self.durable_hard_state(log, &persisted.trust, applied)?;
        let configuration = super::super::membership::Applied::load(tx)?
            .configuration()
            .to_raft();
        if applied == 0
            || hard.commit < applied
            || self
                .mem
                .initial_state()
                .map_err(|_| "enrollment consensus configuration unavailable")?
                .conf_state
                != configuration
        {
            return Err("enrollment requires exact durable committed application");
        }
        let term = self
            .mem
            .term(applied)
            .map_err(|_| "enrollment snapshot term unavailable")?;
        if term == 0 || hard.term < term {
            return Err("enrollment durable term mismatch");
        }
        let payload = sql(tx.serialize("main"))?.to_vec();
        let mut snapshot = Snapshot::default();
        snapshot.mut_metadata().index = applied;
        snapshot.mut_metadata().term = term;
        snapshot.mut_metadata().set_conf_state(configuration);
        snapshot.set_data(self.integrity.seal_capsule_current_with(
            &persisted.trust,
            crate::integrity::Purpose::Snapshot,
            applied,
            &bytes(snapshot.get_metadata())?,
            &payload,
        )?);
        let enrollment = Enrollment::issue_with_head(
            request.clone(),
            chain,
            &snapshot,
            &self.integrity,
            root,
            &self.peer_manifest,
            now,
            Some(persisted.head.clone()),
        )?;
        capture.require_application(tx)?;
        self.application_root.require_current()?;
        Ok(Export {
            enrollment,
            snapshot,
        })
    }
}
