//! A process-local removal fence. Historical state remains verifiable, while
//! the same owner can never resume service after attempting its own removal.
use super::*;
use crate::cluster::membership::Configuration;

/// A fully authenticated terminal snapshot, bound to its original live owner.
/// This cannot be deserialized or constructed by a transport caller.
pub(in crate::cluster) struct RemovalSnapshot {
    owner: Weak<Mutex<Inner>>,
    snapshot: Snapshot,
    staged: SnapshotSource,
    source: Arc<crate::cluster::peer_authority::View>,
    applied: u64,
    head: crate::state::Stamp,
    hard: HardState,
    term: u64,
}

impl Persistent {
    pub(in crate::cluster) fn require_live_membership(&self) -> Result<()> {
        if self.membership_closed.load(Ordering::Acquire) {
            Err("local membership owner is closed")
        } else {
            Ok(())
        }
    }

    // Only verified state under the application-owner lock reaches this path.
    // Close before the durable change/copy. A failed write stays fail-closed;
    // reconciliation cannot reactivate the owner after a partial removal.
    pub(super) fn close_local_if_removed(&self, next: &Configuration) {
        if !next.contains(self.integrity.node_id()) {
            self.membership_closed.store(true, Ordering::Release);
            self.peer_view.send_replace(None);
        }
    }

    pub(super) fn fence_removed_members(&self, before: &Configuration, next: &Configuration) {
        self.close_local_if_removed(next);
        let roles = before.to_raft();
        if roles
            .voters
            .iter()
            .chain(&roles.voters_outgoing)
            .chain(&roles.learners)
            .chain(&roles.learners_next)
            .any(|node| !next.contains(*node))
        {
            // Cancel old captures on surviving nodes as well. Only exact owned
            // Raft reconciliation may publish the newly committed authority.
            self.peer_view.send_replace(None);
        }
    }

    pub(in crate::cluster) fn prepare_removal_snapshot(
        &self,
        snapshot: &Snapshot,
        peer: u64,
        term: u64,
        source: &Arc<crate::cluster::peer_authority::View>,
    ) -> Result<Option<RemovalSnapshot>> {
        self.require_live_membership()?;
        self.peer_authority().require_current(source)?;
        source.require_member(peer, true)?;
        source.require_member(self.integrity.node_id(), false)?;
        let configuration = Configuration::from_raft(snapshot.get_metadata().get_conf_state())?;
        if configuration.contains(self.integrity.node_id())
            || snapshot.get_metadata().index <= self.applied()
        {
            return Ok(None);
        }
        let staged = self.stage_snapshot(snapshot)?;
        let inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        self.require_live_membership()?;
        let tx = sql(inner.state.unchecked_transaction())?;
        let current = self.verified(&tx)?;
        let applied = sql(tx.query_row("SELECT applied FROM cluster_state", [], read_index))?;
        let hard = self.durable_hard_state(&inner.log, &current.trust, applied)?;
        if snapshot.get_metadata().index < hard.commit
            || snapshot.get_metadata().term
                < self
                    .mem
                    .term(applied)
                    .map_err(|_| "local committed term unavailable")?
            || snapshot.get_metadata().term > term
            || term < hard.term
            || term > i64::MAX as u64
            || crate::cluster::peer_authority::application_binding(
                &tx,
                &source.config,
                &source.manifest,
                &source.trust,
            )? != source.shared_binding
        {
            return Err("terminal snapshot conflicts with current committed authority");
        }
        self.peer_authority().require_current(source)?;
        Ok(Some(RemovalSnapshot {
            owner: Arc::downgrade(&self.inner),
            snapshot: snapshot.clone(),
            staged,
            source: source.clone(),
            applied,
            head: current.head.stamp(),
            hard,
            term,
        }))
    }

    pub(in crate::cluster) fn commit_removal_snapshot(
        &self,
        prepared: RemovalSnapshot,
    ) -> Result<()> {
        let owner = prepared
            .owner
            .upgrade()
            .ok_or("terminal snapshot owner closed")?;
        if !Arc::ptr_eq(&owner, &self.inner) {
            return Err("terminal snapshot belongs to another owner");
        }
        let mut inner = self.inner.lock().map_err(|_| "Raft storage poisoned")?;
        self.require_live_membership()?;
        let (encoded, hard, verification, configuration) = {
            let tx = sql(inner.state.unchecked_transaction())?;
            let current = self.verified(&tx)?;
            let applied = sql(tx.query_row("SELECT applied FROM cluster_state", [], read_index))?;
            let previous = self.durable_hard_state(&inner.log, &current.trust, applied)?;
            if prepared.applied != applied
                || prepared.head != current.head.stamp()
                || prepared.hard != previous
            {
                return Err("terminal snapshot predecessor changed");
            }
            let incoming = self.verified(&prepared.staged.source)?;
            current.require_extension(&incoming)?;
            let configuration = crate::cluster::membership::Applied::load(&prepared.staged.source)?
                .configuration()
                .clone();
            if configuration.contains(self.integrity.node_id()) {
                return Err("terminal snapshot did not remove the local member");
            }
            let mut hard = previous;
            if prepared.term > hard.term {
                hard.vote = 0;
            }
            hard.term = prepared.term;
            hard.commit = prepared.snapshot.get_metadata().index;
            super::super::hard_state::require_progress(&prepared.hard, &hard)?;
            let encoded = super::super::hard_state::seal(
                &self.integrity,
                &current.trust,
                self.application_root.admission(),
                &self.peer_manifest,
                applied,
                &hard,
            )?;
            (
                encoded,
                hard,
                self.cache(&incoming, &prepared.staged.source)?,
                configuration,
            )
        };
        self.peer_authority().require_current(&prepared.source)?;
        // The consensus engine deliberately refuses to restore a configuration
        // without itself. Persist this authenticated terminal state and stop;
        // never resume voting, send an acknowledgement or publish a live view.
        self.close_local_if_removed(&configuration);
        let tx = sql(inner.log.transaction())?;
        sql(tx.execute("UPDATE meta SET value=?1 WHERE key='hard'", [encoded]))?;
        sql(tx.execute("INSERT INTO meta VALUES('snapshot',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [bytes(&prepared.snapshot)?]))?;
        sql(tx.commit())?;
        self.mem
            .wl()
            .apply_snapshot(prepared.snapshot.clone())
            .map_err(|_| "terminal snapshot memory installation failed")?;
        self.mem.wl().set_hardstate(hard);
        self.copy_verified_snapshot(
            &mut inner,
            &prepared.snapshot,
            &prepared.staged,
            verification,
        )
    }
}
