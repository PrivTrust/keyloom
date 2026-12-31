//! Majority-confirmed public observations and exact-intent retirement.
use super::*;
use crate::key_lifecycle::{PreparationAction, PreparationObservation, PreparationPhase};

impl Custody {
    fn control_authority(
        &self,
        authority: &Capture,
        intent: &Intent,
        peer: u64,
    ) -> StoreResult<Arc<crate::cluster::Node>> {
        authority.require_local(self.identity.node_id())?;
        authority.require_control_intent(intent)?;
        if authority.peer != peer {
            return Err("storage control peer capture mismatch");
        }
        let node = self.node.upgrade().ok_or("storage control node closed")?;
        if intent.distribution != Distribution::Availability
            || intent.scope != self.identity.scope()
            || intent.cipher != self.cipher
            || intent.cluster_manifest_sha384.as_deref() != Some(node.manifest())
            || !intent.target_nodes.contains(&self.identity.node_id())
            || node.status().faulted
        {
            return Err("storage control authority mismatch");
        }
        Ok(node)
    }

    pub(crate) fn control(
        &self,
        authority: &Capture,
        intent: &Intent,
        peer: u64,
        action: PreparationAction,
        deadline: Instant,
    ) -> StoreResult<PreparationObservation> {
        authority.require_control_intent(intent)?;
        check_deadline(deadline)?;
        // No key/database/pending lock may be held through this peer wait.
        let node = self.control_authority(authority, intent, peer)?;
        node.barrier(false)?;
        self.control_authority(authority, intent, peer)?;
        check_deadline(deadline)?;
        let stamp = self.stamp();
        let resident = loop {
            check_deadline(deadline)?;
            match self.resident.try_read() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err("storage control custody unavailable");
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        };
        let database = self
            .database
            .upgrade()
            .ok_or("storage control database closed")?;
        let db = loop {
            check_deadline(deadline)?;
            match database.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err("storage control database unavailable");
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        };
        // Acquire after the local database lock: store writers can hold that
        // lock while awaiting consensus. No consensus/network wait is allowed
        // inside this application fence. A WAL read snapshot alone is insufficient.
        node.with_application_view(deadline, || {
            let verification = db.begin_read()?;
            let db = StoreDbGuard { db, verification };
            authority.require_application(&db)?;
            crate::audit::pin_policy(&db, &self.identity, self.cipher, false)?;
            let policy = Policy::read(&db)?.ok_or("storage control hierarchy unavailable")?;
            self.control_authority(authority, intent, peer)?;
            authority.require_control_intent(intent)?;
            check_deadline(deadline)?;
            if !policy.matches_database_context(intent) {
                return Err("storage control database context mismatch");
            }
            let digest = intent.digest()?;
            let mut observation = PreparationObservation {
                intent_sha384: digest.clone(),
                target_node: self.identity.node_id(),
                phase: PreparationPhase::Unknown,
                committed: false,
                expires_at: None,
            };
            let completed =
                super::super::maintenance::committed_with_authority(&db, authority, intent)?;
            let open = self.phase.load(Ordering::Acquire) == OPEN && self.stamp() == stamp;
            if let Some(receipt) = completed {
                if policy.generation < receipt.generation {
                    return Err("storage control receipt is ahead of hierarchy");
                }
                observation.committed = true;
                observation.phase = if policy.generation > receipt.generation {
                    PreparationPhase::Superseded
                } else if !policy.receipt.as_deref().is_some_and(|encoded| {
                    serde_json::from_str::<Receipt>(encoded)
                        .is_ok_and(|r| r.intent_sha384 == digest)
                }) {
                    return Err("storage control receipt/hierarchy mismatch");
                } else if !open {
                    PreparationPhase::Sealed
                } else if resident
                    .as_deref()
                    .is_some_and(|keys| policy.verifies_resident(keys))
                {
                    PreparationPhase::Adopted
                } else {
                    PreparationPhase::Committed
                };
                // Historical commitment wins even if the source lost leadership,
                // the human session expired, or this target has not adopted yet.
                return Ok(observation);
            }
            // A current machine signature does not reauthorize an old proposal.
            // Only the verified committed receipt above can establish its result.
            if authority.require_intent(intent).is_err() {
                return Ok(observation);
            }
            if !policy.matches_predecessor(intent) {
                return Ok(observation);
            }
            if !open {
                observation.phase = PreparationPhase::Sealed;
                return Ok(observation);
            }
            let keys = resident
                .as_deref()
                .ok_or("storage control custody unavailable")?;
            if !policy.verifies_resident(keys) {
                return Err("storage control predecessor mismatch");
            }
            let now = crate::identity::now();
            if now >= intent.expires_at {
                observation.phase = PreparationPhase::Expired;
                return Ok(observation);
            }
            if action == PreparationAction::Cancel {
                // Only the current initiating leader can retire an uncommitted
                // proposal. Status and committed observations need no live session.
                self.authority(intent, peer)?;
            }
            self.cleanup();
            let mut state = pending(&self.pending);
            check_deadline(deadline)?;
            if state.faulted {
                return Err("storage control state requires recovery");
            }
            if self.phase.load(Ordering::Acquire) != OPEN || self.stamp() != stamp {
                observation.phase = PreparationPhase::Sealed;
                return Ok(observation);
            }
            if action == PreparationAction::Cancel {
                if !state.seen.contains_key(&digest) && state.seen.len() >= MAX_SEEN {
                    return Err("storage control retirement capacity exhausted");
                }
                // Record retirement and invalidate both kinds of transient secret
                // under one lock. A late registration/stage observes this tombstone.
                state
                    .seen
                    .entry(digest.clone())
                    .and_modify(|seen| seen.retired = true)
                    .or_insert(Seen {
                        custody: stamp,
                        intent_expires_at: intent.expires_at,
                        retired: true,
                    });
                if state.pending.as_ref().is_some_and(|p| p.digest == digest) {
                    state.pending.take();
                }
                state.challenges.retain(|_, key| {
                    if key.intent_sha384 == digest {
                        key.secret.lock().unwrap_or_else(|p| p.into_inner()).take();
                        false
                    } else {
                        true
                    }
                });
                observation.phase = PreparationPhase::Retired;
            } else if state.seen.get(&digest).is_some_and(|seen| seen.retired) {
                observation.phase = PreparationPhase::Retired;
            } else if let Some(p) = state.pending.as_ref().filter(|p| p.digest == digest) {
                observation.phase = PreparationPhase::Prepared;
                observation.expires_at = Some(p.expires_at);
            } else if state.seen.contains_key(&digest) {
                observation.phase = PreparationPhase::Expired;
            }
            Ok(observation)
        })
    }
}
