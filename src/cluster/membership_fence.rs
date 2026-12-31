//! Short worker-owned reservation of the next log position. This does not
//! authorize membership or prove an eventual commit. Submission consumes the
//! same reservation and retains the supported-action admission guard.
use super::{storage::Persistent, Event, Node, RawNode, Result, StateRole};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

const MAX_HOLD: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Position {
    pub term: u64,
    pub next_index: u64,
}
pub(crate) struct Submission {
    pub entry: raft::eraftpb::Entry,
    /// Only local identity/custody observations: never issue a database read or
    /// another worker request from this callback.
    pub revalidate: Box<dyn Fn() -> Result<()> + Send>,
}
/// Proposal acceptance is not commitment. Diagnose any uncertain outcome using
/// the original operation ID; never infer rollback from a failed acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    pub term: u64,
    pub index: u64,
}
pub(crate) enum Action {
    Reserve {
        id: [u8; 16],
        term: u64,
        reply: mpsc::SyncSender<Result<Position>>,
    },
    Check {
        id: [u8; 16],
        reply: mpsc::SyncSender<Result<()>>,
    },
    Submit {
        id: [u8; 16],
        submission: Submission,
        reply: mpsc::SyncSender<Result<Accepted>>,
    },
    Export {
        id: [u8; 16],
        request: Box<super::authority::enrollment::Request>,
        reply: mpsc::SyncSender<Result<super::authority::enrollment::Export>>,
    },
    AuthorizeLearner {
        id: [u8; 16],
        request: Box<super::authority::enrollment::activation::Request>,
        reply: mpsc::SyncSender<Result<super::authority::enrollment::activation::Grant>>,
    },
    AuthorizeService {
        id: [u8; 16],
        request: Box<super::service_activation::Request>,
        reply: mpsc::SyncSender<Result<super::service_activation::Export>>,
    },
    Release([u8; 16]),
}
struct Lease {
    id: [u8; 16],
    position: Position,
    expires: Instant,
}
struct Drain {
    id: [u8; 16],
    term: u64,
    expires: Instant,
    reply: mpsc::SyncSender<Result<Position>>,
}
#[derive(Default)]
pub(super) struct Owner(Option<Lease>, Option<Drain>);
impl Owner {
    fn reserve(
        &mut self,
        id: [u8; 16],
        term: u64,
        leader_term: Option<u64>,
        position: Option<Position>,
        reply: mpsc::SyncSender<Result<Position>>,
    ) {
        if self.0.is_some() || self.1.is_some() {
            let _ = reply.send(Err("Raft membership fence already held"));
            return;
        }
        if leader_term != Some(term) {
            let _ = reply.send(Err("Raft membership fence requires the current leader"));
            return;
        }
        // A concurrent barrier may append after the caller's majority proof.
        // Close new proposal admission while already accepted work drains.
        self.1 = Some(Drain {
            id,
            term,
            expires: Instant::now() + MAX_HOLD,
            reply,
        });
        self.poll(leader_term, position);
    }
    fn poll(&mut self, leader_term: Option<u64>, position: Option<Position>) {
        let Some(drain) = &self.1 else { return };
        if drain.expires <= Instant::now() || leader_term != Some(drain.term) {
            let drain = self.1.take().expect("observed reservation drain");
            let _ = drain
                .reply
                .send(Err("Raft membership drain expired or leadership changed"));
            return;
        }
        let Some(position) = position.filter(|p| p.term == drain.term) else {
            return;
        };
        let drain = self.1.take().expect("observed reservation drain");
        self.0 = Some(Lease {
            id: drain.id,
            position,
            expires: Instant::now() + MAX_HOLD,
        });
        // A timed-out or cancelled caller must not leave a granted lease behind.
        if drain.reply.send(Ok(position)).is_err() {
            self.0.take();
        }
    }
    fn leader_term(raw: &RawNode<Persistent>) -> Option<u64> {
        (raw.raft.state == StateRole::Leader && raw.raft.leader_id == raw.raft.id)
            .then_some(raw.raft.term)
    }
    fn consume(
        &mut self,
        id: [u8; 16],
        position: Option<Position>,
        submission: Submission,
        validate: impl FnOnce(&raft::eraftpb::Entry) -> Result<()>,
        propose: impl FnOnce(raft::eraftpb::Entry) -> Result<()>,
    ) -> Result<Accepted> {
        if self.0.as_ref().is_none_or(|lease| lease.id != id) {
            return Err("membership submission does not own the reservation");
        }
        // A matching attempt consumes its one-shot reservation even on refusal.
        // A different caller must not consume the active owner's reservation.
        let lease = self.0.take().ok_or("membership reservation unavailable")?;
        if lease.expires <= Instant::now()
            || position != Some(lease.position)
            || submission.entry.term != lease.position.term
            || submission.entry.index != lease.position.next_index
        {
            return Err("membership submission reservation expired or changed");
        }
        crate::cluster::authority::application::Prepared::from_entry(&submission.entry)?;
        (submission.revalidate)()?;
        validate(&submission.entry)?;
        if lease.expires <= Instant::now() {
            return Err("membership submission reservation expired during validation");
        }
        (submission.revalidate)()?;
        if lease.expires <= Instant::now() {
            return Err("membership submission reservation expired during authorization");
        }
        propose(submission.entry)?;
        Ok(Accepted {
            term: lease.position.term,
            index: lease.position.next_index,
        })
    }
    fn position(raw: &RawNode<Persistent>, applied: u64) -> Option<Position> {
        let last = raw.raft.raft_log.last_index();
        if raw.raft.state == StateRole::Leader
            && raw.raft.leader_id == raw.raft.id
            && raw.raft.raft_log.committed == last
            && applied == last
            && raw.raft.pending_conf_index <= applied
        {
            Some(Position {
                term: raw.raft.term,
                next_index: last.checked_add(1)?,
            })
        } else {
            None
        }
    }
    pub(super) fn blocked(&mut self, raw: &RawNode<Persistent>, applied: u64) -> bool {
        self.poll(Self::leader_term(raw), Self::position(raw, applied));
        if self.0.as_ref().is_some_and(|lease| {
            lease.expires <= Instant::now() || Self::position(raw, applied) != Some(lease.position)
        }) {
            self.0.take();
        }
        // Once a configuration proposal is accepted, keep ordinary planners
        // fenced until its application boundary. They must not sign mutations
        // against the predecessor while that proposal can still commit first.
        self.0.is_some() || self.1.is_some() || raw.raft.pending_conf_index > applied
    }
    pub(super) fn handle(
        &mut self,
        action: Action,
        raw: &mut RawNode<Persistent>,
        store: &Persistent,
    ) {
        let applied = store.applied();
        let active = self.blocked(raw, applied);
        match action {
            Action::Reserve { id, term, reply } => {
                if active {
                    let _ = reply.send(Err("Raft membership fence already held"));
                } else {
                    self.reserve(
                        id,
                        term,
                        Self::leader_term(raw),
                        Self::position(raw, applied),
                        reply,
                    );
                }
            }
            Action::Check { id, reply } => {
                let result = self
                    .0
                    .as_ref()
                    .filter(|l| l.id == id)
                    .map(|_| ())
                    .ok_or("Raft membership fence expired or changed");
                let _ = reply.send(result);
            }
            Action::Submit {
                id,
                submission,
                reply,
            } => {
                let position = Self::position(raw, applied);
                // Preparation, live revalidation and proposal acceptance share
                // this reservation. Unsupported roles/actions remain refused.
                let result = self.consume(
                    id,
                    position,
                    submission,
                    |entry| {
                        let started = Instant::now();
                        let result = store.check_configuration_proposal(entry);
                        eprintln!("{}", serde_json::json!({"component":"membership_proposal_validation",
                            "elapsed_ms":started.elapsed().as_millis(),"accepted":result.is_ok()}));
                        result
                    },
                    |entry| {
                        let change = <raft::eraftpb::ConfChangeV2 as prost::Message>::decode(
                            entry.data.as_slice(),
                        )
                        .map_err(|_| "invalid membership submission encoding")?;
                        raw.propose_conf_change(Vec::new(), change)
                            .map_err(|_| "Raft membership proposal rejected")?;
                        let end = entry.index.checked_add(1)
                            .ok_or("membership submission index exhausted")?;
                        let appended = raw.raft.raft_log.slice(
                            entry.index, end, None,
                            raft::storage::GetEntriesContext::empty(false),
                        ).map_err(|_| "membership proposal outcome uncertain; reconcile original operation ID")?;
                        if appended.as_slice() != std::slice::from_ref(&entry)
                            || raw.raft.raft_log.last_index() != entry.index
                            || raw.raft.pending_conf_index != entry.index
                        {
                            return Err("membership proposal was not appended exactly; reconcile original operation ID");
                        }
                        Ok(())
                    },
                );
                // Losing this receiver cannot undo a proposal already accepted
                // by Raft. The caller must reconcile the original operation ID.
                let _ = reply.send(result);
            }
            Action::Export { id, request, reply } => {
                let result = (|| {
                    let lease = self
                        .0
                        .as_ref()
                        .filter(|lease| lease.id == id)
                        .ok_or("enrollment export requires the leader reservation")?;
                    if lease.expires <= Instant::now()
                        || Self::position(raw, store.applied()) != Some(lease.position)
                    {
                        return Err("enrollment leader reservation changed");
                    }
                    let export = store.export_enrollment(&request)?;
                    if lease.expires <= Instant::now()
                        || Self::position(raw, store.applied()) != Some(lease.position)
                    {
                        return Err("enrollment export expired or leadership changed");
                    }
                    Ok(export)
                })();
                let _ = reply.send(result);
            }
            Action::Release(id) => {
                if self.0.as_ref().is_some_and(|l| l.id == id) {
                    self.0.take();
                }
                if self.1.as_ref().is_some_and(|d| d.id == id) {
                    self.1.take();
                }
            }
            Action::AuthorizeLearner { id, request, reply } => {
                let result = (|| {
                    let lease = self
                        .0
                        .as_ref()
                        .filter(|lease| lease.id == id)
                        .ok_or("learner activation requires leader reservation")?;
                    if lease.expires <= Instant::now()
                        || Self::position(raw, store.applied()) != Some(lease.position)
                    {
                        return Err("learner activation leader reservation changed");
                    }
                    let grant = store.authorize_learner(&request)?;
                    if lease.expires <= Instant::now()
                        || Self::position(raw, store.applied()) != Some(lease.position)
                    {
                        return Err("learner activation leadership changed or reservation expired");
                    }
                    Ok(grant)
                })();
                let _ = reply.send(result);
            }
            Action::AuthorizeService { id, request, reply } => {
                let result = (|| {
                    let lease = self
                        .0
                        .as_ref()
                        .filter(|lease| lease.id == id)
                        .ok_or("service activation requires leader reservation")?;
                    if lease.expires <= Instant::now()
                        || Self::position(raw, store.applied()) != Some(lease.position)
                    {
                        return Err("service activation leader reservation changed");
                    }
                    let exported = store.authorize_service(&request)?;
                    if lease.expires <= Instant::now()
                        || Self::position(raw, store.applied()) != Some(lease.position)
                    {
                        return Err("service activation leadership changed or reservation expired");
                    }
                    Ok(exported)
                })();
                let _ = reply.send(result);
            }
        }
    }
}

struct Reservation<'a> {
    node: &'a Node,
    id: [u8; 16],
}
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        // Expiry is the bounded fallback if the queue is saturated or closed.
        let _ = self
            .node
            .events
            .try_send(Event::MembershipFence(Action::Release(self.id)));
    }
}
impl Node {
    /// Return current encrypted state under a fresh majority-confirmed leader
    /// reservation. This method grants no local Node or customer key access.
    pub fn authorize_service(
        &self,
        request: &super::service_activation::Request,
    ) -> Result<super::service_activation::Export> {
        request.encode()?;
        self.with_membership_reservation(
            |_, id| {
                let (reply, done) = mpsc::sync_channel(1);
                self.events
                    .try_send(Event::MembershipFence(Action::AuthorizeService {
                        id,
                        request: Box::new(request.clone()),
                        reply,
                    }))
                    .map_err(|_| "service activation request unavailable")?;
                done.recv_timeout(MAX_HOLD)
                    .map_err(|_| "service activation authorization unavailable")?
            },
            true,
        )
    }
    /// Fresh authorization evidence only; this does not admit/start a learner.
    pub fn authorize_learner(
        &self,
        request: &super::authority::enrollment::activation::Request,
    ) -> Result<super::authority::enrollment::activation::Grant> {
        request.encode()?;
        self.with_membership_reservation(
            |_, id| {
                let (reply, done) = mpsc::sync_channel(1);
                self.events
                    .try_send(Event::MembershipFence(Action::AuthorizeLearner {
                        id,
                        request: Box::new(request.clone()),
                        reply,
                    }))
                    .map_err(|_| "learner activation request unavailable")?;
                done.recv_timeout(MAX_HOLD)
                    .map_err(|_| "learner activation authorization unavailable")?
            },
            true,
        )
    }
    /// Export encrypted committed snapshot bytes for an already admitted learner.
    /// Provision the returned enrollment digest independently at the target.
    /// This neither admits a learner nor creates its local storage/voting state.
    pub fn export_enrollment(
        &self,
        request: &super::authority::enrollment::Request,
    ) -> Result<super::authority::enrollment::Export> {
        request.encode()?;
        self.with_membership_reservation(
            |_, id| {
                let (reply, done) = mpsc::sync_channel(1);
                self.events
                    .try_send(Event::MembershipFence(Action::Export {
                        id,
                        request: Box::new(request.clone()),
                        reply,
                    }))
                    .map_err(|_| "enrollment export unavailable")?;
                done.recv_timeout(MAX_HOLD)
                    .map_err(|_| "enrollment export unavailable")?
            },
            true,
        )
    }
    pub(crate) fn with_membership_fence<T>(
        &self,
        inspect: impl FnOnce(Position) -> Result<T>,
    ) -> Result<T> {
        self.with_membership_reservation(|position, _| inspect(position), true)
    }
    pub(crate) fn submit_membership(
        &self,
        prepare: impl FnOnce(Position) -> Result<Submission>,
    ) -> Result<Accepted> {
        self.with_membership_reservation(
            |position, id| {
                let submission = prepare(position)?;
                let (reply, done) = mpsc::sync_channel(1);
                self.events
                    .try_send(Event::MembershipFence(Action::Submit {
                        id,
                        submission,
                        reply,
                    }))
                    .map_err(|_| {
                        "membership submission unavailable; reconcile original operation ID"
                    })?;
                done.recv_timeout(MAX_HOLD).map_err(|_| {
                    "membership submission outcome uncertain; reconcile original operation ID"
                })?
            },
            false,
        )
    }
    fn with_membership_reservation<T>(
        &self,
        inspect: impl FnOnce(Position, [u8; 16]) -> Result<T>,
        check_after: bool,
    ) -> Result<T> {
        let status = self.status();
        if self.stop.load(std::sync::atomic::Ordering::Acquire)
            || status.faulted
            || !status.is_leader
        {
            return Err("Raft membership fence requires the current leader");
        }
        // The ordinary barrier proves fresh majority participation before the
        // worker reserves an empty next position in this same leadership term.
        self.barrier(true)?;
        let id = crate::crypto::random::<16>()?;
        let (reply, done) = mpsc::sync_channel(1);
        self.events
            .try_send(Event::MembershipFence(Action::Reserve {
                id,
                term: status.term,
                reply,
            }))
            .map_err(|_| "Raft membership fence unavailable")?;
        // Arm release before waiting: a timed-out or unwinding caller cannot
        // retain its reservation beyond queue processing or MAX_HOLD.
        let reservation = Reservation { node: self, id };
        let position = done
            .recv_timeout(MAX_HOLD)
            .map_err(|_| "Raft membership fence unavailable")??;
        let value = inspect(position, id)?;
        if !check_after {
            return Ok(value);
        }
        let (reply, done) = mpsc::sync_channel(1);
        self.events
            .try_send(Event::MembershipFence(Action::Check { id, reply }))
            .map_err(|_| "Raft membership fence unavailable")?;
        done.recv_timeout(MAX_HOLD)
            .map_err(|_| "Raft membership fence unavailable")??;
        drop(reservation);
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    #[test]
    fn reservation_waits_for_accepted_work_without_admitting_another_owner() {
        let mut owner = Owner::default();
        let (reply, done) = mpsc::sync_channel(1);
        owner.reserve([1; 16], 7, Some(7), None, reply);
        assert!(owner.1.is_some());
        assert!(owner.0.is_none());
        assert!(matches!(done.try_recv(), Err(mpsc::TryRecvError::Empty)));
        let (other, refused) = mpsc::sync_channel(1);
        owner.reserve([2; 16], 7, Some(7), None, other);
        assert!(refused.recv().unwrap().is_err());
        owner.poll(Some(7), None);
        assert!(owner.1.is_some());
        let position = Position {
            term: 7,
            next_index: 42,
        };
        owner.poll(Some(7), Some(position));
        assert_eq!(done.recv().unwrap().unwrap(), position);
        assert!(owner.1.is_none());
        assert_eq!(owner.0.as_ref().unwrap().id, [1; 16]);
        assert_eq!(owner.0.as_ref().unwrap().position, position);
    }

    #[test]
    fn draining_reservation_refuses_expiry_changed_leader_and_disconnected_caller() {
        for changed_leader in [None, Some(8)] {
            let mut owner = Owner::default();
            let (reply, done) = mpsc::sync_channel(1);
            owner.reserve([1; 16], 7, Some(7), None, reply);
            owner.poll(
                changed_leader,
                Some(Position {
                    term: 8,
                    next_index: 42,
                }),
            );
            assert!(done.recv().unwrap().is_err());
            assert!(owner.0.is_none() && owner.1.is_none());
        }
        let mut owner = Owner::default();
        let (reply, done) = mpsc::sync_channel(1);
        owner.reserve([1; 16], 7, Some(7), None, reply);
        owner.1.as_mut().unwrap().expires = Instant::now() - Duration::from_secs(1);
        owner.poll(
            Some(7),
            Some(Position {
                term: 7,
                next_index: 42,
            }),
        );
        assert!(done.recv().unwrap().is_err());
        assert!(owner.0.is_none() && owner.1.is_none());
        let (reply, done) = mpsc::sync_channel(1);
        owner.reserve([1; 16], 7, Some(7), None, reply);
        drop(done);
        owner.poll(
            Some(7),
            Some(Position {
                term: 7,
                next_index: 42,
            }),
        );
        assert!(owner.0.is_none() && owner.1.is_none());
    }

    #[test]
    fn membership_submission_consumes_only_its_live_exact_reservation() {
        let entry = crate::cluster::authority::application::tests::staged_learner_entry();
        let position = Position {
            term: entry.term,
            next_index: entry.index,
        };
        let owner = || {
            Owner(
                Some(Lease {
                    id: [1; 16],
                    position,
                    expires: Instant::now() + MAX_HOLD,
                }),
                None,
            )
        };
        let submission = || Submission {
            entry: entry.clone(),
            revalidate: Box::new(|| Ok(())),
        };
        let refuse = |_| -> Result<()> { panic!("refused submission reached proposal") };
        let mut fence = owner();
        assert!(fence
            .consume([2; 16], Some(position), submission(), |_| Ok(()), refuse)
            .is_err());
        assert!(fence.0.is_some());
        for current in [
            None,
            Some(Position {
                term: position.term + 1,
                ..position
            }),
            Some(Position {
                next_index: position.next_index + 1,
                ..position
            }),
        ] {
            let mut fence = owner();
            assert!(fence
                .consume([1; 16], current, submission(), |_| Ok(()), refuse)
                .is_err());
            assert!(fence.0.is_none());
        }
        let mut fence = owner();
        fence.0.as_mut().unwrap().expires = Instant::now();
        assert!(fence
            .consume([1; 16], Some(position), submission(), |_| Ok(()), refuse)
            .is_err());
        let mut fence = owner();
        let mut wrong = submission();
        wrong.entry.index += 1;
        assert!(fence
            .consume([1; 16], Some(position), wrong, |_| Ok(()), refuse)
            .is_err());
        let mut fence = owner();
        assert!(fence
            .consume(
                [1; 16],
                Some(position),
                submission(),
                |_| Err("runtime refusal"),
                refuse
            )
            .is_err());
        assert!(fence.0.is_none());
        let mut fence = owner();
        let allowed = Arc::new(AtomicBool::new(true));
        let check = allowed.clone();
        let guarded = Submission {
            entry: entry.clone(),
            revalidate: Box::new(move || {
                if check.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err("authorization changed")
                }
            }),
        };
        assert!(fence
            .consume(
                [1; 16],
                Some(position),
                guarded,
                |_| {
                    allowed.store(false, Ordering::Release);
                    Ok(())
                },
                refuse
            )
            .is_err());
        let mut fence = owner();
        let mut proposed = false;
        let accepted = fence
            .consume(
                [1; 16],
                Some(position),
                submission(),
                |_| Ok(()),
                |actual| {
                    assert_eq!(actual, entry);
                    proposed = true;
                    Ok(())
                },
            )
            .unwrap();
        assert!(proposed);
        assert_eq!(
            accepted,
            Accepted {
                term: position.term,
                index: position.next_index
            }
        );
        assert!(fence
            .consume([1; 16], Some(position), submission(), |_| Ok(()), refuse)
            .is_err());
    }
}
