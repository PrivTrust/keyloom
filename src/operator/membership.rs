//! Node-local human approvals, supported live submission and protected outcome
//! reconciliation. Proposal acceptance is never reported as commitment.
use super::*;
use crate::{
    cluster::authority::{
        approvals::{Collection, Context, Intent, PendingProgress},
        successor::Candidate,
    },
    identity::{Authorization, Role},
};

#[derive(Clone)]
pub(super) struct Session {
    candidate: Candidate,
    collection: Collection,
    identity_binding: String,
    term: u64,
    started: Instant,
    invalidated: bool,
    submission_attempted: bool,
}
pub(super) fn invalidate(operator: &Operator) {
    if let Ok(mut slot) = operator.membership_session.lock() {
        if let Some(value) = slot.as_mut() {
            value.invalidated = true;
        }
    }
}
pub(super) fn observe_invalidation(app: &App, operator: &Operator) {
    let snapshot = operator
        .membership_session
        .lock()
        .ok()
        .and_then(|s| s.clone());
    if let Some(old) = snapshot.filter(|s| !s.locally_valid(app)) {
        if let Ok(mut slot) = operator.membership_session.lock() {
            if let Some(value) = slot.as_mut().filter(|s| {
                s.collection.intent().operation_id() == old.collection.intent().operation_id()
            }) {
                value.invalidated = true;
            }
        }
    }
}
#[cfg(test)]
pub(super) fn expire_for_test(operator: &Operator) {
    operator
        .membership_session
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .started = Instant::now() - Duration::from_secs(601);
}
fn session(operator: &Operator) -> Result<std::sync::MutexGuard<'_, Option<Session>>, StatusCode> {
    operator
        .membership_session
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}
impl Session {
    fn locally_valid(&self, app: &App) -> bool {
        let context = self.collection.intent().context();
        !self.invalidated
            && !self.submission_attempted
            && app.store.is_available()
            && app.store.epoch() == context.seal_epoch
            && app.store.hierarchy_generation() == context.hierarchy_generation
            && self.started.elapsed() < Duration::from_secs(600)
            && app.identities.maintenance_binding().as_ref().ok() == Some(&self.identity_binding)
            && app.store.cluster().is_some_and(|n| {
                let s = n.status();
                !s.faulted && s.is_leader && s.term == self.term
            })
            && self.collection.revalidate(&app.identities, context).is_ok()
    }
    fn current(&self, app: &App) -> Result<Context, StatusCode> {
        if !self.locally_valid(app) {
            return Err(StatusCode::CONFLICT);
        }
        let (current, term) = app
            .store
            .membership_approval_context(&self.candidate, &app.identities)
            .map_err(|reason| {
                eprintln!(
                    "{}",
                    json!({"component":"membership","stage":"approval_context",
                    "state":"refused","reason":reason})
                );
                StatusCode::SERVICE_UNAVAILABLE
            })?;
        if term != self.term {
            return Err(StatusCode::CONFLICT);
        }
        self.collection
            .revalidate(&app.identities, &current)
            .map_err(|_| StatusCode::CONFLICT)?;
        Ok(current)
    }
    fn progress(&self, app: &App) -> Result<PendingProgress, StatusCode> {
        let intent = self.collection.intent();
        let operators = self.collection.operators();
        let commit_available = self.candidate.plan().input().action.available_online()
            && self.locally_valid(app)
            && operators.len() >= intent.context().minimum_distinct_approvers as usize;
        let result = PendingProgress {
            operation_id: intent.operation_id().into(),
            intent: intent.clone(),
            intent_sha384: intent
                .digest()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            approval_count: operators.len(),
            required_approvals: intent.context().minimum_distinct_approvers,
            approval_quorum_met: operators.len()
                >= intent.context().minimum_distinct_approvers as usize,
            operators,
            locally_valid: self.locally_valid(app),
            leadership_term: self.term,
            expires_in_seconds: 600_u64.saturating_sub(self.started.elapsed().as_secs()),
            snapshot: "node_local_pending".into(),
            authorization_freshness: "not_revalidated_against_consensus".into(),
            commit_available,
        };
        result
            .validate()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(result)
    }
    fn audit(&self, app: &App, actor: &Authorization, state: &str) -> Result<(), StatusCode> {
        app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,
            "operation":"cluster_membership_pending","state":state,"request_id":self.collection.intent().operation_id(),
            "intent_sha384":self.collection.intent().digest().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?,
            "identity":self.candidate.digest().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?}))
            .map_err(|reason| {
                eprintln!("{}", json!({"component":"membership","stage":"audit",
                    "state":"refused","reason":reason}));
                StatusCode::SERVICE_UNAVAILABLE
            })
    }
}
fn state(app: &App, operator: &Operator) -> Result<serde_json::Value, StatusCode> {
    let local = session(operator)?.clone();
    let value = local.as_ref().map(|s| s.progress(app)).transpose()?;
    let actions = app
        .store
        .cluster()
        .map(|node| node.online_membership_actions())
        .unwrap_or_default();
    Ok(
        json!({"api_version":"v1","pending":value,"online_changes_available":!actions.is_empty(),"online_actions":actions}),
    )
}
pub(super) async fn execute(
    control: Control,
    actor: Authorization,
    f: impl FnOnce(&App, &Operator, &Authorization) -> Result<serde_json::Value, StatusCode>
        + Send
        + 'static,
) -> Response {
    let Ok(permit) = control
        .operator
        .membership_capacity
        .clone()
        .try_acquire_owned()
    else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = control
            .app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let _guard = control.app.store.panic_guard();
        if !control
            .app
            .identities
            .revalidate_human_role(&actor, Role::MembershipAdmin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if !control.app.store.is_available()
            || !control.app.store.cluster().is_some_and(|n| {
                let s = n.status();
                s.is_leader && !s.faulted
            })
        {
            return Err(StatusCode::CONFLICT);
        }
        observe_invalidation(&control.app, &control.operator);
        f(&control.app, &control.operator, &actor)
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => failure(
            status,
            if status == StatusCode::CONFLICT {
                "invalid_lifecycle_state"
            } else {
                "unavailable"
            },
        ),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    candidate: Candidate,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    operation_id: String,
    intent_sha384: String,
}
impl Selection {
    fn validate(&self) -> Result<(), StatusCode> {
        if [&self.operation_id, &self.intent_sha384]
            .iter()
            .any(|digest| {
                digest.len() != 96
                    || !digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(())
    }
    fn matches(&self, value: &Session) -> bool {
        value.collection.intent().operation_id() == self.operation_id
            && value.collection.intent().digest().as_deref() == Ok(self.intent_sha384.as_str())
    }
}
pub(super) async fn status(State(control): State<Control>) -> Response {
    observe_invalidation(&control.app, &control.operator);
    match state(&control.app, &control.operator) {
        Ok(value) => Json(value).into_response(),
        Err(status) => failure(status, "unavailable"),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReadinessRequest {
    node_id: u64,
}
pub(super) async fn readiness(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<ReadinessRequest>,
) -> Response {
    execute(control, actor, move |app, _, actor| {
        let node = app.store.cluster().ok_or(StatusCode::CONFLICT)?;
        let operation = crate::identity::fingerprint(
            &crypto::random::<32>().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        );
        let intent = crate::identity::fingerprint(
            &serde_json::to_vec(&("learner-readiness-diagnostic", request.node_id))
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        );
        let evidence = node
            .learner_readiness(request.node_id, &operation, &intent)
            .map_err(|reason| {
                eprintln!(
                    "{}",
                    json!({"component":"learner_readiness","state":"refused","reason":reason})
                );
                StatusCode::CONFLICT
            })?;
        if !app
            .identities
            .revalidate_human_role(actor, Role::MembershipAdmin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        app.store
            .audit(
                &json!({"timestamp":now(),"plane":"operator","caller":actor.id,
            "operation":"learner_readiness_observed","target_node":request.node_id,
            "evidence_sha384":evidence.digest().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?}),
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !app
            .identities
            .revalidate_human_role(actor, Role::MembershipAdmin)
            || now() >= evidence.expires_at()
        {
            return Err(StatusCode::CONFLICT);
        }
        Ok(
            json!({"api_version":"v1","state":"learner_ready","target_node":request.node_id,
            "promotion_authorized":false,"observation":evidence}),
        )
    })
    .await
}
pub(super) async fn start(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<Start>,
) -> Response {
    execute(control, actor, move |app, operator, actor| {
        request
            .candidate
            .encode()
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let (context, term) = app
            .store
            .membership_approval_context(&request.candidate, &app.identities)
            .map_err(|_| StatusCode::CONFLICT)?;
        let intent = Intent::prepare(context.clone(), request.candidate.plan().clone())
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let collection =
            Collection::new(intent, &app.identities, &context).map_err(|_| StatusCode::CONFLICT)?;
        let candidate = Session {
            candidate: request.candidate,
            collection,
            identity_binding: app
                .identities
                .maintenance_binding()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            term,
            started: Instant::now(),
            invalidated: false,
            submission_attempted: false,
        };
        let old = session(operator)?.clone();
        if let Some(old) = old {
            if old.submission_attempted || old.locally_valid(app) {
                return Err(StatusCode::CONFLICT);
            }
            old.audit(app, actor, "invalidated")?;
            session(operator)?.take();
        }
        candidate.audit(app, actor, "started")?;
        candidate.current(app)?;
        if !app
            .identities
            .revalidate_human_role(actor, Role::MembershipAdmin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        *session(operator)? = Some(candidate);
        state(app, operator)
    })
    .await
}
pub(super) async fn approve(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<Selection>,
) -> Response {
    execute(control, actor, move |app, operator, actor| {
        let mut value = session(operator)?
            .as_ref()
            .filter(|s| request.matches(s))
            .cloned()
            .ok_or(StatusCode::CONFLICT)?;
        let context = value.current(app)?;
        let mut next = value.collection.clone();
        next.approve(&app.identities, &context, &request.intent_sha384, actor)
            .map_err(|_| StatusCode::CONFLICT)?;
        value.audit(app, actor, "approved")?;
        value.current(app)?;
        next.revalidate(&app.identities, &context)
            .map_err(|_| StatusCode::CONFLICT)?;
        value.collection = next;
        *session(operator)? = Some(value);
        state(app, operator)
    })
    .await
}
pub(super) async fn cancel(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<Selection>,
) -> Response {
    execute(control, actor, move |app, operator, actor| {
        let value = session(operator)?
            .as_ref()
            .filter(|s| request.matches(s))
            .cloned()
            .ok_or(StatusCode::CONFLICT)?;
        value.audit(
            app,
            actor,
            if value.submission_attempted {
                "tracking_closed"
            } else {
                "cancelled"
            },
        )?;
        session(operator)?.take();
        state(app, operator)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Commit {
    operation_id: String,
    intent_sha384: String,
    possession: Option<crate::integrity::Proof>,
}
pub(super) async fn commit(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<Commit>,
) -> Response {
    let mut response = execute(control, actor, move |app, operator, actor| {
        let selection = Selection {
            operation_id: request.operation_id,
            intent_sha384: request.intent_sha384,
        };
        selection.validate()?;
        let mut value = session(operator)?
            .as_ref()
            .filter(|s| selection.matches(s))
            .cloned()
            .ok_or(StatusCode::CONFLICT)?;
        if !value.candidate.plan().input().action.available_online() {
            return Err(StatusCode::CONFLICT);
        }
        let context = value.current(app)?;
        let needs_possession = matches!(
            value.candidate.plan().input().action,
            crate::cluster::membership::planning::Action::AdmitLearner { .. }
        );
        if request.possession.is_some() != needs_possession {
            return Err(StatusCode::BAD_REQUEST);
        }
        value
            .collection
            .assertions(&app.identities, &context)
            .map_err(|_| StatusCode::CONFLICT)?;
        value.audit(app, actor, "submission_attempted")?;
        value.current(app)?;
        value.submission_attempted = true;
        *session(operator)? = Some(value.clone());
        let accepted = app.store.submit_membership(
            &app.identities,
            &crate::store::membership::Request {
                candidate: value.candidate,
                collection: value.collection,
                leadership_term: value.term,
                possession: request.possession,
            },
        );
        if let Err(reason) = &accepted {
            eprintln!(
                "{}",
                json!({"component":"membership_submission","state":"outcome_unknown",
                "operation_id":selection.operation_id,"reason":reason})
            );
        }
        Ok(
            json!({"api_version":"v1","operation_id":selection.operation_id,
            "intent_sha384":selection.intent_sha384,"commit_confirmed":false,
            "state":if accepted.is_ok() { "proposal_accepted" } else { "outcome_unknown" },
            "membership_submission":accepted.ok(),"absence_proves_rollback":false}),
        )
    })
    .await;
    if response.status() == StatusCode::OK {
        *response.status_mut() = StatusCode::ACCEPTED;
    }
    response
}

pub(super) async fn outcome(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<Selection>,
) -> Response {
    let Ok(permit) = control
        .operator
        .membership_capacity
        .clone()
        .try_acquire_owned()
    else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = control
            .app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        request.validate()?;
        if !control
            .app
            .identities
            .revalidate_human_role(&actor, Role::MembershipAdmin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let node = control.app.store.cluster().ok_or(StatusCode::CONFLICT)?;
        // The authentication middleware has already synchronized a fresh
        // majority barrier. The immutable receipt is then verified by its owner.
        let receipt = node
            .local_membership_outcome(&request.operation_id)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if receipt
            .as_ref()
            .is_some_and(|r| r.intent_sha384() != request.intent_sha384)
        {
            return Err(StatusCode::CONFLICT);
        }
        if !control
            .app
            .identities
            .revalidate_human_role(&actor, Role::MembershipAdmin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if receipt.is_some() {
            let mut pending = session(&control.operator)?;
            if pending
                .as_ref()
                .is_some_and(|s| request.matches(s) && s.submission_attempted)
            {
                pending.take();
            }
        }
        Ok(
            json!({"api_version":"v1","operation_id":request.operation_id,
            "intent_sha384":request.intent_sha384,"snapshot":"majority_synchronized_local",
            "state":if receipt.is_some() { "committed" } else { "not_observed" },
            "membership_receipt":receipt,"absence_proves_rollback":false}),
        )
    })
    .await;
    match task {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => failure(status, "unavailable"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
