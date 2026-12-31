//! Quorum-authorized, explicitly committed local key-maintenance sessions.
use super::*;
use crate::key_lifecycle::{Operation, Progress};

pub(super) struct Session {
    id: String,
    operation: Operation,
    intent: crate::key_lifecycle::Intent,
    intent_sha384: String,
    prepared: Option<crate::store::PreparedMaintenance>,
    current: Vec<Share>,
    current_approvals: Vec<crate::identity::Authorization>,
    replacement: Vec<Share>,
    replacement_approvals: Vec<crate::identity::Authorization>,
    epoch: u64,
    started: Instant,
    committing: bool,
}
fn approval_policy(app: &App, operator: &Operator) -> Result<String, &'static str> {
    let encoded = serde_json::to_vec(&(
        "keyloom:maintenance-approval-policy:v1",
        &operator.policy,
        operator.unseal_generation.load(Ordering::Acquire),
        app.identities.maintenance_binding()?,
    ))
    .map_err(|_| "maintenance approval policy unavailable")?;
    Ok(crate::identity::fingerprint(&encoded))
}
fn session(operator: &Operator) -> std::sync::MutexGuard<'_, Option<Session>> {
    match operator.maintenance.lock() {
        Ok(g) => g,
        Err(p) => {
            let mut g = p.into_inner();
            g.take();
            g
        }
    }
}
pub(super) fn clear(operator: &Operator) {
    session(operator).take();
}
pub(super) fn expire(app: &App, operator: &Operator) {
    let policy = approval_policy(app, operator);
    let mut value = session(operator);
    if value.as_ref().is_some_and(|s| {
        policy.as_deref().ok() != Some(s.intent.approval_policy_sha384.as_str())
            || s.prepared.as_ref().is_some_and(|p| !p.live(&app.store))
            || s.current_approvals
                .iter()
                .chain(&s.replacement_approvals)
                .any(|a| !app.identities.revalidate(a))
            || s.epoch != app.store.epoch()
            || !app.store.is_available()
            || (!s.committing && s.started.elapsed() >= operator.policy.timeout())
    }) {
        value.take();
    }
}
pub(super) fn progress(app: &App, operator: &Operator) -> Option<Progress> {
    expire(app, operator);
    session(operator).as_ref().map(|s| Progress {
        session_id: s.id.clone(),
        operation: s.operation,
        intent: s.intent.clone(),
        intent_sha384: s.intent_sha384.clone(),
        current_progress: s.current.len(),
        current_operators: s.current_approvals.iter().map(|a| a.id.clone()).collect(),
        replacement_operators: s
            .replacement_approvals
            .iter()
            .map(|a| a.id.clone())
            .collect(),
        replacement_progress: s.replacement.len(),
        threshold: operator.policy.threshold(),
        ready: ready(s, operator),
        committing: s.committing,
        expires_in_seconds: operator
            .policy
            .timeout()
            .saturating_sub(s.started.elapsed())
            .as_secs(),
    })
}
fn ready(s: &Session, operator: &Operator) -> bool {
    s.current.len() == operator.policy.threshold() as usize
        && (s.operation == Operation::RotateStorage
            || s.replacement.len() == operator.policy.threshold() as usize)
}
fn valid_id(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn valid_intent(value: &str) -> bool {
    value.len() == 96
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn check<'a>(
    s: &'a mut Option<Session>,
    id: &str,
    intent_sha384: &str,
    epoch: u64,
) -> Result<&'a mut Session, StatusCode> {
    s.as_mut()
        .filter(|s| {
            s.id == id && s.intent_sha384 == intent_sha384 && s.epoch == epoch && !s.committing
        })
        .ok_or(StatusCode::CONFLICT)
}
async fn execute(
    control: Control,
    epoch: u64,
    actor: crate::identity::Authorization,
    f: impl FnOnce(&App, &Operator) -> Result<serde_json::Value, StatusCode> + Send + 'static,
) -> Response {
    let Ok(permit) = control.operator.capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = control
            .app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let _guard = control.app.store.panic_guard();
        if !control.app.identities.revalidate(&actor) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if !control.app.store.is_available() || control.app.store.epoch() != epoch {
            return Err(StatusCode::CONFLICT);
        }
        expire(&control.app, &control.operator);
        f(&control.app, &control.operator)
    });
    match task.await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => failure(
            status,
            match status {
                StatusCode::BAD_REQUEST => "invalid_request",
                StatusCode::UNAUTHORIZED => "unauthorized",
                StatusCode::FORBIDDEN => "forbidden",
                StatusCode::SERVICE_UNAVAILABLE => "unavailable",
                _ => "invalid_lifecycle_state",
            },
        ),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    operation: Operation,
    #[serde(default)]
    distribution: crate::key_lifecycle::Distribution,
    #[serde(default)]
    target_nodes: Vec<u64>,
}
pub(super) async fn start(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    axum::Extension(ControlEpoch(epoch, _)): axum::Extension<ControlEpoch>,
    Json(request): Json<Start>,
) -> Response {
    execute(control,epoch,actor.clone(),move |app,operator| {
        if !actor.has(if request.operation==Operation::Rekey {crate::identity::Role::Rekey}else{crate::identity::Role::RotateStorage}) {return Err(StatusCode::FORBIDDEN);}
        if session(operator).is_some() {return Err(StatusCode::CONFLICT);}
        let selection=crate::key_lifecycle::DistributionSelection {distribution:request.distribution,target_nodes:request.target_nodes};
        app.store.validate_distribution(request.operation,&selection).map_err(|_|StatusCode::BAD_REQUEST)?;
        let id=crypto::random::<16>().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?.iter().map(|b|format!("{b:02x}")).collect::<String>();
        let prepared=app.store.prepare_selected_maintenance(request.operation,&id,approval_policy(app,operator).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?,operator.policy.timeout(),selection).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"key_maintenance","state":"started","session_id":id,"kind":request.operation,"intent_sha384":prepared.intent_sha384})).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        if app.store.epoch()!=epoch || !prepared.live(&app.store) || approval_policy(app,operator).ok().as_deref()!=Some(prepared.intent.approval_policy_sha384.as_str()) {return Err(StatusCode::CONFLICT);}
        *session(operator)=Some(Session {id,operation:request.operation,intent:prepared.intent.clone(),intent_sha384:prepared.intent_sha384.clone(),prepared:Some(prepared),current:Vec::new(),replacement:Vec::new(),current_approvals:Vec::new(),replacement_approvals:Vec::new(),epoch,started:Instant::now(),committing:false});
        Ok(state(app,operator))
    }).await
}
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum ShareKind {
    Current,
    Replacement,
}
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Submission {
    session_id: String,
    intent_sha384: String,
    #[zeroize(skip)]
    kind: ShareKind,
    share: String,
}
pub(super) async fn share(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    axum::Extension(ControlEpoch(epoch, _)): axum::Extension<ControlEpoch>,
    Json(mut request): Json<Submission>,
) -> Response {
    if !valid_id(&request.session_id) || !valid_intent(&request.intent_sha384) {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let parsed = match Share::parse(&request.share) {
        Ok(value)
            if value.threshold() == control.operator.policy.threshold()
                && value.count() == control.operator.policy.shares() =>
        {
            value
        }
        _ => return failure(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    if control.app.identities.enabled() && actor.share_index != Some(parsed.identifier()) {
        return failure(StatusCode::FORBIDDEN, "forbidden");
    }
    request.share.zeroize();
    execute(control,epoch,actor.clone(),move |app,operator| {
        // Reject duplicates/mixed sets without clearing a valid in-flight quorum.
        {
            let mut guard=session(operator);
            let s=check(&mut guard,&request.session_id,&request.intent_sha384,epoch)?;
            if !actor.has(if s.operation==Operation::Rekey {crate::identity::Role::Rekey}else{crate::identity::Role::RotateStorage}) {return Err(StatusCode::FORBIDDEN);}
            let approvals=if request.kind==ShareKind::Current {&s.current_approvals}else{&s.replacement_approvals};
            if app.identities.enabled() && approvals.iter().any(|a|a.canonical==actor.canonical) {return Err(StatusCode::FORBIDDEN);}
            if request.kind==ShareKind::Replacement && s.operation!=Operation::Rekey {return Err(StatusCode::BAD_REQUEST);}
            let shares=if request.kind==ShareKind::Current {&s.current} else {&s.replacement};
            if shares.len()>=operator.policy.threshold() as usize || shares.first().is_some_and(|first|!first.same_set(&parsed)) || shares.iter().any(|s|s.identifier()==parsed.identifier()) {return Err(StatusCode::BAD_REQUEST);}
        }
        if app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"key_maintenance","state":"share_submitted","session_id":request.session_id,"intent_sha384":request.intent_sha384})).is_err() {clear(operator);return Err(StatusCode::SERVICE_UNAVAILABLE);}
        if app.store.epoch()!=epoch || !app.store.is_available() {clear(operator);return Err(StatusCode::CONFLICT);}
        expire(app,operator);
        let key={
            let mut guard=session(operator);
            let s=check(&mut guard,&request.session_id,&request.intent_sha384,epoch)?;
            let shares=if request.kind==ShareKind::Current {&mut s.current} else {&mut s.replacement};
            shares.push(parsed);
            if request.kind==ShareKind::Current {s.current_approvals.push(actor.clone());}else{s.replacement_approvals.push(actor.clone());}
            if shares.len()==operator.policy.threshold() as usize {Some(shamir::combine(shares))} else {None}
        };
        if let Some(key)=key {
            let verified=key.and_then(|key| {
                if request.kind==ShareKind::Current {app.store.verify_current_unseal(&key)?;}
                Ok(())
            });
            if verified.is_err() {clear(operator);return Err(StatusCode::FORBIDDEN);}
        }
        Ok(state(app,operator))
    }).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    session_id: String,
    intent_sha384: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Lookup {
    intent: crate::key_lifecycle::Intent,
    intent_sha384: String,
}
fn observe_targets(
    app: &App,
    intent: &crate::key_lifecycle::Intent,
    action: crate::key_lifecycle::PreparationAction,
    actor: &crate::identity::Authorization,
) -> Vec<crate::key_lifecycle::TargetObservation> {
    if intent.distribution != crate::key_lifecycle::Distribution::Availability {
        return Vec::new();
    }
    app.store
        .cluster()
        .and_then(|node| {
            node.observe_storage_targets(intent, action, &|| app.identities.revalidate(actor))
                .ok()
        })
        .unwrap_or_else(|| {
            intent
                .target_nodes
                .iter()
                .map(|id| crate::key_lifecycle::TargetObservation {
                    target_node: *id,
                    observation: None,
                })
                .collect()
        })
}

/// Historical read access is independent of live unseal and human-share sessions.
pub(super) async fn outcome(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    Json(request): Json<Lookup>,
) -> Response {
    if !actor.has(crate::identity::Role::Status) {
        return failure(StatusCode::FORBIDDEN, "forbidden");
    }
    if !valid_intent(&request.intent_sha384)
        || request.intent.digest().ok().as_deref() != Some(request.intent_sha384.as_str())
        || request.intent.scope != control.app.store.integrity_scope()
        || request.intent.cipher != control.app.store.storage_cipher()
    {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Ok(permit) = control
        .operator
        .outcome_capacity
        .clone()
        .try_acquire_owned()
    else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if !control.app.identities.revalidate(&actor) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let receipt = control
            .app
            .store
            .maintenance_receipt(&request.intent)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let targets = observe_targets(
            &control.app,
            &request.intent,
            crate::key_lifecycle::PreparationAction::Status,
            &actor,
        );
        if !control.app.identities.revalidate(&actor) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(
            json!({"api_version":"v1","session_id":request.intent.session_id,
            "intent_sha384":request.intent_sha384,"outcome":if receipt.is_some(){"committed"}else{"unknown"},
            "receipt":receipt,"targets":targets}),
        )
    });
    match task.await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => failure(
            status,
            if status == StatusCode::UNAUTHORIZED {
                "unauthorized"
            } else {
                "unavailable"
            },
        ),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
pub(super) async fn cancel(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    axum::Extension(ControlEpoch(epoch, _)): axum::Extension<ControlEpoch>,
    Json(request): Json<Target>,
) -> Response {
    if !valid_id(&request.session_id) || !valid_intent(&request.intent_sha384) {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    execute(control,epoch,actor.clone(),move |app,operator| {
        let mut guard=session(operator);
        let selected=check(&mut guard,&request.session_id,&request.intent_sha384,epoch)?;
        if !actor.has(if selected.operation==Operation::Rekey {crate::identity::Role::Rekey}else{crate::identity::Role::RotateStorage}) {return Err(StatusCode::FORBIDDEN);}
        let intent=selected.intent.clone();
        let contacted=selected.prepared.as_ref().is_some_and(|p|p.distribution_attempted());
        drop(guard);
        let targets=if contacted {observe_targets(app,&intent,crate::key_lifecycle::PreparationAction::Cancel,&actor)}
            else {intent.target_nodes.iter().map(|id|crate::key_lifecycle::TargetObservation {target_node:*id,observation:None}).collect()};
        let cancellation=crate::key_lifecycle::CancellationStatus {
            intent_sha384:request.intent_sha384.clone(),local_session_closed:true,targets,
        };
        let audit=app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,
            "operation":"key_maintenance","state":"cancelled","kind":"local-session-ended",
            "session_id":request.session_id,"intent_sha384":request.intent_sha384,"targets":cancellation.targets}));
        clear(operator);
        audit.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        if !app.identities.revalidate(&actor) {return Err(StatusCode::UNAUTHORIZED);}
        let mut result=state(app,operator);
        result["cancellation"]=serde_json::to_value(cancellation).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(result)
    }).await
}
pub(super) async fn commit(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    axum::Extension(ControlEpoch(epoch, _)): axum::Extension<ControlEpoch>,
    Json(request): Json<Target>,
) -> Response {
    if !valid_id(&request.session_id) || !valid_intent(&request.intent_sha384) {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    execute(control,epoch,actor.clone(),move |app,operator| {
        let (operation,current,replacement,mut prepared,approvals)={
            let mut guard=session(operator);
            let s=check(&mut guard,&request.session_id,&request.intent_sha384,epoch)?;
            if !actor.has(if s.operation==Operation::Rekey {crate::identity::Role::Rekey}else{crate::identity::Role::RotateStorage}) {return Err(StatusCode::FORBIDDEN);}
            if !ready(s,operator) {return Err(StatusCode::CONFLICT);}
            let prepared=s.prepared.take().ok_or(StatusCode::CONFLICT)?;
            if prepared.intent_sha384!=s.intent_sha384 { return Err(StatusCode::CONFLICT); }
            let approvals=s.current_approvals.iter().chain(&s.replacement_approvals).cloned().collect::<Vec<_>>();
            s.committing=true;
            (s.operation,std::mem::take(&mut s.current),std::mem::take(&mut s.replacement),prepared,approvals)
        };
        let result=(|| {
            let current=shamir::combine(&current).map_err(|_|StatusCode::FORBIDDEN)?;
            let replacement=if operation==Operation::Rekey {Some(shamir::combine(&replacement).map_err(|_|StatusCode::FORBIDDEN)?)} else {None};
            if replacement.as_ref().is_some_and(|next|bool::from(current.as_slice().ct_eq(next.as_slice()))) { return Err(StatusCode::BAD_REQUEST); }
            app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"key_maintenance","state":"commit_started","session_id":request.session_id,"intent_sha384":request.intent_sha384})).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
            if app.store.epoch()!=epoch || !app.store.is_available() {return Err(StatusCode::CONFLICT);}
            let policy=prepared.intent.approval_policy_sha384.clone();
            if prepared.intent.distribution==crate::key_lifecycle::Distribution::Availability {
                app.store.prepare_required_targets(&mut prepared,&current,&actor.id,|| {
                    app.identities.revalidate(&actor) && approvals.iter().all(|a|app.identities.revalidate(a)) && approval_policy(app,operator).ok().as_deref()==Some(policy.as_str())
                }).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
            }
            app.store.commit_maintenance(&mut prepared,&current,replacement.as_deref(),&actor.id,|| {
                app.identities.revalidate(&actor) && approvals.iter().all(|a|app.identities.revalidate(a)) && approval_policy(app,operator).ok().as_deref()==Some(policy.as_str())
            }).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)
        })();
        drop(current);
        drop(replacement);
        prepared.discard_proposal_keys();
        #[cfg(test)]
        if result.is_ok() {
            let pause=operator.maintenance_reply_pause.lock().unwrap().take();
            if let Some((started,release))=pause {
                started.send(()).expect("maintenance reply observer closed");
                release.recv_timeout(Duration::from_secs(30)).expect("maintenance reply pause expired");
            }
        }
        if result.is_err() && prepared.distribution_attempted() {
            let targets=observe_targets(app,&prepared.intent,crate::key_lifecycle::PreparationAction::Cancel,&actor);
            // An error may follow an authoritative commit. Target control gives
            // its retained receipt precedence and never treats a timeout as rollback.
            let _audit=app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,
                "operation":"key_maintenance","state":"commit_response_uncertain","session_id":request.session_id,
                "intent_sha384":request.intent_sha384,"targets":targets}));
        }
        clear(operator);
        let receipt=result?;
        let excluded_nodes=if receipt.operation==Operation::RotateStorage {
            receipt.intent.members.iter().copied().filter(|id|*id!=receipt.intent.initiating_node
                && !receipt.intent.target_nodes.contains(id)).collect()
        } else {Vec::new()};
        let completion=crate::key_lifecycle::MaintenanceCompletion {receipt,excluded_nodes};
        let mut result=state(app,operator);
        result["maintenance_result"]=serde_json::to_value(completion).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(result)
    }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;
    fn fixture() -> (tempfile::TempDir, Arc<App>, Arc<Operator>) {
        let dir = tempfile::tempdir().unwrap();
        let registry: crate::profile::Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        let app = Arc::new(App {
            store: crate::store::Store::open(
                &dir.path().join("store"),
                zeroize::Zeroizing::new([7; 32]),
                &registry,
                crate::test_support::identity(&dir.path().join("store")),
            )
            .unwrap(),
            registry,
            principals: vec![],
            http_capacity: Arc::new(tokio::sync::Semaphore::new(2)),
            capacity: Arc::new(tokio::sync::Semaphore::new(2)),
            operation_lock: Default::default(),
            identities: Default::default(),
        });
        let operator = Arc::new(
            Operator::with_policy(
                b"maintenance-background-token-0000000001",
                ManualUnseal::Shamir {
                    threshold: 3,
                    shares: 5,
                    session_timeout_seconds: 1,
                },
            )
            .unwrap(),
        );
        (dir, app, operator)
    }
    async fn lookup(
        app: &Arc<App>,
        operator: &Arc<Operator>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = super::super::router(app.clone(), operator.clone())
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/system/key-maintenance/outcome")
                    .header(
                        "authorization",
                        "Bearer maintenance-background-token-0000000001",
                    )
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
    #[tokio::test]
    async fn maintenance_outcome_is_historical_sealed_read_only_and_never_calls_absence_rollback() {
        let (_dir, app, operator) = fixture();
        let mut prepared = app
            .store
            .prepare_maintenance(
                Operation::RotateStorage,
                &"b".repeat(32),
                approval_policy(&app, &operator).unwrap(),
                Duration::from_secs(600),
            )
            .unwrap();
        let request = json!({"intent":prepared.intent,"intent_sha384":prepared.intent_sha384});
        let (status, unknown) = lookup(&app, &operator, request.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(unknown["outcome"], "unknown");
        assert!(unknown["receipt"].is_null());
        app.store
            .commit_maintenance(&mut prepared, &[7; 32], None, "operator", || true)
            .unwrap();
        app.store
            .maintain_keys(
                Operation::Rekey,
                &[7; 32],
                Some(&[8; 32]),
                &"c".repeat(32),
                "operator",
            )
            .unwrap();
        app.store.begin_seal();
        app.store.finish_seal();
        let epoch = app.store.epoch();
        let (status, committed) = lookup(&app, &operator, request.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(committed["outcome"], "committed");
        assert_eq!(committed["receipt"]["generation"], 2);
        assert_eq!(committed["targets"], json!([]));
        assert_eq!(app.store.epoch(), epoch);
        assert!(!app.store.is_available());
        let mut altered = request;
        let mut oversized = altered.clone();
        oversized["padding"] = "x".repeat(8192).into();
        assert_eq!(
            lookup(&app, &operator, oversized).await.0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        altered["intent_sha384"] = "0".repeat(96).into();
        assert_eq!(
            lookup(&app, &operator, altered).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    #[tokio::test]
    async fn maintenance_outcome_capacity_is_independent_of_status_and_sealing() {
        let (_dir, app, operator) = fixture();
        let prepared = app
            .store
            .prepare_maintenance(
                Operation::RotateStorage,
                &"b".repeat(32),
                approval_policy(&app, &operator).unwrap(),
                Duration::from_secs(600),
            )
            .unwrap();
        let _occupied = operator
            .outcome_capacity
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        assert_eq!(
            lookup(
                &app,
                &operator,
                json!({"intent":prepared.intent,"intent_sha384":prepared.intent_sha384})
            )
            .await
            .0,
            StatusCode::TOO_MANY_REQUESTS
        );
        for (method, route, body) in [("GET", "status", ""), ("POST", "seal", "{}")] {
            let response = super::super::router(app.clone(), operator.clone())
                .oneshot(
                    axum::http::Request::builder()
                        .method(method)
                        .uri(format!("/v1/system/{route}"))
                        .header(
                            "authorization",
                            "Bearer maintenance-background-token-0000000001",
                        )
                        .body(axum::body::Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        assert!(!app.store.is_available());
    }
    #[tokio::test]
    async fn idle_and_shutdown_cleanup_clear_maintenance_material_without_status_calls() {
        let (_dir, app, operator) = fixture();
        let fresh = || {
            let prepared = app
                .store
                .prepare_maintenance(
                    Operation::Rekey,
                    &"a".repeat(32),
                    approval_policy(&app, &operator).unwrap(),
                    operator.policy.timeout(),
                )
                .unwrap();
            Session {
                id: "a".repeat(32),
                operation: Operation::Rekey,
                intent: prepared.intent.clone(),
                intent_sha384: prepared.intent_sha384.clone(),
                prepared: Some(prepared),
                current: shamir::split(&[7; 32], 3, 5).unwrap(),
                current_approvals: vec![],
                replacement: vec![],
                replacement_approvals: vec![],
                epoch: app.store.epoch(),
                started: Instant::now(),
                committing: false,
            }
        };
        *session(&operator) = Some(fresh());
        operator.start_cleanup(&app);
        tokio::time::sleep(Duration::from_millis(1250)).await;
        assert!(session(&operator).is_none());
        *session(&operator) = Some(fresh());
        app.store.begin_shutdown();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(session(&operator).is_none());
    }

    #[tokio::test]
    async fn retained_operator_clears_proposed_storage_keys_when_application_owner_closes() {
        let (_dir, app, operator) = fixture();
        let prepared = app
            .store
            .prepare_maintenance(
                Operation::RotateStorage,
                &"a".repeat(32),
                approval_policy(&app, &operator).unwrap(),
                Duration::from_secs(600),
            )
            .unwrap();
        *session(&operator) = Some(Session {
            id: prepared.intent.session_id.clone(),
            operation: Operation::RotateStorage,
            intent: prepared.intent.clone(),
            intent_sha384: prepared.intent_sha384.clone(),
            prepared: Some(prepared),
            current: shamir::split(&[7; 32], 3, 5).unwrap(),
            current_approvals: vec![],
            replacement: vec![],
            replacement_approvals: vec![],
            epoch: app.store.epoch(),
            started: Instant::now(),
            committing: false,
        });
        let owner = Arc::downgrade(&app);
        operator.start_cleanup(&app);
        drop(app);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if session(&operator).is_none() && owner.upgrade().is_none() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "operator retained state after owner close"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
