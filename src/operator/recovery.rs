//! Explicitly enabled, local-only recovery of identity authorization. A current
//! share quorum authorizes one exact policy/key-set reload, never a general token.
use super::*;
use crate::authorization_recovery::{Plan, Receipt};
use axum::extract::Query;
use axum::http::HeaderMap;

pub(super) struct Session {
    id: String,
    plan: Plan,
    token_hash: [u8; 48],
    shares: Vec<Share>,
    epoch: u64,
    operator_generation: u64,
    cluster_term: Option<u64>,
    generation: u64,
    started: Instant,
    ready_at: Option<Instant>,
}
fn session(operator: &Operator) -> std::sync::MutexGuard<'_, Option<Session>> {
    match operator.recovery.lock() {
        Ok(g) => g,
        Err(p) => {
            let mut g = p.into_inner();
            g.take();
            g
        }
    }
}
pub(super) fn clear(operator: &Operator) {
    // clear_pending increments the operator generation before reaching here.
    // Never block an async seal/reset behind a recovery worker's audit commit.
    if let Ok(mut current) = operator.recovery.try_lock() {
        current.take();
    }
}
fn valid(s: &Session, app: &App, operator: &Operator) -> bool {
    let cluster_current = match (s.cluster_term, app.store.cluster()) {
        (None, None) => true,
        (Some(term), Some(node)) => {
            let status = node.status();
            status.is_leader && !status.faulted && status.term == term
        }
        _ => false,
    };
    cluster_current
        && s.epoch == app.store.epoch()
        && s.generation == app.store.hierarchy_generation()
        && s.operator_generation == operator.unseal_generation.load(Ordering::SeqCst)
        && s.started.elapsed() < operator.policy.timeout()
        && s.ready_at
            .is_none_or(|t| t.elapsed() < Duration::from_secs(60))
}
pub(super) fn expire(app: &App, operator: &Operator) {
    let mut current = match operator.recovery.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => {
            let mut g = p.into_inner();
            g.take();
            return;
        }
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    if current.as_ref().is_some_and(|s| !valid(s, app, operator)) {
        if let Some(s) = current.take() {
            let id = s.id;
            drop(s.shares);
            // Timer events are best-effort process audit output until durable
            // external audit delivery is implemented. Secrets are dropped here.
            eprintln!(
                "{}",
                json!({"timestamp":now(),"plane":"operator","operation":"authorization_recovery","state":"expired","session_id":id})
            );
        }
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn valid_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn progress(current: &Option<Session>, operator: &Operator) -> serde_json::Value {
    current.as_ref().map_or(serde_json::Value::Null,|s|json!({
        "session_id":s.id,"intent_sha384":s.plan.intent_sha384,"policy_sha384":s.plan.policy_sha384,
        "hierarchy_generation":s.generation,"share_progress":if s.ready_at.is_some(){operator.policy.threshold() as usize}else{s.shares.len()},"threshold":operator.policy.threshold(),
        "ready":s.ready_at.is_some(),"expires_in_seconds":s.ready_at.map_or_else(
            ||operator.policy.timeout().saturating_sub(s.started.elapsed()).as_secs(),
            |t|Duration::from_secs(60).saturating_sub(t.elapsed()).min(operator.policy.timeout().saturating_sub(s.started.elapsed())).as_secs())
    }))
}
fn audit(app: &App, id: &str, intent: &str, state: &str) -> Result<(), StatusCode> {
    app.store.audit(&json!({"timestamp":now(),"plane":"operator","operation":"authorization_recovery","state":state,"session_id":id,"intent_sha384":intent}))
        .map_err(|_|StatusCode::SERVICE_UNAVAILABLE)
}
fn token_hash(headers: &HeaderMap) -> Option<[u8; 48]> {
    let token = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    valid_hex(token, 64).then(|| Sha384::digest(token.as_bytes()).into())
}
fn authorize(s: &Session, token: Option<[u8; 48]>) -> Result<(), StatusCode> {
    if token.is_some_and(|t| bool::from(t.ct_eq(&s.token_hash))) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}
fn response(status: StatusCode, value: serde_json::Value) -> Response {
    let mut reply = (status, Json(value)).into_response();
    reply
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    reply
        .headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    reply
}
async fn boundary(State(control): State<Control>, request: Request, next: Next) -> Response {
    control.operator.start_cleanup(&control.app);
    if !control.operator.recovery_enabled || !control.app.identities.enabled() {
        return response(
            StatusCode::NOT_FOUND,
            json!({"api_version":"v1","error":"not_found"}),
        );
    }
    {
        let Ok(mut window) = control.operator.recovery_window.lock() else {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"api_version":"v1","error":"unavailable"}),
            );
        };
        if window.0.elapsed() >= Duration::from_secs(60) {
            *window = (Instant::now(), 0);
        }
        if window.1 >= 60 {
            return response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"api_version":"v1","error":"rate_limited"}),
            );
        }
        window.1 += 1;
    }
    let mut reply = match tokio::time::timeout(Duration::from_secs(10), next.run(request)).await {
        Ok(r) => r,
        Err(_) => failure(StatusCode::REQUEST_TIMEOUT, "request_timeout"),
    };
    if reply.status().is_client_error() {
        let code = match reply.status() {
            StatusCode::UNAUTHORIZED => "unauthorized",
            StatusCode::FORBIDDEN => "forbidden",
            StatusCode::CONFLICT => "invalid_lifecycle_state",
            StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
            StatusCode::TOO_MANY_REQUESTS => "overloaded",
            StatusCode::REQUEST_TIMEOUT => "request_timeout",
            StatusCode::NOT_FOUND => "not_found",
            _ => "invalid_request",
        };
        reply = failure(reply.status(), code);
    }
    reply
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    reply
        .headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    reply
}
pub(super) fn router(control: Control) -> Router {
    Router::new()
        .route("/v1/system/recovery/plan", get(plan))
        .route("/v1/system/recovery/status", get(status))
        .route("/v1/system/recovery/start", post(start))
        .route("/v1/system/recovery/share", post(share))
        .route("/v1/system/recovery/commit", post(commit))
        .route("/v1/system/recovery/cancel", post(cancel))
        .layer(DefaultBodyLimit::max(512))
        .layer(middleware::from_fn_with_state(control.clone(), boundary))
        .with_state(control)
}
async fn execute(
    control: Control,
    consensus: bool,
    f: impl FnOnce(&App, &Operator) -> Result<serde_json::Value, StatusCode> + Send + 'static,
) -> Response {
    let Ok(permit) = control
        .operator
        .recovery_capacity
        .clone()
        .try_acquire_owned()
    else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if consensus {
            if let Some(node) = control.app.store.cluster() {
                node.barrier(true)
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                control
                    .app
                    .store
                    .sync_cluster_state()
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            }
        }
        let _gate = control
            .app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let _panic = control.app.store.panic_guard();
        expire(&control.app, &control.operator);
        if !matches!(control.app.store.state(), "sealed" | "unsealed")
            || !control.app.store.initialized()
        {
            return Err(StatusCode::CONFLICT);
        }
        f(&control.app, &control.operator)
    });
    match task.await {
        Ok(Ok(value)) => response(StatusCode::OK, value),
        Ok(Err(code)) => failure(
            code,
            if code == StatusCode::UNAUTHORIZED {
                "unauthorized"
            } else if code == StatusCode::BAD_REQUEST {
                "invalid_request"
            } else if code == StatusCode::SERVICE_UNAVAILABLE {
                "unavailable"
            } else {
                "invalid_lifecycle_state"
            },
        ),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
async fn plan(State(control): State<Control>) -> Response {
    execute(control,false,|app,_| Ok(json!({"api_version":"v1","plan":app.identities.recovery_plan().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?}))).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusQuery {
    session_id: Option<String>,
}
async fn status(State(control): State<Control>, Query(query): Query<StatusQuery>) -> Response {
    if query
        .session_id
        .as_ref()
        .is_some_and(|id| !valid_hex(id, 32))
    {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    execute(control,true,move |app,operator|Ok(json!({"api_version":"v1","recovery":progress(&session(operator),operator),
        "receipt":app.store.authorization_recovery_receipt(query.session_id.as_deref()).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?}))).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    intent_sha384: String,
}
async fn start(State(control): State<Control>, Json(request): Json<Start>) -> Response {
    if !valid_hex(&request.intent_sha384, 96) {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    execute(control,true,move |app,operator| {
        if session(operator).is_some() {return Err(StatusCode::CONFLICT);}
        let plan=app.identities.recovery_plan().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        if plan.intent_sha384!=request.intent_sha384 {return Err(StatusCode::CONFLICT);}
        let id=hex(&crypto::random::<16>().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?);
        let token=zeroize::Zeroizing::new(hex(&crypto::random::<32>().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?));
        let epoch=app.store.epoch();
        let cluster_term=app.store.cluster().map(|node|node.status().term);
        audit(app,&id,&plan.intent_sha384,"started")?;
        if epoch!=app.store.epoch() || !matches!(app.store.state(),"sealed"|"unsealed") {return Err(StatusCode::CONFLICT);}
        operator.clear_pending();
        *session(operator)=Some(Session { id,plan,token_hash:Sha384::digest(token.as_bytes()).into(),shares:vec![],epoch:app.store.epoch(),operator_generation:operator.unseal_generation.load(Ordering::SeqCst),cluster_term,generation:app.store.hierarchy_generation(),started:Instant::now(),ready_at:None });
        Ok(json!({"api_version":"v1","recovery":progress(&session(operator),operator),"authorization":token.as_str()}))
    }).await
}
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Submit {
    session_id: String,
    intent_sha384: String,
    share: String,
}
async fn share(State(control): State<Control>, Json(request): Json<Submit>) -> Response {
    if !valid_hex(&request.session_id, 32) || !valid_hex(&request.intent_sha384, 96) {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let parsed = match Share::parse(&request.share) {
        Ok(s)
            if s.threshold() == control.operator.policy.threshold()
                && s.count() == control.operator.policy.shares() =>
        {
            s
        }
        _ => return failure(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    execute(control, true, move |app, operator| {
        let mut current = session(operator);
        let s = current
            .as_mut()
            .filter(|s| {
                s.id == request.session_id
                    && s.plan.intent_sha384 == request.intent_sha384
                    && s.ready_at.is_none()
                    && valid(s, app, operator)
            })
            .ok_or(StatusCode::CONFLICT)?;
        if s.shares.len() >= operator.policy.threshold() as usize {
            return Err(StatusCode::CONFLICT);
        }
        if s.shares
            .first()
            .is_some_and(|first| !first.same_set(&parsed))
            || s.shares
                .iter()
                .any(|v| v.identifier() == parsed.identifier())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        audit(app, &s.id, &s.plan.intent_sha384, "share_accepted")?;
        if !valid(s, app, operator) {
            current.take();
            return Err(StatusCode::CONFLICT);
        }
        s.shares.push(parsed);
        if s.shares.len() == operator.policy.threshold() as usize {
            let verified = shamir::combine(&s.shares)
                .and_then(|key| app.store.verify_authorization_recovery(&key));
            if verified.is_err() {
                let result = audit(app, &s.id, &s.plan.intent_sha384, "quorum_rejected");
                current.take();
                result?;
                return Err(StatusCode::FORBIDDEN);
            }
            if let Err(error) = audit(app, &s.id, &s.plan.intent_sha384, "quorum_verified") {
                current.take();
                return Err(error);
            }
            if !valid(s, app, operator) {
                current.take();
                return Err(StatusCode::CONFLICT);
            }
            s.shares.clear();
            s.ready_at = Some(Instant::now());
        }
        Ok(json!({"api_version":"v1","recovery":progress(&current,operator)}))
    })
    .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRequest {
    session_id: String,
}
async fn cancel(
    State(control): State<Control>,
    headers: HeaderMap,
    Json(request): Json<SessionRequest>,
) -> Response {
    let token = token_hash(&headers);
    execute(control, false, move |app, operator| {
        let mut current = session(operator);
        let s = current
            .as_ref()
            .filter(|s| s.id == request.session_id && valid(s, app, operator))
            .ok_or(StatusCode::CONFLICT)?;
        authorize(s, token)?;
        let s=current.take().ok_or(StatusCode::CONFLICT)?;
        let id=s.id;
        let intent=s.plan.intent_sha384;
        drop(s.shares);
        drop(current);
        let durable=audit(app, &id, &intent, "cancelled").is_ok();
        if !durable { eprintln!("{}",json!({"timestamp":now(),"plane":"operator","operation":"authorization_recovery","state":"cancelled","session_id":id,"audit_durable":false})); }
        Ok(json!({"api_version":"v1","recovery":null,"audit_durable":durable}))
    })
    .await
}
async fn commit(
    State(control): State<Control>,
    headers: HeaderMap,
    Json(request): Json<SessionRequest>,
) -> Response {
    let token = token_hash(&headers);
    execute(control, true, move |app, operator| {
        let receipt = {
            let mut current = session(operator);
            let s = current
                .as_ref()
                .filter(|s| s.id == request.session_id && valid(s, app, operator))
                .ok_or(StatusCode::CONFLICT)?;
            authorize(s, token)?;
            if s.ready_at.is_none() {
                return Err(StatusCode::CONFLICT);
            }
            let receipt = Receipt {
                session_id: s.id.clone(),
                intent_sha384: s.plan.intent_sha384.clone(),
                policy_sha384: s.plan.policy_sha384.clone(),
                hierarchy_generation: s.generation,
                completed_at: now(),
            };
            // Consume the grant before any uncertain commit. Inspect the durable
            // receipt after a timeout; never turn this token into a fresh retry.
            current.take();
            receipt
        };
        app.identities
            .recover_policy(&app.store, &receipt)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        operator.clear_pending();
        Ok(json!({"api_version":"v1","recovery":null,"receipt":receipt}))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ready_grants_expire_early_and_seal_reset_does_not_wait_for_the_session_lock() {
        let dir = tempfile::tempdir().unwrap();
        let registry: crate::profile::Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        let app = App {
            store: crate::store::Store::open(
                &dir.path().join("store.sqlite"),
                zeroize::Zeroizing::new([7; 32]),
                &registry,
                crate::test_support::identity(&dir.path().join("store.sqlite")),
            )
            .unwrap(),
            registry,
            principals: vec![],
            identities: Default::default(),
            operation_lock: Default::default(),
            capacity: Arc::new(tokio::sync::Semaphore::new(2)),
            http_capacity: Arc::new(tokio::sync::Semaphore::new(2)),
        };
        let operator = Operator::with_identity_recovery(Default::default(), true).unwrap();
        let fresh = || Session {
            id: "a".repeat(32),
            plan: Plan {
                intent_sha384: "b".repeat(96),
                policy_sha384: "c".repeat(96),
                verification_keys: vec![],
            },
            token_hash: [0; 48],
            shares: vec![],
            epoch: app.store.epoch(),
            operator_generation: operator.unseal_generation.load(Ordering::SeqCst),
            cluster_term: None,
            generation: app.store.hierarchy_generation(),
            started: Instant::now(),
            ready_at: Some(Instant::now()),
        };
        let mut expired = fresh();
        expired.ready_at = Some(Instant::now() - Duration::from_secs(61));
        *session(&operator) = Some(expired);
        expire(&app, &operator);
        assert!(session(&operator).is_none());
        *session(&operator) = Some(fresh());
        let current = session(&operator);
        operator.clear_pending();
        assert!(!valid(current.as_ref().unwrap(), &app, &operator));
        // Timer expiry also skips a busy session rather than blocking a runtime.
        expire(&app, &operator);
        drop(current);
        expire(&app, &operator);
        assert!(session(&operator).is_none());
    }
}
