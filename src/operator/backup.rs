//! Distinct human approvals for one bounded, encrypted backup download.
use super::*;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Id {
    session_id: String,
    intent_sha384: String,
}
#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(super) struct Approval {
    session_id: String,
    intent_sha384: String,
    share: String,
}
pub(super) struct Session {
    id: String,
    intent: String,
    epoch: u64,
    generation: u64,
    binding: String,
    started: Instant,
    shares: Vec<Share>,
    approvals: Vec<crate::identity::Authorization>,
}
fn slot(op: &Operator) -> std::sync::MutexGuard<'_, Option<Session>> {
    match op.backup.lock() {
        Ok(s) => s,
        Err(p) => {
            let mut s = p.into_inner();
            s.take();
            op.backup.clear_poison();
            s
        }
    }
}
fn try_slot(op: &Operator) -> Option<std::sync::MutexGuard<'_, Option<Session>>> {
    match op.backup.try_lock() {
        Ok(s) => Some(s),
        Err(std::sync::TryLockError::WouldBlock) => None,
        Err(std::sync::TryLockError::Poisoned(p)) => {
            let mut s = p.into_inner();
            s.take();
            op.backup.clear_poison();
            Some(s)
        }
    }
}
pub(super) fn clear(op: &Operator) {
    if let Some(mut s) = try_slot(op) {
        s.take();
    }
}
fn binding(app: &App) -> Result<String, StatusCode> {
    match app.store.cluster() {
        Some(node) => {
            let status = node.status();
            if !status.is_leader || status.faulted {
                return Err(StatusCode::CONFLICT);
            }
            let c = node
                .peer_rpc_capture(status.node_id)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let base = serde_json::to_vec(&(status.term, app.store.hierarchy_generation()))
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            c.bind(&base)
                .map(|v| crate::identity::fingerprint(&v))
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
        }
        None => Ok("standalone".into()),
    }
}
fn valid(s: &Session, app: &App, op: &Operator) -> bool {
    app.store.is_available()
        && app.store.cluster_customer_allowed()
        && s.epoch == app.store.epoch()
        && s.generation == app.store.hierarchy_generation()
        && s.started.elapsed() < op.policy.timeout()
        && binding(app).is_ok_and(|b| b == s.binding)
        && s.approvals.iter().all(|a| {
            app.identities
                .revalidate_human_role(a, crate::identity::Role::Backup)
        })
}
pub(super) fn expire(app: &App, op: &Operator) {
    if let Some(mut s) = try_slot(op) {
        if s.as_ref().is_some_and(|s| !valid(s, app, op)) {
            s.take();
        }
    }
}
fn progress(s: &Option<Session>, op: &Operator) -> serde_json::Value {
    json!({"api_version":"v1","backup":s.as_ref().map(|s|json!({"session_id":s.id,"intent_sha384":s.intent,"progress":s.shares.len(),"threshold":op.policy.threshold(),"ready":s.shares.len()==op.policy.threshold() as usize,"expires_in_seconds":op.policy.timeout().saturating_sub(s.started.elapsed()).as_secs()}))})
}
fn authorized(app: &App, actor: &crate::identity::Authorization) -> Result<(), StatusCode> {
    if !app
        .identities
        .revalidate_human_role(actor, crate::identity::Role::Backup)
    {
        Err(StatusCode::FORBIDDEN)
    } else {
        Ok(())
    }
}
fn audit(app: &App, actor: &str, id: &str, state: &str) -> Result<(), StatusCode> {
    app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor,"operation":"backup","session_id":id,"state":state})).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)
}
fn reply(result: Result<serde_json::Value, StatusCode>) -> Response {
    match result {
        Ok(v) => Json(v).into_response(),
        Err(s) => failure(s, "invalid_request"),
    }
}
pub(super) async fn status(State(c): State<Control>) -> Response {
    expire(&c.app, &c.operator);
    Json(progress(&slot(&c.operator), &c.operator)).into_response()
}
pub(super) async fn start(
    State(c): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    body: axum::body::Bytes,
) -> Response {
    if !body.is_empty() && body.as_ref() != b"{}" {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Ok(permit) = c.operator.backup_capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = c
            .app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        authorized(&c.app, &actor)?;
        if !c.app.store.is_available() {
            return Err(StatusCode::CONFLICT);
        }
        let b = binding(&c.app)?;
        expire(&c.app, &c.operator);
        if slot(&c.operator).is_some() {
            return Err(StatusCode::CONFLICT);
        }
        let id = crypto::random::<32>()
            .map(|v| v.iter().map(|b| format!("{b:02x}")).collect::<String>())
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let epoch = c.app.store.epoch();
        let generation = c.app.store.hierarchy_generation();
        let intent = crate::identity::fingerprint(
            &serde_json::to_vec(&(
                "keyloom:backup-approval:v1",
                &id,
                epoch,
                generation,
                &b,
                c.app.store.storage_cipher(),
                c.operator.policy.threshold(),
                c.operator.policy.shares(),
            ))
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        );
        audit(&c.app, &actor.id, &id, "started")?;
        *slot(&c.operator) = Some(Session {
            id,
            intent,
            epoch,
            generation,
            binding: b,
            started: Instant::now(),
            shares: vec![],
            approvals: vec![],
        });
        Ok(progress(&slot(&c.operator), &c.operator))
    })
    .await;
    reply(result.unwrap_or(Err(StatusCode::SERVICE_UNAVAILABLE)))
}
pub(super) async fn share(
    State(c): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    Json(request): Json<Approval>,
) -> Response {
    let parsed = match Share::parse(&request.share) {
        Ok(s) => s,
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    if actor.share_index != Some(parsed.identifier())
        || parsed.threshold() != c.operator.policy.threshold()
        || parsed.count() != c.operator.policy.shares()
    {
        return failure(StatusCode::FORBIDDEN, "forbidden");
    }
    let Ok(permit) = c.operator.backup_capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = c
            .app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        authorized(&c.app, &actor)?;
        expire(&c.app, &c.operator);
        {
            let s = slot(&c.operator);
            let s = s.as_ref().ok_or(StatusCode::CONFLICT)?;
            if !valid(s, &c.app, &c.operator)
                || s.id != request.session_id
                || s.intent != request.intent_sha384
            {
                return Err(StatusCode::CONFLICT);
            }
            if s.shares.len() >= c.operator.policy.threshold() as usize
                || s.approvals.iter().any(|a| a.canonical == actor.canonical)
                || s.shares.first().is_some_and(|a| !a.same_set(&parsed))
                || s.shares
                    .iter()
                    .any(|a| a.identifier() == parsed.identifier())
            {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        audit(&c.app, &actor.id, &request.session_id, "share_accepted")?;
        {
            let mut s = slot(&c.operator);
            let s = s.as_mut().ok_or(StatusCode::CONFLICT)?;
            s.shares.push(parsed);
            s.approvals.push(actor);
        }
        Ok(progress(&slot(&c.operator), &c.operator))
    })
    .await;
    reply(result.unwrap_or(Err(StatusCode::SERVICE_UNAVAILABLE)))
}
pub(super) async fn cancel(
    State(c): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    Json(request): Json<Id>,
) -> Response {
    let Ok(permit) = c.operator.backup_capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = c
            .app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        authorized(&c.app, &actor)?;
        {
            let s = slot(&c.operator);
            if s.as_ref()
                .is_none_or(|s| s.id != request.session_id || s.intent != request.intent_sha384)
            {
                return Err(StatusCode::CONFLICT);
            }
        }
        audit(&c.app, &actor.id, &request.session_id, "cancelled")?;
        slot(&c.operator).take();
        Ok(progress(&slot(&c.operator), &c.operator))
    })
    .await;
    reply(result.unwrap_or(Err(StatusCode::SERVICE_UNAVAILABLE)))
}
pub(super) async fn export(
    State(c): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    Json(request): Json<Id>,
) -> Response {
    let Ok(permit) = c.operator.backup_capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = c
            .app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let _panic = c.app.store.panic_guard();
        authorized(&c.app, &actor)?;
        expire(&c.app, &c.operator);
        {
            let s = slot(&c.operator);
            let s = s.as_ref().ok_or(StatusCode::CONFLICT)?;
            if s.id != request.session_id
                || s.intent != request.intent_sha384
                || !valid(s, &c.app, &c.operator)
                || s.shares.len() != c.operator.policy.threshold() as usize
            {
                return Err(StatusCode::CONFLICT);
            }
        }
        let s = slot(&c.operator).take().ok_or(StatusCode::CONFLICT)?;
        let key = shamir::combine(&s.shares).map_err(|_| StatusCode::FORBIDDEN)?;
        c.app
            .store
            .verify_current_unseal(&key)
            .map_err(|_| StatusCode::FORBIDDEN)?;
        audit(&c.app, &actor.id, &s.id, "capture_started")?;
        let payload = zeroize::Zeroizing::new(
            c.app
                .store
                .capture_backup(
                    &key,
                    c.app
                        .identities
                        .policy_sha384()
                        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                        .as_deref(),
                )
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        );
        if !valid(&s, &c.app, &c.operator) {
            return Err(StatusCode::CONFLICT);
        }
        let cluster = c.app.store.cluster();
        let h = crate::backup::Header {
            version: 1,
            backup_id: s.id.clone(),
            created_at: now(),
            kind: if cluster.is_some() {
                crate::backup::Kind::Raft
            } else {
                crate::backup::Kind::Standalone
            },
            scope: c.app.store.integrity_scope().into(),
            cipher: c.app.store.storage_cipher(),
            threshold: c.operator.policy.threshold(),
            shares: c.operator.policy.shares(),
            hierarchy_generation: s.generation,
            cluster_manifest: cluster.map(|n| n.manifest().to_owned()),
            identity_policy: c
                .app
                .identities
                .policy_sha384()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            approvals_sha384: crate::identity::fingerprint(
                &serde_json::to_vec(
                    &s.approvals
                        .iter()
                        .map(|a| (&a.canonical, a.share_index))
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            ),
            salt: crypto::random::<32>().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        };
        let artifact =
            crate::backup::seal(&h, &key, &payload).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        audit(&c.app, &actor.id, &s.id, "captured")?;
        Ok::<_, StatusCode>(artifact)
    })
    .await;
    match result {
        Ok(Ok(bytes)) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response(),
        Ok(Err(status)) => failure(status, "unavailable"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
