//! Local-only operator control plane. Mount on a separate Unix listener, never the customer router.
use crate::{
    api::App,
    crypto,
    shamir::{self, ManualUnseal, Share},
};
use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha384};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
mod backup;
mod health;
mod identities;
mod maintenance;
mod membership;
mod provisioning;
mod recovery;

struct Pending {
    shares: Vec<Share>,
    approvals: Vec<crate::identity::Authorization>,
    initialize: bool,
    cluster_scope: bool,
    cluster_binding: String,
    epoch: u64,
    started: Instant,
}
#[cfg(test)]
type MaintenanceReplyPause = (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);
pub struct Operator {
    backup: Mutex<Option<backup::Session>>,
    backup_capacity: Arc<tokio::sync::Semaphore>,
    recovery_enabled: bool,
    recovery: Mutex<Option<recovery::Session>>,
    recovery_window: Mutex<(Instant, u32)>,
    recovery_capacity: Arc<tokio::sync::Semaphore>,
    policy: ManualUnseal,
    pending: Mutex<Option<Pending>>,
    maintenance: Mutex<Option<maintenance::Session>>,
    unseal_generation: AtomicU64,
    cleanup_started: AtomicBool,
    token_hash: Option<[u8; 48]>,
    window: Mutex<(Instant, u32)>,
    http_capacity: Arc<tokio::sync::Semaphore>,
    capacity: Arc<tokio::sync::Semaphore>,
    audit_capacity: Arc<tokio::sync::Semaphore>,
    outcome_capacity: Arc<tokio::sync::Semaphore>,
    membership_capacity: Arc<tokio::sync::Semaphore>,
    provisioning_capacity: Arc<tokio::sync::Semaphore>,
    membership_session: Mutex<Option<membership::Session>>,
    #[cfg(test)]
    maintenance_reply_pause: Mutex<Option<MaintenanceReplyPause>>,
}
impl Operator {
    #[cfg(test)]
    pub(crate) fn test_expire_membership(&self) {
        membership::expire_for_test(self);
    }
    #[cfg(test)]
    pub(crate) fn test_pause_maintenance_reply(
        &self,
        started: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self.maintenance_reply_pause.lock().unwrap() = Some((started, release));
    }
    pub fn new(token: &[u8]) -> Result<Self, &'static str> {
        Self::with_policy(token, ManualUnseal::default())
    }
    pub fn with_policy(token: &[u8], policy: ManualUnseal) -> Result<Self, &'static str> {
        policy.validate()?;
        if !(32..=256).contains(&token.len()) || !token.iter().all(|b| b.is_ascii_graphic()) {
            return Err("invalid operator token");
        }
        Self::create(policy, Some(Sha384::digest(token).into()))
    }
    pub fn with_identity_policy(policy: ManualUnseal) -> Result<Self, &'static str> {
        Self::create(policy, None)
    }
    pub fn with_identity_recovery(
        policy: ManualUnseal,
        enabled: bool,
    ) -> Result<Self, &'static str> {
        let mut operator = Self::with_identity_policy(policy)?;
        operator.recovery_enabled = enabled;
        Ok(operator)
    }
    fn create(policy: ManualUnseal, token_hash: Option<[u8; 48]>) -> Result<Self, &'static str> {
        policy.validate()?;
        Ok(Self {
            backup: Mutex::new(None),
            backup_capacity: Arc::new(tokio::sync::Semaphore::new(1)),
            recovery_enabled: false,
            recovery: Mutex::new(None),
            recovery_window: Mutex::new((Instant::now(), 0)),
            recovery_capacity: Arc::new(tokio::sync::Semaphore::new(1)),
            policy,
            pending: Mutex::new(None),
            maintenance: Mutex::new(None),
            unseal_generation: AtomicU64::new(0),
            cleanup_started: AtomicBool::new(false),
            token_hash,
            window: Mutex::new((Instant::now(), 0)),
            http_capacity: Arc::new(tokio::sync::Semaphore::new(8)),
            capacity: Arc::new(tokio::sync::Semaphore::new(2)),
            audit_capacity: Arc::new(tokio::sync::Semaphore::new(1)),
            outcome_capacity: Arc::new(tokio::sync::Semaphore::new(1)),
            membership_capacity: Arc::new(tokio::sync::Semaphore::new(1)),
            provisioning_capacity: Arc::new(tokio::sync::Semaphore::new(1)),
            membership_session: Mutex::new(None),
            #[cfg(test)]
            maintenance_reply_pause: Mutex::new(None),
        })
    }
    fn pending(&self) -> std::sync::MutexGuard<'_, Option<Pending>> {
        match self.pending.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.take();
                guard
            }
        }
    }
    fn expire_pending(&self, app: &App) {
        let mut pending = self.pending();
        if pending.as_ref().is_some_and(|p| {
            p.epoch != app.store.epoch()
                || p.started.elapsed() >= self.policy.timeout()
                || app.store.state() != "sealed"
                || p.approvals.iter().any(|a| !app.identities.revalidate(a))
        }) {
            pending.take();
        }
        drop(pending);
        maintenance::expire(app, self);
        recovery::expire(app, self);
        backup::expire(app, self);
        membership::observe_invalidation(app, self);
    }
    fn start_cleanup(self: &Arc<Self>, app: &Arc<App>) {
        if self.cleanup_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let operator = Arc::downgrade(self);
        let app = Arc::downgrade(app);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(100));
            loop {
                interval.tick().await;
                let Some(operator) = operator.upgrade() else {
                    break;
                };
                let Some(app) = app.upgrade() else {
                    // An externally retained operator must not keep collected
                    // shares or a proposed storage keyring after its owner closes.
                    operator.clear_pending();
                    break;
                };
                operator.expire_pending(&app);
            }
        });
    }
    fn clear_pending(&self) {
        // Keep invalidated membership diagnostics until audited cancellation
        // or replacement, while preventing later account re-enablement reuse.
        membership::invalidate(self);
        self.unseal_generation.fetch_add(1, Ordering::SeqCst);
        self.pending().take();
        maintenance::clear(self);
        recovery::clear(self);
        backup::clear(self);
    }
}
#[derive(Clone)]
struct Control {
    app: Arc<App>,
    operator: Arc<Operator>,
}
pub fn router(app: Arc<App>, operator: Arc<Operator>) -> Router {
    let state = Control {
        app: app.clone(),
        operator,
    };
    Router::new()
        .route("/v1/system/status", get(status))
        .route("/v1/system/cluster/membership", get(cluster_membership))
        .route(
            "/v1/system/cluster/membership/pending",
            get(membership::status),
        )
        .route(
            "/v1/system/cluster/membership/start",
            post(membership::start).layer(DefaultBodyLimit::max(266_240)),
        )
        .route(
            "/v1/system/cluster/membership/approve",
            post(membership::approve).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/system/cluster/membership/cancel",
            post(membership::cancel).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/system/cluster/membership/commit",
            post(membership::commit).layer(DefaultBodyLimit::max(65536)),
        )
        .route(
            "/v1/system/cluster/membership/outcome",
            post(membership::outcome).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/v1/system/cluster/membership/chain",
            get(provisioning::chain),
        )
        .route(
            "/v1/system/cluster/membership/enrollment",
            post(provisioning::enrollment).layer(DefaultBodyLimit::max(32768)),
        )
        .route(
            "/v1/system/cluster/membership/activation",
            post(provisioning::activation).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route(
            "/v1/system/cluster/membership/refresh",
            post(provisioning::refresh).layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route(
            "/v1/system/cluster/membership/learner-readiness",
            post(membership::readiness).layer(DefaultBodyLimit::max(1024)),
        )
        .route("/v1/system/audit", get(audit_status))
        .route("/v1/system/backup/start", post(backup::start))
        .route("/v1/system/backup/share", post(backup::share))
        .route("/v1/system/backup/export", post(backup::export))
        .route("/v1/system/backup/cancel", post(backup::cancel))
        .route("/v1/system/backup/status", get(backup::status))
        .route("/v1/system/unseal", post(unseal))
        .route("/v1/system/cluster/unseal", post(unseal))
        .route("/v1/system/cluster/seal", post(cluster_seal))
        .route("/v1/system/cluster/seal-status", get(cluster_seal_status))
        .route("/v1/system/unseal/reset", post(reset_unseal))
        .route("/v1/system/seal", post(seal))
        .route("/v1/system/key-maintenance/start", post(maintenance::start))
        .route(
            "/v1/system/key-maintenance/outcome",
            post(maintenance::outcome).layer(DefaultBodyLimit::max(8192)),
        )
        .route("/v1/system/key-maintenance/share", post(maintenance::share))
        .route(
            "/v1/system/key-maintenance/commit",
            post(maintenance::commit),
        )
        .route(
            "/v1/system/key-maintenance/cancel",
            post(maintenance::cancel),
        )
        .route("/v1/system/identities/disable", post(identities::disable))
        .route("/v1/system/identities/enable", post(identities::enable))
        .route(
            "/v1/system/identities/revoke-token",
            post(identities::revoke_token),
        )
        .route("/v1/system/identities/reload", post(identities::reload))
        .fallback(|| async { failure(StatusCode::NOT_FOUND, "not_found") })
        .layer(DefaultBodyLimit::max(512))
        .layer(middleware::from_fn_with_state(state.clone(), boundary))
        .with_state(state.clone())
        .merge(health::router(app.clone()))
        .merge(recovery::router(state))
        .layer(middleware::from_fn_with_state(
            app,
            crate::denial_audit::operator_boundary,
        ))
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn failure(status: StatusCode, code: &str) -> Response {
    let mut response = (status, Json(json!({"api_version":"v1","error":code}))).into_response();
    response
        .extensions_mut()
        .insert(crate::denial_audit::Kind::classify(status, Some(code)));
    response
}
fn state(app: &App, operator: &Operator) -> serde_json::Value {
    let mut pending = operator.pending();
    if pending.as_ref().is_some_and(|p| {
        p.epoch != app.store.epoch()
            || p.started.elapsed() >= operator.policy.timeout()
            || app.store.state() != "sealed"
    }) {
        pending.take();
    }
    let progress = pending.as_ref().map_or(0, |p| p.shares.len());
    let expires = pending.as_ref().map(|p| {
        operator
            .policy
            .timeout()
            .saturating_sub(p.started.elapsed())
            .as_secs()
    });
    let initialize = pending.as_ref().map(|p| p.initialize);
    let current = app.store.state();
    json!({"authorization_recovery_enabled":operator.recovery_enabled,"cluster":app.store.cluster().map(|n|n.status()),"api_version":"v1","authentication_mode":if app.identities.enabled(){"jwt"}else{"static-development"},"unseal_approvers":pending.as_ref().map(|p|p.approvals.iter().map(|a|a.id.clone()).collect::<Vec<_>>()).unwrap_or_default(),"hierarchy_generation":app.store.hierarchy_generation(),"storage_key_version":app.store.storage_key_version(),"last_key_operation":app.store.last_key_operation(),"maintenance":maintenance::progress(app,operator),"storage_cipher":app.store.storage_cipher(),"state":current,"sealed":current!="unsealed","initialized":app.store.initialized(),"generation":app.store.epoch(),"unseal_mode":operator.policy.mode(),"unseal_threshold":operator.policy.threshold(),"unseal_shares":operator.policy.shares(),"unseal_progress":progress,"unseal_session_expires_in_seconds":expires,"unseal_initializing":initialize})
}
async fn boundary(State(control): State<Control>, mut request: Request, next: Next) -> Response {
    control.operator.start_cleanup(&control.app);
    let request_id = match crypto::random::<16>() {
        Ok(b) => b.iter().map(|v| format!("{v:02x}")).collect::<String>(),
        Err(_) => return failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    };
    {
        let Ok(mut window) = control.operator.window.lock() else {
            return failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        };
        if window.0.elapsed() >= Duration::from_secs(60) {
            *window = (Instant::now(), 0);
        }
        // Includes rejected authentication attempts; no token/RNG material is logged.
        if window.1 >= 60 {
            return failure(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        }
        window.1 += 1;
    }
    let Ok(_permit) = control.operator.http_capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    if control.app.store.cluster().is_some() {
        // Historical status and closing admission remain usable without consensus. Every other ceremony
        // synchronizes the local replica and its authorization state first.
        let local_control = matches!(
            request.uri().path(),
            "/v1/system/status"
                | "/v1/system/audit"
                | "/v1/system/seal"
                | "/v1/system/unseal/reset"
                | "/v1/system/key-maintenance/outcome"
                | "/v1/system/cluster/membership/pending"
        );
        let admission = if local_control {
            control
                .app
                .identities
                .sync_cluster_local(&control.app.store)
        } else {
            crate::cluster::preflight(control.app.clone(), false).await
        };
        if let Err(reason) = admission {
            eprintln!(
                "{}",
                json!({"component":"operator_admission","state":"refused",
                "request_id":request_id,"reason":reason})
            );
            return failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        }
    }
    let token = zeroize::Zeroizing::new(
        request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("")
            .to_string(),
    );
    // Operator verification is bounded by the private-plane rate limiter and
    // trusted key limits. Keep it independent of potentially stuck private
    // crypto/storage workers so status and closing admission remain available.
    let actor = if control.app.identities.enabled() {
        control
            .app
            .identities
            .authenticate(&token, crate::identity::Kind::Human)
    } else {
        control
            .operator
            .token_hash
            .filter(|hash| {
                (32..=256).contains(&token.len())
                    && bool::from(<[u8; 48]>::from(Sha384::digest(token.as_bytes())).ct_eq(hash))
            })
            .map(|_| crate::identity::Authorization::development_operator())
    };
    let Some(actor) = actor else {
        return failure(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    use crate::identity::Role;
    let path = request.uri().path();
    let permitted = if path.starts_with("/v1/system/cluster/membership/") {
        control
            .app
            .identities
            .revalidate_human_role(&actor, Role::MembershipAdmin)
    } else if path.starts_with("/v1/system/backup/") && path != "/v1/system/backup/status" {
        control
            .app
            .identities
            .revalidate_human_role(&actor, Role::Backup)
    } else if path.starts_with("/v1/system/identities/") {
        actor.has(Role::IdentityAdmin)
    } else if path == "/v1/system/key-maintenance/outcome" {
        actor.has(Role::Status)
    } else if path.starts_with("/v1/system/key-maintenance/") {
        actor.has(Role::Rekey) || actor.has(Role::RotateStorage)
    } else {
        actor.has(match path {
            "/v1/system/unseal" | "/v1/system/unseal/reset" => Role::Unseal,
            "/v1/system/seal" => Role::Seal,
            "/v1/system/cluster/unseal" => Role::ClusterUnseal,
            "/v1/system/cluster/seal" => Role::ClusterSeal,
            _ => Role::Status,
        })
    };
    if !permitted {
        return failure(StatusCode::FORBIDDEN, "forbidden");
    }
    request.extensions_mut().insert(actor.clone());
    if request.uri().path() == "/v1/system/unseal" && control.app.store.state() != "sealed" {
        return failure(StatusCode::CONFLICT, "invalid_lifecycle_state");
    }
    request.extensions_mut().insert(ControlEpoch(
        control.app.store.epoch(),
        control.operator.unseal_generation.load(Ordering::SeqCst),
    ));
    let mut response = match tokio::time::timeout(Duration::from_secs(30), next.run(request)).await
    {
        Ok(v) => v,
        Err(_) => failure(StatusCode::REQUEST_TIMEOUT, "request_timeout"),
    };
    if response.status().is_client_error() {
        let code = match response.status() {
            StatusCode::UNAUTHORIZED => "unauthorized",
            StatusCode::NOT_FOUND => "not_found",
            StatusCode::CONFLICT => "invalid_lifecycle_state",
            StatusCode::FORBIDDEN => "unseal_rejected",
            StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
            _ => "invalid_request",
        };
        response = failure(response.status(), code);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    response
        .headers_mut()
        .insert("x-request-id", request_id.parse().unwrap());
    if response.status().is_success() {
        eprintln!(
            "{}",
            json!({"timestamp":now(),"plane":"operator","request_id":request_id,"status":response.status().as_u16(),"caller":actor.id})
        );
    }
    response
}
async fn status(State(control): State<Control>) -> Response {
    Json(state(&control.app, &control.operator)).into_response()
}
async fn cluster_membership(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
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
        if !control.app.identities.revalidate(&actor) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let membership = control
            .app
            .store
            .cluster_membership()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !control.app.identities.revalidate(&actor) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(json!({"api_version":"v1","membership":membership}))
    });
    match task.await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => failure(status, "unavailable"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
async fn audit_status(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
) -> Response {
    let Ok(permit) = control.operator.audit_capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if !control.app.identities.revalidate(&actor) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let stats = control
            .app
            .store
            .audit_outbox_statistics()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !control.app.identities.revalidate(&actor) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(json!({"api_version":"v1","snapshot":"local_committed","outbox":stats}))
    });
    match task.await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => failure(status, "unavailable"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
#[derive(Clone, Copy)]
struct ControlEpoch(u64, u64);
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Unseal {
    share: String,
    #[serde(default)]
    #[zeroize(skip)]
    initialize: bool,
}
async fn unseal(
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    axum::Extension(ControlEpoch(epoch, generation)): axum::Extension<ControlEpoch>,
    Json(request): Json<Unseal>,
) -> Response {
    let cluster_scope = uri.path() == "/v1/system/cluster/unseal";
    let mut request = request;
    let share = match Share::parse(&request.share) {
        Ok(share)
            if share.threshold() == control.operator.policy.threshold()
                && share.count() == control.operator.policy.shares() =>
        {
            share
        }
        _ => return failure(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    request.share.zeroize();
    if control.app.identities.enabled() && actor.share_index != Some(share.identifier()) {
        return failure(StatusCode::FORBIDDEN, "forbidden");
    }
    let initialize = request.initialize;
    let app = control.app;
    let operator = control.operator;
    let Ok(permit) = operator.capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let _panic_seal = app.store.panic_guard();
        if !app.identities.revalidate(&actor) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if app.store.state() != "sealed"
            || app.store.epoch() != epoch
            || operator.unseal_generation.load(Ordering::SeqCst) != generation
        {
            return Err(StatusCode::CONFLICT);
        }
        let cluster_state = app
            .store
            .cluster_seal_state()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !cluster_scope && cluster_state.is_some() {
            return Err(StatusCode::CONFLICT);
        }
        let binding = if cluster_scope {
            if !app.identities.enabled()
                || !app
                    .identities
                    .revalidate_human_role(&actor, crate::identity::Role::ClusterUnseal)
            {
                return Err(StatusCode::FORBIDDEN);
            }
            let node = app.store.cluster().ok_or(StatusCode::CONFLICT)?;
            if !node.status().is_leader {
                return Err(StatusCode::CONFLICT);
            }
            let capture = node
                .peer_rpc_capture(node.status().node_id)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            crate::identity::fingerprint(
                &capture
                    .bind(
                        &serde_json::to_vec(&(&cluster_state, app.store.hierarchy_generation()))
                            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
                    )
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            )
        } else {
            String::new()
        };
        let (key, approvals_digest) = {
            if initialize == app.store.initialized() {
                return Err(StatusCode::CONFLICT);
            }
            {
                let mut pending = operator.pending();
                if pending.as_ref().is_some_and(|p| {
                    p.epoch != epoch
                        || p.started.elapsed() >= operator.policy.timeout()
                        || p.cluster_scope != cluster_scope
                        || p.cluster_binding != binding
                }) {
                    pending.take();
                }
                if let Some(p) = pending.as_ref() {
                    if (app.identities.enabled()
                        && p.approvals.iter().any(|a| a.canonical == actor.canonical))
                        || p.initialize != initialize
                        || !p.shares[0].same_set(&share)
                        || p.shares
                            .iter()
                            .any(|s| s.identifier() == share.identifier())
                    {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                }
            }
            // No share-state mutex is held during potentially blocking audit I/O.
            if app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"unseal_share","cluster_scope":cluster_scope,"state":"started"})).is_err() {
                    operator.pending().take(); return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            if app.store.state() != "sealed"
                || app.store.epoch() != epoch
                || operator.unseal_generation.load(Ordering::SeqCst) != generation
            {
                return Err(StatusCode::CONFLICT);
            }
            let progress = {
                let mut pending = operator.pending();
                if pending
                    .as_ref()
                    .is_some_and(|p| p.started.elapsed() >= operator.policy.timeout())
                {
                    pending.take();
                }
                let p = pending.get_or_insert_with(|| Pending {
                    shares: Vec::new(),
                    approvals: Vec::new(),
                    initialize,
                    cluster_scope,
                    cluster_binding: binding.clone(),
                    epoch,
                    started: Instant::now(),
                });
                p.shares.push(share);
                p.approvals.push(actor.clone());
                p.shares.len()
            };
            if app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"unseal_share","cluster_scope":cluster_scope,"state":"accepted","progress":progress})).is_err() {
                    operator.pending().take(); return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            if app.store.state() != "sealed"
                || app.store.epoch() != epoch
                || operator.unseal_generation.load(Ordering::SeqCst) != generation
            {
                operator.pending().take();
                return Err(StatusCode::CONFLICT);
            }
            operator.expire_pending(&app);
            if progress < operator.policy.threshold() as usize {
                return Ok(state(&app, &operator));
            }
            let completed = operator.pending().take().ok_or(StatusCode::CONFLICT)?;
            if completed.approvals.iter().any(|a| {
                if cluster_scope {
                    !app.identities
                        .revalidate_human_role(a, crate::identity::Role::ClusterUnseal)
                } else {
                    !app.identities.revalidate(a)
                }
            }) {
                return Err(StatusCode::FORBIDDEN);
            }
            let digest = crate::identity::fingerprint(
                &serde_json::to_vec(
                    &completed
                        .approvals
                        .iter()
                        .map(|a| (&a.canonical, a.share_index))
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
            );
            match shamir::combine(&completed.shares) {
                Ok(key) => (Box::new(key), digest),
                Err(_) => {
                    app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"unseal","cluster_scope":cluster_scope,"state":"rejected"})).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                    return Err(StatusCode::FORBIDDEN);
                }
            }
        };
        app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"unseal","cluster_scope":cluster_scope,"initialize":initialize,"state":"started"})).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        if let Err(reason) = app.store.prepare_unseal(key, initialize) {
            app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"unseal","cluster_scope":cluster_scope,"state":"rejected"})).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
            return Err(
                if [
                    "initialization required",
                    "already initialized",
                    "state does not permit unseal",
                ]
                .contains(&reason)
                {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::FORBIDDEN
                },
            );
        }
        if app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"unseal","cluster_scope":cluster_scope,"state":"key_verified"})).is_err() {app.store.cancel_unseal();return Err(StatusCode::SERVICE_UNAVAILABLE);}
        if cluster_scope {
            let opened =
                match app
                    .store
                    .commit_cluster_seal(cluster_state.as_ref(), true, &approvals_digest)
                {
                    Ok(state) => state,
                    Err(_) => {
                        app.store.cancel_unseal();
                        return Err(StatusCode::SERVICE_UNAVAILABLE);
                    }
                };
            let result = app
                .store
                .cluster()
                .ok_or("cluster unavailable")
                .and_then(|node| node.barrier(false))
                .and_then(|_| app.store.sync_cluster_state())
                .and_then(|_| app.store.accept_cluster_open(opened.epoch));
            if result.is_err() {
                app.store.cancel_unseal();
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        if app.store.epoch() != epoch
            || operator.unseal_generation.load(Ordering::SeqCst) != generation
            || app.store.activate().is_err()
        {
            app.store.cancel_unseal();
            return Err(StatusCode::CONFLICT);
        }
        Ok::<serde_json::Value, StatusCode>(state(&app, &operator))
    });
    match task.await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(status)) => failure(status, "unseal_rejected"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
async fn reset_unseal(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    body: axum::body::Bytes,
) -> Response {
    if !body.is_empty() && body.as_ref() != b"{}" {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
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
        if !control.app.identities.revalidate(&actor) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if control.app.store.state() != "sealed" {
            return Err(StatusCode::CONFLICT);
        }
        let audit = control.app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"unseal_reset","state":"started"}));
        control.operator.clear_pending();
        audit.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        control.app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"unseal_reset","state":"completed"})).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(state(&control.app, &control.operator))
    });
    match task.await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => failure(status, "invalid_lifecycle_state"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
async fn seal(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    body: axum::body::Bytes,
) -> Response {
    // No material or options belong on a reseal request.
    if !body.is_empty() && body.as_ref() != b"{}" {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let app = control.app;
    let operator = control.operator;
    let Ok(permit) = operator.capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    if !app.identities.revalidate(&actor) {
        return failure(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    app.store.inhibit_cluster_unlock();
    app.store.begin_seal();
    operator.clear_pending(); // Reject new data requests before waiting for active work.
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // A poisoned worker gate must never prevent key removal.
        let _gate = app
            .operation_lock
            .write()
            .unwrap_or_else(|p| p.into_inner());
        app.store.finish_seal();
        if app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"seal","state":app.store.state()})).is_err() {
            // The shared completion failed, but key removal is already complete.
            // An independent local record is attempted without customer keys or
            // quorum. Its extent is reported separately from shared durability.
            let local=app.store.record_lifecycle_fallback(crate::lifecycle_audit::Lifecycle::Seal,Some(&actor.id));
            eprintln!("{}",json!({"timestamp":now(),"plane":"operator","operation":"seal","state":app.store.state(),"audit_durable":false,"shared_audit_durable":false,"local_fallback_durable":local.durable(),"local_fallback":local}));
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok::<serde_json::Value, StatusCode>(state(&app, &operator))
    });
    match task.await {
        Ok(Ok(v)) => Json(v).into_response(),
        _ => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
/// Initiated immediately on SIGTERM/SIGINT or listener failure. Never waits with admissions open.
pub async fn shutdown(app: Arc<App>) {
    app.store.begin_shutdown();
    let _=tokio::task::spawn_blocking(move || {
        let _gate=app.operation_lock.write().unwrap_or_else(|p|p.into_inner());
        app.store.finish_seal();
        if app.store.audit(&json!({"timestamp":now(),"plane":"operator","operation":"shutdown","state":"key_cleared"})).is_err() {
            let local=app.store.record_lifecycle_fallback(crate::lifecycle_audit::Lifecycle::Shutdown,None);
            eprintln!("{}",json!({"timestamp":now(),"plane":"system","operation":"shutdown","state":"key_cleared","audit_durable":false,"shared_audit_durable":false,"local_fallback_durable":local.durable(),"local_fallback":local}));
        }
    }).await;
}

async fn cluster_seal_status(State(control): State<Control>) -> Response {
    match control.app.store.cluster_seal_state() {
        Ok(state)=>Json(json!({"api_version":"v1","control":state,"local_state":control.app.store.state(),"local_authorized":control.app.store.cluster_customer_allowed(),"confirmation":"local_only"})).into_response(),
        Err(_)=>failure(StatusCode::SERVICE_UNAVAILABLE,"unavailable"),
    }
}
async fn cluster_seal(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<crate::identity::Authorization>,
    body: axum::body::Bytes,
) -> Response {
    if !body.is_empty() && body.as_ref() != b"{}" {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    if !control
        .app
        .identities
        .revalidate_human_role(&actor, crate::identity::Role::ClusterSeal)
    {
        return failure(StatusCode::FORBIDDEN, "forbidden");
    }
    let Ok(permit) = control.operator.capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let task=tokio::task::spawn_blocking(move || {
        let _permit=permit;
        let _gate=control.app.operation_lock.write().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        if !control.app.identities.revalidate_human_role(&actor,crate::identity::Role::ClusterSeal) {return Err(StatusCode::FORBIDDEN);}
        let expected=control.app.store.cluster_seal_state().map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        let digest=crate::identity::fingerprint(actor.canonical.as_bytes());
        let state=control.app.store.commit_cluster_seal(expected.as_ref(),false,&digest).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        control.operator.clear_pending();
        control.app.store.begin_seal();
        control.app.store.finish_seal();
        Ok::<_,StatusCode>(json!({"api_version":"v1","control":state,"state":"committed","all_members_confirmed":false,"local_state":control.app.store.state()}))
    }).await;
    match task {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => failure(status, "invalid_lifecycle_state"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{profile::Registry, store::Store};
    #[tokio::test]
    async fn background_cleanup_drops_idle_and_shutdown_shares_without_status_polling() {
        let directory = tempfile::tempdir().unwrap();
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        let app = Arc::new(App {
            store: Store::sealed(
                &directory.path().join("keys.sqlite"),
                &registry,
                crate::test_support::identity(&directory.path().join("keys.sqlite")),
            )
            .unwrap(),
            registry,
            principals: Vec::new(),
            capacity: Arc::new(tokio::sync::Semaphore::new(2)),
            http_capacity: Arc::new(tokio::sync::Semaphore::new(2)),
            operation_lock: Default::default(),
            identities: Default::default(),
        });
        let operator = Arc::new(
            Operator::with_policy(
                b"background-cleanup-operator-token-000001",
                ManualUnseal::Shamir {
                    threshold: 3,
                    shares: 5,
                    session_timeout_seconds: 1,
                },
            )
            .unwrap(),
        );
        *operator.pending() = Some(Pending {
            shares: shamir::split(&[7; 32], 3, 5).unwrap(),
            approvals: vec![],
            initialize: true,
            cluster_scope: false,
            cluster_binding: String::new(),
            epoch: app.store.epoch(),
            started: Instant::now(),
        });
        operator.start_cleanup(&app);
        tokio::time::sleep(Duration::from_millis(1250)).await;
        assert!(operator.pending().is_none());
        *operator.pending() = Some(Pending {
            shares: shamir::split(&[7; 32], 3, 5).unwrap(),
            approvals: vec![],
            initialize: true,
            cluster_scope: false,
            cluster_binding: String::new(),
            epoch: app.store.epoch(),
            started: Instant::now(),
        });
        app.store.begin_shutdown();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(operator.pending().is_none());
    }
}
