//! Local-only operator control plane. Mount on a separate Unix listener, never the customer router.
use crate::{api::App, crypto};
use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha384};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub struct Operator {
    token_hash: [u8; 48],
    window: Mutex<(Instant, u32)>,
    http_capacity: Arc<tokio::sync::Semaphore>,
    capacity: Arc<tokio::sync::Semaphore>,
}
impl Operator {
    pub fn new(token: &[u8]) -> Result<Self, &'static str> {
        if !(32..=256).contains(&token.len()) || !token.iter().all(|b| b.is_ascii_graphic()) {
            return Err("invalid operator token");
        }
        Ok(Self {
            token_hash: Sha384::digest(token).into(),
            window: Mutex::new((Instant::now(), 0)),
            http_capacity: Arc::new(tokio::sync::Semaphore::new(8)),
            capacity: Arc::new(tokio::sync::Semaphore::new(2)),
        })
    }
}
#[derive(Clone)]
struct Control {
    app: Arc<App>,
    operator: Arc<Operator>,
}
pub fn router(app: Arc<App>, operator: Arc<Operator>) -> Router {
    let state = Control { app, operator };
    Router::new()
        .route("/v1/system/status", get(status))
        .route("/v1/system/unseal", post(unseal))
        .route("/v1/system/seal", post(seal))
        .fallback(|| async { failure(StatusCode::NOT_FOUND, "not_found") })
        .layer(DefaultBodyLimit::max(512))
        .layer(middleware::from_fn_with_state(state.clone(), boundary))
        .with_state(state)
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn failure(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"api_version":"v1","error":code}))).into_response()
}
fn state(app: &App) -> serde_json::Value {
    let current = app.store.state();
    json!({"api_version":"v1","state":current,"sealed":current!="unsealed","initialized":app.store.initialized(),"generation":app.store.epoch()})
}
async fn boundary(State(control): State<Control>, mut request: Request, next: Next) -> Response {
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
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| (32..=256).contains(&v.len()))
        .is_some_and(|token| {
            bool::from(
                <[u8; 48]>::from(Sha384::digest(token.as_bytes()))
                    .ct_eq(&control.operator.token_hash),
            )
        });
    if !authorized {
        eprintln!(
            "{}",
            json!({"timestamp":now(),"plane":"operator","request_id":request_id,"status":401})
        );
        return failure(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Ok(_permit) = control.operator.http_capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    if request.uri().path() == "/v1/system/unseal" && control.app.store.state() != "sealed" {
        return failure(StatusCode::CONFLICT, "invalid_lifecycle_state");
    }
    request
        .extensions_mut()
        .insert(ControlEpoch(control.app.store.epoch()));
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
    eprintln!(
        "{}",
        json!({"timestamp":now(),"plane":"operator","request_id":request_id,"status":response.status().as_u16()})
    );
    response
}
async fn status(State(control): State<Control>) -> Response {
    Json(state(&control.app)).into_response()
}
#[derive(Clone, Copy)]
struct ControlEpoch(u64);
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Unseal {
    wrapping_key: String,
    #[serde(default)]
    #[zeroize(skip)]
    initialize: bool,
}
async fn unseal(
    State(control): State<Control>,
    axum::Extension(ControlEpoch(epoch)): axum::Extension<ControlEpoch>,
    Json(mut request): Json<Unseal>,
) -> Response {
    if request.wrapping_key.len() != 44 {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let decoded = match B64.decode(&request.wrapping_key) {
        Ok(v) => Zeroizing::new(v),
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    request.wrapping_key.zeroize();
    if decoded.len() != 32 {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let mut key = Box::new(Zeroizing::new([0; 32]));
    key.copy_from_slice(&decoded);
    drop(decoded);
    let initialize = request.initialize;
    let app = control.app;
    let Ok(permit) = control.operator.capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let _panic_seal = app.store.panic_guard();
        if app.store.state() != "sealed" || app.store.epoch() != epoch {
            return Err(StatusCode::CONFLICT);
        }
        // Attempt is durable before accessing key material; completion precedes activation.
        app.store.audit(&json!({"timestamp":now(),"plane":"operator","operation":"unseal","initialize":initialize,"state":"started"})).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        if let Err(reason) = app.store.prepare_unseal(key, initialize) {
            app.store.audit(&json!({"timestamp":now(),"plane":"operator","operation":"unseal","state":"rejected"})).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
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
        if app.store.audit(&json!({"timestamp":now(),"plane":"operator","operation":"unseal","state":"key_verified"})).is_err() {app.store.cancel_unseal();return Err(StatusCode::SERVICE_UNAVAILABLE);}
        if app.store.epoch() != epoch || app.store.activate().is_err() {
            app.store.cancel_unseal();
            return Err(StatusCode::CONFLICT);
        }
        Ok::<serde_json::Value, StatusCode>(state(&app))
    });
    match task.await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(status)) => failure(status, "unseal_rejected"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
async fn seal(State(control): State<Control>, body: axum::body::Bytes) -> Response {
    // No material or options belong on a reseal request.
    if !body.is_empty() && body.as_ref() != b"{}" {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let app = control.app;
    let Ok(permit) = control.operator.capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    app.store.begin_seal(); // Reject new data requests before waiting for active work.
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // A poisoned worker gate must never prevent key removal.
        let _gate = app
            .operation_lock
            .write()
            .unwrap_or_else(|p| p.into_inner());
        app.store.finish_seal();
        app.store.audit(&json!({"timestamp":now(),"plane":"operator","operation":"seal","state":app.store.state()})).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        Ok::<serde_json::Value, StatusCode>(state(&app))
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
        if app.store.audit(&json!({"timestamp":now(),"plane":"operator","operation":"shutdown","state":"key_cleared"})).is_err() {eprintln!("shutdown audit persistence failed after key removal");}
    }).await;
}
