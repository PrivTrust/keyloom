use crate::{
    concurrency::OperationGate,
    crypto, digest,
    profile::{crypto_operation, DataPolicy, KeyCustody, Registry},
    store::{KeyMetadata, Store},
};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, MatchedPath, Path, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, RequestExt, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

pub struct Principal {
    pub id: String,
    pub tenant: String,
    pub token_hash: [u8; 48],
    pub operations: BTreeSet<String>,
    pub profiles: BTreeSet<String>,
    pub requests_per_minute: u32,
    pub window: Mutex<(Instant, u32)>,
}
pub struct App {
    pub identities: crate::identity::IdentityManager,
    pub registry: Registry,
    pub store: Store,
    pub principals: Vec<Principal>,
    pub capacity: Arc<Semaphore>,
    pub http_capacity: Arc<Semaphore>,
    // Serializes lifecycle changes with in-flight operations: disable/delete completes after prior work.
    pub operation_lock: OperationGate,
}
pub fn router(app: Arc<App>) -> Router {
    // Scale specialized limits with configured providers, within the global ceiling.
    let encoded_limit = |bytes: usize| (bytes.div_ceil(3) * 4 + 1024).clamp(8192, 100_000);
    let registration_limit = app
        .registry
        .profiles
        .iter()
        .filter(|p| p.algorithm.is_kem())
        .map(|p| encoded_limit(p.algorithm.descriptor().public_key_bytes))
        .max()
        .unwrap_or(8192);
    let signature_limit = app
        .registry
        .profiles
        .iter()
        .filter_map(|p| p.algorithm.descriptor().signature_bytes)
        .map(encoded_limit)
        .max()
        .unwrap_or(8192);
    Router::new()
        .route("/v1/auth/whoami", get(whoami))
        .route("/v1/profiles", get(profiles))
        .route("/v1/keys", post(create))
        .route(
            "/v1/keys/register-public",
            post(register_public).layer(DefaultBodyLimit::max(registration_limit)),
        )
        .route(
            "/v1/keys/{id}/sign-digest",
            post(sign_digest).layer(DefaultBodyLimit::max(512)),
        )
        .route(
            "/v1/keys/{id}/verify-digest",
            post(verify_digest).layer(DefaultBodyLimit::max(signature_limit)),
        )
        .route("/v1/keys/{id}", get(public_key).delete(delete))
        .route("/v1/keys/{id}/sign", post(sign))
        .route("/v1/keys/{id}/verify", post(verify))
        .route(
            "/v1/keys/{id}/encapsulate",
            post(encapsulate).layer(DefaultBodyLimit::max(64)),
        )
        .route("/v1/keys/{id}/decapsulate", post(decapsulate))
        .route("/v1/keys/{id}/disable", post(disable))
        .route("/v1/keys/{id}/rotate", post(rotate))
        .fallback(|| async { error(StatusCode::NOT_FOUND, "not_found") })
        .layer(DefaultBodyLimit::max(100_000))
        .layer(middleware::from_fn_with_state(app.clone(), boundary))
        .layer(middleware::from_fn_with_state(
            app.clone(),
            crate::denial_audit::customer_boundary,
        ))
        .layer(middleware::from_fn_with_state(
            app.clone(),
            observe_customer,
        ))
        .with_state(app)
}
async fn observe_customer(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let observation = app.store.customer_metrics.start();
    let response = next.run(request).await;
    observation.finish(response.status().as_u16());
    response
}
pub const ERROR_CODES: &[&str] = &[
    "forbidden",
    "invalid_request",
    "key_disabled",
    "not_found",
    "operation_failed",
    "overloaded",
    "payload_too_large",
    "randomness_unavailable",
    "rate_limited",
    "request_timeout",
    "sealed",
    "unauthorized",
    "unavailable",
];
fn error(status: StatusCode, code: &str) -> Response {
    debug_assert!(ERROR_CODES.contains(&code), "undeclared API error code");
    let mut response = (status, Json(json!({"api_version":"v1", "error":code}))).into_response();
    response
        .extensions_mut()
        .insert(crate::denial_audit::Kind::classify(status, Some(code)));
    response
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn authenticate(app: &App, token: &str) -> Option<(usize, crate::identity::Authorization)> {
    if app.identities.enabled() {
        let auth = app
            .identities
            .authenticate(token, crate::identity::Kind::Workload)?;
        let index = app.principals.iter().position(|p| p.id == auth.id)?;
        return Some((index, auth));
    }
    if token.len() < 32 || token.len() > 256 {
        return None;
    }
    let hash: [u8; 48] = Sha384::digest(token.as_bytes()).into();
    // No plaintext token retained in application state.
    let mut found = None;
    for (i, p) in app.principals.iter().enumerate() {
        if bool::from(hash.ct_eq(&p.token_hash)) {
            found = Some(i);
        }
    }
    found.map(|index| {
        (
            index,
            crate::identity::Authorization::development_workload(&app.principals[index].id),
        )
    })
}
async fn boundary(State(app): State<Arc<App>>, mut request: Request, next: Next) -> Response {
    let deadline = request
        .extensions()
        .get::<crate::cluster::customer_forward::Forwarded>()
        .map(|forwarded| forwarded.deadline)
        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(15));
    let request_id = match crypto::random::<16>() {
        Ok(b) => hex(&b),
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "randomness_unavailable"),
    };
    let Ok(permit) = app.http_capacity.clone().try_acquire_owned() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let leader_only = !replica_read(&request);
    let forward = app
        .store
        .cluster()
        .filter(|node| leader_only && !node.status().is_leader);
    if forward.is_some()
        && request
            .extensions()
            .get::<crate::cluster::customer_forward::Forwarded>()
            .is_some()
    {
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    if crate::cluster::preflight(app.clone(), leader_only && forward.is_none())
        .await
        .is_err()
    {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            if app.store.is_available() {
                "unavailable"
            } else {
                "sealed"
            },
        );
    }
    let token = Zeroizing::new(
        request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("")
            .to_string(),
    );
    let (authenticated, permit) = if app.identities.enabled() {
        let verifier = app.clone();
        match tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || (authenticate(&verifier, &token), permit)),
        )
        .await
        {
            Ok(Ok(result)) => result,
            _ => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        }
    } else {
        (authenticate(&app, &token), permit)
    };
    let Some((index, authorization)) = authenticated else {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    if !app.store.cluster_customer_allowed() {
        return error(StatusCode::SERVICE_UNAVAILABLE, "sealed");
    }
    if !app.store.is_available() && request.uri().path() != "/v1/auth/whoami" {
        return error(StatusCode::SERVICE_UNAVAILABLE, "sealed");
    }
    let p = &app.principals[index];
    {
        let Ok(mut window) = p.window.lock() else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        };
        if window.0.elapsed() >= Duration::from_secs(60) {
            *window = (Instant::now(), 0);
        }
        if window.1 >= p.requests_per_minute {
            return error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        }
        window.1 += 1;
    }
    // Authorize key/profile/input mode before any JSON/body extractor is invoked.
    // This prevents raw-message routes from parsing bodies for digest-only keys.
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|v| v.as_str().to_owned());
    if let Some(operation) = route.as_deref().and_then(route_operation) {
        let id = match request.extract_parts::<Path<String>>().await {
            Ok(Path(id)) => id,
            Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_request"),
        };
        let Ok(task_permit) = app.capacity.clone().try_acquire_owned() else {
            return error(StatusCode::TOO_MANY_REQUESTS, "overloaded");
        };
        let a = app.clone();
        let audit_request = request_id.clone();
        let authorization = authorization.clone();
        let task = tokio::task::spawn_blocking(move || {
            let _timing = crate::telemetry::SlowStage::new("customer_authorization");
            let _permit = task_permit;
            let p = &a.principals[index];
            let check = || {
                if !a.identities.revalidate(&authorization) {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                let checked = if !p.operations.contains(operation) {
                    Err(StatusCode::FORBIDDEN)
                } else {
                    key(&a, p, &id, operation).map(|_| ())
                };
                let audit_id = if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Some(id.clone())
                } else {
                    None
                };
                internal(a.store.audit(&json!({"timestamp":now(),"request_id":audit_request,"caller":p.id,"tenant":p.tenant,"key_id":audit_id,"operation":operation,"state":"preflight","status":checked.as_ref().map(|_|200u16).unwrap_or_else(|s|s.as_u16())})))?;
                checked
            };
            internal(
                a.operation_lock
                    .run(&a.store, Some((&p.tenant, &id)), false, check),
            )?
        });
        match tokio::time::timeout_at(deadline, task).await {
            Ok(Ok(Ok(()))) => (),
            Ok(Ok(Err(status))) => {
                return error(
                    status,
                    match status {
                        StatusCode::UNAUTHORIZED => "unauthorized",
                        StatusCode::NOT_FOUND => "not_found",
                        StatusCode::CONFLICT => "key_disabled",
                        StatusCode::SERVICE_UNAVAILABLE if !app.store.is_available() => "sealed",
                        StatusCode::SERVICE_UNAVAILABLE => "operation_failed",
                        _ => "forbidden",
                    },
                )
            }
            Ok(Err(_)) => return error(StatusCode::SERVICE_UNAVAILABLE, "operation_failed"),
            Err(_) => return error(StatusCode::REQUEST_TIMEOUT, "request_timeout"),
        }
    }
    if let Some(node) = forward {
        if request.extensions().get::<MatchedPath>().is_none() {
            return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        }
        let epoch = app.store.epoch();
        return match node.forward_customer(request, deadline).await {
            Ok(response)
                if app.store.is_available()
                    && app.store.epoch() == epoch
                    && !node.status().faulted =>
            {
                response
            }
            Ok(_) => error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            Err(status) => error(
                status,
                match status {
                    StatusCode::TOO_MANY_REQUESTS => "overloaded",
                    StatusCode::REQUEST_TIMEOUT => "request_timeout",
                    StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
                    StatusCode::UNAUTHORIZED => "unauthorized",
                    StatusCode::BAD_REQUEST => "invalid_request",
                    _ => "unavailable",
                },
            ),
        };
    }
    // Do not log headers, request bodies, arbitrary paths, query strings, or crypto outputs.
    let method = request.method().to_string();
    request
        .extensions_mut()
        .insert(Caller(index, request_id.clone(), authorization));
    let mut response = match tokio::time::timeout_at(deadline, next.run(request)).await {
        Ok(r) => r,
        Err(_) => error(StatusCode::REQUEST_TIMEOUT, "request_timeout"),
    };
    drop(permit);
    if response.status().is_client_error() {
        let status = response.status();
        response = error(
            status,
            match status {
                StatusCode::UNAUTHORIZED => "unauthorized",
                StatusCode::FORBIDDEN => "forbidden",
                StatusCode::NOT_FOUND => "not_found",
                StatusCode::CONFLICT => "key_disabled",
                StatusCode::TOO_MANY_REQUESTS => "rate_limited",
                StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
                StatusCode::REQUEST_TIMEOUT => "request_timeout",
                _ => "invalid_request",
            },
        );
    }
    if let Err((status, code)) = response_preflight(
        deadline,
        crate::cluster::preflight(app.clone(), leader_only),
    )
    .await
    {
        return error(status, code);
    }
    if !app.store.cluster_customer_allowed() {
        return error(StatusCode::SERVICE_UNAVAILABLE, "sealed");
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
            json!({"timestamp":now(),"request_id":request_id,"caller":p.id,"tenant":p.tenant,"method":method,"status":response.status().as_u16()})
        );
    }
    response
}
// Only explicitly classified read handlers may execute on a replica. Unknown
// paths and future routes retain leader-only admission by default.
fn replica_read(request: &Request) -> bool {
    request.method() == axum::http::Method::GET
        && matches!(
            request
                .extensions()
                .get::<MatchedPath>()
                .map(MatchedPath::as_str),
            Some("/v1/profiles" | "/v1/keys/{id}" | "/v1/auth/whoami")
        )
}
fn route_operation(route: &str) -> Option<&'static str> {
    match route {
        "/v1/keys/{id}/sign" => Some("sign"),
        "/v1/keys/{id}/verify" => Some("verify"),
        "/v1/keys/{id}/sign-digest" => Some("sign-digest"),
        "/v1/keys/{id}/verify-digest" => Some("verify-digest"),
        "/v1/keys/{id}/encapsulate" => Some("encapsulate"),
        "/v1/keys/{id}/decapsulate" => Some("decapsulate"),
        _ => None,
    }
}
#[derive(Clone)]
struct Caller(usize, String, crate::identity::Authorization);
async fn response_preflight(
    deadline: tokio::time::Instant,
    verification: impl std::future::Future<Output = Result<(), &'static str>>,
) -> Result<(), (StatusCode, &'static str)> {
    if tokio::time::Instant::now() >= deadline {
        return Err((StatusCode::REQUEST_TIMEOUT, "request_timeout"));
    }
    match tokio::time::timeout_at(deadline, verification).await {
        Ok(Ok(())) if tokio::time::Instant::now() < deadline => Ok(()),
        Ok(Err(_)) => Err((StatusCode::SERVICE_UNAVAILABLE, "unavailable")),
        _ => Err((StatusCode::REQUEST_TIMEOUT, "request_timeout")),
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn authorized(p: &Principal, operation: &str, profile: &str) -> bool {
    p.operations.contains(operation) && p.profiles.contains(profile)
}

async fn work<F>(
    app: Arc<App>,
    caller: Caller,
    operation: &'static str,
    id: Option<String>,
    f: F,
) -> Response
where
    F: FnOnce(&App, &Principal, &crate::audit::Completion) -> Result<Value, StatusCode>
        + Send
        + 'static,
{
    let lock_id = id.filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    // Replacement registration locks the old key, but its completion audit must
    // identify the newly registered key, as it does for ordinary registration.
    let id = if operation == "register-public" {
        None
    } else {
        lock_id.clone()
    };
    // Separate permit lives inside blocking task even if the HTTP request times out.
    let permit = match app.capacity.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return error(StatusCode::TOO_MANY_REQUESTS, "overloaded"),
    };
    let state = app.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _timing = crate::telemetry::SlowStage::new("customer_operation");
        let _permit = permit;
        let p = &app.principals[caller.0];
        let execute = || {
        if !app.identities.revalidate(&caller.2){return Err(StatusCode::UNAUTHORIZED);}
        internal(app.store.audit(&json!({"timestamp":now(),"request_id":caller.1,"caller":p.id,"tenant":p.tenant,"operation":operation,"key_id":id,"key_version":1,"state":"started"})))?;
        let mutation = matches!(operation, "create" | "rotate" | "register-public" | "disable" | "delete");
        let completion = internal(crate::audit::Completion::new(json!({"request_id":caller.1,"caller":p.id,"tenant":p.tenant,"operation":operation,"state":"completed","status":200})))?;
        let result = if !p.operations.contains(operation) { Err(StatusCode::FORBIDDEN) } else { f(&app,p,&completion) };
        if mutation && result.is_ok() && !completion.committed() { return Err(StatusCode::SERVICE_UNAVAILABLE); }
        let completed=json!({"timestamp":now(),"request_id":caller.1,"caller":p.id,"tenant":p.tenant,"operation":operation,"key_id":id.as_ref().map(|s|json!(s)).or_else(||result.as_ref().ok().and_then(|v|v.get("key_id").cloned())),"key_version":1,"state":"completed","status":result.as_ref().map(|_|200u16).unwrap_or_else(|s|s.as_u16()),"profile_revision":result.as_ref().ok().and_then(|v|v.get("profile_revision")),"profile_id":result.as_ref().ok().and_then(|v|v.get("profile_id"))});
        if !mutation || result.is_err() {
            let mut completed = completed;
            // A failed request is not evidence that an uncertain consensus commit rolled back.
            if mutation { completed["state"] = json!("request_failed"); }
            internal(app.store.audit(&completed))?;
        }
        if result.is_ok() {eprintln!("{}", json!({"timestamp":now(),"request_id":caller.1,"caller":p.id,"tenant":p.tenant,"operation":operation,"key_id":id,"outcome":"allowed"}));}
        result
        };
        internal(app.operation_lock.run(
            &app.store,
            lock_id.as_deref().map(|id| (p.tenant.as_str(), id)),
            matches!(operation, "disable" | "delete" | "rotate" | "register-public"),
            execute,
        ))?
    }).await;
    match result {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(s)) => error(
            s,
            match s {
                StatusCode::FORBIDDEN => "forbidden",
                StatusCode::UNAUTHORIZED => "unauthorized",
                StatusCode::NOT_FOUND => "not_found",
                StatusCode::CONFLICT => "key_disabled",
                StatusCode::BAD_REQUEST => "invalid_request",
                StatusCode::SERVICE_UNAVAILABLE if !state.store.is_available() => "sealed",
                _ => "operation_failed",
            },
        ),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "operation_failed"),
    }
}
fn internal<T>(r: Result<T, &'static str>) -> Result<T, StatusCode> {
    r.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}
fn decode(s: &str) -> Result<Zeroizing<Vec<u8>>, StatusCode> {
    B64.decode(s)
        .map(Zeroizing::new)
        .map_err(|_| StatusCode::BAD_REQUEST)
}
fn key(
    app: &App,
    p: &Principal,
    id: &str,
    operation: &str,
) -> Result<crate::store::Record, StatusCode> {
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StatusCode::NOT_FOUND);
    }
    let r = app.store.load(&p.tenant, id).map_err(|e| {
        if e == "not found" {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        }
    })?;
    if !authorized(p, operation, &r.metadata.profile.id) {
        return Err(StatusCode::FORBIDDEN);
    }
    if crypto_operation(operation)
        && !app
            .registry
            .security_policy
            .allows(&r.metadata.profile.algorithm)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if r.disabled
        && ![
            "public-key",
            "disable",
            "delete",
            "rotate",
            "verify",
            "verify-digest",
        ]
        .contains(&operation)
    {
        return Err(StatusCode::CONFLICT);
    }
    if crypto_operation(operation) && !r.metadata.profile.permits(operation) {
        return Err(StatusCode::FORBIDDEN);
    }
    if r.metadata.profile.effective_key_custody() == KeyCustody::Customer && !r.secret.is_empty() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    internal(app.store.audit(&json!({"timestamp":now(),"caller":p.id,"tenant":p.tenant,"operation":operation,"key_id":id,"key_version":1,"state":"key_authorized","profile_id":r.metadata.profile.id,"profile_revision":r.metadata.profile.revision})))?;
    Ok(r)
}
fn metadata(m: &KeyMetadata, disabled: bool) -> Value {
    let profile = &m.profile;
    let signing_format = match profile.effective_data_policy() {
        DataPolicy::ServerMessage => Some("purpose-json-v1"),
        DataPolicy::DigestOnly => Some(digest::FORMAT),
        DataPolicy::LocalEncryption => None,
    };
    json!({"api_version":"v1","key_id":m.id,"key_version":1,"profile_id":profile.id,"profile_revision":profile.revision,"profile_configuration":profile,"algorithm":profile.algorithm,"public_key":B64.encode(&m.public_key),"public_key_fingerprint_sha384":hex(&Sha384::digest(&m.public_key)),"context":profile.context,"created_at":m.created_at,"disabled":disabled,"replaces":m.replaces,
        "data_policy":profile.effective_data_policy(),"key_custody":profile.effective_key_custody(),"digest_algorithm":profile.digest_algorithm,"signature_format":signing_format,"encryption_parameters":profile.encryption_parameters(),
        "data_handling":{"plaintext_accepted_for_signing":profile.effective_data_policy()==DataPolicy::ServerMessage,"bulk_data_encryption":"customer-side-only","service_holds_private_key":profile.effective_key_custody()==KeyCustody::Service,"service_can_decapsulate":profile.algorithm.is_kem() && profile.effective_key_custody()==KeyCustody::Service,"server_encapsulation_exposes_shared_secret_to_service":profile.algorithm.is_kem()}})
}

async fn profiles(
    State(app): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
) -> Response {
    work(app, c, "profiles", None, |a, p, _completion| {
        let visible: Vec<_> = a.registry.profiles.iter().filter(|v| p.profiles.contains(&v.id)).collect();
        let catalog: Vec<_> = visible.iter().map(|v| json!({
            "profile": v, "description": v.description(),
            "usage_guidance": a.registry.guidance_for(v),
            "document_plaintext_received": v.permits("sign") || v.permits("verify"),
            "capabilities": v.algorithm.descriptor(),
            "available": a.registry.security_policy.allows(&v.algorithm),
            "active": a.registry.active.get(&v.id) == Some(&v.revision)
        })).collect();
        Ok(json!({"api_version":"v1", "security_policy":a.registry.security_policy,
            "module_validation":"not-established", "catalog":catalog,
            "profiles":visible.iter().filter(|v| a.registry.security_policy.allows(&v.algorithm)).collect::<Vec<_>>(),
            "archived_profiles":visible.iter().filter(|v| !a.registry.security_policy.allows(&v.algorithm)).collect::<Vec<_>>(),
            "active":a.registry.active.iter().filter(|(id,_)|p.profiles.contains(*id)).collect::<std::collections::BTreeMap<_,_>>() }))
    }).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    profile_id: String,
    profile_revision: Option<u32>,
}
fn create_key(
    a: &App,
    p: &Principal,
    req: Create,
    replaces: Option<String>,
    completion: &crate::audit::Completion,
) -> Result<Value, StatusCode> {
    if !p.profiles.contains(&req.profile_id) {
        return Err(StatusCode::FORBIDDEN);
    }
    let profile = a
        .registry
        .resolve(&req.profile_id, req.profile_revision)
        .ok_or(StatusCode::BAD_REQUEST)?
        .clone();
    if profile.effective_key_custody() == KeyCustody::Customer {
        return Err(StatusCode::BAD_REQUEST);
    }
    let started = Instant::now();
    let (public_key, secret) = internal(crypto::generate(&profile.algorithm))?;
    eprintln!(
        "{}",
        json!({"measurement":"keygen","elapsed_us":started.elapsed().as_micros()})
    );
    let m = KeyMetadata {
        id: hex(&internal(crypto::random::<16>())?),
        tenant: p.tenant.clone(),
        profile,
        public_key,
        created_at: now(),
        replaces,
    };
    let response = metadata(&m, false);
    internal(a.store.insert_audited(m, &secret, completion))?;
    Ok(response)
}
async fn create(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Json(req): Json<Create>,
) -> Response {
    work(a, c, "create", None, move |a, p, _completion| {
        create_key(a, p, req, None, _completion)
    })
    .await
}
async fn rotate(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
    Json(req): Json<Create>,
) -> Response {
    work(
        a,
        c,
        "rotate",
        Some(id.clone()),
        move |a, p, _completion| {
            key(a, p, &id, "rotate")?;
            create_key(a, p, req, Some(id), _completion)
        },
    )
    .await
}
async fn public_key(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
) -> Response {
    work(
        a,
        c,
        "public-key",
        Some(id.clone()),
        move |a, p, _completion| {
            let r = key(a, p, &id, "public-key")?;
            Ok(metadata(&r.metadata, r.disabled))
        },
    )
    .await
}
async fn disable(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
) -> Response {
    work(
        a,
        c,
        "disable",
        Some(id.clone()),
        move |a, p, _completion| {
            key(a, p, &id, "disable")?;
            internal(a.store.disable_audited(&p.tenant, &id, _completion))?;
            Ok(json!({"api_version":"v1","disabled":true}))
        },
    )
    .await
}
async fn delete(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
) -> Response {
    work(
        a,
        c,
        "delete",
        Some(id.clone()),
        move |a, p, _completion| {
            let r = key(a, p, &id, "delete")?;
            if !r.disabled {
                return Err(StatusCode::CONFLICT);
            }
            internal(a.store.delete_audited(&p.tenant, &id, _completion))?;
            Ok(json!({"api_version":"v1","deleted":true}))
        },
    )
    .await
}
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Message {
    message: String,
}
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Verify {
    message: String,
    signature: String,
}
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Ciphertext {
    ciphertext: String,
}
fn message(s: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, StatusCode> {
    let b = decode(s)?;
    if b.len() > max {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(b)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PurposeMessage<'a> {
    purpose: &'a str,
    #[serde(borrow)]
    payload: &'a serde_json::value::RawValue,
}
fn purpose_message(
    s: &str,
    profile: &crate::profile::Profile,
) -> Result<Zeroizing<Vec<u8>>, StatusCode> {
    let bytes = message(s, profile.max_message_bytes)?;
    let envelope: PurposeMessage =
        serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    if envelope.purpose != profile.context || envelope.payload.get() == "null" {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(bytes)
}
async fn sign(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
    Json(req): Json<Message>,
) -> Response {
    work(a,c,"sign",Some(id.clone()),move |a,p,_completion| { let r=key(a,p,&id,"sign")?; if r.metadata.profile.algorithm.is_kem() {return Err(StatusCode::BAD_REQUEST)} let msg=purpose_message(&req.message,&r.metadata.profile)?; let sig=internal(crypto::sign_for(&r.metadata.profile.algorithm, &r.secret,&msg,r.metadata.profile.context.as_bytes()))?; Ok(json!({"api_version":"v1","key_id":id,"profile_revision":r.metadata.profile.revision,"signature":B64.encode(sig)})) }).await
}
async fn verify(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
    Json(req): Json<Verify>,
) -> Response {
    work(
        a,
        c,
        "verify",
        Some(id.clone()),
        move |a, p, _completion| {
            let r = key(a, p, &id, "verify")?;
            if r.metadata.profile.algorithm.is_kem() {
                return Err(StatusCode::BAD_REQUEST);
            }
            let msg = purpose_message(&req.message, &r.metadata.profile)?;
            let sig = decode(&req.signature)?;
            let valid = crypto::verify_for(
                &r.metadata.profile.algorithm,
                &r.metadata.public_key,
                &msg,
                &sig,
                r.metadata.profile.context.as_bytes(),
            )
            .map_err(|_| StatusCode::BAD_REQUEST)?;
            Ok(json!({"api_version":"v1","valid":valid}))
        },
    )
    .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}
async fn encapsulate(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if !body.is_empty() && serde_json::from_slice::<Empty>(&body).is_err() {
        return error(StatusCode::BAD_REQUEST, "invalid_request");
    }

    work(a, c, "encapsulate", Some(id.clone()), move |a, p, _completion| {
        let r = key(a, p, &id, "encapsulate")?;
        if !r.metadata.profile.algorithm.is_kem() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let (ct, ss) = internal(crypto::encapsulate_for(&r.metadata.profile.algorithm, &r.metadata.public_key))?;
        Ok(json!({"api_version":"v1","key_id":id,"profile_id":r.metadata.profile.id,"profile_revision":r.metadata.profile.revision,"profile_configuration":r.metadata.profile,"encryption_parameters":r.metadata.profile.encryption_parameters(),"ciphertext":B64.encode(ct),"shared_secret":B64.encode(&*ss)}))
    })
    .await
}
async fn decapsulate(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
    Json(req): Json<Ciphertext>,
) -> Response {
    work(a, c, "decapsulate", Some(id.clone()), move |a, p, _completion| {
        let r = key(a, p, &id, "decapsulate")?;
        if !r.metadata.profile.algorithm.is_kem() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let ct = decode(&req.ciphertext)?;
        if Some(ct.len()) != r.metadata.profile.algorithm.descriptor().ciphertext_bytes {
            return Err(StatusCode::BAD_REQUEST);
        }
        let ss = internal(crypto::decapsulate_for(&r.metadata.profile.algorithm, &r.secret, &ct))?;
        Ok(json!({"api_version":"v1","key_id":id,"profile_id":r.metadata.profile.id,"profile_revision":r.metadata.profile.revision,"profile_configuration":r.metadata.profile,"encryption_parameters":r.metadata.profile.encryption_parameters(),"shared_secret":B64.encode(&*ss)}))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterPublic {
    profile_id: String,
    profile_revision: Option<u32>,
    public_key: String,
    replaces: Option<String>,
}
async fn register_public(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Json(req): Json<RegisterPublic>,
) -> Response {
    work(
        a,
        c,
        "register-public",
        req.replaces.clone(),
        move |a, p, _completion| {
            if !p.profiles.contains(&req.profile_id) {
                return Err(StatusCode::FORBIDDEN);
            }
            let profile = a
                .registry
                .resolve(&req.profile_id, req.profile_revision)
                .ok_or(StatusCode::BAD_REQUEST)?
                .clone();
            if !profile.algorithm.is_kem()
                || profile.effective_key_custody() != KeyCustody::Customer
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            if let Some(id) = &req.replaces {
                if !p.operations.contains("rotate") {
                    return Err(StatusCode::FORBIDDEN);
                }
                key(a, p, id, "rotate")?;
            }
            if req.public_key.len()
                > profile.algorithm.descriptor().public_key_bytes.div_ceil(3) * 4
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let public_key = decode(&req.public_key)?;
            crypto::validate_public_for(&profile.algorithm, &public_key)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            let m = KeyMetadata {
                id: hex(&internal(crypto::random::<16>())?),
                tenant: p.tenant.clone(),
                profile,
                public_key: public_key.to_vec(),
                created_at: now(),
                replaces: req.replaces,
            };
            let response = metadata(&m, false);
            // Authenticated public-only record: no private key is generated, imported, or retained.
            internal(a.store.insert_audited(m, &[], _completion))?;
            Ok(response)
        },
    )
    .await
}
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct DigestRequest {
    digest: String,
}
#[derive(Deserialize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct DigestVerifyRequest {
    digest: String,
    signature: String,
}
struct DigestInput {
    digest: Zeroizing<Vec<u8>>,
    signing_input: Zeroizing<Vec<u8>>,
}
fn digest_input(r: &crate::store::Record, encoded: &str) -> Result<DigestInput, StatusCode> {
    if encoded.len() > 88 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let value = decode(encoded)?;
    let input = digest::signing_input(&r.metadata.profile, &r.metadata.id, &value)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(DigestInput {
        digest: value,
        signing_input: Zeroizing::new(input),
    })
}
async fn sign_digest(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
    Json(req): Json<DigestRequest>,
) -> Response {
    work(a,c,"sign-digest",Some(id.clone()),move |a,p,_completion| {
        let r=key(a,p,&id,"sign-digest")?;
        let DigestInput{digest:value,signing_input:input}=digest_input(&r,&req.digest)?;
        let signature=internal(crypto::sign_for(&r.metadata.profile.algorithm, &r.secret,&input,r.metadata.profile.context.as_bytes()))?;
        Ok(json!({"api_version":"v1","key_id":id,"profile_id":r.metadata.profile.id,"profile_revision":r.metadata.profile.revision,"profile_configuration":r.metadata.profile,"algorithm":r.metadata.profile.algorithm,"signature_format":digest::FORMAT,"digest_algorithm":r.metadata.profile.digest_algorithm,"digest":B64.encode(&*value),"signing_input":B64.encode(&*input),"signature":B64.encode(signature)}))
    }).await
}
async fn verify_digest(
    State(a): State<Arc<App>>,
    axum::Extension(c): axum::Extension<Caller>,
    Path(id): Path<String>,
    Json(req): Json<DigestVerifyRequest>,
) -> Response {
    work(a,c,"verify-digest",Some(id.clone()),move |a,p,_completion| {
        let r=key(a,p,&id,"verify-digest")?;
        let DigestInput{signing_input:input,..}=digest_input(&r,&req.digest)?;
        if req.signature.len() > r.metadata.profile.algorithm.descriptor().signature_bytes.unwrap_or(0).div_ceil(3) * 4 {return Err(StatusCode::BAD_REQUEST);}
        let signature=decode(&req.signature)?;
        let valid=crypto::verify_for(&r.metadata.profile.algorithm, &r.metadata.public_key,&input,&signature,r.metadata.profile.context.as_bytes()).map_err(|_|StatusCode::BAD_REQUEST)?;
        Ok(json!({"api_version":"v1","key_id":id,"profile_id":r.metadata.profile.id,"profile_revision":r.metadata.profile.revision,"profile_configuration":r.metadata.profile,"signature_format":digest::FORMAT,"valid":valid}))
    }).await
}

async fn whoami(
    State(app): State<Arc<App>>,
    axum::Extension(caller): axum::Extension<Caller>,
) -> Response {
    if !app.identities.revalidate(&caller.2) {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    Json(json!({"api_version":"v1","identity":caller.2.id,"kind":"workload","credential_id":caller.2.credential_id,"expires_at":caller.2.expires_at})).into_response()
}

#[cfg(test)]
mod telemetry_tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;
    #[tokio::test]
    async fn final_majority_gate_honors_the_remaining_request_deadline() {
        let timeout = Err((StatusCode::REQUEST_TIMEOUT, "request_timeout"));
        assert_eq!(
            response_preflight(tokio::time::Instant::now(), async { Ok(()) }).await,
            timeout
        );
        assert_eq!(
            response_preflight(
                tokio::time::Instant::now() + Duration::from_millis(5),
                std::future::pending::<Result<(), &'static str>>()
            )
            .await,
            timeout
        );
        assert_eq!(
            response_preflight(
                tokio::time::Instant::now() + Duration::from_secs(1),
                async { Ok(()) }
            )
            .await,
            Ok(())
        );
        assert_eq!(
            response_preflight(
                tokio::time::Instant::now() + Duration::from_secs(1),
                async { Err("no majority") }
            )
            .await,
            Err((StatusCode::SERVICE_UNAVAILABLE, "unavailable"))
        );
    }

    #[tokio::test]
    async fn canceled_http_handler_releases_observation_without_claiming_a_response() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("telemetry.sqlite");
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()
                ["registry"]
                .clone(),
        )
        .unwrap();
        let store = Store::open(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            crate::test_support::identity(&path),
        )
        .unwrap();
        let app = Arc::new(App {
            store,
            registry,
            identities: Default::default(),
            principals: vec![],
            capacity: Arc::new(Semaphore::new(1)),
            http_capacity: Arc::new(Semaphore::new(1)),
            operation_lock: Default::default(),
        });
        let entered = Arc::new(tokio::sync::Notify::new());
        let signal = entered.clone();
        let routes = Router::new()
            .route(
                "/slow",
                get(move || async move {
                    signal.notify_one();
                    std::future::pending::<Response>().await
                }),
            )
            .layer(middleware::from_fn_with_state(
                app.clone(),
                observe_customer,
            ));
        let request = Request::builder().uri("/slow").body(Body::empty()).unwrap();
        let client = tokio::spawn(async move { routes.oneshot(request).await });
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        assert_eq!(app.store.customer_metrics.snapshot().in_flight, 1);
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        let sample = app.store.customer_metrics.snapshot();
        assert_eq!(sample.requests_started_total, 1);
        assert_eq!(sample.handlers_abandoned_total, 1);
        assert_eq!(sample.responses_completed_total, 0);
        assert_eq!(sample.completed_duration_cumulative_buckets, [0; 8]);
        assert_eq!(sample.in_flight, 0);
    }
}
