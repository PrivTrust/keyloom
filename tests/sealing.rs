use axum::{
    body::{Body, Bytes},
    http::{Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use http_body_util::BodyExt;
use pqc_service::{
    api::{self, App, Principal},
    operator::{self, Operator},
    profile::Registry,
    store::Store,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use std::{
    sync::{mpsc, Arc, Mutex},
    time::{Duration, Instant},
};
use tower::ServiceExt;
const CLIENT: &str = "sealed-client-token-00000000000000001";
const OPERATOR: &str = "sealed-operator-token-000000000000001";
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()["registry"]
            .clone(),
    )
    .unwrap()
}
fn build(path: &std::path::Path) -> (Arc<App>, Router, Router) {
    let registry = registry();
    let principal = Principal {
        id: "client".into(),
        tenant: "tenant".into(),
        token_hash: Sha384::digest(CLIENT.as_bytes()).into(),
        operations: [
            "profiles",
            "create",
            "public-key",
            "encapsulate",
            "decapsulate",
            "rotate",
            "disable",
            "delete",
        ]
        .map(str::to_owned)
        .into(),
        profiles: registry.profiles.iter().map(|p| p.id.clone()).collect(),
        requests_per_minute: 1000,
        window: Mutex::new((Instant::now(), 0)),
    };
    let app = Arc::new(App {
        store: Store::sealed(path, &registry).unwrap(),
        registry,
        principals: vec![principal],
        capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        http_capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        operation_lock: Default::default(),
    });
    let data = api::router(app.clone());
    let controls = operator::router(
        app.clone(),
        Arc::new(Operator::new(OPERATOR.as_bytes()).unwrap()),
    );
    (app, data, controls)
}
fn fixture() -> (tempfile::TempDir, Arc<App>, Router, Router) {
    let dir = tempfile::tempdir().unwrap();
    let (app, data, control) = build(&dir.path().join("keys.sqlite"));
    (dir, app, data, control)
}
async fn call(
    router: &Router,
    token: &str,
    method: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    response(router.clone().oneshot(request).await.unwrap()).await
}
async fn response(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}
async fn unlock(control: &Router, initialize: bool) -> (StatusCode, Value) {
    call(
        control,
        OPERATOR,
        "POST",
        "/v1/system/unseal",
        json!({"wrapping_key":B64.encode([7;32]),"initialize":initialize}),
    )
    .await
}
async fn seal(control: &Router) -> (StatusCode, Value) {
    call(control, OPERATOR, "POST", "/v1/system/seal", json!({})).await
}
async fn create(data: &Router) -> Value {
    let (s, v) = call(
        data,
        CLIENT,
        "POST",
        "/v1/keys",
        json!({"profile_id":"encryption-aes-sha384"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}
struct MustNotRead;
impl http_body::Body for MustNotRead {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        panic!("sealed or unauthorized request body was read")
    }
}
#[tokio::test]
async fn sealed_startup_authenticates_control_and_denies_data_before_reading_body() {
    let (_dir, app, data, control) = fixture();
    assert!(!app.store.is_available());
    assert!(!app.store.initialized());
    let (s, v) = call(&control, OPERATOR, "GET", "/v1/system/status", json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["state"], "sealed");
    assert_eq!(v["initialized"], false);
    let request = Request::builder()
        .method("POST")
        .uri("/v1/keys")
        .header("authorization", format!("Bearer {CLIENT}"))
        .header("content-type", "application/json")
        .body(Body::new(MustNotRead))
        .unwrap();
    let (s, v) = response(data.clone().oneshot(request).await.unwrap()).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["error"], "sealed");
    let request = Request::builder()
        .method("POST")
        .uri("/v1/system/unseal")
        .header("authorization", format!("Bearer {CLIENT}"))
        .header("content-type", "application/json")
        .body(Body::new(MustNotRead))
        .unwrap();
    assert_eq!(
        control.clone().oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&data, OPERATOR, "GET", "/v1/profiles", json!({}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&control, OPERATOR, "GET", "/v1/keys", json!({}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}
#[tokio::test]
async fn initialization_unseal_reseal_wrong_key_and_reopen_keep_existing_keys() {
    let (_dir, app, data, control) = fixture();
    assert_eq!(unlock(&control, false).await.0, StatusCode::CONFLICT);
    assert!(!app.store.initialized());
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let key = create(&data).await;
    let id = key["key_id"].as_str().unwrap();
    assert_eq!(unlock(&control, false).await.0, StatusCode::CONFLICT);
    assert_eq!(
        call(&data, CLIENT, "GET", "/v1/system/status", json!({}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (s, v) = seal(&control).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["sealed"], true);
    assert!(app.store.load("tenant", id).is_err());
    assert_eq!(
        call(&data, CLIENT, "GET", &format!("/v1/keys/{id}"), json!({}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(unlock(&control, true).await.0, StatusCode::CONFLICT);
    assert_eq!(
        call(
            &control,
            OPERATOR,
            "POST",
            "/v1/system/unseal",
            json!({"wrapping_key":B64.encode([9;32])})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert!(!app.store.is_available());
    assert!(app.store.load("tenant", id).is_err());
    assert_eq!(unlock(&control, false).await.0, StatusCode::OK);
    let (s, reopened) = call(&data, CLIENT, "GET", &format!("/v1/keys/{id}"), json!({})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        reopened["profile_configuration"],
        key["profile_configuration"]
    );
    assert_eq!(seal(&control).await.0, StatusCode::OK);
    assert_eq!(seal(&control).await.0, StatusCode::OK);
}
#[tokio::test]
async fn restart_requires_manual_unseal_even_for_initialized_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    let (app, data, control) = build(&path);
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let key = create(&data).await;
    drop(data);
    drop(control);
    drop(app);
    let (app, data, control) = build(&path);
    assert!(!app.store.is_available());
    assert!(app.store.initialized());
    assert_eq!(
        call(&data, CLIENT, "GET", "/v1/profiles", json!({}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(unlock(&control, false).await.0, StatusCode::OK);
    assert_eq!(
        call(
            &data,
            CLIENT,
            "GET",
            &format!("/v1/keys/{}", key["key_id"].as_str().unwrap()),
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );
}
#[tokio::test]
async fn audit_failure_never_leaves_prepared_key_available_and_never_prevents_resealing() {
    let (dir, app, data, control) = fixture();
    let db = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    db.execute_batch("CREATE TRIGGER fail_key_verified BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.state')='key_verified' BEGIN SELECT RAISE(FAIL,'injected failure'); END;").unwrap();
    assert_eq!(
        unlock(&control, true).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(app.store.initialized());
    assert_eq!(app.store.state(), "sealed");
    assert!(!app.store.is_available());
    assert!(matches!(
        app.store.load("tenant", &"0".repeat(32)),
        Err("sealed")
    ));
    db.execute_batch("DROP TRIGGER fail_key_verified;").unwrap();
    assert_eq!(unlock(&control, false).await.0, StatusCode::OK);
    let key = create(&data).await;
    db.execute_batch("CREATE TRIGGER fail_seal BEFORE INSERT ON audit WHEN json_extract(NEW.event,'$.operation')='seal' BEGIN SELECT RAISE(FAIL,'injected failure'); END;").unwrap();
    assert_eq!(seal(&control).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(app.store.state(), "sealed");
    assert!(app
        .store
        .load("tenant", key["key_id"].as_str().unwrap())
        .is_err());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reseal_rejects_new_requests_and_waits_for_active_private_work() {
    let (_dir, app, data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let key = create(&data).await;
    let id = key["key_id"].as_str().unwrap().to_owned();
    let (started_rx, release, worker) = hold_operation(app.clone(), Some(id.clone()));
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let ctl = control.clone();
    let sealing = tokio::spawn(async move { seal(&ctl).await });
    wait_state(&app, "sealing").await;
    assert!(!sealing.is_finished());
    assert_eq!(
        call(
            &data,
            CLIENT,
            "POST",
            "/v1/keys",
            json!({"profile_id":"encryption-aes-sha384"})
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(unlock(&control, false).await.0, StatusCode::CONFLICT);
    release.send(()).unwrap();
    worker.join().unwrap();
    let (s, v) = tokio::time::timeout(Duration::from_secs(3), sealing)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["state"], "sealed");
    assert!(app.store.load("tenant", &id).is_err());
}
fn hold_operation(
    app: Arc<App>,
    id: Option<String>,
) -> (
    mpsc::Receiver<()>,
    mpsc::Sender<()>,
    std::thread::JoinHandle<()>,
) {
    let (started, started_rx) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let _gate = app.operation_lock.write().unwrap();
        let _record = id.map(|id| app.store.load("tenant", &id).unwrap());
        started.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    });
    (started_rx, release, worker)
}
async fn wait_state(app: &App, expected: &str) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while app.store.state() != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
struct NotifyBody {
    payload: Option<Bytes>,
    started: Option<mpsc::Sender<()>>,
}
impl http_body::Body for NotifyBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if let Some(tx) = self.started.take() {
            tx.send(()).unwrap();
        }
        std::task::Poll::Ready(self.payload.take().map(|v| Ok(http_body::Frame::data(v))))
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_queued_unseal_cannot_reopen_after_reseal() {
    let (_dir, app, _data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    assert_eq!(seal(&control).await.0, StatusCode::OK);
    let (started_rx, release, worker) = hold_operation(app.clone(), None);
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let (polled, polled_rx) = mpsc::channel();
    let payload = Bytes::from(json!({"wrapping_key":B64.encode([7;32])}).to_string());
    let request = Request::builder()
        .method("POST")
        .uri("/v1/system/unseal")
        .header("authorization", format!("Bearer {OPERATOR}"))
        .header("content-type", "application/json")
        .body(Body::new(NotifyBody {
            payload: Some(payload),
            started: Some(polled),
        }))
        .unwrap();
    let ctl = control.clone();
    let unsealing = tokio::spawn(async move { ctl.oneshot(request).await.unwrap() });
    polled_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let ctl = control.clone();
    let sealing = tokio::spawn(async move { seal(&ctl).await });
    wait_state(&app, "sealing").await;
    release.send(()).unwrap();
    worker.join().unwrap();
    assert_eq!(sealing.await.unwrap().0, StatusCode::OK);
    assert_eq!(unsealing.await.unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(app.store.state(), "sealed");
}
#[tokio::test]
async fn controlled_unwinding_fault_clears_access_and_requires_restart() {
    let (_dir, app, data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let key = create(&data).await;
    let id = key["key_id"].as_str().unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _gate = app.operation_lock.write().unwrap();
        let _fault = app.store.panic_guard();
        let _record = app.store.load("tenant", id).unwrap();
        panic!("injected crypto worker fault");
    }));
    assert!(result.is_err());
    assert_eq!(app.store.state(), "faulted");
    assert!(app.store.load("tenant", id).is_err());
    assert_eq!(
        call(&data, CLIENT, "GET", "/v1/profiles", json!({}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(unlock(&control, false).await.0, StatusCode::CONFLICT);
    assert_eq!(seal(&control).await.0, StatusCode::OK);
    assert_eq!(app.store.state(), "faulted");
}
#[tokio::test]
async fn operator_plane_works_when_customer_request_and_worker_capacity_are_exhausted() {
    let (_dir, app, _data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let _requests = app
        .http_capacity
        .clone()
        .try_acquire_many_owned(32)
        .unwrap();
    let _workers = app.capacity.clone().try_acquire_many_owned(32).unwrap();
    assert_eq!(
        call(&control, OPERATOR, "GET", "/v1/system/status", json!({}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(seal(&control).await.0, StatusCode::OK);
    assert!(!app.store.is_available());
}
#[tokio::test]
async fn explicit_shutdown_closes_admission_and_clears_private_access() {
    let (_dir, app, data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let key = create(&data).await;
    operator::shutdown(app.clone()).await;
    assert_eq!(app.store.state(), "shutdown");
    assert!(app
        .store
        .load("tenant", key["key_id"].as_str().unwrap())
        .is_err());
    assert_eq!(unlock(&control, false).await.0, StatusCode::CONFLICT);
}
#[tokio::test]
async fn malformed_and_oversized_unseal_inputs_are_not_reflected_or_applied() {
    let (_dir, app, _data, control) = fixture();
    for value in [
        json!({"wrapping_key":"private-invalid-marker"}),
        json!({"wrapping_key":B64.encode([7;31])}),
        json!({"wrapping_key":B64.encode([7;32]),"password":"private-invalid-marker"}),
    ] {
        let (s, v) = call(&control, OPERATOR, "POST", "/v1/system/unseal", value).await;
        assert!(s.is_client_error());
        assert!(!v.to_string().contains("private-invalid-marker"));
    }
    assert_eq!(
        call(
            &control,
            OPERATOR,
            "POST",
            "/v1/system/unseal",
            json!({"wrapping_key":"x".repeat(600)})
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(app.store.state(), "sealed");
    assert!(!app.store.initialized());
}

fn hold_shared_operation(
    app: Arc<App>,
    id: String,
) -> (
    mpsc::Receiver<()>,
    mpsc::Sender<()>,
    std::thread::JoinHandle<()>,
) {
    let (started, started_rx) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        app.operation_lock
            .run(&app.store, Some(("tenant", &id)), false, || {
                let _record = app.store.load("tenant", &id).unwrap();
                started.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            })
            .unwrap();
    });
    (started_rx, release, worker)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shared_crypto_runs_in_parallel_but_key_disable_waits_for_private_work() {
    let (_dir, app, data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let id = create(&data).await["key_id"].as_str().unwrap().to_owned();
    let (started, release, worker) = hold_shared_operation(app.clone(), id.clone());
    started.recv_timeout(Duration::from_secs(2)).unwrap();
    let parallel = tokio::time::timeout(
        Duration::from_secs(2),
        call(
            &data,
            CLIENT,
            "POST",
            &format!("/v1/keys/{id}/encapsulate"),
            json!({}),
        ),
    )
    .await;
    assert_eq!(parallel.unwrap().0, StatusCode::OK);
    let api = data.clone();
    let path = format!("/v1/keys/{id}/disable");
    let mut disabling =
        tokio::spawn(async move { call(&api, CLIENT, "POST", &path, json!({})).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut disabling)
            .await
            .is_err()
    );
    assert!(!app.store.load("tenant", &id).unwrap().disabled);
    release.send(()).unwrap();
    worker.join().unwrap();
    assert_eq!(disabling.await.unwrap().0, StatusCode::OK);
    assert_eq!(
        call(
            &data,
            CLIENT,
            "POST",
            &format!("/v1/keys/{id}/encapsulate"),
            json!({})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reseal_drains_every_parallel_reader_before_clearing_keys() {
    let (_dir, app, data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let id = create(&data).await["key_id"].as_str().unwrap().to_owned();
    let (one, release_one, worker_one) = hold_shared_operation(app.clone(), id.clone());
    let (two, release_two, worker_two) = hold_shared_operation(app.clone(), id.clone());
    one.recv_timeout(Duration::from_secs(2)).unwrap();
    two.recv_timeout(Duration::from_secs(2)).unwrap();
    let sealing = tokio::spawn(async move { seal(&control).await });
    wait_state(&app, "sealing").await;
    assert!(!sealing.is_finished());
    release_one.send(()).unwrap();
    worker_one.join().unwrap();
    assert!(!sealing.is_finished());
    assert!(app.store.load("tenant", &id).is_ok());
    release_two.send(()).unwrap();
    worker_two.join().unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), sealing)
            .await
            .unwrap()
            .unwrap()
            .0,
        StatusCode::OK
    );
    assert!(app.store.load("tenant", &id).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parallel_worker_panic_faults_admission_then_drains_other_private_work() {
    let (_dir, app, data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let id = create(&data).await["key_id"].as_str().unwrap().to_owned();
    let (started, release, worker) = hold_shared_operation(app.clone(), id.clone());
    started.recv_timeout(Duration::from_secs(2)).unwrap();
    let a = app.clone();
    let key_id = id.clone();
    let fault = std::thread::spawn(move || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = a
                .operation_lock
                .run(&a.store, Some(("tenant", &key_id)), false, || {
                    let _record = a.store.load("tenant", &key_id).unwrap();
                    panic!("injected parallel crypto fault");
                });
        }))
        .is_err()
    });
    wait_state(&app, "faulted").await;
    assert!(!fault.is_finished());
    assert!(app.store.load("tenant", &id).is_ok());
    assert_eq!(
        call(&data, CLIENT, "GET", "/v1/profiles", json!({}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    release.send(()).unwrap();
    worker.join().unwrap();
    assert!(fault.join().unwrap());
    assert!(app.store.load("tenant", &id).is_err());
    assert_eq!(unlock(&control, false).await.0, StatusCode::CONFLICT);
    assert_eq!(seal(&control).await.0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_parallel_panics_do_not_deadlock_fault_draining() {
    let (_dir, app, data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let id = create(&data).await["key_id"].as_str().unwrap().to_owned();
    let (started, started_rx) = mpsc::channel();
    let (done, done_rx) = mpsc::channel();
    let mut releases = Vec::new();
    let mut workers = Vec::new();
    for _ in 0..2 {
        let a = app.clone();
        let key_id = id.clone();
        let started = started.clone();
        let done = done.clone();
        let (release, release_rx) = mpsc::channel();
        releases.push(release);
        workers.push(std::thread::spawn(move || {
            let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = a
                    .operation_lock
                    .run(&a.store, Some(("tenant", &key_id)), false, || {
                        let _record = a.store.load("tenant", &key_id).unwrap();
                        started.send(()).unwrap();
                        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        panic!("injected simultaneous worker fault");
                    });
            }))
            .is_err();
            done.send(failed).unwrap();
        }));
    }
    for _ in 0..2 {
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    for release in releases {
        release.send(()).unwrap();
    }
    for _ in 0..2 {
        assert!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap());
    }
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(app.store.state(), "faulted");
    assert!(app.store.load("tenant", &id).is_err());
}
