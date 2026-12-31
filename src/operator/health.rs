//! Minimal probes on the private Unix socket. Filesystem access is their
//! authorization boundary; they disclose neither identity nor ceremony state.
use crate::api::App;
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde_json::json;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Default)]
struct Metrics {
    live: AtomicU64,
    live_unavailable: AtomicU64,
    ready: AtomicU64,
    ready_completed: AtomicU64,
    ready_unavailable: AtomicU64,
    busy: AtomicU64,
    timeouts: AtomicU64,
    worker_errors: AtomicU64,
    ready_duration: AtomicU64,
}
fn add(counter: &AtomicU64, value: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
        Some(old.saturating_add(value))
    });
}
impl Metrics {
    fn ready_response(&self, okay: bool, started: Instant) -> Response {
        add(&self.ready_completed, 1);
        if !okay {
            add(&self.ready_unavailable, 1);
        }
        add(
            &self.ready_duration,
            started.elapsed().as_micros().min(u64::MAX as u128) as u64,
        );
        response(okay, "ready")
    }
}

#[derive(Clone)]
struct Probes {
    app: Arc<App>,
    capacity: Arc<tokio::sync::Semaphore>,
    metrics: Arc<Metrics>,
    started: Instant,
}

pub(super) fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/system/health/live", get(live))
        .route("/v1/system/health/ready", get(ready))
        .route("/v1/system/health/leader-ready", get(leader_ready))
        .route("/v1/system/health/read-ready", get(read_ready))
        .route("/v1/system/health/metrics", get(metrics))
        .with_state(Probes {
            app,
            capacity: Arc::new(tokio::sync::Semaphore::new(1)),
            metrics: Arc::new(Metrics::default()),
            started: Instant::now(),
        })
}

fn response(ok: bool, field: &str) -> Response {
    let mut response = (
        if ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(json!({"api_version":"v1", field:ok})),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    response
}

async fn live(State(probes): State<Probes>) -> Response {
    // A sealed or storage-faulted process is still alive. Restarting it cannot
    // supply a missing quorum of shares or repair persistent storage.
    add(&probes.metrics.live, 1);
    let okay = probes.app.store.state() != "shutdown";
    if !okay {
        add(&probes.metrics.live_unavailable, 1);
    }
    response(okay, "live")
}

async fn ready(State(probes): State<Probes>) -> Response {
    check_ready(probes, false, true).await
}

async fn read_ready(State(probes): State<Probes>) -> Response {
    check_ready(probes, false, false).await
}

async fn leader_ready(State(probes): State<Probes>) -> Response {
    check_ready(probes, true, false).await
}

async fn check_ready(probes: Probes, leader_only: bool, customer: bool) -> Response {
    let started = Instant::now();
    add(&probes.metrics.ready, 1);
    if !probes.app.store.is_available() {
        return probes.metrics.ready_response(false, started);
    }
    let Ok(probe) = probes.capacity.clone().try_acquire_owned() else {
        add(&probes.metrics.busy, 1);
        return probes.metrics.ready_response(false, started);
    };
    let Ok(worker) = probes.app.capacity.clone().try_acquire_owned() else {
        add(&probes.metrics.busy, 1);
        return probes.metrics.ready_response(false, started);
    };
    let app = probes.app;
    let checked = tokio::task::spawn_blocking(move || {
        // Retain permits in the worker even if its HTTP timeout expires. At
        // most one blocking probe can remain outstanding for this router.
        let (_probe, _worker) = (probe, worker);
        let custody = app.store.custody_stamp();
        let consensus = if leader_only {
            app.store.probe_consensus()
        } else {
            app.store.probe_consensus_mode(false)
        };
        if !consensus {
            return false;
        }
        if customer
            && app
                .store
                .cluster()
                .is_some_and(|node| !node.customer_ready())
        {
            return false;
        }
        if app.store.cluster().is_some() && app.identities.sync_cluster(&app.store).is_err() {
            return false;
        }
        app.store.probe_ready() && custody == app.store.custody_stamp()
    });
    let okay = match tokio::time::timeout(Duration::from_secs(6), checked).await {
        Ok(Ok(okay)) => okay,
        Ok(Err(_)) => {
            add(&probes.metrics.worker_errors, 1);
            false
        }
        Err(_) => {
            add(&probes.metrics.timeouts, 1);
            false
        }
    };
    probes.metrics.ready_response(okay, started)
}

async fn metrics(State(probes): State<Probes>) -> Response {
    // Only fixed process-local counters. No database access, consensus probe,
    // identity lookup, dynamic label, credential or customer identifier.
    let m = &probes.metrics;
    let counters = [
        ("live_requests_total", m.live.load(Ordering::Relaxed)),
        (
            "live_unavailable_total",
            m.live_unavailable.load(Ordering::Relaxed),
        ),
        ("readiness_requests_total", m.ready.load(Ordering::Relaxed)),
        (
            "readiness_completed_total",
            m.ready_completed.load(Ordering::Relaxed),
        ),
        (
            "readiness_unavailable_total",
            m.ready_unavailable.load(Ordering::Relaxed),
        ),
        ("readiness_busy_total", m.busy.load(Ordering::Relaxed)),
        (
            "readiness_timeouts_total",
            m.timeouts.load(Ordering::Relaxed),
        ),
        (
            "readiness_worker_errors_total",
            m.worker_errors.load(Ordering::Relaxed),
        ),
        (
            "readiness_duration_microseconds_total",
            m.ready_duration.load(Ordering::Relaxed),
        ),
    ];
    let customer = probes.app.store.customer_metrics.snapshot();
    let logical = probes.app.store.logical_metrics.snapshot();
    let saturated = counters.iter().any(|(_, value)| *value == u64::MAX)
        || customer.counter_saturated
        || logical.counter_saturated;
    let mut fields = serde_json::Map::new();
    for (name, value) in counters {
        fields.insert(name.into(), value.into());
    }
    fields.insert(
        "monitor_uptime_seconds".into(),
        probes.started.elapsed().as_secs().into(),
    );
    fields.insert(
        "readiness_outstanding".into(),
        (1_usize.saturating_sub(probes.capacity.available_permits())).into(),
    );
    fields.insert(
        "worker_permits_available".into(),
        probes.app.capacity.available_permits().into(),
    );
    let mut response = Json(
        json!({"api_version":"v1", "snapshot":"process_local_nonatomic",
        "counter_saturated":saturated, "metrics":fields, "customer_http":customer,
        "logical_state":logical}),
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{profile::Registry, store::Store};
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    fn fixture() -> (tempfile::TempDir, Arc<App>) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("health.sqlite");
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        let store = Store::open(
            &path,
            zeroize::Zeroizing::new([7; 32]),
            &registry,
            crate::test_support::identity(&path),
        )
        .unwrap();
        let app = Arc::new(App {
            store,
            registry,
            principals: Vec::new(),
            capacity: Arc::new(tokio::sync::Semaphore::new(2)),
            http_capacity: Arc::new(tokio::sync::Semaphore::new(2)),
            operation_lock: Default::default(),
            identities: Default::default(),
        });
        (root, app)
    }
    async fn get(router: &Router, path: &str) -> (StatusCode, serde_json::Value) {
        let response = router
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let code = response.status();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()["x-content-type-options"], "nosniff");
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (code, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn health_metrics_are_private_fixed_and_do_not_mutate_sealed_state() {
        let (_root, app) = fixture();
        app.store
            .audit(&json!({"operation":"fixture", "actor":"PRIVATE_HEALTH_ACTOR"}))
            .unwrap();
        app.store.begin_seal();
        app.store.finish_seal();
        let before = app.store.audit_outbox_statistics().unwrap();
        let router = super::super::router(
            app.clone(),
            Arc::new(
                super::super::Operator::new(b"private-health-operator-token-0000001").unwrap(),
            ),
        );
        let (_, initial) = get(&router, "/v1/system/health/metrics").await;
        assert_eq!(initial["metrics"]["readiness_requests_total"], 0);
        assert_eq!(
            get(&router, "/v1/system/health/live").await.0,
            StatusCode::OK
        );
        assert_eq!(
            get(&router, "/v1/system/health/ready").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let (code, sample) = get(&router, "/v1/system/health/metrics").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(sample["snapshot"], "process_local_nonatomic");
        assert_eq!(sample["customer_http"]["requests_started_total"], 0);
        assert!(sample["logical_state"]["last_verified_rows"].is_u64());
        assert_eq!(sample["logical_state"]["row_limit"], 1_000_000);
        let m = &sample["metrics"];
        assert_eq!(m["live_requests_total"], 1);
        assert_eq!(m["readiness_requests_total"], 1);
        assert_eq!(m["readiness_completed_total"], 1);
        assert_eq!(m["readiness_unavailable_total"], 1);
        assert_eq!(m["readiness_busy_total"], 0);
        assert_eq!(m["readiness_outstanding"], 0);
        assert_eq!(m.as_object().unwrap().len(), 12);
        assert_eq!(app.store.state(), "sealed");
        let after = app.store.audit_outbox_statistics().unwrap();
        assert_eq!(before.allocated_sequence, after.allocated_sequence);
        assert_eq!(before.pending_bytes, after.pending_bytes);
        assert!(!sample.to_string().contains("PRIVATE_HEALTH_ACTOR"));
        let customer = crate::api::router(app)
            .oneshot(
                Request::builder()
                    .uri("/v1/system/health/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(!customer.status().is_success());
        let bytes = axum::body::to_bytes(customer.into_body(), 4096)
            .await
            .unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("readiness_requests_total"));
    }

    #[tokio::test]
    async fn customer_http_metrics_count_denials_without_exposing_request_content() {
        let (_root, app) = fixture();
        let customer = crate::api::router(app.clone());
        let denied = customer
            .oneshot(
                Request::builder()
                    .uri("/v1/keys/PRIVATE_CUSTOMER_KEY")
                    .header("authorization", "Bearer PRIVATE_CUSTOMER_TOKEN")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(denied.status().is_client_error());
        let router = super::router(app.clone());
        let before = app.store.audit_outbox_statistics().unwrap();
        let (_, sample) = get(&router, "/v1/system/health/metrics").await;
        let metrics = &sample["customer_http"];
        assert_eq!(metrics["requests_started_total"], 1);
        assert_eq!(metrics["responses_completed_total"], 1);
        assert_eq!(metrics["responses_by_status_class"], json!([0, 0, 0, 1, 0]));
        assert_eq!(metrics["in_flight"], 0);
        assert_eq!(metrics["completed_duration_cumulative_buckets"][7], 1);
        let text = sample.to_string();
        assert!(!text.contains("PRIVATE_CUSTOMER"));
        let after = app.store.audit_outbox_statistics().unwrap();
        assert_eq!(before.allocated_sequence, after.allocated_sequence);
        assert_eq!(before.pending_bytes, after.pending_bytes);
    }

    #[tokio::test]
    async fn metrics_remain_available_when_probe_or_worker_capacity_is_exhausted() {
        let (_root, app) = fixture();
        let probes = Probes {
            app: app.clone(),
            capacity: Arc::new(tokio::sync::Semaphore::new(1)),
            metrics: Arc::new(Metrics::default()),
            started: Instant::now(),
        };
        let router = Router::new()
            .route("/v1/system/health/ready", axum::routing::get(super::ready))
            .route(
                "/v1/system/health/metrics",
                axum::routing::get(super::metrics),
            )
            .with_state(probes.clone());
        let probe = probes.capacity.clone().acquire_owned().await.unwrap();
        assert_eq!(
            get(&router, "/v1/system/health/ready").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let (code, sample) = get(&router, "/v1/system/health/metrics").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(sample["metrics"]["readiness_outstanding"], 1);
        assert_eq!(sample["metrics"]["readiness_busy_total"], 1);
        drop(probe);
        let workers = app.capacity.clone().acquire_many_owned(2).await.unwrap();
        assert_eq!(
            get(&router, "/v1/system/health/ready").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let (_, sample) = get(&router, "/v1/system/health/metrics").await;
        assert_eq!(sample["metrics"]["worker_permits_available"], 0);
        assert_eq!(sample["metrics"]["readiness_busy_total"], 2);
        drop(workers);
        assert_eq!(
            get(&router, "/v1/system/health/ready").await.0,
            StatusCode::OK
        );
        let (_, sample) = get(&router, "/v1/system/health/metrics").await;
        assert_eq!(sample["metrics"]["readiness_completed_total"], 3);
        assert_eq!(sample["metrics"]["readiness_unavailable_total"], 2);
        assert_eq!(sample["metrics"]["readiness_outstanding"], 0);
        probes.metrics.live.store(u64::MAX, Ordering::Relaxed);
        super::live(State(probes.clone())).await;
        assert_eq!(probes.metrics.live.load(Ordering::Relaxed), u64::MAX);
        let (_, sample) = get(&router, "/v1/system/health/metrics").await;
        assert_eq!(sample["counter_saturated"], true);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cached_metrics_scrape_never_waits_for_the_database_mutex() {
        let (_root, app) = fixture();
        let router = super::router(app.clone());
        let (entered, started) = std::sync::mpsc::sync_channel(1);
        let (release, released) = std::sync::mpsc::sync_channel(1);
        let owner = app.clone();
        let holding = std::thread::spawn(move || {
            let _held = owner.store.test_hold_database();
            entered.send(()).unwrap();
            let _ = released.recv_timeout(Duration::from_secs(10));
        });
        started.recv_timeout(Duration::from_secs(2)).unwrap();
        let request = tokio::spawn(async move { get(&router, "/v1/system/health/metrics").await });
        let sampled = tokio::time::timeout(Duration::from_secs(2), request).await;
        release.send(()).unwrap();
        holding.join().unwrap();
        let (status, body) = sampled
            .expect("metrics waited for database custody")
            .unwrap();
        assert_eq!(status, StatusCode::OK);
        assert!(body["logical_state"].is_object());
    }
}
