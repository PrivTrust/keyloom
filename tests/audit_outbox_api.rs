mod common;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use pqc_service::{
    api::{self, App},
    operator::{self, Operator},
    profile::Registry,
    store::Store,
};
use std::sync::Arc;
use tower::ServiceExt;

#[tokio::test]
async fn private_audit_status_requires_operator_auth_and_never_changes_the_outbox() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("source.sqlite");
    let registry: Registry = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap();
    let store = Store::open(
        &path,
        zeroize::Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path),
    )
    .unwrap();
    store
        .configure_audit_outbox(pqc_service::audit_outbox::Limits {
            max_pending_events: 1,
            ..Default::default()
        })
        .unwrap();
    store
        .audit(&serde_json::json!({"operation":"fixture","caller":"PRIVATE_METRICS_ACTOR"}))
        .unwrap();
    let app = Arc::new(App {
        store,
        registry,
        principals: Vec::new(),
        capacity: Arc::new(tokio::sync::Semaphore::new(4)),
        http_capacity: Arc::new(tokio::sync::Semaphore::new(4)),
        operation_lock: Default::default(),
        identities: Default::default(),
    });
    let token = "operator-metrics-token-0000000000001";
    let router = operator::router(
        app.clone(),
        Arc::new(Operator::new(token.as_bytes()).unwrap()),
    );
    let ready = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/system/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    let live = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/system/health/live")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(live.status(), StatusCode::OK);
    let unauthorized = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/system/audit")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/system/audit")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["snapshot"], "local_committed");
    assert_eq!(value["outbox"]["pending_events"], 1);
    assert_eq!(value["outbox"]["delivery_provisioned"], false);
    assert_eq!(value["outbox"]["retained_events"], 0);
    assert_eq!(value["outbox"]["admission_headroom"], false);
    assert!(value["outbox"]["oldest_pending_age_seconds"].is_u64());
    assert!(!String::from_utf8_lossy(&bytes).contains("PRIVATE_METRICS_ACTOR"));
    let blocker = rusqlite::Connection::open(&path).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let waiting = tokio::spawn(
        router.clone().oneshot(
            Request::builder()
                .uri("/v1/system/audit")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        ),
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let overloaded = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/system/audit")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(overloaded.status(), StatusCode::TOO_MANY_REQUESTS);
    let live = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/system/health/live")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(live.status(), StatusCode::OK);
    blocker.execute_batch("COMMIT").unwrap();
    assert_eq!(waiting.await.unwrap().unwrap().status(), StatusCode::OK);
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/system/audit")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        app.store
            .audit_outbox_statistics()
            .unwrap()
            .allocated_sequence,
        1
    );
    let customer = api::router(app);
    let response = customer
        .oneshot(
            Request::builder()
                .uri("/v1/system/audit")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(response.status(), StatusCode::OK);
}
