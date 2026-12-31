mod common;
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
    build_with_policy(path, pqc_service::shamir::ManualUnseal::default())
}
fn build_with_policy(
    path: &std::path::Path,
    policy: pqc_service::shamir::ManualUnseal,
) -> (Arc<App>, Router, Router) {
    build_with_options(
        path,
        policy,
        pqc_service::envelope::StorageCipher::default(),
    )
}
fn build_with_options(
    path: &std::path::Path,
    policy: pqc_service::shamir::ManualUnseal,
    cipher: pqc_service::envelope::StorageCipher,
) -> (Arc<App>, Router, Router) {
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
        store: Store::sealed_with_cipher(path, &registry, cipher, common::identity(path)).unwrap(),
        registry,
        principals: vec![principal],
        capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        http_capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        operation_lock: Default::default(),
        identities: Default::default(),
    });
    let data = api::router(app.clone());
    let controls = operator::router(
        app.clone(),
        Arc::new(Operator::with_policy(OPERATOR.as_bytes(), policy).unwrap()),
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
    unlock_with_key(control, &[7; 32], initialize).await
}

async fn probe(router: &Router, kind: &str) -> (StatusCode, Value) {
    let reply = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/system/health/{kind}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reply.headers()["cache-control"], "no-store");
    response(reply).await
}

#[tokio::test]
async fn private_probes_track_lifecycle_without_spending_ceremony_budget() {
    let (_dir, app, data, control) = fixture();
    assert_eq!(
        probe(&control, "live").await,
        (StatusCode::OK, json!({"api_version":"v1","live":true}))
    );
    for _ in 0..65 {
        assert_eq!(
            probe(&control, "ready").await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"api_version":"v1","ready":false})
            )
        );
    }
    assert!(app.store.denial_collector().pending().is_empty());
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    assert_eq!(
        probe(&control, "ready").await,
        (StatusCode::OK, json!({"api_version":"v1","ready":true}))
    );
    let worker = app.capacity.clone().acquire_many_owned(32).await.unwrap();
    assert_eq!(
        probe(&control, "ready").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(probe(&control, "live").await.0, StatusCode::OK);
    drop(worker);
    assert_eq!(probe(&control, "ready").await.0, StatusCode::OK);
    let request = Request::builder()
        .uri("/v1/system/health/live")
        .header("authorization", format!("Bearer {CLIENT}"))
        .body(Body::empty())
        .unwrap();
    assert_ne!(
        data.oneshot(request).await.unwrap().status(),
        StatusCode::OK
    );
    app.store.begin_seal();
    assert_eq!(
        probe(&control, "ready").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    app.store.finish_seal();
    assert_eq!(probe(&control, "live").await.0, StatusCode::OK);
    app.store.begin_shutdown();
    assert_eq!(
        probe(&control, "live").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

async fn maintenance(control: &Router, action: &str, mut body: Value) -> (StatusCode, Value) {
    if action != "start" && body.get("intent_sha384").is_none() {
        let (_, status) = call(control, OPERATOR, "GET", "/v1/system/status", json!({})).await;
        body["intent_sha384"] = status["maintenance"]["intent_sha384"]
            .as_str()
            .map(Value::from)
            .unwrap_or_else(|| Value::from("0".repeat(96)));
    }
    call(
        control,
        OPERATOR,
        "POST",
        &format!("/v1/system/key-maintenance/{action}"),
        body,
    )
    .await
}
async fn maintenance_start(control: &Router, kind: &str) -> String {
    let (status, value) = maintenance(control, "start", json!({"operation":kind})).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value["maintenance"]["session_id"]
        .as_str()
        .unwrap()
        .to_string()
}
async fn maintenance_quorum(control: &Router, id: &str, kind: &str, key: &[u8; 32]) {
    let shares = pqc_service::shamir::split(key, 3, 5).unwrap();
    for share in shares.iter().take(3) {
        let (status, value) = maintenance(
            control,
            "share",
            json!({"session_id":id,"kind":kind,"share":share.encode().as_str()}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
    }
}

#[tokio::test]
async fn maintenance_requires_the_exact_intent_digest_without_discarding_an_approved_quorum() {
    let (_dir, app, _data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let (status, started) =
        maintenance(&control, "start", json!({"operation":"rotate-storage"})).await;
    assert_eq!(status, StatusCode::OK);
    let id = started["maintenance"]["session_id"].as_str().unwrap();
    let digest = started["maintenance"]["intent_sha384"].as_str().unwrap();
    let intent: pqc_service::key_lifecycle::Intent =
        serde_json::from_value(started["maintenance"]["intent"].clone()).unwrap();
    assert_eq!(intent.digest().unwrap(), digest);
    assert!(intent.target_nodes.is_empty());
    assert_eq!(
        started["maintenance"]["intent"]["distribution"],
        "manual-only"
    );
    let shares = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    assert_eq!(
        call(
            &control,
            OPERATOR,
            "POST",
            "/v1/system/key-maintenance/share",
            json!({"session_id":id,"kind":"current","share":shares[0].encode().as_str()})
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(maintenance(&control,"share",json!({"session_id":id,"intent_sha384":"0".repeat(96),"kind":"current","share":shares[0].encode().as_str()})).await.0,StatusCode::CONFLICT);
    maintenance_quorum(&control, id, "current", &[7; 32]).await;
    for action in ["commit", "cancel"] {
        assert_eq!(
            maintenance(
                &control,
                action,
                json!({"session_id":id,"intent_sha384":"0".repeat(96)})
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        let (_, state) = call(&control, OPERATOR, "GET", "/v1/system/status", json!({})).await;
        assert_eq!(state["maintenance"]["current_progress"], 3);
        assert_eq!(state["maintenance"]["intent_sha384"], digest);
        assert_eq!(app.store.storage_key_version(), 1);
    }
    let (status, committed) = maintenance(
        &control,
        "commit",
        json!({"session_id":id,"intent_sha384":digest}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{committed}");
    assert_eq!(committed["last_key_operation"]["version"], 2);
    assert_eq!(committed["last_key_operation"]["intent_sha384"], digest);
    assert_eq!(
        committed["last_key_operation"]["intent"],
        started["maintenance"]["intent"]
    );
}

#[tokio::test]
async fn rekey_and_full_storage_rotation_preserve_keys_and_revoke_old_unsealing() {
    use pqc_service::envelope::StorageCipher;
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.sqlite");
        let (app, data, control) = build_with_options(&path, Default::default(), cipher);
        assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
        let key = create(&data).await;
        let key_id = key["key_id"].as_str().unwrap();
        let original = app.store.load("tenant", key_id).unwrap().secret;
        let db = rusqlite::Connection::open(&path).unwrap();
        let old_ciphertext: Vec<u8> = db
            .query_row("SELECT encrypted FROM keys", [], |r| r.get(0))
            .unwrap();
        let id = maintenance_start(&control, "rekey").await;
        maintenance_quorum(&control, &id, "current", &[7; 32]).await;
        assert_eq!(
            maintenance(&control, "commit", json!({"session_id":id}))
                .await
                .0,
            StatusCode::CONFLICT
        );
        maintenance_quorum(&control, &id, "replacement", &[8; 32]).await;
        let (status, result) = maintenance(&control, "commit", json!({"session_id":id})).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result["hierarchy_generation"], 2);
        assert_eq!(result["storage_key_version"], 1);
        assert_eq!(result["last_key_operation"]["session_id"], id);
        assert!(
            Store::verify_recovery_key(&path, &[7; 32], common::identity(&path).verifier())
                .is_err()
        );
        Store::verify_recovery_key(&path, &[8; 32], common::identity(&path).verifier()).unwrap();
        let after_rekey: Vec<u8> = db
            .query_row("SELECT encrypted FROM keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after_rekey, old_ciphertext);
        assert_eq!(
            maintenance(&control, "commit", json!({"session_id":id}))
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(seal(&control).await.0, StatusCode::OK);
        assert_eq!(unlock(&control, false).await.0, StatusCode::FORBIDDEN);
        assert_eq!(
            unlock_with_key(&control, &[8; 32], false).await.0,
            StatusCode::OK
        );
        app.store.disable("tenant", key_id).unwrap();
        let rotation = maintenance_start(&control, "rotate-storage").await;
        maintenance_quorum(&control, &rotation, "current", &[8; 32]).await;
        let (status, result) =
            maintenance(&control, "commit", json!({"session_id":rotation})).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert_eq!(result["hierarchy_generation"], 3);
        assert_eq!(result["storage_key_version"], 2);
        let after_rotation: Vec<u8> = db
            .query_row("SELECT encrypted FROM keys", [], |r| r.get(0))
            .unwrap();
        assert_ne!(after_rotation, old_ciphertext);
        let record = app.store.load("tenant", key_id).unwrap();
        assert_eq!(*record.secret, *original);
        assert!(record.disabled);
        assert_eq!(record.metadata.id, key_id);
        assert_eq!(seal(&control).await.0, StatusCode::OK);
        drop(control);
        drop(data);
        drop(app);
        let (app, data, control) = build_with_options(&path, Default::default(), cipher);
        assert_eq!(app.store.hierarchy_generation(), 3);
        assert_eq!(app.store.last_key_operation().unwrap().session_id, rotation);
        assert_eq!(
            unlock_with_key(&control, &[8; 32], false).await.0,
            StatusCode::OK
        );
        assert_eq!(*app.store.load("tenant", key_id).unwrap().secret, *original);
        drop(data);
    }
}

#[tokio::test]
async fn maintenance_rejects_bypass_duplicates_mixed_shares_and_same_key_rekey() {
    let (_dir, app, data, control) = fixture();
    unlock(&control, true).await;
    assert_eq!(
        call(
            &control,
            CLIENT,
            "POST",
            "/v1/system/key-maintenance/start",
            json!({"operation":"rekey"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &data,
            CLIENT,
            "POST",
            "/v1/system/key-maintenance/start",
            json!({"operation":"rekey"})
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let id = maintenance_start(&control, "rekey").await;
    let shares = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    let other = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    for (index, expected) in [(0, StatusCode::OK), (0, StatusCode::BAD_REQUEST)] {
        assert_eq!(
            maintenance(
                &control,
                "share",
                json!({"session_id":id,"kind":"current","share":shares[index].encode().as_str()})
            )
            .await
            .0,
            expected
        );
    }
    assert_eq!(
        maintenance(
            &control,
            "share",
            json!({"session_id":id,"kind":"current","share":other[1].encode().as_str()})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    for share in &shares[1..3] {
        assert_eq!(
            maintenance(
                &control,
                "share",
                json!({"session_id":id,"kind":"current","share":share.encode().as_str()})
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    maintenance_quorum(&control, &id, "replacement", &[7; 32]).await;
    assert!(!maintenance(&control, "commit", json!({"session_id":id}))
        .await
        .0
        .is_success());
    assert_eq!(app.store.hierarchy_generation(), 1);
    let id = maintenance_start(&control, "rotate-storage").await;
    assert_eq!(
        maintenance(&control, "cancel", json!({"session_id":id}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":id}))
            .await
            .0,
        StatusCode::CONFLICT
    );
    let id = maintenance_start(&control, "rekey").await;
    seal(&control).await;
    unlock(&control, false).await;
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":id}))
            .await
            .0,
        StatusCode::CONFLICT
    );
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn maintenance_completion_audit_failure_rolls_back_all_record_and_policy_updates() {
    let (dir, app, data, control) = fixture();
    unlock(&control, true).await;
    let key = create(&data).await;
    let id = key["key_id"].as_str().unwrap();
    let original = app.store.load("tenant", id).unwrap().secret;
    app.store
        .inject_test_failure("audit", Some("key_maintenance"), Some("committed"))
        .unwrap();
    for operation in ["rotate-storage", "rekey"] {
        let session = maintenance_start(&control, operation).await;
        maintenance_quorum(&control, &session, "current", &[7; 32]).await;
        if operation == "rekey" {
            maintenance_quorum(&control, &session, "replacement", &[8; 32]).await;
        }
        assert_eq!(
            maintenance(&control, "commit", json!({"session_id":session}))
                .await
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(app.store.hierarchy_generation(), 1);
        assert_eq!(app.store.storage_key_version(), 1);
        assert_eq!(*app.store.load("tenant", id).unwrap().secret, *original);
        Store::verify_recovery_key(
            &dir.path().join("keys.sqlite"),
            &[7; 32],
            common::identity(&dir.path().join("keys.sqlite")).verifier(),
        )
        .unwrap();
        assert!(Store::verify_recovery_key(
            &dir.path().join("keys.sqlite"),
            &[8; 32],
            common::identity(&dir.path().join("keys.sqlite")).verifier()
        )
        .is_err());
    }
    app.store.clear_test_failure().unwrap();
    let session = maintenance_start(&control, "rotate-storage").await;
    maintenance_quorum(&control, &session, "current", &[7; 32]).await;
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":session}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(app.store.storage_key_version(), 2);
}

#[tokio::test]
async fn corrupt_record_blocks_rotation_and_reads_before_reserving_more_usage() {
    let (dir, app, _data, control) = fixture();
    unlock(&control, true).await;
    for id in ["a".repeat(32), "b".repeat(32)] {
        app.store
            .insert(
                pqc_service::store::KeyMetadata {
                    id: id.clone(),
                    tenant: "tenant".into(),
                    profile: app.registry.profiles[0].clone(),
                    public_key: id.as_bytes().to_vec(),
                    created_at: 1,
                    replaces: None,
                },
                b"private",
            )
            .unwrap();
    }
    let db = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    let original: Vec<u8> = db
        .query_row("SELECT encrypted FROM keys WHERE rowid=?1", [1i64], |r| {
            r.get(0)
        })
        .unwrap();
    let damaged_original: Vec<u8> = db
        .query_row("SELECT encrypted FROM keys WHERE rowid=?1", [2i64], |r| {
            r.get(0)
        })
        .unwrap();
    db.execute(
        "UPDATE keys SET encrypted=zeroblob(length(encrypted)) WHERE rowid=?1",
        [2i64],
    )
    .unwrap();
    assert_eq!(
        maintenance(&control, "start", json!({"operation":"rotate-storage"}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let current: Vec<u8> = db
        .query_row("SELECT encrypted FROM keys WHERE rowid=?1", [1i64], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(original, current);
    assert_eq!(app.store.storage_key_version(), 1);
    assert_eq!(app.store.hierarchy_generation(), 1);
    assert!(app.store.load("tenant", &"a".repeat(32)).is_err());
    db.execute(
        "UPDATE keys SET encrypted=?1 WHERE rowid=?2",
        rusqlite::params![damaged_original, 2i64],
    )
    .unwrap();
    assert_eq!(
        app.store
            .load("tenant", &"a".repeat(32))
            .unwrap()
            .secret
            .as_slice(),
        b"private"
    );
    let budget: i64 = db
        .query_row("SELECT unseal_encryptions FROM storage_policy", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(budget, 1);
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn exhausted_parent_budget_requires_rekey_and_rekey_does_not_reset_storage_budget() {
    let (dir, app, _data, control) = fixture();
    unlock(&control, true).await;
    let db = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    app.store.apply_test_state(&format!("UPDATE storage_policy SET unseal_encryptions={0},encryptions={0};UPDATE unseal_key_usage SET encryptions={0}",pqc_service::envelope::MAX_ENCRYPTIONS)).unwrap();
    let id = maintenance_start(&control, "rotate-storage").await;
    maintenance_quorum(&control, &id, "current", &[7; 32]).await;
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":id}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let id = maintenance_start(&control, "rekey").await;
    maintenance_quorum(&control, &id, "current", &[7; 32]).await;
    maintenance_quorum(&control, &id, "replacement", &[8; 32]).await;
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":id}))
            .await
            .0,
        StatusCode::OK
    );
    let (parent, storage): (i64, i64) = db
        .query_row(
            "SELECT unseal_encryptions,encryptions FROM storage_policy",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(parent, 1);
    assert_eq!(storage, pqc_service::envelope::MAX_ENCRYPTIONS);
    let id = maintenance_start(&control, "rotate-storage").await;
    maintenance_quorum(&control, &id, "current", &[8; 32]).await;
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":id}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(app.store.storage_key_version(), 2);
}

#[tokio::test]
async fn maintenance_expires_without_mutating_keys() {
    let (_dir, app, _data, setup_control) = fixture();
    assert_eq!(unlock(&setup_control, true).await.0, StatusCode::OK);
    assert!(app.store.is_available());
    // Leave time for proposal signing/audit and whole-second wire expiry before
    // observing an otherwise valid started session, including under test load.
    let policy = pqc_service::shamir::ManualUnseal::Shamir {
        threshold: 3,
        shares: 5,
        session_timeout_seconds: 5,
    };
    let control = operator::router(
        app.clone(),
        Arc::new(Operator::with_policy(OPERATOR.as_bytes(), policy).unwrap()),
    );
    let id = maintenance_start(&control, "rekey").await;
    tokio::time::sleep(Duration::from_millis(5200)).await;
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":id}))
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert!(app.store.is_available());
    assert_eq!(app.store.hierarchy_generation(), 1);
    assert!(app.store.last_key_operation().is_none());
}

#[tokio::test]
async fn maintenance_rejects_wrong_current_quorum_without_mutating_keys() {
    let (_dir, app, _data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    assert!(app.store.is_available());
    let id = maintenance_start(&control, "rotate-storage").await;
    let wrong = pqc_service::shamir::split(&[9; 32], 3, 5).unwrap();
    for (i, share) in wrong.iter().take(3).enumerate() {
        let expected = if i == 2 {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        assert_eq!(
            maintenance(
                &control,
                "share",
                json!({"session_id":id,"kind":"current","share":share.encode().as_str()})
            )
            .await
            .0,
            expected
        );
    }
    assert_eq!(app.store.hierarchy_generation(), 1);
    assert!(app.store.last_key_operation().is_none());
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn replacement_attempt_budget_survives_failure_and_retired_unseal_keys_cannot_return() {
    let (dir, app, _data, control) = fixture();
    unlock(&control, true).await;
    app.store
        .inject_test_failure("audit", None, Some("committed"))
        .unwrap();
    let id = maintenance_start(&control, "rekey").await;
    maintenance_quorum(&control, &id, "current", &[7; 32]).await;
    maintenance_quorum(&control, &id, "replacement", &[8; 32]).await;
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":id}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    app.store.clear_test_failure().unwrap();
    let id = maintenance_start(&control, "rekey").await;
    maintenance_quorum(&control, &id, "current", &[7; 32]).await;
    maintenance_quorum(&control, &id, "replacement", &[8; 32]).await;
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":id}))
            .await
            .0,
        StatusCode::OK
    );
    let db = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    let used: i64 = db
        .query_row("SELECT unseal_encryptions FROM storage_policy", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(used, 2);
    let retired: i64 = db
        .query_row(
            "SELECT count(*) FROM unseal_key_usage WHERE retired=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(retired, 1);
    let id = maintenance_start(&control, "rekey").await;
    maintenance_quorum(&control, &id, "current", &[8; 32]).await;
    maintenance_quorum(&control, &id, "replacement", &[7; 32]).await;
    assert_eq!(
        maintenance(&control, "commit", json!({"session_id":id}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(app.store.hierarchy_generation(), 2);
    Store::verify_recovery_key(
        &dir.path().join("keys.sqlite"),
        &[8; 32],
        common::identity(&dir.path().join("keys.sqlite")).verifier(),
    )
    .unwrap();
}
async fn unlock_with_key(
    control: &Router,
    key: &[u8; 32],
    initialize: bool,
) -> (StatusCode, Value) {
    let shares = pqc_service::shamir::split(key, 3, 5).unwrap();
    let mut last = None;
    for value in shares.iter().take(3) {
        let response = share(control, value, initialize).await;
        if response.0 != StatusCode::OK {
            return response;
        }
        last = Some(response);
    }
    last.unwrap()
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
    let counts = app.store.denial_collector().pending();
    use pqc_service::denial_audit::{Kind, Plane};
    assert!(counts
        .iter()
        .any(|c| c.plane == Plane::Customer && c.kind == Kind::Unavailable && c.count == 1));
    assert!(counts
        .iter()
        .any(|c| c.plane == Plane::Customer && c.kind == Kind::Authentication && c.count == 1));
    assert!(counts
        .iter()
        .any(|c| c.plane == Plane::Operator && c.kind == Kind::Authentication && c.count == 1));
    assert!(counts
        .iter()
        .any(|c| c.plane == Plane::Operator && c.kind == Kind::NotFound && c.count == 1));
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
        unlock_with_key(&control, &[9; 32], false).await.0,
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
#[cfg(feature = "test-faults")]
#[tokio::test]
async fn audit_failure_never_leaves_prepared_key_available_and_never_prevents_resealing() {
    let (_dir, app, data, control) = fixture();
    app.store
        .inject_test_failure("audit", None, Some("key_verified"))
        .unwrap();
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
    app.store.clear_test_failure().unwrap();
    assert_eq!(unlock(&control, false).await.0, StatusCode::OK);
    let key = create(&data).await;
    app.store
        .inject_test_failure("audit", Some("seal"), None)
        .unwrap();
    assert_eq!(seal(&control).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(app.store.state(), "sealed");
    assert!(app
        .store
        .load("tenant", key["key_id"].as_str().unwrap())
        .is_err());
}
#[cfg(feature = "test-faults")]
#[tokio::test]
async fn independent_lifecycle_audit_preserves_key_removal_and_encrypted_evidence() {
    use pqc_service::{
        envelope::StorageCipher,
        lifecycle_audit::{Lifecycle, Recording},
        local_audit::{LocalOutbox, Recorder},
    };
    for cipher in [StorageCipher::default(), StorageCipher::Aes256Gcm] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("keys.sqlite");
        let (app, _data, control) = build_with_options(&path, Default::default(), cipher);
        let identity = common::identity(&path);
        let (outbox, descriptor) = LocalOutbox::create(
            &directory.path().join("local"),
            identity.clone(),
            cipher,
            LocalOutbox::default_limits(),
            None,
        )
        .unwrap();
        let recorder = Recorder::from_outbox(outbox);
        app.store.attach_local_audit(recorder.clone()).unwrap();
        assert!(app.store.attach_local_audit(recorder).is_err());
        assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
        assert_eq!(
            app.store.record_lifecycle_fallback(Lifecycle::Seal, None),
            Recording::KeysNotCleared
        );
        app.store
            .inject_test_failure("audit", Some("seal"), None)
            .unwrap();
        assert_eq!(seal(&control).await.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(app.store.state(), "sealed");
        assert!(!app.store.is_available());
        app.store.clear_test_failure().unwrap();
        app.store
            .inject_test_failure("audit", Some("shutdown"), None)
            .unwrap();
        operator::shutdown(app.clone()).await;
        assert_eq!(app.store.state(), "shutdown");
        let raw = std::fs::read(descriptor.directory.join("denials.json")).unwrap();
        let document: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(document["content"]["allocated"], 2);
        let keyfile = common::config(&path)
            .secret_key_file
            .parent()
            .unwrap()
            .join("audit-private.json");
        let keys = pqc_service::audit::RecipientKeys::load(&keyfile).unwrap();
        for (index, operation) in ["seal", "shutdown"].iter().enumerate() {
            let envelope = pqc_service::audit::Envelope::parse(
                &serde_json::to_vec(&document["content"]["events"][index]).unwrap(),
            )
            .unwrap();
            let event: Value =
                serde_json::from_slice(&envelope.open(identity.verifier(), &keys).unwrap())
                    .unwrap();
            assert_eq!(event["operation"], *operation);
            assert_eq!(event["state"], "key_cleared");
            assert_eq!(event["kind"], "shared_audit_unconfirmed");
        }
        let counts = document["content"]["pending"]["counts"].as_array().unwrap();
        assert!(counts
            .iter()
            .any(|c| c["kind"] == "seal-audit-failure" && c["count"] == 1));
        assert!(counts.iter().any(|c| c["kind"] == "shutdown-audit-failure"
            && c["plane"] == "system"
            && c["count"] == 1));
    }
}
#[tokio::test]
async fn local_lifecycle_recorder_rejects_wrong_machine_and_cipher() {
    use pqc_service::{
        envelope::StorageCipher,
        local_audit::{LocalOutbox, Recorder},
    };
    let (directory, app, _data, _control) = fixture();
    let path = directory.path().join("keys.sqlite");
    let source = common::identity(&path);
    let (wrong_cipher, _) = LocalOutbox::create(
        &directory.path().join("wrong-cipher"),
        source.clone(),
        StorageCipher::Aes256Gcm,
        LocalOutbox::default_limits(),
        None,
    )
    .unwrap();
    assert!(app
        .store
        .attach_local_audit(Recorder::from_outbox(wrong_cipher))
        .is_err());
    let other = tempfile::tempdir().unwrap();
    let (wrong_machine, _) = LocalOutbox::create(
        &directory.path().join("wrong-machine"),
        common::identity(&other.path().join("unused.sqlite")),
        StorageCipher::default(),
        LocalOutbox::default_limits(),
        None,
    )
    .unwrap();
    assert!(app
        .store
        .attach_local_audit(Recorder::from_outbox(wrong_machine))
        .is_err());
    let (correct, _) = LocalOutbox::create(
        &directory.path().join("correct"),
        source,
        StorageCipher::default(),
        LocalOutbox::default_limits(),
        None,
    )
    .unwrap();
    app.store
        .attach_local_audit(Recorder::from_outbox(correct))
        .unwrap();
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn failed_independent_audit_never_prevents_key_removal() {
    use pqc_service::{
        lifecycle_audit::{Lifecycle, Recording},
        local_audit::{LocalOutbox, Recorder},
    };
    let (directory, app, _data, control) = fixture();
    let path = directory.path().join("keys.sqlite");
    let identity = common::identity(&path);
    let (outbox, descriptor) = LocalOutbox::create(
        &directory.path().join("local"),
        identity,
        pqc_service::envelope::StorageCipher::default(),
        LocalOutbox::default_limits(),
        None,
    )
    .unwrap();
    app.store
        .attach_local_audit(Recorder::from_outbox(outbox))
        .unwrap();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    std::fs::write(descriptor.directory.join("denials.pending"), b"interrupted").unwrap();
    app.store
        .inject_test_failure("audit", Some("seal"), None)
        .unwrap();
    assert_eq!(seal(&control).await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(app.store.state(), "sealed");
    assert!(!app.store.is_available());
    assert_eq!(
        app.store.record_lifecycle_fallback(Lifecycle::Seal, None),
        Recording::Buffered
    );
    let document: Value =
        serde_json::from_slice(&std::fs::read(descriptor.directory.join("denials.json")).unwrap())
            .unwrap();
    assert_eq!(document["content"]["allocated"], 0);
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
    let shares = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    assert_eq!(share(&control, &shares[0], false).await.0, StatusCode::OK);
    assert_eq!(share(&control, &shares[1], false).await.0, StatusCode::OK);
    let (started_rx, release, worker) = hold_operation(app.clone(), None);
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let (polled, polled_rx) = mpsc::channel();
    let payload = Bytes::from(json!({"share":shares[2].encode().as_str()}).to_string());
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
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_maintenance_commit_cannot_mutate_keys_after_reseal_begins() {
    let (_dir, app, _data, control) = fixture();
    unlock(&control, true).await;
    let id = maintenance_start(&control, "rotate-storage").await;
    maintenance_quorum(&control, &id, "current", &[7; 32]).await;
    let intent = call(&control, OPERATOR, "GET", "/v1/system/status", json!({}))
        .await
        .1["maintenance"]["intent_sha384"]
        .clone();
    let (started, release, worker) = hold_operation(app.clone(), None);
    started.recv_timeout(Duration::from_secs(2)).unwrap();
    let (polled, received) = mpsc::channel();
    let request = Request::builder()
        .method("POST")
        .uri("/v1/system/key-maintenance/commit")
        .header("authorization", format!("Bearer {OPERATOR}"))
        .header("content-type", "application/json")
        .body(Body::new(NotifyBody {
            payload: Some(Bytes::from(
                json!({"session_id":id,"intent_sha384":intent}).to_string(),
            )),
            started: Some(polled),
        }))
        .unwrap();
    let ctl = control.clone();
    let commit = tokio::spawn(async move { ctl.oneshot(request).await.unwrap() });
    received.recv_timeout(Duration::from_secs(2)).unwrap();
    let ctl = control.clone();
    let sealing = tokio::spawn(async move { seal(&ctl).await });
    wait_state(&app, "sealing").await;
    release.send(()).unwrap();
    worker.join().unwrap();
    assert_eq!(commit.await.unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(sealing.await.unwrap().0, StatusCode::OK);
    assert_eq!(app.store.hierarchy_generation(), 1);
    assert_eq!(app.store.storage_key_version(), 1);
    assert!(app.store.last_key_operation().is_none());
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
            json!({"share":"x".repeat(600)})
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

fn quorum(timeout: u64) -> pqc_service::shamir::ManualUnseal {
    pqc_service::shamir::ManualUnseal::Shamir {
        threshold: 3,
        shares: 5,
        session_timeout_seconds: timeout,
    }
}
async fn share(
    control: &Router,
    share: &pqc_service::shamir::Share,
    initialize: bool,
) -> (StatusCode, Value) {
    call(
        control,
        OPERATOR,
        "POST",
        "/v1/system/unseal",
        json!({"share":share.encode().as_str(),"initialize":initialize}),
    )
    .await
}
async fn progress(control: &Router) -> Value {
    let (status, value) = call(control, OPERATOR, "GET", "/v1/system/status", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    value
}
#[tokio::test]
async fn shamir_quorum_rejects_bypass_duplicates_and_mixed_sets_and_keeps_data_sealed_until_threshold(
) {
    let dir = tempfile::tempdir().unwrap();
    let (app, data, control) = build_with_policy(&dir.path().join("keys.sqlite"), quorum(600));
    let shares = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    let other = pqc_service::shamir::split(&[8; 32], 3, 5).unwrap();
    assert!(call(
        &control,
        OPERATOR,
        "POST",
        "/v1/system/unseal",
        json!({"wrapping_key":B64.encode([7;32]),"initialize":true})
    )
    .await
    .0
    .is_client_error());
    assert_eq!(
        share(&control, &shares[0], false).await.0,
        StatusCode::CONFLICT
    );
    let (status, first) = share(&control, &shares[0], true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["sealed"], true);
    assert_eq!(first["unseal_progress"], 1);
    assert_eq!(first["unseal_threshold"], 3);
    assert_eq!(
        call(&data, CLIENT, "GET", "/v1/profiles", json!({}))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        share(&control, &shares[0], true).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        share(&control, &other[1], true).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        share(&control, &shares[1], false).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(progress(&control).await["unseal_progress"], 1);
    let (_, second) = share(&control, &shares[2], true).await;
    assert_eq!(second["unseal_progress"], 2);
    let (status, third) = share(&control, &shares[4], true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(third["sealed"], false);
    assert_eq!(third["unseal_progress"], 0);
    let _key = create(&data).await;
    assert!(app.store.is_available());
    let audit: String = rusqlite::Connection::open(dir.path().join("keys.sqlite"))
        .unwrap()
        .query_row("SELECT group_concat(event) FROM audit", [], |r| r.get(0))
        .unwrap();
    for share in &shares {
        assert!(!audit.contains(share.encode().as_str()));
    }
    assert!(!audit.contains(&B64.encode([7; 32])));
}
#[tokio::test]
async fn shamir_restart_preserves_keys_but_drops_partial_shares() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    let (app, data, control) = build(&path);
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let key = create(&data).await;
    drop((control, data, app));
    let shares = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    let (app, data, control) = build_with_policy(&path, quorum(600));
    assert_eq!(share(&control, &shares[0], false).await.0, StatusCode::OK);
    assert_eq!(
        share(&control, &shares[1], false).await.1["unseal_progress"],
        2
    );
    drop((control, data, app));
    let (_app, data, control) = build_with_policy(&path, quorum(600));
    assert_eq!(progress(&control).await["unseal_progress"], 0);
    for (i, share_value) in shares.iter().take(3).enumerate() {
        let (status, value) = share(&control, share_value, false).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["sealed"], i != 2);
    }
    let (status, recovered) = call(
        &data,
        CLIENT,
        "GET",
        &format!("/v1/keys/{}", key["key_id"].as_str().unwrap()),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recovered, key);
}
#[tokio::test]
async fn shamir_progress_expires_and_reset_and_reseal_discard_collected_shares() {
    let dir = tempfile::tempdir().unwrap();
    let (_app, _data, control) = build_with_policy(&dir.path().join("keys.sqlite"), quorum(1));
    let shares = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    assert_eq!(
        share(&control, &shares[0], true).await.1["unseal_progress"],
        1
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(progress(&control).await["unseal_progress"], 0);
    assert_eq!(
        share(&control, &shares[1], true).await.1["unseal_progress"],
        1
    );
    let (status, reset) = call(
        &control,
        OPERATOR,
        "POST",
        "/v1/system/unseal/reset",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reset["unseal_progress"], 0);
    assert_eq!(
        share(&control, &shares[2], true).await.1["unseal_progress"],
        1
    );
    assert_eq!(seal(&control).await.0, StatusCode::OK);
    assert_eq!(progress(&control).await["unseal_progress"], 0);
}
#[tokio::test]
async fn corrupted_share_cannot_initialize_an_unrecoverable_database_and_wrong_key_attempt_resets()
{
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    let (app, _data, control) = build_with_policy(&path, quorum(600));
    let shares = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    let mut damaged = B64.decode(shares[0].encode().as_bytes()).unwrap();
    damaged[23] ^= 1;
    let checksum_start = damaged.len() - 16;
    let checksum = Sha384::digest(&damaged[..checksum_start]);
    damaged[checksum_start..].copy_from_slice(&checksum[..16]);
    let damaged = pqc_service::shamir::Share::parse(&B64.encode(damaged)).unwrap();
    assert_eq!(share(&control, &damaged, true).await.0, StatusCode::OK);
    assert_eq!(share(&control, &shares[1], true).await.0, StatusCode::OK);
    assert_eq!(
        share(&control, &shares[2], true).await.0,
        StatusCode::FORBIDDEN
    );
    assert!(!app.store.initialized());
    assert_eq!(progress(&control).await["unseal_progress"], 0);
    for value in shares.iter().take(3) {
        assert_eq!(share(&control, value, true).await.0, StatusCode::OK);
    }
    assert_eq!(seal(&control).await.0, StatusCode::OK);
    let wrong = pqc_service::shamir::split(&[9; 32], 3, 5).unwrap();
    for value in wrong.iter().take(2) {
        assert_eq!(share(&control, value, false).await.0, StatusCode::OK);
    }
    assert_eq!(
        share(&control, &wrong[2], false).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(progress(&control).await["unseal_progress"], 0);
    assert_eq!(progress(&control).await["sealed"], true);
    Store::verify_recovery_key(&path, &[7; 32], common::identity(&path).verifier()).unwrap();
}
#[tokio::test]
async fn audit_failure_drops_pending_shares_even_when_reset_cannot_be_audited() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    let (_app, _data, control) = build_with_policy(&path, quorum(600));
    let shares = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    assert_eq!(
        share(&control, &shares[0], true).await.1["unseal_progress"],
        1
    );
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute("DROP TABLE audit", [])
        .unwrap();
    assert_eq!(
        call(
            &control,
            OPERATOR,
            "POST",
            "/v1/system/unseal/reset",
            json!({})
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(progress(&control).await["unseal_progress"], 0);
}

struct DelayedShareBody {
    payload: Option<Bytes>,
    started: Option<mpsc::Sender<()>>,
    release: tokio::sync::oneshot::Receiver<()>,
}
impl http_body::Body for DelayedShareBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if let Some(started) = self.started.take() {
            started.send(()).unwrap();
        }
        if self.payload.is_none() {
            return std::task::Poll::Ready(None);
        }
        if std::future::Future::poll(std::pin::Pin::new(&mut self.release), cx).is_pending() {
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(self.payload.take().map(|p| Ok(http_body::Frame::data(p))))
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_request_admitted_before_reset_cannot_seed_the_next_session() {
    let dir = tempfile::tempdir().unwrap();
    let (_app, _data, control) = build_with_policy(&dir.path().join("db"), quorum(600));
    let shares = pqc_service::shamir::split(&[7; 32], 3, 5).unwrap();
    let (started, polled) = mpsc::channel();
    let (release, receiver) = tokio::sync::oneshot::channel();
    let request = Request::builder()
        .method("POST")
        .uri("/v1/system/unseal")
        .header("authorization", format!("Bearer {OPERATOR}"))
        .header("content-type", "application/json")
        .body(Body::new(DelayedShareBody {
            payload: Some(Bytes::from(
                json!({"share":shares[0].encode().as_str(),"initialize":true}).to_string(),
            )),
            started: Some(started),
            release: receiver,
        }))
        .unwrap();
    let router = control.clone();
    let pending = tokio::spawn(async move { router.oneshot(request).await.unwrap() });
    polled.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(
        call(
            &control,
            OPERATOR,
            "POST",
            "/v1/system/unseal/reset",
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );
    release.send(()).unwrap();
    assert_eq!(pending.await.unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(progress(&control).await["unseal_progress"], 0);
    assert_eq!(
        share(&control, &shares[1], true).await.1["unseal_progress"],
        1
    );
}

#[tokio::test]
async fn signed_readiness_rejects_external_sqlite_lock_without_waiting_for_normal_busy_timeout() {
    let (dir, _app, _data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    let database = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    database.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let started = Instant::now();
    assert_eq!(
        probe(&control, "ready").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "readiness waited on SQLite's ordinary busy timeout"
    );
    assert_eq!(probe(&control, "live").await.0, StatusCode::OK);
    database.execute_batch("ROLLBACK").unwrap();
    assert_eq!(probe(&control, "ready").await.0, StatusCode::OK);
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn readiness_requires_resident_keys_matching_the_signed_storage_policy() {
    let (_dir, app, _data, control) = fixture();
    assert_eq!(unlock(&control, true).await.0, StatusCode::OK);
    assert_eq!(probe(&control, "ready").await.0, StatusCode::OK);
    app.store
        .apply_test_state("UPDATE storage_policy SET active_key=2")
        .unwrap();
    assert_eq!(
        probe(&control, "ready").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(probe(&control, "live").await.0, StatusCode::OK);
    assert_eq!(app.store.state(), "unsealed");
}
