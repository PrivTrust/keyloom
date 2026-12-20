use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use http_body_util::BodyExt;
use pqc_service::{
    api::{router, App, Principal},
    crypto,
    profile::{Algorithm, Registry},
    store::Store,
};
use rand_core::{CryptoRng, Error, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};
use tempfile::TempDir;
use tower::ServiceExt;
use zeroize::Zeroizing;
const TOKEN: &str = "test-token-that-is-long-enough-000001";
const OTHER: &str = "test-token-that-is-long-enough-000002";
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()["registry"]
            .clone(),
    )
    .unwrap()
}
fn fixture() -> (TempDir, axum::Router) {
    fixture_with(registry(), false)
}
fn fixture_with(registry: Registry, restricted: bool) -> (TempDir, axum::Router) {
    let dir = TempDir::new().unwrap();
    let store = Store::open(
        &dir.path().join("keys.sqlite"),
        Zeroizing::new([7; 32]),
        &registry,
    )
    .unwrap();
    let mut principals: Vec<Principal> = [("a", TOKEN), ("b", OTHER)]
        .into_iter()
        .map(|(tenant, token)| Principal {
            id: tenant.into(),
            tenant: tenant.into(),
            token_hash: Sha384::digest(token.as_bytes()).into(),
            operations: [
                "profiles",
                "create",
                "public-key",
                "sign",
                "verify",
                "encapsulate",
                "decapsulate",
                "rotate",
                "disable",
                "delete",
            ]
            .map(str::to_owned)
            .into(),
            profiles: ["document-signing", "session-kem"]
                .map(str::to_owned)
                .into(),
            requests_per_minute: 1000,
            window: Mutex::new((Instant::now(), 0)),
        })
        .collect();
    if restricted {
        principals[0].operations.remove("sign");
        principals[0].profiles.remove("session-kem");
    }
    let app = Arc::new(App {
        registry,
        store,
        principals,
        http_capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        operation_lock: Default::default(),
    });
    (dir, router(app))
}
async fn call(
    app: &axum::Router,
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
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}
async fn create(app: &axum::Router, profile: &str) -> Value {
    let (s, v) = call(
        app,
        TOKEN,
        "POST",
        "/v1/keys",
        json!({"profile_id":profile}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}
#[tokio::test]
async fn signing_is_tenant_and_purpose_bound_and_disabled_keys_can_verify() {
    let (_dir, app) = fixture();
    let key = create(&app, "document-signing").await;
    let id = key["key_id"].as_str().unwrap();
    let msg = B64.encode(br#"{"purpose":"example.documents.v1","payload":{"document":"123"}}"#);
    let (s, signed) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/sign"),
        json!({"message":msg}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/verify"),
        json!({"message":msg,"signature":signed["signature"]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["valid"], true);
    assert_eq!(
        call(&app, OTHER, "GET", &format!("/v1/keys/{id}"), json!({}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/sign"),
            json!({"message":B64.encode(br#"{"purpose":"wrong","payload":1}"#)})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/disable"),
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/sign"),
            json!({"message":msg})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/verify"),
            json!({"message":msg,"signature":signed["signature"]})
        )
        .await
        .1["valid"],
        true
    );
    assert_eq!(
        call(&app, TOKEN, "DELETE", &format!("/v1/keys/{id}"), json!({}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, TOKEN, "GET", &format!("/v1/keys/{id}"), json!({}))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}
#[tokio::test]
async fn kem_roundtrip_and_implicit_rejection() {
    let (_dir, app) = fixture();
    let key = create(&app, "session-kem").await;
    let id = key["key_id"].as_str().unwrap();
    let (s, enc) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/encapsulate"),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, dec) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/decapsulate"),
        json!({"ciphertext":enc["ciphertext"]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(enc["shared_secret"], dec["shared_secret"]);
    let mut ct = B64.decode(enc["ciphertext"].as_str().unwrap()).unwrap();
    ct[0] ^= 1;
    let (s, rejected) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/decapsulate"),
        json!({"ciphertext":B64.encode(ct)}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_ne!(enc["shared_secret"], rejected["shared_secret"]);
    assert!(rejected.get("valid").is_none());
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/decapsulate"),
            json!({"ciphertext":"AA=="})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}
#[test]
fn profiles_are_immutable_and_existing_keys_remain_pinned_across_restarts() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("keys.sqlite");
    let mut registry = registry();
    let store = Store::open(&path, Zeroizing::new([7; 32]), &registry).unwrap();
    let old = registry.profiles[0].clone();
    let (pk, sk) = crypto::generate(&old.algorithm).unwrap();
    store
        .insert(
            pqc_service::store::KeyMetadata {
                id: "a".repeat(32),
                tenant: "a".into(),
                profile: old.clone(),
                public_key: pk,
                created_at: 1,
                replaces: None,
            },
            &sk,
        )
        .unwrap();
    drop(store);
    let mut new = old.clone();
    new.revision = 3;
    new.context = "new-purpose.v2".into();
    registry.profiles.push(new);
    registry.active.insert(old.id.clone(), 3);
    let store = Store::open(&path, Zeroizing::new([7; 32]), &registry).unwrap();
    assert_eq!(
        store.load("a", &"a".repeat(32)).unwrap().metadata.profile,
        old
    );
    drop(store);
    assert_eq!(registry.resolve(&old.id, None).unwrap().revision, 3);
    registry.profiles[0].context = "mutated".into();
    assert!(Store::open(&path, Zeroizing::new([7; 32]), &registry).is_err());
}
#[test]
fn encryption_detects_wrong_wrapping_key_and_metadata_tampering() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("keys.sqlite");
    let registry = registry();
    let store = Store::open(&path, Zeroizing::new([7; 32]), &registry).unwrap();
    let (pk, sk) = crypto::generate(&Algorithm::MlKem1024).unwrap();
    store
        .insert(
            pqc_service::store::KeyMetadata {
                id: "a".repeat(32),
                tenant: "a".into(),
                profile: registry.profiles[1].clone(),
                public_key: pk,
                created_at: 1,
                replaces: None,
            },
            &sk,
        )
        .unwrap();
    drop(store);
    assert!(Store::open(&path, Zeroizing::new([8; 32]), &registry).is_err());
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE keys SET metadata=replace(metadata,'example.sessions.v1','changed.sessions.v1')",
        [],
    )
    .unwrap();
    drop(db);
    assert!(Store::open(&path, Zeroizing::new([7; 32]), &registry).is_err());
}
struct FailedRng;
impl CryptoRng for FailedRng {}
impl RngCore for FailedRng {
    fn next_u32(&mut self) -> u32 {
        panic!("must use fallible RNG")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("must use fallible RNG")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("must use fallible RNG")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::new(std::io::Error::other("injected failure")))
    }
}
#[test]
fn randomness_failures_are_not_replaced_with_fallbacks() {
    for algorithm in [Algorithm::MlKem1024, Algorithm::MlDsa87] {
        assert!(crypto::generate_with_rng(&algorithm, &mut FailedRng).is_err());
    }
}
#[tokio::test]
async fn rejects_unknown_versions_schema_fields_and_unauthenticated_requests() {
    let (_dir, app) = fixture();
    assert_eq!(
        call(
            &app,
            "invalid",
            "POST",
            "/v1/keys",
            json!({"profile_id":"document-signing"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, TOKEN, "GET", "/v2/profiles", json!({})).await.0,
        StatusCode::NOT_FOUND
    );
    let (s, v) = call(
        &app,
        TOKEN,
        "POST",
        "/v1/keys",
        json!({"profile_id":"document-signing","secret-value":"should-not-echo"}),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!v.to_string().contains("should-not-echo"));
    let (s, _) = call(
        &app,
        TOKEN,
        "POST",
        "/v1/keys",
        json!({"profile_id":"document-signing","profile_revision":999}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn profile_defaults_evolve_without_new_api_version_and_rotation_is_explicit() {
    let mut registry = registry();
    let mut v2 = registry.profiles[0].clone();
    v2.revision = 3;
    v2.context = "example.documents.v2".into();
    registry.profiles.push(v2);
    registry.active.insert("document-signing".into(), 3);
    let (_dir, app) = fixture_with(registry, false);
    let latest = create(&app, "document-signing").await;
    assert_eq!(latest["profile_revision"], 3);
    assert_eq!(latest["api_version"], "v1");
    let (s, old) = call(
        &app,
        TOKEN,
        "POST",
        "/v1/keys",
        json!({"profile_id":"document-signing","profile_revision":2}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(old["profile_revision"], 2);
    let old_id = old["key_id"].as_str().unwrap();
    let (s, new) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{old_id}/rotate"),
        json!({"profile_id":"document-signing"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(new["profile_revision"], 3);
    assert_eq!(new["replaces"], old_id);
    assert_ne!(old["key_id"], new["key_id"]);
    let (_, old_after) = call(&app, TOKEN, "GET", &format!("/v1/keys/{old_id}"), json!({})).await;
    assert_eq!(old_after["profile_revision"], 2);
    assert_eq!(old_after["disabled"], false);
}
#[tokio::test]
async fn operation_and_profile_permissions_are_independent() {
    let (_dir, app) = fixture_with(registry(), true);
    let key = create(&app, "document-signing").await;
    let id = key["key_id"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/sign"),
            json!({"message":B64.encode(br#"{"purpose":"example.documents.v1","payload":1}"#)})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            "/v1/keys",
            json!({"profile_id":"session-kem"})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (_, visible) = call(&app, TOKEN, "GET", "/v1/profiles", json!({})).await;
    assert_eq!(visible["profiles"].as_array().unwrap().len(), 1);
}
#[test]
fn randomized_signing_and_encapsulation_fail_closed() {
    let (_, sk) = crypto::generate(&Algorithm::MlDsa87).unwrap();
    assert!(crypto::sign_with_rng(&sk, b"message", b"purpose", &mut FailedRng).is_err());
    let (pk, _) = crypto::generate(&Algorithm::MlKem1024).unwrap();
    assert!(crypto::encapsulate_with_rng(&pk, &mut FailedRng).is_err());
}
#[test]
fn offline_backup_restores_keys_and_exclusive_lock_prevents_two_writers() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("keys.sqlite");
    let registry = registry();
    let store = Store::open(&path, Zeroizing::new([7; 32]), &registry).unwrap();
    assert!(Store::open(&path, Zeroizing::new([7; 32]), &registry).is_err());
    let (pk, sk) = crypto::generate(&Algorithm::MlKem1024).unwrap();
    store
        .insert(
            pqc_service::store::KeyMetadata {
                id: "b".repeat(32),
                tenant: "a".into(),
                profile: registry.profiles[1].clone(),
                public_key: pk.clone(),
                created_at: 1,
                replaces: None,
            },
            &sk,
        )
        .unwrap();
    drop(store);
    let backup = dir.path().join("restored.sqlite");
    std::fs::copy(&path, &backup).unwrap();
    let recovered = Store::open(&backup, Zeroizing::new([7; 32]), &registry).unwrap();
    let record = recovered.load("a", &"b".repeat(32)).unwrap();
    let (ct, expected) = crypto::encapsulate(&pk).unwrap();
    assert_eq!(
        *crypto::decapsulate(&record.secret, &ct).unwrap(),
        *expected
    );
}

#[tokio::test]
async fn audit_storage_failure_prevents_crypto_operation() {
    let (dir, app) = fixture();
    let db = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    db.execute_batch("CREATE TRIGGER audit_unavailable BEFORE INSERT ON audit BEGIN SELECT RAISE(FAIL,'injected audit failure'); END;").unwrap();
    let (s, _) = call(
        &app,
        TOKEN,
        "POST",
        "/v1/keys",
        json!({"profile_id":"document-signing"}),
    )
    .await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    let count: i64 = db
        .query_row("SELECT count(*) FROM keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}
#[tokio::test]
async fn oversized_request_is_rejected_without_reflecting_input() {
    let (_dir, app) = fixture();
    let (s, v) = call(
        &app,
        TOKEN,
        "POST",
        "/v1/keys",
        json!({"profile_id":"x".repeat(100_001)}),
    )
    .await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(v.to_string().len() < 100);
}

#[test]
fn cnsa_policy_rejects_legacy_defaults_and_explicit_legacy_selection() {
    let mut registry = registry();
    for algorithm in [Algorithm::MlKem768, Algorithm::MlDsa65] {
        assert!(crypto::generate(&algorithm).is_err());
    }
    assert!(registry.resolve("document-signing", Some(1)).is_none());
    assert!(registry.resolve("session-kem", Some(1)).is_none());
    registry.active.insert("session-kem".into(), 1);
    assert!(registry.validate().is_err());
}
#[tokio::test]
async fn legacy_revisions_are_archived_and_cannot_be_used_for_new_keys() {
    let (_dir, app) = fixture();
    let (_, profiles) = call(&app, TOKEN, "GET", "/v1/profiles", json!({})).await;
    assert_eq!(profiles["security_policy"], "cnsa-2.0-algorithms");
    assert_eq!(profiles["module_validation"], "not-established");
    assert!(profiles["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .all(|p| ["ml-kem-1024", "ml-dsa-87"].contains(&p["algorithm"].as_str().unwrap())));
    assert_eq!(profiles["archived_profiles"].as_array().unwrap().len(), 2);
    for id in ["document-signing", "session-kem"] {
        assert_eq!(
            call(
                &app,
                TOKEN,
                "POST",
                "/v1/keys",
                json!({"profile_id":id,"profile_revision":1})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
}
#[tokio::test]
async fn pure_mldsa_only_rejects_prehash_mode_and_archived_keys_cannot_sign() {
    let (dir, app) = fixture();
    let key = create(&app, "document-signing").await;
    let id = key["key_id"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/sign"),
            json!({"message":B64.encode(b"digest"),"prehash":true})
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let profile = registry().get("document-signing", 1).unwrap().clone();
    // Insert an authenticated archived record, simulating an offline migration.
    let db = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    let metadata = pqc_service::store::KeyMetadata {
        id: "e".repeat(32),
        tenant: "a".into(),
        profile,
        public_key: vec![0; 1952],
        created_at: 1,
        replaces: None,
    };
    let aad = serde_json::to_string(&metadata).unwrap();
    let (nonce, encrypted) =
        pqc_service::envelope::seal(&[7; 32], &[0; 4032], aad.as_bytes()).unwrap();
    db.execute(
        "INSERT INTO keys(tenant,id,metadata,nonce,encrypted) VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params!["a", metadata.id, aad, nonce.as_slice(), encrypted],
    )
    .unwrap();
    let archived = format!("/v1/keys/{}", "e".repeat(32));
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("{archived}/sign"),
            json!({"message":B64.encode(br#"{"purpose":"example.documents.v1","payload":1}"#)})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, TOKEN, "GET", &archived, json!({})).await.0,
        StatusCode::OK
    );
    let (s, rotated) = call(
        &app,
        TOKEN,
        "POST",
        &format!("{archived}/rotate"),
        json!({"profile_id":"document-signing"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rotated["algorithm"], "ml-dsa-87");
    assert_eq!(rotated["profile_revision"], 2);
}
#[test]
fn aes_storage_enforces_usage_budget_and_preserves_wrapping_key_identity_when_empty() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("keys.sqlite");
    let registry = registry();
    let store = Store::open(&path, Zeroizing::new([7; 32]), &registry).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "UPDATE storage_policy SET encryptions=?1",
        [pqc_service::envelope::MAX_ENCRYPTIONS],
    )
    .unwrap();
    let (pk, sk) = crypto::generate(&Algorithm::MlKem1024).unwrap();
    let metadata = pqc_service::store::KeyMetadata {
        id: "a".repeat(32),
        tenant: "a".into(),
        profile: registry.profiles[1].clone(),
        public_key: pk,
        created_at: 1,
        replaces: None,
    };
    assert!(store.insert(metadata, &sk).is_err());
    drop(db);
    drop(store);
    assert!(Store::open(&path, Zeroizing::new([8; 32]), &registry).is_err());
    assert!(Store::open(&path, Zeroizing::new([7; 32]), &registry).is_ok());
}
#[test]
fn server_refuses_legacy_ciphertext_without_implicit_migration() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("legacy.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE keys (id TEXT); INSERT INTO keys VALUES('retained');")
        .unwrap();
    drop(db);
    assert!(matches!(Store::open(&path,Zeroizing::new([7;32]),&registry()),Err("legacy encrypted database requires explicit offline migration; never replace or discard keys")));
    let db = rusqlite::Connection::open(&path).unwrap();
    let value: String = db
        .query_row("SELECT id FROM keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(value, "retained");
}

#[tokio::test]
async fn profile_catalog_describes_all_visible_revisions_without_leaking_other_profiles() {
    let mut r = registry();
    r.profiles[0].description = Some("Sign application documents".into());
    let (_dir, app) = fixture_with(r, true);
    let (status, response) = call(&app, TOKEN, "GET", "/v1/profiles", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let catalog = response["catalog"].as_array().unwrap();
    assert_eq!(catalog.len(), 2);
    assert!(catalog
        .iter()
        .all(|entry| entry["usage_guidance"].is_null()));
    assert!(catalog
        .iter()
        .all(|entry| entry["profile"]["id"] == "document-signing"));
    let current = catalog
        .iter()
        .find(|e| e["profile"]["revision"] == 2)
        .unwrap();
    assert_eq!(current["description"], "Sign application documents");
    assert_eq!(current["available"], true);
    assert_eq!(current["active"], true);
    assert_eq!(current["capabilities"]["kind"], "signature");
    let archived = catalog
        .iter()
        .find(|e| e["profile"]["revision"] == 1)
        .unwrap();
    assert_eq!(archived["available"], false);
    assert_eq!(archived["active"], false);
    assert!(!archived["description"].as_str().unwrap().is_empty());
    assert_eq!(
        call(&app, "invalid-token", "GET", "/v1/profiles", json!({}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn provider_capabilities_policy_and_immutable_descriptions_fail_closed() {
    use pqc_service::profile::{Algorithm, SecurityPolicy};
    let mut r = registry();
    assert!(matches!(r.security_policy, SecurityPolicy::Cnsa2));
    r.security_policy = SecurityPolicy::Supported;
    assert!(r.validate().is_ok());
    // An operator policy change cannot enable an unimplemented provider.
    r.active.insert("session-kem".into(), 1);
    assert!(r.validate().is_err());
    assert!(crypto::encapsulate_for(&Algorithm::MlDsa87, &[0; 1568]).is_err());
    assert!(crypto::validate_public_for(&Algorithm::MlKem768, &[0; 1184]).is_err());
    assert!(crypto::sign_for(&Algorithm::MlKem1024, &[], b"message", b"context").is_err());
    for algorithm in [Algorithm::MlKem1024, Algorithm::MlDsa87] {
        let descriptor = algorithm.descriptor();
        let (pk, sk) = crypto::generate(&algorithm).unwrap();
        assert_eq!(pk.len(), descriptor.public_key_bytes);
        if algorithm.is_kem() {
            let (ct, ss) = crypto::encapsulate_for(&algorithm, &pk).unwrap();
            assert_eq!(Some(ct.len()), descriptor.ciphertext_bytes);
            assert_eq!(*ss, *crypto::decapsulate_for(&algorithm, &sk, &ct).unwrap());
        } else {
            let sig = crypto::sign_for(&algorithm, &sk, b"message", b"context").unwrap();
            assert_eq!(Some(sig.len()), descriptor.signature_bytes);
            assert!(crypto::verify_for(&algorithm, &pk, b"message", &sig, b"context").unwrap());
        }
    }
    let mut r = registry();
    let original = serde_json::to_value(&r.profiles[0]).unwrap();
    assert!(original.get("description").is_none());
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("immutable.sqlite");
    drop(Store::open(&path, Zeroizing::new([7; 32]), &r).unwrap());
    r.profiles[0].description = Some("Changed without incrementing revision".into());
    assert!(Store::open(&path, Zeroizing::new([7; 32]), &r).is_err());
    r.profiles[0].description = Some(" ".into());
    assert!(r.validate().is_err());
}
