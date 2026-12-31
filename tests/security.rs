mod common;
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
    let (dir, router, _) = fixture_with_state(registry, restricted);
    (dir, router)
}
fn fixture_with_state(registry: Registry, restricted: bool) -> (TempDir, axum::Router, Arc<App>) {
    fixture_with_cipher(
        registry,
        restricted,
        pqc_service::envelope::StorageCipher::default(),
    )
}
fn fixture_with_cipher(
    registry: Registry,
    restricted: bool,
    cipher: pqc_service::envelope::StorageCipher,
) -> (TempDir, axum::Router, Arc<App>) {
    fixture_with_customer_registration(registry, restricted, cipher, false)
}
fn fixture_with_customer_registration(
    registry: Registry,
    restricted: bool,
    cipher: pqc_service::envelope::StorageCipher,
    customer_registration: bool,
) -> (TempDir, axum::Router, Arc<App>) {
    let dir = TempDir::new().unwrap();
    let store = Store::open_with_cipher(
        &dir.path().join("keys.sqlite"),
        Zeroizing::new([7; 32]),
        &registry,
        cipher,
        common::identity(&dir.path().join("keys.sqlite")),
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
    if customer_registration {
        for principal in &mut principals {
            principal.profiles.insert("customer-held-kem".into());
            principal.operations.insert("register-public".into());
        }
    }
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
        identities: Default::default(),
    });
    (dir, router(app.clone()), app)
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
    let store = Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path),
    )
    .unwrap();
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
    let store = Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path),
    )
    .unwrap();
    assert_eq!(
        store.load("a", &"a".repeat(32)).unwrap().metadata.profile,
        old
    );
    drop(store);
    assert_eq!(registry.resolve(&old.id, None).unwrap().revision, 3);
    registry.profiles[0].context = "mutated".into();
    assert!(Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path)
    )
    .is_err());
}
#[test]
fn encryption_detects_wrong_wrapping_key_and_metadata_tampering() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("keys.sqlite");
    let registry = registry();
    let store = Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path),
    )
    .unwrap();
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
    assert!(Store::open(
        &path,
        Zeroizing::new([8; 32]),
        &registry,
        common::identity(&path)
    )
    .is_err());
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("UPDATE keys SET metadata='changed-record-format'", [])
        .unwrap();
    drop(db);
    assert!(Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path)
    )
    .is_err());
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
    let store = Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path),
    )
    .unwrap();
    assert!(Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path)
    )
    .is_err());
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
    // SQLite alone is not a complete guarded checkpoint. Never invent genesis
    // for the copied database; restore the exact stopped anchor and guard too.
    assert!(Store::sealed(&backup, &registry, common::identity(&backup)).is_err());
    for extension in ["sqlite.lock", "admission.json"] {
        std::fs::copy(
            path.with_extension(extension),
            backup.with_extension(extension),
        )
        .unwrap();
    }
    let recovered = Store::open(
        &backup,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&backup),
    )
    .unwrap();
    let record = recovered.load("a", &"b".repeat(32)).unwrap();
    let (ct, expected) = crypto::encapsulate(&pk).unwrap();
    assert_eq!(
        *crypto::decapsulate(&record.secret, &ct).unwrap(),
        *expected
    );
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn audit_storage_failure_prevents_crypto_operation() {
    let (dir, app, state) = fixture_with_state(registry(), false);
    let db = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    state
        .store
        .inject_test_failure("audit", None, None)
        .unwrap();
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
    let (_dir, app, state) = fixture_with_state(registry(), false);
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
    // Store an authenticated archived record through the current storage format.
    let metadata = pqc_service::store::KeyMetadata {
        id: "e".repeat(32),
        tenant: "a".into(),
        profile,
        public_key: vec![0; 1952],
        created_at: 1,
        replaces: None,
    };
    state.store.insert(metadata, &[0; 4032]).unwrap();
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
#[cfg(feature = "test-faults")]
#[test]
fn storage_enforces_usage_budget_and_preserves_wrapping_key_identity_when_empty() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("keys.sqlite");
    let registry = registry();
    let store = Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path),
    )
    .unwrap();
    store
        .apply_test_state(&format!(
            "UPDATE storage_policy SET encryptions={}",
            pqc_service::envelope::MAX_ENCRYPTIONS
        ))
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
    drop(store);
    assert!(Store::open(
        &path,
        Zeroizing::new([8; 32]),
        &registry,
        common::identity(&path)
    )
    .is_err());
    assert!(Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path)
    )
    .is_ok());
}
#[test]
fn server_refuses_legacy_ciphertext_without_implicit_migration() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("legacy.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE keys (id TEXT); INSERT INTO keys VALUES('retained');")
        .unwrap();
    drop(db);
    assert!(Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry(),
        common::identity(&path)
    )
    .is_err());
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
    drop(Store::open(&path, Zeroizing::new([7; 32]), &r, common::identity(&path)).unwrap());
    r.profiles[0].description = Some("Changed without incrementing revision".into());
    assert!(Store::open(&path, Zeroizing::new([7; 32]), &r, common::identity(&path)).is_err());
    r.profiles[0].description = Some(" ".into());
    assert!(r.validate().is_err());
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn key_mutations_and_completion_audits_commit_or_rollback_together() {
    use pqc_service::envelope::StorageCipher;
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        for operation in ["create", "rotate", "disable", "delete"] {
            let (dir, app, state) = fixture_with_cipher(registry(), false, cipher);
            let path = dir.path().join("keys.sqlite");
            let original = create(&app, "document-signing").await;
            let id = original["key_id"].as_str().unwrap();
            if operation == "delete" {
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
            }
            let snapshot = || {
                let db = rusqlite::Connection::open(&path).unwrap();
                let mut query=db.prepare("SELECT id,storage_key_id,nonce,encrypted,public_key_hash FROM keys ORDER BY id").unwrap();
                let rows = query
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, Vec<u8>>(0)?,
                            row.get::<_, u32>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            row.get::<_, Vec<u8>>(3)?,
                            row.get::<_, Vec<u8>>(4)?,
                        ))
                    })
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let uses: i64 = db
                    .query_row("SELECT encryptions FROM storage_policy", [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                (rows, uses)
            };
            let before = snapshot();
            let completions = |events: &[Value]| {
                events
                    .iter()
                    .filter(|event| {
                        event["operation"] == operation
                            && event["state"] == "completed"
                            && event["status"] == 200
                    })
                    .count()
            };
            let baseline = completions(&common::audit_events(&path));
            state
                .store
                .inject_test_failure("audit", Some(operation), Some("completed"))
                .unwrap();
            let route = if operation == "create" {
                "/v1/keys".to_owned()
            } else if operation == "delete" {
                format!("/v1/keys/{id}")
            } else {
                format!("/v1/keys/{id}/{operation}")
            };
            let method = if operation == "delete" {
                "DELETE"
            } else {
                "POST"
            };
            let body = if operation == "create" || operation == "rotate" {
                json!({"profile_id":"document-signing"})
            } else {
                json!({})
            };
            assert_eq!(
                call(&app, TOKEN, method, &route, body.clone()).await.0,
                StatusCode::SERVICE_UNAVAILABLE
            );
            let after = snapshot();
            assert_eq!(
                before.0, after.0,
                "{operation} changed a key after audit failure"
            );
            assert_eq!(
                after.1 - before.1,
                if operation == "delete" { 0 } else { 1 },
                "reserved encryption use must remain consumed"
            );
            let events = common::audit_events(&path);
            assert_eq!(completions(&events), baseline);
            assert!(events.iter().any(|event| event["operation"] == operation
                && event["state"] == "request_failed"
                && event["status"] == 503));
            state.store.clear_test_failure().unwrap();
            let (status, result) = call(&app, TOKEN, method, &route, body).await;
            assert_eq!(status, StatusCode::OK, "{operation}: {result}");
            let events = common::audit_events(&path);
            assert_eq!(
                completions(&events),
                baseline + 1,
                "success must have exactly one completion"
            );
            let completion = events
                .iter()
                .rev()
                .find(|event| event["operation"] == operation && event["state"] == "completed")
                .unwrap();
            let expected_id = if operation == "create" || operation == "rotate" {
                result["key_id"].as_str().unwrap()
            } else {
                id
            };
            assert_eq!(completion["key_id"], expected_id);
            assert_eq!(completion["caller"], "a");
            assert_eq!(completion["tenant"], "a");
            assert!(completion["request_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty()));
            if operation == "rotate" {
                assert_eq!(completion["replaces"], id);
            }
        }
    }
}
#[cfg(feature = "test-faults")]
#[tokio::test]
async fn public_registration_audit_failure_leaves_no_record_or_duplicate_fingerprint() {
    use pqc_service::envelope::StorageCipher;
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let (dir, app, state) = fixture_with_customer_registration(registry(), false, cipher, true);
        let path = dir.path().join("keys.sqlite");
        let (public, _) = crypto::generate(&Algorithm::MlKem1024).unwrap();
        let body = json!({"profile_id":"customer-held-kem","public_key":B64.encode(public)});
        state
            .store
            .inject_test_failure("audit", Some("register-public"), Some("completed"))
            .unwrap();
        assert_eq!(
            call(
                &app,
                TOKEN,
                "POST",
                "/v1/keys/register-public",
                body.clone()
            )
            .await
            .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let db = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM keys", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert!(!common::audit_events(&path)
            .iter()
            .any(|event| event["operation"] == "register-public" && event["state"] == "completed"));
        state.store.clear_test_failure().unwrap();
        let (status, result) = call(&app, TOKEN, "POST", "/v1/keys/register-public", body).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        let events = common::audit_events(&path);
        let completions: Vec<_> = events
            .iter()
            .filter(|event| {
                event["operation"] == "register-public" && event["state"] == "completed"
            })
            .collect();
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0]["key_id"], result["key_id"]);
    }
}
