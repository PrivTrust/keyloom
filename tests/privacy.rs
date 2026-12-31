mod common;
use axum::{
    body::{Body, Bytes},
    http::{Request, StatusCode},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use http_body_util::BodyExt;
use pqc_service::{
    api::{router, App, Principal},
    crypto, digest,
    profile::{DataPolicy, DigestAlgorithm, KeyCustody, Registry},
    store::Store,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha384, Sha512};
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};
use tower::ServiceExt;
use zeroize::Zeroizing;
const TOKEN: &str = "privacy-test-token-000000000000000001";
const OTHER: &str = "privacy-test-token-000000000000000002";
const MARKER: &[u8] = b"customer-private-document-that-never-leaves-the-client";
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()["registry"]
            .clone(),
    )
    .unwrap()
}
fn app(path: &std::path::Path, registry: Registry) -> axum::Router {
    let principals = [("private", TOKEN), ("other", OTHER)]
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
                "sign-digest",
                "verify-digest",
                "register-public",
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
        })
        .collect();
    let store = Store::open(
        path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(path),
    )
    .unwrap();
    router(Arc::new(App {
        registry,
        store,
        principals,
        capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        http_capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        operation_lock: Default::default(),
        identities: Default::default(),
    }))
}
fn fixture() -> (tempfile::TempDir, axum::Router) {
    let dir = tempfile::tempdir().unwrap();
    let router = app(&dir.path().join("keys.sqlite"), registry());
    (dir, router)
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
fn assert_not_audited(dir: &tempfile::TempDir, marker: &str) {
    for event in common::audit_events(&dir.path().join("keys.sqlite")) {
        assert!(!serde_json::to_string(&event).unwrap().contains(marker));
    }
}
#[tokio::test]
async fn client_digest_signing_verifies_locally_and_binds_digest_profile_and_key() {
    let (dir, app) = fixture();
    let key = create(&app, "document-signing-private").await;
    let id = key["key_id"].as_str().unwrap();
    assert_eq!(key["data_policy"], "digest-only");
    assert_eq!(key["digest_algorithm"], "sha-384");
    assert_eq!(
        key["data_handling"]["plaintext_accepted_for_signing"],
        false
    );
    let hash = Sha384::digest(MARKER);
    let encoded = B64.encode(hash);
    let (s, signed) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/sign-digest"),
        json!({"digest":encoded}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{signed}");
    let profile = registry()
        .resolve("document-signing-private", None)
        .unwrap()
        .clone();
    let input = digest::signing_input(&profile, id, &hash).unwrap();
    assert_eq!(
        B64.decode(signed["signing_input"].as_str().unwrap())
            .unwrap(),
        input
    );
    let public = B64.decode(key["public_key"].as_str().unwrap()).unwrap();
    let signature = B64.decode(signed["signature"].as_str().unwrap()).unwrap();
    assert!(crypto::verify(&public, &input, &signature, profile.context.as_bytes()).unwrap());
    assert!(!crypto::verify(&public, &hash, &signature, profile.context.as_bytes()).unwrap());
    let (s, verified) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/verify-digest"),
        json!({"digest":encoded,"signature":signed["signature"]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(verified["valid"], true);
    let changed = B64.encode(Sha384::digest(b"different document"));
    let (s, v) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/verify-digest"),
        json!({"digest":changed,"signature":signed["signature"]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["valid"], false);
    assert_eq!(
        call(
            &app,
            OTHER,
            "POST",
            &format!("/v1/keys/{id}/sign-digest"),
            json!({"digest":encoded})
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_not_audited(&dir, std::str::from_utf8(MARKER).unwrap());
    assert_not_audited(&dir, &encoded);
}
struct MustNotRead;
impl http_body::Body for MustNotRead {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        panic!("body polled before profile policy rejection")
    }
}
#[tokio::test]
async fn privacy_key_rejects_plaintext_routes_without_polling_request_body() {
    let (_dir, app) = fixture();
    let key = create(&app, "document-signing-private").await;
    let id = key["key_id"].as_str().unwrap();
    for operation in ["sign", "verify"] {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/v1/keys/{id}/{operation}"))
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::new(MustNotRead))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}
#[tokio::test]
async fn digest_endpoints_reject_document_fields_wrong_lengths_and_algorithm_override() {
    let (_dir, app) = fixture();
    let key = create(&app, "document-signing-private").await;
    let id = key["key_id"].as_str().unwrap();
    let path = format!("/v1/keys/{id}/sign-digest");
    let digest = B64.encode(Sha384::digest(MARKER));
    for body in [
        json!({"digest":digest,"message":"must-not-be-accepted"}),
        json!({"digest":digest,"digest_algorithm":"sha-512"}),
        json!({"digest":digest,"filename":"private.txt"}),
        json!({"message":"document"}),
    ] {
        assert_eq!(
            call(&app, TOKEN, "POST", &path, body).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    for bytes in [vec![0; 47], vec![0; 49], vec![0; 64]] {
        assert_eq!(
            call(
                &app,
                TOKEN,
                "POST",
                &path,
                json!({"digest":B64.encode(bytes)})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &path,
            json!({"digest":"x".repeat(600)})
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let general = create(&app, "document-signing").await;
    let path = format!(
        "/v1/keys/{}/sign-digest",
        general["key_id"].as_str().unwrap()
    );
    assert_eq!(
        call(&app, TOKEN, "POST", &path, json!({"digest":digest}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
}
#[tokio::test]
async fn local_encryption_sends_only_kem_ciphertext_and_decrypts_on_customer_side() {
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };
    let (dir, app) = fixture();
    let key = create(&app, "local-encryption").await;
    let id = key["key_id"].as_str().unwrap();
    let public = B64.decode(key["public_key"].as_str().unwrap()).unwrap();
    let (ct, secret) = crypto::encapsulate(&public).unwrap();
    let salt = crypto::random::<32>().unwrap();
    let nonce = crypto::random::<12>().unwrap();
    let mut aes_key = Zeroizing::new([0; 32]);
    // Test-only application protocol: production SDK KDF/envelope requires its own review.
    hkdf::Hkdf::<Sha384>::new(Some(&salt), &secret)
        .expand(b"privacy-workflow-test-v1", aes_key.as_mut())
        .unwrap();
    let cipher = Aes256Gcm::new_from_slice(&*aes_key).unwrap();
    let encrypted = cipher.encrypt(&Nonce::from(nonce), MARKER).unwrap();
    let (s, v) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/decapsulate"),
        json!({"ciphertext":B64.encode(ct)}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let recovered = Zeroizing::new(B64.decode(v["shared_secret"].as_str().unwrap()).unwrap());
    assert_eq!(*secret, *recovered);
    let mut recovered_key = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<Sha384>::new(Some(&salt), &recovered)
        .expand(b"privacy-workflow-test-v1", recovered_key.as_mut())
        .unwrap();
    let cipher = Aes256Gcm::new_from_slice(&*recovered_key).unwrap();
    assert_eq!(
        cipher
            .decrypt(&Nonce::from(nonce), encrypted.as_slice())
            .unwrap(),
        MARKER
    );
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/encapsulate"),
            json!({"plaintext":"not-an-encapsulation-input"})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_not_audited(&dir, std::str::from_utf8(MARKER).unwrap());
}
#[tokio::test]
async fn customer_held_key_registration_never_imports_private_material() {
    let (dir, app) = fixture();
    let (public, private) = crypto::generate(&pqc_service::profile::Algorithm::MlKem1024).unwrap();
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            "/v1/keys",
            json!({"profile_id":"customer-held-kem"})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (s, key) = call(
        &app,
        TOKEN,
        "POST",
        "/v1/keys/register-public",
        json!({"profile_id":"customer-held-kem","public_key":B64.encode(&public)}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{key}");
    let id = key["key_id"].as_str().unwrap();
    assert_eq!(key["key_custody"], "customer");
    assert_eq!(key["data_handling"]["service_holds_private_key"], false);
    assert_eq!(key["data_handling"]["service_can_decapsulate"], false);
    assert_eq!(
        key["data_handling"]["server_encapsulation_exposes_shared_secret_to_service"],
        true
    );
    let (s, enc) = call(
        &app,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/encapsulate"),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let ct = B64.decode(enc["ciphertext"].as_str().unwrap()).unwrap();
    let recovered = crypto::decapsulate(&private, &ct).unwrap();
    assert_eq!(
        *recovered,
        B64.decode(enc["shared_secret"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/decapsulate"),
            json!({"ciphertext":B64.encode(ct)})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let db = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    let (aad, nonce, encrypted): (String, Vec<u8>, Vec<u8>) = db
        .query_row("SELECT metadata,nonce,encrypted FROM keys", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    // An unseal key cannot directly open even an empty private-material row.
    assert!(pqc_service::envelope::open(&[7; 32], &nonce, &encrypted, aad.as_bytes()).is_err());
    // The ciphertext now contains metadata even for a public-only record.
    assert!(encrypted.len() > 16);
    let (s, _) = call(&app, OTHER, "GET", &format!("/v1/keys/{id}"), json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(call(&app,TOKEN,"POST","/v1/keys/register-public",json!({"profile_id":"customer-held-kem","public_key":B64.encode(&public),"private_key":B64.encode(&*private)})).await.0,StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            "/v1/keys/register-public",
            json!({"profile_id":"customer-held-kem","public_key":B64.encode(vec![255;1568])})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    drop(app);
    let stored = Store::open(
        &dir.path().join("keys.sqlite"),
        Zeroizing::new([7; 32]),
        &registry(),
        common::identity(&dir.path().join("keys.sqlite")),
    )
    .unwrap();
    assert!(stored.load("private", id).unwrap().secret.is_empty());
}
#[tokio::test]
async fn digest_policy_is_pinned_across_restart_and_updates_require_new_revision() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    let mut registry = registry();
    let router = app(&path, registry.clone());
    let key = create(&router, "document-signing-private").await;
    let id = key["key_id"].as_str().unwrap().to_owned();
    drop(router);
    let mut next = registry
        .resolve("document-signing-private", None)
        .unwrap()
        .clone();
    next.revision = 2;
    next.digest_algorithm = Some(DigestAlgorithm::Sha512);
    registry.profiles.push(next);
    registry.active.insert("document-signing-private".into(), 2);
    let router = app(&path, registry.clone());
    let (_, old) = call(&router, TOKEN, "GET", &format!("/v1/keys/{id}"), json!({})).await;
    assert_eq!(old["profile_revision"], 1);
    assert_eq!(old["digest_algorithm"], "sha-384");
    assert_eq!(old["profile_configuration"]["digest_algorithm"], "sha-384");
    let (s, signed_old) = call(
        &router,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/sign-digest"),
        json!({"digest":B64.encode(Sha384::digest(MARKER))}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        signed_old["profile_configuration"]["digest_algorithm"],
        "sha-384"
    );
    assert_eq!(
        call(
            &router,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/sign-digest"),
            json!({"digest":B64.encode(Sha512::digest(MARKER))})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    let new = create(&router, "document-signing-private").await;
    let path = format!("/v1/keys/{}/sign-digest", new["key_id"].as_str().unwrap());
    assert_eq!(
        call(
            &router,
            TOKEN,
            "POST",
            &path,
            json!({"digest":B64.encode(Sha512::digest(MARKER))})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &router,
            TOKEN,
            "POST",
            &path,
            json!({"digest":B64.encode(Sha384::digest(MARKER))})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    drop(router);
    let old = registry
        .profiles
        .iter_mut()
        .find(|p| p.id == "document-signing-private" && p.revision == 1)
        .unwrap();
    old.data_policy = Some(DataPolicy::ServerMessage);
    old.digest_algorithm = None;
    old.operations = ["sign".into(), "verify".into()].into();
    assert!(Store::open(
        &dir.path().join("keys.sqlite"),
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&dir.path().join("keys.sqlite"))
    )
    .is_err());
}
#[test]
fn inconsistent_data_policies_fail_configuration_validation() {
    let base = registry();
    for change in 0..5 {
        let mut r = base.clone();
        let p = r
            .profiles
            .iter_mut()
            .find(|p| p.id == "document-signing-private")
            .unwrap();
        match change {
            0 => p.digest_algorithm = None,
            1 => {
                p.operations.insert("sign".into());
            }
            2 => p.key_custody = Some(KeyCustody::Customer),
            3 => p.data_policy = Some(DataPolicy::LocalEncryption),
            _ => p.data_policy = Some(DataPolicy::ServerMessage),
        }
        assert!(r.validate().is_err());
    }
    let mut r = base;
    let p = r
        .profiles
        .iter_mut()
        .find(|p| p.id == "customer-held-kem")
        .unwrap();
    p.operations.insert("decapsulate".into());
    assert!(r.validate().is_err());
}

#[test]
fn sdk_digest_envelope_matches_independent_cross_language_golden_bytes() {
    fn hex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/digest-envelope-v1.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let profile: pqc_service::profile::Profile =
            serde_json::from_value(case["profile"].clone()).unwrap();
        let id = case["key_id"].as_str().unwrap();
        let digest = hex(case["digest_hex"].as_str().unwrap());
        let input = digest::signing_input(&profile, id, &digest).unwrap();
        assert_eq!(input, hex(case["signing_input_hex"].as_str().unwrap()));
        let mut changed = profile.clone();
        changed.revision += 1;
        assert_ne!(input, digest::signing_input(&changed, id, &digest).unwrap());
        let mut changed = profile.clone();
        changed.context.push('x');
        assert_ne!(input, digest::signing_input(&changed, id, &digest).unwrap());
        let mut changed = profile;
        changed.id.push('x');
        assert_ne!(input, digest::signing_input(&changed, id, &digest).unwrap());
    }
}
#[tokio::test]
async fn privacy_tenant_policy_cannot_select_general_profiles_or_request_policy_override() {
    let dir = tempfile::tempdir().unwrap();
    let registry = registry();
    let policy: Value =
        serde_json::from_str(include_str!("../config/privacy-client.example.json")).unwrap();
    let principal = Principal {
        id: "private".into(),
        tenant: "private".into(),
        token_hash: Sha384::digest(TOKEN.as_bytes()).into(),
        operations: policy["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect(),
        profiles: policy["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect(),
        requests_per_minute: 1000,
        window: Mutex::new((Instant::now(), 0)),
    };
    let store = Store::open(
        &dir.path().join("keys.sqlite"),
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&dir.path().join("keys.sqlite")),
    )
    .unwrap();
    let app = router(Arc::new(App {
        registry,
        store,
        principals: vec![principal],
        capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        http_capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        operation_lock: Default::default(),
        identities: Default::default(),
    }));
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            "/v1/keys",
            json!({"profile_id":"document-signing"})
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
            json!({"profile_id":"document-signing-private","data_policy":"server-message"})
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let key = create(&app, "document-signing-private").await;
    let id = key["key_id"].as_str().unwrap();
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/sign"),
            json!({"message":B64.encode(MARKER)})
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
            &format!("/v1/keys/{id}/sign-digest"),
            json!({"digest":B64.encode(Sha384::digest(MARKER))})
        )
        .await
        .0,
        StatusCode::OK
    );
}
#[tokio::test]
async fn public_only_rotation_and_digest_disabled_state_preserve_boundaries() {
    let (dir, app) = fixture();
    let key = create(&app, "document-signing-private").await;
    let id = key["key_id"].as_str().unwrap();
    let digest = B64.encode(Sha384::digest(MARKER));
    let path = format!("/v1/keys/{id}");
    let (_, signed) = call(
        &app,
        TOKEN,
        "POST",
        &format!("{path}/sign-digest"),
        json!({"digest":digest}),
    )
    .await;
    assert_eq!(
        call(&app, TOKEN, "POST", &format!("{path}/disable"), json!({}))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            TOKEN,
            "POST",
            &format!("{path}/sign-digest"),
            json!({"digest":digest})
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
            &format!("{path}/verify-digest"),
            json!({"digest":digest,"signature":signed["signature"]})
        )
        .await
        .1["valid"],
        true
    );
    let (pk, _) = crypto::generate(&pqc_service::profile::Algorithm::MlKem1024).unwrap();
    let (_, old) = call(
        &app,
        TOKEN,
        "POST",
        "/v1/keys/register-public",
        json!({"profile_id":"customer-held-kem","public_key":B64.encode(pk)}),
    )
    .await;
    let (pk, _) = crypto::generate(&pqc_service::profile::Algorithm::MlKem1024).unwrap();
    let(s,new)=call(&app,TOKEN,"POST","/v1/keys/register-public",json!({"profile_id":"customer-held-kem","public_key":B64.encode(pk),"replaces":old["key_id"]})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(new["replaces"], old["key_id"]);
    assert_ne!(new["key_id"], old["key_id"]);
    let audited = common::audit_events(&dir.path().join("keys.sqlite"))
        .iter()
        .filter(|event| {
            event["operation"] == "register-public"
                && event["state"] == "completed"
                && event["key_id"] == new["key_id"]
        })
        .count();
    assert_eq!(
        audited, 1,
        "replacement audit must identify the newly registered key"
    );
}

#[tokio::test]
async fn independent_named_sha384_and_sha512_suites_drive_signing_and_sdk_configuration() {
    let (_dir, app) = fixture();
    let (_, discovery) = call(&app, TOKEN, "GET", "/v1/profiles", json!({})).await;
    let definitions = discovery["profiles"].as_array().unwrap();
    assert!(definitions
        .iter()
        .any(|p| p["id"] == "document-signing-private" && p["digest_algorithm"] == "sha-384"));
    assert!(definitions.iter().any(
        |p| p["id"] == "document-signing-private-sha512" && p["digest_algorithm"] == "sha-512"
    ));
    for (name, algorithm, hash) in [
        (
            "document-signing-private",
            "sha-384",
            Sha384::digest(MARKER).to_vec(),
        ),
        (
            "document-signing-private-sha512",
            "sha-512",
            Sha512::digest(MARKER).to_vec(),
        ),
    ] {
        let key = create(&app, name).await;
        let id = key["key_id"].as_str().unwrap();
        let configuration = &key["profile_configuration"];
        assert_eq!(configuration["id"], name);
        assert_eq!(configuration["algorithm"], "ml-dsa-87");
        assert_eq!(configuration["digest_algorithm"], algorithm);
        assert_eq!(configuration["data_policy"], "digest-only");
        let profile: pqc_service::profile::Profile =
            serde_json::from_value(configuration.clone()).unwrap();
        let (s, signed) = call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/sign-digest"),
            json!({"digest":B64.encode(&hash)}),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{signed}");
        assert_eq!(signed["profile_configuration"], *configuration);
        assert_eq!(signed["digest_algorithm"], algorithm);
        assert_eq!(signed["api_version"], "v1");
        let input = digest::signing_input(&profile, id, &hash).unwrap();
        let public = B64.decode(key["public_key"].as_str().unwrap()).unwrap();
        let signature = B64.decode(signed["signature"].as_str().unwrap()).unwrap();
        assert!(crypto::verify(&public, &input, &signature, profile.context.as_bytes()).unwrap());
        let (s, verified) = call(
            &app,
            TOKEN,
            "POST",
            &format!("/v1/keys/{id}/verify-digest"),
            json!({"digest":B64.encode(&hash),"signature":signed["signature"]}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(verified["valid"], true);
        assert_eq!(verified["profile_configuration"], *configuration);
        let wrong = if algorithm == "sha-512" {
            Sha384::digest(MARKER).to_vec()
        } else {
            Sha512::digest(MARKER).to_vec()
        };
        assert_eq!(
            call(
                &app,
                TOKEN,
                "POST",
                &format!("/v1/keys/{id}/sign-digest"),
                json!({"digest":B64.encode(wrong)})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
}
#[tokio::test]
async fn profile_name_is_opaque_and_does_not_select_algorithms_by_string_matching() {
    let dir = tempfile::tempdir().unwrap();
    let mut configuration = registry();
    let mut named = configuration
        .resolve("document-signing-private-sha512", None)
        .unwrap()
        .clone();
    named.id = "finance-document-policy".into();
    configuration.active.insert(named.id.clone(), 1);
    configuration.profiles.push(named.clone());
    configuration.validate().unwrap();
    let router = app(&dir.path().join("keys.sqlite"), configuration);
    let key = create(&router, "finance-document-policy").await;
    let id = key["key_id"].as_str().unwrap();
    assert_eq!(key["digest_algorithm"], "sha-512");
    assert_eq!(
        key["profile_configuration"]["id"],
        "finance-document-policy"
    );
    let (s, _) = call(
        &router,
        TOKEN,
        "POST",
        &format!("/v1/keys/{id}/sign-digest"),
        json!({"digest":B64.encode(Sha512::digest(MARKER))}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let mut duplicate = registry();
    duplicate.profiles.push(
        duplicate
            .resolve("document-signing-private-sha512", None)
            .unwrap()
            .clone(),
    );
    assert!(duplicate.validate().is_err());
}

#[tokio::test]
async fn profile_discovery_distinguishes_plaintext_from_digest_and_kem_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir.path().join("keys.sqlite"), registry());
    let (status, response) = call(&app, TOKEN, "GET", "/v1/profiles", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    for entry in response["catalog"].as_array().unwrap() {
        let profile = &entry["profile"];
        let expected = profile["id"] == "document-signing";
        assert_eq!(entry["document_plaintext_received"], expected);
        assert!(profile.get("document_plaintext_received").is_none());
    }
}
