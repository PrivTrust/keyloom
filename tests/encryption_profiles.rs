use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use http_body_util::BodyExt;
use pqc_service::{
    api::{router, App, Principal},
    crypto,
    profile::{EncryptionKdf, Profile, Registry},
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
const TOKEN: &str = "encryption-profile-test-token-00000001";
const DOCUMENT: &[u8] = b"private document never submitted to the API";
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()["registry"]
            .clone(),
    )
    .unwrap()
}
fn app(path: &std::path::Path, registry: Registry) -> axum::Router {
    let principal = Principal {
        id: "client".into(),
        tenant: "tenant".into(),
        token_hash: Sha384::digest(TOKEN.as_bytes()).into(),
        operations: [
            "profiles",
            "create",
            "public-key",
            "encapsulate",
            "decapsulate",
            "register-public",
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
    let store = Store::open(path, Zeroizing::new([7; 32]), &registry).unwrap();
    router(Arc::new(App {
        registry,
        store,
        principals: vec![principal],
        capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        http_capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        operation_lock: Default::default(),
    }))
}
async fn call(app: &axum::Router, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}
async fn create(app: &axum::Router, name: &str) -> Value {
    let (s, v) = call(app, "POST", "/v1/keys", json!({"profile_id":name})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}
fn derive(profile: &Profile, secret: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    match profile.encryption_suite.unwrap().kdf {
        EncryptionKdf::HkdfSha384 => hkdf::Hkdf::<Sha384>::new(Some(salt), secret)
            .expand(info, key.as_mut())
            .unwrap(),
        EncryptionKdf::HkdfSha512 => hkdf::Hkdf::<Sha512>::new(Some(salt), secret)
            .expand(info, key.as_mut())
            .unwrap(),
    }
    key
}
#[tokio::test]
async fn each_named_encryption_suite_drives_local_kdf_and_aes_without_document_transfer() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir.path().join("keys.sqlite"), registry());
    for (name, kdf) in [
        ("encryption-standard", "hkdf-sha384"),
        ("encryption-sha512", "hkdf-sha512"),
    ] {
        let key = create(&app, name).await;
        let id = key["key_id"].as_str().unwrap();
        let configuration = &key["profile_configuration"];
        assert_eq!(configuration["algorithm"], "ml-kem-1024");
        assert_eq!(configuration["encryption_suite"]["kdf"], kdf);
        assert_eq!(configuration["encryption_suite"]["cipher"], "aes-256-gcm");
        let profile: Profile = serde_json::from_value(configuration.clone()).unwrap();
        let params = key["encryption_parameters"].clone();
        assert_eq!(params["key_bytes"], 32);
        assert_eq!(params["nonce_bytes"], 12);
        assert_eq!(params["tag_bytes"], 16);
        assert_eq!(params["hkdf_salt_bytes"], 32);
        assert_eq!(params["execution"], "customer-side");
        let (s, enc) = call(
            &app,
            "POST",
            &format!("/v1/keys/{id}/encapsulate"),
            json!({}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(enc["profile_configuration"], *configuration);
        assert_eq!(enc["encryption_parameters"], params);
        let secret = Zeroizing::new(B64.decode(enc["shared_secret"].as_str().unwrap()).unwrap());
        let salt = crypto::random::<32>().unwrap();
        let nonce = crypto::random::<12>().unwrap();
        // Test-only binding. A production SDK requires its reviewed complete protocol/AAD format.
        let info = format!(
            "encryption-test:{}:{}:{}:{}",
            profile.id, profile.revision, profile.context, kdf
        );
        let aes = derive(&profile, &secret, &salt, info.as_bytes());
        let cipher = Aes256Gcm::new_from_slice(&*aes).unwrap();
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                aes_gcm::aead::Payload {
                    msg: DOCUMENT,
                    aad: info.as_bytes(),
                },
            )
            .unwrap();
        let (s, dec) = call(
            &app,
            "POST",
            &format!("/v1/keys/{id}/decapsulate"),
            json!({"ciphertext":enc["ciphertext"]}),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(dec["profile_configuration"], *configuration);
        assert_eq!(dec["encryption_parameters"], params);
        let recovered = Zeroizing::new(B64.decode(dec["shared_secret"].as_str().unwrap()).unwrap());
        let aes_recovered = derive(&profile, &recovered, &salt, info.as_bytes());
        assert_eq!(*aes, *aes_recovered);
        let cipher = Aes256Gcm::new_from_slice(&*aes_recovered).unwrap();
        assert_eq!(
            cipher
                .decrypt(
                    &Nonce::from(nonce),
                    aes_gcm::aead::Payload {
                        msg: &ciphertext,
                        aad: info.as_bytes()
                    }
                )
                .unwrap(),
            DOCUMENT
        );
        let mut wrong = profile.clone();
        wrong.encryption_suite.as_mut().unwrap().kdf = if kdf == "hkdf-sha384" {
            EncryptionKdf::HkdfSha512
        } else {
            EncryptionKdf::HkdfSha384
        };
        let wrong_key = derive(&wrong, &recovered, &salt, info.as_bytes());
        assert_ne!(*aes, *wrong_key);
        assert!(Aes256Gcm::new_from_slice(&*wrong_key)
            .unwrap()
            .decrypt(
                &Nonce::from(nonce),
                aes_gcm::aead::Payload {
                    msg: &ciphertext,
                    aad: info.as_bytes()
                }
            )
            .is_err());
        assert_eq!(
            call(
                &app,
                "POST",
                &format!("/v1/keys/{id}/encapsulate"),
                json!({"kdf":"hkdf-sha512"})
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(call(&app,"POST",&format!("/v1/keys/{id}/decapsulate"),json!({"ciphertext":enc["ciphertext"],"encryption_suite":{"kdf":"hkdf-sha384","cipher":"aes-256-gcm"}})).await.0,StatusCode::UNPROCESSABLE_ENTITY);
    }
    let db = rusqlite::Connection::open(dir.path().join("keys.sqlite")).unwrap();
    let mut q = db.prepare("SELECT event FROM audit").unwrap();
    for event in q.query_map([], |r| r.get::<_, String>(0)).unwrap() {
        assert!(!event
            .unwrap()
            .contains(std::str::from_utf8(DOCUMENT).unwrap()));
    }
}
#[tokio::test]
async fn customer_held_encryption_suite_has_parameters_but_no_server_decapsulation() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(&dir.path().join("keys.sqlite"), registry());
    let (public, private) = crypto::generate(&pqc_service::profile::Algorithm::MlKem1024).unwrap();
    let (s, key) = call(
        &app,
        "POST",
        "/v1/keys/register-public",
        json!({"profile_id":"customer-encryption-sha512","public_key":B64.encode(public)}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(key["encryption_parameters"]["kdf"], "hkdf-sha512");
    assert_eq!(key["key_custody"], "customer");
    let id = key["key_id"].as_str().unwrap();
    let (s, enc) = call(
        &app,
        "POST",
        &format!("/v1/keys/{id}/encapsulate"),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(enc["encryption_parameters"], key["encryption_parameters"]);
    assert_eq!(enc["profile_configuration"], key["profile_configuration"]);
    let ct = B64.decode(enc["ciphertext"].as_str().unwrap()).unwrap();
    assert_eq!(
        *crypto::decapsulate(&private, &ct).unwrap(),
        B64.decode(enc["shared_secret"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        call(
            &app,
            "POST",
            &format!("/v1/keys/{id}/decapsulate"),
            json!({"ciphertext":enc["ciphertext"]})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
}
#[tokio::test]
async fn encryption_suite_is_pinned_after_defaults_change_and_legacy_profiles_gain_no_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    let mut r = registry();
    let router = app(&path, r.clone());
    let old = create(&router, "encryption-standard").await;
    let id = old["key_id"].as_str().unwrap().to_owned();
    let legacy = create(&router, "local-encryption").await;
    assert!(legacy["encryption_parameters"].is_null());
    assert!(legacy["profile_configuration"]
        .get("encryption_suite")
        .is_none());
    drop(router);
    let mut next = r.resolve("encryption-standard", None).unwrap().clone();
    next.revision = 2;
    next.encryption_suite.as_mut().unwrap().kdf = EncryptionKdf::HkdfSha512;
    r.profiles.push(next);
    r.active.insert("encryption-standard".into(), 2);
    let router = app(&path, r.clone());
    let (_, retrieved) = call(&router, "GET", &format!("/v1/keys/{id}"), json!({})).await;
    assert_eq!(
        retrieved["profile_configuration"],
        old["profile_configuration"]
    );
    let (s, enc) = call(
        &router,
        "POST",
        &format!("/v1/keys/{id}/encapsulate"),
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(enc["encryption_parameters"]["kdf"], "hkdf-sha384");
    let new = create(&router, "encryption-standard").await;
    assert_eq!(new["profile_revision"], 2);
    assert_eq!(new["encryption_parameters"]["kdf"], "hkdf-sha512");
    drop(router);
    r.profiles
        .iter_mut()
        .find(|p| p.id == "encryption-standard" && p.revision == 1)
        .unwrap()
        .encryption_suite
        .as_mut()
        .unwrap()
        .kdf = EncryptionKdf::HkdfSha512;
    assert!(Store::open(&path, Zeroizing::new([7; 32]), &r).is_err());
}
#[test]
fn invalid_encryption_compositions_fail_closed() {
    let mut r = registry();
    let suite = r
        .resolve("encryption-standard", None)
        .unwrap()
        .encryption_suite;
    r.profiles
        .iter_mut()
        .find(|p| p.id == "document-signing-private")
        .unwrap()
        .encryption_suite = suite;
    assert!(r.validate().is_err());
    let mut r = registry();
    r.profiles
        .iter_mut()
        .find(|p| p.id == "session-kem" && p.revision == 1)
        .unwrap()
        .encryption_suite = suite;
    assert!(r.validate().is_err());
    let definition =
        serde_json::to_value(registry().resolve("encryption-standard", None).unwrap()).unwrap();
    for (field, value) in [
        ("kdf", json!("hkdf-sha256")),
        ("cipher", json!("aes-128-gcm")),
        ("key_bytes", json!(16)),
    ] {
        let mut bad = definition.clone();
        bad["encryption_suite"][field] = value;
        assert!(serde_json::from_value::<Profile>(bad).is_err());
    }
}
#[tokio::test]
async fn arbitrary_encryption_name_uses_fields_and_request_override_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let mut r = registry();
    let mut profile = r.resolve("encryption-sha512", None).unwrap().clone();
    profile.id = "finance-vault".into();
    r.active.insert(profile.id.clone(), 1);
    r.profiles.push(profile);
    let app = app(&dir.path().join("keys.sqlite"), r);
    let key = create(&app, "finance-vault").await;
    assert_eq!(key["encryption_parameters"]["kdf"], "hkdf-sha512");
    assert_eq!(key["encryption_parameters"]["cipher"], "aes-256-gcm");
    assert_eq!(call(&app,"POST","/v1/keys",json!({"profile_id":"finance-vault","encryption_suite":{"kdf":"hkdf-sha384","cipher":"aes-256-gcm"}})).await.0,StatusCode::UNPROCESSABLE_ENTITY);
}

#[test]
fn selected_kdfs_match_independent_extract_expand_vectors_for_sdk_authors() {
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/encryption-kdf.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let name = if case["kdf"] == "hkdf-sha384" {
            "encryption-standard"
        } else {
            "encryption-sha512"
        };
        let profile = registry().resolve(name, None).unwrap().clone();
        let key = derive(
            &profile,
            &hex(case["shared_secret_hex"].as_str().unwrap()),
            &hex(case["salt_hex"].as_str().unwrap()),
            &hex(case["info_hex"].as_str().unwrap()),
        );
        assert_eq!(
            key.as_slice(),
            hex(case["derived_key_hex"].as_str().unwrap())
        );
    }
}
