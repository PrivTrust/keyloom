//! Signing keys under tests/fixtures are public test material, never production credentials.
mod common;
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pqc_service::{
    api::{self, App, Principal},
    identity::{self, IdentityManager, Kind},
    operator::{self, Operator},
    profile::Registry,
    shamir,
    store::Store,
};
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};
use tower::ServiceExt;

fn claims(human: bool, index: usize) -> Value {
    let now = identity::now();
    json!({"iss":"https://issuer.test","aud":if human{"keyloom-operator"}else{"keyloom-workload"},"sub":if human{format!("person-{index}")}else{"system:serviceaccount:tenant:app".into()},"iat":now,"exp":now+900,"amr":["mfa"],"auth_time":now,"jti":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos().to_string()})
}
fn token(value: &Value, rotated: bool) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(
        if rotated {
            "fixture-rotated"
        } else {
            "fixture"
        }
        .into(),
    );
    let key = if rotated {
        include_bytes!("fixtures/identity-public-test-key-rotated.pem").as_slice()
    } else {
        include_bytes!("fixtures/identity-public-test-key.pem").as_slice()
    };
    encode(&header, value, &EncodingKey::from_rsa_pem(key).unwrap()).unwrap()
}
fn policy(path: &Path) -> Value {
    json!({"allow_classical_algorithms":true,"providers":[{"id":"people","kind":"human","issuer":"https://issuer.test","audience":"keyloom-operator","jwks_file":path,"max_token_lifetime_seconds":900,"allowed_algorithms":["RS256"]},{"id":"cluster","kind":"workload","issuer":"https://issuer.test","audience":"keyloom-workload","jwks_file":path,"max_token_lifetime_seconds":900,"allowed_algorithms":["RS256"]}],"operators":(1..=5).map(|i|json!({"id":format!("op{i}"),"provider":"people","subject":format!("person-{i}"),"share_index":i,"roles":["status","unseal","seal","rekey","rotate-storage","identity-admin"]})).collect::<Vec<_>>(),"workloads":[{"id":"service","provider":"cluster","subject":"system:serviceaccount:tenant:app"}]})
}
fn fixture() -> (tempfile::TempDir, Arc<App>, Router, Router) {
    fixture_cipher(Default::default())
}
fn fixture_cipher(
    cipher: pqc_service::envelope::StorageCipher,
) -> (tempfile::TempDir, Arc<App>, Router, Router) {
    fixture_policy(cipher, false)
}
fn fixture_policy(
    cipher: pqc_service::envelope::StorageCipher,
    status_reader: bool,
) -> (tempfile::TempDir, Arc<App>, Router, Router) {
    fixture_configuration(cipher, status_reader, false)
}
fn fixture_configuration(
    cipher: pqc_service::envelope::StorageCipher,
    status_reader: bool,
    membership_admin: bool,
) -> (tempfile::TempDir, Arc<App>, Router, Router) {
    let dir = tempfile::tempdir().unwrap();
    let jwks = dir.path().join("jwks.json");
    std::fs::write(
        &jwks,
        include_bytes!("fixtures/identity-public-test-key.jwks.json"),
    )
    .unwrap();
    let file = dir.path().join("identity.json");
    let mut configured = policy(&jwks);
    if membership_admin {
        for i in 0..3 {
            configured["operators"][i]["roles"]
                .as_array_mut()
                .unwrap()
                .push(json!("membership-admin"));
        }
    }
    if status_reader {
        configured["operators"][0]["roles"] = json!(["status"]);
        configured["operators"][0]
            .as_object_mut()
            .unwrap()
            .remove("share_index");
    }
    std::fs::write(&file, configured.to_string()).unwrap();
    let registry: Registry = serde_json::from_value(
        serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()["registry"]
            .clone(),
    )
    .unwrap();
    let store = Store::sealed_with_cipher(
        &dir.path().join("store.sqlite"),
        &registry,
        cipher,
        common::identity(&dir.path().join("store.sqlite")),
    )
    .unwrap();
    let identities = IdentityManager::load(file, ["service".into()].into(), 5, 3, &store).unwrap();
    let app = Arc::new(App {
        principals: vec![Principal {
            id: "service".into(),
            tenant: "tenant".into(),
            token_hash: [0; 48],
            operations: [
                "profiles",
                "create",
                "public-key",
                "encapsulate",
                "decapsulate",
            ]
            .map(str::to_string)
            .into(),
            profiles: registry.profiles.iter().map(|p| p.id.clone()).collect(),
            requests_per_minute: 10000,
            window: Mutex::new((Instant::now(), 0)),
        }],
        registry,
        store,
        identities,
        http_capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        operation_lock: Default::default(),
    });
    let data = api::router(app.clone());
    let control = operator::router(
        app.clone(),
        Arc::new(Operator::with_identity_policy(Default::default()).unwrap()),
    );
    (dir, app, data, control)
}

fn membership_intent(
    app: &App,
) -> (
    pqc_service::cluster::authority::approvals::Context,
    pqc_service::cluster::authority::approvals::Intent,
) {
    use pqc_service::cluster::{
        authority::approvals::{Context, Intent},
        membership_planning::Input,
    };
    let plan = Input::parse(
        &serde_json::to_vec(&json!({"version":1,"configuration":{
        "voters":[1,2,3],"learners":[],"voters_outgoing":[],"learners_next":[],"auto_leave":false},
        "retired_node_ids":[],"action":{"operation":"admit-learner","node_id":4}}))
        .unwrap(),
    )
    .unwrap()
    .prepare()
    .unwrap();
    let context = Context {
        cluster_id: "membership-approval-test".into(),
        root_sha384: "a".repeat(96),
        membership_sha384: "b".repeat(96),
        membership_revision: 0,
        machine_key_epoch: 0,
        configuration_index: 0,
        predecessor_configuration_sha384: plan.predecessor_configuration_sha384().unwrap(),
        target_authority_sha384: "d".repeat(96),
        identity_policy_sha384: app.identities.policy_sha384().unwrap().unwrap(),
        authorization_generation: app.identities.authorization_generation().unwrap(),
        hierarchy_generation: app.store.hierarchy_generation(),
        seal_epoch: app.store.epoch(),
        minimum_distinct_approvers: 2,
    };
    let intent = Intent::prepare(context.clone(), plan).unwrap();
    (context, intent)
}

#[tokio::test]
async fn membership_approvals_require_explicit_role_distinct_subjects_and_slots() {
    use pqc_service::cluster::authority::approvals::{Collection, Intent};
    let (_dir, app, _data, _control) = fixture_configuration(Default::default(), false, true);
    let (context, intent) = membership_intent(&app);
    let digest = intent.digest().unwrap();
    assert_eq!(
        Intent::parse(&intent.encode().unwrap())
            .unwrap()
            .digest()
            .unwrap(),
        digest
    );
    let mut collection = Collection::new(intent.clone(), &app.identities, &context).unwrap();
    let tokens: Vec<_> = (1..=4).map(|i| token(&claims(true, i), false)).collect();
    let people: Vec<_> = tokens
        .iter()
        .map(|token| app.identities.authenticate(token, Kind::Human).unwrap())
        .collect();
    let workload = app
        .identities
        .authenticate(&token(&claims(false, 0), false), Kind::Workload)
        .unwrap();
    assert!(collection
        .approve(&app.identities, &context, &digest, &workload)
        .is_err());
    assert!(collection
        .approve(&app.identities, &context, &digest, &people[3])
        .is_err());
    let mut forged_role = people[3].clone();
    forged_role.roles.insert(identity::Role::MembershipAdmin);
    assert!(collection
        .approve(&app.identities, &context, &digest, &forged_role)
        .is_err());
    collection
        .approve(&app.identities, &context, &digest, &people[0])
        .unwrap();
    assert!(collection.assertions(&app.identities, &context).is_err());
    assert!(collection
        .approve(&app.identities, &context, &digest, &people[0])
        .is_err());
    assert!(collection
        .approve(&app.identities, &context, &"c".repeat(96), &people[1])
        .is_err());
    let mut duplicate_slot = people[2].clone();
    duplicate_slot.share_index = people[0].share_index;
    assert!(collection
        .approve(&app.identities, &context, &digest, &duplicate_slot)
        .is_err());
    let mut duplicate_credential = people[2].clone();
    duplicate_credential.credential_id = people[0].credential_id.clone();
    assert!(collection
        .approve(&app.identities, &context, &digest, &duplicate_credential)
        .is_err());
    collection
        .approve(&app.identities, &context, &digest, &people[1])
        .unwrap();
    let assertions = collection.assertions(&app.identities, &context).unwrap();
    assert_eq!(assertions.len(), 2);
    let serialized = serde_json::to_string(&assertions).unwrap();
    for token in tokens {
        assert!(!serialized.contains(&token));
    }
    for field in [
        "membership_revision",
        "machine_key_epoch",
        "configuration_index",
        "hierarchy_generation",
        "seal_epoch",
        "minimum_distinct_approvers",
    ] {
        let mut value = serde_json::to_value(&context).unwrap();
        value[field] = (value[field].as_u64().unwrap() + 1).into();
        let changed = serde_json::from_value(value).unwrap();
        assert!(
            collection.assertions(&app.identities, &changed).is_err(),
            "{field}"
        );
    }
    let mut changed = context.clone();
    changed.membership_sha384 = "c".repeat(96);
    assert!(collection.assertions(&app.identities, &changed).is_err());
    let mut changed = context.clone();
    changed.predecessor_configuration_sha384 = "c".repeat(96);
    assert!(collection.assertions(&app.identities, &changed).is_err());
    let mut changed = context.clone();
    changed.target_authority_sha384 = "e".repeat(96);
    assert!(collection.assertions(&app.identities, &changed).is_err());
    let now = identity::now();
    for (created, expires) in [(now - 601, now - 1), (now + 1, now + 601)] {
        let mut value = serde_json::to_value(&intent).unwrap();
        value["created_at"] = created.into();
        value["expires_at"] = expires.into();
        let changed: Intent = serde_json::from_value(value).unwrap();
        assert!(Collection::new(changed, &app.identities, &context).is_err());
    }
    let disabled = IdentityManager::default();
    assert!(Collection::new(intent, &disabled, &context).is_err());
}

#[tokio::test]
async fn membership_approvals_revalidate_live_revocation_and_policy_reload() {
    use pqc_service::cluster::authority::approvals::Collection;
    let (dir, app, _data, control) = fixture_configuration(Default::default(), false, true);
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    let (context, intent) = membership_intent(&app);
    let digest = intent.digest().unwrap();
    let people: Vec<_> = (1..=2)
        .map(|i| {
            app.identities
                .authenticate(&token(&claims(true, i), false), Kind::Human)
                .unwrap()
        })
        .collect();
    let mut collection = Collection::new(intent, &app.identities, &context).unwrap();
    for person in &people {
        collection
            .approve(&app.identities, &context, &digest, person)
            .unwrap();
    }
    collection.assertions(&app.identities, &context).unwrap();
    app.identities
        .revoke_token(
            &app.store,
            "admin",
            &people[0].credential_id,
            identity::now() + 900,
        )
        .unwrap();
    assert!(collection.assertions(&app.identities, &context).is_err());
    let (context, intent) = membership_intent(&app);
    let digest = intent.digest().unwrap();
    let mut collection = Collection::new(intent, &app.identities, &context).unwrap();
    for i in 1..=2 {
        let person = app
            .identities
            .authenticate(&token(&claims(true, i), false), Kind::Human)
            .unwrap();
        collection
            .approve(&app.identities, &context, &digest, &person)
            .unwrap();
    }
    collection.assertions(&app.identities, &context).unwrap();
    let mut configured = policy(&dir.path().join("jwks.json"));
    configured["operators"][0]["roles"] = json!(["status"]);
    std::fs::write(dir.path().join("identity.json"), configured.to_string()).unwrap();
    app.identities.reload(&app.store, "admin").unwrap();
    assert!(collection.assertions(&app.identities, &context).is_err());
}

#[test]
fn membership_approval_role_requires_a_custodian_binding() {
    let (dir, app, _, _) = fixture();
    let mut configured = policy(&dir.path().join("jwks.json"));
    configured["operators"][0]["roles"] = json!(["membership-admin"]);
    configured["operators"][0]
        .as_object_mut()
        .unwrap()
        .remove("share_index");
    let file = dir.path().join("invalid-membership-policy.json");
    std::fs::write(&file, configured.to_string()).unwrap();
    assert_eq!(
        IdentityManager::load(file, ["service".into()].into(), 5, 3, &app.store)
            .err()
            .unwrap(),
        "custodian ceremony roles require a slot"
    );
}

#[tokio::test]
async fn membership_read_requires_human_status_and_is_not_a_customer_api() {
    let (dir, app, data, control) = fixture_policy(Default::default(), true);
    let before = (app.store.state(), app.store.epoch());
    let route = "/v1/system/cluster/membership";
    assert_eq!(
        call(&control, "", route, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let workload = token(&claims(false, 0), false);
    assert_eq!(
        call(&control, &workload, route, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let human = token(&claims(true, 1), false);
    let (status, body) = call(&control, &human, route, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("membership").unwrap().is_null());
    assert_eq!(
        call(&control, &human, "/v1/system/unseal/reset", Some(json!({})))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, body) = call(&data, &workload, route, None).await;
    assert!(!status.is_success());
    assert!(body.get("membership").is_none());
    assert_eq!((app.store.state(), app.store.epoch()), before);
    #[cfg(feature = "operator-cli")]
    {
        use std::os::unix::fs::PermissionsExt;
        let socket = dir.path().join("membership.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, control).await.unwrap();
        });
        let token_file = dir.path().join("operator-token");
        std::fs::write(&token_file, &human).unwrap();
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let config = dir.path().join("membership-client.json");
        std::fs::write(
            &config,
            json!({"operator_socket":socket,"operator_token_file":token_file}).to_string(),
        )
        .unwrap();
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_pqc-control"))
                .arg("membership")
                .arg(config)
                .arg("--insecure-development")
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        server.abort();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply, json!({"api_version":"v1","membership":null}));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(&human));
    }
    #[cfg(not(feature = "operator-cli"))]
    drop(dir);
}
fn recovery_control(app: &Arc<App>, timeout: u64) -> (Arc<Operator>, Router) {
    let operator = Arc::new(
        Operator::with_identity_recovery(
            shamir::ManualUnseal::Shamir {
                threshold: 3,
                shares: 5,
                session_timeout_seconds: timeout,
            },
            true,
        )
        .unwrap(),
    );
    (operator.clone(), operator::router(app.clone(), operator))
}
async fn recovery_start(control: &Router) -> (String, String, String) {
    let (status, plan) = call(control, "", "/v1/system/recovery/plan", None).await;
    assert_eq!(status, StatusCode::OK, "{plan}");
    let intent = plan["plan"]["intent_sha384"].as_str().unwrap().to_owned();
    let (status, started) = call(
        control,
        "",
        "/v1/system/recovery/start",
        Some(json!({"intent_sha384":intent})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    (
        started["recovery"]["session_id"].as_str().unwrap().into(),
        started["authorization"].as_str().unwrap().into(),
        intent,
    )
}
async fn recovery_shares(
    control: &Router,
    id: &str,
    intent: &str,
    key: &[u8; 32],
) -> (StatusCode, Value) {
    let shares = shamir::split(key, 3, 5).unwrap();
    let mut last = None;
    for share in shares.iter().take(3) {
        let result = call(
            control,
            "",
            "/v1/system/recovery/share",
            Some(json!({"session_id":id,"intent_sha384":intent,"share":share.encode().as_str()})),
        )
        .await;
        if result.0 != StatusCode::OK {
            return result;
        }
        last = Some(result);
    }
    last.unwrap()
}

#[tokio::test]
async fn emergency_recovery_is_opt_in_and_preserves_sealed_state_and_workload_boundaries() {
    for cipher in [
        pqc_service::envelope::StorageCipher::ChaCha20Poly1305,
        pqc_service::envelope::StorageCipher::Aes256Gcm,
    ] {
        let (dir, app, data, disabled) = fixture_cipher(cipher);
        assert_eq!(
            call(&disabled, "", "/v1/system/recovery/plan", None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        let (_operator, control) = recovery_control(&app, 600);
        assert_eq!(
            call(&control, "", "/v1/system/recovery/plan", None).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            unseal(&control, &[7; 32], &[1, 2, 3], true).await,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &control,
                &token(&claims(true, 1), false),
                "/v1/system/seal",
                Some(json!({}))
            )
            .await
            .0,
            StatusCode::OK
        );
        std::fs::write(
            dir.path().join("jwks.json"),
            include_bytes!("fixtures/identity-public-test-key-rotated.jwks.json"),
        )
        .unwrap();
        assert!(app
            .identities
            .authenticate(&token(&claims(true, 1), true), Kind::Human)
            .is_none());
        let (id, grant, intent) = recovery_start(&control).await;
        assert_eq!(
            call(
                &control,
                &grant,
                "/v1/system/recovery/commit",
                Some(json!({"session_id":id}))
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            recovery_shares(&control, &id, &intent, &[7; 32]).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &control,
                "wrong",
                "/v1/system/recovery/commit",
                Some(json!({"session_id":id}))
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        let (status, committed) = call(
            &control,
            &grant,
            "/v1/system/recovery/commit",
            Some(json!({"session_id":id})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{committed}");
        assert_eq!(committed["receipt"]["intent_sha384"], intent);
        assert_eq!(app.store.state(), "sealed");
        assert!(app
            .identities
            .authenticate(&token(&claims(true, 1), true), Kind::Human)
            .is_some());
        assert_eq!(
            call(
                &control,
                &grant,
                "/v1/system/recovery/commit",
                Some(json!({"session_id":id}))
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            call(&data, &grant, "/v1/profiles", None).await.0,
            StatusCode::UNAUTHORIZED
        );
        let (_, receipt) = call(
            &control,
            "",
            &format!("/v1/system/recovery/status?session_id={id}"),
            None,
        )
        .await;
        assert_eq!(receipt["receipt"], committed["receipt"]);
        drop(control);
        drop(disabled);
        drop(data);
        drop(app);
        let db = rusqlite::Connection::open(dir.path().join("store.sqlite")).unwrap();
        let events: String = db
            .query_row("SELECT group_concat(event) FROM audit", [], |r| r.get(0))
            .unwrap();
        assert!(!events.contains(&grant));
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM authorization_recovery_receipts WHERE session_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }
}

#[tokio::test]
async fn recovery_rejects_wrong_quorum_duplicate_shares_and_changed_key_sets() {
    let (dir, app, _data, _old) = fixture();
    let (_operator, control) = recovery_control(&app, 600);
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    let (id, grant, intent) = recovery_start(&control).await;
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[8; 32]).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &control,
            &grant,
            "/v1/system/recovery/commit",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (id, grant, intent) = recovery_start(&control).await;
    let shares = shamir::split(&[7; 32], 3, 5).unwrap();
    let body = json!({"session_id":id,"intent_sha384":intent,"share":shares[0].encode().as_str()});
    assert_eq!(
        call(
            &control,
            "",
            "/v1/system/recovery/share",
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&control, "", "/v1/system/recovery/share", Some(body))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    for share in shares.iter().skip(1).take(2) {
        assert_eq!(
            call(
                &control,
                "",
                "/v1/system/recovery/share",
                Some(
                    json!({"session_id":id,"intent_sha384":intent,"share":share.encode().as_str()})
                )
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    std::fs::write(
        dir.path().join("jwks.json"),
        include_bytes!("fixtures/identity-public-test-key-rotated.jwks.json"),
    )
    .unwrap();
    assert_eq!(
        call(
            &control,
            &grant,
            "/v1/system/recovery/commit",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (_, value) = call(
        &control,
        "",
        &format!("/v1/system/recovery/status?session_id={id}"),
        None,
    )
    .await;
    assert!(value["receipt"].is_null());
    assert!(value["recovery"].is_null());
    assert!(app
        .identities
        .authenticate(&token(&claims(true, 1), false), Kind::Human)
        .is_some());
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn recovery_expiry_cancel_and_failed_completion_are_fail_closed() {
    let (_dir, app, _data, _old) = fixture();
    let (_operator, control) = recovery_control(&app, 1);
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    let (id, grant, _intent) = recovery_start(&control).await;
    tokio::time::sleep(std::time::Duration::from_millis(1150)).await;
    assert_eq!(
        call(
            &control,
            &grant,
            "/v1/system/recovery/cancel",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (_operator, control) = recovery_control(&app, 600);
    let (id, grant, intent) = recovery_start(&control).await;
    assert_eq!(
        call(
            &control,
            "wrong",
            "/v1/system/recovery/cancel",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &control,
            &grant,
            "/v1/system/recovery/cancel",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[7; 32]).await.0,
        StatusCode::CONFLICT
    );
    let (id, grant, intent) = recovery_start(&control).await;
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[7; 32]).await.0,
        StatusCode::OK
    );
    app.store
        .inject_test_failure("audit", Some("authorization_recovery"), Some("completed"))
        .unwrap();
    assert_eq!(
        call(
            &control,
            &grant,
            "/v1/system/recovery/commit",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (_, value) = call(
        &control,
        "",
        &format!("/v1/system/recovery/status?session_id={id}"),
        None,
    )
    .await;
    assert!(value["receipt"].is_null());
    assert!(value["recovery"].is_null());
    assert_eq!(app.store.state(), "unsealed");
}

#[tokio::test]
async fn recovery_grants_do_not_survive_sealing_or_operator_restart() {
    let (_dir, app, _data, _old) = fixture();
    let (_operator, control) = recovery_control(&app, 600);
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    let (id, grant, intent) = recovery_start(&control).await;
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[7; 32]).await.0,
        StatusCode::OK
    );
    app.store.begin_seal();
    app.store.finish_seal();
    assert_eq!(
        call(
            &control,
            &grant,
            "/v1/system/recovery/commit",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (id, grant, intent) = recovery_start(&control).await;
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[7; 32]).await.0,
        StatusCode::OK
    );
    let (_operator, restarted) = recovery_control(&app, 600);
    assert_eq!(
        call(
            &restarted,
            &grant,
            "/v1/system/recovery/commit",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert!(app.store.last_key_operation().is_none());
}

#[tokio::test]
async fn rekey_retires_recovery_approvals_and_old_quorum_possession() {
    let (_dir, app, _data, _old) = fixture();
    let (_operator, control) = recovery_control(&app, 600);
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    let (id, grant, intent) = recovery_start(&control).await;
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[7; 32]).await.0,
        StatusCode::OK
    );
    let actor = token(&claims(true, 1), false);
    let (status, started) = call(
        &control,
        &actor,
        "/v1/system/key-maintenance/start",
        Some(json!({"operation":"rekey"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let maintenance = started["maintenance"]["session_id"].as_str().unwrap();
    let intent = &started["maintenance"]["intent_sha384"];
    for (kind, key) in [("current", [7; 32]), ("replacement", [9; 32])] {
        let shares = shamir::split(&key, 3, 5).unwrap();
        for (i, share) in shares.iter().take(3).enumerate() {
            let (status, value) = call(
                &control,
                &token(&claims(true, i + 1), false),
                "/v1/system/key-maintenance/share",
                Some(json!({"session_id":maintenance,"intent_sha384":intent,"kind":kind,"share":share.encode().as_str()})),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{value}");
        }
    }
    assert_eq!(
        call(
            &control,
            &actor,
            "/v1/system/key-maintenance/commit",
            Some(json!({"session_id":maintenance,"intent_sha384":intent}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &control,
            &grant,
            "/v1/system/recovery/commit",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (id, _grant, intent) = recovery_start(&control).await;
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[7; 32]).await.0,
        StatusCode::FORBIDDEN
    );
    let (id, grant, intent) = recovery_start(&control).await;
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[9; 32]).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &control,
            &grant,
            "/v1/system/recovery/cancel",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn recovery_admin_changes_and_quorum_audit_failure_discard_approvals() {
    let (_dir, app, _data, _old) = fixture();
    let (_operator, control) = recovery_control(&app, 600);
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    let (id, grant, intent) = recovery_start(&control).await;
    assert_eq!(
        call(
            &control,
            &token(&claims(true, 1), false),
            "/v1/system/identities/disable",
            Some(json!({"id":"op5"}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[7; 32]).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        call(
            &control,
            &grant,
            "/v1/system/recovery/cancel",
            Some(json!({"session_id":id}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (id, _grant, intent) = recovery_start(&control).await;
    app.store
        .inject_test_failure(
            "audit",
            Some("authorization_recovery"),
            Some("quorum_verified"),
        )
        .unwrap();
    assert_eq!(
        recovery_shares(&control, &id, &intent, &[7; 32]).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (_, value) = call(&control, "", "/v1/system/recovery/status", None).await;
    assert!(value["recovery"].is_null());
    app.store.clear_test_failure().unwrap();
    let (id, grant, _intent) = recovery_start(&control).await;
    app.store
        .inject_test_failure("audit", Some("authorization_recovery"), Some("cancelled"))
        .unwrap();
    let (status, value) = call(
        &control,
        &grant,
        "/v1/system/recovery/cancel",
        Some(json!({"session_id":id})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["audit_durable"], false);
    let (_, value) = call(&control, "", "/v1/system/recovery/status", None).await;
    assert!(value["recovery"].is_null());
}

#[tokio::test]
async fn maintenance_outcome_accepts_status_only_humans_without_granting_key_changes_or_workload_access(
) {
    let (dir, app, _data, control) = fixture();
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    let admin = token(&claims(true, 5), false);
    let (status, started) = call(
        &control,
        &admin,
        "/v1/system/key-maintenance/start",
        Some(json!({"operation":"rotate-storage"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let request = json!({"intent":started["maintenance"]["intent"],"intent_sha384":started["maintenance"]["intent_sha384"]});
    let mut updated = policy(&dir.path().join("jwks.json"));
    updated["operators"][0]["roles"] = json!(["status"]);
    updated["operators"][1]["roles"] = json!(["unseal"]);
    std::fs::write(dir.path().join("identity.json"), updated.to_string()).unwrap();
    assert_eq!(
        call(
            &control,
            &admin,
            "/v1/system/identities/reload",
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::OK
    );
    let observer = token(&claims(true, 1), false);
    let (status, outcome) = call(
        &control,
        &observer,
        "/v1/system/key-maintenance/outcome",
        Some(request.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(outcome["outcome"], "unknown");
    assert_eq!(
        call(
            &control,
            &observer,
            "/v1/system/key-maintenance/start",
            Some(json!({"operation":"rotate-storage"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &control,
            &token(&claims(true, 2), false),
            "/v1/system/key-maintenance/outcome",
            Some(request.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &control,
            &token(&claims(false, 1), false),
            "/v1/system/key-maintenance/outcome",
            Some(request.clone())
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&control, &admin, "/v1/system/seal", Some(json!({})))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &control,
            &observer,
            "/v1/system/key-maintenance/outcome",
            Some(request)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(!app.store.is_available());
}

#[tokio::test]
async fn recovery_input_and_request_limits_do_not_spend_normal_operator_or_probe_budgets() {
    let (_dir, app, _data, _old) = fixture();
    let (_operator, control) = recovery_control(&app, 600);
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &control,
            "",
            "/v1/system/recovery/start",
            Some(json!({"intent_sha384":"a".repeat(96),"extra":true}))
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        call(
            &control,
            "",
            "/v1/system/recovery/start",
            Some(json!({"intent_sha384":"a".repeat(600)}))
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    for _ in 0..58 {
        assert_eq!(
            call(&control, "", "/v1/system/recovery/plan", None).await.0,
            StatusCode::OK
        );
    }
    assert_eq!(
        call(&control, "", "/v1/system/recovery/plan", None).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        call(
            &control,
            &token(&claims(true, 1), false),
            "/v1/system/status",
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&control, "", "/v1/system/health/live", None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn recovery_timeout_keeps_its_worker_bounded_without_blocking_status_or_liveness() {
    let (_dir, app, _data, _old) = fixture();
    let (_operator, control) = recovery_control(&app, 600);
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let blocked = app.clone();
    let holder = std::thread::spawn(move || {
        let _gate = blocked.operation_lock.write().unwrap();
        ready_tx.send(()).unwrap();
        let _ = release_rx.recv();
    });
    ready_rx.await.unwrap();
    let first = control.clone();
    let waiting =
        tokio::spawn(async move { call(&first, "", "/v1/system/recovery/plan", None).await });
    tokio::task::yield_now().await;
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert_eq!(
        call(&control, "", "/v1/system/recovery/plan", None).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        call(
            &control,
            &token(&claims(true, 1), false),
            "/v1/system/status",
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&control, "", "/v1/system/health/live", None).await.0,
        StatusCode::OK
    );
    assert_eq!(waiting.await.unwrap().0, StatusCode::REQUEST_TIMEOUT);
    // Timing out the HTTP future must not admit a second blocking worker.
    assert_eq!(
        call(&control, "", "/v1/system/recovery/plan", None).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    let until = Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if call(&control, "", "/v1/system/recovery/plan", None).await.0 == StatusCode::OK {
            break;
        }
        assert!(
            Instant::now() < until,
            "recovery worker did not release its permit"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[cfg(feature = "operator-cli")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_cli_uses_private_grant_files_and_never_prints_credentials() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, app, _data, _old) = fixture();
    let (_operator, control) = recovery_control(&app, 600);
    assert_eq!(
        unseal(&control, &[7; 32], &[1, 2, 3], true).await,
        StatusCode::OK
    );
    let socket = dir.path().join("operator.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, control).await.unwrap();
    });
    let config = dir.path().join("operator-client.json");
    std::fs::write(&config, json!({"operator_socket":socket}).to_string()).unwrap();
    async fn cli(args: Vec<String>) -> std::process::Output {
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_pqc-control"))
                .args(args)
                .arg("--insecure-development")
                .output()
                .unwrap()
        })
        .await
        .unwrap()
    }
    let path = config.to_string_lossy().into_owned();
    let plan = cli(vec!["recovery-plan".into(), path.clone()]).await;
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let plan: Value = serde_json::from_slice(&plan.stdout).unwrap();
    let intent = plan["plan"]["intent_sha384"].as_str().unwrap().to_owned();
    let grant_file = dir.path().join("recovery-grant");
    let started = cli(vec![
        "recovery-start".into(),
        path.clone(),
        intent.clone(),
        grant_file.to_string_lossy().into_owned(),
    ])
    .await;
    assert!(
        started.status.success(),
        "{}",
        String::from_utf8_lossy(&started.stderr)
    );
    let grant = std::fs::read_to_string(&grant_file).unwrap();
    assert_eq!(grant.len(), 64);
    assert_eq!(
        std::fs::metadata(&grant_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!String::from_utf8_lossy(&started.stdout).contains(&grant));
    assert!(!String::from_utf8_lossy(&started.stderr).contains(&grant));
    let started: Value = serde_json::from_slice(&started.stdout).unwrap();
    assert!(started.get("authorization").is_none());
    let id = started["recovery"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let shares = shamir::split(&[7; 32], 3, 5).unwrap();
    for (i, share) in shares.iter().take(3).enumerate() {
        let share_file = dir.path().join(format!("recovery-share-{i}"));
        std::fs::write(&share_file, share.encode().as_bytes()).unwrap();
        std::fs::set_permissions(&share_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let output = cli(vec![
            "recovery-share".into(),
            path.clone(),
            id.clone(),
            intent.clone(),
            share_file.to_string_lossy().into_owned(),
        ])
        .await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains(share.encode().as_str()));
    }
    let committed = cli(vec![
        "recovery-commit".into(),
        path.clone(),
        id.clone(),
        grant_file.to_string_lossy().into_owned(),
    ])
    .await;
    assert!(
        committed.status.success(),
        "{}",
        String::from_utf8_lossy(&committed.stderr)
    );
    assert!(!String::from_utf8_lossy(&committed.stdout).contains(&grant));
    let committed: Value = serde_json::from_slice(&committed.stdout).unwrap();
    let status = cli(vec!["recovery-status".into(), path, id]).await;
    assert!(status.status.success());
    let status: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(committed["receipt"], status["receipt"]);
    server.abort();
}
async fn call(
    router: &Router,
    token: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(if body.is_some() { "POST" } else { "GET" })
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.map(|v| v.to_string()).unwrap_or_default()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}
async fn unseal(
    control: &Router,
    key: &[u8; 32],
    indices: &[usize],
    initialize: bool,
) -> StatusCode {
    let shares = shamir::split(key, 3, 5).unwrap();
    let mut status = StatusCode::OK;
    for index in indices {
        status = call(
            control,
            &token(&claims(true, *index), false),
            "/v1/system/unseal",
            Some(json!({"share":shares[index-1].encode().as_str(),"initialize":initialize})),
        )
        .await
        .0;
    }
    status
}

#[test]
fn pinned_issuer_audience_expiry_mfa_and_provider_purpose_fail_closed() {
    let (_dir, app, _data, _control) = fixture();
    let valid = token(&claims(true, 1), false);
    assert!(app.identities.authenticate(&valid, Kind::Human).is_some());
    assert!(app
        .identities
        .authenticate(&valid, Kind::Workload)
        .is_none());
    for (field, value) in [
        ("iss", json!("https://other.test")),
        ("aud", json!("keyloom-workload")),
        ("exp", json!(identity::now() - 10)),
        ("iat", json!(identity::now() + 120)),
        ("amr", json!(["pwd"])),
        ("auth_time", json!(identity::now() - 1000)),
        ("exp", json!(identity::now() + 10000)),
        ("nbf", json!(identity::now() + 120)),
    ] {
        let mut value_claims = claims(true, 1);
        value_claims[field] = value;
        assert!(
            app.identities
                .authenticate(&token(&value_claims, false), Kind::Human)
                .is_none(),
            "{field}"
        );
    }
    assert!(app
        .identities
        .authenticate(&token(&claims(true, 1), true), Kind::Human)
        .is_none());
    let mut no_auth = claims(true, 1);
    no_auth.as_object_mut().unwrap().remove("auth_time");
    assert!(app
        .identities
        .authenticate(&token(&no_auth, false), Kind::Human)
        .is_none());
}

#[tokio::test]
async fn distinct_custodians_are_required_and_human_expiry_never_seals_workloads() {
    let (_dir, app, data, control) = fixture();
    let one = token(&claims(true, 1), false);
    let shares = shamir::split(&[7; 32], 3, 5).unwrap();
    assert_eq!(
        call(
            &control,
            &one,
            "/v1/system/unseal",
            Some(json!({"share":shares[0].encode().as_str(),"initialize":true}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &control,
            &one,
            "/v1/system/unseal",
            Some(json!({"share":shares[1].encode().as_str(),"initialize":true}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    for index in [2, 3] {
        let value = call(
            &control,
            &token(&claims(true, index), false),
            "/v1/system/unseal",
            Some(json!({"share":shares[index-1].encode().as_str(),"initialize":true})),
        )
        .await;
        assert_eq!(value.0, StatusCode::OK);
    }
    assert!(app.store.is_available());
    let workload = token(&claims(false, 0), false);
    assert_eq!(
        call(&data, &workload, "/v1/profiles", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&control, &workload, "/v1/system/status", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&data, &one, "/v1/profiles", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let mut expired = claims(true, 1);
    expired["iat"] = json!(identity::now() - 1000);
    expired["exp"] = json!(identity::now() - 1);
    assert_eq!(
        call(&control, &token(&expired, false), "/v1/system/status", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert!(app.store.is_available());
    assert_eq!(
        call(&data, &workload, "/v1/profiles", None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn offboarding_resets_approvals_and_remaining_custodians_can_rekey() {
    let (dir, app, data, control) = fixture();
    let admin = token(&claims(true, 5), false);
    let shares = shamir::split(&[7; 32], 3, 5).unwrap();
    call(
        &control,
        &token(&claims(true, 1), false),
        "/v1/system/unseal",
        Some(json!({"share":shares[0].encode().as_str(),"initialize":true})),
    )
    .await;
    assert_eq!(
        call(
            &control,
            &admin,
            "/v1/system/identities/disable",
            Some(json!({"id":"op1"}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&control, &admin, "/v1/system/status", None).await.1["unseal_progress"],
        0
    );
    assert_eq!(
        call(
            &control,
            &token(&claims(true, 1), false),
            "/v1/system/status",
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        unseal(&control, &[7; 32], &[2, 3, 4], true).await,
        StatusCode::OK
    );
    let started = call(
        &control,
        &admin,
        "/v1/system/key-maintenance/start",
        Some(json!({"operation":"rekey"})),
    )
    .await;
    assert_eq!(started.0, StatusCode::OK);
    let id = started.1["maintenance"]["session_id"].as_str().unwrap();
    let intent = &started.1["maintenance"]["intent_sha384"];
    for (kind, key) in [("current", [7; 32]), ("replacement", [8; 32])] {
        let shares = shamir::split(&key, 3, 5).unwrap();
        for index in [2, 3, 4] {
            assert_eq!(call(&control,&token(&claims(true,index),false),"/v1/system/key-maintenance/share",Some(json!({"session_id":id,"intent_sha384":intent,"kind":kind,"share":shares[index-1].encode().as_str()}))).await.0,StatusCode::OK);
        }
    }
    assert_eq!(
        call(
            &control,
            &admin,
            "/v1/system/key-maintenance/commit",
            Some(json!({"session_id":id,"intent_sha384":intent}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(app.store.is_available());
    assert_eq!(
        call(
            &data,
            &token(&claims(false, 0), false),
            "/v1/profiles",
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    let restored = IdentityManager::load(
        dir.path().join("identity.json"),
        ["service".into()].into(),
        5,
        3,
        &app.store,
    )
    .unwrap();
    assert!(restored
        .authenticate(&token(&claims(true, 1), false), Kind::Human)
        .is_none());
    assert!(Store::verify_recovery_key(
        &dir.path().join("store.sqlite"),
        &[7; 32],
        common::identity(&dir.path().join("store.sqlite")).verifier()
    )
    .is_err());
    Store::verify_recovery_key(
        &dir.path().join("store.sqlite"),
        &[8; 32],
        common::identity(&dir.path().join("store.sqlite")).verifier(),
    )
    .unwrap();
}

#[tokio::test]
async fn credential_revocation_is_durable_and_refreshed_workload_tokens_work_without_humans() {
    let (dir, app, data, control) = fixture();
    unseal(&control, &[7; 32], &[1, 2, 3], true).await;
    let workload = token(&claims(false, 0), false);
    let identity = call(&data, &workload, "/v1/auth/whoami", None).await.1;
    let admin = token(&claims(true, 5), false);
    assert_eq!(call(&control,&admin,"/v1/system/identities/revoke-token",Some(json!({"credential_id":identity["credential_id"],"expires_at":identity["expires_at"]}))).await.0,StatusCode::OK);
    assert_eq!(
        call(&data, &workload, "/v1/profiles", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &data,
            &token(&claims(false, 0), false),
            "/v1/profiles",
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(app.store.is_available());
    let restored = IdentityManager::load(
        dir.path().join("identity.json"),
        ["service".into()].into(),
        5,
        3,
        &app.store,
    )
    .unwrap();
    assert!(restored.authenticate(&workload, Kind::Workload).is_none());
}

#[test]
fn key_only_refresh_is_offline_and_preserves_last_valid_keys_on_bad_updates() {
    let (dir, app, _data, _control) = fixture();
    let old = token(&claims(false, 0), false);
    assert!(app.identities.authenticate(&old, Kind::Workload).is_some());
    std::fs::write(
        dir.path().join("jwks.json"),
        include_bytes!("fixtures/identity-public-test-key-rotated.jwks.json"),
    )
    .unwrap();
    app.identities.refresh_keys().unwrap();
    let fresh = token(&claims(false, 0), true);
    assert!(app
        .identities
        .authenticate(&fresh, Kind::Workload)
        .is_some());
    assert!(app.identities.authenticate(&old, Kind::Workload).is_none());
    std::fs::write(dir.path().join("jwks.json"), b"invalid").unwrap();
    assert!(app.identities.refresh_keys().is_err());
    assert!(app
        .identities
        .authenticate(&fresh, Kind::Workload)
        .is_some());
}

#[cfg(feature = "test-faults")]
#[tokio::test]
async fn explicit_policy_reload_applies_roles_only_after_durable_audit() {
    let (dir, app, data, control) = fixture();
    unseal(&control, &[7; 32], &[1, 2, 3], true).await;
    let admin = token(&claims(true, 5), false);
    let person = token(&claims(true, 1), false);
    let mut value = policy(&dir.path().join("jwks.json"));
    value["operators"][0]["roles"] = json!(["status"]);
    std::fs::write(dir.path().join("identity.json"), value.to_string()).unwrap();
    app.identities.refresh_keys().unwrap();
    assert!(app
        .identities
        .authenticate(&person, Kind::Human)
        .unwrap()
        .has(identity::Role::Unseal));
    app.store
        .inject_test_failure("audit", Some("identity_reload"), Some("completed"))
        .unwrap();
    assert_eq!(
        call(
            &control,
            &admin,
            "/v1/system/identities/reload",
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(app
        .identities
        .authenticate(&person, Kind::Human)
        .unwrap()
        .has(identity::Role::Unseal));
    app.store.clear_test_failure().unwrap();
    assert_eq!(
        call(
            &control,
            &admin,
            "/v1/system/identities/reload",
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(!app
        .identities
        .authenticate(&person, Kind::Human)
        .unwrap()
        .has(identity::Role::Unseal));
    assert_eq!(
        call(&control, &person, "/v1/system/seal", Some(json!({})))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &control,
            &person,
            "/v1/system/key-maintenance/start",
            Some(json!({"operation":"rekey"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &control,
            &person,
            "/v1/system/identities/disable",
            Some(json!({"id":"service"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &data,
            &token(&claims(false, 0), false),
            "/v1/profiles",
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(app.store.is_available());
}

#[test]
fn human_status_remains_available_when_private_worker_pool_is_stuck() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (_dir, _app, _data, control) = fixture();
        let (entered, started) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            wait.recv().unwrap();
        });
        started
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            call(
                &control,
                &token(&claims(true, 5), false),
                "/v1/system/status",
                None,
            ),
        )
        .await;
        release.send(()).unwrap();
        worker.await.unwrap();
        assert_eq!(
            result
                .expect("operator authentication must not queue behind private workers")
                .0,
            StatusCode::OK
        );
    });
}

#[test]
fn pqc_and_ec_jwt_algorithms_and_classical_retirement() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use pqc_service::{crypto, profile::Algorithm as ProfileAlgorithm};
    let (dir, app, _, _) = fixture();
    let (public, secret) = crypto::generate(&ProfileAlgorithm::MlDsa87).unwrap();
    let mut jwks: Value =
        serde_json::from_str(include_str!("fixtures/identity-public-test-key.jwks.json")).unwrap();
    for fixture in [
        include_str!("fixtures/identity-public-test-es256.jwks.json"),
        include_str!("fixtures/identity-public-test-es384.jwks.json"),
    ] {
        let value: Value = serde_json::from_str(fixture).unwrap();
        jwks["keys"]
            .as_array_mut()
            .unwrap()
            .extend(value["keys"].as_array().unwrap().clone());
    }
    jwks["keys"]
        .as_array_mut()
        .unwrap()
        .push(json!({"kty":"AKP","alg":"ML-DSA-87","kid":"pqc","pub":B64.encode(public)}));
    let path = dir.path().join("jwks.json");
    std::fs::write(&path, jwks.to_string()).unwrap();
    let mut policy = policy(&path);
    for provider in policy["providers"].as_array_mut().unwrap() {
        provider["allowed_algorithms"] = json!(["ML-DSA-87", "RS256", "ES256", "ES384"]);
    }
    let file = dir.path().join("identity.json");
    std::fs::write(&file, policy.to_string()).unwrap();
    app.identities.reload(&app.store, "test").unwrap();
    let pqc_token = |claims: &Value, header: Value| {
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let signature = crypto::sign(&secret, input.as_bytes(), b"").unwrap();
        format!("{input}.{}", B64.encode(signature))
    };
    let header = json!({"alg":"ML-DSA-87","kid":"pqc","typ":"JWT"});
    let valid = pqc_token(&claims(false, 0), header.clone());
    assert!(valid.len() > 4096);
    assert!(app
        .identities
        .authenticate(&valid, Kind::Workload)
        .is_some());
    assert!(app
        .identities
        .authenticate(&pqc_token(&claims(true, 1), header.clone()), Kind::Human)
        .is_some());
    for (name, value) in [
        ("aud", json!("wrong")),
        ("iss", json!("https://wrong.test")),
        ("exp", json!(0)),
        ("nbf", json!(identity::now() + 3000)),
        ("cnf", json!({"jkt":"unverified"})),
    ] {
        let mut bad = claims(false, 0);
        bad[name] = value;
        assert!(
            app.identities
                .authenticate(&pqc_token(&bad, header.clone()), Kind::Workload)
                .is_none(),
            "{name}"
        );
    }
    let mut bad_mfa = claims(true, 1);
    bad_mfa["amr"] = json!([]);
    assert!(app
        .identities
        .authenticate(&pqc_token(&bad_mfa, header.clone()), Kind::Human)
        .is_none());
    let mut tampered = valid.clone().into_bytes();
    let last = tampered.len() - 5;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    assert!(app
        .identities
        .authenticate(std::str::from_utf8(&tampered).unwrap(), Kind::Workload)
        .is_none());
    for (algorithm, kid, pem) in [
        (
            Algorithm::ES256,
            "es256",
            include_bytes!("fixtures/identity-public-test-es256.pem").as_slice(),
        ),
        (
            Algorithm::ES384,
            "es384",
            include_bytes!("fixtures/identity-public-test-es384.pem").as_slice(),
        ),
    ] {
        let mut h = Header::new(algorithm);
        h.kid = Some(kid.into());
        let jwt = encode(
            &h,
            &claims(false, 0),
            &EncodingKey::from_ec_pem(pem).unwrap(),
        )
        .unwrap();
        assert!(app.identities.authenticate(&jwt, Kind::Workload).is_some());
        h.kid = Some("fixture".into());
        let confused = encode(
            &h,
            &claims(false, 0),
            &EncodingKey::from_ec_pem(pem).unwrap(),
        )
        .unwrap();
        assert!(app
            .identities
            .authenticate(&confused, Kind::Workload)
            .is_none());
    }
    let mut array_audience = claims(false, 0);
    array_audience["aud"] = json!(["other-api", "keyloom-workload"]);
    assert!(app
        .identities
        .authenticate(&pqc_token(&array_audience, header.clone()), Kind::Workload)
        .is_some());
    assert!(app
        .identities
        .authenticate(
            &pqc_token(
                &claims(false, 0),
                json!({"alg":"ML-DSA-87","kid":"pqc","typ":"at+jwt"})
            ),
            Kind::Workload
        )
        .is_none());
    for field in ["jku", "jwk", "crit", "b64"] {
        let mut bad_header = header.clone();
        bad_header[field] = json!("unsupported");
        assert!(app
            .identities
            .authenticate(&pqc_token(&claims(false, 0), bad_header), Kind::Workload)
            .is_none());
    }
    policy["allow_classical_algorithms"] = json!(false);
    std::fs::write(&file, policy.to_string()).unwrap();
    app.identities.reload(&app.store, "test").unwrap();
    assert!(app
        .identities
        .authenticate(&token(&claims(false, 0), false), Kind::Workload)
        .is_none());
    assert!(app
        .identities
        .authenticate(&valid, Kind::Workload)
        .is_some());
    std::fs::write(
        &path,
        include_bytes!("fixtures/identity-public-test-key.jwks.json"),
    )
    .unwrap();
    assert!(app.identities.refresh_keys().is_err());
    assert!(app
        .identities
        .authenticate(&valid, Kind::Workload)
        .is_some());
    std::fs::write(&path, jwks.to_string()).unwrap();
    for provider in policy["providers"].as_array_mut().unwrap() {
        provider["require_access_token_profile"] = json!(true);
        provider["required_scopes"] = json!(["encrypt"]);
    }
    std::fs::write(&file, policy.to_string()).unwrap();
    app.identities.reload(&app.store, "test").unwrap();
    assert!(app
        .identities
        .authenticate(&valid, Kind::Workload)
        .is_none());
    let mut access = claims(false, 0);
    access["client_id"] = json!("application");
    access["scope"] = json!("encrypt decrypt");
    let access_header = json!({"alg":"ML-DSA-87","kid":"pqc","typ":"at+jwt"});
    assert!(app
        .identities
        .authenticate(&pqc_token(&access, access_header.clone()), Kind::Workload)
        .is_some());
    for field in ["aud", "client_id", "jti", "scope"] {
        let mut bad = access.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(
            app.identities
                .authenticate(&pqc_token(&bad, access_header.clone()), Kind::Workload)
                .is_none(),
            "{field}"
        );
    }
}

#[test]
fn rfc9964_published_ml_dsa_87_jws_vector() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    let vector: Value =
        serde_json::from_str(include_str!("fixtures/rfc9964-ml-dsa-87.json")).unwrap();
    let compact = vector["jws"].as_str().unwrap();
    let (input, signature) = compact.rsplit_once('.').unwrap();
    let public = B64.decode(vector["jwk"]["pub"].as_str().unwrap()).unwrap();
    let signature = B64.decode(signature).unwrap();
    assert!(pqc_service::crypto::verify(&public, input.as_bytes(), &signature, b"").unwrap());
    assert!(!pqc_service::crypto::verify(
        &public,
        input.as_bytes(),
        &signature,
        b"nonstandard-context"
    )
    .unwrap());
}

#[test]
fn jwt_claim_contract_is_consistent_for_every_signing_algorithm() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use pqc_service::{crypto, profile::Algorithm as ProfileAlgorithm};
    let (dir, app, _, _) = fixture();
    let (public, secret) = crypto::generate(&ProfileAlgorithm::MlDsa87).unwrap();
    let mut jwks: Value =
        serde_json::from_str(include_str!("fixtures/identity-public-test-key.jwks.json")).unwrap();
    for fixture in [
        include_str!("fixtures/identity-public-test-es256.jwks.json"),
        include_str!("fixtures/identity-public-test-es384.jwks.json"),
    ] {
        let other: Value = serde_json::from_str(fixture).unwrap();
        jwks["keys"]
            .as_array_mut()
            .unwrap()
            .extend(other["keys"].as_array().unwrap().clone());
    }
    jwks["keys"]
        .as_array_mut()
        .unwrap()
        .push(json!({"kty":"AKP","alg":"ML-DSA-87","kid":"pqc","pub":B64.encode(public)}));
    let jwks_path = dir.path().join("jwks.json");
    std::fs::write(&jwks_path, jwks.to_string()).unwrap();
    let mut policy = policy(&jwks_path);
    for provider in policy["providers"].as_array_mut().unwrap() {
        provider["allowed_algorithms"] = json!(["RS256", "ES256", "ES384", "ML-DSA-87"]);
        provider["required_scopes"] = json!(["encrypt"]);
        provider["required_acr"] = json!("urn:example:mfa");
    }
    let policy_path = dir.path().join("identity.json");
    std::fs::write(&policy_path, policy.to_string()).unwrap();
    app.identities.reload(&app.store, "test").unwrap();
    for (name, kid, classical) in [
        (
            "RS256",
            "fixture",
            Some((
                Algorithm::RS256,
                EncodingKey::from_rsa_pem(include_bytes!("fixtures/identity-public-test-key.pem"))
                    .unwrap(),
            )),
        ),
        (
            "ES256",
            "es256",
            Some((
                Algorithm::ES256,
                EncodingKey::from_ec_pem(include_bytes!("fixtures/identity-public-test-es256.pem"))
                    .unwrap(),
            )),
        ),
        (
            "ES384",
            "es384",
            Some((
                Algorithm::ES384,
                EncodingKey::from_ec_pem(include_bytes!("fixtures/identity-public-test-es384.pem"))
                    .unwrap(),
            )),
        ),
        ("ML-DSA-87", "pqc", None),
    ] {
        let issue = |payload: &str, typ: &str| {
            let input = format!(
                "{}.{}",
                B64.encode(json!({"alg":name,"kid":kid,"typ":typ}).to_string()),
                B64.encode(payload)
            );
            let signature = match &classical {
                Some((algorithm, key)) => {
                    jsonwebtoken::crypto::sign(input.as_bytes(), key, *algorithm).unwrap()
                }
                None => B64.encode(crypto::sign(&secret, input.as_bytes(), b"").unwrap()),
            };
            format!("{input}.{signature}")
        };
        let mut valid = claims(false, 0);
        valid["scope"] = json!("encrypt decrypt");
        valid["acr"] = json!("urn:example:mfa");
        valid["client_id"] = json!("application");
        assert!(
            app.identities
                .authenticate(&issue(&valid.to_string(), "JWT"), Kind::Workload)
                .is_some(),
            "{name}"
        );
        assert!(
            app.identities
                .authenticate(&issue(&valid.to_string(), "at+jwt"), Kind::Workload)
                .is_some(),
            "{name}"
        );
        assert!(
            app.identities
                .authenticate(
                    &issue(&valid.to_string(), "application/at+jwt"),
                    Kind::Workload
                )
                .is_some(),
            "{name}: full media type"
        );
        let mut array = valid.clone();
        array["aud"] = json!(["other", "keyloom-workload"]);
        assert!(app
            .identities
            .authenticate(&issue(&array.to_string(), "at+jwt"), Kind::Workload)
            .is_some());
        for field in [
            "iss",
            "sub",
            "aud",
            "iat",
            "exp",
            "scope",
            "acr",
            "client_id",
            "jti",
        ] {
            let mut bad = valid.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert!(
                app.identities
                    .authenticate(&issue(&bad.to_string(), "at+jwt"), Kind::Workload)
                    .is_none(),
                "{name}: missing {field}"
            );
        }
        for field in [
            "iss",
            "sub",
            "aud",
            "iat",
            "exp",
            "nbf",
            "auth_time",
            "client_id",
            "jti",
            "scope",
            "acr",
            "amr",
            "cnf",
        ] {
            let mut bad = valid.clone();
            bad[field] = Value::Null;
            assert!(
                app.identities
                    .authenticate(&issue(&bad.to_string(), "JWT"), Kind::Workload)
                    .is_none(),
                "{name}: null {field}"
            );
        }
        let time = identity::now();
        for (field, value) in [
            ("aud", json!([])),
            ("aud", json!(["keyloom-workload", 1])),
            ("sub", json!("unbound")),
            ("iss", json!("https://issuer.test/")),
            ("exp", json!(time)),
            ("exp", json!(time + 3601)),
            ("exp", json!("123")),
            ("iat", json!(time + 120)),
            ("iat", json!(-1)),
            ("iat", json!(1.5)),
            ("nbf", json!(time + 900)),
            ("nbf", valid["exp"].clone()),
            ("scope", json!("Encrypt")),
            ("scope", json!("encrypt  decrypt")),
            ("scope", json!("encrypt\tdecrypt")),
            ("scope", json!("encrypt \\\"")),
            ("scope", json!(["encrypt"])),
            ("acr", json!("other")),
            ("cnf", json!({})),
            ("client_id", json!("")),
            ("jti", json!("")),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            assert!(
                app.identities
                    .authenticate(&issue(&bad.to_string(), "at+jwt"), Kind::Workload)
                    .is_none(),
                "{name}: invalid {field}"
            );
        }
        for field in [
            "iss",
            "aud",
            "sub",
            "exp",
            "iat",
            "scope",
            "acr",
            "client_id",
            "jti",
        ] {
            let raw = valid.to_string();
            let duplicate = format!(
                "{},{}:{} }}",
                raw.trim_end_matches('}'),
                serde_json::to_string(field).unwrap(),
                valid[field]
            );
            assert!(
                app.identities
                    .authenticate(&issue(&duplicate, "at+jwt"), Kind::Workload)
                    .is_none(),
                "{name}: duplicate {field}"
            );
        }
        let mut human = claims(true, 1);
        human["scope"] = valid["scope"].clone();
        human["acr"] = valid["acr"].clone();
        assert!(app
            .identities
            .authenticate(&issue(&human.to_string(), "JWT"), Kind::Human)
            .is_some());
        for field in ["amr", "auth_time"] {
            let mut bad = human.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert!(app
                .identities
                .authenticate(&issue(&bad.to_string(), "JWT"), Kind::Human)
                .is_none());
        }
        for (field, value) in [
            ("amr", json!(["pwd"])),
            ("auth_time", json!(time - 901)),
            ("auth_time", json!(time + 120)),
            ("iat", json!(time - 60)),
        ] {
            let mut bad = human.clone();
            bad[field] = value;
            assert!(
                app.identities
                    .authenticate(&issue(&bad.to_string(), "JWT"), Kind::Human)
                    .is_none(),
                "{name}: invalid human {field}"
            );
        }
    }
    for (field, value) in [
        ("required_scopes", json!([""])),
        ("required_scopes", json!(["encrypt decrypt"])),
        ("required_acr", json!("")),
    ] {
        let mut invalid = policy.clone();
        invalid["providers"][0][field] = value;
        std::fs::write(&policy_path, invalid.to_string()).unwrap();
        assert!(
            app.identities.reload(&app.store, "test").is_err(),
            "invalid policy {field}"
        );
    }
}

#[test]
fn captured_identity_validation_uses_only_supplied_public_bytes() {
    use std::{collections::BTreeSet, path::PathBuf};
    let policy_path = PathBuf::from("/unopened/identity.json");
    let keys_path = PathBuf::from("/unopened/jwks.json");
    let raw = policy(&keys_path).to_string().into_bytes();
    let keys = include_bytes!("fixtures/identity-public-test-key.jwks.json").to_vec();
    let workloads = BTreeSet::from(["service".into()]);
    let mut reads = Vec::new();
    let digest = IdentityManager::inspect_public_configuration_using(
        &policy_path,
        &workloads,
        5,
        3,
        &mut |path| {
            reads.push(path.to_owned());
            if path == policy_path {
                Ok(raw.clone())
            } else if path == keys_path {
                Ok(keys.clone())
            } else {
                Err("unexpected dependency")
            }
        },
    )
    .unwrap();
    assert_eq!(digest, identity::fingerprint(&raw));
    assert_eq!(
        reads,
        [policy_path.clone(), keys_path.clone(), keys_path.clone()]
    );
    assert_eq!(
        IdentityManager::public_configuration_dependencies(&raw).unwrap(),
        [keys_path.clone(), keys_path.clone()]
    );
    // The same runtime validator rejects invalid keys, missing workloads and
    // custodian-policy mismatches even when the bytes came from a capture.
    let inspect = |key_bytes: Vec<u8>, expected: &BTreeSet<String>, shares| {
        IdentityManager::inspect_public_configuration_using(
            &policy_path,
            expected,
            shares,
            3,
            &mut |path| {
                if path == policy_path {
                    Ok(raw.clone())
                } else {
                    Ok(key_bytes.clone())
                }
            },
        )
    };
    assert!(inspect(b"{}".to_vec(), &workloads, 5).is_err());
    assert!(inspect(keys.clone(), &BTreeSet::new(), 5).is_err());
    assert!(inspect(keys.clone(), &workloads, 4).is_err());
    let mut private: Value = serde_json::from_slice(&keys).unwrap();
    private["keys"][0]["d"] = json!("forbidden");
    assert!(inspect(serde_json::to_vec(&private).unwrap(), &workloads, 5).is_err());
    assert!(inspect(vec![b' '; 262145], &workloads, 5).is_err());
    let mut called = false;
    assert!(IdentityManager::inspect_public_configuration_using(
        Path::new("relative.json"),
        &workloads,
        5,
        3,
        &mut |_| {
            called = true;
            Ok(raw.clone())
        },
    )
    .is_err());
    assert!(!called);
    assert!(IdentityManager::inspect_public_configuration_using(
        &policy_path,
        &workloads,
        5,
        3,
        &mut |_| Err("capture unavailable"),
    )
    .is_err());
}
