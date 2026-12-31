use super::*;
use axum::{
    body::{to_bytes, Body, Bytes},
    http::{Request, StatusCode},
    Router,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

struct UnreadBody;
impl http_body::Body for UnreadBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<http_body::Frame<Bytes>, Self::Error>>> {
        panic!("body must not be read before input policy authorization")
    }
}

fn token(subject: &str) -> String {
    let now = crate::identity::now();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("fixture".into());
    encode(&header,&json!({"iss":"https://issuer.test","aud":"customers","sub":subject,"iat":now,"exp":now+900,"jti":format!("forward-{subject}-{now}")}),&EncodingKey::from_rsa_pem(include_bytes!("../../../tests/fixtures/identity-public-test-key.pem")).unwrap()).unwrap()
}

async fn call(
    router: &Router,
    token: &str,
    method: &str,
    path: &str,
    body: Value,
    expected: StatusCode,
) -> Value {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("x-forwarded-caller", "writer")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1_048_576).await.unwrap();
    assert_eq!(
        status,
        expected,
        "{method} {path}: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn any_voter_forwards_customer_writes_and_crypto_with_original_authorization() {
    for cipher in [
        crate::envelope::StorageCipher::ChaCha20Poly1305,
        crate::envelope::StorageCipher::Aes256Gcm,
    ] {
        let mut cluster = TestCluster::with_cipher(cipher);
        let leader = cluster.leader(&[]);
        cluster.stores[leader]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([68; 32])), true)
            .unwrap();
        cluster.stores[leader].activate().unwrap();
        for i in 0..3 {
            cluster.sync(i);
            if i != leader {
                cluster.stores[i]
                    .prepare_unseal(Box::new(zeroize::Zeroizing::new([68; 32])), false)
                    .unwrap();
                cluster.stores[i].activate().unwrap();
            }
        }
        let jwks = cluster._dir.path().join("customer-jwks.json");
        std::fs::write(
            &jwks,
            include_bytes!("../../../tests/fixtures/identity-public-test-key.jwks.json"),
        )
        .unwrap();
        let policy = cluster._dir.path().join("customer-policy.json");
        std::fs::write(&policy,serde_json::to_vec(&json!({"allow_classical_algorithms":true,
            "providers":[{"id":"people","kind":"human","issuer":"https://issuer.test","audience":"operators","jwks_file":jwks,"allowed_algorithms":["RS256"]},{"id":"apps","kind":"workload","issuer":"https://issuer.test","audience":"customers","jwks_file":jwks,"allowed_algorithms":["RS256"]}],
            "operators":(1..=5).map(|i|json!({"id":format!("operator-{i}"),"provider":"people","subject":format!("person-{i}"),"share_index":i,"roles":["status","unseal","seal","rekey","rotate-storage","identity-admin"]})).collect::<Vec<_>>(),
            "workloads":[{"id":"writer","provider":"apps","subject":"writer"},{"id":"other","provider":"apps","subject":"other"}]})).unwrap()).unwrap();
        let apps: Vec<_> = std::mem::take(&mut cluster.stores)
            .into_iter()
            .map(|store| {
                let store = Arc::try_unwrap(store).ok().unwrap();
                let identities = crate::identity::IdentityManager::load(
                    policy.clone(),
                    ["writer".into(), "other".into()].into(),
                    5,
                    3,
                    &store,
                )
                .unwrap();
                Arc::new(crate::api::App {
                    store,
                    identities,
                    registry: cluster.registry.clone(),
                    principals: [("writer", "test"), ("other", "other-tenant")]
                        .into_iter()
                        .map(|(id, tenant)| crate::api::Principal {
                            id: id.into(),
                            tenant: tenant.into(),
                            token_hash: [0; 48],
                            profiles: cluster
                                .registry
                                .profiles
                                .iter()
                                .map(|p| p.id.clone())
                                .collect(),
                            operations: [
                                "profiles",
                                "create",
                                "public-key",
                                "sign",
                                "verify",
                                "disable",
                                "delete",
                            ]
                            .into_iter()
                            .map(str::to_owned)
                            .collect(),
                            requests_per_minute: 200,
                            window: std::sync::Mutex::new((Instant::now(), 0)),
                        })
                        .collect(),
                    capacity: Arc::new(tokio::sync::Semaphore::new(8)),
                    http_capacity: Arc::new(tokio::sync::Semaphore::new(8)),
                    operation_lock: Default::default(),
                })
            })
            .collect();
        for (node, app) in cluster.nodes.iter().zip(&apps) {
            node.attach_customer_api(app).unwrap();
        }
        apps[leader]
            .identities
            .sync_cluster(&apps[leader].store)
            .unwrap();
        let routes: Vec<_> = apps
            .iter()
            .map(|app| crate::api::router(app.clone()))
            .collect();
        let first = (leader + 1) % 3;
        let second = (leader + 2) % 3;
        let writer = token("writer");
        let other = token("other");
        let mut already_forwarded = Request::builder()
            .method("POST")
            .uri("/v1/keys")
            .header("authorization", format!("Bearer {writer}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&json!({"profile_id":"document-signing"})).unwrap(),
            ))
            .unwrap();
        already_forwarded
            .extensions_mut()
            .insert(crate::cluster::customer_forward::Forwarded {
                deadline: tokio::time::Instant::now() + Duration::from_secs(15),
            });
        assert_eq!(
            routes[first]
                .clone()
                .oneshot(already_forwarded)
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let key = call(
            &routes[first],
            &writer,
            "POST",
            "/v1/keys",
            json!({"profile_id":"document-signing"}),
            StatusCode::OK,
        )
        .await;
        let id = key["key_id"].as_str().unwrap();
        let private_key = call(
            &routes[first],
            &writer,
            "POST",
            "/v1/keys",
            json!({"profile_id":"document-signing-private"}),
            StatusCode::OK,
        )
        .await;
        let forbidden = Request::builder()
            .method("POST")
            .uri(format!(
                "/v1/keys/{}/sign",
                private_key["key_id"].as_str().unwrap()
            ))
            .header("authorization", format!("Bearer {writer}"))
            .header("content-type", "application/json")
            .body(Body::new(UnreadBody))
            .unwrap();
        assert_eq!(
            routes[first]
                .clone()
                .oneshot(forbidden)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(!cluster.nodes[first].status().is_leader);
        let read = call(
            &routes[second],
            &writer,
            "GET",
            &format!("/v1/keys/{id}"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
        assert_eq!(read["key_id"], key["key_id"]);
        let message=base64::Engine::encode(&base64::engine::general_purpose::STANDARD,serde_json::to_vec(&json!({"purpose":key["context"],"payload":{"document":"forwarded-customer-request"}})).unwrap());
        let signed = call(
            &routes[first],
            &writer,
            "POST",
            &format!("/v1/keys/{id}/sign"),
            json!({"message":message}),
            StatusCode::OK,
        )
        .await;
        let verified = call(
            &routes[second],
            &writer,
            "POST",
            &format!("/v1/keys/{id}/verify"),
            json!({"message":message,"signature":signed["signature"]}),
            StatusCode::OK,
        )
        .await;
        assert_eq!(verified["valid"], true);
        call(
            &routes[first],
            "invalid-customer-token",
            "POST",
            "/v1/keys",
            json!({"profile_id":"document-signing"}),
            StatusCode::UNAUTHORIZED,
        )
        .await;
        call(
            &routes[first],
            &other,
            "POST",
            &format!("/v1/keys/{id}/disable"),
            Value::Null,
            StatusCode::NOT_FOUND,
        )
        .await;
        call(
            &routes[second],
            &writer,
            "POST",
            &format!("/v1/keys/{id}/disable"),
            Value::Null,
            StatusCode::OK,
        )
        .await;
        call(
            &routes[first],
            &writer,
            "POST",
            &format!("/v1/keys/{id}/sign"),
            json!({"message":message}),
            StatusCode::CONFLICT,
        )
        .await;
        let probes = crate::operator::router(
            apps[first].clone(),
            Arc::new(
                crate::operator::Operator::with_identity_policy(
                    crate::shamir::ManualUnseal::default(),
                )
                .unwrap(),
            ),
        );
        for (path, expected) in [
            ("ready", StatusCode::OK),
            ("leader-ready", StatusCode::SERVICE_UNAVAILABLE),
            ("read-ready", StatusCode::OK),
        ] {
            assert_eq!(
                probes
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/v1/system/health/{path}"))
                            .body(Body::empty())
                            .unwrap()
                    )
                    .await
                    .unwrap()
                    .status(),
                expected
            );
        }
        // Normal leader loss must be followed using the newly elected leader;
        // no stale destination or caller-supplied forwarding hint is trusted.
        cluster.stop(leader);
        let next = cluster.leader(&[leader]);
        let ingress = (0..3).find(|i| *i != leader && *i != next).unwrap();
        call(
            &routes[ingress],
            &writer,
            "POST",
            "/v1/keys",
            json!({"profile_id":"document-signing"}),
            StatusCode::OK,
        )
        .await;
        apps[ingress].store.begin_seal();
        apps[ingress].store.finish_seal();
        call(
            &routes[ingress],
            &writer,
            "POST",
            "/v1/keys",
            json!({"profile_id":"document-signing"}),
            StatusCode::SERVICE_UNAVAILABLE,
        )
        .await;
    }
}
