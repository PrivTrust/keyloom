use super::*;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use sha2::{Digest, Sha384};
use tower::ServiceExt;

const TOKEN: &str = "replica-read-test-token-000000000001";

fn request(method: &str, path: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::empty())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replica_reads_use_local_committed_state_and_preserve_leader_only_writes() {
    for cipher in [
        crate::envelope::StorageCipher::ChaCha20Poly1305,
        crate::envelope::StorageCipher::Aes256Gcm,
    ] {
        let mut cluster = TestCluster::with_cipher(cipher);
        let leader = cluster.leader(&[]);
        cluster.stores[leader]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([61; 32])), true)
            .unwrap();
        cluster.stores[leader].activate().unwrap();
        for i in 0..3 {
            cluster.sync(i);
            if i != leader {
                cluster.stores[i]
                    .prepare_unseal(Box::new(zeroize::Zeroizing::new([61; 32])), false)
                    .unwrap();
                cluster.stores[i].activate().unwrap();
            }
        }
        let id = "1234567890abcdef1234567890abcdef";
        cluster.insert(leader, id).unwrap();
        // Do not manually synchronize the follower after this write. The HTTP
        // admission fence must bring its applied state up to date itself.
        let apps: Vec<_> = std::mem::take(&mut cluster.stores)
            .into_iter()
            .map(|store| {
                Arc::new(crate::api::App {
                    store: Arc::try_unwrap(store).ok().unwrap(),
                    registry: cluster.registry.clone(),
                    identities: Default::default(),
                    principals: vec![crate::api::Principal {
                        id: "reader".into(),
                        tenant: "test".into(),
                        token_hash: Sha384::digest(TOKEN.as_bytes()).into(),
                        profiles: cluster
                            .registry
                            .profiles
                            .iter()
                            .map(|p| p.id.clone())
                            .collect(),
                        operations: ["profiles", "public-key", "create"]
                            .into_iter()
                            .map(str::to_owned)
                            .collect(),
                        requests_per_minute: 100,
                        window: std::sync::Mutex::new((Instant::now(), 0)),
                    }],
                    capacity: Arc::new(tokio::sync::Semaphore::new(4)),
                    http_capacity: Arc::new(tokio::sync::Semaphore::new(4)),
                    operation_lock: Default::default(),
                })
            })
            .collect();
        let follower = (leader + 1) % 3;
        let routes = crate::api::router(apps[follower].clone());
        let probes = crate::operator::router(
            apps[follower].clone(),
            Arc::new(crate::operator::Operator::new(TOKEN.as_bytes()).unwrap()),
        );
        for path in [
            "/v1/profiles".to_owned(),
            "/v1/auth/whoami".to_owned(),
            format!("/v1/keys/{id}"),
        ] {
            let response = routes.clone().oneshot(request("GET", &path)).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 100_000).await.unwrap();
            assert_eq!(
                status,
                StatusCode::OK,
                "{path}: {}",
                String::from_utf8_lossy(&body)
            );
            assert!(!cluster.nodes[follower].status().is_leader);
        }
        apps[leader].store.disable("test", id).unwrap();
        let response = routes
            .clone()
            .oneshot(request("GET", &format!("/v1/keys/{id}")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 100_000).await.unwrap())
                .unwrap();
        assert_eq!(body["disabled"], true);
        // This fixture has no customer dispatch attachment. A follower must
        // neither execute a mutation locally nor bypass that missing owner.
        assert_eq!(
            routes
                .clone()
                .oneshot(request("POST", "/v1/keys"))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(apps[follower].store.probe_consensus_mode(false));
        assert!(!apps[follower].store.probe_consensus());
        assert_eq!(
            probes
                .clone()
                .oneshot(request("GET", "/v1/system/health/read-ready"))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            probes
                .clone()
                .oneshot(request("GET", "/v1/system/health/leader-ready"))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        apps[follower].store.begin_seal();
        apps[follower].store.finish_seal();
        assert_eq!(
            probes
                .oneshot(request("GET", "/v1/system/health/read-ready"))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            routes
                .oneshot(request("GET", "/v1/profiles"))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
