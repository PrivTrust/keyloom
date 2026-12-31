//! Full private operator ceremonies on real three- and five-voter groups.
use super::*;
use crate::{
    api::App,
    envelope::StorageCipher,
    identity::IdentityManager,
    operator::Operator,
    shamir::{self, ManualUnseal},
};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use tower::ServiceExt;

fn request(person: usize, route: &str, body: Option<Value>) -> Request<Body> {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("fixture".into());
    let now = crate::identity::now();
    let token = encode(
        &header,
        &json!({"iss":"https://issuer.test","aud":"operators",
            "sub":format!("person-{person}"),"iat":now,"exp":now+900,"amr":["mfa"],"auth_time":now,
            "jti":crate::identity::fingerprint(&crate::crypto::random::<16>().unwrap())}),
        &EncodingKey::from_rsa_pem(include_bytes!(
            "../../../tests/fixtures/identity-public-test-key.pem"
        ))
        .unwrap(),
    )
    .unwrap();
    let request = Request::builder()
        .method(if body.is_some() { "POST" } else { "GET" })
        .uri(format!("/v1/system/{route}"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            body.map(|v| serde_json::to_vec(&v).unwrap())
                .unwrap_or_default(),
        ))
        .unwrap();
    request
}

struct Group {
    apps: Vec<Arc<App>>,
    routes: Vec<Router>,
    operators: Vec<Arc<Operator>>,
    cluster: TestCluster,
    startup_policy: String,
}
impl Group {
    fn new(size: usize, cipher: StorageCipher) -> Self {
        Self::with_policy(size, cipher, "test-policy")
    }
    fn with_policy(size: usize, cipher: StorageCipher, startup_policy: &str) -> Self {
        Self::with_mode(size, cipher, startup_policy, false)
    }
    fn with_mode(size: usize, cipher: StorageCipher, startup_policy: &str, rooted: bool) -> Self {
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<Value>(include_str!("../../../config/example.json")).unwrap()
                ["registry"]
                .clone(),
        )
        .unwrap();
        let mut cluster = TestCluster::build(registry, startup_policy, cipher, size, rooted);
        let leader = cluster.leader(&[]);
        cluster.stores[leader]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([27; 32])), true)
            .unwrap();
        cluster.stores[leader].activate().unwrap();
        for i in 0..size {
            cluster.sync(i);
            if i != leader {
                cluster.stores[i]
                    .prepare_unseal(Box::new(zeroize::Zeroizing::new([27; 32])), false)
                    .unwrap();
                cluster.stores[i].activate().unwrap();
            }
        }
        let jwks = cluster._dir.path().join("operator-jwks.json");
        std::fs::write(
            &jwks,
            include_bytes!("../../../tests/fixtures/identity-public-test-key.jwks.json"),
        )
        .unwrap();
        let policy = cluster._dir.path().join("operator-policy.json");
        std::fs::write(&policy,serde_json::to_vec(&json!({"allow_classical_algorithms":true,
            "providers":[{"id":"people","kind":"human","issuer":"https://issuer.test","audience":"operators",
                "jwks_file":jwks,"allowed_algorithms":["RS256"]}],
            "operators":(1..=5).map(|i|json!({"id":format!("operator-{i}"),"provider":"people",
                "subject":format!("person-{i}"),"share_index":i,
                "roles":if i<=3 {json!(["status","unseal","seal","rekey","rotate-storage","identity-admin","cluster-unseal","cluster-seal","backup"])} else {json!(["status","unseal","seal","rekey","rotate-storage","identity-admin"])}})).collect::<Vec<_>>(),
            "workloads":[]})).unwrap()).unwrap();
        let mut apps = Vec::new();
        let mut routes = Vec::new();
        let mut operators = Vec::new();
        for store in std::mem::take(&mut cluster.stores) {
            let store =
                Arc::try_unwrap(store).unwrap_or_else(|_| panic!("fixture retained a store owner"));
            let identities =
                IdentityManager::load(policy.clone(), Default::default(), 5, 3, &store).unwrap();
            let app = Arc::new(App {
                store,
                identities,
                registry: cluster.registry.clone(),
                principals: vec![],
                http_capacity: Arc::new(tokio::sync::Semaphore::new(4)),
                capacity: Arc::new(tokio::sync::Semaphore::new(4)),
                operation_lock: Default::default(),
            });
            let operator = Arc::new(
                Operator::with_identity_policy(ManualUnseal::Shamir {
                    threshold: 3,
                    shares: 5,
                    session_timeout_seconds: 600,
                })
                .unwrap(),
            );
            app.store
                .cluster()
                .unwrap()
                .attach_customer_api(&app)
                .unwrap();
            routes.push(crate::operator::router(app.clone(), operator.clone()));
            operators.push(operator);
            crate::cluster::start_monitor(&app);
            apps.push(app);
        }
        Self {
            apps,
            routes,
            operators,
            cluster,
            startup_policy: startup_policy.into(),
        }
    }
    async fn restart_member(&mut self, index: usize, cipher: StorageCipher) {
        self.cluster.stop(index);
        let previous = Arc::downgrade(&self.apps[index]);
        drop(self.routes.remove(index));
        drop(self.apps.remove(index));
        drop(self.operators.remove(index));
        let deadline = Instant::now() + Duration::from_secs(8);
        while previous.upgrade().is_some() {
            assert!(
                Instant::now() < deadline,
                "old member retained application owner"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let cfg = self.cluster.configs[index].clone();
        let store = Store::sealed_for_cluster(
            &cfg.directory.join("state.sqlite"),
            &self.cluster.registry,
            cipher,
            self.cluster.identities[index].clone(),
            &cfg,
        )
        .unwrap();
        let node = Node::start(
            cfg.clone(),
            cfg.directory.join("state.sqlite"),
            &self.startup_policy,
            false,
            self.cluster.identities[index].clone(),
            store.denial_collector(),
        )
        .unwrap();
        store.attach_cluster(node.clone()).unwrap();
        let identities = IdentityManager::load(
            self.cluster._dir.path().join("operator-policy.json"),
            Default::default(),
            5,
            3,
            &store,
        )
        .unwrap();
        let app = Arc::new(App {
            store,
            identities,
            registry: self.cluster.registry.clone(),
            principals: vec![],
            http_capacity: Arc::new(tokio::sync::Semaphore::new(4)),
            capacity: Arc::new(tokio::sync::Semaphore::new(4)),
            operation_lock: Default::default(),
        });
        let operator = Arc::new(
            Operator::with_identity_policy(ManualUnseal::Shamir {
                threshold: 3,
                shares: 5,
                session_timeout_seconds: 600,
            })
            .unwrap(),
        );
        node.attach_customer_api(&app).unwrap();
        self.routes.insert(
            index,
            crate::operator::router(app.clone(), operator.clone()),
        );
        self.operators.insert(index, operator);
        self.apps.insert(index, app.clone());
        self.cluster.nodes[index] = node;
        crate::cluster::start_monitor(&app);
    }
    async fn call(
        &self,
        node: usize,
        person: usize,
        route: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = request(person, route, body);
        let response = self.routes[node].clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
    async fn start(&self, node: usize, mode: &str, targets: Vec<u64>) -> Value {
        let (status, response) = self
            .call(
                node,
                5,
                "key-maintenance/start",
                Some(json!({
            "operation":"rotate-storage","distribution":mode,"target_nodes":targets})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{response}");
        response["maintenance"].clone()
    }
    async fn approve(&self, node: usize, proposal: &Value) {
        self.approve_key(node, proposal, "current", &[27; 32]).await;
    }
    async fn approve_key(&self, node: usize, proposal: &Value, kind: &str, key: &[u8; 32]) {
        let shares = shamir::split(key, 3, 5).unwrap();
        for person in 1..=3 {
            let (status, response) = self
                .call(
                    node,
                    person,
                    "key-maintenance/share",
                    Some(json!({
                "session_id":proposal["session_id"],"intent_sha384":proposal["intent_sha384"],
                "kind":kind,"share":shares[person-1].encode().as_str()})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{response}");
        }
    }
    async fn commit(&self, node: usize, proposal: &Value) -> (StatusCode, Value) {
        self.call(
            node,
            5,
            "key-maintenance/commit",
            Some(json!({"session_id":proposal["session_id"],
            "intent_sha384":proposal["intent_sha384"]})),
        )
        .await
    }
    async fn wait_ready(&self, indices: &[usize], version: u32) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !indices.iter().all(|i| {
            self.apps[*i].store.is_available()
                && self.apps[*i].store.storage_key_version() == version
                && self.cluster.nodes[*i].status().key_ready
        }) {
            assert!(
                Instant::now() < deadline,
                "selected voter did not adopt current keys"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    async fn wait_sealed(&self, indices: &[usize]) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !indices.iter().all(|i| !self.apps[*i].store.is_available()) {
            assert!(
                Instant::now() < deadline,
                "excluded voter retained stale key admission"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    fn customer(&self, node: usize) -> zeroize::Zeroizing<Vec<u8>> {
        let profile = self
            .cluster
            .registry
            .profiles
            .iter()
            .find(|p| p.algorithm == crate::profile::Algorithm::MlDsa87)
            .unwrap()
            .clone();
        let (public, secret) = crate::crypto::generate(&profile.algorithm).unwrap();
        self.apps[node]
            .store
            .insert(
                KeyMetadata {
                    tenant: "operator-test".into(),
                    id: "preserved".into(),
                    profile,
                    public_key: public,
                    created_at: crate::identity::now(),
                    replaces: None,
                },
                &secret,
            )
            .unwrap();
        self.apps[node]
            .store
            .disable("operator-test", "preserved")
            .unwrap();
        secret
    }
    fn preserved(&self, node: usize, secret: &[u8]) {
        let record = self.apps[node]
            .store
            .load("operator-test", "preserved")
            .unwrap();
        assert!(
            record.secret.as_slice() == secret,
            "customer material changed"
        );
        assert!(record.disabled);
    }
}
impl Drop for Group {
    fn drop(&mut self) {
        for node in &self.cluster.nodes {
            node.shutdown();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.cluster.nodes.iter().any(|node| !node.status().faulted)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_distribution_rekey_rejects_old_quorum_before_any_transfer() {
    for size in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let group = Group::new(size, cipher);
            let leader = group.cluster.leader(&[]);
            let secret = group.customer(leader);
            let (status, response) = group
                .call(
                    leader,
                    5,
                    "key-maintenance/start",
                    Some(json!({"operation":"rekey"})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{response}");
            let rekey = &response["maintenance"];
            group.approve(leader, rekey).await;
            group
                .approve_key(leader, rekey, "replacement", &[28; 32])
                .await;
            assert_eq!(group.commit(leader, rekey).await.0, StatusCode::OK);
            let others = (0..size).filter(|i| *i != leader).collect::<Vec<_>>();
            let targets = others
                .iter()
                .map(|i| group.cluster.configs[*i].node_id)
                .collect::<Vec<_>>();
            let rejected = group.start(leader, "availability", targets.clone()).await;
            let old_shares = shamir::split(&[27; 32], 3, 5).unwrap();
            for person in 1..=3 {
                let (status, response) = group
                    .call(
                        leader,
                        person,
                        "key-maintenance/share",
                        Some(json!({
                    "session_id":rejected["session_id"],"intent_sha384":rejected["intent_sha384"],
                    "kind":"current","share":old_shares[person-1].encode().as_str()})),
                    )
                    .await;
                assert_eq!(
                    status,
                    if person == 3 {
                        StatusCode::FORBIDDEN
                    } else {
                        StatusCode::OK
                    },
                    "{response}"
                );
            }
            assert!(!group.commit(leader, &rejected).await.0.is_success());
            assert!(group
                .cluster
                .nodes
                .iter()
                .all(|n| n.key_preparation.test_pending().is_none()));
            assert_eq!(group.apps[leader].store.hierarchy_generation(), 2);
            group.preserved(leader, &secret);
            let accepted = group.start(leader, "availability", targets).await;
            group
                .approve_key(leader, &accepted, "current", &[28; 32])
                .await;
            let (status, result) = group.commit(leader, &accepted).await;
            assert_eq!(status, StatusCode::OK, "{result}");
            group.wait_ready(&others, 2).await;
            for i in &others {
                group.preserved(*i, &secret);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_distribution_leader_loss_after_first_ack_never_commits_or_reduces_targets() {
    for size in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let group = Group::new(size, cipher);
            let leader = group.cluster.leader(&[]);
            let secret = group.customer(leader);
            let others = (0..size).filter(|i| *i != leader).collect::<Vec<_>>();
            let targets = others
                .iter()
                .map(|i| group.cluster.configs[*i].node_id)
                .collect::<Vec<_>>();
            let proposal = group.start(leader, "availability", targets.clone()).await;
            group.approve(leader, &proposal).await;
            let (started, started_rx) = std::sync::mpsc::sync_channel(1);
            let (release, release_rx) = std::sync::mpsc::sync_channel(1);
            group.cluster.nodes[leader]
                .key_preparation
                .test_pause_prepared(started, release_rx);
            let route = group.routes[leader].clone();
            let message = request(
                5,
                "key-maintenance/commit",
                Some(json!({
                "session_id":proposal["session_id"],"intent_sha384":proposal["intent_sha384"]})),
            );
            let client = tokio::spawn(async move { route.oneshot(message).await });
            started_rx.recv_timeout(Duration::from_secs(15)).unwrap();
            assert!(group.cluster.nodes[others[0]]
                .key_preparation
                .test_pending()
                .is_some());
            group.cluster.nodes[leader].partition(targets.clone());
            for i in &others {
                group.cluster.nodes[*i].partition(vec![group.cluster.configs[leader].node_id]);
            }
            let successor = group.cluster.leader(&[leader]);
            release.send(()).unwrap();
            let response = tokio::time::timeout(Duration::from_secs(30), client)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(!response.status().is_success());
            assert_eq!(group.apps[successor].store.hierarchy_generation(), 1);
            group.preserved(successor, &secret);
            let (status, outcome) = group
                .call(
                    successor,
                    5,
                    "key-maintenance/outcome",
                    Some(json!({
                "intent":proposal["intent"],"intent_sha384":proposal["intent_sha384"]})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{outcome}");
            assert_eq!(outcome["outcome"], "unknown");
            assert_eq!(outcome["targets"].as_array().unwrap().len(), targets.len());
            assert!(group
                .apps
                .iter()
                .all(|app| app.store.hierarchy_generation() == 1));
            // A staged candidate is never installed without the exact committed receipt.
            assert!(group
                .apps
                .iter()
                .all(|app| app.store.storage_key_version() == 1));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_distribution_disconnected_commit_reply_keeps_durable_outcome_and_read_access() {
    for size in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let group = Group::new(size, cipher);
            let leader = group.cluster.leader(&[]);
            let targets = (0..size)
                .filter(|i| *i != leader)
                .map(|i| group.cluster.configs[i].node_id)
                .collect();
            let proposal = group.start(leader, "availability", targets).await;
            group.approve(leader, &proposal).await;
            let (started, started_rx) = std::sync::mpsc::sync_channel(1);
            let (release, release_rx) = std::sync::mpsc::sync_channel(1);
            group.operators[leader].test_pause_maintenance_reply(started, release_rx);
            let route = group.routes[leader].clone();
            let message = request(
                5,
                "key-maintenance/commit",
                Some(json!({
            "session_id":proposal["session_id"],"intent_sha384":proposal["intent_sha384"]})),
            );
            let client = tokio::spawn(async move { route.oneshot(message).await });
            started_rx.recv_timeout(Duration::from_secs(15)).unwrap();
            client.abort();
            assert!(client.await.unwrap_err().is_cancelled());
            let (status, outcome) = group
                .call(
                    leader,
                    5,
                    "key-maintenance/outcome",
                    Some(json!({
            "intent":proposal["intent"],"intent_sha384":proposal["intent_sha384"]})),
                )
                .await;
            release.send(()).unwrap();
            assert_eq!(status, StatusCode::OK, "{outcome}");
            assert_eq!(outcome["outcome"], "committed");
            assert_eq!(
                outcome["receipt"]["intent_sha384"],
                proposal["intent_sha384"]
            );
            group.wait_ready(&(0..size).collect::<Vec<_>>(), 2).await;
            let app = group.apps[leader].clone();
            let released = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::task::spawn_blocking(move || {
                    app.operation_lock.run(&app.store, None, false, || ())
                }),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(
                released.is_ok(),
                "disconnected client retained lifecycle admission"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_distribution_public_quorum_adopts_then_fails_over_and_keeps_recovery_manual() {
    for size in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let group = Group::new(size, cipher);
            let leader = group.cluster.leader(&[]);
            let secret = group.customer(leader);
            let other = (0..size).filter(|i| *i != leader).collect::<Vec<_>>();
            let targets = other
                .iter()
                .map(|i| group.cluster.configs[*i].node_id)
                .collect::<Vec<_>>();
            for (operation, mode, bad) in [
                (
                    "rotate-storage",
                    "availability",
                    vec![group.cluster.configs[leader].node_id],
                ),
                (
                    "rotate-storage",
                    "availability",
                    vec![targets[0], targets[0]],
                ),
                ("rotate-storage", "availability", vec![999]),
                (
                    "rotate-storage",
                    "availability",
                    targets.iter().rev().copied().collect(),
                ),
                ("rotate-storage", "manual-only", vec![targets[0]]),
                ("rotate-storage", "compromise-recovery", vec![targets[0]]),
                ("rekey", "availability", targets.clone()),
            ] {
                let (status, response) = group
                    .call(
                        leader,
                        5,
                        "key-maintenance/start",
                        Some(json!({
                    "operation":operation,"distribution":mode,"target_nodes":bad})),
                    )
                    .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
            }
            let proposal = group.start(leader, "availability", targets.clone()).await;
            assert_eq!(proposal["intent"]["target_nodes"], json!(targets));
            assert_eq!(
                group.commit(leader, &proposal).await.0,
                StatusCode::CONFLICT
            );
            assert_eq!(group.apps[leader].store.storage_key_version(), 1);
            group.approve(leader, &proposal).await;
            assert!(group
                .cluster
                .nodes
                .iter()
                .all(|node| node.key_preparation.test_pending().is_none()));
            assert_eq!(
                group
                    .call(
                        leader,
                        5,
                        "key-maintenance/commit",
                        Some(json!({
                "session_id":proposal["session_id"],"intent_sha384":"0".repeat(96)}))
                    )
                    .await
                    .0,
                StatusCode::CONFLICT
            );
            let (status, committed) = group.commit(leader, &proposal).await;
            assert_eq!(status, StatusCode::OK, "{committed}");
            assert_eq!(committed["maintenance_result"]["excluded_nodes"], json!([]));
            group.wait_ready(&(0..size).collect::<Vec<_>>(), 2).await;
            for i in 0..size {
                group.preserved(i, &secret);
            }
            group.cluster.stop(leader);
            let successor = group.cluster.leader(&[leader]);
            group.preserved(successor, &secret);
            let (status, outcome) = group
                .call(
                    successor,
                    5,
                    "key-maintenance/outcome",
                    Some(json!({
            "intent":proposal["intent"],"intent_sha384":proposal["intent_sha384"]})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{outcome}");
            assert_eq!(outcome["outcome"], "committed");
            let recovery = group.start(successor, "compromise-recovery", vec![]).await;
            group.approve(successor, &recovery).await;
            let (status, committed) = group.commit(successor, &recovery).await;
            assert_eq!(status, StatusCode::OK, "{committed}");
            assert_eq!(
                committed["maintenance_result"]["excluded_nodes"]
                    .as_array()
                    .unwrap()
                    .len(),
                size - 1
            );
            let excluded = (0..size).filter(|i| *i != successor).collect::<Vec<_>>();
            group.wait_sealed(&excluded).await;
            group.preserved(successor, &secret);
            assert_eq!(group.apps[successor].store.storage_key_version(), 3);
        }
    }
}

#[cfg(feature = "test-faults")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_distribution_failed_completion_audit_preserves_customer_keys_and_retires_candidates(
) {
    for size in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let group = Group::new(size, cipher);
            let leader = group.cluster.leader(&[]);
            let secret = group.customer(leader);
            let targets = (0..size)
                .filter(|i| *i != leader)
                .map(|i| group.cluster.configs[i].node_id)
                .collect();
            let proposal = group.start(leader, "availability", targets).await;
            group.approve(leader, &proposal).await;
            group.apps[leader]
                .store
                .inject_test_failure("audit", Some("key_maintenance"), Some("committed"))
                .unwrap();
            let (status, response) = group.commit(leader, &proposal).await;
            group.apps[leader].store.clear_test_failure().unwrap();
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{response}");
            assert_eq!(group.apps[leader].store.hierarchy_generation(), 1);
            assert_eq!(group.apps[leader].store.storage_key_version(), 1);
            assert!(group
                .cluster
                .nodes
                .iter()
                .all(|node| node.key_preparation.test_pending().is_none()));
            for i in 0..size {
                group.preserved(i, &secret);
            }
            let (status, outcome) = group
                .call(
                    leader,
                    5,
                    "key-maintenance/outcome",
                    Some(json!({
            "intent":proposal["intent"],"intent_sha384":proposal["intent_sha384"]})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{outcome}");
            assert_eq!(outcome["outcome"], "unknown");
            assert!(outcome["targets"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["observation"]["phase"] == "retired"));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_distribution_failed_required_target_never_shrinks_set_and_allows_explicit_recovery(
) {
    for size in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let group = Group::new(size, cipher);
            let leader = group.cluster.leader(&[]);
            let secret = group.customer(leader);
            let others = (0..size).filter(|i| *i != leader).collect::<Vec<_>>();
            let failed = *others.last().unwrap();
            assert_eq!(
                group.call(failed, 5, "seal", Some(json!({}))).await.0,
                StatusCode::OK
            );
            let proposal = group
                .start(
                    leader,
                    "availability",
                    others
                        .iter()
                        .map(|i| group.cluster.configs[*i].node_id)
                        .collect(),
                )
                .await;
            group.approve(leader, &proposal).await;
            assert_eq!(
                group.commit(leader, &proposal).await.0,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(group.apps[leader].store.hierarchy_generation(), 1);
            group.preserved(leader, &secret);
            assert!(group
                .cluster
                .nodes
                .iter()
                .all(|n| n.key_preparation.test_pending().is_none()));
            assert!(!group.apps[failed].store.is_available());
            let healthy = others
                .iter()
                .copied()
                .filter(|i| *i != failed)
                .collect::<Vec<_>>();
            let retry = group
                .start(
                    leader,
                    "availability",
                    healthy
                        .iter()
                        .map(|i| group.cluster.configs[*i].node_id)
                        .collect(),
                )
                .await;
            assert_ne!(retry["intent_sha384"], proposal["intent_sha384"]);
            group.approve(leader, &retry).await;
            let (status, committed) = group.commit(leader, &retry).await;
            assert_eq!(status, StatusCode::OK, "{committed}");
            assert_eq!(
                committed["maintenance_result"]["excluded_nodes"],
                json!([group.cluster.configs[failed].node_id])
            );
            group.wait_ready(&healthy, 2).await;
            let shares = shamir::split(&[27; 32], 3, 5).unwrap();
            for person in 1..=3 {
                let (status, response) = group
                    .call(
                        failed,
                        person,
                        "unseal",
                        Some(
                            json!({"share":shares[person-1].encode().as_str(),"initialize":false}),
                        ),
                    )
                    .await;
                assert_eq!(status, StatusCode::OK, "{response}");
                assert_eq!(response["sealed"], person != 3);
            }
            group.wait_ready(&[failed], 2).await;
            group.preserved(failed, &secret);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn centralized_cluster_custody_opens_voters_and_obeys_seal_and_local_inhibit() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut group = Group::new(3, cipher);
        let leader = group.cluster.leader(&[]);
        group.apps[leader]
            .identities
            .sync_cluster(&group.apps[leader].store)
            .unwrap();
        let preserved = group.customer(leader);
        for i in 0..3 {
            group.cluster.nodes[i].barrier(false).unwrap();
            group.apps[i].store.sync_cluster_state().unwrap();
        }
        for app in &group.apps {
            app.store.begin_seal();
            app.store.finish_seal();
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        let leader = group.cluster.leader(&[]);
        let shares = shamir::split(&[27; 32], 3, 5).unwrap();
        let follower = (leader + 1) % 3;
        let (status, _) = group
            .call(
                follower,
                1,
                "cluster/unseal",
                Some(json!({"share":shares[0].encode().as_str()})),
            )
            .await;
        assert!(matches!(
            status,
            StatusCode::CONFLICT | StatusCode::SERVICE_UNAVAILABLE
        ));
        let (status, _) = group
            .call(
                leader,
                5,
                "cluster/unseal",
                Some(json!({"share":shares[4].encode().as_str()})),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Local and cluster approvals must never be combined into one quorum.
        let (status, value) = group
            .call(
                leader,
                1,
                "unseal",
                Some(json!({"share":shares[0].encode().as_str()})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        for person in 1..=3 {
            let (status, value) = group
                .call(
                    leader,
                    person,
                    "cluster/unseal",
                    Some(json!({"share":shares[person-1].encode().as_str()})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{value}");
            if person < 3 {
                assert!(!group.apps[leader].store.is_available());
            }
        }
        group.wait_ready(&[0, 1, 2], 1).await;
        for app in &group.apps {
            assert!(app.store.cluster_customer_allowed());
        }
        let opening = group.apps[leader]
            .store
            .cluster_seal_state()
            .unwrap()
            .unwrap();
        let donor_capture = group.cluster.nodes[leader]
            .peer_rpc_capture(group.cluster.nodes[follower].status().node_id)
            .unwrap();
        let recipient_capture = group.cluster.nodes[follower]
            .peer_rpc_capture(group.cluster.nodes[leader].status().node_id)
            .unwrap();
        let raw = group.apps[leader]
            .store
            .cluster_export(&opening, &donor_capture)
            .unwrap();
        {
            let _gate = group.apps[follower].operation_lock.write().unwrap();
            group.apps[follower].store.begin_seal();
            group.apps[follower].store.finish_seal();
            let mut changed = zeroize::Zeroizing::new(raw.to_vec());
            changed[70] ^= 1;
            assert!(group.apps[follower]
                .store
                .cluster_import(&opening, &changed, &recipient_capture)
                .is_err());
        }

        // A member losing only its memory can recover from another current holder.
        group.apps[follower].store.begin_seal();
        group.apps[follower].store.finish_seal();
        group.wait_ready(&[follower], 1).await;
        group.restart_member(follower, cipher).await;
        group.wait_ready(&[follower], 1).await;
        group.preserved(follower, &preserved);
        // An explicit emergency local seal must not be undone by the monitor.
        let (status, value) = group.call(follower, 1, "seal", Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(!group.apps[follower].store.is_available());
        let (status, value) = group.call(leader, 1, "cluster/seal", Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["state"], "committed");
        assert_eq!(value["all_members_confirmed"], false);
        group.wait_sealed(&[0, 1, 2]).await;
        for app in &group.apps {
            assert!(!app.store.cluster_customer_allowed());
        }
        {
            let _gate = group.apps[follower].operation_lock.write().unwrap();
            assert!(group.apps[follower]
                .store
                .cluster_import(&opening, &raw, &recipient_capture)
                .is_err());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        let leader = group.cluster.leader(&[]);
        // The legacy local route cannot bypass committed cluster lockdown.
        let (status, _) = group
            .call(
                leader,
                1,
                "unseal",
                Some(json!({"share":shares[0].encode().as_str()})),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT);
        for person in 1..=3 {
            let (status, value) = group
                .call(
                    leader,
                    person,
                    "cluster/unseal",
                    Some(json!({"share":shares[person-1].encode().as_str()})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{value}");
        }
        group.wait_ready(&[0, 1, 2], 1).await;
        assert!(
            group.apps[leader]
                .store
                .cluster_seal_state()
                .unwrap()
                .unwrap()
                .epoch
                > opening.epoch
        );

        // No warm holder means an open grant alone cannot recreate keys.
        {
            let guards: Vec<_> = group
                .apps
                .iter()
                .map(|app| app.operation_lock.write().unwrap())
                .collect();
            for app in &group.apps {
                app.store.begin_seal();
                app.store.finish_seal();
            }
            drop(guards);
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
        for app in &group.apps {
            assert_eq!(app.store.state(), "sealed");
        }
        let leader = group.cluster.leader(&[]);
        for person in 1..=3 {
            let (status, value) = group
                .call(
                    leader,
                    person,
                    "cluster/unseal",
                    Some(json!({"share":shares[person-1].encode().as_str()})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{value}");
        }
        group.wait_ready(&[0, 1, 2], 1).await;
        for i in 0..3 {
            group.preserved(i, &preserved);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn quorum_backup_restores_fresh_fixed_roster_sealed_and_preserves_customer_records() {
    for rooted in [false, true] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let registry: Registry = serde_json::from_value(
                serde_json::from_str::<Value>(include_str!("../../../config/example.json"))
                    .unwrap()["registry"]
                    .clone(),
            )
            .unwrap();
            let manual = ManualUnseal::Shamir {
                threshold: 3,
                shares: 5,
                session_timeout_seconds: 600,
            };
            let framing = crate::configuration::cluster_policy(
                &registry,
                cipher,
                &manual,
                None,
                None,
                vec![],
            );
            let group = Group::with_mode(3, cipher, &framing, rooted);
            let leader = group.cluster.leader(&[]);
            group.apps[leader]
                .identities
                .sync_cluster(&group.apps[leader].store)
                .unwrap();
            let secret = group.customer(leader);
            let (status, _) = group.call(leader, 5, "backup/start", Some(json!({}))).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            let (status, started) = group.call(leader, 1, "backup/start", Some(json!({}))).await;
            assert_eq!(status, StatusCode::OK, "{started}");
            let id = started["backup"]["session_id"].clone();
            let intent = started["backup"]["intent_sha384"].clone();
            let shares = shamir::split(&[27; 32], 3, 5).unwrap();
            let (status, _) = group
                .call(
                    leader,
                    1,
                    "backup/export",
                    Some(json!({"session_id":id,"intent_sha384":intent})),
                )
                .await;
            assert_eq!(status, StatusCode::CONFLICT);
            for person in 1..=3 {
                let (status,value)=group.call(leader,person,"backup/share",Some(json!({"session_id":id,"intent_sha384":intent,"share":shares[person-1].encode().as_str()}))).await;
                assert_eq!(status, StatusCode::OK, "{value}");
                if person == 1 {
                    let (status,_)=group.call(leader,person,"backup/share",Some(json!({"session_id":id,"intent_sha384":intent,"share":shares[0].encode().as_str()}))).await;
                    assert_eq!(status, StatusCode::BAD_REQUEST);
                }
            }
            let response = group.routes[leader]
                .clone()
                .oneshot(request(
                    1,
                    "backup/export",
                    Some(json!({"session_id":id,"intent_sha384":intent})),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let artifact = to_bytes(response.into_body(), crate::backup::MAX_BYTES)
                .await
                .unwrap();
            let h = crate::backup::inspect(&artifact).unwrap();
            assert_eq!(h.kind, crate::backup::Kind::Raft);
            let (status, _) = group
                .call(
                    leader,
                    1,
                    "backup/export",
                    Some(json!({"session_id":id,"intent_sha384":intent})),
                )
                .await;
            assert_eq!(status, StatusCode::CONFLICT);
            let mut recovered = Vec::new();
            for i in 0..3 {
                let cfg = group.cluster.configs[i].clone();
                let identity = group.cluster.identities[i].write_test_configuration(
                    &group
                        .cluster
                        ._dir
                        .path()
                        .join(format!("recovery-identity-{i}")),
                );
                let config:crate::configuration::Service=serde_json::from_value(json!({"socket":group.cluster._dir.path().join(format!("customer-{i}.sock")),"operator_socket":group.cluster._dir.path().join(format!("operator-{i}.sock")),"database":cfg.directory.join("state.sqlite"),"cluster":cfg,"integrity":identity,"identity_file":group.cluster._dir.path().join("operator-policy.json"),"manual_unseal":manual,"storage_cipher":cipher,"max_inflight":4,"registry":registry,"clients":[]})).unwrap();
                let destination = group.cluster._dir.path().join(format!("recovered-{i}"));
                assert!(crate::backup::restore(
                    &config,
                    &artifact,
                    &shares[..3],
                    &destination,
                    false
                )
                .is_err());
                assert!(!destination.exists());
                let mut tampered = artifact.to_vec();
                let n = tampered.len() - 1;
                tampered[n] ^= 1;
                assert!(crate::backup::restore(
                    &config,
                    &tampered,
                    &shares[..3],
                    &destination,
                    true
                )
                .is_err());
                assert!(!destination.exists());
                recovered.push((config, destination));
            }
            // Stop all old consensus owners before any restored peer is started.
            for i in 0..3 {
                group.cluster.stop(i);
            }
            let mut stores = Vec::new();
            let mut nodes = Vec::new();
            for (i, (config, destination)) in recovered.iter().enumerate() {
                crate::backup::restore(config, &artifact, &shares[..3], destination, true).unwrap();
                assert!(
                    crate::backup::restore(config, &artifact, &shares[..3], destination, true)
                        .is_err()
                );
                let mut cfg = config.cluster.clone().unwrap();
                cfg.directory = destination.join("raft");
                let database = destination.join("state.sqlite");
                let store = Store::sealed_for_cluster(
                    &database,
                    &registry,
                    cipher,
                    group.cluster.identities[i].clone(),
                    &cfg,
                )
                .unwrap();
                assert_eq!(store.state(), "sealed");
                let node = if rooted {
                    Node::start_rooted(
                        cfg,
                        database,
                        &framing,
                        false,
                        group.cluster.identities[i].clone(),
                        store.denial_collector(),
                        h.identity_policy.as_deref().unwrap(),
                    )
                } else {
                    Node::start(
                        cfg,
                        database,
                        &framing,
                        false,
                        group.cluster.identities[i].clone(),
                        store.denial_collector(),
                    )
                }
                .unwrap();
                store.attach_cluster(node.clone()).unwrap();
                stores.push(store);
                nodes.push(node);
            }
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if nodes
                    .iter()
                    .any(|n| n.status().is_leader && n.barrier(true).is_ok())
                {
                    break;
                }
                assert!(Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let leader = nodes.iter().position(|n| n.status().is_leader).unwrap();
            for index in std::iter::once(leader).chain((0..nodes.len()).filter(|i| *i != leader)) {
                let store = &stores[index];
                let node = &nodes[index];
                let deadline = Instant::now() + Duration::from_secs(15);
                while node.barrier(false).is_err() {
                    assert!(
                        Instant::now() < deadline,
                        "restored replica did not catch up"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                store.sync_cluster_state().unwrap();
                store
                    .prepare_unseal(Box::new(zeroize::Zeroizing::new([27; 32])), false)
                    .unwrap();
                store.activate().unwrap();
                let record = store.load("operator-test", "preserved").unwrap();
                assert_eq!(record.secret.as_slice(), secret.as_slice());
                assert!(record.disabled);
            }
            for node in &nodes {
                node.shutdown();
            }
        }
    }
}
