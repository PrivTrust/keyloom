use super::*;
use crate::{api::App, identity::IdentityManager, operator::Operator, shamir::ManualUnseal};
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use tower::ServiceExt;
mod live_admission_cases;

struct Group {
    cluster: TestCluster,
    apps: Vec<Arc<App>>,
    operators: Vec<Arc<Operator>>,
    routes: Vec<Router>,
    candidate: authority::successor::Candidate,
    joining: Arc<crate::integrity::Identity>,
    _policy: tempfile::TempDir,
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorization_generation_invalidates_approvals_after_an_unobserved_disable_enable_interval(
) {
    let group = Group::with_monitor(3, crate::envelope::StorageCipher::default(), false);
    let leader = group.cluster.leader(&[]);
    let pending = group.start(leader).await;
    for person in [1, 2] {
        assert_eq!(
            group
                .call(
                    leader,
                    person,
                    "cluster/membership/approve",
                    Some(Group::selection(&pending))
                )
                .await
                .0,
            StatusCode::OK
        );
    }
    let before = group.apps[leader]
        .identities
        .authorization_generation()
        .unwrap();
    assert_eq!(
        pending["intent"]["context"]["authorization_generation"],
        before
    );
    let subject = crate::identity::fingerprint(
        serde_json::to_string(&("https://issuer.test", "person-1"))
            .unwrap()
            .as_bytes(),
    );
    // No monitor or identity-manager callback runs during either durable write.
    // The cache never observes the intermediate denial, and the final set is
    // identical to the starting set. Only the protected generation remembers it.
    for remove in [false, true] {
        group.apps[leader]
            .store
            .identity_denial("identity", &subject, 0, remove, "operator-3", "operator-1")
            .unwrap();
    }
    assert_eq!(
        group.apps[leader]
            .identities
            .authorization_generation()
            .unwrap(),
        before
    );
    let (_, _, generation, denials) = group.apps[leader].store.cluster_identity_view().unwrap();
    assert_eq!(generation, before + 2);
    assert!(denials.is_empty());
    assert_eq!(
        group
            .call(
                leader,
                3,
                "cluster/membership/approve",
                Some(Group::selection(&pending))
            )
            .await
            .0,
        StatusCode::CONFLICT
    );
    let fresh = group.start(leader).await;
    assert_eq!(
        fresh["intent"]["context"]["authorization_generation"],
        generation
    );
    group.apps[leader]
        .store
        .audit(&json!({"operation":"authorization_generation_test","state":"ordinary_write"}))
        .unwrap();
    group.cluster.nodes[leader].barrier(true).unwrap();
    assert_eq!(
        group.apps[leader].store.cluster_identity_view().unwrap().2,
        generation
    );
    group.cluster.nodes[leader].force_snapshot_for_test();
    assert_eq!(
        group
            .call(leader, 3, "identities/reload", Some(json!({})))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        group.apps[leader].store.cluster_identity_view().unwrap().2,
        generation + 1
    );
    assert_eq!(
        group
            .call(
                leader,
                3,
                "cluster/membership/approve",
                Some(Group::selection(&fresh))
            )
            .await
            .0,
        StatusCode::CONFLICT
    );
    group.cluster.stop(leader);
    let successor = group.cluster.leader(&[leader]);
    let next = group.start(successor).await;
    assert_eq!(
        next["intent"]["context"]["authorization_generation"],
        generation + 1
    );
}
impl Group {
    fn new(size: usize, cipher: crate::envelope::StorageCipher) -> Self {
        Self::with_monitor(size, cipher, true)
    }
    fn with_monitor(size: usize, cipher: crate::envelope::StorageCipher, monitor: bool) -> Self {
        let policy_dir = tempfile::tempdir().unwrap();
        let jwks = policy_dir.path().join("jwks.json");
        std::fs::write(
            &jwks,
            include_bytes!("../../../tests/fixtures/identity-public-test-key.jwks.json"),
        )
        .unwrap();
        let policy = policy_dir.path().join("identity.json");
        let document = json!({"allow_classical_algorithms":true,"providers":[{"id":"people","kind":"human","issuer":"https://issuer.test","audience":"operators","jwks_file":jwks,"allowed_algorithms":["RS256"]}],
            "operators":(1..=5).map(|i|{
                let mut roles=vec!["status","unseal","seal","identity-admin"];
                if i<=3 {roles.push("membership-admin");}
                json!({"id":format!("operator-{i}"),"provider":"people","subject":format!("person-{i}"),"share_index":i,"roles":roles})
            }).collect::<Vec<_>>(),"workloads":[]});
        std::fs::write(&policy, serde_json::to_vec(&document).unwrap()).unwrap();
        let digest =
            IdentityManager::inspect_public_configuration(&policy, &Default::default(), 5, 3)
                .unwrap();
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<Value>(include_str!("../../../config/example.json")).unwrap()
                ["registry"]
                .clone(),
        )
        .unwrap();
        let mut cluster = TestCluster::build_with_identity_policy(
            registry,
            "test-policy",
            cipher,
            size,
            true,
            &digest,
        );
        let leader = cluster.leader(&[]);
        cluster.stores[leader]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([42; 32])), true)
            .unwrap();
        cluster.stores[leader].activate().unwrap();
        for i in 0..size {
            if i != leader {
                cluster.sync(i);
                cluster.stores[i]
                    .prepare_unseal(Box::new(zeroize::Zeroizing::new([42; 32])), false)
                    .unwrap();
                cluster.stores[i].activate().unwrap();
            }
        }
        let pin = cluster.configs[0].authority.as_ref().unwrap();
        let root = authority::FoundingRoot::load(&pin.document_file, &pin.root_sha384).unwrap();
        let effective = authority::successor::Chain::founding(root)
            .unwrap()
            .verify(&pin.root_sha384)
            .unwrap();
        let joiner = crate::integrity::Identity::test_cluster_explicit_with_recipient(
            "test-raft",
            &[size as u64 + 1],
            cluster.identities[0].audit_recipient().clone(),
        );
        let candidate = authority::successor::tests::candidate(
            &effective,
            membership::planning::Action::AdmitLearner {
                node_id: size as u64 + 1,
            },
            &joiner,
        );
        let mut apps = vec![];
        let mut operators = vec![];
        let mut routes = vec![];
        for store in std::mem::take(&mut cluster.stores) {
            let store = Arc::try_unwrap(store).unwrap_or_else(|_| panic!("retained fixture store"));
            let identities =
                IdentityManager::load(policy.clone(), Default::default(), 5, 3, &store).unwrap();
            let app = Arc::new(App {
                store,
                identities,
                registry: cluster.registry.clone(),
                principals: vec![],
                capacity: Arc::new(tokio::sync::Semaphore::new(4)),
                http_capacity: Arc::new(tokio::sync::Semaphore::new(4)),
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
            routes.push(crate::operator::router(app.clone(), operator.clone()));
            if monitor {
                crate::cluster::start_monitor(&app);
            }
            apps.push(app);
            operators.push(operator);
        }
        Self {
            cluster,
            apps,
            operators,
            routes,
            candidate,
            joining: joiner[0].clone(),
            _policy: policy_dir,
        }
    }
    async fn call(
        &self,
        node: usize,
        person: usize,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("fixture".into());
        let now = crate::identity::now();
        let token=encode(&header,&json!({"iss":"https://issuer.test","aud":"operators","sub":format!("person-{person}"),"iat":now,"exp":now+900,"amr":["mfa"],"auth_time":now,"jti":crate::identity::fingerprint(&crate::crypto::random::<16>().unwrap())}),&EncodingKey::from_rsa_pem(include_bytes!("../../../tests/fixtures/identity-public-test-key.pem")).unwrap()).unwrap();
        let request = Request::builder()
            .method(if body.is_some() { "POST" } else { "GET" })
            .uri(format!("/v1/system/{path}"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                body.map(|v| serde_json::to_vec(&v).unwrap())
                    .unwrap_or_default(),
            ))
            .unwrap();
        let response = self.routes[node].clone().oneshot(request).await.unwrap();
        let status = response.status();
        let limit = if matches!(
            path,
            "cluster/membership/enrollment" | "cluster/membership/refresh"
        ) {
            crate::cluster::provisioning::MAX_BUNDLE_BYTES
        } else if path == "cluster/membership/activation" {
            4 * 1024 * 1024
        } else {
            524288
        };
        let bytes = to_bytes(response.into_body(), limit).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
    async fn start(&self, node: usize) -> Value {
        let (status, value) = self
            .call(
                node,
                1,
                "cluster/membership/start",
                Some(json!({"candidate":self.candidate})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        value["pending"].clone()
    }
    fn selection(pending: &Value) -> Value {
        json!({"operation_id":pending["operation_id"],"intent_sha384":pending["intent_sha384"]})
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn membership_preparation_revalidates_live_quorum_under_the_reserved_writer_fence() {
    use crate::{
        cluster::authority::approvals::{Collection, Intent},
        identity::Kind,
        store::membership::Request as PreparationRequest,
    };
    let group = Group::with_monitor(3, crate::envelope::StorageCipher::default(), false);
    let leader = group.cluster.leader(&[]);
    let app = &group.apps[leader];
    let node = &group.cluster.nodes[leader];
    let (context, term) = app
        .store
        .membership_approval_context(&group.candidate, &app.identities)
        .unwrap();
    let intent = Intent::prepare(context.clone(), group.candidate.plan().clone()).unwrap();
    let mut collection = Collection::new(intent.clone(), &app.identities, &context).unwrap();
    let mut request = PreparationRequest {
        candidate: group.candidate.clone(),
        collection: collection.clone(),
        leadership_term: term,
        possession: Some(group.candidate.possession(&group.joining).unwrap()),
    };
    assert!(app
        .store
        .with_membership_preparation::<()>(&app.identities, &request, |_| {
            panic!("incomplete quorum reached the coordinator")
        })
        .is_err());
    for person in [1, 2] {
        let now = crate::identity::now();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("fixture".into());
        let token = encode(&header, &json!({"iss":"https://issuer.test","aud":"operators",
            "sub":format!("person-{person}"),"iat":now,"exp":now+900,"amr":["mfa"],
            "auth_time":now,"jti":crate::identity::fingerprint(&crate::crypto::random::<16>().unwrap())}),
            &EncodingKey::from_rsa_pem(include_bytes!("../../../tests/fixtures/identity-public-test-key.pem")).unwrap()).unwrap();
        let authorization = app.identities.authenticate(&token, Kind::Human).unwrap();
        collection
            .approve(
                &app.identities,
                &context,
                &intent.digest().unwrap(),
                &authorization,
            )
            .unwrap();
    }
    request.collection = collection;
    let entry = app
        .store
        .with_membership_preparation(&app.identities, &request, |packet| {
            assert!(node.barrier(true).is_err());
            let other = (leader + 1) % 3;
            assert!(group.apps[other]
                .store
                .audit(&json!({"operation":"fenced-preparation"}))
                .is_err());
            packet.entry()
        })
        .unwrap();
    assert_eq!(entry.term, term);
    authority::application::Prepared::from_entry(&entry).unwrap();
    node.barrier(true).unwrap();
    let unchanged = || {
        let db = app.store.test_hold_database();
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM cluster_membership_receipts",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
        let count: i64 = db
            .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    };
    unchanged();
    let possession = request.possession.take();
    assert_eq!(
        app.store.submit_membership(&app.identities, &request),
        Err("new learner possession proof missing")
    );
    request.possession = possession;
    node.barrier(true).unwrap();
    unchanged();
    assert!(app
        .store
        .with_membership_preparation::<()>(&app.identities, &request, |_| Err(
            "coordinator refused"
        ))
        .is_err());
    unchanged();
    {
        let mut db = app.store.test_hold_database();
        db.audit_limits = Some(crate::audit_outbox::Limits {
            max_pending_bytes: 1,
            ..Default::default()
        });
    }
    assert!(app
        .store
        .with_membership_preparation::<()>(&app.identities, &request, |_| {
            panic!("server audit capacity policy was bypassed")
        })
        .is_err());
    app.store.test_hold_database().audit_limits = None;
    unchanged();
    let possession = request.possession.take();
    assert!(app
        .store
        .with_membership_preparation::<()>(&app.identities, &request, |_| {
            panic!("unproven joining machine reached the coordinator")
        })
        .is_err());
    request.possession = possession;
    request.leadership_term = term + 1;
    assert!(app
        .store
        .with_membership_preparation::<()>(&app.identities, &request, |_| {
            panic!("wrong leadership term reached the coordinator")
        })
        .is_err());
    request.leadership_term = term;
    let subject = crate::identity::fingerprint(
        serde_json::to_string(&("https://issuer.test", "person-1"))
            .unwrap()
            .as_bytes(),
    );
    let shared_identity = app.identities.clone();
    for remove in [false, true] {
        app.store
            .identity_denial("identity", &subject, 0, remove, "operator-3", "operator-1")
            .unwrap();
    }
    // The local cache missed the interval. Preparation must synchronize it,
    // notice the protected generation change and refuse the old collection.
    assert!(app
        .store
        .with_membership_preparation::<()>(&app.identities, &request, |_| {
            panic!("stale authorization reached the coordinator")
        })
        .is_err());
    assert_eq!(
        app.identities.authorization_generation().unwrap(),
        context.authorization_generation + 2
    );
    assert_eq!(
        shared_identity.authorization_generation().unwrap(),
        context.authorization_generation + 2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn membership_operator_collects_bound_distinct_approvals_without_changing_the_roster() {
    for size in [3, 5] {
        for cipher in [
            crate::envelope::StorageCipher::ChaCha20Poly1305,
            crate::envelope::StorageCipher::Aes256Gcm,
        ] {
            let group = Group::new(size, cipher);
            let leader = group.cluster.leader(&[]);
            let follower = (leader + 1) % size;
            assert_eq!(
                group
                    .call(
                        leader,
                        5,
                        "cluster/membership/start",
                        Some(json!({"candidate":group.candidate}))
                    )
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                group
                    .call(
                        follower,
                        1,
                        "cluster/membership/start",
                        Some(json!({"candidate":group.candidate}))
                    )
                    .await
                    .0,
                StatusCode::CONFLICT
            );
            let pending = group.start(leader).await;
            let selection = Group::selection(&pending);
            assert_eq!(pending["approval_count"], 0);
            assert_eq!(pending["commit_available"], false);
            assert_eq!(
                pending["intent"]["context"]["target_authority_sha384"],
                group.candidate.digest().unwrap()
            );
            assert_eq!(
                group
                    .call(
                        leader,
                        1,
                        "cluster/membership/start",
                        Some(json!({"candidate":group.candidate}))
                    )
                    .await
                    .0,
                StatusCode::CONFLICT
            );
            let mut wrong = selection.clone();
            wrong["intent_sha384"] = "0".repeat(96).into();
            assert_eq!(
                group
                    .call(leader, 1, "cluster/membership/approve", Some(wrong))
                    .await
                    .0,
                StatusCode::CONFLICT
            );
            assert_eq!(
                group
                    .call(
                        leader,
                        1,
                        "cluster/membership/approve",
                        Some(selection.clone())
                    )
                    .await
                    .0,
                StatusCode::OK
            );
            assert_eq!(
                group
                    .call(
                        leader,
                        1,
                        "cluster/membership/approve",
                        Some(selection.clone())
                    )
                    .await
                    .0,
                StatusCode::CONFLICT
            );
            // Normal writes remain admitted between approval requests.
            group.apps[leader]
                .store
                .audit(&json!({"operation":"membership_test","state":"between_approvals"}))
                .unwrap();
            let (status, approved) = group
                .call(
                    leader,
                    2,
                    "cluster/membership/approve",
                    Some(selection.clone()),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{approved}");
            assert_eq!(approved["pending"]["approval_count"], 2);
            assert_eq!(approved["pending"]["approval_quorum_met"], true);
            assert_eq!(approved["pending"]["commit_available"], true);
            // The route now exists, but a selection without machine possession
            // must fail request validation and leave the roster unchanged.
            assert_eq!(
                group
                    .call(
                        leader,
                        1,
                        "cluster/membership/commit",
                        Some(selection.clone())
                    )
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
            let (_, membership) = group.call(leader, 1, "cluster/membership", None).await;
            assert_eq!(membership["membership"]["online_changes_available"], true);
            assert_eq!(
                membership["membership"]["online_actions"],
                json!(crate::cluster::membership::planning::ONLINE_ACTIONS)
            );
            assert_eq!(membership["membership"]["authority"]["revision"], 0);
            assert_eq!(
                group
                    .call(
                        leader,
                        3,
                        "cluster/membership/cancel",
                        Some(selection.clone())
                    )
                    .await
                    .0,
                StatusCode::OK
            );
            assert!(group
                .call(leader, 1, "cluster/membership/pending", None)
                .await
                .1["pending"]
                .is_null());
            let replacement = group.start(leader).await;
            assert_ne!(replacement["operation_id"], pending["operation_id"]);
            assert_eq!(
                group
                    .call(leader, 2, "cluster/membership/approve", Some(selection))
                    .await
                    .0,
                StatusCode::CONFLICT
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn membership_operator_invalidates_expiry_revocation_sealing_and_leadership_changes() {
    let group = Group::new(3, crate::envelope::StorageCipher::default());
    let leader = group.cluster.leader(&[]);
    let first = group.start(leader).await;
    group.operators[leader].test_expire_membership();
    assert_eq!(
        group
            .call(
                leader,
                1,
                "cluster/membership/approve",
                Some(Group::selection(&first))
            )
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        group
            .call(leader, 1, "cluster/membership/pending", None)
            .await
            .1["pending"]["locally_valid"],
        false
    );
    let second = group.start(leader).await;
    assert_ne!(first["operation_id"], second["operation_id"]);
    assert_eq!(
        group
            .call(
                leader,
                1,
                "cluster/membership/approve",
                Some(Group::selection(&second))
            )
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        group
            .call(
                leader,
                3,
                "identities/disable",
                Some(json!({"id":"operator-1"}))
            )
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        group
            .call(
                leader,
                2,
                "cluster/membership/approve",
                Some(Group::selection(&second))
            )
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        group
            .call(leader, 2, "cluster/membership/pending", None)
            .await
            .1["pending"]["locally_valid"],
        false
    );
    assert_eq!(
        group
            .call(
                leader,
                3,
                "identities/enable",
                Some(json!({"id":"operator-1"}))
            )
            .await
            .0,
        StatusCode::OK
    );
    let third = group.start(leader).await;
    let (sealed_status, _) = group.call(leader, 3, "seal", Some(json!({}))).await;
    // Closing the leader can transfer leadership before its shared audit is
    // recorded. A reported audit failure must still leave the node sealed.
    assert!(matches!(
        sealed_status,
        StatusCode::OK | StatusCode::SERVICE_UNAVAILABLE
    ));
    assert_eq!(group.apps[leader].store.state(), "sealed");
    group.cluster.leader(&[]);
    assert_eq!(
        group
            .call(leader, 2, "cluster/membership/pending", None)
            .await
            .1["pending"]["locally_valid"],
        false
    );
    assert_eq!(
        group
            .call(
                leader,
                2,
                "cluster/membership/approve",
                Some(Group::selection(&third))
            )
            .await
            .0,
        StatusCode::CONFLICT
    );
    // Sealing one node leaves the rest running; their local pending state is
    // empty and cannot adopt approvals collected by another leader.
    group.cluster.stop(leader);
    let successor = group.cluster.leader(&[leader]);
    assert!(group
        .call(successor, 2, "cluster/membership/pending", None)
        .await
        .1["pending"]
        .is_null());
    let next = group.start(successor).await;
    assert_ne!(third["operation_id"], next["operation_id"]);
    assert_eq!(
        group
            .call(
                successor,
                2,
                "cluster/membership/approve",
                Some(Group::selection(&third))
            )
            .await
            .0,
        StatusCode::CONFLICT
    );
}

#[cfg(feature = "test-faults")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn membership_operator_never_publishes_pending_changes_when_audit_persistence_fails() {
    let group = Group::new(3, crate::envelope::StorageCipher::default());
    let leader = group.cluster.leader(&[]);
    group.apps[leader]
        .store
        .inject_test_failure("audit", Some("cluster_membership_pending"), Some("started"))
        .unwrap();
    assert_eq!(
        group
            .call(
                leader,
                1,
                "cluster/membership/start",
                Some(json!({"candidate":group.candidate}))
            )
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(group
        .call(leader, 1, "cluster/membership/pending", None)
        .await
        .1["pending"]
        .is_null());
    group.apps[leader].store.clear_test_failure().unwrap();
    let pending = group.start(leader).await;
    let selection = Group::selection(&pending);
    group.apps[leader]
        .store
        .inject_test_failure(
            "audit",
            Some("cluster_membership_pending"),
            Some("approved"),
        )
        .unwrap();
    assert_eq!(
        group
            .call(
                leader,
                1,
                "cluster/membership/approve",
                Some(selection.clone())
            )
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        group
            .call(leader, 1, "cluster/membership/pending", None)
            .await
            .1["pending"]["approval_count"],
        0
    );
    group.apps[leader].store.clear_test_failure().unwrap();
    group.apps[leader]
        .store
        .inject_test_failure(
            "audit",
            Some("cluster_membership_pending"),
            Some("cancelled"),
        )
        .unwrap();
    assert_eq!(
        group
            .call(
                leader,
                1,
                "cluster/membership/cancel",
                Some(selection.clone())
            )
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        group
            .call(leader, 1, "cluster/membership/pending", None)
            .await
            .1["pending"]["operation_id"],
        pending["operation_id"]
    );
    group.apps[leader].store.clear_test_failure().unwrap();
    assert_eq!(
        group
            .call(leader, 1, "cluster/membership/cancel", Some(selection))
            .await
            .0,
        StatusCode::OK
    );
}
