use super::*;
use crate::{
    admission::{Binding, Kind},
    cluster::authority::enrollment::{
        self,
        activation::snapshot::publication::service::{opening::Policies, Certificate},
        application::installation::recovery,
        Enrollment,
    },
};

async fn committed(group: &Group, node: usize, selection: &Value) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (status, value) = group
            .call(
                node,
                3,
                "cluster/membership/outcome",
                Some(selection.clone()),
            )
            .await;
        if status == StatusCode::OK && value["state"] == "committed" {
            assert_eq!(value["absence_proves_rollback"], false);
            assert_eq!(value["snapshot"], "majority_synchronized_local");
            return value;
        }
        assert!(
            status == StatusCode::SERVICE_UNAVAILABLE || status == StatusCode::OK,
            "unexpected outcome: {status} {value}"
        );
        assert!(
            Instant::now() < deadline,
            "membership outcome not committed: {value}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn rooted_chain(group: &Group, node: usize) -> authority::successor::Chain {
    let db = group.apps[node].store.test_hold_database();
    let tx = db.unchecked_transaction().unwrap();
    authority::runtime::Expected::new(&group.cluster.configs[node])
        .persisted(&tx, group.cluster.identities[node].verifier(), None)
        .unwrap()
        .chain
        .unwrap()
}

async fn start_committed_learner(
    group: &Group,
    source: usize,
    listener: std::net::TcpListener,
    cipher: crate::envelope::StorageCipher,
) -> crate::cluster::quarantined::Learner {
    let node = &group.cluster.nodes[source];
    let (status, value) = group
        .call(source, 3, "cluster/membership/chain", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let reply =
        crate::cluster::provisioning::ChainReply::parse(&serde_json::to_vec(&value).unwrap())
            .unwrap();
    let root = group.cluster.configs[source].authority.as_ref().unwrap();
    reply.verify(&root.root_sha384, node.manifest()).unwrap();
    let chain = reply.chain;
    let target = Binding {
        version: 1,
        kind: Kind::Service,
        scope: "test-raft".into(),
        node_id: 4,
        instance_id: format!("{:032x}", 4),
    };
    let request = enrollment::Request::prepare(
        &chain,
        &root.root_sha384,
        node.manifest(),
        target.clone(),
        &group.joining,
        600,
    )
    .unwrap();
    let (status, value) = group
        .call(
            source,
            3,
            "cluster/membership/enrollment",
            Some(serde_json::to_value(&request).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let export =
        crate::cluster::provisioning::EnrollmentBundle::parse(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .into_export()
            .unwrap();
    // This digest comes directly from the authorized live source, before any
    // candidate files are accepted. It stands for independent provisioning.
    let enrollment_pin = export.enrollment.digest().unwrap();
    let image = Enrollment::parse_verified(
        &export.enrollment.encode().unwrap(),
        &enrollment_pin,
        &root.root_sha384,
        node.manifest(),
        &target,
        crate::identity::now(),
    )
    .unwrap()
    .validate_application(
        &export.snapshot,
        &group.joining,
        &group.cluster.registry,
        cipher,
        crate::identity::now(),
    )
    .unwrap();
    let expected = image.enrollment_pin().unwrap();
    let original = image
        .prepare_installation(
            &group.cluster._dir.path().join("learner-origin"),
            &group.joining,
        )
        .unwrap();
    let pending = recovery::reconcile(
        &original.directory,
        &expected,
        &group.joining,
        &group.cluster.registry,
        cipher,
    )
    .unwrap()
    .activation_request(&group.joining)
    .unwrap();
    let (status, value) = group
        .call(
            source,
            3,
            "cluster/membership/activation",
            Some(serde_json::to_value(pending.request()).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let grant =
        crate::cluster::provisioning::ActivationReply::parse(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .into_grant()
            .unwrap();
    let refresh = pending
        .accept(&grant.encode().unwrap(), crate::identity::now())
        .unwrap()
        .snapshot_request(&group.joining)
        .unwrap();
    let (status, value) = group
        .call(
            source,
            3,
            "cluster/membership/enrollment",
            Some(serde_json::to_value(refresh.request()).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let export =
        crate::cluster::provisioning::EnrollmentBundle::parse(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .into_export()
            .unwrap();
    let published = refresh
        .accept(export, &group.joining, &group.cluster.registry, cipher)
        .unwrap()
        .publish(
            &group.cluster._dir.path().join("learner-current"),
            &group.joining,
        )
        .unwrap();
    let mut config = group.cluster.configs[source].clone();
    config.node_id = 4;
    config.listen = listener.local_addr().unwrap();
    config.directory = published.root.raft_directory.clone();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    config.certificate_file = fixtures.join("raft-test-node-4.pem");
    config.private_key_file = group.cluster._dir.path().join("learner.key");
    std::fs::copy(
        fixtures.join("raft-test-node-4.key"),
        &config.private_key_file,
    )
    .unwrap();
    std::fs::set_permissions(
        &config.private_key_file,
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let opening = Certificate::load(
        &published.root.database,
        &published.root.pin,
        &group.joining,
        &config,
    )
    .unwrap()
    .prepare_opening(
        config,
        &group.cluster.registry,
        cipher,
        group.joining.clone(),
        Policies {
            cluster: "test-policy",
            identity_sha384: &group.apps[source]
                .identities
                .policy_sha384()
                .unwrap()
                .unwrap(),
        },
    )
    .unwrap();
    let pending = opening.activation_request().unwrap();
    let (status, value) = group
        .call(
            source,
            3,
            "cluster/membership/refresh",
            Some(serde_json::to_value(pending.request()).unwrap()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let export =
        crate::cluster::provisioning::ServiceBundle::parse(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .into_export()
            .unwrap();
    pending
        .accept(export)
        .unwrap()
        .start_learner_with_listener(listener)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_learner_admission_commits_operator_quorum_replicates_and_survives_voter_restart() {
    for cipher in [
        crate::envelope::StorageCipher::ChaCha20Poly1305,
        crate::envelope::StorageCipher::Aes256Gcm,
    ] {
        let mut group = Group::with_monitor(3, cipher, false);
        std::fs::set_permissions(
            group.cluster._dir.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let leader = group.cluster.leader(&[]);
        let profile = group
            .cluster
            .registry
            .profiles
            .iter()
            .find(|p| p.algorithm == crate::profile::Algorithm::MlDsa87)
            .unwrap()
            .clone();
        let (public, secret) = crate::crypto::generate(&profile.algorithm).unwrap();
        group.apps[leader]
            .store
            .insert(
                KeyMetadata {
                    id: "live-membership-key".into(),
                    tenant: "test".into(),
                    profile,
                    public_key: public,
                    created_at: crate::identity::now(),
                    replaces: None,
                },
                &secret,
            )
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let pem = std::fs::read(fixtures.join("raft-test-node-4.pem")).unwrap();
        let certificate = rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice()))
            .next()
            .unwrap()
            .unwrap();
        let mut candidate = serde_json::to_value(&group.candidate).unwrap();
        let member = candidate["members"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|member| member["node_id"] == 4)
            .unwrap();
        member["address"] = listener.local_addr().unwrap().to_string().into();
        member["server_name"] = "localhost".into();
        member["certificate_sha384"] = json!([crate::identity::fingerprint(certificate.as_ref())]);
        group.candidate = serde_json::from_value(candidate).unwrap();
        let pending = group.start(leader).await;
        let selection = Group::selection(&pending);
        let mut commit = selection.clone();
        commit["possession"] =
            serde_json::to_value(group.candidate.possession(&group.joining).unwrap()).unwrap();
        assert_eq!(
            group
                .call(leader, 1, "cluster/membership/commit", Some(commit.clone()))
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            group
                .call(leader, 4, "cluster/membership/commit", Some(commit.clone()))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        for person in [1, 2] {
            let (status, value) = group
                .call(
                    leader,
                    person,
                    "cluster/membership/approve",
                    Some(selection.clone()),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{value}");
            if person == 2 {
                assert_eq!(value["pending"]["commit_available"], true);
            }
        }
        let (status, accepted) = group
            .call(leader, 3, "cluster/membership/commit", Some(commit.clone()))
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
        assert_eq!(accepted["state"], "proposal_accepted", "{accepted}");
        assert_eq!(accepted["commit_confirmed"], false);
        let receipt = committed(&group, leader, &selection).await;
        assert_eq!(
            receipt["membership_receipt"]["applied_index"],
            accepted["membership_submission"]["index"]
        );
        assert_eq!(
            receipt["membership_receipt"]["operation_id"],
            selection["operation_id"]
        );
        assert_eq!(
            group
                .call(leader, 3, "cluster/membership/commit", Some(commit))
                .await
                .0,
            StatusCode::CONFLICT
        );
        for i in 0..3 {
            group.cluster.nodes[i].barrier(false).unwrap();
            group.apps[i].store.sync_cluster_state().unwrap();
            assert!(group.apps[i].store.is_available());
            let (_, value) = group.call(i, 3, "cluster/membership", None).await;
            assert_eq!(value["membership"]["mode"], "managed-rooted");
            assert_eq!(value["membership"]["configuration"]["learners"], json!([4]));
            assert_eq!(
                value["membership"]["online_actions"],
                json!(crate::cluster::membership::planning::ONLINE_ACTIONS)
            );
        }
        let learner = start_committed_learner(&group, leader, listener, cipher).await;
        group.apps[leader]
            .store
            .audit(&json!({"operation":"live_learner_post_join"}))
            .unwrap();
        let target = group.cluster.nodes[leader].status().applied_index;
        let deadline = Instant::now() + Duration::from_secs(30);
        while learner.status().applied_index < target {
            assert!(!learner.status().faulted);
            assert!(Instant::now() < deadline, "learner did not catch up");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!learner.status().key_ready);
        assert!(!learner.status().is_leader);
        let restarted = (leader + 1) % 3;
        group.cluster.stop(restarted);
        let config = group.cluster.configs[restarted].clone();
        let node = Node::start_rooted(
            config.clone(),
            config.directory.join("state.sqlite"),
            "test-policy",
            false,
            group.cluster.identities[restarted].clone(),
            group.apps[restarted].store.denial_collector(),
            &group.apps[restarted]
                .identities
                .policy_sha384()
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        group.apps[restarted]
            .store
            .attach_cluster(node.clone())
            .unwrap();
        group.cluster.nodes[restarted] = node;
        let deadline = Instant::now() + Duration::from_secs(20);
        while group.cluster.nodes[restarted].barrier(false).is_err() {
            assert!(!group.cluster.nodes[restarted].status().faulted);
            assert!(
                Instant::now() < deadline,
                "restarted voter did not reconnect"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        committed(&group, restarted, &selection).await;
        group.cluster.stop(leader);
        let successor = group.cluster.leader(&[leader]);
        committed(&group, successor, &selection).await;
        assert!(group.apps[successor]
            .store
            .load("test", "live-membership-key")
            .is_ok());
        group.apps[successor]
            .store
            .audit(&json!({"operation":"live_learner_after_failover"}))
            .unwrap();
        if cipher == crate::envelope::StorageCipher::default() {
            let chain = rooted_chain(&group, successor);
            let root = group.cluster.configs[successor].authority.as_ref().unwrap();
            let current = chain.verify(&root.root_sha384).unwrap();
            group.candidate = authority::successor::tests::candidate(
                &current,
                membership::planning::Action::RemoveLearner { node_id: 4 },
                &[
                    group.cluster.identities[successor].clone(),
                    group.joining.clone(),
                ],
            );
            let pending = group.start(successor).await;
            let selected = Group::selection(&pending);
            for person in [1, 2] {
                let (status, value) = group
                    .call(
                        successor,
                        person,
                        "cluster/membership/approve",
                        Some(selected.clone()),
                    )
                    .await;
                assert_eq!(status, StatusCode::OK, "{value}");
                // Removal is available after the distinct-operator quorum;
                // it does not require the removed learner's possession proof.
                assert_eq!(value["pending"]["commit_available"], person == 2);
            }
            let mut unsupported = selected.clone();
            unsupported["possession"] = serde_json::to_value(crate::integrity::Proof {
                version: 1,
                scope: "test-raft".into(),
                node_id: 4,
                key_id: "a".repeat(96),
                purpose: crate::integrity::Purpose::MembershipPossession,
                sequence: 2,
                message_sha384: "b".repeat(96),
                signature: "unused".into(),
            })
            .unwrap();
            assert_eq!(
                group
                    .call(successor, 3, "cluster/membership/commit", Some(unsupported))
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                group
                    .call(successor, 3, "cluster/membership/cancel", Some(selected))
                    .await
                    .0,
                StatusCode::OK
            );
            assert!(!learner.status().faulted);
        }
        learner.shutdown().unwrap();
    }
}
