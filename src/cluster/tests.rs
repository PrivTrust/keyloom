use super::*;
use crate::{
    profile::Registry,
    store::{KeyMetadata, Store},
};
use std::{os::unix::fs::PermissionsExt, path::Path, time::Instant};
mod attachment_cases;
mod customer_forward_cases;
mod key_preparation_cases;
mod membership_fence_cases;
mod membership_operator_cases;
mod operator_distribution_cases;
mod removal_cases;
mod replica_read_cases;

pub(in crate::cluster) fn assert_foreign_activation_request_releases_leader_fence(
    request: &authority::enrollment::activation::Request,
) {
    let cluster = TestCluster::with_root(3, crate::envelope::StorageCipher::default());
    let leader = cluster.leader(&[]);
    let follower = (leader + 1) % 3;
    assert!(cluster.nodes[follower].authorize_learner(request).is_err());
    assert!(cluster.nodes[leader].authorize_learner(request).is_err());
    cluster.nodes[leader].barrier(true).unwrap();
    cluster.stores[leader]
        .audit(&serde_json::json!({"operation":"after_refused_learner_activation"}))
        .unwrap();
}

struct TestCluster {
    _dir: tempfile::TempDir,
    configs: Vec<Config>,
    stores: Vec<Arc<Store>>,
    nodes: Vec<Arc<Node>>,
    registry: Registry,
    identities: Vec<Arc<crate::integrity::Identity>>,
}
impl TestCluster {
    fn new() -> Self {
        Self::with_cipher(crate::envelope::StorageCipher::default())
    }
    fn with_cipher(cipher: crate::envelope::StorageCipher) -> Self {
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        Self::with_startup_policy_and_cipher(registry, "test-policy", cipher)
    }
    fn with_registry(registry: Registry) -> Self {
        Self::with_startup_policy(registry, "test-policy")
    }
    fn with_startup_policy(registry: Registry, policy: &str) -> Self {
        Self::with_startup_policy_and_cipher(
            registry,
            policy,
            crate::envelope::StorageCipher::default(),
        )
    }
    fn with_startup_policy_and_cipher(
        registry: Registry,
        policy: &str,
        cipher: crate::envelope::StorageCipher,
    ) -> Self {
        Self::with_size_policy_and_cipher(registry, policy, cipher, 3)
    }
    fn with_size_and_cipher(size: usize, cipher: crate::envelope::StorageCipher) -> Self {
        let registry: Registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        Self::with_size_policy_and_cipher(registry, "test-policy", cipher, size)
    }
    fn with_size_policy_and_cipher(
        registry: Registry,
        policy: &str,
        cipher: crate::envelope::StorageCipher,
        size: usize,
    ) -> Self {
        Self::build(registry, policy, cipher, size, false)
    }
    fn with_root(size: usize, cipher: crate::envelope::StorageCipher) -> Self {
        let registry = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
                .unwrap()["registry"]
                .clone(),
        )
        .unwrap();
        Self::build(registry, "test-policy", cipher, size, true)
    }
    fn build(
        registry: Registry,
        policy: &str,
        cipher: crate::envelope::StorageCipher,
        size: usize,
        rooted: bool,
    ) -> Self {
        Self::build_with_identity_policy(registry, policy, cipher, size, rooted, &"a".repeat(96))
    }
    fn build_with_identity_policy(
        registry: Registry,
        policy: &str,
        cipher: crate::envelope::StorageCipher,
        size: usize,
        rooted: bool,
        identity_policy: &str,
    ) -> Self {
        assert!(matches!(size, 3 | 5));
        let dir = tempfile::tempdir().unwrap();
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let prefix = if size == 5 {
            "raft-five-test"
        } else {
            "raft-test"
        };
        let ports = (0..size)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect::<Vec<_>>();
        let peers = ports
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let pem =
                    std::fs::read(fixtures.join(format!("{prefix}-node-{}.pem", i + 1))).unwrap();
                let cert = rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice()))
                    .next()
                    .unwrap()
                    .unwrap();
                Peer {
                    id: i as u64 + 1,
                    address: l.local_addr().unwrap().to_string(),
                    server_name: "localhost".into(),
                    certificate_sha384: crate::identity::fingerprint(cert.as_ref()),
                    additional_certificate_sha384: Vec::new(),
                }
            })
            .collect::<Vec<_>>();
        let ids = (1..=size as u64).collect::<Vec<_>>();
        let identities = if rooted {
            crate::integrity::Identity::test_cluster_explicit("test-raft", &ids)
        } else {
            crate::integrity::Identity::test_cluster("test-raft", &ids)
        };
        let mut configs = Vec::new();
        for (i, peer) in peers.iter().enumerate() {
            let root = dir.path().join(format!("node-{}", i + 1));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let key = root.join("tls.key");
            std::fs::copy(fixtures.join(format!("{prefix}-node-{}.key", i + 1)), &key).unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            configs.push(Config {
                authority: None,
                cluster_id: "test-raft".into(),
                node_id: peer.id,
                listen: peer.address.parse().unwrap(),
                directory: root.clone(),
                certificate_file: fixtures.join(format!("{prefix}-node-{}.pem", i + 1)),
                private_key_file: key,
                ca_file: fixtures.join(format!("{prefix}-ca.pem")),
                peers: peers.clone(),
            });
        }
        if rooted {
            let root = authority::FoundingRoot::prepare(authority::Preparation {
                version: 1,
                cluster: configs[0].clone(),
                founding_keys: identities[0].public_document().unwrap(),
                identity_policy_sha384: identity_policy.into(),
                minimum_distinct_approvers: 2,
            })
            .unwrap();
            let document_file = dir.path().join("founding-root.json");
            std::fs::write(&document_file, root.encode().unwrap()).unwrap();
            std::fs::set_permissions(&document_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            for config in &mut configs {
                config.authority = Some(authority::Pin {
                    document_file: document_file.clone(),
                    root_sha384: root.summary().unwrap().root_sha384,
                });
            }
        }
        let stores = configs
            .iter()
            .zip(&identities)
            .map(|(config, identity)| {
                Arc::new(
                    Store::sealed_for_cluster(
                        &config.directory.join("state.sqlite"),
                        &registry,
                        cipher,
                        identity.clone(),
                        config,
                    )
                    .unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let nodes = configs
            .iter()
            .zip(&stores)
            .zip(ports)
            .map(|((cfg, store), listener)| {
                // Preserve port ownership until the actual TLS listener takes
                // over. Closing a reservation permits outbound ephemeral ports
                // or another concurrent fixture to claim it before node startup.
                let node = if rooted {
                    Node::start_rooted_with_listener(
                        cfg.clone(),
                        cfg.directory.join("state.sqlite"),
                        (policy, identity_policy),
                        true,
                        identities[(cfg.node_id - 1) as usize].clone(),
                        store.denial_collector(),
                        listener,
                    )
                } else {
                    Node::start_with_listener(
                        cfg.clone(),
                        cfg.directory.join("state.sqlite"),
                        policy,
                        true,
                        identities[(cfg.node_id - 1) as usize].clone(),
                        store.denial_collector(),
                        listener,
                    )
                }
                .unwrap();
                store.attach_cluster(node.clone()).unwrap();
                node
            })
            .collect();
        Self {
            _dir: dir,
            configs,
            stores,
            nodes,
            registry,
            identities,
        }
    }
    fn leader(&self, exclude: &[usize]) -> usize {
        let start = Instant::now();
        loop {
            for (i, node) in self.nodes.iter().enumerate() {
                if !exclude.contains(&i)
                    && node.status().is_leader
                    && !node.status().faulted
                    && node.barrier(true).is_ok()
                {
                    return i;
                }
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "no quorum leader"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn sync(&self, i: usize) {
        let started = Instant::now();
        while let Err(error) = self.nodes[i].barrier(false) {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "replica {i} failed to synchronize: {error}; nodes: {:?}",
                self.nodes
                    .iter()
                    .map(|node| node.status())
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        self.stores[i].sync_cluster_state().unwrap();
    }
    fn stop(&self, i: usize) {
        self.nodes[i].shutdown();
        let start = Instant::now();
        while !self.nodes[i].status().faulted {
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(20));
        }
        // Let the worker's runtime drop listener tasks and its filesystem lock.
        std::thread::sleep(Duration::from_millis(100));
    }
    fn restart(&mut self, i: usize) {
        let cfg = self.configs[i].clone();
        self.nodes[i] = Node::start(
            cfg.clone(),
            cfg.directory.join("state.sqlite"),
            "test-policy",
            false,
            self.identities[i].clone(),
            self.stores[i].denial_collector(),
        )
        .unwrap();
        self.stores[i]
            .attach_cluster(self.nodes[i].clone())
            .unwrap();
    }
    fn insert(&self, i: usize, name: &str) -> StoreResult {
        let profile = self
            .registry
            .profiles
            .iter()
            .find(|p| p.algorithm == crate::profile::Algorithm::MlDsa87)
            .unwrap()
            .clone();
        let (public, secret) = crate::crypto::generate(&profile.algorithm).unwrap();
        self.stores[i].insert(
            KeyMetadata {
                id: name.into(),
                tenant: "test".into(),
                profile,
                public_key: public,
                created_at: crate::identity::now(),
                replaces: None,
            },
            &secret,
        )
    }
}
#[test]
fn rooted_cluster_uses_pinned_descriptors_and_committed_policy_on_restart() {
    for size in [3, 5] {
        for cipher in [
            crate::envelope::StorageCipher::ChaCha20Poly1305,
            crate::envelope::StorageCipher::Aes256Gcm,
        ] {
            let mut cluster = TestCluster::with_root(size, cipher);
            let leader = cluster.leader(&[]);
            for node in &cluster.nodes {
                assert_eq!(
                    node.local_membership_outcome(&"0".repeat(96)).unwrap(),
                    None
                );
                assert!(node.local_membership_outcome("invalid").is_err());
            }
            let membership = cluster.stores[leader]
                .cluster_membership()
                .unwrap()
                .unwrap();
            assert_eq!(membership.mode, "fixed-rooted");
            assert_eq!(membership.snapshot, "majority_synchronized_local");
            assert!(membership.online_changes_available);
            assert_eq!(
                membership.online_actions,
                [
                    "admit-learner",
                    "remove-learner",
                    "promote-learners",
                    "complete-promotion",
                    "replace-voter",
                    "complete-replacement",
                    "remove-voters",
                    "complete-removal"
                ]
            );
            assert_eq!(membership.authority.as_ref().unwrap()["revision"], 0);
            assert_eq!(
                membership.authority.as_ref().unwrap()["root_sha384"],
                cluster.configs[leader]
                    .authority
                    .as_ref()
                    .unwrap()
                    .root_sha384
            );
            assert_eq!(
                membership.configuration["voters"].as_array().unwrap().len(),
                size
            );
            cluster.stores[leader]
                .publish_identity_policy(&"b".repeat(96), "root-policy-reload")
                .unwrap();
            for i in 0..size {
                cluster.sync(i);
            }
            cluster.stores[(leader + 1) % size]
                .audit(&serde_json::json!({"operation":"rooted-forwarded-authority"}))
                .unwrap();
            for i in 0..size {
                cluster.stop(i);
                assert!(cluster.nodes[i]
                    .local_membership_outcome(&"0".repeat(96))
                    .is_err());
            }
            let config = cluster.configs[0].clone();
            assert_eq!(
                Node::start_rooted(
                    config.clone(),
                    config.directory.join("state.sqlite"),
                    "test-policy",
                    false,
                    cluster.identities[0].clone(),
                    cluster.stores[0].denial_collector(),
                    &"a".repeat(96)
                )
                .err(),
                Some("loaded identity policy differs from authority state")
            );
            let mut removed = config.clone();
            removed.authority = None;
            assert!(Node::start(
                removed,
                config.directory.join("state.sqlite"),
                "test-policy",
                false,
                cluster.identities[0].clone(),
                cluster.stores[0].denial_collector()
            )
            .is_err());
            let mut unrestricted = cluster.identities[0].public_document().unwrap();
            for key in &mut unrestricted.keys {
                key.purposes = None;
            }
            let path = cluster._dir.path().join("unrestricted-public.json");
            std::fs::write(&path, serde_json::to_vec(&unrestricted).unwrap()).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let trust = crate::integrity::Trust::load("test-raft", &path).unwrap();
            assert!(authority::runtime::Runtime::load(&config, &trust, &"b".repeat(96)).is_err());
            for i in 0..size {
                let mut seeds = cluster.configs[i].clone();
                seeds.peers[0].id = 99;
                seeds.peers[0].address = "untrusted.invalid:1".into();
                cluster.nodes[i] = Node::start_rooted(
                    seeds,
                    cluster.configs[i].directory.join("state.sqlite"),
                    "test-policy",
                    false,
                    cluster.identities[i].clone(),
                    cluster.stores[i].denial_collector(),
                    &"b".repeat(96),
                )
                .unwrap();
                cluster.stores[i]
                    .attach_cluster(cluster.nodes[i].clone())
                    .unwrap();
            }
            let leader = cluster.leader(&[]);
            cluster.stores[leader]
                .audit(&serde_json::json!({"operation":"rooted-restart"}))
                .unwrap();
            for i in 0..size {
                cluster.sync(i);
            }
            cluster.nodes[leader].force_snapshot_for_test();
            cluster.stop(leader);
            cluster.nodes[leader] = Node::start_rooted(
                cluster.configs[leader].clone(),
                cluster.configs[leader].directory.join("state.sqlite"),
                "test-policy",
                false,
                cluster.identities[leader].clone(),
                cluster.stores[leader].denial_collector(),
                &"b".repeat(96),
            )
            .unwrap();
            cluster.stores[leader]
                .attach_cluster(cluster.nodes[leader].clone())
                .unwrap();
            cluster.sync(leader);
        }
    }
}

#[test]
fn guarded_raft_startup_refuses_before_transport_binding_or_log_changes() {
    let cluster = TestCluster::new();
    cluster.stop(0);
    let config = cluster.configs[0].clone();
    let database = config.directory.join("state.sqlite");
    let guard_path = crate::admission::path(&database);
    let original = std::fs::read(&guard_path).unwrap();
    let mut guard = crate::admission::Guard::parse(&original).unwrap();
    guard.content.phase = crate::admission::Phase::Quiesced;
    guard.content.revision = 1;
    guard.content.predecessor_sha384 = Some(crate::identity::fingerprint(&original));
    guard.content.operation_sha384 = Some("a".repeat(96));
    guard.content.authority_epoch = 1;
    guard = crate::admission::Guard::sign(guard.content, &cluster.identities[0]).unwrap();
    std::fs::write(&guard_path, guard.encode().unwrap()).unwrap();
    let before = std::fs::read(config.directory.join("raft.sqlite")).unwrap();
    let listener = std::net::TcpListener::bind(config.listen).unwrap();
    assert_eq!(
        Node::start(
            config.clone(),
            database,
            "test-policy",
            false,
            cluster.identities[0].clone(),
            cluster.stores[0].denial_collector()
        )
        .err(),
        Some("component admission is not active")
    );
    assert_eq!(
        std::fs::read(config.directory.join("raft.sqlite")).unwrap(),
        before
    );
    drop(listener);
    std::fs::write(&guard_path, original).unwrap();
}
type StoreResult = std::result::Result<(), &'static str>;
impl Drop for TestCluster {
    fn drop(&mut self) {
        for node in &self.nodes {
            node.shutdown();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn dropping_key_owner_clears_readiness_signal_on_retained_voter() {
    let mut cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    cluster.stores[leader]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([37; 32])), true)
        .unwrap();
    cluster.stores[leader].activate().unwrap();
    let node = cluster.nodes[leader].clone();
    assert_eq!(node.key_version.load(Ordering::Acquire), 1);
    let store = cluster.stores.remove(leader);
    assert_eq!(Arc::strong_count(&store), 1);
    drop(store);
    assert_eq!(node.key_version.load(Ordering::Acquire), 0);
    assert!(!node.status().faulted);
}

#[test]
fn dropping_final_node_handle_drains_worker_and_releases_voting_ownership() {
    use fs2::FileExt;
    let mut cluster = TestCluster::new();
    let ownership = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(cluster.configs[0].directory.join("node.lock"))
        .unwrap();
    assert!(ownership.try_lock_exclusive().is_err());
    drop(cluster.stores.remove(0));
    let node = cluster.nodes.remove(0);
    let status = node.status.clone();
    assert_eq!(Arc::strong_count(&node), 1);
    drop(node);
    let started = Instant::now();
    loop {
        if status.lock().unwrap_or_else(|p| p.into_inner()).faulted
            && ownership.try_lock_exclusive().is_ok()
        {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "abandoned voter retained its worker or ownership lock"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn quorum_replication_preunsealed_failover_and_no_minority_writes() {
    let mut cluster = TestCluster::new();
    let first = cluster.leader(&[]);
    cluster.stores[first]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([37; 32])), true)
        .unwrap();
    cluster.stores[first].activate().unwrap();
    for i in 0..3 {
        cluster.sync(i);
        if i != first {
            cluster.stores[i]
                .prepare_unseal(Box::new(zeroize::Zeroizing::new([37; 32])), false)
                .unwrap();
            cluster.stores[i].activate().unwrap();
        }
    }
    cluster.insert(first, "first").unwrap();
    for i in 0..3 {
        cluster.sync(i);
        assert_eq!(
            cluster.stores[i].load("test", "first").unwrap().metadata.id,
            "first"
        );
    }
    let follower = (first + 1) % 3;
    assert!(cluster.insert(follower, "not-leader").is_err());
    cluster.stop(first);
    let second = cluster.leader(&[first]);
    cluster.sync(second);
    cluster.insert(second, "after-failover").unwrap();
    assert!(
        cluster.stores[second].is_available(),
        "pre-unsealed standby lost keys"
    );
    assert!(cluster.insert(first, "old-leader").is_err());
    let third = (0..3).find(|i| *i != first && *i != second).unwrap();
    cluster.stop(third);
    assert!(cluster.insert(second, "minority-write").is_err());
    cluster.restart(first);
    let leader = cluster.leader(&[third]);
    cluster.sync(first);
    cluster.sync(second);
    assert!(cluster.stores[first].load("test", "after-failover").is_ok());
    assert!(cluster.stores[second]
        .load("test", "minority-write")
        .is_err());
    cluster.insert(leader, "recovered").unwrap();
}

#[test]
fn snapshots_catch_up_a_disconnected_replica_and_retire_old_key_material() {
    let mut cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let unseal = [19; 32];
    cluster.stores[leader]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new(unseal)), true)
        .unwrap();
    cluster.stores[leader].activate().unwrap();
    for i in 0..3 {
        cluster.sync(i);
        if i != leader {
            cluster.stores[i]
                .prepare_unseal(Box::new(zeroize::Zeroizing::new(unseal)), false)
                .unwrap();
            cluster.stores[i].activate().unwrap();
        }
    }
    cluster.insert(leader, "before-rotation").unwrap();
    // Local rowids are deliberately different. Replicated rotation must select
    // authenticated locators rather than depend on the planner's rowids.
    for i in 0..3 {
        cluster.sync(i);
        let db =
            ConnectionForTest::open(cluster.configs[i].directory.join("state.sqlite")).unwrap();
        assert_eq!(
            db.execute("UPDATE keys SET rowid=?1", [100 + i as i64])
                .unwrap(),
            1
        );
    }
    let stopped = (leader + 1) % 3;
    cluster.stop(stopped);
    for n in 0..270 {
        cluster.stores[leader]
            .audit(&serde_json::json!({"operation":"fixture","duration_us":n}))
            .unwrap_or_else(|error| {
                panic!(
                    "audit {n} failed: {error}; nodes: {:?}",
                    cluster
                        .nodes
                        .iter()
                        .map(|node| node.status())
                        .collect::<Vec<_>>()
                )
            });
    }
    cluster.stores[leader]
        .maintain_keys(
            crate::key_lifecycle::Operation::Rekey,
            &unseal,
            Some(&[20; 32]),
            "0123456789abcdef0123456789abcdef",
            "test",
        )
        .unwrap();
    cluster.stores[leader]
        .maintain_keys(
            crate::key_lifecycle::Operation::RotateStorage,
            &[20; 32],
            None,
            "fedcba9876543210fedcba9876543210",
            "test",
        )
        .unwrap();
    cluster.restart(stopped);
    cluster.sync(stopped);
    assert!(
        !cluster.stores[stopped].is_available(),
        "stale storage keyring remained active"
    );
    assert!(cluster.stores[stopped]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new(unseal)), false)
        .is_err());
    cluster.stores[stopped]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([20; 32])), false)
        .unwrap();
    cluster.stores[stopped].activate().unwrap();
    assert!(cluster.stores[stopped]
        .load("test", "before-rotation")
        .is_ok());
    assert_eq!(cluster.stores[stopped].storage_key_version(), 2);
    let db =
        ConnectionForTest::open(cluster.configs[leader].directory.join("raft.sqlite")).unwrap();
    let snapshots: i64 = db
        .query_row("SELECT count(*) FROM meta WHERE key='snapshot'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(snapshots, 1);
}
use rusqlite::Connection as ConnectionForTest;

#[cfg(feature = "test-faults")]
#[test]
fn replicated_key_and_completion_rollback_together_when_audit_fails() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    cluster.stores[leader]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([37; 32])), true)
        .unwrap();
    cluster.stores[leader].activate().unwrap();
    for node in 0..3 {
        cluster.sync(node);
        if node != leader {
            cluster.stores[node]
                .prepare_unseal(Box::new(zeroize::Zeroizing::new([37; 32])), false)
                .unwrap();
            cluster.stores[node].activate().unwrap();
        }
    }
    cluster.stores[leader]
        .inject_test_failure("audit", Some("key_insert"), Some("completed"))
        .unwrap();
    assert!(cluster.insert(leader, "paired").is_err());
    for node in 0..3 {
        cluster.sync(node);
        assert!(cluster.stores[node].load("test", "paired").is_err());
        let db =
            ConnectionForTest::open(cluster.configs[node].directory.join("state.sqlite")).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM audit", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            db.query_row("SELECT encryptions FROM storage_policy", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
    cluster.stores[leader].clear_test_failure().unwrap();
    cluster.insert(leader, "paired").unwrap();
    let mut original = None;
    for node in 0..3 {
        cluster.sync(node);
        assert_eq!(
            cluster.stores[node]
                .load("test", "paired")
                .unwrap()
                .metadata
                .id,
            "paired"
        );
        let db =
            ConnectionForTest::open(cluster.configs[node].directory.join("state.sqlite")).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM audit", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
        let encoded: String = db
            .query_row("SELECT event FROM audit", [], |row| row.get(0))
            .unwrap();
        let envelope = crate::audit::Envelope::parse(encoded.as_bytes()).unwrap();
        envelope
            .verify(cluster.identities[node].verifier())
            .unwrap();
        if let Some(original) = &original {
            assert_eq!(&encoded, original);
        } else {
            original = Some(encoded);
        }
    }
}

#[test]
fn encrypted_audit_is_replicated_without_plaintext_in_log_or_state() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let recipient = cluster.identities[leader].audit_recipient().clone();
    let mut database = database::Database::new(
        ConnectionForTest::open(cluster.configs[leader].directory.join("state.sqlite")).unwrap(),
        cluster.identities[leader].clone(),
    );
    database
        .attach(
            cluster.nodes[leader].clone(),
            cluster.stores[leader].storage_cipher(),
        )
        .unwrap();
    let transaction = database.transaction().unwrap();
    let sequence = transaction
        .append_encrypted_audit(
            &recipient,
            crate::envelope::StorageCipher::default(),
            &serde_json::json!({"operation":"seal","caller":"REPLICATED_PRIVATE_ACTOR_MARKER",
            "state":"sealed","token":"FORBIDDEN_REPLICATED_TOKEN_MARKER"}),
        )
        .unwrap();
    transaction.commit().unwrap();
    drop(database);
    let mut original = None;
    for node in 0..3 {
        cluster.sync(node);
        let state_path = cluster.configs[node].directory.join("state.sqlite");
        let state = ConnectionForTest::open(&state_path).unwrap();
        let encoded: String = state
            .query_row(
                "SELECT event FROM audit WHERE sequence=?1",
                [sequence as i64],
                |row| row.get(0),
            )
            .unwrap();
        let event = crate::audit::Envelope::parse(encoded.as_bytes()).unwrap();
        event.verify(cluster.identities[node].verifier()).unwrap();
        assert_eq!(event.header.stream, crate::audit::Stream::Replicated);
        assert_eq!(event.header.sequence, sequence);
        assert_eq!(event.header.node_id, cluster.configs[leader].node_id);
        assert_eq!(event.header.recipient_id, recipient.id());
        if let Some(original) = &original {
            assert_eq!(&encoded, original);
        } else {
            original = Some(encoded);
        }
        drop(state);
        for path in [
            state_path,
            cluster.configs[node].directory.join("raft.sqlite"),
        ] {
            let bytes = std::fs::read(path).unwrap();
            for marker in [
                b"REPLICATED_PRIVATE_ACTOR_MARKER".as_slice(),
                b"FORBIDDEN_REPLICATED_TOKEN_MARKER".as_slice(),
            ] {
                assert!(!bytes.windows(marker.len()).any(|window| window == marker));
            }
        }
    }
}

#[test]
fn invalid_membership_and_tls_identity_fail_closed() {
    let cluster = TestCluster::new();
    let mut invalid = cluster.configs[0].clone();
    invalid.peers[1].id = invalid.peers[0].id;
    assert!(invalid.validate().is_err());
    let mut invalid = cluster.configs[0].clone();
    invalid.peers[0].certificate_sha384 = "00".repeat(48);
    assert!(transport::Tls::load(&invalid).is_err());
    let key = &cluster.configs[0].private_key_file;
    std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(transport::Tls::load(&cluster.configs[0]).is_err());
    std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600)).unwrap();
    invalid.peers[0]
        .additional_certificate_sha384
        .push(cluster.configs[0].peers[0].certificate_sha384.clone());
    assert!(transport::Tls::load(&invalid).is_ok());
    assert_eq!(
        invalid.manifest("policy").unwrap(),
        cluster.configs[0].manifest("policy").unwrap()
    );
    let mut direct = database::Database::new(
        ConnectionForTest::open(cluster.configs[0].directory.join("state.sqlite")).unwrap(),
        cluster.identities[0].clone(),
    );
    direct
        .attach(cluster.nodes[0].clone(), cluster.stores[0].storage_cipher())
        .unwrap();
    assert!(
        direct.execute_batch("DELETE FROM profiles").is_err(),
        "uncommitted local writes bypassed Raft"
    );
    let root = cluster._dir.path().join("lost-voter");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _store = Store::sealed(
        &root.join("state.sqlite"),
        &cluster.registry,
        cluster.identities[0].clone(),
    )
    .unwrap();
    let mut missing = cluster.configs[0].clone();
    missing.directory = root.clone();
    let result = Node::start(
        missing,
        root.join("state.sqlite"),
        "test-policy",
        false,
        cluster.identities[0].clone(),
        cluster.stores[0].denial_collector(),
    );
    assert!(result.err().unwrap().contains("voting state missing"));
}

#[test]
fn audit_cursor_is_majority_committed_while_customer_keys_remain_sealed() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let receiver = crate::integrity::Identity::test_cluster_with_recipient(
        "replicated-cursor-receiver",
        &[99],
        cluster.identities[leader].audit_recipient().clone(),
    )
    .remove(0);
    let database_id = "33".repeat(16);
    cluster.stores[leader]
        .audit(&serde_json::json!({"operation":"seal"}))
        .unwrap();
    cluster.stores[leader]
        .provision_audit_delivery(receiver.verifier(), &database_id)
        .unwrap();
    let (cursor, request) = cluster.stores[leader]
        .pending_audit_delivery(receiver.verifier(), &database_id)
        .unwrap()
        .unwrap();
    let receipt =
        crate::audit_delivery::Acknowledgement::committed(&receiver, &request, &database_id, 1, 1)
            .unwrap();
    cluster.stores[leader]
        .acknowledge_audit_delivery(receiver.verifier(), &cursor, &request, &receipt)
        .unwrap();
    for i in 0..3 {
        cluster.sync(i);
        let db =
            ConnectionForTest::open(cluster.configs[i].directory.join("state.sqlite")).unwrap();
        let encoded: String = db
            .query_row(
                "SELECT cursor FROM audit_delivery_cursor WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let durable: crate::audit_delivery::Cursor = serde_json::from_str(&encoded).unwrap();
        assert_eq!(durable.acknowledged_sequence(), 1);
        assert_eq!(durable.receiver_counter(), 1);
        if i != leader {
            assert!(cluster.stores[i]
                .pending_audit_delivery(receiver.verifier(), &database_id)
                .is_err());
        }
    }
    assert!(cluster.stores[leader]
        .pending_audit_delivery(receiver.verifier(), &database_id)
        .unwrap()
        .is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_audit_publisher_resumes_after_receiver_outage_and_leader_handover() {
    use crate::{audit_publisher, audit_receiver, audit_transport, integrity};
    let cluster = TestCluster::new();
    let original = cluster.leader(&[]);
    let directory = cluster._dir.path().join("independent-receiver");
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let generated = integrity::generate("handover-audit-receiver", 99).unwrap();
    let private = directory.join("machine-private.json");
    std::fs::write(&private, generated.secret_document()).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
    let public = directory.join("machine-trust.json");
    std::fs::write(
        &public,
        serde_json::to_vec(&integrity::TrustedKeys {
            version: 1,
            scope: "handover-audit-receiver".into(),
            keys: vec![generated.public.clone()],
        })
        .unwrap(),
    )
    .unwrap();
    let recipient = directory.join("audit-public.json");
    std::fs::write(
        &recipient,
        cluster.identities[0]
            .audit_recipient()
            .public_document()
            .unwrap(),
    )
    .unwrap();
    let receiver = Arc::new(
        integrity::Identity::load(&integrity::Config {
            scope: "handover-audit-receiver".into(),
            node_id: 99,
            secret_key_file: private,
            trusted_keys_file: public.clone(),
            audit_recipient_file: recipient,
        })
        .unwrap(),
    );
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let receiver_key = directory.join("receiver.key");
    std::fs::copy(fixtures.join("raft-test-node-4.key"), &receiver_key).unwrap();
    std::fs::set_permissions(&receiver_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pem = std::fs::read(fixtures.join("raft-test-node-4.pem")).unwrap();
    let certificate = rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice()))
        .next()
        .unwrap()
        .unwrap();
    let receiver_pin = crate::identity::fingerprint(certificate.as_ref());
    let archive_path = directory.join("archive.sqlite");
    let limits = audit_receiver::Limits {
        records: 100,
        envelope_bytes: 4 * 1024 * 1024,
    };
    let mut archive = audit_receiver::Receiver::create(
        &archive_path,
        receiver.clone(),
        cluster.identities[0].verifier().clone(),
        limits,
    )
    .unwrap();
    let database_id = archive.statistics().unwrap().database_id;
    let mut transport = audit_transport::ServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        certificate_file: fixtures.join("raft-test-node-4.pem"),
        private_key_file: receiver_key,
        client_ca_file: fixtures.join("raft-test-ca.pem"),
        clients: cluster.configs[0]
            .peers
            .iter()
            .map(|peer| audit_transport::ClientCertificate {
                node_id: peer.id,
                sha384: vec![peer.certificate_sha384.clone()],
            })
            .collect(),
        max_connections: 3,
        timeout_ms: 1000,
    };
    let server = audit_transport::Server::bind(transport.clone(), archive)
        .await
        .unwrap();
    transport.listen = server.address();
    let (stop, rx) = tokio::sync::watch::channel(false);
    let mut tasks = Vec::new();
    for i in 0..3 {
        let prepared = audit_publisher::Prepared::new(
            audit_publisher::Config {
                receiver: integrity::VerificationConfig {
                    scope: receiver.verifier().scope().into(),
                    trusted_keys_file: public.clone(),
                },
                receiver_database_id: database_id.clone(),
                transport: audit_transport::ClientConfig {
                    address: transport.listen,
                    server_name: "localhost".into(),
                    server_ca_file: fixtures.join("raft-test-ca.pem"),
                    server_sha384: vec![receiver_pin.clone()],
                    certificate_file: cluster.configs[i].certificate_file.clone(),
                    private_key_file: cluster.configs[i].private_key_file.clone(),
                    timeout_ms: 1000,
                },
                poll_ms: 100,
                retry_min_ms: 100,
                retry_max_ms: 200,
                batch_size: 2,
                outbox: crate::audit_outbox::Limits {
                    retain_acknowledged_events: 1,
                    ..Default::default()
                },
            },
            cluster.identities[i].clone(),
        )
        .unwrap();
        prepared.validate_store(&cluster.stores[i]).unwrap();
        tasks.push(tokio::spawn(
            prepared.run(cluster.stores[i].clone(), rx.clone()),
        ));
    }
    cluster.stores[original]
        .audit(&serde_json::json!({"operation":"fixture"}))
        .unwrap();
    async fn wait(store: &Store, sequence: u64) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if store
                    .audit_delivery_checkpoint()
                    .unwrap()
                    .is_some_and(|cursor| cursor.acknowledged_sequence() >= sequence)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("publisher checkpoint did not advance");
    }
    wait(&cluster.stores[original], 1).await;
    server.shutdown().await.unwrap();
    cluster.stores[original]
        .audit(&serde_json::json!({"operation":"fixture"}))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    cluster.stop(original);
    let replacement = cluster.leader(&[original]);
    let archive = audit_receiver::Receiver::open(
        &archive_path,
        receiver.clone(),
        cluster.identities[0].verifier().clone(),
        limits,
    )
    .unwrap();
    let server = audit_transport::Server::bind(transport, archive)
        .await
        .unwrap();
    wait(&cluster.stores[replacement], 2).await;
    let outbox = cluster.stores[replacement]
        .audit_outbox_statistics()
        .unwrap();
    assert_eq!(
        (
            outbox.pruned_through,
            outbox.retained_events,
            outbox.pending_events
        ),
        (1, 1, 0)
    );
    stop.send(true).unwrap();
    let mut committed = 0;
    let mut waits = 0;
    for task in tasks {
        let stats = task.await.unwrap().unwrap();
        committed += stats.committed_receipts;
        waits += stats.leadership_waits;
    }
    assert_eq!(committed, 2);
    assert!(waits > 0);
    for store in &cluster.stores {
        assert!(!store.is_available());
    }
    server.shutdown().await.unwrap();
    let stats = audit_receiver::Receiver::open(
        &archive_path,
        receiver,
        cluster.identities[0].verifier().clone(),
        limits,
    )
    .unwrap()
    .statistics()
    .unwrap();
    assert_eq!(stats.records, 2);
    let db = ConnectionForTest::open(&archive_path).unwrap();
    let encoded: String = db
        .query_row(
            "SELECT first_request FROM received WHERE sequence=2",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let forwarded = crate::audit_delivery::DeliveryRequest::parse(encoded.as_bytes()).unwrap();
    assert_eq!(
        forwarded.envelope.header.node_id,
        cluster.configs[original].node_id
    );
    assert_eq!(
        forwarded.proof.node_id,
        cluster.configs[replacement].node_id
    );
}

#[test]
fn sealing_the_leader_hands_over_to_a_current_unsealed_standby() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    cluster.stores[leader]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([41; 32])), true)
        .unwrap();
    cluster.stores[leader].activate().unwrap();
    let standby = (leader + 1) % 3;
    cluster.sync(standby);
    cluster.stores[standby]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([41; 32])), false)
        .unwrap();
    cluster.stores[standby].activate().unwrap();
    cluster.stores[leader].begin_seal();
    cluster.stores[leader].finish_seal();
    let start = Instant::now();
    loop {
        let status = cluster.nodes[standby].status();
        if status.is_leader && status.key_ready && cluster.nodes[standby].barrier(true).is_ok() {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "sealed leader failed to transfer leadership"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!cluster.stores[leader].is_available());
    cluster.insert(standby, "after-local-seal").unwrap();
}

#[test]
fn a_live_isolated_leader_cannot_write_while_the_majority_elects_and_commits() {
    let cluster = TestCluster::new();
    let old = cluster.leader(&[]);
    cluster.stores[old]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([51; 32])), true)
        .unwrap();
    cluster.stores[old].activate().unwrap();
    for i in 0..3 {
        cluster.sync(i);
        if i != old {
            cluster.stores[i]
                .prepare_unseal(Box::new(zeroize::Zeroizing::new([51; 32])), false)
                .unwrap();
            cluster.stores[i].activate().unwrap();
        }
    }
    cluster.insert(old, "before-partition").unwrap();
    let receiver = crate::integrity::Identity::test_cluster_with_recipient(
        "partition-cursor-receiver",
        &[99],
        cluster.identities[old].audit_recipient().clone(),
    )
    .remove(0);
    let receiver_database = "44".repeat(16);
    cluster.stores[old]
        .provision_audit_delivery(receiver.verifier(), &receiver_database)
        .unwrap();
    let (_, before_partition) = cluster.stores[old]
        .pending_audit_delivery(receiver.verifier(), &receiver_database)
        .unwrap()
        .unwrap();
    assert!(cluster.stores[old].probe_consensus());
    assert!(cluster.stores[old].probe_ready());
    for i in 0..3 {
        if i != old {
            assert!(!cluster.stores[i].probe_consensus());
        }
    }
    let old_id = cluster.configs[old].node_id;
    cluster.nodes[old].partition(
        cluster
            .configs
            .iter()
            .filter(|c| c.node_id != old_id)
            .map(|c| c.node_id)
            .collect(),
    );
    for i in 0..3 {
        if i != old {
            cluster.nodes[i].partition(vec![old_id]);
        }
    }
    assert!(
        cluster.insert(old, "isolated-write").is_err(),
        "minority leader acknowledged a write"
    );
    let next = cluster.leader(&[old]);
    cluster.insert(next, "majority-write").unwrap();
    assert!(cluster.stores[old]
        .pending_audit_delivery(receiver.verifier(), &receiver_database)
        .is_err());
    let (cursor, forwarded) = cluster.stores[next]
        .pending_audit_delivery(receiver.verifier(), &receiver_database)
        .unwrap()
        .unwrap();
    assert_eq!(
        before_partition.reference().unwrap(),
        forwarded.reference().unwrap()
    );
    assert_eq!(forwarded.proof.node_id, cluster.configs[next].node_id);
    let receipt = crate::audit_delivery::Acknowledgement::committed(
        &receiver,
        &forwarded,
        &receiver_database,
        1,
        1,
    )
    .unwrap();
    cluster.stores[next]
        .acknowledge_audit_delivery(receiver.verifier(), &cursor, &forwarded, &receipt)
        .unwrap();
    assert!(cluster.stores[next].probe_consensus());
    assert!(!cluster.stores[old].probe_consensus());
    assert!(
        cluster.nodes[old].barrier(true).is_err(),
        "isolated node passed customer admission fence"
    );
    for node in &cluster.nodes {
        node.partition(Vec::new());
    }
    cluster.sync(old);
    assert!(cluster.stores[old].load("test", "majority-write").is_ok());
    assert!(cluster.stores[old].load("test", "isolated-write").is_err());
}

#[test]
fn an_unsealed_survivor_recovers_quorum_with_a_cold_sealed_voter_after_an_uncertain_audit() {
    let mut cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    cluster.stores[leader]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([53; 32])), true)
        .unwrap();
    cluster.stores[leader].activate().unwrap();
    for i in 0..3 {
        cluster.sync(i);
        if i != leader {
            cluster.stores[i]
                .prepare_unseal(Box::new(zeroize::Zeroizing::new([53; 32])), false)
                .unwrap();
            cluster.stores[i].activate().unwrap();
        }
    }
    cluster.insert(leader, "before-quorum-loss").unwrap();
    let other = (0..3).filter(|i| *i != leader).collect::<Vec<_>>();
    for i in &other {
        cluster.stop(*i);
    }
    assert!(cluster.stores[leader]
        .audit(&serde_json::json!({"operation":"test_audit","state":"uncertain"}))
        .is_err());
    cluster.stores[other[0]].begin_seal();
    cluster.stores[other[0]].finish_seal();
    cluster.restart(other[0]);
    let next = cluster.leader(&[other[1]]);
    assert_eq!(
        next, leader,
        "sealed voter did not hand leadership to the key-ready survivor"
    );
    cluster.sync(leader);
    cluster.insert(leader, "after-quorum-return").unwrap();
}

#[test]
fn persisted_entry_tampering_is_rejected_before_replay() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    cluster.stores[leader]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([61; 32])), true)
        .unwrap();
    cluster.stores[leader].activate().unwrap();
    cluster.insert(leader, "before-log-tamper").unwrap();
    let victim = (leader + 1) % 3;
    cluster.sync(victim);
    cluster.stop(victim);
    let config = cluster.configs[victim].clone();
    let state = rusqlite::Connection::open(config.directory.join("state.sqlite")).unwrap();
    let before: Vec<u8> = state
        .query_row("SELECT encrypted FROM keys", [], |r| r.get(0))
        .unwrap();
    let log = rusqlite::Connection::open(config.directory.join("raft.sqlite")).unwrap();
    let (idx, mut encoded): (i64, Vec<u8>) = log
        .query_row(
            "SELECT idx,data FROM entries ORDER BY idx DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    *encoded.last_mut().unwrap() ^= 1;
    log.execute(
        "UPDATE entries SET data=?1 WHERE idx=?2",
        rusqlite::params![encoded, idx],
    )
    .unwrap();
    let error = Node::start(
        config.clone(),
        config.directory.join("state.sqlite"),
        "test-policy",
        false,
        cluster.identities[victim].clone(),
        cluster.stores[victim].denial_collector(),
    )
    .err()
    .unwrap();
    assert_eq!(error, "machine signature content mismatch");
    let after: Vec<u8> = state
        .query_row("SELECT encrypted FROM keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(before, after);
}

#[test]
fn proposal_signatures_bind_identity_and_sql_and_reject_unsigned_mutations() {
    let identities = crate::integrity::Identity::test_cluster("proposal-test", &[1, 2, 3]);
    let db = rusqlite::Connection::open_in_memory().unwrap();
    crate::schema::initialize(&db).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let before = crate::state::genesis(&db, &identities[0]).unwrap();
    db.execute("INSERT INTO audit(event) VALUES('{}')", [])
        .unwrap();
    let transition = crate::state::advance(&db, &identities[0], &before).unwrap();
    let command = || Command::Sql {
        version: 7,
        transition: Box::new(transition.clone()),
        statements: vec!["INSERT INTO audit(event) VALUES('{}')".into()],
    };
    let mut proposal = Proposal::signed([1; 16], command(), &identities[0]).unwrap();
    proposal.verify(&identities[1], true).unwrap();
    proposal.id[0] ^= 1;
    assert!(proposal.verify(&identities[1], true).is_err());
    let mut proposal = Proposal::signed([1; 16], command(), &identities[0]).unwrap();
    if let Command::Sql { statements, .. } = &mut proposal.command {
        statements.push("DELETE FROM identity_denials".into());
    }
    assert!(proposal.verify(&identities[1], true).is_err());
    let unsigned = Proposal {
        id: [1; 16],
        command: command(),
        proof: None,
    };
    assert!(unsigned.verify(&identities[1], true).is_err());
    let barrier = Proposal::signed([1; 16], Command::Barrier, &identities[0]).unwrap();
    barrier.verify(&identities[1], true).unwrap();
}
#[test]
fn effective_planning_refuses_invalid_local_proposals_without_faulting_consensus() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let node = &cluster.nodes[leader];
    let mut proposal =
        Proposal::signed([17; 16], Command::Barrier, &cluster.identities[leader]).unwrap();
    proposal.proof = Some(
        cluster.identities[leader]
            .sign(
                crate::integrity::Purpose::ReplicatedMutation,
                1,
                b"not-the-proposal",
            )
            .unwrap(),
    );
    let (reply, done) = mpsc::sync_channel(1);
    node.events
        .try_send(Event::Write {
            proposal: Box::new(proposal),
            leader_only: true,
            reply,
        })
        .unwrap();
    assert_eq!(
        done.recv_timeout(Duration::from_secs(5)).unwrap(),
        Err("Raft proposal authorization changed")
    );
    assert!(!node.status().faulted);
    node.barrier(true).unwrap();
}

#[test]
fn peer_audit_dispatched_work_refuses_changed_authority_before_persistence() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let follower = (leader + 1) % 3;
    for i in 0..3 {
        cluster.sync(i);
    }
    let count = || {
        let db = ConnectionForTest::open(cluster.configs[leader].directory.join("state.sqlite"))
            .unwrap();
        db.query_row::<i64, _, _>("SELECT count(*) FROM audit", [], |row| row.get(0))
            .unwrap()
    };
    let before = count();
    let (started, paused) = mpsc::sync_channel(1);
    let (release, resume) = mpsc::sync_channel(1);
    cluster.nodes[leader]
        .audit
        .pause_planning_for_test(started, resume);
    let source = cluster.stores[follower].clone();
    let worker = std::thread::spawn(move || {
        source.audit(&serde_json::json!({"operation":"stale-authority"}))
    });
    paused.recv_timeout(Duration::from_secs(5)).unwrap();
    let (reply, done) = mpsc::sync_channel(1);
    cluster.nodes[leader]
        .events
        .try_send(Event::RefreshPeerAuthority(reply))
        .unwrap();
    done.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
    release.send(()).unwrap();
    assert!(worker.join().unwrap().is_err());
    // This acquires the same database mutex after the old blocking worker.
    cluster.stores[leader]
        .audit(&serde_json::json!({"operation":"fresh-authority"}))
        .unwrap();
    assert_eq!(count(), before + 1);
    cluster.stores[follower]
        .audit(&serde_json::json!({"operation":"fresh-forwarded-authority"}))
        .unwrap();
    assert_eq!(count(), before + 2);
    for node in &cluster.nodes {
        assert!(!node.status().faulted);
    }
}

#[test]
fn follower_audits_are_serialized_with_leader_audits() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let follower = (leader + 1) % 3;
    for i in 0..3 {
        cluster.sync(i);
    }
    let background = cluster.stores[leader].clone();
    let worker = std::thread::spawn(move || {
        for n in 0..20 {
            background
                .audit(&serde_json::json!({"operation":"concurrent_leader","duration_us":n}))
                .unwrap();
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    for n in 0..12 {
        cluster.stores[follower]
            .audit(&serde_json::json!({"operation":"concurrent_follower","duration_us":n,"caller":"RPC_PRIVATE_ACTOR_MARKER","token":"RPC_FORBIDDEN_TOKEN_MARKER"}))
            .unwrap();
    }
    worker.join().unwrap();
    for i in 0..3 {
        cluster.sync(i);
        let db =
            ConnectionForTest::open(cluster.configs[i].directory.join("state.sqlite")).unwrap();
        assert_eq!(
            db.query_row::<i64, _, _>("SELECT count(*) FROM audit", [], |r| r.get(0))
                .unwrap(),
            32
        );
        let mut query = db.prepare("SELECT event FROM audit").unwrap();
        let events = query.query_map([], |r| r.get::<_, String>(0)).unwrap();
        for encoded in events {
            let encoded = encoded.unwrap();
            let envelope = crate::audit::Envelope::parse(encoded.as_bytes()).unwrap();
            envelope.verify(cluster.identities[i].verifier()).unwrap();
            assert_eq!(envelope.header.node_id, cluster.configs[leader].node_id);
        }
        for name in [
            "state.sqlite",
            "state.sqlite-wal",
            "raft.sqlite",
            "raft.sqlite-wal",
        ] {
            let path = cluster.configs[i].directory.join(name);
            if let Ok(bytes) = std::fs::read(path) {
                for marker in [
                    b"RPC_PRIVATE_ACTOR_MARKER".as_slice(),
                    b"RPC_FORBIDDEN_TOKEN_MARKER".as_slice(),
                ] {
                    assert!(!bytes.windows(marker.len()).any(|window| window == marker));
                }
            }
        }
        assert!(!cluster.nodes[i].status().faulted);
    }
}

#[test]
fn stale_signed_state_transitions_conflict_without_faulting_consensus() {
    let mut cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let source =
        ConnectionForTest::open(cluster.configs[leader].directory.join("state.sqlite")).unwrap();
    let source_tx = source.unchecked_transaction().unwrap();
    let before = crate::state::verify(&source_tx, cluster.identities[leader].verifier()).unwrap();
    let version: i64 = source_tx
        .query_row("SELECT version FROM cluster_state", [], |r| r.get(0))
        .unwrap();
    let mut stage = rusqlite::Connection::open_in_memory().unwrap();
    rusqlite::backup::Backup::new(&source_tx, &mut stage)
        .unwrap()
        .run_to_completion(128, Duration::from_millis(1), None)
        .unwrap();
    drop(source_tx);
    let statement = "INSERT INTO audit(event) VALUES('{\"test\":\"stale\"}')";
    stage.execute_batch("BEGIN IMMEDIATE").unwrap();
    stage.execute_batch(statement).unwrap();
    stage
        .execute("UPDATE cluster_state SET version=version+1", [])
        .unwrap();
    let transition = crate::state::advance(&stage, &cluster.identities[leader], &before).unwrap();
    stage.execute_batch("COMMIT").unwrap();
    cluster.stores[leader]
        .audit(&serde_json::json!({"operation":"intervening"}))
        .unwrap();
    for expected in [version, version + 1] {
        let result = cluster.nodes[leader].write(
            Command::Sql {
                version: expected,
                statements: vec![statement.into()],
                transition: Box::new(transition.clone()),
            },
            true,
        );
        assert_eq!(
            result.unwrap_err(),
            "replicated state changed; retry operation"
        );
        assert!(!cluster.nodes[leader].status().faulted);
    }
    cluster.stores[leader]
        .audit(&serde_json::json!({"operation":"healthy_after_conflict"}))
        .unwrap();
    for i in 0..3 {
        cluster.sync(i);
        assert!(!cluster.nodes[i].status().faulted);
    }
    drop(source);
    let scope = crate::integrity::inspection::tests::scope(
        cluster._dir.path(),
        &cluster.identities[0],
        "conflict-bundle.json",
    );
    let plan = crate::integrity::inspection::Plan {
        version: 2,
        scopes: vec![scope],
        artifacts: cluster
            .configs
            .iter()
            .map(|config| crate::integrity::inspection::Artifact::Service {
                database: config.directory.join("state.sqlite"),
                scope: config.cluster_id.clone(),
                node_id: config.node_id,
                raft: Some(Box::new(crate::integrity::inspection::RaftFiles {
                    config: config.clone(),
                    expected_manifest_sha384: config
                        .manifest_with_trust(
                            "test-policy",
                            cluster.identities[0].verifier(),
                            cluster.identities[0].audit_recipient().id(),
                        )
                        .unwrap(),
                    identity_policy: String::new(),
                })),
            })
            .collect(),
    };
    for i in 0..3 {
        cluster.stop(i);
    }
    cluster.stores.clear();
    let report = plan
        .inspect()
        .expect("committed conflicts must remain no-ops during public chain inspection");
    assert_eq!(report.raft_observations.len(), 3);
}

#[test]
fn a_signed_cluster_store_cannot_write_through_an_unattached_standalone_connection() {
    let cluster = TestCluster::new();
    let source =
        ConnectionForTest::open(cluster.configs[0].directory.join("state.sqlite")).unwrap();
    let original: String = source
        .query_row("SELECT head FROM logical_state", [], |r| r.get(0))
        .unwrap();
    let direct = database::Database::new(source, cluster.identities[0].clone());
    assert!(direct
        .execute("INSERT INTO audit(event) VALUES('{}')", [])
        .is_err());
    let after: String = direct
        .query_row("SELECT head FROM logical_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(after, original);
}

#[test]
fn peer_audit_declines_full_outbox_without_claiming_confirmation() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let follower = (leader + 1) % 3;
    let limits = crate::audit_outbox::Limits {
        max_pending_events: 1,
        ..Default::default()
    };
    cluster.stores[leader]
        .configure_audit_outbox(limits)
        .unwrap();
    cluster.stores[follower]
        .audit(&serde_json::json!({"operation":"admitted_peer_event"}))
        .unwrap();
    assert!(cluster.stores[follower]
        .audit(&serde_json::json!({"operation":"rejected_peer_event"}))
        .is_err());
    for i in 0..3 {
        cluster.sync(i);
        assert_eq!(
            cluster.stores[i]
                .audit_outbox_statistics()
                .unwrap()
                .allocated_sequence,
            1
        );
        assert!(!cluster.nodes[i].status().faulted);
    }
}

#[test]
fn lost_peer_audit_confirmation_is_not_replayed_or_reported_as_success() {
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let follower = (leader + 1) % 3;
    cluster.nodes[leader].audit.lose_next_confirmation();
    let result =
        cluster.stores[follower].audit(&serde_json::json!({"operation":"confirmation_loss"}));
    assert_eq!(result, Err("peer audit outcome unknown"));
    for i in 0..3 {
        cluster.sync(i);
        assert_eq!(
            cluster.stores[i]
                .audit_outbox_statistics()
                .unwrap()
                .allocated_sequence,
            1
        );
        assert!(!cluster.nodes[i].status().faulted);
    }
    cluster.stores[follower]
        .audit(&serde_json::json!({"operation":"explicit_operator_retry"}))
        .unwrap();
    assert_eq!(
        cluster.stores[leader]
            .audit_outbox_statistics()
            .unwrap()
            .allocated_sequence,
        2
    );
}

#[test]
fn peer_rejections_are_counted_without_peer_controlled_labels_or_consensus_faults() {
    use crate::denial_audit::{Kind, Plane};
    use std::io::Write;
    let cluster = TestCluster::new();
    let target = cluster.leader(&[]);
    let source = (target + 1) % 3;
    let collector = cluster.stores[target].denial_collector();
    let count = |kind| {
        collector
            .pending()
            .iter()
            .find(|c| c.plane == Plane::Peer && c.kind == kind)
            .map_or(0, |c| c.count)
    };
    let tls_before = count(Kind::PeerTls);
    let mut stream = std::net::TcpStream::connect(cluster.configs[target].listen).unwrap();
    stream.write_all(b"REJECTED_PEER_PRIVATE_MARKER").unwrap();
    drop(stream);
    let deadline = Instant::now() + Duration::from_secs(5);
    while count(Kind::PeerTls) <= tls_before {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let before = count(Kind::PeerIdentity);
    transport::invalid_peer_probe(
        &cluster.configs[source],
        cluster.configs[target].node_id,
        "WRONG_PEER_MANIFEST_MARKER",
        transport::RejectionProbe::Hello,
    );
    assert!(count(Kind::PeerIdentity) > before);
    let identity = &cluster.identities[source];
    let manifest = cluster.configs[source]
        .manifest(&format!(
            "test-policy\nintegrity:{}\naudit-recipient:{}",
            identity.trust_digest(),
            identity.audit_recipient().id()
        ))
        .unwrap();
    let before = count(Kind::PeerProtocol);
    transport::invalid_peer_probe(
        &cluster.configs[source],
        cluster.configs[target].node_id,
        &manifest,
        transport::RejectionProbe::Frame,
    );
    assert!(count(Kind::PeerProtocol) > before);
    let before = count(Kind::PeerIdentity);
    transport::invalid_peer_probe(
        &cluster.configs[source],
        cluster.configs[target].node_id,
        &manifest,
        transport::RejectionProbe::Proposal,
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while count(Kind::PeerIdentity) <= before {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(cluster.nodes[target].barrier(true).is_ok());
    assert!(!cluster.nodes[target].status().faulted);
    let encoded = serde_json::to_string(&collector.pending()).unwrap();
    assert!(!encoded.contains("REJECTED_PEER_PRIVATE_MARKER"));
    assert!(!encoded.contains("WRONG_PEER_MANIFEST_MARKER"));
}

#[test]
fn stale_storage_keyrings_emit_one_local_observation_and_remain_sealed() {
    use crate::denial_audit::{Kind, Plane};
    let cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let follower = (leader + 1) % 3;
    cluster.stores[leader]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), true)
        .unwrap();
    cluster.stores[leader].activate().unwrap();
    cluster.sync(follower);
    cluster.stores[follower]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), false)
        .unwrap();
    cluster.stores[follower].activate().unwrap();
    cluster.stores[leader]
        .maintain_keys(
            crate::key_lifecycle::Operation::RotateStorage,
            &[7; 32],
            None,
            &"a".repeat(32),
            "operator",
        )
        .unwrap();
    cluster.sync(follower);
    cluster.stores[follower].sync_cluster_state().unwrap();
    assert_eq!(cluster.stores[follower].state(), "sealed");
    let counts = cluster.stores[follower].denial_collector().pending();
    let incident = counts
        .iter()
        .find(|c| c.plane == Plane::System && c.kind == Kind::StaleKeyringSeal)
        .unwrap();
    assert_eq!(incident.count, 1);
    assert!(!cluster.nodes[follower].status().key_ready);
}

#[test]
fn peer_handshake_flood_and_idle_timeout_stay_bounded_and_allow_quorum_progress() {
    use crate::denial_audit::{Kind, Plane};
    let cluster = TestCluster::new();
    let target = cluster.leader(&[]);
    let collector = cluster.stores[target].denial_collector();
    let count = |kind| {
        collector
            .pending()
            .iter()
            .find(|c| c.plane == Plane::Peer && c.kind == kind)
            .map_or(0, |c| c.count)
    };
    let overload = count(Kind::PeerOverload);
    let timeout = count(Kind::PeerTimeout);
    let connections: Vec<_> = (0..40)
        .map(|_| std::net::TcpStream::connect(cluster.configs[target].listen).unwrap())
        .collect();
    let deadline = Instant::now() + Duration::from_secs(6);
    while count(Kind::PeerOverload) <= overload || count(Kind::PeerTimeout) <= timeout {
        assert!(
            Instant::now() < deadline,
            "admission or timeout observation missing"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(connections);
    assert!(
        collector
            .pending()
            .iter()
            .filter(|c| c.plane == Plane::Peer)
            .count()
            <= 6
    );
    let active = cluster.leader(&[]);
    assert!(cluster.nodes[active].barrier(true).is_ok());
    assert!(cluster.nodes.iter().all(|node| !node.status().faulted));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_consensus_worker_fault_seals_without_another_applied_notification() {
    use crate::denial_audit::{Kind, Plane};
    let mut cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let store = Arc::try_unwrap(cluster.stores.remove(leader)).ok().unwrap();
    let app = Arc::new(crate::api::App {
        identities: Default::default(),
        registry: cluster.registry.clone(),
        store,
        principals: Vec::new(),
        capacity: Arc::new(tokio::sync::Semaphore::new(4)),
        http_capacity: Arc::new(tokio::sync::Semaphore::new(8)),
        operation_lock: Default::default(),
    });
    app.store
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), true)
        .unwrap();
    app.store.activate().unwrap();
    start_monitor(&app);
    cluster.nodes[leader].shutdown();
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let counts = app.store.denial_collector().pending();
        if counts
            .iter()
            .any(|c| c.plane == Plane::System && c.kind == Kind::FaultSeal && c.count == 1)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "terminal worker did not clear and audit resident keys"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(app.store.state(), "faulted");
    assert!(!app.store.test_has_resident_keys());
    assert!(!app.store.is_available());
    assert!(app.store.activate().is_err());
}

#[test]
fn outbound_peer_outage_observations_coalesce_until_transport_recovers() {
    use crate::denial_audit::{Kind, Plane};
    let mut cluster = TestCluster::new();
    let leader = cluster.leader(&[]);
    let victim = (leader + 1) % 3;
    for i in 0..3 {
        cluster.sync(i);
    }
    let collector = cluster.stores[leader].denial_collector();
    let count = || {
        collector
            .pending()
            .iter()
            .find(|c| c.plane == Plane::Peer && c.kind == Kind::PeerTransport)
            .map_or(0, |c| c.count)
    };
    for round in 0..2 {
        let before = count();
        cluster.stop(victim);
        let deadline = Instant::now() + Duration::from_secs(6);
        while count() == before {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        // Heartbeat retry attempts continue, but one inbound disconnect plus
        // one outbound outage must not produce an endless stream of records.
        std::thread::sleep(Duration::from_millis(1500));
        assert!(
            count() - before <= 2,
            "one unavailable peer generated repeated outage observations"
        );
        if round == 0 {
            cluster.restart(victim);
            cluster.sync(victim);
        }
    }
    assert!(cluster.nodes[leader].barrier(true).is_ok());
}

#[test]
fn stale_key_reconciliation_preserves_terminal_and_draining_admission_states() {
    for expected in ["faulted", "shutdown", "sealing"] {
        let cluster = TestCluster::new();
        let leader = cluster.leader(&[]);
        let follower = (leader + 1) % 3;
        cluster.stores[leader]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), true)
            .unwrap();
        cluster.stores[leader].activate().unwrap();
        cluster.sync(follower);
        cluster.stores[follower]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), false)
            .unwrap();
        cluster.stores[follower].activate().unwrap();
        cluster.stores[leader]
            .maintain_keys(
                crate::key_lifecycle::Operation::RotateStorage,
                &[7; 32],
                None,
                &"a".repeat(32),
                "operator",
            )
            .unwrap();
        match expected {
            "faulted" => cluster.stores[follower].begin_fault(),
            "shutdown" => cluster.stores[follower].begin_shutdown(),
            "sealing" => cluster.stores[follower].begin_seal(),
            _ => unreachable!(),
        }
        cluster.sync(follower);
        assert_eq!(cluster.stores[follower].state(), expected);
        assert_eq!(
            cluster.stores[follower].activate(),
            Err("key state unavailable")
        );
        assert_eq!(
            cluster.stores[follower]
                .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), false),
            Err("state does not permit unseal")
        );
        cluster.stores[follower].finish_seal();
        assert_eq!(
            cluster.stores[follower].state(),
            if expected == "sealing" {
                "sealed"
            } else {
                expected
            }
        );
    }
}

#[test]
fn profile_definition_markers_are_absent_from_replicated_sql_logs_and_real_snapshots() {
    let mut registry: Registry = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
            .unwrap()["registry"]
            .clone(),
    )
    .unwrap();
    registry.profiles[0].description = Some("CLUSTER_PRIVATE_PROFILE_DESCRIPTION_MARKER".into());
    registry.profiles[0].context = "CLUSTER_PRIVATE_PROFILE_CONTEXT_MARKER".into();
    let cluster = TestCluster::with_registry(registry);
    let leader = cluster.leader(&[]);
    cluster.stores[leader]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), true)
        .unwrap();
    cluster.stores[leader].activate().unwrap();
    cluster.insert(leader, "profile-marker-key").unwrap();
    let profile = cluster.registry.profiles[0].clone();
    let (public, secret) = crate::crypto::generate(&profile.algorithm).unwrap();
    cluster.stores[leader]
        .insert(
            KeyMetadata {
                tenant: "CLUSTER_PRIVATE_TENANT_ROUTING_MARKER".into(),
                id: "CLUSTER_PRIVATE_KEY_ROUTING_MARKER".into(),
                profile,
                public_key: public,
                created_at: 1,
                replaces: None,
            },
            &secret,
        )
        .unwrap();
    for i in 0..3 {
        cluster.sync(i);
        cluster.nodes[i].force_snapshot_for_test();
        let log =
            ConnectionForTest::open(cluster.configs[i].directory.join("raft.sqlite")).unwrap();
        let snapshot_bytes: Vec<u8> = log
            .query_row("SELECT value FROM meta WHERE key='snapshot'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(!snapshot_bytes.is_empty());
        for name in [
            "state.sqlite",
            "state.sqlite-journal",
            "state.sqlite-wal",
            "state.sqlite.lock",
            "raft.sqlite",
            "raft.sqlite-wal",
        ] {
            if let Ok(bytes) = std::fs::read(cluster.configs[i].directory.join(name)) {
                for marker in [
                    b"CLUSTER_PRIVATE_PROFILE_DESCRIPTION_MARKER".as_slice(),
                    b"CLUSTER_PRIVATE_PROFILE_CONTEXT_MARKER".as_slice(),
                    b"CLUSTER_PRIVATE_TENANT_ROUTING_MARKER".as_slice(),
                    b"CLUSTER_PRIVATE_KEY_ROUTING_MARKER".as_slice(),
                ] {
                    assert!(
                        !bytes.windows(marker.len()).any(|w| w == marker),
                        "profile metadata found in {name}"
                    );
                }
            }
        }
        let state =
            ConnectionForTest::open(cluster.configs[i].directory.join("state.sqlite")).unwrap();
        let count: i64 = state
            .query_row(
                "SELECT count(*) FROM profiles WHERE length(definition_sha384)=96",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, cluster.registry.profiles.len() as i64);
    }
}

#[test]
fn stopped_cluster_rollover_inspection_verifies_real_logs_and_snapshots_without_writes() {
    for (rooted, size) in [(false, 3), (true, 3), (true, 5)] {
        stopped_inspection_case(rooted, size);
    }
}
fn stopped_inspection_case(rooted: bool, size: usize) {
    use crate::integrity::inspection::{Artifact, Plan, RaftFiles};
    let mut cluster = if rooted {
        TestCluster::with_root(size, Default::default())
    } else {
        TestCluster::with_size_and_cipher(size, Default::default())
    };
    let leader = cluster.leader(&[]);
    cluster.stores[leader]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), true)
        .unwrap();
    cluster.stores[leader].activate().unwrap();
    cluster.stores[leader]
        .publish_identity_policy(&"a".repeat(96), "test")
        .unwrap();
    cluster.insert(leader, "inspection-key").unwrap();
    for i in 0..size {
        cluster.sync(i);
        cluster.nodes[i].force_snapshot_for_test();
    }
    let scope = crate::integrity::inspection::tests::scope(
        cluster._dir.path(),
        &cluster.identities[0],
        "inspection-source.json",
    );
    let plan = Plan {
        version: 2,
        scopes: vec![scope],
        artifacts: (0..size)
            .map(|i| Artifact::Service {
                database: cluster.configs[i].directory.join("state.sqlite"),
                scope: "test-raft".into(),
                node_id: i as u64 + 1,
                raft: Some(Box::new(RaftFiles {
                    config: cluster.configs[i].clone(),
                    expected_manifest_sha384: cluster.configs[i]
                        .manifest_with_trust(
                            "test-policy",
                            cluster.identities[i].verifier(),
                            cluster.identities[i].audit_recipient().id(),
                        )
                        .unwrap(),
                    identity_policy: "a".repeat(96),
                })),
            })
            .collect(),
    };
    assert!(plan.inspect().is_err());
    for i in 0..size {
        cluster.stop(i);
    }
    cluster.stores.clear();
    let before: Vec<_> = cluster
        .configs
        .iter()
        .flat_map(|c| {
            [
                c.directory.join("state.sqlite"),
                c.directory.join("raft.sqlite"),
            ]
        })
        .map(|p| {
            let bytes = std::fs::read(&p).unwrap();
            (p, crate::identity::fingerprint(&bytes))
        })
        .collect();
    if rooted {
        let document = cluster.configs[0]
            .authority
            .as_ref()
            .unwrap()
            .document_file
            .clone();
        std::fs::rename(&document, document.with_extension("saved")).unwrap();
    }
    let report = plan.inspect().unwrap();
    if rooted {
        let mut missing = plan.clone();
        if let Artifact::Service {
            raft: Some(files), ..
        } = &mut missing.artifacts[0]
        {
            files.config.authority = None;
        }
        assert!(missing.inspect().is_err());
        let mut wrong = plan.clone();
        if let Artifact::Service {
            raft: Some(files), ..
        } = &mut wrong.artifacts[0]
        {
            files.config.authority.as_mut().unwrap().root_sha384 = "0".repeat(96);
        }
        assert!(wrong.inspect().is_err());
    }
    assert_eq!(report.artifacts, size);
    let mut wrong_identity = plan.clone();
    if let Artifact::Service {
        raft: Some(raft), ..
    } = &mut wrong_identity.artifacts[0]
    {
        raft.identity_policy = "b".repeat(96);
    }
    assert!(wrong_identity.inspect().is_err());
    let mut wrong_manifest = plan.clone();
    if let Artifact::Service {
        raft: Some(raft), ..
    } = &mut wrong_manifest.artifacts[0]
    {
        raft.expected_manifest_sha384 = "0".repeat(96);
    }
    assert!(wrong_manifest.inspect().is_err());
    for purpose in [
        crate::integrity::Purpose::Snapshot,
        crate::integrity::Purpose::StateManifest,
        crate::integrity::Purpose::AuditEvent,
    ] {
        assert!(report.boundaries.iter().any(|b| b.purpose == purpose));
    }
    for (path, digest) in before {
        assert_eq!(
            crate::identity::fingerprint(&std::fs::read(path).unwrap()),
            digest
        );
    }
}

#[test]
fn configured_inventory_derives_real_cluster_manifests_and_requires_every_active_voter() {
    for snapshots in [false, true] {
        configured_checkpoint(snapshots);
    }
}
fn configured_checkpoint(snapshots: bool) {
    configured_checkpoint_variant(snapshots, false, false, false)
}
#[test]
fn abort_original_epoch_inventory_accepts_real_old_majority_advancement() {
    for snapshots in [false, true] {
        configured_checkpoint_variant(snapshots, true, false, false);
    }
}
#[test]
fn terminal_retirement_requires_all_real_voters_and_preserves_snapshots() {
    for snapshots in [false, true] {
        configured_checkpoint_variant(snapshots, false, true, false);
    }
}
#[test]
fn activated_successors_preserve_customer_keys_across_delayed_voter_failover_and_restart() {
    for snapshots in [false, true] {
        configured_checkpoint_variant(snapshots, false, true, true);
    }
}
#[test]
fn local_transport_credential_preflight_reuses_runtime_tls_without_binding() {
    let cluster = TestCluster::new();
    let config = cluster.configs[0].clone();
    // A real voter already owns this listener and its runtime ownership lock.
    verify_local_transport_credentials(&config).unwrap();
    let mut mismatch = config.clone();
    mismatch.private_key_file = cluster.configs[1].private_key_file.clone();
    assert!(verify_local_transport_credentials(&mismatch).is_err());
    mismatch = config;
    mismatch.certificate_file = cluster.configs[1].certificate_file.clone();
    assert!(verify_local_transport_credentials(&mismatch).is_err());
    assert_eq!(cluster.nodes[0].status().node_id, 1);
}
fn configured_checkpoint_variant(
    snapshots: bool,
    abort_advance: bool,
    retire_sources: bool,
    activate_successors: bool,
) {
    use crate::integrity::inspection::installation::{ConfigurationPin, Installation};
    use prost::Message as _;
    let registry: Registry = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../../config/example.json"))
            .unwrap()["registry"]
            .clone(),
    )
    .unwrap();
    let clients = vec![crate::configuration::client_policy(
        "service",
        "tenant",
        &[0; 48],
        &["create".into(), "public-key".into()].into(),
        &["document-signing".into()].into(),
        100,
    )];
    let policy = crate::configuration::cluster_policy(
        &registry,
        Default::default(),
        &Default::default(),
        None,
        None,
        clients,
    );
    let mut cluster = TestCluster::with_startup_policy(registry, &policy);
    let root = cluster._dir.path().to_owned();
    let write = |path: &Path, value: &serde_json::Value| {
        std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    };
    let keys = root.join("jwks.json");
    std::fs::write(
        &keys,
        include_bytes!("../../tests/fixtures/identity-public-test-key.jwks.json"),
    )
    .unwrap();
    let identity_path = root.join("identity.json");
    let mut identity = serde_json::json!({"allow_classical_algorithms":true,"providers":[{"id":"people","kind":"human","issuer":"https://issuer.test","audience":"operators","jwks_file":keys,"allowed_algorithms":["RS256"]},{"id":"machines","kind":"workload","issuer":"https://issuer.test","audience":"workloads","jwks_file":keys,"allowed_algorithms":["RS256"]}],"operators":(1..=5).map(|i|serde_json::json!({"id":format!("operator-{i}"),"provider":"people","subject":format!("person-{i}"),"share_index":i,"roles":["unseal","status","identity-admin"]})).collect::<Vec<_>>(),"workloads":[{"id":"service","provider":"machines","subject":"app"}]});
    write(&identity_path, &identity);
    let digest = crate::identity::fingerprint(&std::fs::read(&identity_path).unwrap());
    let leader = cluster.leader(&[]);
    let preserved_customer = if activate_successors {
        cluster.stores[leader]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([91; 32])), true)
            .unwrap();
        cluster.stores[leader].activate().unwrap();
        for index in 0..3 {
            cluster.sync(index);
            if index != leader {
                cluster.stores[index]
                    .prepare_unseal(Box::new(zeroize::Zeroizing::new([91; 32])), false)
                    .unwrap();
                cluster.stores[index].activate().unwrap();
            }
        }
        let profile = cluster.registry.get("document-signing", 2).unwrap().clone();
        let (public_key, secret) = crate::crypto::generate(&profile.algorithm).unwrap();
        let id = "e".repeat(32);
        cluster.stores[leader]
            .insert(
                KeyMetadata {
                    id: id.clone(),
                    tenant: "tenant".into(),
                    profile,
                    public_key,
                    created_at: crate::identity::now(),
                    replaces: None,
                },
                &secret,
            )
            .unwrap();
        cluster.stores[leader].disable("tenant", &id).unwrap();
        for index in 0..3 {
            cluster.sync(index);
        }
        Some(cluster.stores[leader].load("tenant", &id).unwrap())
    } else {
        None
    };
    cluster.stores[leader]
        .publish_identity_policy(&digest, "test")
        .unwrap();
    for i in 0..3 {
        cluster.sync(i);
    }
    if snapshots {
        for node in &cluster.nodes {
            node.force_snapshot_for_test();
        }
        identity["providers"][0]["audience"] = serde_json::json!("updated-operators");
        write(&identity_path, &identity);
        let next = crate::identity::fingerprint(&std::fs::read(&identity_path).unwrap());
        cluster.stores[leader]
            .publish_identity_policy(&next, "test-policy-reload")
            .unwrap();
        for i in 0..3 {
            cluster.sync(i);
        }
    }
    let scope = crate::integrity::inspection::tests::scope(
        &root,
        &cluster.identities[0],
        "inventory-bundle.json",
    );
    let bundle =
        crate::integrity::rollover::Bundle::load(&scope.bundle_file, &scope.original_anchor_sha384)
            .unwrap();
    let trust_path = root.join("trust.json");
    write(&trust_path, &serde_json::to_value(&bundle.genesis).unwrap());
    let recipient = root.join("recipient.json");
    std::fs::write(
        &recipient,
        cluster.identities[0]
            .audit_recipient()
            .public_document()
            .unwrap(),
    )
    .unwrap();
    let mut services = Vec::new();
    for (index, config) in cluster.configs.iter().enumerate() {
        let path = config.directory.join("service.json");
        let value = serde_json::json!({"socket":config.directory.join("api/service.sock"),"operator_socket":config.directory.join("operator/control.sock"),"database":config.directory.join("state.sqlite"),"integrity":{"scope":"test-raft","node_id":index+1,"audit_recipient_file":recipient,"trusted_keys_file":trust_path,"secret_key_file":config.directory.join("absent-machine.json")},"identity_file":identity_path,"cluster":config,"max_inflight":32,"registry":cluster.registry,"clients":[{"id":"service","tenant":"tenant","operations":["create","public-key"],"profiles":["document-signing"],"requests_per_minute":100}]});
        write(&path, &value);
        services.push(ConfigurationPin {
            file: path.clone(),
            sha384: crate::identity::fingerprint(&std::fs::read(&path).unwrap()),
        });
    }
    let started = Instant::now();
    loop {
        let states = cluster.nodes.iter().map(|n| n.status()).collect::<Vec<_>>();
        if states.iter().all(|s| {
            s.applied_index > 0
                && s.applied_index == s.commit_index
                && s.applied_index == states[0].applied_index
        }) {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "voters failed to reach common stopped checkpoint"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    for i in 0..3 {
        cluster.stop(i);
    }
    cluster.stores.clear();
    for config in &cluster.configs {
        std::fs::remove_file(&config.private_key_file).unwrap();
    }
    let plan = Installation {
        version: 2,
        scopes: vec![scope],
        services,
        receivers: Vec::new(),
    };
    let report = plan.inspect().unwrap();
    assert_eq!(report.inspection.artifacts, 3);
    assert_eq!(report.inspection.raft_observations.len(), 3);
    assert_eq!(report.inspection.common_checkpoints.len(), 1);
    let checkpoint = &report.inspection.common_checkpoints[0];
    assert_eq!(checkpoint.voters, [1, 2, 3]);
    assert_eq!(checkpoint.logical_sequence, checkpoint.state_version + 2);
    assert!(checkpoint.applied_index > 0);
    let mut short = plan.clone();
    short.services.pop();
    assert!(short.inspect().is_err());
    let path = &plan.services[0].file;
    let original = std::fs::read(path).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
    value["clients"][0]["requests_per_minute"] = serde_json::json!(101);
    write(path, &value);
    let mut changed = plan.clone();
    changed.services[0].sha384 = crate::identity::fingerprint(&std::fs::read(path).unwrap());
    assert_eq!(
        changed.inspect().err(),
        Some("installation cluster startup policies differ")
    );
    std::fs::write(path, &original).unwrap();
    let mut altered_identity = identity.clone();
    altered_identity["providers"][0]["audience"] = serde_json::json!("different-operators");
    write(&identity_path, &altered_identity);
    assert!(plan.inspect().is_err());
    write(&identity_path, &identity);
    assert!(plan.inspect().is_ok());
    let state_path = cluster.configs[0].directory.join("state.sqlite");
    let original_state = std::fs::read(&state_path).unwrap();
    let log_path = cluster.configs[0].directory.join("raft.sqlite");
    let log = rusqlite::Connection::open(&log_path).unwrap();
    let snapshot_count: i64 = log
        .query_row("SELECT count(*) FROM meta WHERE key='snapshot'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(snapshot_count > 0, snapshots);
    let original_hard: Vec<u8> = log
        .query_row("SELECT value FROM meta WHERE key='hard'", [], |row| {
            row.get(0)
        })
        .unwrap();
    let binding = crate::admission::admit_service(&state_path, &cluster.identities[0]).unwrap();
    let original_voting = crate::cluster::hard_state::open(
        cluster.identities[0].verifier(),
        &binding,
        &checkpoint.manifest_sha384,
        checkpoint.applied_index,
        &original_hard,
    )
    .unwrap();
    let set_hard = |value: &[u8]| {
        let log = rusqlite::Connection::open(&log_path).unwrap();
        log.execute("UPDATE meta SET value=?1 WHERE key='hard'", [value])
            .unwrap();
    };
    // Model legitimately committed-but-unapplied work with a valid earlier
    // local authorization, rather than letting a newer hard-state proof mask
    // the separate applied-transition consistency assertion below.
    let authorize_at = |applied: u64| {
        crate::cluster::hard_state::seal(
            &cluster.identities[0],
            cluster.identities[0].verifier(),
            &binding,
            &checkpoint.manifest_sha384,
            applied.min(original_voting.authorization_index),
            &original_voting.state,
        )
        .unwrap()
    };
    let mut query = log
        .prepare("SELECT idx,data FROM entries ORDER BY idx")
        .unwrap();
    let entries = query
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    let mut last_mutation = 0;
    for (idx, encoded) in entries {
        let idx = u64::try_from(idx).unwrap();
        let (payload, _) = cluster.identities[0]
            .open_capsule(crate::integrity::Purpose::RaftEntry, idx, &[], &encoded)
            .unwrap();
        let entry = raft::eraftpb::Entry::decode(payload).unwrap();
        if decode_proposal(&entry, cluster.identities[0].verifier(), false)
            .unwrap()
            .is_some_and(|p| matches!(p.command, Command::Sql { .. }))
        {
            last_mutation = idx;
        }
    }
    drop(query);
    drop(log);
    assert!(last_mutation > 0 && last_mutation < checkpoint.applied_index);
    let state = rusqlite::Connection::open(&state_path).unwrap();
    state
        .execute(
            "UPDATE cluster_state SET applied=?1 WHERE singleton=1",
            [i64::try_from(checkpoint.applied_index - 1).unwrap()],
        )
        .unwrap();
    drop(state);
    set_hard(&authorize_at(checkpoint.applied_index - 1));
    // A missing committed barrier leaves valid signed logical contents. The
    // general retained-artifact scanner can describe it; staging inventory must
    // refuse it until the replica has actually applied its whole committed log.
    assert!(report.derived_plan.inspect().is_ok());
    assert_eq!(
        plan.inspect().err(),
        Some("checkpoint requires a positive fully applied log without an uncommitted tail")
    );
    std::fs::write(&state_path, &original_state).unwrap();
    set_hard(&original_hard);
    let state = rusqlite::Connection::open(&state_path).unwrap();
    state
        .execute(
            "UPDATE cluster_state SET applied=?1 WHERE singleton=1",
            [i64::try_from(last_mutation - 1).unwrap()],
        )
        .unwrap();
    drop(state);
    if original_voting.authorization_index >= last_mutation {
        assert_eq!(
            report.derived_plan.inspect().err(),
            Some("hard-state authority exceeds local applied state")
        );
    }
    set_hard(&authorize_at(last_mutation - 1));
    assert_eq!(
        report.derived_plan.inspect().err(),
        Some("inspection application head does not match applied signed transitions")
    );
    std::fs::write(&state_path, &original_state).unwrap();
    set_hard(&original_hard);
    assert!(plan.inspect().is_ok());
    let original_log = std::fs::read(&log_path).unwrap();
    let tail_index = checkpoint.applied_index + 1;
    let entry = raft::eraftpb::Entry {
        index: tail_index,
        term: report.inspection.raft_observations[0].hard_term,
        ..Default::default()
    };
    let encoded = cluster.identities[0]
        .seal_capsule(
            crate::integrity::Purpose::RaftEntry,
            tail_index,
            &[],
            &entry.encode_to_vec(),
        )
        .unwrap();
    let log = rusqlite::Connection::open(&log_path).unwrap();
    log.execute(
        "INSERT INTO entries VALUES(?1,?2)",
        rusqlite::params![i64::try_from(tail_index).unwrap(), encoded],
    )
    .unwrap();
    drop(log);
    assert!(report.derived_plan.inspect().is_ok());
    assert_eq!(
        plan.inspect().err(),
        Some("checkpoint requires a positive fully applied log without an uncommitted tail")
    );
    std::fs::write(&log_path, &original_log).unwrap();
    let log = rusqlite::Connection::open(&log_path).unwrap();
    let encoded: Vec<u8> = log
        .query_row("SELECT value FROM meta WHERE key='hard'", [], |r| r.get(0))
        .unwrap();
    let opened = crate::cluster::hard_state::open(
        cluster.identities[0].verifier(),
        &binding,
        &checkpoint.manifest_sha384,
        checkpoint.applied_index,
        &encoded,
    )
    .unwrap();
    let mut hard = opened.state;
    hard.vote = 99;
    log.execute(
        "UPDATE meta SET value=?1 WHERE key='hard'",
        [crate::cluster::hard_state::seal(
            &cluster.identities[0],
            cluster.identities[0].verifier(),
            &binding,
            &checkpoint.manifest_sha384,
            opened.authorization_index,
            &hard,
        )
        .unwrap()],
    )
    .unwrap();
    drop(log);
    assert_eq!(
        report.derived_plan.inspect().err(),
        Some("inspection Raft voting state invalid")
    );
    std::fs::write(&log_path, &original_log).unwrap();
    assert!(plan.inspect().is_ok());
    {
        use crate::integrity::{
            inspection::witness::{Intent, Receipt, WitnessSet},
            rollover::{ApprovalRole, Bundle, PURPOSES},
            VersionRange,
        };
        let anchor = &plan.scopes[0].original_anchor_sha384;
        let current = Bundle::load(&plan.scopes[0].bundle_file, anchor).unwrap();
        let mut next = current.genesis.clone();
        for key in &mut next.keys {
            key.active = false;
            key.bounds = PURPOSES
                .into_iter()
                .map(|p| {
                    (
                        p,
                        VersionRange {
                            from: 0,
                            through: Some(
                                report
                                    .inspection
                                    .boundaries
                                    .iter()
                                    .filter(|b| b.key_id == key.key_id && b.purpose == p)
                                    .map(|b| b.through)
                                    .max()
                                    .unwrap_or(0)
                                    .max(if p == crate::integrity::Purpose::TrustTransition {
                                        current.transitions.len() as u64 + 1
                                    } else {
                                        0
                                    }),
                            ),
                        },
                    )
                })
                .collect();
        }
        let provisions = (1..=3)
            .map(|node| crate::integrity::generate("test-raft", node).unwrap())
            .collect::<Vec<_>>();
        next.keys
            .extend(provisions.iter().map(|p| p.public.clone()));
        let next_file = root.join("witness-next-trust.json");
        write(&next_file, &serde_json::to_value(&next).unwrap());
        let mut signers = Vec::new();
        for provision in &provisions {
            let private = root.join(format!("witness-private-{}.json", provision.public.node_id));
            std::fs::write(&private, provision.secret_document()).unwrap();
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
            signers.push(
                crate::integrity::Identity::load(&crate::integrity::Config {
                    scope: "test-raft".into(),
                    node_id: provision.public.node_id,
                    audit_recipient_file: recipient.clone(),
                    secret_key_file: private,
                    trusted_keys_file: next_file.clone(),
                })
                .unwrap(),
            );
        }
        let mut transition = current.prepare(anchor, next).unwrap();
        for signer in &cluster.identities {
            transition.previous_approvals.push(
                current
                    .endorse(anchor, &transition, signer, ApprovalRole::PreviousApproval)
                    .unwrap(),
            );
        }
        for signer in &signers {
            transition.successor_possessions.push(
                current
                    .endorse(
                        anchor,
                        &transition,
                        signer,
                        ApprovalRole::SuccessorPossession,
                    )
                    .unwrap(),
            );
        }
        let successor = current.append(anchor, transition).unwrap();
        let path = root.join("witness-successor.json");
        std::fs::write(&path, successor.encode(anchor).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut rollover = plan.clone();
        rollover.scopes[0].successor_bundle_file = Some(path);
        let intent = Intent::create(&rollover, 1800).unwrap();
        let mut receipts = Vec::new();
        for signer in &cluster.identities {
            receipts.push(
                Receipt::issue(&rollover, &intent, signer, ApprovalRole::PreviousApproval).unwrap(),
            );
        }
        for signer in &signers {
            receipts.push(
                Receipt::issue(
                    &rollover,
                    &intent,
                    signer,
                    ApprovalRole::SuccessorPossession,
                )
                .unwrap(),
            );
        }
        assert!(WitnessSet::collect(&rollover, intent.clone(), receipts[..5].to_vec()).is_err());
        let complete = WitnessSet::collect(&rollover, intent, receipts).unwrap();
        assert_eq!(complete.verify(&rollover).unwrap().receipts, 6);
        let capture = root.join("captured-cohort");
        let copy_plan =
            crate::integrity::inspection::staging::Plan::create(&rollover, complete, &capture)
                .unwrap();
        let mut approvals = Vec::new();
        for signer in &cluster.identities {
            approvals.push(
                crate::integrity::inspection::staging::Approval::issue(
                    &rollover,
                    &copy_plan,
                    signer,
                    ApprovalRole::PreviousApproval,
                )
                .unwrap(),
            );
        }
        for signer in &signers {
            approvals.push(
                crate::integrity::inspection::staging::Approval::issue(
                    &rollover,
                    &copy_plan,
                    signer,
                    ApprovalRole::SuccessorPossession,
                )
                .unwrap(),
            );
        }
        let permit =
            crate::integrity::inspection::staging::Permit::collect(&rollover, copy_plan, approvals)
                .unwrap();
        permit.copy_quarantined(&rollover).unwrap();
        use crate::integrity::inspection::transformation as transform;
        let output_parent = root.join("successor-components");
        std::fs::create_dir(&output_parent).unwrap();
        std::fs::set_permissions(&output_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let transform_plan = transform::Plan::create(
            &rollover,
            &capture,
            &permit.fingerprint().unwrap(),
            transform::Outputs {
                version: 1,
                components: (1..=3)
                    .map(|node| transform::RequestedOutput {
                        component: transform::Component {
                            kind: transform::Kind::Service,
                            scope: "test-raft".into(),
                            node_id: node,
                        },
                        root: output_parent.join(format!("node-{node}")),
                    })
                    .collect(),
            },
        )
        .unwrap();
        let mut approvals = Vec::new();
        for signer in &cluster.identities {
            approvals.push(
                transform::Approval::issue(
                    &rollover,
                    &transform_plan,
                    signer,
                    ApprovalRole::PreviousApproval,
                )
                .unwrap(),
            );
        }
        for signer in &signers {
            approvals.push(
                transform::Approval::issue(
                    &rollover,
                    &transform_plan,
                    signer,
                    ApprovalRole::SuccessorPossession,
                )
                .unwrap(),
            );
        }
        let transformation =
            transform::Permit::collect(&rollover, transform_plan, approvals).unwrap();
        for (output, signer) in transformation.plan.outputs.iter().zip(&signers) {
            let status = transformation
                .transform_service(&rollover, &output.component, signer)
                .unwrap();
            assert!(!status.activated && !status.source_fenced);
            transform::check(
                &rollover,
                &output.root,
                &transformation.fingerprint().unwrap(),
            )
            .unwrap();
        }
        use transform::preparation as prep;
        let draft = prep::Draft::create(&rollover, transformation.clone()).unwrap();
        assert_eq!(draft.evidence.components.len(), 3);
        assert_eq!(draft.evidence.common_checkpoints.len(), 1);
        assert_eq!(
            draft.evidence.common_checkpoints[0].applied_index,
            checkpoint.applied_index
        );
        let mut approvals = Vec::new();
        for signer in &cluster.identities {
            approvals.push(
                prep::Approval::issue(&rollover, &draft, signer, ApprovalRole::PreviousApproval)
                    .unwrap(),
            );
        }
        for signer in &signers {
            approvals.push(
                prep::Approval::issue(&rollover, &draft, signer, ApprovalRole::SuccessorPossession)
                    .unwrap(),
            );
        }
        let prepared_file = root.join("prepared-cohort.json");
        assert!(prep::Prepared::finish(
            &rollover,
            draft.clone(),
            approvals[..5].to_vec(),
            &prepared_file
        )
        .is_err());
        assert!(!prepared_file.exists());
        let status = prep::Prepared::finish(&rollover, draft, approvals, &prepared_file).unwrap();
        assert!(
            !status.source_fenced && !status.activated && !status.runtime_configuration_generated
        );
        let prepared = prep::Prepared::load(&prepared_file).unwrap();
        let prepared_hash = prepared.fingerprint().unwrap();
        prepared.check(&rollover, &prepared_hash).unwrap();
        let proposed = if retire_sources {
            use prep::successor_configuration::generation::{Credentials, Request};
            let settings = root.join("successor-public-settings");
            let request = Request {
                version: 1,
                credentials: prepared
                    .draft
                    .evidence
                    .components
                    .iter()
                    .map(|c| {
                        let node = c.component.node_id;
                        Credentials {
                            component: c.component.clone(),
                            signing_key_file: root
                                .join(format!("successor-private/machine-{node}.json")),
                            socket: Some(root.join(format!("r/n{node}/api.sock"))),
                            operator_socket: Some(root.join(format!("r/n{node}/op.sock"))),
                            raft_private_key_file: Some(
                                root.join(format!("successor-private/tls-{node}.key")),
                            ),
                            publisher_private_key_file: None,
                            receiver_private_key_file: None,
                        }
                    })
                    .collect(),
            };
            let generated = prepared
                .generate_successor_configuration(&rollover, &prepared_hash, &request, &settings)
                .unwrap();
            assert!(
                generated.configuration_generated
                    && !generated.public_configuration_checked
                    && !generated.private_credentials_verified
                    && !generated.ready
                    && !generated.activated
            );
            let repeated = prepared
                .generate_successor_configuration(&rollover, &prepared_hash, &request, &settings)
                .unwrap();
            assert!(repeated.reconciled_existing);
            assert_eq!(generated.manifest_sha384, repeated.manifest_sha384);
            eprintln!("real three-voter public settings generated; snapshots={snapshots}");
            Some(Installation::load(&generated.installation).unwrap())
        } else {
            None
        };
        // Remove access to every original node directory while verifying the
        // common applied checkpoint and retained signatures from the capture.
        for config in &cluster.configs {
            std::fs::rename(&config.directory, config.directory.with_extension("held")).unwrap();
        }
        let inventory = crate::integrity::inspection::staging::inventory(
            &rollover,
            &capture,
            &permit.fingerprint().unwrap(),
        )
        .unwrap();
        assert_eq!(inventory.inventory.inspection.raft_observations.len(), 3);
        assert_eq!(inventory.inventory.inspection.common_checkpoints.len(), 1);
        assert!(
            !inventory.source_freshness_verified
                && !inventory.source_fenced
                && !inventory.activated
        );
        prepared.check(&rollover, &prepared_hash).unwrap();
        if let Some(proposed) = &proposed {
            let checked = prepared
                .inspect_successor_configuration(&rollover, proposed, &prepared_hash)
                .expect("public successor settings must verify without original node roots");
            assert_eq!(checked.configuration.inspection.raft_observations.len(), 3);
            assert_eq!(checked.configuration.inspection.common_checkpoints.len(), 1);
            assert!(!checked.ready && !checked.activated && !checked.private_credentials_verified);
            assert!(
                proposed.inspect().is_err(),
                "ordinary inspection must not admit staged voters"
            );
            let mut missing = proposed.clone();
            missing.services.pop();
            assert!(prepared
                .inspect_successor_configuration(&rollover, &missing, &prepared_hash)
                .is_err());
            let mut altered = proposed.clone();
            let path = altered.services[0].file.clone();
            let original = std::fs::read(&path).unwrap();
            let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
            value["cluster"]["peers"][0]["address"] = serde_json::json!("127.0.0.1:9");
            write(&path, &value);
            altered.services[0].sha384 =
                crate::identity::fingerprint(&std::fs::read(&path).unwrap());
            assert!(prepared
                .inspect_successor_configuration(&rollover, &altered, &prepared_hash)
                .is_err());
            std::fs::write(&path, original).unwrap();
            eprintln!("real three-voter successor configuration verified; snapshots={snapshots}");
        }
        for output in &transformation.plan.outputs {
            transform::check(
                &rollover,
                &output.root,
                &transformation.fingerprint().unwrap(),
            )
            .unwrap();
        }
        for config in &cluster.configs {
            std::fs::rename(config.directory.with_extension("held"), &config.directory).unwrap();
        }
        use prep::quiescence;
        let draft = quiescence::Draft::create(&rollover, prepared, 900).unwrap();
        let original_files = draft
            .files
            .iter()
            .map(|f| (f.path.clone(), std::fs::read(&f.path).unwrap()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut approvals = Vec::new();
        for signer in &cluster.identities {
            approvals.push(
                quiescence::Approval::issue(
                    &rollover,
                    &draft,
                    signer,
                    ApprovalRole::PreviousApproval,
                )
                .unwrap(),
            );
        }
        for signer in &signers {
            approvals.push(
                quiescence::Approval::issue(
                    &rollover,
                    &draft,
                    signer,
                    ApprovalRole::SuccessorPossession,
                )
                .unwrap(),
            );
        }
        assert!(
            quiescence::Permit::collect(&rollover, draft.clone(), approvals[..5].to_vec()).is_err()
        );
        let permit = quiescence::Permit::collect(&rollover, draft, approvals).unwrap();
        if abort_advance {
            use quiescence::abort;
            let source = &permit.draft.sources[0];
            permit
                .apply(&rollover, &source.component, &cluster.identities[0])
                .unwrap();
            let mut active = Vec::new();
            for index in [1usize, 2] {
                let config = cluster.configs[index].clone();
                std::fs::copy(
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join(format!("tests/fixtures/raft-test-node-{}.key", index + 1)),
                    &config.private_key_file,
                )
                .unwrap();
                std::fs::set_permissions(
                    &config.private_key_file,
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
                let store = Arc::new(
                    Store::sealed(
                        &config.directory.join("state.sqlite"),
                        &cluster.registry,
                        cluster.identities[index].clone(),
                    )
                    .unwrap(),
                );
                let node = Node::start(
                    config.clone(),
                    config.directory.join("state.sqlite"),
                    &policy,
                    false,
                    cluster.identities[index].clone(),
                    store.denial_collector(),
                )
                .unwrap();
                store.attach_cluster(node.clone()).unwrap();
                cluster.nodes[index] = node;
                active.push((index, store));
            }
            let leader = cluster.leader(&[0]);
            let store = &active.iter().find(|(index, _)| *index == leader).unwrap().1;
            store.audit(&serde_json::json!({"operation":"old_majority_advanced_during_partial_quiescence"})).unwrap();
            identity["providers"][0]["audience"] = serde_json::json!("abort-operators");
            write(&identity_path, &identity);
            let changed_policy =
                crate::identity::fingerprint(&std::fs::read(&identity_path).unwrap());
            store
                .publish_identity_policy(&changed_policy, "old-majority-policy-reload")
                .unwrap();
            for (index, store) in &active {
                cluster.nodes[*index].barrier(false).unwrap();
                store.sync_cluster_state().unwrap();
                if snapshots {
                    cluster.nodes[*index].force_snapshot_for_test();
                }
            }
            for index in [1usize, 2] {
                cluster.stop(index);
            }
            drop(active);
            assert!(permit.status(&rollover).is_err());
            assert!(rollover.inspect().is_err());
            let draft =
                abort::Draft::create(&rollover, rollover.clone(), permit.clone(), 900).unwrap();
            assert!(draft.evidence.data_changed_since_capture);
            assert_eq!(draft.evidence.raft.len(), 3);
            let applied = draft
                .evidence
                .raft
                .iter()
                .map(|n| n.applied_index)
                .collect::<std::collections::BTreeSet<_>>();
            assert!(applied.len() > 1);
            let policies = draft
                .evidence
                .raft
                .iter()
                .map(|n| n.identity_policy.clone())
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(policies.len(), 2);
            let expected_files = draft
                .evidence
                .files
                .iter()
                .map(|f| (f.path.clone(), std::fs::read(&f.path).unwrap()))
                .collect::<std::collections::BTreeMap<_, _>>();
            let mut approvals = Vec::new();
            for signer in &cluster.identities {
                approvals.push(
                    abort::Approval::issue(
                        &rollover,
                        &draft,
                        signer,
                        ApprovalRole::PreviousApproval,
                    )
                    .unwrap(),
                );
            }
            for signer in &signers {
                approvals.push(
                    abort::Approval::issue(
                        &rollover,
                        &draft,
                        signer,
                        ApprovalRole::SuccessorPossession,
                    )
                    .unwrap(),
                );
            }
            assert!(
                abort::Permit::collect(&rollover, draft.clone(), approvals[..5].to_vec()).is_err()
            );
            let authorized = abort::Permit::collect(&rollover, draft, approvals).unwrap();
            let verified = authorized
                .check(&rollover, &authorized.fingerprint().unwrap())
                .unwrap();
            assert!(!verified.source_admission_restored && !verified.successor_activated);
            for (path, bytes) in &expected_files {
                assert_eq!(&std::fs::read(path).unwrap(), bytes);
            }
            assert!(
                !authorized
                    .preparation_status(&rollover)
                    .unwrap()
                    .all_sources_ready
            );
            let commit_path = root.join("abort-commit.json");
            assert!(abort::preparation::Commit::finish(
                &rollover,
                authorized.clone(),
                &commit_path
            )
            .is_err());
            assert!(!commit_path.exists());
            let first_source = &authorized.draft.evidence.sources[0].source;
            assert_eq!(first_source.component.node_id, 1);
            authorized
                .prepare(&rollover, &first_source.component, &cluster.identities[0])
                .unwrap();
            let first_ready_path = authorized.readiness_path(&first_source.component).unwrap();
            let first_ready_bytes = std::fs::read(&first_ready_path).unwrap();
            // The two still-unfenced voters may legitimately advance again,
            // this time after abort preparation rather than just quiescence.
            let mut active = Vec::new();
            for index in [1usize, 2] {
                let config = cluster.configs[index].clone();
                let store = Arc::new(
                    Store::sealed(
                        &config.directory.join("state.sqlite"),
                        &cluster.registry,
                        cluster.identities[index].clone(),
                    )
                    .unwrap(),
                );
                let node = Node::start(
                    config.clone(),
                    config.directory.join("state.sqlite"),
                    &policy,
                    false,
                    cluster.identities[index].clone(),
                    store.denial_collector(),
                )
                .unwrap();
                store.attach_cluster(node.clone()).unwrap();
                cluster.nodes[index] = node;
                active.push((index, store));
            }
            let leader = cluster.leader(&[0]);
            let store = &active.iter().find(|(index, _)| *index == leader).unwrap().1;
            store
                .audit(&serde_json::json!({
                    "operation":"old_majority_advanced_after_abort_preparation"
                }))
                .unwrap();
            for (index, store) in &active {
                cluster.nodes[*index].barrier(false).unwrap();
                store.sync_cluster_state().unwrap();
                if snapshots {
                    cluster.nodes[*index].force_snapshot_for_test();
                }
            }
            for index in [1usize, 2] {
                cluster.stop(index);
            }
            drop(active);
            assert!(authorized.preparation_status(&rollover).is_err());
            let renewed = abort::Draft::renew(
                &rollover,
                rollover.clone(),
                authorized.clone(),
                &authorized.fingerprint().unwrap(),
                900,
            )
            .unwrap();
            let expected_files = renewed
                .evidence
                .files
                .iter()
                .map(|pin| (pin.path.clone(), std::fs::read(&pin.path).unwrap()))
                .collect::<std::collections::BTreeMap<_, _>>();
            let mut approvals = Vec::new();
            for signer in &cluster.identities {
                approvals.push(
                    abort::Approval::issue(
                        &rollover,
                        &renewed,
                        signer,
                        ApprovalRole::PreviousApproval,
                    )
                    .unwrap(),
                );
            }
            for signer in &signers {
                approvals.push(
                    abort::Approval::issue(
                        &rollover,
                        &renewed,
                        signer,
                        ApprovalRole::SuccessorPossession,
                    )
                    .unwrap(),
                );
            }
            assert!(
                abort::Permit::collect(&rollover, renewed.clone(), approvals[..5].to_vec())
                    .is_err()
            );
            let authorized = abort::Permit::collect(&rollover, renewed, approvals).unwrap();
            for (index, state) in authorized.draft.evidence.sources.iter().enumerate() {
                let signer = &cluster.identities[state.source.component.node_id as usize - 1];
                let ready = authorized
                    .prepare(&rollover, &state.source.component, signer)
                    .unwrap();
                assert_eq!(
                    authorized
                        .prepare(&rollover, &state.source.component, signer)
                        .unwrap(),
                    ready
                );
                let status = authorized.preparation_status(&rollover).unwrap();
                assert_eq!(status.all_sources_ready, index + 1 == 3);
                assert!(!status.source_admission_restored && !status.successor_activated);
                let config = &cluster.configs[state.source.component.node_id as usize - 1];
                assert!(Store::sealed(
                    &config.directory.join("state.sqlite"),
                    &cluster.registry,
                    signer.clone(),
                )
                .is_err());
            }
            let commit =
                abort::preparation::Commit::finish(&rollover, authorized.clone(), &commit_path)
                    .unwrap();
            let verified = commit
                .check_prepared(&rollover, &commit.fingerprint().unwrap())
                .unwrap();
            assert!(!verified.source_admission_restored && !verified.successor_activated);
            let public = commit
                .check_public(
                    &commit.fingerprint().unwrap(),
                    cluster.identities[0].verifier(),
                    &authorized.draft.evidence.sources[0].source.component,
                    cluster.identities[0].audit_recipient().id(),
                )
                .unwrap();
            assert!(!public.source_state_inspected && !public.root_custody_established);
            assert!(!public.source_admission_restored && !public.successor_activated);
            assert_eq!(
                abort::preparation::Commit::finish(&rollover, authorized.clone(), &commit_path)
                    .unwrap()
                    .fingerprint()
                    .unwrap(),
                commit.fingerprint().unwrap()
            );
            for (path, bytes) in &expected_files {
                assert_eq!(&std::fs::read(path).unwrap(), bytes);
            }
            assert_eq!(std::fs::read(&first_ready_path).unwrap(), first_ready_bytes);
            let observation = authorized
                .draft
                .evidence
                .raft
                .iter()
                .find(|node| node.node_id == 1)
                .unwrap();
            let artifact = crate::integrity::inspection::Artifact::Service {
                database: cluster.configs[0].directory.join("state.sqlite"),
                scope: cluster.identities[0].scope().into(),
                node_id: 1,
                raft: Some(Box::new(crate::integrity::inspection::RaftFiles {
                    config: cluster.configs[0].clone(),
                    expected_manifest_sha384: observation.manifest_sha384.clone(),
                    identity_policy: observation.identity_policy.clone(),
                })),
            };
            let other_roots = [1usize, 2].map(|index| {
                let original = cluster.configs[index].directory.clone();
                let retained = original.with_extension("offline-local-return");
                std::fs::rename(&original, &retained).unwrap();
                (original, retained)
            });
            let local = commit.prepare_local_return(
                &commit.fingerprint().unwrap(),
                &artifact,
                &cluster.identities[0],
            );
            for (original, retained) in other_roots {
                std::fs::rename(retained, original).unwrap();
            }
            let local = local.unwrap();
            assert!(local.startup_blocked);
            assert!(!local.source_admission_restored && !local.successor_activated);
            let repeated = commit
                .prepare_local_return(
                    &commit.fingerprint().unwrap(),
                    &artifact,
                    &cluster.identities[0],
                )
                .unwrap();
            assert_eq!(local.preparation_sha384, repeated.preparation_sha384);
            for (path, bytes) in expected_files {
                assert_eq!(std::fs::read(path).unwrap(), bytes);
            }
            assert_eq!(std::fs::read(first_ready_path).unwrap(), first_ready_bytes);
            // Each local delivery remains independent of peers' original bytes.
            let make_artifact = |index: usize| {
                let observation = authorized
                    .draft
                    .evidence
                    .raft
                    .iter()
                    .find(|r| r.node_id == index as u64 + 1)
                    .unwrap();
                crate::integrity::inspection::Artifact::Service {
                    database: cluster.configs[index].directory.join("state.sqlite"),
                    scope: cluster.identities[index].scope().into(),
                    node_id: index as u64 + 1,
                    raft: Some(Box::new(crate::integrity::inspection::RaftFiles {
                        config: cluster.configs[index].clone(),
                        expected_manifest_sha384: observation.manifest_sha384.clone(),
                        identity_policy: observation.identity_policy.clone(),
                    })),
                }
            };
            let artifacts = (0..3).map(make_artifact).collect::<Vec<_>>();
            let decision_sha = commit.fingerprint().unwrap();
            let other_roots = [1usize, 2].map(|index| {
                let original = cluster.configs[index].directory.clone();
                let retained = original.with_extension("offline-complete-return");
                std::fs::rename(&original, &retained).unwrap();
                (original, retained)
            });
            let complete_first = (|| {
                commit.prepare_local_archive_plan(
                    &decision_sha,
                    &artifacts[0],
                    &cluster.identities[0],
                )?;
                commit.archive_local_return_metadata(
                    &decision_sha,
                    &artifacts[0],
                    &cluster.identities[0],
                )?;
                commit.complete_local_return(&decision_sha, &artifacts[0], &cluster.identities[0])
            })();
            for (original, retained) in other_roots {
                std::fs::rename(retained, original).unwrap();
            }
            assert!(complete_first.unwrap().source_admission_restored);
            eprintln!("first local return completed with peers unavailable; snapshots={snapshots}");
            commit
                .prepare_local_return(&decision_sha, &artifacts[1], &cluster.identities[1])
                .unwrap();
            commit
                .prepare_local_archive_plan(&decision_sha, &artifacts[1], &cluster.identities[1])
                .unwrap();
            commit
                .archive_local_return_metadata(&decision_sha, &artifacts[1], &cluster.identities[1])
                .unwrap();
            commit
                .complete_local_return(&decision_sha, &artifacts[1], &cluster.identities[1])
                .unwrap();
            let wait_barrier = |node: &Arc<Node>| {
                let started = Instant::now();
                while node.barrier(false).is_err() {
                    assert!(
                        !node.status().faulted,
                        "returned voter faulted during synchronization"
                    );
                    assert!(
                        started.elapsed() < Duration::from_secs(20),
                        "returned voter failed bounded synchronization"
                    );
                    std::thread::sleep(Duration::from_millis(50));
                }
            };
            let mut resumed = Vec::new();
            for index in [0usize, 1] {
                let config = cluster.configs[index].clone();
                std::fs::copy(
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join(format!("tests/fixtures/raft-test-node-{}.key", index + 1)),
                    &config.private_key_file,
                )
                .unwrap();
                std::fs::set_permissions(
                    &config.private_key_file,
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
                let store = Arc::new(
                    Store::sealed(
                        &config.directory.join("state.sqlite"),
                        &cluster.registry,
                        cluster.identities[index].clone(),
                    )
                    .unwrap(),
                );
                let node = Node::start(
                    config.clone(),
                    config.directory.join("state.sqlite"),
                    &policy,
                    false,
                    cluster.identities[index].clone(),
                    store.denial_collector(),
                )
                .unwrap();
                store.attach_cluster(node.clone()).unwrap();
                cluster.nodes[index] = node;
                resumed.push((index, store));
            }
            let leader = cluster.leader(&[2]);
            eprintln!("returned majority elected; snapshots={snapshots}");
            let store = &resumed
                .iter()
                .find(|(index, _)| *index == leader)
                .unwrap()
                .1;
            store
                .audit(&serde_json::json!({"operation":"majority_advanced_before_delayed_return"}))
                .unwrap();
            identity["providers"][0]["audience"] = serde_json::json!("returned-operators");
            write(&identity_path, &identity);
            let latest_policy =
                crate::identity::fingerprint(&std::fs::read(&identity_path).unwrap());
            store
                .publish_identity_policy(&latest_policy, "returned-majority-policy-reload")
                .unwrap();
            for (index, store) in &resumed {
                wait_barrier(&cluster.nodes[*index]);
                store.sync_cluster_state().unwrap();
                if snapshots {
                    cluster.nodes[*index].force_snapshot_for_test();
                }
            }
            // The third node is delivered against its own unchanged state even
            // though an authorized majority has already advanced independently.
            commit
                .prepare_local_return(&decision_sha, &artifacts[2], &cluster.identities[2])
                .unwrap();
            commit
                .prepare_local_archive_plan(&decision_sha, &artifacts[2], &cluster.identities[2])
                .unwrap();
            commit
                .archive_local_return_metadata(&decision_sha, &artifacts[2], &cluster.identities[2])
                .unwrap();
            commit
                .complete_local_return(&decision_sha, &artifacts[2], &cluster.identities[2])
                .unwrap();
            let config = cluster.configs[2].clone();
            let third = Arc::new(
                Store::sealed(
                    &config.directory.join("state.sqlite"),
                    &cluster.registry,
                    cluster.identities[2].clone(),
                )
                .unwrap(),
            );
            let node = Node::start(
                config.clone(),
                config.directory.join("state.sqlite"),
                &policy,
                false,
                cluster.identities[2].clone(),
                third.denial_collector(),
            )
            .unwrap();
            third.attach_cluster(node.clone()).unwrap();
            cluster.nodes[2] = node;
            wait_barrier(&cluster.nodes[2]);
            third.sync_cluster_state().unwrap();
            eprintln!("delayed returned voter synchronized; snapshots={snapshots}");
            let applied = cluster.nodes[2].status().applied_index;
            assert!(
                applied
                    > authorized
                        .draft
                        .evidence
                        .raft
                        .iter()
                        .find(|r| r.node_id == 3)
                        .unwrap()
                        .applied_index
            );
            for (index, _) in &resumed {
                commit
                    .complete_local_return(
                        &decision_sha,
                        &artifacts[*index],
                        &cluster.identities[*index],
                    )
                    .unwrap();
            }
            commit
                .complete_local_return(&decision_sha, &artifacts[2], &cluster.identities[2])
                .unwrap();
            for index in 0..3 {
                cluster.stop(index);
            }
            drop(third);
            drop(resumed);
            return;
        }
        let certificate = root.join("quiesced-cohort.json");
        for (index, source) in permit.draft.sources.iter().enumerate() {
            let signer = &cluster.identities[source.component.node_id as usize - 1];
            permit.apply(&rollover, &source.component, signer).unwrap();
            let status = permit.status(&rollover).unwrap();
            assert_eq!(status.complete_quiescence, index + 1 == 3);
            assert!(!status.retired && !status.activated);
            if index + 1 < 3 {
                assert!(
                    quiescence::Certificate::finish(&rollover, permit.clone(), &certificate)
                        .is_err()
                );
            }
            let config = &cluster.configs[source.component.node_id as usize - 1];
            assert_eq!(
                Node::start(
                    config.clone(),
                    config.directory.join("state.sqlite"),
                    &policy,
                    false,
                    signer.clone(),
                    Default::default()
                )
                .err(),
                Some("interrupted admission transition; explicit recovery required")
            );
        }
        for (path, bytes) in original_files {
            if !permit.draft.sources.iter().any(|s| s.guard == path) {
                assert_eq!(
                    std::fs::read(&path).unwrap(),
                    bytes,
                    "source changed outside authorized guard: {}",
                    path.display()
                );
            }
        }
        let completed =
            quiescence::Certificate::finish(&rollover, permit.clone(), &certificate).unwrap();
        assert!(
            completed
                .check(&rollover, &completed.fingerprint().unwrap())
                .unwrap()
                .complete_quiescence
        );
        let bytes = std::fs::read(&certificate).unwrap();
        quiescence::Certificate::finish(&rollover, permit, &certificate).unwrap();
        assert_eq!(std::fs::read(&certificate).unwrap(), bytes);
        if retire_sources {
            use quiescence::retirement as r;
            let before = completed
                .permit
                .draft
                .files
                .iter()
                .filter(|p| {
                    !completed
                        .permit
                        .draft
                        .sources
                        .iter()
                        .any(|s| s.guard == p.path)
                })
                .map(|p| (p.path.clone(), std::fs::read(&p.path).unwrap()))
                .collect::<Vec<_>>();
            let draft = r::Draft::create(&rollover, completed.clone(), 900).unwrap();
            let mut approvals = Vec::new();
            for signer in &cluster.identities {
                approvals.push(
                    r::Approval::issue(&rollover, &draft, signer, ApprovalRole::PreviousApproval)
                        .unwrap(),
                );
            }
            for signer in &signers {
                approvals.push(
                    r::Approval::issue(
                        &rollover,
                        &draft,
                        signer,
                        ApprovalRole::SuccessorPossession,
                    )
                    .unwrap(),
                );
            }
            assert!(r::Permit::collect(&rollover, draft.clone(), approvals[..5].to_vec()).is_err());
            let authorized = r::Permit::collect(&rollover, draft, approvals).unwrap();
            let output = root.join("complete-retirement.json");
            for (index, source) in completed.permit.draft.sources.iter().enumerate() {
                let signer = &cluster.identities[source.component.node_id as usize - 1];
                authorized
                    .apply(&rollover, &source.component, signer)
                    .unwrap();
                let status = authorized.status(&rollover).unwrap();
                assert!(status.all_sources_selected && !status.successor_activated);
                assert_eq!(status.complete_retirement, index + 1 == 3);
                if index + 1 < 3 {
                    assert!(
                        r::Certificate::finish(&rollover, authorized.clone(), &output).is_err()
                    );
                }
                let config = &cluster.configs[source.component.node_id as usize - 1];
                assert!(Store::sealed(
                    &config.directory.join("state.sqlite"),
                    &cluster.registry,
                    signer.clone()
                )
                .is_err());
                assert_eq!(
                    Node::start(
                        config.clone(),
                        config.directory.join("state.sqlite"),
                        &policy,
                        false,
                        signer.clone(),
                        Default::default()
                    )
                    .err(),
                    Some("interrupted admission transition; explicit recovery required")
                );
            }
            let retired = r::Certificate::finish(&rollover, authorized.clone(), &output).unwrap();
            assert!(
                retired
                    .check(&rollover, &retired.fingerprint().unwrap())
                    .unwrap()
                    .complete_retirement
            );
            let saved = std::fs::read(&output).unwrap();
            r::Certificate::finish(&rollover, authorized, &output).unwrap();
            assert_eq!(std::fs::read(&output).unwrap(), saved);
            assert!(quiescence::abort::Draft::create(
                &rollover,
                rollover.clone(),
                completed.permit.clone(),
                900
            )
            .is_err());
            for (path, bytes) in before {
                assert_eq!(std::fs::read(path).unwrap(), bytes);
            }
            eprintln!("real three-voter terminal retirement verified; snapshots={snapshots}");
            if activate_successors {
                activate_configured_successors(
                    &cluster,
                    &rollover,
                    &retired,
                    proposed.as_ref().unwrap(),
                    &policy,
                    preserved_customer.as_ref().unwrap(),
                    snapshots,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn activate_configured_successors(
    previous: &TestCluster,
    original: &crate::integrity::inspection::installation::Installation,
    retirement: &crate::integrity::inspection::transformation::preparation::quiescence::retirement::Certificate,
    proposed: &crate::integrity::inspection::installation::Installation,
    startup_policy: &str,
    customer: &crate::store::Record,
    snapshots: bool,
) {
    use crate::integrity::inspection::transformation::{
        preparation::successor_configuration::{activation, authorization},
        Component, Kind,
    };
    use std::os::unix::fs::DirBuilderExt;
    let wait_barrier = |node: &Arc<Node>| {
        let started = Instant::now();
        while node.barrier(false).is_err() {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "successor voter failed to catch up"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let root = previous._dir.path();
    let configurations = proposed
        .services
        .iter()
        .map(|pin| {
            serde_json::from_slice::<crate::configuration::Service>(
                &std::fs::read(&pin.file).unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(configurations.len(), 3);
    let mut owners = Vec::new();
    for configuration in &configurations {
        let machine = configuration.integrity.as_ref().unwrap();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(machine.secret_key_file.parent().unwrap())
            .unwrap();
        std::fs::copy(
            root.join(format!("witness-private-{}.json", machine.node_id)),
            &machine.secret_key_file,
        )
        .unwrap();
        std::fs::set_permissions(
            &machine.secret_key_file,
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let transport = configuration.cluster.as_ref().unwrap();
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                "tests/fixtures/raft-test-node-{}.key",
                machine.node_id
            )),
            &transport.private_key_file,
        )
        .unwrap();
        std::fs::set_permissions(
            &transport.private_key_file,
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        for socket in [&configuration.socket, &configuration.operator_socket] {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(socket.parent().unwrap())
                .unwrap();
        }
        owners.push(Arc::new(crate::integrity::Identity::load(machine).unwrap()));
    }
    let draft = authorization::Draft::create(
        original,
        retirement.clone(),
        &retirement.fingerprint().unwrap(),
        proposed.clone(),
        3600,
    )
    .unwrap();
    let approvals = owners
        .iter()
        .map(|owner| authorization::Approval::issue(&draft, owner).unwrap())
        .collect();
    let permit = authorization::Permit::collect(original, draft, approvals).unwrap();
    let permit_sha = permit.fingerprint().unwrap();
    let mut readiness = Vec::new();
    for (index, configuration) in configurations.iter().enumerate() {
        let owner = &owners[index];
        assert_eq!(owner.node_id(), index as u64 + 1);
        let component = Component {
            kind: Kind::Service,
            scope: owner.scope().into(),
            node_id: owner.node_id(),
        };
        readiness.push(
            permit
                .prepare_local_successor(
                    &permit_sha,
                    owner.verifier(),
                    &component,
                    owner.audit_recipient().id(),
                    &proposed.services[index].file,
                )
                .unwrap(),
        );
        assert!(Store::sealed(&configuration.database, &previous.registry, owner.clone()).is_err());
    }
    eprintln!("real three-voter successor readiness verified; snapshots={snapshots}");
    let component = readiness[0].selection.content.component.clone();
    let draft = activation::Draft::create(
        permit,
        &permit_sha,
        owners[0].verifier(),
        &component,
        owners[0].audit_recipient().id(),
        readiness,
        3600,
    )
    .unwrap();
    let approvals = owners
        .iter()
        .map(|owner| activation::Approval::issue(&draft, owner).unwrap())
        .collect();
    let commit = activation::Commit::finish(
        draft.clone(),
        &draft.fingerprint().unwrap(),
        approvals,
        &root.join("successor-activation-decision.json"),
    )
    .unwrap();
    let sha = commit.fingerprint().unwrap();
    let mut preparation = Vec::new();
    for (index, owner) in owners.iter().enumerate() {
        let component = &commit.draft.readiness[index].selection.content.component;
        let result = commit
            .prepare_local_delivery(
                &sha,
                owner.verifier(),
                component,
                owner.audit_recipient().id(),
                &proposed.services[index].file,
            )
            .unwrap();
        preparation.push(result.preparation_sha384.unwrap());
    }
    let complete = |index: usize| {
        let owner = &owners[index];
        commit
            .complete_local_delivery(
                &sha,
                &preparation[index],
                owner.verifier(),
                &commit.draft.readiness[index].selection.content.component,
                owner.audit_recipient().id(),
                &proposed.services[index].file,
            )
            .unwrap()
    };
    for index in 0..2 {
        assert!(complete(index).admission_installed);
    }
    assert!(Store::sealed(
        &configurations[2].database,
        &previous.registry,
        owners[2].clone()
    )
    .is_err());
    let start = |index: usize| {
        let configuration = &configurations[index];
        let store = Arc::new(
            Store::sealed(
                &configuration.database,
                &previous.registry,
                owners[index].clone(),
            )
            .unwrap(),
        );
        assert_eq!(store.state(), "sealed");
        let node = Node::start(
            configuration.cluster.clone().unwrap(),
            configuration.database.clone(),
            startup_policy,
            false,
            owners[index].clone(),
            store.denial_collector(),
        )
        .unwrap();
        store.attach_cluster(node.clone()).unwrap();
        (store, node)
    };
    let mut stores = Vec::new();
    let mut nodes = Vec::new();
    for index in 0..2 {
        let (store, node) = start(index);
        stores.push(store);
        nodes.push(node);
    }
    let first = successor_leader(&nodes, None);
    for index in 0..2 {
        wait_barrier(&nodes[index]);
        stores[index].sync_cluster_state().unwrap();
        stores[index]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([91; 32])), false)
            .unwrap();
        stores[index].activate().unwrap();
    }
    let check = |store: &Store| {
        let record = store.load("tenant", &customer.metadata.id).unwrap();
        assert!(record.disabled);
        assert_eq!(
            serde_json::to_value(&record.metadata).unwrap(),
            serde_json::to_value(&customer.metadata).unwrap()
        );
        assert_eq!(&*record.secret, &*customer.secret);
    };
    stores[first]
        .audit(
            &serde_json::json!({"operation":"successor-majority-advanced-before-delayed-cutover"}),
        )
        .unwrap();
    for index in 0..2 {
        wait_barrier(&nodes[index]);
        stores[index].sync_cluster_state().unwrap();
        check(&stores[index]);
        if snapshots {
            nodes[index].force_snapshot_for_test();
        }
        assert!(complete(index).admission_installed);
    }
    let before = nodes[first].status().applied_index;
    assert!(complete(2).admission_installed);
    let (store, node) = start(2);
    stores.push(store);
    nodes.push(node);
    wait_barrier(&nodes[2]);
    stores[2].sync_cluster_state().unwrap();
    assert!(nodes[2].status().applied_index >= before);
    assert_eq!(stores[2].state(), "sealed");
    stores[2]
        .prepare_unseal(Box::new(zeroize::Zeroizing::new([91; 32])), false)
        .unwrap();
    stores[2].activate().unwrap();
    check(&stores[2]);
    eprintln!(
        "delayed successor voter caught up with preserved customer key; snapshots={snapshots}"
    );
    nodes[first].shutdown();
    let replacement = successor_leader(&nodes, Some(first));
    stores[replacement].sync_cluster_state().unwrap();
    stores[replacement]
        .audit(&serde_json::json!({"operation":"successor-failover-preserved-key"}))
        .unwrap();
    for index in 0..3 {
        if index != first {
            wait_barrier(&nodes[index]);
            stores[index].sync_cluster_state().unwrap();
            check(&stores[index]);
        }
        assert!(complete(index).admission_installed);
    }
    stop_successors(&nodes);
    drop(nodes);
    drop(stores);
    let mut nodes = Vec::new();
    let mut stores = Vec::new();
    for index in 0..3 {
        let (store, node) = start(index);
        stores.push(store);
        nodes.push(node);
    }
    let final_leader = successor_leader(&nodes, None);
    for index in 0..3 {
        wait_barrier(&nodes[index]);
        stores[index].sync_cluster_state().unwrap();
        assert_eq!(stores[index].state(), "sealed");
        stores[index]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([91; 32])), false)
            .unwrap();
        stores[index].activate().unwrap();
        check(&stores[index]);
        assert!(complete(index).admission_installed);
    }
    stores[final_leader]
        .audit(&serde_json::json!({"operation":"successor-cold-restart-preserved-key"}))
        .unwrap();
    stop_successors(&nodes);
    eprintln!(
        "real three-voter successor failover and sealed restart verified; snapshots={snapshots}"
    );
}
fn successor_leader(nodes: &[Arc<Node>], excluded: Option<usize>) -> usize {
    let started = Instant::now();
    loop {
        for (index, node) in nodes.iter().enumerate() {
            if Some(index) != excluded
                && node.status().is_leader
                && !node.status().faulted
                && node.barrier(true).is_ok()
            {
                return index;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "successor cohort has no majority leader"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}
fn stop_successors(nodes: &[Arc<Node>]) {
    for node in nodes {
        node.shutdown();
    }
    let started = Instant::now();
    while nodes.iter().any(|node| !node.status().faulted) {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "successor worker did not stop"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(100));
}
