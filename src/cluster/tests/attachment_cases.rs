use super::*;

#[test]
fn worker_application_lease_blocks_reopen_after_store_drop_until_worker_teardown() {
    for cipher in [
        crate::envelope::StorageCipher::ChaCha20Poly1305,
        crate::envelope::StorageCipher::Aes256Gcm,
    ] {
        let mut cluster = TestCluster::with_cipher(cipher);
        let index = 0;
        let node = cluster.nodes[index].clone();
        let (entered, release) = node.application_lease.hold_exit();
        let store = cluster.stores.remove(index);
        assert_eq!(Arc::strong_count(&store), 1);
        assert!(node.key_preparation.learner_readiness_epoch().is_ok());
        drop(store);
        assert!(
            node.key_preparation.learner_readiness_epoch().is_err(),
            "replication worker retained readiness custody after application owner drop"
        );
        assert!(!node.status().faulted);
        let path = cluster.configs[index].directory.join("state.sqlite");
        let contender = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.with_extension("sqlite.lock"))
            .unwrap();
        assert!(fs2::FileExt::try_lock_exclusive(&contender).is_err());
        assert!(Store::sealed_for_cluster(
            &path,
            &cluster.registry,
            cipher,
            cluster.identities[index].clone(),
            &cluster.configs[index]
        )
        .is_err());
        node.shutdown();
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(fs2::FileExt::try_lock_exclusive(&contender).is_err());
        assert!(!node.status().faulted);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !node.status().faulted {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        fs2::FileExt::try_lock_exclusive(&contender).unwrap();
        fs2::FileExt::unlock(&contender).unwrap();
        // Keeping a terminal status handle does not keep the application locked.
        let reopened = Store::sealed_for_cluster(
            &path,
            &cluster.registry,
            cipher,
            cluster.identities[index].clone(),
            &cluster.configs[index],
        )
        .unwrap();
        assert_eq!(reopened.state(), "sealed");
        assert!(!reopened.test_has_resident_keys());
    }
}

#[test]
fn same_owner_attachment_retry_preserves_live_keys_epoch_and_majority_progress() {
    for cipher in [
        crate::envelope::StorageCipher::ChaCha20Poly1305,
        crate::envelope::StorageCipher::Aes256Gcm,
    ] {
        let cluster = TestCluster::with_cipher(cipher);
        let leader = cluster.leader(&[]);
        let store = &cluster.stores[leader];
        store
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([73; 32])), true)
            .unwrap();
        store.activate().unwrap();
        cluster.insert(leader, "before-attachment-retry").unwrap();
        let epoch = store.epoch();
        assert!(store.test_has_resident_keys());
        for _ in 0..2 {
            store.attach_cluster(cluster.nodes[leader].clone()).unwrap();
            assert_eq!(store.epoch(), epoch);
            assert!(store.is_available());
            assert!(store.test_has_resident_keys());
        }
        cluster.insert(leader, "after-attachment-retry").unwrap();
        assert!(store.load("test", "before-attachment-retry").is_ok());
        assert!(store.load("test", "after-attachment-retry").is_ok());
    }
}

#[test]
fn copied_same_identity_database_cannot_attach_another_application_owner() {
    for cipher in [
        crate::envelope::StorageCipher::ChaCha20Poly1305,
        crate::envelope::StorageCipher::Aes256Gcm,
    ] {
        let cluster = TestCluster::with_cipher(cipher);
        cluster.sync(0);
        cluster.stop(0);
        let root = cluster._dir.path().join("independently-admitted-root");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("state.sqlite");
        // Generate a separate admission instance, then copy only this test's
        // signed application contents. No voting directory is cloned.
        drop(
            Store::sealed_with_cipher(
                &path,
                &cluster.registry,
                cipher,
                cluster.identities[0].clone(),
            )
            .unwrap(),
        );
        let source_path = cluster.configs[0].directory.join("state.sqlite");
        {
            let source = ConnectionForTest::open(&source_path).unwrap();
            let mut destination = ConnectionForTest::open(&path).unwrap();
            rusqlite::backup::Backup::new(&source, &mut destination)
                .unwrap()
                .run_to_completion(128, Duration::from_millis(1), None)
                .unwrap();
        }
        let other = Store::sealed_for_cluster(
            &path,
            &cluster.registry,
            cipher,
            cluster.identities[0].clone(),
            &cluster.configs[0],
        )
        .unwrap();
        // Intentionally share this store's collector to exercise file/admission
        // identity rather than stopping at the independent collector check.
        let owner = Node::start(
            cluster.configs[0].clone(),
            source_path,
            "test-policy",
            false,
            cluster.identities[0].clone(),
            other.denial_collector(),
        )
        .unwrap();
        let epoch = other.epoch();
        let before = crate::identity::fingerprint(&std::fs::read(&path).unwrap());
        assert_eq!(
            other.attach_cluster(owner.clone()),
            Err("consensus application root does not match opened store")
        );
        assert!(other.cluster().is_none());
        assert_eq!(other.epoch(), epoch);
        assert_eq!(other.state(), "sealed");
        assert!(!other.test_has_resident_keys());
        assert!(!owner.status().faulted);
        assert!(other
            .audit(&serde_json::json!({"operation":"rejected_attachment"}))
            .is_err());
        let mut direct = database::Database::new(
            ConnectionForTest::open(&path).unwrap(),
            cluster.identities[0].clone(),
        );
        assert!(direct.attach(owner.clone(), cipher).is_err());
        assert!(direct.transaction().is_err());
        assert_eq!(
            crate::identity::fingerprint(&std::fs::read(&path).unwrap()),
            before
        );
        owner.shutdown();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !owner.status().faulted {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn incomplete_attachment_callbacks_fault_seal_and_clear_resident_keys() {
    for cipher in [
        crate::envelope::StorageCipher::ChaCha20Poly1305,
        crate::envelope::StorageCipher::Aes256Gcm,
    ] {
        let cluster = TestCluster::with_cipher(cipher);
        let leader = cluster.leader(&[]);
        let store = &cluster.stores[leader];
        store
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([74; 32])), true)
            .unwrap();
        store.activate().unwrap();
        assert!(store.test_has_resident_keys());
        cluster.stop(leader);
        let owner = Node::start(
            cluster.configs[leader].clone(),
            cluster.configs[leader].directory.join("state.sqlite"),
            "test-policy",
            false,
            cluster.identities[leader].clone(),
            store.denial_collector(),
        )
        .unwrap();
        let occupied = Arc::new(Mutex::new(database::Database::new(
            ConnectionForTest::open_in_memory().unwrap(),
            cluster.identities[leader].clone(),
        )));
        owner
            .attach_audit_database(Arc::downgrade(&occupied), cipher)
            .unwrap();
        let epoch = store.epoch();
        assert_eq!(
            store.attach_cluster(owner.clone()),
            Err("peer audit database already attached")
        );
        assert_eq!(store.state(), "faulted");
        assert!(!store.is_available());
        assert!(!store.test_has_resident_keys());
        assert!(store.epoch() > epoch);
        assert!(store
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([74; 32])), false)
            .is_err());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !owner.status().faulted {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn enrollment_export_rejects_uncommitted_learner_and_releases_live_leader_reservation() {
    use crate::cluster::authority::{
        enrollment,
        successor::tests::{candidate, record},
    };
    let cluster = TestCluster::with_root(3, crate::envelope::StorageCipher::default());
    let leader = cluster.leader(&[]);
    let chain = {
        let db = cluster.stores[leader].test_hold_database();
        let tx = db.unchecked_transaction().unwrap();
        authority::runtime::Expected::new(&cluster.configs[leader])
            .persisted(&tx, cluster.identities[leader].verifier(), None)
            .unwrap()
            .chain
            .unwrap()
    };
    let pin = chain.root().summary().unwrap().root_sha384;
    let joining = crate::integrity::Identity::test_cluster_explicit_with_recipient(
        cluster.identities[0].scope(),
        &[4],
        cluster.identities[0].audit_recipient().clone(),
    )
    .remove(0);
    let mut identities = cluster.identities.clone();
    identities.push(joining.clone());
    let previous = chain.verify(&pin).unwrap();
    let proposal = candidate(
        &previous,
        membership::planning::Action::AdmitLearner { node_id: 4 },
        &identities,
    );
    let mut approved = chain;
    approved
        .append(record(&previous, proposal, &identities), &pin)
        .unwrap();
    let manifest = cluster.configs[leader]
        .manifest_with_trust(
            "test-policy",
            cluster.identities[leader].verifier(),
            cluster.identities[leader].audit_recipient().id(),
        )
        .unwrap();
    let request = enrollment::Request::prepare(
        &approved,
        &pin,
        &manifest,
        crate::admission::Binding {
            version: 1,
            kind: crate::admission::Kind::Service,
            scope: joining.scope().into(),
            node_id: 4,
            instance_id: format!("{:032x}", 4),
        },
        &joining,
        600,
    )
    .unwrap();
    let follower = (leader + 1) % 3;
    assert!(cluster.nodes[follower].export_enrollment(&request).is_err());
    assert!(cluster.nodes[leader].export_enrollment(&request).is_err());
    cluster.nodes[leader].barrier(true).unwrap();
    let status = cluster.stores[leader]
        .cluster_membership()
        .unwrap()
        .unwrap();
    assert_eq!(status.authority.unwrap()["revision"], 0);
    assert_eq!(status.configuration["learners"], serde_json::json!([]));
    cluster.stores[leader]
        .audit(&serde_json::json!({"operation":"after_refused_enrollment"}))
        .unwrap();
}
