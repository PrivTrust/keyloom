use super::*;
use crate::{
    cluster::{authority::application, membership::planning::Action},
    envelope::StorageCipher,
    integrity::{Identity, Purpose},
};

// Model a fully authenticated retained history. This helper is not an online
// approval route and does not assert that a production quorum committed it.
fn snapshot_removing_first_node(cluster: &TestCluster) -> raft::eraftpb::Snapshot {
    let source = ConnectionForTest::open_with_flags(
        cluster.configs[0].directory.join("state.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut model = ConnectionForTest::open_in_memory().unwrap();
    rusqlite::backup::Backup::new(&source, &mut model)
        .unwrap()
        .run_to_completion(128, Duration::ZERO, None)
        .unwrap();
    let mut identities = cluster.identities.clone();
    identities.push(
        Identity::test_cluster_explicit_with_recipient(
            cluster.identities[0].scope(),
            &[4],
            cluster.identities[0].audit_recipient().clone(),
        )
        .remove(0),
    );
    let pin = &cluster.configs[0].authority.as_ref().unwrap().root_sha384;
    let term = cluster.nodes[0].status().term.max(2) + 1;
    let mut final_entry = Entry::default();
    for (index, action) in [
        Action::AdmitLearner { node_id: 4 },
        Action::EnterJoint {
            voters: vec![2, 3, 4],
        },
        Action::LeaveJoint {},
    ]
    .into_iter()
    .enumerate()
    {
        model.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut input = application::tests::input(&model, pin, &identities, action);
        input.raft_term = term;
        let packet = application::Prepared::prepare_in_model(
            &model,
            pin,
            &identities[if index == 2 { 3 } else { 0 }],
            input,
        )
        .unwrap();
        final_entry = packet.entry().unwrap();
        application::Prepared::apply_committed_in(&model, pin, &final_entry).unwrap();
        model.execute_batch("COMMIT").unwrap();
    }
    model.execute_batch("BEGIN DEFERRED").unwrap();
    let (current, _) = application::committed_state(&model, pin).unwrap();
    let mut snapshot = raft::eraftpb::Snapshot::default();
    snapshot.mut_metadata().index = final_entry.index;
    snapshot.mut_metadata().term = final_entry.term;
    snapshot.mut_metadata().set_conf_state(
        membership::Applied::load(&model)
            .unwrap()
            .configuration()
            .to_raft(),
    );
    snapshot.set_data(
        identities[1]
            .seal_capsule_current_with(
                current.verifier(),
                Purpose::Snapshot,
                final_entry.index,
                &prost::Message::encode_to_vec(snapshot.get_metadata()),
                &model.serialize("main").unwrap(),
            )
            .unwrap(),
    );
    snapshot
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_removal_snapshot_stops_worker_and_drains_resident_keys() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut cluster = TestCluster::with_root(3, cipher);
        let leader = cluster.leader(&[]);
        cluster.stores[leader]
            .prepare_unseal(Box::new(zeroize::Zeroizing::new([73; 32])), true)
            .unwrap();
        cluster.stores[leader].activate().unwrap();
        for index in 0..3 {
            cluster.sync(index);
            if index != leader {
                cluster.stores[index]
                    .prepare_unseal(Box::new(zeroize::Zeroizing::new([73; 32])), false)
                    .unwrap();
                cluster.stores[index].activate().unwrap();
            }
        }
        cluster.sync(0);
        let snapshot = snapshot_removing_first_node(&cluster);
        let applied = snapshot.get_metadata().index;
        let term = snapshot.get_metadata().term;
        let store = Arc::try_unwrap(cluster.stores.remove(0)).ok().unwrap();
        let app = Arc::new(crate::api::App {
            identities: Default::default(),
            registry: cluster.registry.clone(),
            store,
            principals: Vec::new(),
            capacity: Arc::new(tokio::sync::Semaphore::new(4)),
            http_capacity: Arc::new(tokio::sync::Semaphore::new(8)),
            operation_lock: Default::default(),
        });
        let (entered, private_started) = mpsc::sync_channel(1);
        let (release, private_resume) = mpsc::sync_channel(1);
        let private_app = app.clone();
        let private = std::thread::spawn(move || {
            private_app
                .operation_lock
                .run(&private_app.store, None, false, || {
                    assert!(private_app.store.test_has_resident_keys());
                    entered.send(()).unwrap();
                    private_resume
                        .recv_timeout(Duration::from_secs(20))
                        .unwrap();
                    assert!(private_app.store.test_has_resident_keys());
                })
                .unwrap();
        });
        private_started
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        start_monitor(&app);
        let node = &cluster.nodes[0];
        let authority = node.key_preparation.observe_authority().unwrap().view;
        let mut message = Message::default();
        message.set_msg_type(raft::eraftpb::MessageType::MsgSnapshot);
        message.from = 2;
        message.to = 1;
        message.term = term;
        message.set_snapshot(snapshot);
        let memory = Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap();
        node.events
            .try_send(Event::Message(Box::new(message), 0, memory, authority))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !node.status().faulted || app.store.state() != "faulted" {
            assert!(
                Instant::now() < deadline,
                "removed worker did not close admission"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!node.status().key_ready);
        assert!(!node.status().is_leader);
        assert!(!app.store.is_available());
        assert!(
            app.store.test_has_resident_keys(),
            "keys were cleared before private work drained"
        );
        assert!(node.barrier(true).is_err());
        release.send(()).unwrap();
        private.join().unwrap();
        while app.store.test_has_resident_keys()
            || !app.store.denial_collector().pending().iter().any(|count| {
                count.plane == crate::denial_audit::Plane::System
                    && count.kind == crate::denial_audit::Kind::FaultSeal
                    && count.count == 1
            })
        {
            assert!(
                Instant::now() < deadline,
                "removed member retained resident keys after draining"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let db = ConnectionForTest::open_with_flags(
            cluster.configs[0].directory.join("state.sqlite"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let actual: i64 = db
            .query_row("SELECT applied FROM cluster_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(actual as u64, applied);
        let tx = db.unchecked_transaction().unwrap();
        let (current, _) = application::committed_state(
            &tx,
            &cluster.configs[0].authority.as_ref().unwrap().root_sha384,
        )
        .unwrap();
        assert_eq!(current.verifier().node_ids(), [2, 3, 4].into());
        assert!(app.store.activate().is_err());
    }
}
