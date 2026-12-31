use super::*;

#[test]
fn snapshot_progress_rejects_regression_excess_and_same_index_forks() {
    let stamp = |sequence, digest: &str| crate::state::Stamp {
        sequence,
        digest: digest.into(),
    };
    let prior = stamp(12, "current");
    for (incoming, applied) in [
        (stamp(11, "regressed"), 21),
        (stamp(14, "excess"), 21),
        (stamp(12, "fork"), 20),
        (stamp(13, "future"), 20),
        (prior.clone(), 19),
    ] {
        assert!(Persistent::validate_snapshot_progress(&prior, &incoming, 20, applied).is_err());
    }
    Persistent::validate_snapshot_progress(&prior, &prior, 20, 20).unwrap();
    Persistent::validate_snapshot_progress(&prior, &stamp(13, "next"), 20, 21).unwrap();
    Persistent::validate_snapshot_progress(&prior, &prior, 20, 21).unwrap();
}

fn joint_replacement(f: &Fixture) -> Entry {
    f.owner
        .reconcile_peer_authority(&f.configuration().to_raft())
        .unwrap();
    for action in [
        Action::AdmitLearner { node_id: 4 },
        Action::EnterJoint {
            voters: vec![2, 3, 4],
        },
    ] {
        let entry = f.packet(action).entry().unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
    }
    f.packet_with(Action::LeaveJoint {}, &f.joining)
        .entry()
        .unwrap()
}

#[test]
fn own_removal_closes_live_views_at_commit_and_cannot_be_republished() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let f = Fixture::new(3, cipher);
        let entry = joint_replacement(&f);
        let handle = f.owner.peer_authority();
        let captured = handle.capture(2).unwrap();
        let application = f.owner.application_view();
        // The model entry establishes no online administrative permission.
        assert!(f.owner.require_runtime_entry(&entry).is_err());
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        assert!(
            handle.current().is_err(),
            "removal retained live publication"
        );
        assert!(captured.revalidate().is_err());
        assert!(application
            .verification(Instant::now() + Duration::from_secs(1))
            .is_err());
        let actual = token.configuration();
        let receipt = f.owner.publish_configuration(token, &actual).unwrap();
        assert_eq!(
            f.owner
                .configuration_outcome(receipt.operation_id())
                .unwrap(),
            Some(receipt)
        );
        assert!(handle.current().is_err());
        assert!(f.owner.reconcile_peer_authority(&actual).is_err());
        assert!(f.owner.transport_config(f.config.clone()).is_err());
        assert!(f.owner.commit_to(entry.index).is_err());
        assert!(f.owner.compact().is_err());
        assert!(f.owner.apply(entry.index + 1, None).is_err());
        assert!(application
            .observe(Instant::now() + Duration::from_secs(1), || Ok(()))
            .is_err());
        assert!(handle.current().is_err());
        assert_eq!(f.configuration().to_raft().voters, vec![2, 3, 4]);
    }
}

#[test]
fn other_member_removal_suspends_captures_until_exact_owned_publication() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let f = Fixture::new(3, cipher);
        f.owner
            .reconcile_peer_authority(&f.configuration().to_raft())
            .unwrap();
        let entry = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        let before = token.configuration();
        f.owner.publish_configuration(token, &before).unwrap();
        let handle = f.owner.peer_authority();
        let captured = handle.capture(2).unwrap();
        let observation = handle.observe().unwrap();
        let entry = f
            .packet(Action::RemoveLearner { node_id: 4 })
            .entry()
            .unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        assert!(handle.current().is_err());
        assert!(captured.revalidate().is_err());
        assert!(observation.revalidate().is_err());
        assert!(f.owner.publish_configuration(token, &before).is_err());
        assert!(handle.current().is_err());
        let token = f.owner.apply_configuration(&entry).unwrap();
        let after = token.configuration();
        f.owner.publish_configuration(token, &after).unwrap();
        let current = handle.current().unwrap();
        current.require_member(1, true).unwrap();
        assert!(current.require_member(4, false).is_err());
        assert!(f
            .joining
            .sign_current_with(&current.trust, Purpose::MembershipPossession, 2, b"retired")
            .is_err());
        assert!(f.owner.require_live_membership().is_ok());
        handle.capture(2).unwrap().revalidate().unwrap();
    }
}

#[test]
fn failed_own_removal_commit_closes_owner_without_fabricating_a_receipt() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let f = Fixture::new(3, cipher);
        let entry = joint_replacement(&f);
        let before = f.persisted();
        let prior_memory = f.configuration();
        let view = f.owner.application_view();
        let handle = f.owner.peer_authority();
        f.durable(&entry, entry.index);
        f.owner
            .inner
            .lock()
            .unwrap()
            .state
            .commit_hook(Some(|| true))
            .unwrap();
        assert!(f.owner.apply_configuration(&entry).is_err());
        f.owner
            .inner
            .lock()
            .unwrap()
            .state
            .commit_hook(None::<fn() -> bool>)
            .unwrap();
        assert_eq!(f.persisted(), before);
        assert_eq!(f.configuration(), prior_memory);
        assert!(handle.current().is_err());
        assert!(view
            .verification(Instant::now() + Duration::from_secs(1))
            .is_err());
        assert!(f.owner.apply_configuration(&entry).is_err());
        assert!(f
            .owner
            .reconcile_peer_authority(&prior_memory.to_raft())
            .is_err());
    }
}

fn removal_snapshot(f: &Fixture, entry: &Entry) -> Snapshot {
    let mut model = Connection::open_in_memory().unwrap();
    {
        let inner = f.owner.inner.lock().unwrap();
        rusqlite::backup::Backup::new(&inner.state, &mut model)
            .unwrap()
            .run_to_completion(128, Duration::ZERO, None)
            .unwrap();
    }
    model.execute_batch("BEGIN IMMEDIATE").unwrap();
    application::Prepared::apply_committed_in(&model, f.owner.authority.root_pin().unwrap(), entry)
        .unwrap();
    model.execute_batch("COMMIT; BEGIN DEFERRED").unwrap();
    let (effective, _) =
        application::committed_state(&model, f.owner.authority.root_pin().unwrap()).unwrap();
    let mut snapshot = Snapshot::default();
    snapshot.mut_metadata().index = entry.index;
    snapshot.mut_metadata().term = entry.term;
    snapshot.mut_metadata().set_conf_state(
        crate::cluster::membership::Applied::load(&model)
            .unwrap()
            .configuration()
            .to_raft(),
    );
    snapshot.set_data(
        f.joining
            .seal_capsule_current_with(
                effective.verifier(),
                Purpose::Snapshot,
                entry.index,
                &bytes(snapshot.get_metadata()).unwrap(),
                &model.serialize("main").unwrap(),
            )
            .unwrap(),
    );
    snapshot
}

#[test]
fn unauthenticated_removal_snapshot_preserves_live_owner() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let f = Fixture::new(3, cipher);
        let entry = joint_replacement(&f);
        let mut snapshot = removal_snapshot(&f, &entry);
        let before = f.persisted();
        let handle = f.owner.peer_authority();
        let captured = handle.capture(2).unwrap();
        let last = snapshot.data.len() - 1;
        snapshot.mut_data()[last] ^= 1;
        assert!(f.owner.stage_snapshot(&snapshot).is_err());
        assert_eq!(f.persisted(), before);
        f.owner.require_live_membership().unwrap();
        captured.revalidate().unwrap();
        handle.current().unwrap();
    }
}

#[test]
fn removal_snapshot_closes_owner_before_copy_and_never_reopens_it() {
    for fail_copy in [false, true] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let f = Fixture::new(3, cipher);
            let entry = joint_replacement(&f);
            let snapshot = removal_snapshot(&f, &entry);
            let before = f.persisted();
            let view = f.owner.application_view();
            let handle = f.owner.peer_authority();
            let staged = f.owner.stage_snapshot(&snapshot).unwrap();
            let result = f.owner.install_staged_with(&snapshot, staged, || {
                assert!(handle.current().is_err());
                assert!(view
                    .verification(Instant::now() + Duration::from_secs(1))
                    .is_err());
                if fail_copy {
                    Err("injected removal snapshot copy failure")
                } else {
                    Ok(())
                }
            });
            if fail_copy {
                assert!(result.is_err());
                assert_eq!(f.persisted(), before);
            } else {
                result.unwrap();
                assert_eq!(f.persisted().1, before.1 + 1);
            }
            assert!(handle.current().is_err());
            assert!(f.owner.require_live_membership().is_err());
            assert!(f.owner.stage_snapshot(&snapshot).is_err());
            assert!(f
                .owner
                .reconcile_peer_authority(&f.configuration().to_raft())
                .is_err());
            assert!(f.owner.commit_to(entry.index).is_err());
        }
    }
}
