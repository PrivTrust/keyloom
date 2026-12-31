use super::*;
use publication::service::{Certificate, LocalRole};
use std::os::unix::fs::OpenOptionsExt;

#[test]
fn role_certificate_checks_mutable_floor_file_instance_promotion_and_removal_without_serving() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut f = Fixture::configured(3, cipher, true);
        std::fs::set_permissions(f._directory.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        f.owner
            .reconcile_peer_authority(&f.configuration().to_raft())
            .unwrap();
        let before_head = {
            let inner = f.owner.inner.lock().unwrap();
            let tx = inner.state.unchecked_transaction().unwrap();
            inner.verification.verify(&tx).unwrap()
        };
        let before_image = {
            let mut inner = f.owner.inner.lock().unwrap();
            inner.state.serialize("main").unwrap().to_vec()
        };
        let entry = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        let chain = chain(&f);
        let request = request(&f, &chain);
        let export = f.owner.export_enrollment(&request).unwrap();
        let binding = Binding {
            version: 1,
            kind: Kind::Service,
            scope: f.joining.scope().into(),
            node_id: 4,
            instance_id: format!("{:032x}", 4),
        };
        let registry = opening_registry();
        let image = Enrollment::parse_verified(
            &export.enrollment.encode().unwrap(),
            &export.enrollment.digest().unwrap(),
            f.owner.authority.root_pin().unwrap(),
            &f.owner.peer_manifest,
            &binding,
            crate::identity::now(),
        )
        .unwrap()
        .validate_application(
            &export.snapshot,
            &f.joining,
            &registry,
            cipher,
            crate::identity::now(),
        )
        .unwrap();
        let expected = image.enrollment_pin().unwrap();
        let original = image
            .prepare_installation(
                &f._directory.path().join("original-service-proof"),
                &f.joining,
            )
            .unwrap();
        let pending = recovery::reconcile(
            &original.directory,
            &expected,
            &f.joining,
            &registry,
            cipher,
        )
        .unwrap()
        .activation_request(&f.joining)
        .unwrap();
        let grant = f.owner.authorize_learner(pending.request()).unwrap();
        let refresh = pending
            .accept(&grant.encode().unwrap(), crate::identity::now())
            .unwrap()
            .snapshot_request(&f.joining)
            .unwrap();
        let snapshot = f.owner.export_enrollment(refresh.request()).unwrap();
        let published = refresh
            .accept(snapshot, &f.joining, &registry, cipher)
            .unwrap()
            .publish(&f._directory.path().join("role-service-root"), &f.joining)
            .unwrap();
        let mut config = f.config.clone();
        config.node_id = 4;
        config.directory = published.root.raft_directory.clone();
        let identity_policy = "a".repeat(96);
        let certificate = Certificate::load(
            &published.root.database,
            &published.root.pin,
            &f.joining,
            &config,
        )
        .unwrap();
        assert_eq!(certificate.binding(), &binding);
        let read = || {
            rusqlite::Connection::open_with_flags(
                &published.root.database,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .unwrap()
        };
        let local_identity = f.joining.clone();
        let inspect = || {
            let db = read();
            let tx = db.unchecked_transaction().unwrap();
            certificate.verify_application(&tx, &local_identity, &config)
        };
        let observation = inspect().unwrap();
        assert_eq!(observation.role(), LocalRole::Learner);
        assert_eq!(observation.applied_index(), entry.index);
        assert_eq!(observation.membership_revision(), 1);
        assert_eq!(observation.config().peers.len(), 4);
        assert!(observation.config().peers.iter().any(|peer| peer.id == 4));
        let cache = {
            let db = read();
            let tx = db.unchecked_transaction().unwrap();
            certificate
                .opening_cache(&tx, &f.joining, &config, &identity_policy)
                .unwrap()
                .0
        };
        let next_noop_floor = {
            let db = read();
            let tx = db.unchecked_transaction().unwrap();
            let stamp = cache.verify(&tx).unwrap().stamp();
            let next = cache
                .as_ref()
                .clone()
                .with_source_minimum(stamp, entry.index + 1);
            assert!(next.verify(&tx).is_err());
            next
        };
        assert!(certificate
            .verify_application(&read(), &f.joining, &config)
            .is_err());
        assert!(Certificate::load(
            &published.root.database,
            &published.root.pin,
            &f.identity,
            &config
        )
        .is_err());
        let mut wrong = published.root.pin.clone();
        wrong.receipt_sha384 = "f".repeat(96);
        assert!(Certificate::load(&published.root.database, &wrong, &f.joining, &config).is_err());
        let copy = f._directory.path().join("copied-service-data.sqlite");
        std::fs::copy(&published.root.database, &copy).unwrap();
        let db = rusqlite::Connection::open_with_flags(
            &copy,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let tx = db.unchecked_transaction().unwrap();
        assert!(certificate
            .verify_application(&tx, &f.joining, &config)
            .is_err());
        drop(tx);
        drop(db);
        let pristine = std::fs::read(&published.root.database).unwrap();
        {
            let db = rusqlite::Connection::open(&published.root.database).unwrap();
            db.execute_batch("DROP INDEX nonce_unique").unwrap();
        }
        assert!(inspect().is_err());
        std::fs::write(&published.root.database, &pristine).unwrap();
        // Applied progress can advance on a no-op without changing logical state.
        {
            let db = rusqlite::Connection::open(&published.root.database).unwrap();
            db.execute("UPDATE cluster_state SET applied=applied+1", [])
                .unwrap();
        }
        assert_eq!(inspect().unwrap().applied_index(), entry.index + 1);
        {
            let db = read();
            let tx = db.unchecked_transaction().unwrap();
            next_noop_floor.verify(&tx).unwrap();
        }
        assert!(publication::verify(
            &published.root.directory,
            &published.root.pin,
            &f.joining,
            &registry,
            cipher
        )
        .is_err());
        std::fs::write(&published.root.database, &pristine).unwrap();
        // A cryptographically valid SAME-SEQUENCE alternative must still fail
        // the independently source-attested head, even with valid membership.
        {
            let mut db = rusqlite::Connection::open(&published.root.database).unwrap();
            let tx = db.transaction().unwrap();
            tx.execute(
                "UPDATE logical_state SET head=?1",
                [serde_json::to_string(&before_head).unwrap()],
            )
            .unwrap();
            tx.execute("UPDATE profiles SET definition_sha384=?1 WHERE id=(SELECT id FROM profiles ORDER BY id LIMIT 1)",["d".repeat(96)]).unwrap();
            let current = f.owner.verification().unwrap();
            crate::state::advance_with_trust(&tx, &f.identity, &current.trust, &before_head)
                .unwrap();
            crate::cluster::authority::runtime::Expected::new(&f.config)
                .persisted(&tx, f.identity.verifier(), None)
                .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            inspect().err(),
            Some("role application predates or forks source-attested logical minimum")
        );
        {
            let db = read();
            let tx = db.unchecked_transaction().unwrap();
            assert_eq!(
                cache.verify(&tx).err(),
                Some("cached source-attested application minimum mismatch")
            );
        }
        std::fs::write(&published.root.database, &pristine).unwrap();
        std::fs::write(&published.root.database, &before_image).unwrap();
        assert!(inspect().is_err());
        std::fs::write(&published.root.database, &pristine).unwrap();
        let promotion = f
            .packet(Action::EnterJoint {
                voters: vec![1, 2, 4],
            })
            .entry()
            .unwrap();
        f.durable(&promotion, promotion.index);
        let token = f.owner.apply_configuration(&promotion).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        let source = || {
            let mut inner = f.owner.inner.lock().unwrap();
            inner.state.serialize("main").unwrap().to_vec()
        };
        std::fs::write(&published.root.database, source()).unwrap();
        assert_eq!(inspect().unwrap().role(), LocalRole::Voter);
        let leave = f.packet(Action::LeaveJoint {}).entry().unwrap();
        f.durable(&leave, leave.index);
        let token = f.owner.apply_configuration(&leave).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        let replacement = crate::integrity::Identity::test_cluster_explicit_with_recipient(
            f.identity.scope(),
            &[5],
            f.identity.audit_recipient().clone(),
        )
        .remove(0);
        let target_identity = f.joining.clone();
        f.joining = replacement;
        let add = f.add().entry().unwrap();
        f.durable(&add, add.index);
        let token = f.owner.apply_configuration(&add).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        f.joining = target_identity;
        for action in [
            Action::EnterJoint {
                voters: vec![1, 2, 5],
            },
            Action::LeaveJoint {},
        ] {
            let entry = f.packet(action).entry().unwrap();
            f.durable(&entry, entry.index);
            let token = f.owner.apply_configuration(&entry).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
        }
        let removed = {
            let mut inner = f.owner.inner.lock().unwrap();
            inner.state.serialize("main").unwrap().to_vec()
        };
        std::fs::write(&published.root.database, removed).unwrap();
        // Persisting an authenticated removal is distinct from authorizing the
        // removed member to open or serve that resulting application.
        {
            let db = read();
            let tx = db.unchecked_transaction().unwrap();
            let (state, applied) = certificate.verify_state(&tx, &f.joining, &config).unwrap();
            assert!(applied > entry.index);
            assert!(state.require_local(&tx, &f.joining).is_err());
            assert!(certificate.verify_state(&tx, &f.identity, &config).is_err());
        }
        assert!(inspect().is_err());
        std::fs::write(&published.root.database, &pristine).unwrap();
        let db = rusqlite::Connection::open(&published.root.database).unwrap();
        let tx = db.unchecked_transaction().unwrap();
        assert!(certificate
            .verify_application(&tx, &f.identity, &config)
            .is_err());
        drop(tx);
        drop(db);
        let saved = f._directory.path().join("saved-service-application");
        std::fs::rename(&published.root.database, &saved).unwrap();
        std::os::unix::fs::symlink(&saved, &published.root.database).unwrap();
        assert!(Certificate::load(
            &published.root.database,
            &published.root.pin,
            &f.joining,
            &config
        )
        .is_err());
        assert!(rusqlite::Connection::open_with_flags(
            &published.root.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW
        )
        .is_err());
        std::fs::remove_file(&published.root.database).unwrap();
        std::fs::rename(saved, &published.root.database).unwrap();
        assert!(crate::store::Store::sealed_with_cipher(
            &published.root.database,
            &registry,
            cipher,
            f.joining.clone()
        )
        .is_err());

        let load = || {
            Certificate::load(
                &published.root.database,
                &published.root.pin,
                &f.joining,
                &config,
            )
            .unwrap()
        };
        let policies = || publication::service::opening::Policies {
            cluster: "configuration-owner-test",
            identity_sha384: &identity_policy,
        };
        let before_opening = std::fs::read(&published.root.database).unwrap();
        let original_log = std::fs::read(config.directory.join("raft.sqlite")).unwrap();
        let log_meta = || {
            let log = rusqlite::Connection::open_with_flags(
                config.directory.join("raft.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .unwrap();
            let mut query = log
                .prepare("SELECT key,value FROM meta ORDER BY key")
                .unwrap();
            query
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let original_meta = log_meta();
        let lock = |path: &std::path::Path| {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            file.try_lock_exclusive()?;
            Ok::<_, std::io::Error>(file)
        };
        assert_eq!(
            load()
                .prepare_opening(
                    config.clone(),
                    &registry,
                    cipher,
                    f.joining.clone(),
                    publication::service::opening::Policies {
                        cluster: "different-configured-cluster-policy",
                        identity_sha384: &identity_policy,
                    },
                )
                .err(),
            Some("role opening policy differs from enrolled cluster manifest")
        );
        assert_eq!(
            load()
                .prepare_opening(
                    config.clone(),
                    &registry,
                    cipher,
                    f.joining.clone(),
                    publication::service::opening::Policies {
                        cluster: "configuration-owner-test",
                        identity_sha384: &"b".repeat(96),
                    },
                )
                .err(),
            Some("loaded identity policy differs from authority state")
        );
        assert_eq!(
            std::fs::read(&published.root.database).unwrap(),
            before_opening
        );
        {
            let log = rusqlite::Connection::open(config.directory.join("raft.sqlite")).unwrap();
            log.execute_batch("DROP TABLE entries").unwrap();
        }
        let broken_log = std::fs::read(config.directory.join("raft.sqlite")).unwrap();
        assert_eq!(
            load()
                .prepare_opening(
                    config.clone(),
                    &registry,
                    cipher,
                    f.joining.clone(),
                    policies(),
                )
                .err(),
            Some("inspection Raft schema mismatch")
        );
        assert_eq!(
            std::fs::read(config.directory.join("raft.sqlite")).unwrap(),
            broken_log
        );
        std::fs::write(config.directory.join("raft.sqlite"), &original_log).unwrap();
        {
            let competitor = lock(&config.directory.join("node.lock")).unwrap();
            assert!(load()
                .prepare_opening(
                    config.clone(),
                    &registry,
                    cipher,
                    f.joining.clone(),
                    policies(),
                )
                .is_err());
            assert_eq!(
                std::fs::read(&published.root.database).unwrap(),
                before_opening
            );
            drop(competitor);
        }
        let opening = load()
            .prepare_opening(
                config.clone(),
                &registry,
                cipher,
                f.joining.clone(),
                policies(),
            )
            .unwrap();
        assert_eq!(opening.observe().unwrap().role(), LocalRole::Learner);
        assert_eq!(opening.pending_store().state(), "sealed");
        assert!(!opening.pending_store().is_available());
        assert_eq!(
            opening
                .pending_store()
                .prepare_unseal(Box::new(zeroize::Zeroizing::new([7; 32])), false,),
            Err("cluster custody requires an attached consensus owner")
        );
        for path in [
            published.root.database.with_extension("sqlite.lock"),
            config.directory.join("node.lock"),
        ] {
            assert!(lock(&path).is_err());
            let saved_lock = path.with_extension("saved-lock");
            let bytes = std::fs::read(&path).unwrap();
            std::fs::rename(&path, &saved_lock).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(opening.observe().is_err());
            std::fs::remove_file(&path).unwrap();
            std::fs::rename(&saved_lock, &path).unwrap();
        }
        assert!(load()
            .prepare_opening(
                config.clone(),
                &registry,
                cipher,
                f.joining.clone(),
                policies(),
            )
            .is_err());
        assert!(crate::quarantine::reject(&published.root.database).is_err());
        let marker = published.root.directory.join(crate::quarantine::MARKER);
        let saved_marker = published.root.directory.join("saved-quarantine-marker");
        std::fs::rename(&marker, &saved_marker).unwrap();
        assert!(opening.observe().is_err());
        std::fs::rename(&saved_marker, &marker).unwrap();
        assert_eq!(log_meta(), original_meta);
        let log = opening.pending_log();
        assert_eq!(log.applied(), entry.index);
        let effective = log.transport_config(config.clone()).unwrap();
        assert_eq!(effective.peers.len(), 4);
        assert!(effective.peers.iter().any(|peer| peer.id == 4));
        let mut older = raft::eraftpb::Snapshot::default();
        older
            .mut_metadata()
            .set_conf_state(raft::eraftpb::ConfState {
                voters: vec![1, 2, 3],
                ..Default::default()
            });
        older.set_data(
            f.identity
                .seal_capsule(
                    crate::integrity::Purpose::Snapshot,
                    0,
                    &older.get_metadata().encode_to_vec(),
                    &before_image,
                )
                .unwrap(),
        );
        assert_eq!(
            Persistent::snapshot_payload_with(&log.verification().unwrap().trust, &older, true)
                .unwrap(),
            before_image
        );
        let old_application =
            crate::integrity::inspection::memory_database(before_image.clone()).unwrap();
        log.authority
            .persisted(&old_application, &log.seed, None)
            .unwrap();
        assert_eq!(
            log.install(&older),
            Err("membership chain would roll back known authority")
        );
        assert_eq!(log.applied(), entry.index);
        let previous_term = log.term(entry.index).unwrap();
        let next_term = log.initial_state().unwrap().hard_state.term + 1;
        let mut raw = raft::RawNode::new(
            &raft::Config {
                id: 4,
                applied: entry.index,
                ..Default::default()
            },
            log.clone(),
            &slog::Logger::root(slog::Discard, slog::o!()),
        )
        .unwrap();
        raw.step(raft::eraftpb::Message {
            msg_type: raft::eraftpb::MessageType::MsgAppend as i32,
            from: 1,
            to: 4,
            term: next_term,
            index: entry.index,
            log_term: previous_term,
            commit: entry.index + 1,
            entries: vec![raft::eraftpb::Entry {
                term: next_term,
                index: entry.index + 1,
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
        let mut ready = raw.ready();
        log.persist(&ready).unwrap();
        let committed = ready.take_committed_entries();
        let mut count = committed.len();
        for entry in committed {
            log.apply(entry.index, None).unwrap().unwrap();
        }
        let mut light = raw.advance(ready);
        if let Some(commit) = light.commit_index() {
            log.commit_to(commit).unwrap();
        }
        let committed = light.take_committed_entries();
        count += committed.len();
        for entry in committed {
            log.apply(entry.index, None).unwrap().unwrap();
        }
        raw.advance_apply();
        assert_eq!(count, 1);
        drop(raw);
        assert_eq!(opening.observe().unwrap().applied_index(), entry.index + 1);
        drop(opening);
        let reopened = load()
            .prepare_opening(
                config.clone(),
                &registry,
                cipher,
                f.joining.clone(),
                policies(),
            )
            .unwrap();
        assert_eq!(reopened.observe().unwrap().role(), LocalRole::Learner);
        assert_eq!(reopened.pending_log().applied(), entry.index + 1);
        reopened.pending_log().force_compaction_for_test().unwrap();
        drop(reopened);
        let compacted = load()
            .prepare_opening(
                config.clone(),
                &registry,
                cipher,
                f.joining.clone(),
                policies(),
            )
            .unwrap();
        assert_eq!(
            compacted.observe().unwrap().applied_index(),
            entry.index + 1
        );
        assert_eq!(
            compacted
                .pending_log()
                .initial_state()
                .unwrap()
                .conf_state
                .learners,
            vec![4]
        );
        assert!(crate::quarantine::reject(&published.root.database).is_err());
        drop(compacted);
    }
}
