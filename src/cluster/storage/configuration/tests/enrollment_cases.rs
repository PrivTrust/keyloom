use super::*;
use crate::{
    admission::{Binding, Kind},
    cluster::authority::enrollment::{Enrollment, Request},
};
use std::os::unix::fs::PermissionsExt;
mod activation_cases;

fn chain(f: &Fixture) -> crate::cluster::authority::successor::Chain {
    let inner = f.owner.inner.lock().unwrap();
    let tx = inner.state.unchecked_transaction().unwrap();
    f.owner
        .authority
        .persisted(&tx, f.identity.verifier(), None)
        .unwrap()
        .chain
        .unwrap()
}

#[test]
fn learner_installation_owns_fresh_log_and_refuses_partial_tampered_or_live_opening() {
    use crate::cluster::authority::enrollment::application::installation;
    for count in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let f = Fixture::configured(count, cipher, true);
            std::fs::set_permissions(f._directory.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            f.owner
                .reconcile_peer_authority(&f.configuration().to_raft())
                .unwrap();
            let entry = f.add().entry().unwrap();
            f.durable(&entry, entry.index);
            let token = f.owner.apply_configuration(&entry).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            let chain = chain(&f);
            let request = request(&f, &chain);
            let exported = f.owner.export_enrollment(&request).unwrap();
            let target = Binding {
                version: 1,
                kind: Kind::Service,
                scope: f.joining.scope().into(),
                node_id: f.joining.node_id(),
                instance_id: format!("{:032x}", f.joining.node_id()),
            };
            let registry = opening_registry();
            let image = || {
                Enrollment::parse_verified(
                    &exported.enrollment.encode().unwrap(),
                    &exported.enrollment.digest().unwrap(),
                    f.owner.authority.root_pin().unwrap(),
                    &f.owner.peer_manifest,
                    &target,
                    crate::identity::now(),
                )
                .unwrap()
                .validate_application(
                    &exported.snapshot,
                    &f.joining,
                    &registry,
                    cipher,
                    crate::identity::now(),
                )
                .unwrap()
            };
            let destination = f._directory.path().join("fresh-learner");
            let before = f.persisted();
            if count == 3 && cipher == StorageCipher::default() {
                let insecure = f._directory.path().join("insecure-parent");
                std::fs::create_dir(&insecure).unwrap();
                std::fs::set_permissions(&insecure, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                assert_eq!(
                    image()
                        .prepare_installation(&insecure.join("learner"), &f.joining)
                        .err(),
                    Some("learner directory must be private and owned")
                );
                assert_eq!(std::fs::read_dir(insecure).unwrap().count(), 0);
            }
            assert!(image()
                .prepare_installation(&destination, &f.identity)
                .is_err());
            assert!(!destination.exists());
            if count == 3 && cipher == StorageCipher::default() {
                assert_eq!(
                    image()
                        .prepare_installation_fault(&destination, &f.joining)
                        .err(),
                    Some("injected learner publication failure")
                );
                assert!(!destination.exists());
                let stages: Vec<_> = std::fs::read_dir(f._directory.path())
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| {
                        path.file_name()
                            .unwrap()
                            .to_string_lossy()
                            .starts_with(".keyloom-learner-")
                    })
                    .collect();
                assert_eq!(stages.len(), 1);
                assert!(stages[0].join(crate::quarantine::MARKER).is_file());
                assert!(crate::store::Store::sealed_with_cipher(
                    &stages[0].join("application.sqlite"),
                    &registry,
                    cipher,
                    f.joining.clone()
                )
                .is_err());
            }
            let prepared = image()
                .prepare_installation(&destination, &f.joining)
                .unwrap();
            installation::verify(&prepared.directory, &prepared.pin, &f.joining).unwrap();
            assert_eq!(f.persisted(), before);
            assert!(installation::verify(&prepared.directory, &prepared.pin, &f.identity).is_err());
            let mut wrong_pin = prepared.pin.clone();
            wrong_pin.receipt_sha384 = "f".repeat(96);
            assert!(installation::verify(&prepared.directory, &wrong_pin, &f.joining).is_err());
            assert!(image()
                .prepare_installation(&destination, &f.joining)
                .is_err());
            let log = rusqlite::Connection::open_with_flags(
                prepared.raft_directory.join("raft.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let entries: i64 = log
                .query_row("SELECT count(*) FROM entries", [], |r| r.get(0))
                .unwrap();
            assert_eq!(entries, 0);
            let hard: Vec<u8> = log
                .query_row("SELECT value FROM meta WHERE key='hard'", [], |r| r.get(0))
                .unwrap();
            let hard = crate::cluster::hard_state::open(
                &f.owner.verification().unwrap().trust,
                &prepared.pin.target,
                &prepared.pin.manifest_sha384,
                entry.index,
                &hard,
            )
            .unwrap()
            .state;
            assert_eq!(hard.term, exported.snapshot.get_metadata().term);
            assert_eq!(hard.commit, entry.index);
            assert_eq!(hard.vote, 0);
            let owned: Vec<u8> = log
                .query_row("SELECT value FROM meta WHERE key='identity'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(
                owned,
                crate::admission::raft_identity(
                    f.joining.node_id(),
                    &f.owner.peer_manifest,
                    &target
                )
                .unwrap()
            );
            drop(log);
            assert!(crate::store::Store::sealed_with_cipher(
                &prepared.database,
                &registry,
                cipher,
                f.joining.clone()
            )
            .is_err());
            let original = std::fs::read(&prepared.database).unwrap();
            let sidecar = prepared.database.with_extension("sqlite-wal");
            std::fs::write(&sidecar, b"unexpected journal fixture").unwrap();
            assert!(installation::verify(&prepared.directory, &prepared.pin, &f.joining).is_err());
            std::fs::remove_file(sidecar).unwrap();
            let mut damaged = original.clone();
            let last = damaged.len() - 1;
            damaged[last] ^= 1;
            std::fs::write(&prepared.database, &damaged).unwrap();
            assert!(installation::verify(&prepared.directory, &prepared.pin, &f.joining).is_err());
            std::fs::write(&prepared.database, &original).unwrap();
            let alias = f._directory.path().join("linked-application");
            std::fs::hard_link(&prepared.database, &alias).unwrap();
            assert!(installation::verify(&prepared.directory, &prepared.pin, &f.joining).is_err());
            std::fs::remove_file(alias).unwrap();
            std::fs::set_permissions(&prepared.database, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            assert!(installation::verify(&prepared.directory, &prepared.pin, &f.joining).is_err());
            std::fs::set_permissions(&prepared.database, std::fs::Permissions::from_mode(0o600))
                .unwrap();
            let marker = prepared.directory.join(crate::quarantine::MARKER);
            let archived = prepared.directory.join("archived-staging-marker");
            std::fs::rename(&marker, &archived).unwrap();
            // Even manual quarantine removal cannot turn the version-3 learner
            // anchor into implicit standalone genesis.
            assert!(crate::store::Store::sealed_with_cipher(
                &prepared.database,
                &registry,
                cipher,
                f.joining.clone()
            )
            .is_err());
            std::fs::rename(archived, marker).unwrap();
            installation::verify(&prepared.directory, &prepared.pin, &f.joining).unwrap();
            assert_eq!(std::fs::read(&prepared.database).unwrap(), original);
            assert_eq!(f.persisted(), before);
        }
    }
}
fn request(f: &Fixture, chain: &crate::cluster::authority::successor::Chain) -> Request {
    Request::prepare(
        chain,
        f.owner.authority.root_pin().unwrap(),
        &f.owner.peer_manifest,
        Binding {
            version: 1,
            kind: Kind::Service,
            scope: f.identity.scope().into(),
            node_id: f.joining.node_id(),
            instance_id: format!("{:032x}", f.joining.node_id()),
        },
        &f.joining,
        600,
    )
    .unwrap()
}

#[test]
fn learner_preparation_recovery_reconciles_uncertainty_without_self_authorizing_snapshot_or_vote() {
    use crate::cluster::authority::enrollment::application::installation::{self, recovery};
    for count in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let f = Fixture::configured(count, cipher, true);
            std::fs::set_permissions(f._directory.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            f.owner
                .reconcile_peer_authority(&f.configuration().to_raft())
                .unwrap();
            let entry = f.add().entry().unwrap();
            f.durable(&entry, entry.index);
            let token = f.owner.apply_configuration(&entry).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            let chain = chain(&f);
            let request = request(&f, &chain);
            let exported = f.owner.export_enrollment(&request).unwrap();
            let target = Binding {
                version: 1,
                kind: Kind::Service,
                scope: f.joining.scope().into(),
                node_id: f.joining.node_id(),
                instance_id: format!("{:032x}", f.joining.node_id()),
            };
            let registry = opening_registry();
            let image = || {
                Enrollment::parse_verified(
                    &exported.enrollment.encode().unwrap(),
                    &exported.enrollment.digest().unwrap(),
                    f.owner.authority.root_pin().unwrap(),
                    &f.owner.peer_manifest,
                    &target,
                    crate::identity::now(),
                )
                .unwrap()
                .validate_application(
                    &exported.snapshot,
                    &f.joining,
                    &registry,
                    cipher,
                    crate::identity::now(),
                )
                .unwrap()
            };
            let expected = image().enrollment_pin().unwrap();
            let before = f.persisted();
            let destination = f._directory.path().join("recovered-learner");
            assert_eq!(
                image()
                    .prepare_installation_fault(&destination, &f.joining)
                    .err(),
                Some("injected learner publication failure")
            );
            let stage = std::fs::read_dir(f._directory.path())
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    p.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with(".keyloom-learner-")
                })
                .unwrap();
            let mut wrong = expected.clone();
            wrong.enrollment_sha384 = "f".repeat(96);
            assert!(recovery::reconcile(&stage, &wrong, &f.joining, &registry, cipher).is_err());
            assert!(
                recovery::reconcile(&stage, &expected, &f.identity, &registry, cipher).is_err()
            );
            let recovered =
                recovery::reconcile(&stage, &expected, &f.joining, &registry, cipher).unwrap();
            assert_eq!(
                recovery::reconcile(&stage, &expected, &f.joining, &registry, cipher)
                    .err()
                    .unwrap(),
                "learner preparation is already owned"
            );
            drop(recovered);
            assert!(
                recovery::reconcile(&stage, &expected, &f.joining, &registry, cipher)
                    .unwrap()
                    .publish_expired_for_test(&destination)
                    .is_err()
            );
            assert!(stage.is_dir());
            assert!(!destination.exists());
            let prepared = recovery::reconcile(&stage, &expected, &f.joining, &registry, cipher)
                .unwrap()
                .publish(&destination)
                .unwrap();
            assert!(!stage.exists());
            installation::verify(&prepared.directory, &prepared.pin, &f.joining).unwrap();
            // Reconciliation of an already renamed result is idempotent even
            // after expiry; it does not authorize a new publication or renewal.
            let retried =
                recovery::reconcile(&destination, &expected, &f.joining, &registry, cipher)
                    .unwrap()
                    .publish_expired_for_test(&destination)
                    .unwrap();
            assert_eq!(retried.pin.receipt_sha384, prepared.pin.receipt_sha384);
            assert_eq!(f.persisted(), before);
            if count == 3 && cipher == StorageCipher::default() {
                let late = f._directory.path().join("uncertain-renamed-learner");
                assert_eq!(
                    image()
                        .prepare_installation_post_publish_fault(&late, &f.joining)
                        .err(),
                    Some("injected learner post-rename failure")
                );
                assert!(late.is_dir());
                let recovered =
                    recovery::reconcile(&late, &expected, &f.joining, &registry, cipher).unwrap();
                let pin = recovered.prepared().pin.clone();
                let node = late.join("raft/node.lock");
                let archived = f._directory.path().join("original-held-node-lock");
                std::fs::rename(&node, &archived).unwrap();
                std::fs::copy(&archived, &node).unwrap();
                assert_eq!(
                    recovered.publish(&late).err(),
                    Some("learner recovery lock owner changed")
                );
                std::fs::remove_file(&node).unwrap();
                std::fs::rename(archived, &node).unwrap();
                let recovered =
                    recovery::reconcile(&late, &expected, &f.joining, &registry, cipher).unwrap();
                let db = late.join("application.sqlite");
                let original_db = std::fs::read(&db).unwrap();
                let mut changed = original_db.clone();
                let last = changed.len() - 1;
                changed[last] ^= 1;
                std::fs::write(&db, &changed).unwrap();
                assert!(recovered.publish(&late).is_err());
                std::fs::write(&db, &original_db).unwrap();
                let log = late.join("raft/raft.sqlite");
                let original_log = std::fs::read(&log).unwrap();
                let receipt = late.join("application.admission.json");
                let original_receipt = std::fs::read(&receipt).unwrap();
                for mutation in 0..3 {
                    if mutation == 0 {
                        let conn = rusqlite::Connection::open(&log).unwrap();
                        conn.execute("INSERT INTO entries VALUES(1,x'00')", [])
                            .unwrap();
                    } else if mutation == 1 {
                        let mut substituted = exported.snapshot.clone();
                        substituted.set_data(b"substituted snapshot fixture".to_vec());
                        let conn = rusqlite::Connection::open(&log).unwrap();
                        conn.execute(
                            "UPDATE meta SET value=?1 WHERE key='snapshot'",
                            [substituted.encode_to_vec()],
                        )
                        .unwrap();
                    } else {
                        std::fs::write(&db, &changed).unwrap();
                    }
                    let self_asserted =
                        recovery::resign_receipt_for_test(&late, &f.joining).unwrap();
                    // A valid local receipt can describe its own changed files;
                    // recovery still requires the INDEPENDENT source snapshot.
                    installation::verify(&late, &self_asserted, &f.joining).unwrap();
                    assert!(
                        recovery::reconcile(&late, &expected, &f.joining, &registry, cipher)
                            .is_err()
                    );
                    std::fs::write(&db, &original_db).unwrap();
                    std::fs::write(&log, &original_log).unwrap();
                    std::fs::write(&receipt, &original_receipt).unwrap();
                }
                installation::verify(&late, &pin, &f.joining).unwrap();
                let archived = f._directory.path().join("temporarily-missing-receipt");
                std::fs::rename(&receipt, &archived).unwrap();
                assert!(
                    recovery::reconcile(&late, &expected, &f.joining, &registry, cipher).is_err()
                );
                assert!(!receipt.exists());
                std::fs::rename(archived, &receipt).unwrap();
                recovery::reconcile(&late, &expected, &f.joining, &registry, cipher)
                    .unwrap()
                    .publish(&late)
                    .unwrap();
                assert!(crate::store::Store::sealed_with_cipher(
                    &db,
                    &registry,
                    cipher,
                    f.joining.clone()
                )
                .is_err());
                assert_eq!(f.persisted(), before);
            }
        }
    }
}
#[test]
fn enrollment_export_requires_owned_commit_and_reconciled_authority_without_mutations() {
    for count in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let f = Fixture::configured(count, cipher, true);
            f.owner
                .reconcile_peer_authority(&f.configuration().to_raft())
                .unwrap();
            let packet = f.add();
            // A fully signed approved chain is not proof of committed state.
            let revision =
                serde_json::from_value(serde_json::to_value(&packet).unwrap()["revision"].clone())
                    .unwrap();
            let mut proposed = chain(&f);
            proposed
                .append(revision, f.owner.authority.root_pin().unwrap())
                .unwrap();
            let request = request(&f, &proposed);
            let before = f.persisted();
            assert!(f.owner.export_enrollment(&request).is_err());
            assert_eq!(f.persisted(), before);
            let entry = packet.entry().unwrap();
            f.durable(&entry, entry.index);
            assert!(f.owner.export_enrollment(&request).is_err());
            let token = f.owner.apply_configuration(&entry).unwrap();
            // Durable application without canonical live publication cannot export.
            assert!(f.owner.export_enrollment(&request).is_err());
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            assert!(f.owner.require_runtime_entry(&entry).is_ok());
            let committed = f.persisted();
            let exported = f.owner.export_enrollment(&request).unwrap();
            assert_eq!(f.persisted(), committed);
            assert_eq!(exported.snapshot.get_metadata().index, entry.index);
            let binding = Binding {
                version: 1,
                kind: Kind::Service,
                scope: f.identity.scope().into(),
                node_id: f.joining.node_id(),
                instance_id: format!("{:032x}", f.joining.node_id()),
            };
            let verified = Enrollment::parse_verified(
                &exported.enrollment.encode().unwrap(),
                &exported.enrollment.digest().unwrap(),
                f.owner.authority.root_pin().unwrap(),
                &f.owner.peer_manifest,
                &binding,
                crate::identity::now(),
            )
            .unwrap();
            let payload = verified
                .snapshot_payload(&exported.snapshot, crate::identity::now())
                .unwrap();
            assert!(payload.starts_with(b"SQLite format 3\0"));
            let parse = || {
                Enrollment::parse_verified(
                    &exported.enrollment.encode().unwrap(),
                    &exported.enrollment.digest().unwrap(),
                    f.owner.authority.root_pin().unwrap(),
                    &f.owner.peer_manifest,
                    &binding,
                    crate::identity::now(),
                )
                .unwrap()
            };
            let registry = opening_registry();
            assert!(parse()
                .validate_application(
                    &exported.snapshot,
                    &f.identity,
                    &registry,
                    cipher,
                    crate::identity::now()
                )
                .is_err());
            let other_cipher = match cipher {
                StorageCipher::ChaCha20Poly1305 => StorageCipher::Aes256Gcm,
                StorageCipher::Aes256Gcm => StorageCipher::ChaCha20Poly1305,
            };
            assert!(parse()
                .validate_application(
                    &exported.snapshot,
                    &f.joining,
                    &registry,
                    other_cipher,
                    crate::identity::now()
                )
                .is_err());
            let mut wrong_registry = opening_registry();
            wrong_registry.profiles.pop();
            assert!(parse()
                .validate_application(
                    &exported.snapshot,
                    &f.joining,
                    &wrong_registry,
                    cipher,
                    crate::identity::now()
                )
                .is_err());
            let application = parse()
                .validate_application(
                    &exported.snapshot,
                    &f.joining,
                    &registry,
                    cipher,
                    crate::identity::now(),
                )
                .unwrap();
            application.recheck(crate::identity::now()).unwrap();
            assert!(application.recheck(crate::identity::now() + 901).is_err());
            assert_eq!(f.persisted(), committed);
            if count == 3 && cipher == StorageCipher::default() {
                // A current voter can sign malformed application bytes. Byte
                // authentication alone must never authorize installation.
                let reject_payload = |payload: &[u8]| {
                    let mut snapshot = exported.snapshot.clone();
                    snapshot.set_data(
                        f.identity
                            .seal_capsule_current_with(
                                &f.owner.verification().unwrap().trust,
                                Purpose::Snapshot,
                                entry.index,
                                &bytes(snapshot.get_metadata()).unwrap(),
                                payload,
                            )
                            .unwrap(),
                    );
                    let enrollment = Enrollment::issue(
                        request.clone(),
                        proposed.clone(),
                        &snapshot,
                        &f.identity,
                        f.owner.authority.root_pin().unwrap(),
                        &f.owner.peer_manifest,
                        crate::identity::now(),
                    )
                    .unwrap();
                    let verified = Enrollment::parse_verified(
                        &enrollment.encode().unwrap(),
                        &enrollment.digest().unwrap(),
                        f.owner.authority.root_pin().unwrap(),
                        &f.owner.peer_manifest,
                        &binding,
                        crate::identity::now(),
                    )
                    .unwrap();
                    assert!(verified
                        .snapshot_payload(&snapshot, crate::identity::now())
                        .is_ok());
                    assert!(verified
                        .validate_application(
                            &snapshot,
                            &f.joining,
                            &registry,
                            cipher,
                            crate::identity::now()
                        )
                        .is_err());
                };
                reject_payload(b"authenticated non-SQLite application fixture");
                for mutation in [
                    "DROP TABLE cluster_membership_receipts",
                    "UPDATE cluster_state SET applied=applied+1",
                    "DELETE FROM cluster_membership_receipts",
                    "DELETE FROM profiles",
                ] {
                    let source =
                        crate::integrity::inspection::memory_database(payload.to_vec()).unwrap();
                    let mut modified =
                        crate::integrity::inspection::writable_copy(&source).unwrap();
                    modified.execute_batch(mutation).unwrap();
                    reject_payload(&modified.serialize("main").unwrap());
                }
            }
            {
                let inner = f.owner.inner.lock().unwrap();
                assert!(inner.state.is_autocommit());
            }
            let removal = f
                .packet(Action::RemoveLearner {
                    node_id: f.joining.node_id(),
                })
                .entry()
                .unwrap();
            f.durable(&removal, removal.index);
            let token = f.owner.apply_configuration(&removal).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            let after = f.persisted();
            assert!(f.owner.export_enrollment(&request).is_err());
            assert_eq!(f.persisted(), after);
            assert!(f.owner.inner.lock().unwrap().state.is_autocommit());
        }
    }
}
