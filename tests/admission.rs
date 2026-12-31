//! Disposable guarded-startup fixtures; these tests never initialize over state.
mod common;
use pqc_service::{
    admission::{Guard, Phase},
    audit_receiver::{Limits, Receiver},
    envelope::StorageCipher,
    integrity::{Identity, Purpose},
    local_audit::LocalOutbox,
    profile::Registry,
    store::Store,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn signed_blocked(bytes: &[u8], owner: &Identity, phase: Phase) -> Vec<u8> {
    let mut guard: Guard = serde_json::from_slice(bytes).unwrap();
    guard.content.phase = phase;
    guard.content.revision = 1;
    guard.content.predecessor_sha384 = Some(pqc_service::identity::fingerprint(bytes));
    guard.content.operation_sha384 = Some("a".repeat(96));
    guard.content.authority_epoch = 1;
    let frame = serde_json::to_vec(&("keyloom:component-admission:v1", &guard.content)).unwrap();
    guard.proof = owner.sign(Purpose::TrustTransition, 1, &frame).unwrap();
    serde_json::to_vec(&guard).unwrap()
}
fn registry() -> Registry {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../config/example.json")).unwrap();
    serde_json::from_value(config["registry"].clone()).unwrap()
}
#[test]
fn service_startup_requires_its_guard_before_opening_existing_customer_state() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let root = tempfile::tempdir().unwrap();
        let db = root.path().join("state.sqlite");
        let owner = common::identity(&db);
        let registry = registry();
        drop(
            Store::open_with_cipher(
                &db,
                zeroize::Zeroizing::new([23; 32]),
                &registry,
                cipher,
                owner.clone(),
            )
            .unwrap(),
        );
        let guard = db.with_extension("admission.json");
        let saved_guard = fs::read(&guard).unwrap();
        let saved_db = fs::read(&db).unwrap();
        let saved_anchor = fs::read(db.with_extension("sqlite.lock")).unwrap();
        for phase in [Phase::Quiesced, Phase::Retired] {
            write_private(&guard, &signed_blocked(&saved_guard, &owner, phase));
            assert_eq!(
                Store::sealed_with_cipher(&db, &registry, cipher, owner.clone()).err(),
                Some("component admission is not active")
            );
            assert_eq!(fs::read(&db).unwrap(), saved_db);
        }
        fs::remove_file(&guard).unwrap();
        assert!(Store::sealed_with_cipher(&db, &registry, cipher, owner.clone()).is_err());
        assert!(!guard.exists());
        assert_eq!(fs::read(&db).unwrap(), saved_db);
        write_private(&guard, &saved_guard);
        fs::write(guard.with_extension("pending"), b"interrupted").unwrap();
        assert!(Store::sealed_with_cipher(&db, &registry, cipher, owner.clone()).is_err());
        fs::remove_file(guard.with_extension("pending")).unwrap();
        write_private(
            &db.with_extension("sqlite.lock"),
            format!("keyloom:logical-store:v1:{}\n", owner.scope()).as_bytes(),
        );
        assert!(Store::sealed_with_cipher(&db, &registry, cipher, owner.clone()).is_err());
        assert_eq!(fs::read(&db).unwrap(), saved_db);
        write_private(&db.with_extension("sqlite.lock"), &saved_anchor);
        for suffix in [
            "abort.pending",
            "retirement.pending",
            "retirement-receipt.json",
            "return-plan.json",
            "return-execution.json",
            "return-complete.json",
            "return-invalid.plan.json",
            "return-invalid.execution.json",
            "return-invalid.complete.json",
        ] {
            let lifecycle = guard.with_extension(suffix);
            write_private(&lifecycle, b"unrecognized lifecycle evidence");
            assert!(Store::sealed_with_cipher(&db, &registry, cipher, owner.clone()).is_err());
            assert_eq!(fs::read(&db).unwrap(), saved_db);
            fs::remove_file(&lifecycle).unwrap(); // Disposable fixture only.
        }
        let parsed: Guard = serde_json::from_slice(&saved_guard).unwrap();
        let archive = root.path().join(format!(
            ".keyloom-return-{}-{}.archive",
            "a".repeat(96),
            parsed.content.binding.instance_id
        ));
        fs::create_dir(&archive).unwrap();
        assert!(Store::sealed_with_cipher(&db, &registry, cipher, owner.clone()).is_err());
        fs::remove_dir(&archive).unwrap(); // Disposable fixture only.
        write_private(&guard, &signed_blocked(&saved_guard, &owner, Phase::Active));
        assert!(Store::sealed_with_cipher(&db, &registry, cipher, owner.clone()).is_err());
        write_private(&guard, &saved_guard);
        drop(Store::sealed_with_cipher(&db, &registry, cipher, owner).unwrap());
    }
}
#[test]
fn abandoned_guarded_initialization_never_becomes_implicit_genesis() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("state.sqlite");
    let owner = common::identity(&db);
    let registry = registry();
    drop(
        Store::sealed_with_cipher(&db, &registry, StorageCipher::default(), owner.clone()).unwrap(),
    );
    let guard = fs::read(db.with_extension("admission.json")).unwrap();
    fs::remove_file(&db).unwrap();
    assert!(Store::sealed_with_cipher(&db, &registry, StorageCipher::default(), owner).is_err());
    assert!(!db.exists());
    assert_eq!(
        fs::read(db.with_extension("admission.json")).unwrap(),
        guard
    );
}
#[test]
fn audit_components_refuse_missing_or_signed_non_active_guards_without_mutating_state() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let root = tempfile::tempdir().unwrap();
        let source_dir = root.path().join("source");
        let receiver_dir = root.path().join("receiver");
        fs::create_dir(&source_dir).unwrap();
        fs::create_dir(&receiver_dir).unwrap();
        fs::set_permissions(&source_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&receiver_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let source = common::identity(&source_dir.join("state.sqlite"));
        let db = receiver_dir.join("archive.sqlite");
        let receiver = common::identity(&db);
        let limits = Limits {
            records: 16,
            envelope_bytes: 4 * 1024 * 1024,
        };
        let mut archive =
            Receiver::create(&db, receiver.clone(), source.verifier().clone(), limits).unwrap();
        let archive_id = archive.statistics().unwrap().database_id;
        drop(archive);
        let local_dir = source_dir.join("local");
        let (local, descriptor) = LocalOutbox::create(
            &local_dir,
            source.clone(),
            cipher,
            LocalOutbox::default_limits(),
            Some((receiver.verifier(), &archive_id)),
        )
        .unwrap();
        drop(local);
        let cases: Vec<(PathBuf, PathBuf, Arc<Identity>)> = vec![
            (
                db.with_extension("admission.json"),
                db.clone(),
                receiver.clone(),
            ),
            (
                local_dir.join("denials.admission.json"),
                local_dir.join("denials.json"),
                source.clone(),
            ),
        ];
        for (guard, state, owner) in cases {
            let bytes = fs::read(&guard).unwrap();
            let saved_state = fs::read(&state).unwrap();
            for phase in [Phase::Quiesced, Phase::Retired] {
                write_private(&guard, &signed_blocked(&bytes, &owner, phase));
                if state == db {
                    assert!(Receiver::open(
                        &db,
                        receiver.clone(),
                        source.verifier().clone(),
                        limits
                    )
                    .is_err());
                } else {
                    assert!(LocalOutbox::open(
                        &descriptor,
                        source.clone(),
                        cipher,
                        Some((receiver.verifier(), &archive_id))
                    )
                    .is_err());
                }
                assert_eq!(fs::read(&state).unwrap(), saved_state);
            }
            fs::remove_file(&guard).unwrap();
            if state == db {
                assert!(
                    Receiver::open(&db, receiver.clone(), source.verifier().clone(), limits)
                        .is_err()
                );
            } else {
                assert!(LocalOutbox::open(
                    &descriptor,
                    source.clone(),
                    cipher,
                    Some((receiver.verifier(), &archive_id))
                )
                .is_err());
            }
            assert!(!guard.exists());
            assert_eq!(fs::read(&state).unwrap(), saved_state);
            write_private(&guard, &bytes);
        }
        drop(Receiver::open(&db, receiver.clone(), source.verifier().clone(), limits).unwrap());
        drop(
            LocalOutbox::open(
                &descriptor,
                source,
                cipher,
                Some((receiver.verifier(), &archive_id)),
            )
            .unwrap(),
        );
    }
}
