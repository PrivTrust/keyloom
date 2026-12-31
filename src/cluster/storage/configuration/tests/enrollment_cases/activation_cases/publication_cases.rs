use super::*;
use activation::snapshot::publication;
mod service_activation_cases;
mod service_cases;

#[test]
fn current_root_publication_recovers_both_sides_of_rename_without_overwrite_or_runtime_rights() {
    let cipher = StorageCipher::default();
    let f = Fixture::configured(3, cipher, true);
    std::fs::set_permissions(f._directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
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
    let export = f.owner.export_enrollment(&request).unwrap();
    let target = Binding {
        version: 1,
        kind: Kind::Service,
        scope: f.joining.scope().into(),
        node_id: f.joining.node_id(),
        instance_id: format!("{:032x}", f.joining.node_id()),
    };
    let registry = opening_registry();
    let image = Enrollment::parse_verified(
        &export.enrollment.encode().unwrap(),
        &export.enrollment.digest().unwrap(),
        f.owner.authority.root_pin().unwrap(),
        &f.owner.peer_manifest,
        &target,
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
        .prepare_installation(&f._directory.path().join("original-prepared"), &f.joining)
        .unwrap();
    let original_bytes = std::fs::read(&original.database).unwrap();
    let before = f.persisted();
    let current = || {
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
        let export = f.owner.export_enrollment(refresh.request()).unwrap();
        refresh
            .accept(export, &f.joining, &registry, cipher)
            .unwrap()
    };
    let destination = f._directory.path().join("recovered-current");
    assert_eq!(
        current()
            .publish_fault(&destination, &f.joining, false)
            .err(),
        Some("injected current root pre-publication failure")
    );
    assert!(!destination.exists());
    let stage = std::fs::read_dir(f._directory.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".keyloom-learner-")
        })
        .unwrap();
    let mut wrong = expected.clone();
    wrong.enrollment_sha384 = "f".repeat(96);
    assert!(publication::reconcile(&stage, &wrong, &f.joining, &registry, cipher).is_err());
    let recovered =
        publication::reconcile(&stage, &expected, &f.joining, &registry, cipher).unwrap();
    assert!(recovered.recheck(crate::identity::now() + 61).is_err());
    assert!(publication::reconcile(&stage, &expected, &f.joining, &registry, cipher).is_err());
    let published = recovered.publish(&destination).unwrap();
    assert!(!stage.exists());
    publication::verify(
        &destination,
        &published.root.pin,
        &f.joining,
        &registry,
        cipher,
    )
    .unwrap();
    let recovered =
        publication::reconcile(&destination, &expected, &f.joining, &registry, cipher).unwrap();
    assert_eq!(
        recovered.published().root.pin.receipt_sha384,
        published.root.pin.receipt_sha384
    );
    let same = recovered.publish_expired_for_test(&destination).unwrap();
    assert_eq!(
        same.root.pin.receipt_sha384,
        published.root.pin.receipt_sha384
    );
    assert!(current().publish(&destination, &f.joining).is_err());
    let late = f._directory.path().join("renamed-current-without-ack");
    assert_eq!(
        current().publish_fault(&late, &f.joining, true).err(),
        Some("injected current root post-rename failure")
    );
    assert!(late.is_dir());
    assert!(publication::reconcile(&late, &expected, &f.identity, &registry, cipher).is_err());
    let recovered =
        publication::reconcile(&late, &expected, &f.joining, &registry, cipher).unwrap();
    let node = late.join("raft/node.lock");
    let archived = f._directory.path().join("held-current-lock");
    std::fs::rename(&node, &archived).unwrap();
    std::fs::copy(&archived, &node).unwrap();
    assert!(recovered.publish(&late).is_err());
    std::fs::remove_file(&node).unwrap();
    std::fs::rename(archived, &node).unwrap();
    let recovered =
        publication::reconcile(&late, &expected, &f.joining, &registry, cipher).unwrap();
    let db = late.join("application.sqlite");
    let bytes = std::fs::read(&db).unwrap();
    let mut changed = bytes.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    std::fs::write(&db, &changed).unwrap();
    assert!(recovered.publish(&late).is_err());
    std::fs::write(&db, &bytes).unwrap();
    let receipt = late.join("application.admission.json");
    let saved = f._directory.path().join("missing-current-receipt");
    std::fs::rename(&receipt, &saved).unwrap();
    assert!(publication::reconcile(&late, &expected, &f.joining, &registry, cipher).is_err());
    assert!(!receipt.exists());
    std::fs::rename(saved, &receipt).unwrap();
    publication::reconcile(&late, &expected, &f.joining, &registry, cipher)
        .unwrap()
        .publish(&late)
        .unwrap();
    assert!(
        crate::store::Store::sealed_with_cipher(&db, &registry, cipher, f.joining.clone()).is_err()
    );
    let marker = late.join(crate::quarantine::MARKER);
    let archived = late.join("saved-quarantine");
    std::fs::rename(&marker, &archived).unwrap();
    assert!(
        crate::store::Store::sealed_with_cipher(&db, &registry, cipher, f.joining.clone()).is_err()
    );
    std::fs::rename(archived, marker).unwrap();
    assert_eq!(std::fs::read(&original.database).unwrap(), original_bytes);
    assert_eq!(f.persisted(), before);
}
