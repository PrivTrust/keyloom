use super::*;
use publication::service::{activation::Authorized, opening::Opening};

fn fixture(cipher: StorageCipher) -> (Fixture, publication::Published, crate::profile::Registry) {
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
    let registry = opening_registry();
    let published = publish(&f, &registry, cipher);
    (f, published, registry)
}
fn opening(
    f: &Fixture,
    p: &publication::Published,
    registry: &crate::profile::Registry,
    cipher: StorageCipher,
) -> Opening {
    let mut config = f.config.clone();
    config.node_id = f.joining.node_id();
    config.directory = p.root.raft_directory.clone();
    Certificate::load(&p.root.database, &p.root.pin, &f.joining, &config)
        .unwrap()
        .prepare_opening(
            config,
            registry,
            cipher,
            f.joining.clone(),
            Policies {
                cluster: "configuration-owner-test",
                identity_sha384: &"a".repeat(96),
            },
        )
        .unwrap()
}
fn fresh(
    f: &Fixture,
    p: &publication::Published,
    registry: &crate::profile::Registry,
    cipher: StorageCipher,
) -> Authorized {
    let pending = opening(f, p, registry, cipher)
        .activation_request()
        .unwrap();
    let grant = f.owner.authorize_service(pending.request()).unwrap();
    pending.accept(grant).unwrap()
}
fn save(path: &Path, value: &impl serde::Serialize) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn save_plan(path: &Path, prepared: &publication::service::activation::receipt::Prepared) {
    std::fs::write(path, prepared.plan().unwrap()).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn path_for(
    published: &publication::Published,
    pin: &publication::service::activation::receipt::ActivationPin,
) -> std::path::PathBuf {
    published
        .root
        .database
        .parent()
        .unwrap()
        .join(format!("service-activation.{}.json", pin.receipt_sha384))
}

#[test]
fn service_activation_receipt_requires_independent_pin_preserves_custody_and_reconciles_fresh_progress(
) {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let (mut f, published, registry) = fixture(cipher);
        let pin_file = f._directory.path().join("service-pin.json");
        let prepared = fresh(&f, &published, &registry, cipher)
            .prepare_service_activation()
            .unwrap();
        let receipt_path = path_for(&published, prepared.pin());
        assert!(!receipt_path.exists());
        assert!(prepared.record(&pin_file).is_err());
        assert!(
            !receipt_path.exists(),
            "missing pin must fail before receipt creation"
        );

        let prepared = fresh(&f, &published, &registry, cipher)
            .prepare_service_activation()
            .unwrap();
        let receipt_path = path_for(&published, prepared.pin());
        let mut wrong: serde_json::Value =
            serde_json::from_slice(&prepared.plan().unwrap()).unwrap();
        wrong["pin"]["receipt_sha384"] = "0".repeat(96).into();
        save(&pin_file, &wrong);
        assert!(prepared.record(&pin_file).is_err());
        assert!(!receipt_path.exists());

        let prepared = fresh(&f, &published, &registry, cipher)
            .prepare_service_activation()
            .unwrap();
        let receipt_path = path_for(&published, prepared.pin());
        let local_pin = receipt_path.with_file_name("unsafe-pin.json");
        save_plan(&local_pin, &prepared);
        assert!(prepared.record(&local_pin).is_err());
        assert!(!receipt_path.exists());

        let prepared = fresh(&f, &published, &registry, cipher)
            .prepare_service_activation()
            .unwrap();
        let receipt_path = path_for(&published, prepared.pin());
        save_plan(&pin_file, &prepared);
        let recorded = prepared.record(&pin_file).unwrap();
        let original = std::fs::read(&receipt_path).unwrap();
        assert_eq!(
            recorded.observe().unwrap().role(),
            publication::service::LocalRole::Learner
        );
        for path in [
            published.root.database.with_extension("sqlite.lock"),
            published.root.raft_directory.join("node.lock"),
        ] {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap();
            assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());
        }
        assert!(crate::quarantine::reject(&published.root.database).is_err());
        assert!(crate::store::Store::sealed_with_cipher(
            &published.root.database,
            &registry,
            cipher,
            f.joining.clone()
        )
        .is_err());
        std::fs::write(&receipt_path, b"damaged receipt").unwrap();
        assert!(recorded.observe().is_err());
        std::fs::write(&receipt_path, &original).unwrap();
        recorded.observe().unwrap();
        drop(recorded);

        // A new grant can reconcile the same receipt after legitimate committed
        // progress. The receipt's old authorization never replaces that grant.
        let target = f.joining.clone();
        f.joining = crate::integrity::Identity::test_cluster_explicit_with_recipient(
            f.identity.scope(),
            &[5],
            f.identity.audit_recipient().clone(),
        )
        .remove(0);
        let entry = f.add().entry().unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        f.joining = target;
        let resumed = fresh(&f, &published, &registry, cipher)
            .resume_service_activation(&pin_file)
            .unwrap();
        assert_eq!(resumed.observe().unwrap().membership_revision(), 2);
        assert_eq!(original, std::fs::read(&receipt_path).unwrap());
        let saved_pin = std::fs::read(&pin_file).unwrap();
        let mut altered: serde_json::Value = serde_json::from_slice(&saved_pin).unwrap();
        altered["pin"]["receipt_sha384"] = "f".repeat(96).into();
        drop(resumed);
        save(&pin_file, &altered);
        assert!(fresh(&f, &published, &registry, cipher)
            .resume_service_activation(&pin_file)
            .is_err());
        std::fs::write(&pin_file, saved_pin).unwrap();
        assert_eq!(original, std::fs::read(&receipt_path).unwrap());

        let pending = opening(&f, &published, &registry, cipher)
            .activation_request()
            .unwrap();
        let entry = f
            .packet(Action::RemoveLearner { node_id: 4 })
            .entry()
            .unwrap();
        f.durable(&entry, entry.index);
        let token = f.owner.apply_configuration(&entry).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        assert!(f.owner.authorize_service(pending.request()).is_err());
        assert_eq!(original, std::fs::read(&receipt_path).unwrap());
    }
}

#[test]
fn service_activation_receipt_publication_failures_preserve_exact_evidence_and_require_reconciliation(
) {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let (f, published, registry) = fixture(cipher);
        let pin_file = f._directory.path().join("service-pin.json");
        let prepared = fresh(&f, &published, &registry, cipher)
            .prepare_service_activation()
            .unwrap();
        let receipt_path = path_for(&published, prepared.pin());
        save_plan(&pin_file, &prepared);
        let pin_bytes = std::fs::read(&pin_file).unwrap();
        assert!(prepared.record_fault(&pin_file, 0).is_err());
        assert!(std::fs::read(&receipt_path).unwrap().is_empty());
        assert_eq!(pin_bytes, std::fs::read(&pin_file).unwrap());

        // The filename reserves this exact operation even before bytes reach
        // the file. A different valid plan cannot take over the empty record.
        let competing = fresh(&f, &published, &registry, cipher)
            .prepare_service_activation()
            .unwrap();
        let competing_pin = f._directory.path().join("competing-service-pin.json");
        save_plan(&competing_pin, &competing);
        let competing_path = path_for(&published, competing.pin());
        assert!(competing.record(&competing_pin).is_err());
        assert!(!competing_path.exists());
        assert!(std::fs::read(&receipt_path).unwrap().is_empty());

        // Retry the same independently retained operation through successive
        // crashes after write, file sync and directory sync, with a fresh source
        // authorization and newly acquired original component owners each time.
        let mut complete = Vec::new();
        for stage in 1..=3 {
            let authorized = fresh(&f, &published, &registry, cipher);
            assert!(authorized
                .resume_service_activation_fault(&pin_file, stage)
                .is_err());
            let actual = std::fs::read(&receipt_path).unwrap();
            assert!(!actual.is_empty());
            if stage == 1 {
                complete = actual.clone();
            }
            assert_eq!(complete, actual);
            assert_eq!(pin_bytes, std::fs::read(&pin_file).unwrap());
        }
        let recorded = fresh(&f, &published, &registry, cipher)
            .resume_service_activation(&pin_file)
            .unwrap();
        recorded.observe().unwrap();
        assert_eq!(
            crate::identity::fingerprint(&complete),
            recorded.pin().receipt_sha384
        );
        assert!(crate::quarantine::reject(&published.root.database).is_err());
        drop(recorded);

        std::fs::write(&receipt_path, &complete[..complete.len() / 2]).unwrap();
        let recorded = fresh(&f, &published, &registry, cipher)
            .resume_service_activation(&pin_file)
            .unwrap();
        recorded.observe().unwrap();
        assert_eq!(complete, std::fs::read(&receipt_path).unwrap());
        drop(recorded);

        let other_pin = f._directory.path().join("different-service-pin.json");
        let prepared = fresh(&f, &published, &registry, cipher)
            .prepare_service_activation()
            .unwrap();
        save_plan(&other_pin, &prepared);
        assert!(prepared.record(&other_pin).is_err());
        assert_eq!(complete, std::fs::read(&receipt_path).unwrap());
    }
}
