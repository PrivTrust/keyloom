use super::*;
use publication::service::{opening::Policies, Certificate};
mod receipt_cases;
mod runtime_cases;

fn publish(
    f: &Fixture,
    registry: &crate::profile::Registry,
    cipher: StorageCipher,
) -> publication::Published {
    let chain = chain(f);
    let request = request(f, &chain);
    let export = f.owner.export_enrollment(&request).unwrap();
    let target = Binding {
        version: 1,
        kind: Kind::Service,
        scope: f.joining.scope().into(),
        node_id: 4,
        instance_id: format!("{:032x}", 4),
    };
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
        registry,
        cipher,
        crate::identity::now(),
    )
    .unwrap();
    let expected = image.enrollment_pin().unwrap();
    let original = image
        .prepare_installation(
            &f._directory.path().join("service-activation-origin"),
            &f.joining,
        )
        .unwrap();
    let pending = recovery::reconcile(&original.directory, &expected, &f.joining, registry, cipher)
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
        .accept(export, &f.joining, registry, cipher)
        .unwrap()
        .publish(
            &f._directory.path().join("service-activation-root"),
            &f.joining,
        )
        .unwrap()
}

#[test]
fn service_activation_refreshes_owned_state_with_fresh_challenge_and_recovers_uncertain_copy() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut f = Fixture::configured(3, cipher, true);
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
        let registry = opening_registry();
        let published = publish(&f, &registry, cipher);
        let mut config = f.config.clone();
        config.node_id = 4;
        config.directory = published.root.raft_directory.clone();
        let identity_policy = "a".repeat(96);
        let target_identity = f.joining.clone();
        let open = || {
            Certificate::load(
                &published.root.database,
                &published.root.pin,
                &target_identity,
                &config,
            )
            .unwrap()
            .prepare_opening(
                config.clone(),
                &registry,
                cipher,
                target_identity.clone(),
                Policies {
                    cluster: "configuration-owner-test",
                    identity_sha384: &identity_policy,
                },
            )
            .unwrap()
        };
        let pending = open().activation_request().unwrap();
        let encoded = pending.request().encode().unwrap();
        assert_eq!(
            crate::cluster::service_activation::Request::parse(&encoded)
                .unwrap()
                .encode()
                .unwrap(),
            encoded
        );
        let stale_export = f.owner.authorize_service(pending.request()).unwrap();
        drop(pending);
        let pending = open().activation_request().unwrap();
        assert_eq!(
            pending.accept(stale_export).err(),
            Some("service activation grant differs from local challenge")
        );

        // The source advances while this actual root remains locked. The new
        // snapshot includes a previously unknown machine, not just more no-ops.
        let pending = open().activation_request().unwrap();
        f.joining = crate::integrity::Identity::test_cluster_explicit_with_recipient(
            f.identity.scope(),
            &[5],
            f.identity.audit_recipient().clone(),
        )
        .remove(0);
        let added = f.add().entry().unwrap();
        f.durable(&added, added.index);
        let token = f.owner.apply_configuration(&added).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        f.joining = target_identity.clone();
        let mut altered = f.owner.authorize_service(pending.request()).unwrap();
        let original_data = std::fs::read(&published.root.database).unwrap();
        let mut data = altered.snapshot.data.to_vec();
        let last = data.len() - 1;
        data[last] ^= 1;
        altered.snapshot.set_data(data);
        assert!(pending.accept(altered).is_err());
        assert_eq!(
            std::fs::read(&published.root.database).unwrap(),
            original_data
        );

        let pending = open().activation_request().unwrap();
        let exported = f.owner.authorize_service(pending.request()).unwrap();
        {
            use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
            let mut inner = pending
                .opening_for_test()
                .pending_log()
                .inner
                .lock()
                .unwrap();
            inner
                .log
                .authorizer(Some(|context: AuthContext<'_>| match context.action {
                    AuthAction::Update {
                        table_name: "meta", ..
                    } => Authorization::Deny,
                    _ => Authorization::Allow,
                }))
                .unwrap();
        }
        assert_eq!(
            pending.accept(exported).err(),
            Some("Raft durable storage failed")
        );
        assert_eq!(
            std::fs::read(&published.root.database).unwrap(),
            original_data
        );

        let pending = open().activation_request().unwrap();
        let exported = f.owner.authorize_service(pending.request()).unwrap();
        assert_eq!(
            pending.accept_after_log_fault(exported).err(),
            Some("injected service snapshot failure after log commit")
        );
        // The durable new snapshot/hard state survived; the old actual database
        // still exists. Cold owned opening authenticates and finishes the copy.
        assert_eq!(
            std::fs::read(&published.root.database).unwrap(),
            original_data
        );
        let recovered = open();
        let observation = recovered.observe().unwrap();
        assert_eq!(observation.applied_index(), added.index);
        assert_eq!(observation.membership_revision(), 2);
        assert_eq!(observation.config().peers.len(), 5);
        assert!(observation.config().peers.iter().any(|peer| peer.id == 5));
        assert_eq!(recovered.pending_store().state(), "sealed");
        assert!(!recovered.pending_store().is_available());
        assert!(crate::quarantine::reject(&published.root.database).is_err());
        let pending = recovered.activation_request().unwrap();
        let exported = f.owner.authorize_service(pending.request()).unwrap();
        let authorized = pending.accept(exported).unwrap();
        assert_eq!(authorized.observe().unwrap().applied_index(), added.index);
        let pending = authorized.into_opening().activation_request().unwrap();
        let removed = f
            .packet(Action::RemoveLearner { node_id: 4 })
            .entry()
            .unwrap();
        f.durable(&removed, removed.index);
        let token = f.owner.apply_configuration(&removed).unwrap();
        let actual = token.configuration();
        f.owner.publish_configuration(token, &actual).unwrap();
        assert!(f.owner.authorize_service(pending.request()).is_err());
        drop(pending);
        assert!(crate::store::Store::sealed_with_cipher(
            &published.root.database,
            &registry,
            cipher,
            target_identity
        )
        .is_err());
    }
}
