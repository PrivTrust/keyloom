use super::*;
use crate::cluster::authority::enrollment::{activation, application::installation::recovery};
mod publication_cases;

#[test]
fn learner_current_snapshot_authenticates_new_voter_before_sqlite_and_keeps_original_custody() {
    for count in [3, 5] {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let mut f = Fixture::configured(count, cipher, true);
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
            let original_chain = chain(&f);
            let original_request = request(&f, &original_chain);
            let original = f.owner.export_enrollment(&original_request).unwrap();
            let target = f.joining.clone();
            let binding = Binding {
                version: 1,
                kind: Kind::Service,
                scope: target.scope().into(),
                node_id: target.node_id(),
                instance_id: format!("{:032x}", target.node_id()),
            };
            let registry = opening_registry();
            let application = Enrollment::parse_verified(
                &original.enrollment.encode().unwrap(),
                &original.enrollment.digest().unwrap(),
                f.owner.authority.root_pin().unwrap(),
                &f.owner.peer_manifest,
                &binding,
                crate::identity::now(),
            )
            .unwrap()
            .validate_application(
                &original.snapshot,
                &target,
                &registry,
                cipher,
                crate::identity::now(),
            )
            .unwrap();
            let expected = application.enrollment_pin().unwrap();
            let prepared = application
                .prepare_installation(&f._directory.path().join("old-prepared-image"), &target)
                .unwrap();
            let original_bytes = std::fs::read(&prepared.database).unwrap();
            let newcomer = crate::integrity::Identity::test_cluster_explicit_with_recipient(
                target.scope(),
                &[count + 2],
                target.audit_recipient().clone(),
            )
            .remove(0);
            f.joining = newcomer.clone();
            let add = f.add().entry().unwrap();
            f.durable(&add, add.index);
            let token = f.owner.apply_configuration(&add).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            f.joining = target.clone();
            let incoming = (2..=count)
                .chain(std::iter::once(newcomer.node_id()))
                .collect();
            let joint = f
                .packet(Action::EnterJoint { voters: incoming })
                .entry()
                .unwrap();
            f.durable(&joint, joint.index);
            let token = f.owner.apply_configuration(&joint).unwrap();
            let actual = token.configuration();
            f.owner.publish_configuration(token, &actual).unwrap();
            let before = f.persisted();
            let refresh = || {
                let pending =
                    recovery::reconcile(&prepared.directory, &expected, &target, &registry, cipher)
                        .unwrap()
                        .activation_request(&target)
                        .unwrap();
                let grant = f.owner.authorize_learner(pending.request()).unwrap();
                pending
                    .accept(&grant.encode().unwrap(), crate::identity::now())
                    .unwrap()
                    .snapshot_request(&target)
                    .unwrap()
            };
            let fresh = refresh();
            let stale = crate::cluster::authority::enrollment::Export {
                enrollment: original.enrollment.clone(),
                snapshot: original.snapshot.clone(),
            };
            assert!(fresh.accept(stale, &target, &registry, cipher).is_err());
            let build = |request: &crate::cluster::authority::enrollment::Request,
                         override_payload: Option<&[u8]>| {
                let mut export = f.owner.export_enrollment(request).unwrap();
                let current = f.owner.verification().unwrap();
                let metadata = bytes(export.snapshot.get_metadata()).unwrap();
                let (payload, _) = current
                    .trust
                    .open_current_capsule(
                        Purpose::Snapshot,
                        export.snapshot.get_metadata().index,
                        &metadata,
                        &export.snapshot.data,
                    )
                    .unwrap();
                let payload = override_payload.unwrap_or(payload).to_vec();
                export.snapshot.set_data(
                    newcomer
                        .seal_capsule_current_with(
                            &current.trust,
                            Purpose::Snapshot,
                            export.snapshot.get_metadata().index,
                            &metadata,
                            &payload,
                        )
                        .unwrap(),
                );
                let head = {
                    let inner = f.owner.inner.lock().unwrap();
                    let tx = inner.state.unchecked_transaction().unwrap();
                    inner.verification.verify(&tx).unwrap()
                };
                export.enrollment = Enrollment::issue_with_head(
                    request.clone(),
                    chain(&f),
                    &export.snapshot,
                    &newcomer,
                    f.owner.authority.root_pin().unwrap(),
                    &f.owner.peer_manifest,
                    crate::identity::now(),
                    Some(head),
                )
                .unwrap();
                export
            };
            let fresh = refresh();
            let export = build(fresh.request(), None);
            assert!(original_chain
                .verify(f.owner.authority.root_pin().unwrap())
                .unwrap()
                .verifier()
                .open_current_capsule(
                    Purpose::Snapshot,
                    export.snapshot.get_metadata().index,
                    &bytes(export.snapshot.get_metadata()).unwrap(),
                    &export.snapshot.data
                )
                .is_err());
            let current = fresh.accept(export, &target, &registry, cipher).unwrap();
            assert_eq!(current.boundary(), (joint.index, joint.term));
            assert_eq!(
                current.prepared().pin.receipt_sha384,
                prepared.pin.receipt_sha384
            );
            current.recheck(crate::identity::now()).unwrap();
            assert!(current.recheck(crate::identity::now() + 61).is_err());
            let publication = activation::snapshot::publication::verify;
            let published = current
                .publish(&f._directory.path().join("current-image-root"), &target)
                .unwrap();
            publication(
                &published.root.directory,
                &published.root.pin,
                &target,
                &registry,
                cipher,
            )
            .unwrap();
            assert_eq!(published.origin.receipt_sha384, prepared.pin.receipt_sha384);
            assert_ne!(
                std::fs::read(&published.root.database).unwrap(),
                original_bytes
            );
            assert!(crate::store::Store::sealed_with_cipher(
                &published.root.database,
                &registry,
                cipher,
                target.clone()
            )
            .is_err());
            let log = rusqlite::Connection::open_with_flags(
                published.root.raft_directory.join("raft.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let hard: Vec<u8> = log
                .query_row("SELECT value FROM meta WHERE key='hard'", [], |row| {
                    row.get(0)
                })
                .unwrap();
            let hard = crate::cluster::hard_state::open(
                &f.owner.verification().unwrap().trust,
                &published.root.pin.target,
                &published.root.pin.manifest_sha384,
                joint.index,
                &hard,
            )
            .unwrap()
            .state;
            assert_eq!(hard.commit, joint.index);
            assert_eq!(hard.vote, 0);
            drop(log);
            let fresh = refresh();
            let mut damaged = build(fresh.request(), None);
            let mut data = damaged.snapshot.data.to_vec();
            data[0] ^= 1;
            damaged.snapshot.set_data(data);
            assert!(fresh.accept(damaged, &target, &registry, cipher).is_err());
            let fresh = refresh();
            let opaque = build(
                fresh.request(),
                Some(b"authenticated non-SQLite current image fixture"),
            );
            assert!(fresh.accept(opaque, &target, &registry, cipher).is_err());
            let first = refresh();
            let wrong_challenge = build(first.request(), None);
            drop(first);
            assert!(refresh()
                .accept(wrong_challenge, &target, &registry, cipher)
                .is_err());
            assert_eq!(f.persisted(), before);
            assert_eq!(std::fs::read(&prepared.database).unwrap(), original_bytes);
            assert!(crate::store::Store::sealed_with_cipher(
                &prepared.database,
                &registry,
                cipher,
                target.clone()
            )
            .is_err());
        }
    }
}

#[test]
fn learner_activation_requires_current_owned_membership_and_exact_live_challenge() {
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
            let binding = Binding {
                version: 1,
                kind: Kind::Service,
                scope: f.joining.scope().into(),
                node_id: f.joining.node_id(),
                instance_id: format!("{:032x}", f.joining.node_id()),
            };
            let registry = opening_registry();
            let application = Enrollment::parse_verified(
                &exported.enrollment.encode().unwrap(),
                &exported.enrollment.digest().unwrap(),
                f.owner.authority.root_pin().unwrap(),
                &f.owner.peer_manifest,
                &binding,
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
            .unwrap();
            let expected = application.enrollment_pin().unwrap();
            let prepared = application
                .prepare_installation(&f._directory.path().join("activation-target"), &f.joining)
                .unwrap();
            let challenge = || {
                recovery::reconcile(
                    &prepared.directory,
                    &expected,
                    &f.joining,
                    &registry,
                    cipher,
                )
                .unwrap()
                .activation_request(&f.joining)
                .unwrap()
            };
            let pending = challenge();
            let encoded = pending.request().encode().unwrap();
            let parsed = activation::Request::parse(&encoded).unwrap();
            assert_eq!(parsed.encode().unwrap(), encoded);
            assert!(
                activation::Request::parse(&serde_json::to_vec_pretty(&parsed).unwrap()).is_err()
            );
            assert!(activation::Request::parse(&[]).is_err());
            let before = f.persisted();
            f.owner.peer_view.send_replace(None);
            assert!(f.owner.authorize_learner(pending.request()).is_err());
            f.owner.reconcile_peer_authority(&actual).unwrap();
            if count == 3 && cipher == StorageCipher::default() {
                crate::cluster::tests::assert_foreign_activation_request_releases_leader_fence(
                    pending.request(),
                );
            }
            let grant = f.owner.authorize_learner(pending.request()).unwrap();
            let authorized = pending
                .accept(&grant.encode().unwrap(), crate::identity::now())
                .unwrap();
            authorized.recheck(crate::identity::now()).unwrap();
            assert!(authorized.recheck(crate::identity::now() + 61).is_err());
            assert_eq!(
                authorized.prepared().pin.receipt_sha384,
                prepared.pin.receipt_sha384
            );
            assert!(crate::store::Store::sealed_with_cipher(
                &prepared.database,
                &registry,
                cipher,
                f.joining.clone()
            )
            .is_err());
            drop(authorized);
            assert_eq!(f.persisted(), before);
            let pending = challenge();
            let old = f
                .owner
                .authorize_learner(pending.request())
                .unwrap()
                .encode()
                .unwrap();
            drop(pending);
            assert!(challenge().accept(&old, crate::identity::now()).is_err());
            let pending = challenge();
            let grant = f.owner.authorize_learner(pending.request()).unwrap();
            assert!(pending
                .accept(&grant.encode().unwrap(), crate::identity::now() + 61)
                .is_err());
            let pending = challenge();
            let grant = f.owner.authorize_learner(pending.request()).unwrap();
            let mut modified = serde_json::to_value(&grant).unwrap();
            modified["content"]["source_node"] = f.joining.node_id().into();
            let modified: activation::Grant = serde_json::from_value(modified).unwrap();
            assert!(pending
                .accept(&modified.encode().unwrap(), crate::identity::now())
                .is_err());
            let pending = challenge();
            let mut modified = serde_json::to_value(pending.request()).unwrap();
            modified["content"]["nonce"] = "f".repeat(64).into();
            let modified: activation::Request = serde_json::from_value(modified).unwrap();
            assert!(f.owner.authorize_learner(&modified).is_err());
            assert!(activation::Grant::issue(
                pending.request().clone(),
                chain.clone(),
                &f.joining,
                (entry.index, entry.term),
                f.owner.authority.root_pin().unwrap(),
                &f.owner.peer_manifest
            )
            .is_err());
            assert_eq!(f.persisted(), before);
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
            assert!(f.owner.authorize_learner(pending.request()).is_err());
            drop(pending);
        }
    }
}
