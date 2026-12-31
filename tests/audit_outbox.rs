mod common;
use pqc_service::{
    audit_outbox::Limits,
    audit_receiver::{Limits as ReceiverLimits, Receiver},
    envelope::StorageCipher,
    integrity::Identity,
    profile::Registry,
    store::{KeyMetadata, Store},
};
use rusqlite::Connection;
use std::{fs, path::PathBuf, sync::Arc};
use zeroize::Zeroizing;

fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap()
}
struct Fixture {
    _root: tempfile::TempDir,
    path: PathBuf,
    source: Arc<Identity>,
    receiver: Arc<Identity>,
    archive: Receiver,
    database_id: String,
    store: Store,
}
impl Fixture {
    fn new(cipher: StorageCipher, limits: Limits) -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("source.sqlite");
        let source_config = common::config(&path);
        let source = Arc::new(Identity::load(&source_config).unwrap());
        let receiver_dir = root.path().join("receiver");
        fs::create_dir(&receiver_dir).unwrap();
        let mut receiver_config = common::config(&receiver_dir.join("unused.sqlite"));
        receiver_config.audit_recipient_file = source_config.audit_recipient_file;
        let receiver = Arc::new(Identity::load(&receiver_config).unwrap());
        let mut archive = Receiver::create(
            &receiver_dir.join("archive.sqlite"),
            receiver.clone(),
            source.verifier().clone(),
            ReceiverLimits {
                records: 100,
                envelope_bytes: 4 * 1024 * 1024,
            },
        )
        .unwrap();
        let database_id = archive.statistics().unwrap().database_id;
        let store = Store::open_with_cipher(
            &path,
            Zeroizing::new([7; 32]),
            &registry(),
            cipher,
            source.clone(),
        )
        .unwrap();
        store.configure_audit_outbox(limits).unwrap();
        store
            .provision_audit_delivery(receiver.verifier(), &database_id)
            .unwrap();
        Self {
            _root: root,
            path,
            source,
            receiver,
            archive,
            database_id,
            store,
        }
    }
    fn append(&self) -> Result<(), &'static str> {
        self.store
            .audit(&serde_json::json!({"operation":"fixture"}))
    }
    fn acknowledge(&mut self) {
        let (cursor, request) = self
            .store
            .pending_audit_delivery(self.receiver.verifier(), &self.database_id)
            .unwrap()
            .unwrap();
        let receipt = self.archive.receive(&request).unwrap();
        self.store
            .acknowledge_audit_delivery(self.receiver.verifier(), &cursor, &request, &receipt)
            .unwrap();
    }
}

#[test]
fn full_queue_rejects_mutations_and_acknowledged_pruning_preserves_allocator_across_restart() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let limits = Limits {
            max_pending_events: 2,
            max_pending_bytes: 1024 * 1024,
            retain_acknowledged_events: 0,
            retain_acknowledged_bytes: 0,
        };
        let mut fixture = Fixture::new(cipher, limits);
        fixture.append().unwrap();
        fixture.append().unwrap();
        assert!(fixture.append().is_err());
        let before = fixture.store.audit_outbox_statistics().unwrap();
        assert_eq!((before.pending_events, before.allocated_sequence), (2, 2));
        assert!(before.oldest_pending_timestamp.is_some());
        let metadata = KeyMetadata {
            id: "a".repeat(32),
            tenant: "fixture".into(),
            profile: registry().profiles[0].clone(),
            public_key: vec![1; 32],
            created_at: 1,
            replaces: None,
        };
        assert!(fixture.store.insert(metadata.clone(), b"private").is_err());
        assert!(fixture.store.load("fixture", &metadata.id).is_err());
        assert_eq!(
            fixture
                .store
                .audit_outbox_statistics()
                .unwrap()
                .allocated_sequence,
            2
        );
        fixture.acknowledge();
        let stats = fixture.store.audit_outbox_statistics().unwrap();
        assert_eq!(
            (
                stats.acknowledged_sequence,
                stats.pruned_through,
                stats.pending_events,
                stats.retained_events
            ),
            (1, 1, 1, 0)
        );
        fixture.append().unwrap();
        assert_eq!(
            fixture
                .store
                .pending_audit_delivery(fixture.receiver.verifier(), &fixture.database_id)
                .unwrap()
                .unwrap()
                .1
                .envelope
                .header
                .sequence,
            2
        );
        fixture.acknowledge();
        fixture.acknowledge();
        let stats = fixture.store.audit_outbox_statistics().unwrap();
        assert_eq!(
            (
                stats.allocated_sequence,
                stats.acknowledged_sequence,
                stats.pruned_through,
                stats.pending_events,
                stats.retained_events
            ),
            (3, 3, 3, 0, 0)
        );
        assert_eq!(
            Connection::open(&fixture.path)
                .unwrap()
                .query_row(
                    "SELECT seq FROM sqlite_sequence WHERE name='audit'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            3
        );
        fixture.store.begin_seal();
        fixture.store.finish_seal();
        let Fixture {
            _root,
            path,
            source,
            receiver,
            archive,
            database_id,
            store,
        } = fixture;
        drop(store);
        let store =
            Store::open_with_cipher(&path, Zeroizing::new([7; 32]), &registry(), cipher, source)
                .unwrap();
        assert!(store
            .configure_audit_outbox(Limits {
                max_pending_events: 100,
                ..limits
            })
            .is_err());
        store
            .audit(&serde_json::json!({"operation":"fixture"}))
            .unwrap();
        store
            .audit(&serde_json::json!({"operation":"fixture"}))
            .unwrap();
        assert!(store
            .audit(&serde_json::json!({"operation":"fixture"}))
            .is_err());
        let stats = store.audit_outbox_statistics().unwrap();
        assert_eq!(
            (
                stats.allocated_sequence,
                stats.pending_events,
                stats.pruned_through
            ),
            (5, 2, 3)
        );
        // Clearing resident keys remains available even when no additional audit
        // event can be admitted. The operator route adds its redacted fallback.
        store.begin_seal();
        store.finish_seal();
        assert!(!store.is_available());
        drop((store, receiver, archive, database_id, _root));
    }
}

#[test]
fn pending_bytes_and_both_acknowledged_retention_bounds_are_enforced() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let probe = Fixture::new(cipher, Limits::default());
        probe.append().unwrap();
        let size = probe.store.audit_outbox_statistics().unwrap().pending_bytes;
        let mut fixture = Fixture::new(
            cipher,
            Limits {
                max_pending_events: 10,
                max_pending_bytes: size + 100,
                retain_acknowledged_events: 1,
                retain_acknowledged_bytes: 1024 * 1024,
            },
        );
        fixture.append().unwrap();
        assert!(fixture.append().is_err());
        fixture.acknowledge();
        fixture.append().unwrap();
        fixture.acknowledge();
        let stats = fixture.store.audit_outbox_statistics().unwrap();
        assert_eq!(
            (
                stats.retained_events,
                stats.pruned_through,
                stats.allocated_sequence
            ),
            (1, 1, 2)
        );
        fixture.append().unwrap();
        assert_eq!(
            fixture
                .store
                .audit_outbox_statistics()
                .unwrap()
                .pending_events,
            1
        );
        let mut byte_retention = Fixture::new(
            cipher,
            Limits {
                retain_acknowledged_events: 10,
                retain_acknowledged_bytes: 1,
                ..Limits::default()
            },
        );
        byte_retention.append().unwrap();
        byte_retention.acknowledge();
        let stats = byte_retention.store.audit_outbox_statistics().unwrap();
        assert_eq!(
            (
                stats.retained_events,
                stats.retained_bytes,
                stats.pruned_through
            ),
            (0, 0, 1)
        );
    }
}

#[cfg(feature = "test-faults")]
#[test]
fn receipt_commit_failure_rolls_back_pruning_and_allows_exact_retry() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut fixture = Fixture::new(
            cipher,
            Limits {
                retain_acknowledged_events: 0,
                retain_acknowledged_bytes: 0,
                ..Limits::default()
            },
        );
        fixture.append().unwrap();
        fixture.append().unwrap();
        let (cursor, request) = fixture
            .store
            .pending_audit_delivery(fixture.receiver.verifier(), &fixture.database_id)
            .unwrap()
            .unwrap();
        let receipt = fixture.archive.receive(&request).unwrap();
        fixture
            .store
            .inject_test_failure("audit_delivery_cursor", None, None)
            .unwrap();
        assert!(fixture
            .store
            .acknowledge_audit_delivery(fixture.receiver.verifier(), &cursor, &request, &receipt)
            .is_err());
        let stats = fixture.store.audit_outbox_statistics().unwrap();
        assert_eq!(
            (
                stats.acknowledged_sequence,
                stats.pruned_through,
                stats.pending_events,
                stats.allocated_sequence
            ),
            (0, 0, 2, 2)
        );
        fixture.store.clear_test_failure().unwrap();
        fixture
            .store
            .acknowledge_audit_delivery(fixture.receiver.verifier(), &cursor, &request, &receipt)
            .unwrap();
        let stats = fixture.store.audit_outbox_statistics().unwrap();
        assert_eq!(
            (
                stats.acknowledged_sequence,
                stats.pruned_through,
                stats.pending_events
            ),
            (1, 1, 1)
        );
        assert!(fixture
            .store
            .acknowledge_audit_delivery(fixture.receiver.verifier(), &cursor, &request, &receipt)
            .is_err());
        fixture.acknowledge();
        assert_eq!(fixture.archive.statistics().unwrap().records, 2);
    }
}
