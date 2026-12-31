mod common;
use pqc_service::{
    envelope::StorageCipher,
    profile::Registry,
    store::{KeyMetadata, Store},
};
use rusqlite::{params, Connection};
use tempfile::TempDir;
use zeroize::Zeroizing;

fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap()
}

#[test]
fn protected_records_hide_metadata_and_authenticate_disabled_state_for_both_ciphers() {
    let dir = TempDir::new().unwrap();
    let registry = registry();
    for (i, cipher) in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm]
        .into_iter()
        .enumerate()
    {
        let path = dir.path().join(format!("protected-{i}.sqlite"));
        let store = Store::open_with_cipher(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            cipher,
            common::identity(&path),
        )
        .unwrap();
        let metadata = KeyMetadata {
            id: "a".repeat(32),
            tenant: "tenant".into(),
            profile: registry.profiles[0].clone(),
            public_key: vec![1; 32],
            created_at: 1,
            replaces: Some("PRIVATE-REPLACEMENT-LINK-9fa834".into()),
        };
        store
            .insert(metadata.clone(), b"PRIVATE-RECORD-CONTENT-328fe")
            .unwrap();
        let db = Connection::open(&path).unwrap();
        let format: String = db
            .query_row("SELECT metadata FROM keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(format, "protected-record-v2");
        for suffix in ["", "-wal", "-journal"] {
            let bytes = std::fs::read(format!("{}{suffix}", path.display())).unwrap_or_default();
            for marker in [
                b"PRIVATE-REPLACEMENT-LINK-9fa834".as_slice(),
                b"PRIVATE-RECORD-CONTENT-328fe".as_slice(),
            ] {
                assert!(!bytes.windows(marker.len()).any(|w| w == marker));
            }
        }
        let (original_id, original_nonce, original_ciphertext): (Vec<u8>, Vec<u8>, Vec<u8>) = db
            .query_row("SELECT id,nonce,encrypted FROM keys", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        db.execute("UPDATE keys SET id=CAST(printf('%048d',1) AS BLOB)", [])
            .unwrap();
        assert!(store.load("tenant", &metadata.id).is_err());
        db.execute("UPDATE keys SET id=?1", [original_id]).unwrap();
        let before: i64 = db
            .query_row("SELECT encryptions FROM storage_policy", [], |r| r.get(0))
            .unwrap();
        store.disable("tenant", &metadata.id).unwrap();
        assert!(store.load("tenant", &metadata.id).unwrap().disabled);
        let disabled_length: i64 = db
            .query_row("SELECT length(encrypted) FROM keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(disabled_length, original_ciphertext.len() as i64);
        let after: i64 = db
            .query_row("SELECT encryptions FROM storage_policy", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after, before + 1);
        store.disable("tenant", &metadata.id).unwrap();
        let repeated: i64 = db
            .query_row("SELECT encryptions FROM storage_policy", [], |r| r.get(0))
            .unwrap();
        assert_eq!(repeated, after);
        // Replaying the previously enabled ciphertext cannot undo an encrypted
        // disable: the current signed state and keyed inventory reject it.
        db.execute(
            "UPDATE keys SET nonce=?1,encrypted=?2",
            rusqlite::params![original_nonce, original_ciphertext],
        )
        .unwrap();
        assert!(store.load("tenant", &metadata.id).is_err());
        drop(store);
        assert!(Store::open_with_cipher(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            cipher,
            common::identity(&path)
        )
        .is_err());
    }
}

#[test]
fn record_inventory_detects_omission_and_cannot_be_blessed_by_a_later_write() {
    let dir = TempDir::new().unwrap();
    let registry = registry();
    for (i, cipher) in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm]
        .into_iter()
        .enumerate()
    {
        let path = dir.path().join(format!("inventory-{i}.sqlite"));
        let store = Store::open_with_cipher(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            cipher,
            common::identity(&path),
        )
        .unwrap();
        let metadata = KeyMetadata {
            id: "a".repeat(32),
            tenant: "tenant".into(),
            profile: registry.profiles[0].clone(),
            public_key: vec![1; 32],
            created_at: 1,
            replaces: None,
        };
        store.insert(metadata.clone(), b"private").unwrap();
        let db = Connection::open(&path).unwrap();
        db.execute("DELETE FROM keys", []).unwrap();
        assert!(matches!(
            store.load("tenant", &metadata.id),
            Err("logical-state content mismatch")
        ));
        assert!(store.insert(metadata, b"replacement").is_err());
        drop(store);
        // Even deleting every row cannot turn an initialized store into an
        // apparently valid empty key inventory on the next unseal.
        assert!(Store::open_with_cipher(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            cipher,
            common::identity(&path)
        )
        .is_err());
    }
}

#[cfg(feature = "test-faults")]
#[test]
fn failed_inventory_commit_preserves_record_state_and_consumes_reserved_usage() {
    let dir = TempDir::new().unwrap();
    let registry = registry();
    let path = dir.path().join("inventory-atomic.sqlite");
    let store = Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path),
    )
    .unwrap();
    let metadata = KeyMetadata {
        id: "a".repeat(32),
        tenant: "tenant".into(),
        profile: registry.profiles[0].clone(),
        public_key: vec![1; 32],
        created_at: 1,
        replaces: None,
    };
    store.insert(metadata.clone(), b"private").unwrap();
    let db = Connection::open(&path).unwrap();
    let before: i64 = db
        .query_row("SELECT encryptions FROM storage_policy", [], |r| r.get(0))
        .unwrap();
    store
        .inject_test_failure("record_inventory", None, None)
        .unwrap();
    assert!(store.disable("tenant", &metadata.id).is_err());
    assert!(!store.load("tenant", &metadata.id).unwrap().disabled);
    let after: i64 = db
        .query_row("SELECT encryptions FROM storage_policy", [], |r| r.get(0))
        .unwrap();
    assert_eq!(after, before + 1);
    store.clear_test_failure().unwrap();
    store.disable("tenant", &metadata.id).unwrap();
    assert!(store.load("tenant", &metadata.id).unwrap().disabled);
}

#[test]
fn separate_databases_have_independent_storage_keys_and_reject_mixed_records() {
    let dir = TempDir::new().unwrap();
    let registry = registry();
    let first = dir.path().join("first.sqlite");
    let second = dir.path().join("second.sqlite");
    let a = Store::open(
        &first,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&first),
    )
    .unwrap();
    let b = Store::open(
        &second,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&second),
    )
    .unwrap();
    let metadata = KeyMetadata {
        id: "a".repeat(32),
        tenant: "tenant".into(),
        profile: registry.profiles[0].clone(),
        public_key: vec![1; 32],
        created_at: 1,
        replaces: None,
    };
    a.insert(metadata.clone(), b"PRIVATE-HIERARCHY-RECORD")
        .unwrap();
    b.insert(metadata.clone(), b"PRIVATE-HIERARCHY-RECORD")
        .unwrap();
    let db_a = Connection::open(&first).unwrap();
    let db_b = Connection::open(&second).unwrap();
    for field in ["database_id", "encrypted_root", "encrypted_keyring"] {
        let sql = format!("SELECT {field} FROM storage_policy");
        let left: Vec<u8> = db_a.query_row(&sql, [], |r| r.get(0)).unwrap();
        let right: Vec<u8> = db_b.query_row(&sql, [], |r| r.get(0)).unwrap();
        assert_ne!(left, right, "{field}");
    }
    let (nonce, encrypted): (Vec<u8>, Vec<u8>) = db_a
        .query_row("SELECT nonce,encrypted FROM keys", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    db_b.execute(
        "UPDATE keys SET nonce=?1,encrypted=?2",
        params![nonce, encrypted],
    )
    .unwrap();
    assert!(b.load("tenant", &metadata.id).is_err());
    db_a.execute("UPDATE keys SET storage_key_id=2", [])
        .unwrap();
    assert!(a.load("tenant", &metadata.id).is_err());
    drop(a);
    // An unknown record key version also prevents opening admission on restart.
    assert!(Store::open(
        &first,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&first)
    )
    .is_err());
}

#[cfg(feature = "test-faults")]
#[test]
fn interrupted_initialization_leaves_no_partial_hierarchy() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("store.sqlite");
    let registry = registry();
    let store = Store::sealed(&path, &registry, common::identity(&path)).unwrap();
    let db = Connection::open(&path).unwrap();
    store
        .inject_test_failure("storage_policy", None, None)
        .unwrap();
    assert!(store.initialize_for_test(Zeroizing::new([7; 32])).is_err());
    let count: i64 = db
        .query_row("SELECT count(*) FROM storage_policy", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    store.clear_test_failure().unwrap();
    drop(store);
    drop(
        Store::open(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            common::identity(&path),
        )
        .unwrap(),
    );
    Store::verify_recovery_key(&path, &[7; 32], common::identity(&path).verifier()).unwrap();
    assert!(
        Store::verify_recovery_key(&path, &[8; 32], common::identity(&path).verifier()).is_err()
    );
    // Offline recovery validates the full envelope chain, even with no records.
    db.execute(
        "UPDATE storage_policy SET encrypted_keyring=zeroblob(length(encrypted_keyring))",
        [],
    )
    .unwrap();
    assert!(
        Store::verify_recovery_key(&path, &[7; 32], common::identity(&path).verifier()).is_err()
    );
    assert!(Store::open(
        &path,
        Zeroizing::new([7; 32]),
        &registry,
        common::identity(&path)
    )
    .is_err());
}

#[test]
fn pre_release_direct_key_layout_is_rejected_without_rewriting_it() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("old.sqlite");
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE storage_policy(singleton INTEGER PRIMARY KEY,version INTEGER,cipher TEXT,encryptions INTEGER,check_nonce BLOB,key_check BLOB);
        INSERT INTO storage_policy VALUES(1,2,'aes-256-gcm-96-v2',1,X'01',X'02');").unwrap();
    assert!(Store::sealed(&path, &registry(), common::identity(&path)).is_err());
    let version: i64 = db
        .query_row("SELECT version FROM storage_policy", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 2);
}

#[test]
fn previous_hierarchy_version_is_rejected_without_reinterpreting_wrapped_keys() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("previous-hierarchy.sqlite");
    let registry = registry();
    drop(
        Store::open(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            common::identity(&path),
        )
        .unwrap(),
    );
    let db = Connection::open(&path).unwrap();
    let before: (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT encrypted_root,encrypted_keyring FROM storage_policy",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    db.execute("UPDATE storage_policy SET version=4", [])
        .unwrap();
    assert!(Store::sealed(&path, &registry, common::identity(&path)).is_err());
    let after: (i64, Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT version,encrypted_root,encrypted_keyring FROM storage_policy",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(after.0, 4);
    assert_eq!(after.1, before.0);
    assert_eq!(after.2, before.1);
}

#[cfg(feature = "test-faults")]
#[test]
fn chacha_default_and_explicit_aes_are_pinned_and_recoverable() {
    assert_eq!(StorageCipher::default(), StorageCipher::ChaCha20Poly1305);
    assert!(serde_json::from_str::<StorageCipher>("\"unknown\"").is_err());
    let dir = TempDir::new().unwrap();
    let registry = registry();
    for (index, cipher) in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm]
        .into_iter()
        .enumerate()
    {
        let path = dir.path().join(format!("{index}.sqlite"));
        let store = Store::open_with_cipher(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            cipher,
            common::identity(&path),
        )
        .unwrap();
        assert_eq!(store.storage_cipher(), cipher);
        let metadata = KeyMetadata {
            id: "a".repeat(32),
            tenant: "tenant".into(),
            profile: registry.profiles[0].clone(),
            public_key: vec![1; 32],
            created_at: 1,
            replaces: None,
        };
        store.insert(metadata.clone(), b"private").unwrap();
        drop(store);
        Store::verify_recovery_key(&path, &[7; 32], common::identity(&path).verifier()).unwrap();
        let other = if cipher == StorageCipher::Aes256Gcm {
            StorageCipher::ChaCha20Poly1305
        } else {
            StorageCipher::Aes256Gcm
        };
        assert!(
            Store::sealed_with_cipher(&path, &registry, other, common::identity(&path)).is_err()
        );
        let store = Store::open_with_cipher(
            &path,
            Zeroizing::new([7; 32]),
            &registry,
            cipher,
            common::identity(&path),
        )
        .unwrap();
        assert_eq!(
            store
                .load("tenant", &metadata.id)
                .unwrap()
                .secret
                .as_slice(),
            b"private"
        );
        store
            .apply_test_state(&format!(
                "UPDATE storage_policy SET encryptions={}",
                pqc_service::envelope::MAX_ENCRYPTIONS
            ))
            .unwrap();
        assert!(store
            .insert(
                KeyMetadata {
                    id: "b".repeat(32),
                    public_key: vec![2; 32],
                    ..metadata
                },
                b"private"
            )
            .is_err());
    }
}
