mod common;
use pqc_service::{envelope::StorageCipher, profile::Registry, store::Store};
use rusqlite::Connection;
use serde_json::json;
use zeroize::Zeroizing;
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap()
}
fn head(db: &Connection) -> String {
    db.query_row("SELECT head FROM logical_state", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn altered_logical_rows_block_writes_recovery_and_sealed_restart_without_resigning() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        for change in [
            "UPDATE profiles SET definition_sha384=printf('%096d',1) WHERE rowid=1",
            "INSERT INTO identity_denials VALUES('identity','unexpected',0)",
            "UPDATE storage_policy SET encryptions=encryptions+1",
            "UPDATE unseal_key_usage SET retired=1",
            "INSERT INTO authorization_recovery_receipts VALUES('unexpected','{}',1)",
            "DELETE FROM audit",
            "UPDATE sqlite_sequence SET seq=1000",
            "DELETE FROM record_inventory",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state.sqlite");
            let identity = common::identity(&path);
            let store = Store::open_with_cipher(
                &path,
                Zeroizing::new([7; 32]),
                &registry(),
                cipher,
                identity.clone(),
            )
            .unwrap();
            store.audit(&json!({"operation":"fixture"})).unwrap();
            let db = Connection::open(&path).unwrap();
            let original = head(&db);
            db.execute_batch(change).unwrap();
            assert!(
                store
                    .audit(&json!({"operation":"must_not_bless_tampering"}))
                    .is_err(),
                "accepted {change}"
            );
            assert_eq!(head(&db), original, "resigned {change}");
            assert!(Store::verify_recovery_key(&path, &[7; 32], identity.verifier()).is_err());
            drop(store);
            assert!(
                Store::sealed_with_cipher(&path, &registry(), cipher, identity).is_err(),
                "reopened {change}"
            );
            assert_eq!(head(&db), original);
        }
    }
}

#[test]
fn missing_head_is_not_regenerated_and_scope_is_pinned_outside_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.sqlite");
    let identity = common::identity(&path);
    drop(Store::sealed(&path, &registry(), identity.clone()).unwrap());
    let other = tempfile::tempdir().unwrap();
    let foreign = common::identity(&other.path().join("other.sqlite"));
    assert!(Store::sealed(&path, &registry(), foreign).is_err());
    let db = Connection::open(&path).unwrap();
    db.execute("DELETE FROM logical_state", []).unwrap();
    assert!(Store::sealed(&path, &registry(), identity).is_err());
    let count: i64 = db
        .query_row("SELECT count(*) FROM logical_state", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn unchanged_sealed_restart_retains_the_exact_head_and_needs_no_unseal_material() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.sqlite");
    let identity = common::identity(&path);
    drop(
        Store::open(
            &path,
            Zeroizing::new([7; 32]),
            &registry(),
            identity.clone(),
        )
        .unwrap(),
    );
    let db = Connection::open(&path).unwrap();
    let original = head(&db);
    let store = Store::sealed(&path, &registry(), identity).unwrap();
    assert_eq!(store.state(), "sealed");
    assert_eq!(
        head(&db),
        original,
        "startup advanced the replicated logical sequence"
    );
}

#[test]
fn retained_store_anchor_refuses_missing_or_truncated_database_instead_of_genesis() {
    for truncate in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite");
        let identity = common::identity(&path);
        drop(Store::sealed(&path, &registry(), identity.clone()).unwrap());
        if truncate {
            std::fs::write(&path, []).unwrap();
        } else {
            std::fs::remove_file(&path).unwrap();
        }
        assert!(Store::sealed(&path, &registry(), identity).is_err());
        if truncate {
            assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        } else {
            assert!(!path.exists());
        }
    }
}
