#![cfg(feature = "legacy-migration")]
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use pqc_service::{
    migration,
    profile::Registry,
    store::{KeyMetadata, Store},
};
use rusqlite::{params, Connection};
use zeroize::Zeroizing;
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap()
}
fn source(path: &std::path::Path) -> Vec<u8> {
    let db = Connection::open(path).unwrap();
    db.execute_batch("CREATE TABLE profiles(id TEXT,revision INTEGER,definition TEXT);CREATE TABLE audit(sequence INTEGER PRIMARY KEY,event TEXT); CREATE TABLE keys(tenant TEXT,id TEXT,metadata TEXT,nonce BLOB,encrypted BLOB,disabled INTEGER);").unwrap();
    let registry = registry();
    let profile = registry.get("session-kem", 1).unwrap().clone();
    db.execute(
        "INSERT INTO profiles VALUES(?1,?2,?3)",
        params![
            profile.id,
            profile.revision,
            serde_json::to_string(&profile).unwrap()
        ],
    )
    .unwrap();
    db.execute(
        "INSERT INTO audit VALUES(1,?1)",
        ["{\"state\":\"previous-operation\"}"],
    )
    .unwrap();
    let metadata = KeyMetadata {
        id: "a".repeat(32),
        tenant: "tenant-a".into(),
        profile,
        public_key: vec![1; 1184],
        created_at: 100,
        replaces: None,
    };
    let aad = serde_json::to_string(&metadata).unwrap();
    let nonce = [3; 24];
    let secret = vec![42; 2400];
    let cipher = XChaCha20Poly1305::new((&[7u8; 32]).into());
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &secret,
                aad: aad.as_bytes(),
            },
        )
        .unwrap();
    db.execute(
        "INSERT INTO keys VALUES(?1,?2,?3,?4,?5,1)",
        params![
            metadata.tenant,
            metadata.id,
            aad,
            nonce.as_slice(),
            encrypted
        ],
    )
    .unwrap();
    secret
}
#[test]
fn offline_conversion_preserves_source_identity_profiles_audit_and_disabled_state() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old.sqlite");
    let new = dir.path().join("new.sqlite");
    let secret = source(&old);
    let original = std::fs::read(&old).unwrap();
    assert_eq!(
        migration::migrate(&old, &new, &[7; 32], Zeroizing::new([8; 32]), &registry()).unwrap(),
        1
    );
    assert_eq!(std::fs::read(&old).unwrap(), original);
    let store = Store::open(&new, Zeroizing::new([8; 32]), &registry()).unwrap();
    let r = store.load("tenant-a", &"a".repeat(32)).unwrap();
    assert_eq!(*r.secret, secret);
    assert!(r.disabled);
    assert_eq!(r.metadata.profile.revision, 1);
    assert!(!r.metadata.profile.algorithm.is_cnsa2());
    let db = Connection::open(&new).unwrap();
    let (nonce, encrypted): (Vec<u8>, Vec<u8>) = db
        .query_row("SELECT nonce,encrypted FROM keys", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(nonce.len(), 12);
    assert_eq!(encrypted.len(), secret.len() + 16);
    assert!(!encrypted.windows(64).any(|b| b == &secret[..64]));
    let count: i64 = db
        .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
}
#[test]
fn conversion_rejects_reused_keys_wrong_keys_and_existing_destination_without_source_changes() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old.sqlite");
    let new = dir.path().join("new.sqlite");
    source(&old);
    let original = std::fs::read(&old).unwrap();
    assert!(
        migration::migrate(&old, &new, &[7; 32], Zeroizing::new([7; 32]), &registry()).is_err()
    );
    assert!(!new.exists());
    assert!(
        migration::migrate(&old, &new, &[9; 32], Zeroizing::new([8; 32]), &registry()).is_err()
    );
    assert!(!new.exists());
    std::fs::write(&new, b"must not overwrite").unwrap();
    assert!(
        migration::migrate(&old, &new, &[7; 32], Zeroizing::new([8; 32]), &registry()).is_err()
    );
    assert_eq!(std::fs::read(&new).unwrap(), b"must not overwrite");
    assert_eq!(std::fs::read(&old).unwrap(), original);
}
