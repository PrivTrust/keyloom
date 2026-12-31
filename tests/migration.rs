#![cfg(feature = "legacy-migration")]
mod common;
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
        migration::migrate(
            &old,
            &new,
            &[7; 32],
            Zeroizing::new([8; 32]),
            &registry(),
            common::identity(&new)
        )
        .unwrap(),
        1
    );
    assert_eq!(std::fs::read(&old).unwrap(), original);
    assert!(!new.with_extension("admission.pending").exists());
    let store = Store::open(
        &new,
        Zeroizing::new([8; 32]),
        &registry(),
        common::identity(&new),
    )
    .unwrap();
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
    // The protected payload includes encrypted metadata as well as the secret.
    assert!(encrypted.len() > secret.len() + 16);
    assert!(!encrypted.windows(64).any(|b| b == &secret[..64]));
    let count: i64 = db
        .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 4);
    let events = common::audit_events(&new);
    assert_eq!(
        events
            .iter()
            .filter(|event| event["operation"] == "key_insert")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event["operation"] == "key_disable")
            .count(),
        1
    );
}
#[test]
fn conversion_rejects_reused_keys_wrong_keys_and_existing_destination_without_source_changes() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old.sqlite");
    let new = dir.path().join("new.sqlite");
    source(&old);
    let original = std::fs::read(&old).unwrap();
    assert!(migration::migrate(
        &old,
        &new,
        &[7; 32],
        Zeroizing::new([7; 32]),
        &registry(),
        common::identity(&new)
    )
    .is_err());
    assert!(!new.exists());
    assert!(migration::migrate(
        &old,
        &new,
        &[9; 32],
        Zeroizing::new([8; 32]),
        &registry(),
        common::identity(&new)
    )
    .is_err());
    // Authentication failure preserves the guarded partial destination.
    assert!(new.exists());
    assert!(new.with_extension("admission.pending").exists());
    assert!(Store::sealed(&new, &registry(), common::identity(&new)).is_err());
    let partial = std::fs::read(&new).unwrap();
    let anchor = std::fs::read(new.with_extension("sqlite.lock")).unwrap();
    let guard = std::fs::read(new.with_extension("admission.json")).unwrap();
    assert!(migration::migrate(
        &old,
        &new,
        &[7; 32],
        Zeroizing::new([8; 32]),
        &registry(),
        common::identity(&new)
    )
    .is_err());
    assert_eq!(std::fs::read(&new).unwrap(), partial);
    assert_eq!(
        std::fs::read(new.with_extension("sqlite.lock")).unwrap(),
        anchor
    );
    assert_eq!(
        std::fs::read(new.with_extension("admission.json")).unwrap(),
        guard
    );
    let new = dir.path().join("occupied.sqlite");
    std::fs::write(&new, b"must not overwrite").unwrap();
    assert!(migration::migrate(
        &old,
        &new,
        &[7; 32],
        Zeroizing::new([8; 32]),
        &registry(),
        common::identity(&new)
    )
    .is_err());
    assert_eq!(std::fs::read(&new).unwrap(), b"must not overwrite");
    assert_eq!(std::fs::read(&old).unwrap(), original);
}

#[test]
fn conversion_preserves_existing_destination_anchors_guards_and_empty_files() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old.sqlite");
    source(&old);
    let source_bytes = std::fs::read(&old).unwrap();
    for (name, extension) in [
        ("anchor", "sqlite.lock"),
        ("guard", "admission.json"),
        ("intent", "admission.pending"),
        ("database", "sqlite"),
    ] {
        let destination = dir.path().join(format!("{name}.sqlite"));
        let marker = destination.with_extension(extension);
        let marker_bytes: &[u8] = if name == "database" {
            b""
        } else {
            b"preserve evidence"
        };
        std::fs::write(&marker, marker_bytes).unwrap();
        assert!(migration::migrate(
            &old,
            &destination,
            &[7; 32],
            Zeroizing::new([8; 32]),
            &registry(),
            common::identity(&destination)
        )
        .is_err());
        assert_eq!(std::fs::read(&marker).unwrap(), marker_bytes);
        if name != "database" {
            assert!(!destination.exists());
        }
        assert_eq!(std::fs::read(&old).unwrap(), source_bytes);
    }
}
