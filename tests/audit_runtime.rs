mod common;
use pqc_service::{
    audit::{Envelope, Recipient},
    envelope::StorageCipher,
    integrity::Identity,
    profile::Registry,
    store::Store,
};
use serde_json::json;
use std::sync::Arc;
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap()
}
#[test]
fn sealed_runtime_encrypts_redacts_and_pins_public_recipient_and_cipher() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite");
        let config = common::config(&path);
        let identity = Arc::new(Identity::load(&config).unwrap());
        let store =
            Store::sealed_with_cipher(&path, &registry(), cipher, identity.clone()).unwrap();
        assert!(!store.is_available());
        store.audit(&json!({"operation":"fixture","caller":"PRIVATE_ACTOR_RUNTIME_MARKER","token":"FORBIDDEN_RUNTIME_TOKEN","key_id":null})).unwrap();
        let events = common::audit_events(&path);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["caller"], "PRIVATE_ACTOR_RUNTIME_MARKER");
        assert!(events[0].get("token").is_none());
        assert!(events[0].get("key_id").is_none());
        let db = rusqlite::Connection::open(&path).unwrap();
        let encoded: String = db
            .query_row("SELECT event FROM audit", [], |row| row.get(0))
            .unwrap();
        let event = Envelope::parse(encoded.as_bytes()).unwrap();
        event.verify(identity.verifier()).unwrap();
        assert_eq!(event.header.cipher, cipher);
        assert_eq!(event.header.recipient_id, identity.audit_recipient().id());
        drop(db);
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        for marker in [
            b"PRIVATE_ACTOR_RUNTIME_MARKER".as_slice(),
            b"FORBIDDEN_RUNTIME_TOKEN".as_slice(),
        ] {
            assert!(!bytes.windows(marker.len()).any(|window| window == marker));
        }
        drop(Store::sealed_with_cipher(&path, &registry(), cipher, identity.clone()).unwrap());
        let other_cipher = if cipher == StorageCipher::Aes256Gcm {
            StorageCipher::ChaCha20Poly1305
        } else {
            StorageCipher::Aes256Gcm
        };
        assert!(Store::sealed_with_cipher(&path, &registry(), other_cipher, identity).is_err());
        let mut changed = config.clone();
        changed.audit_recipient_file = dir.path().join("other-audit.json");
        std::fs::write(
            &changed.audit_recipient_file,
            Recipient::generate()
                .unwrap()
                .recipient
                .public_document()
                .unwrap(),
        )
        .unwrap();
        let changed = Arc::new(Identity::load(&changed).unwrap());
        assert!(Store::sealed_with_cipher(&path, &registry(), cipher, changed).is_err());
        assert_eq!(common::audit_events(&path).len(), 1);
    }
}
#[test]
fn audit_policy_tampering_is_detected_before_restart_or_another_append() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.sqlite");
    let identity = common::identity(&path);
    let store = Store::sealed(&path, &registry(), identity.clone()).unwrap();
    store.audit(&json!({"operation":"fixture"})).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("UPDATE audit_policy SET cipher='changed'", [])
        .unwrap();
    assert!(store
        .audit(&json!({"operation":"must_not_append"}))
        .is_err());
    drop(store);
    assert!(Store::sealed(&path, &registry(), identity).is_err());
    assert_eq!(
        db.query_row("SELECT count(*) FROM audit", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
}
