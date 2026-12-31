mod common;
use pqc_service::{envelope::StorageCipher, profile::Registry, store::Store};
use rusqlite::Connection;
use serde_json::Value;
use sha2::{Digest, Sha384};
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()["registry"]
            .clone(),
    )
    .unwrap()
}
#[test]
fn profiles_persist_only_versioned_digests_and_restart_without_exposing_definition_text() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite");
        let mut registry = registry();
        registry.profiles[0].description = Some("PRIVATE_PROFILE_DESCRIPTION_MARKER".into());
        registry.profiles[0].context = "PRIVATE_PROFILE_CONTEXT_MARKER".into();
        registry.validate().unwrap();
        let identity = common::identity(&path);
        let store = Store::sealed_with_cipher(&path, &registry, cipher, identity.clone()).unwrap();
        let db = Connection::open(&path).unwrap();
        let (id, revision, digest): (String, u32, String) = db
            .query_row(
                "SELECT id,revision,definition_sha384 FROM profiles WHERE id=?1 AND revision=?2",
                rusqlite::params![registry.profiles[0].id, registry.profiles[0].revision],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(id, registry.profiles[0].id);
        assert_eq!(revision, registry.profiles[0].revision);
        let encoded =
            serde_json::to_vec(&("keyloom:profile-definition:v1", &registry.profiles[0])).unwrap();
        assert_eq!(digest, format!("{:x}", Sha384::digest(encoded)));
        let columns: Vec<String> = db
            .prepare("PRAGMA table_info(profiles)")
            .unwrap()
            .query_map([], |r| r.get(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(columns, vec!["id", "revision", "definition_sha384"]);
        drop(db);
        drop(store);
        let reopened = Store::sealed_with_cipher(&path, &registry, cipher, identity).unwrap();
        drop(reopened);
        for suffix in ["", "-journal", "-wal", ".lock"] {
            let artifact = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
            if let Ok(bytes) = std::fs::read(artifact) {
                for marker in [
                    b"PRIVATE_PROFILE_DESCRIPTION_MARKER".as_slice(),
                    b"PRIVATE_PROFILE_CONTEXT_MARKER".as_slice(),
                ] {
                    assert!(!bytes.windows(marker.len()).any(|w| w == marker));
                }
            }
        }
    }
}
#[test]
fn same_revision_description_substitution_and_missing_history_are_rejected_without_rewriting_state()
{
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite");
        let registry = registry();
        let identity = common::identity(&path);
        drop(Store::sealed_with_cipher(&path, &registry, cipher, identity.clone()).unwrap());
        let before = std::fs::read(&path).unwrap();
        let mut changed = registry.clone();
        changed.profiles[0].description = Some("changed description".into());
        assert!(matches!(
            Store::sealed_with_cipher(&path, &changed, cipher, identity.clone()),
            Err("profile revision is immutable; create a new revision")
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let mut missing = registry.clone();
        let removed = missing.profiles.remove(0);
        missing.active.remove(&removed.id);
        missing
            .profile_guidance
            .retain(|g| g.profile_id != removed.id);
        assert!(matches!(
            Store::sealed_with_cipher(&path, &missing, cipher, identity),
            Err("historical profile revisions must be retained in configuration")
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}
#[cfg(feature = "test-faults")]
#[test]
fn signed_digest_substitution_is_still_checked_against_trusted_configuration() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite");
        let registry = registry();
        let identity = common::identity(&path);
        let store = Store::sealed_with_cipher(&path, &registry, cipher, identity.clone()).unwrap();
        store
            .apply_test_state(
                "UPDATE profiles SET definition_sha384=printf('%096d',1) WHERE rowid=1",
            )
            .unwrap();
        drop(store);
        assert!(Store::sealed_with_cipher(&path, &registry, cipher, identity).is_err());
    }
}

#[test]
fn old_plaintext_profile_schema_is_not_reinterpreted_or_rewritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.sqlite");
    let identity = common::identity(&path);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE profiles(id TEXT NOT NULL,revision INTEGER NOT NULL,definition TEXT NOT NULL,PRIMARY KEY(id,revision)); INSERT INTO profiles VALUES('legacy',1,'PLAINTEXT_DEFINITION_MARKER')").unwrap();
    drop(db);
    let before = std::fs::read(&path).unwrap();
    assert!(Store::sealed(&path, &registry(), identity).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn existing_keys_keep_historical_profiles_when_a_new_revision_becomes_active() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.sqlite");
        let mut registry = registry();
        registry.profiles[0].description = Some("PRIVATE_HISTORICAL_PROFILE_MARKER".into());
        let old = registry.profiles[0].clone();
        let identity = common::identity(&path);
        let store = Store::open_with_cipher(
            &path,
            zeroize::Zeroizing::new([7; 32]),
            &registry,
            cipher,
            identity.clone(),
        )
        .unwrap();
        let (public, secret) = pqc_service::crypto::generate(&old.algorithm).unwrap();
        store
            .insert(
                pqc_service::store::KeyMetadata {
                    id: "a".repeat(32),
                    tenant: "tenant".into(),
                    profile: old.clone(),
                    public_key: public,
                    created_at: 1,
                    replaces: None,
                },
                &secret,
            )
            .unwrap();
        drop(store);
        let mut new = old.clone();
        new.revision += 1;
        new.context = "next-profile-context.v2".into();
        registry.active.insert(new.id.clone(), new.revision);
        registry.profiles.push(new.clone());
        registry.validate().unwrap();
        let store = Store::open_with_cipher(
            &path,
            zeroize::Zeroizing::new([7; 32]),
            &registry,
            cipher,
            identity,
        )
        .unwrap();
        let record = store.load("tenant", &"a".repeat(32)).unwrap();
        assert_eq!(record.metadata.profile, old);
        assert!(record.secret.as_slice() == secret.as_slice());
        assert_eq!(
            registry.resolve(&new.id, None).unwrap().revision,
            new.revision
        );
        drop(record);
        drop(store);
        let bytes = std::fs::read(path).unwrap();
        assert!(!bytes
            .windows(b"PRIVATE_HISTORICAL_PROFILE_MARKER".len())
            .any(|w| w == b"PRIVATE_HISTORICAL_PROFILE_MARKER"));
    }
}
