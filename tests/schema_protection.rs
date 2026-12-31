mod common;
use pqc_service::{profile::Registry, store::Store};
use rusqlite::Connection;
use serde_json::json;

fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap()
}

#[test]
fn runtime_schema_tampering_blocks_writes_before_triggers_execute() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.sqlite");
    let store = Store::sealed(&path, &registry(), common::identity(&path)).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER remove_denials AFTER INSERT ON audit BEGIN DELETE FROM profiles; END",
    )
    .unwrap();
    assert!(store.audit(&json!({"operation":"test"})).is_err());
    let denied: i64 = db
        .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
        .unwrap();
    let audit: i64 = db
        .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
        .unwrap();
    assert_eq!((denied, audit), (registry().profiles.len() as i64, 0));
    db.execute_batch("DROP TRIGGER remove_denials").unwrap();
    store.audit(&json!({"operation":"test"})).unwrap();
}

#[test]
fn startup_rejects_substituted_views_and_missing_tables_without_repairing_them() {
    for change in [
        "DROP TABLE storage_policy; CREATE VIEW storage_policy AS SELECT nonexistent_function() AS singleton",
        "DROP TABLE identity_denials",
        "CREATE INDEX unauthorized_index ON profiles(id)",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.sqlite");
        drop(Store::sealed(&path, &registry(), common::identity(&path)).unwrap());
        let db = Connection::open(&path).unwrap();
        db.execute_batch(change).unwrap();
        let before: Vec<(String,Option<String>)> = db.prepare("SELECT name,sql FROM sqlite_schema ORDER BY name").unwrap()
            .query_map([], |r| Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
        assert!(Store::sealed(&path, &registry(), common::identity(&path)).is_err());
        let after: Vec<(String,Option<String>)> = db.prepare("SELECT name,sql FROM sqlite_schema ORDER BY name").unwrap()
            .query_map([], |r| Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<Result<_,_>>().unwrap();
        assert_eq!(before,after);
    }
}
