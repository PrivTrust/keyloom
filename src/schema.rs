//! The authoritative application schema is code, never database-discovered trust.
use rusqlite::Connection;
use std::sync::OnceLock;

type Result<T> = std::result::Result<T, &'static str>;
type Object = (String, String, String, Option<String>);

pub(crate) const APPLICATION: &str = r#"PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS storage_policy (singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL, cipher TEXT NOT NULL, database_id BLOB NOT NULL CHECK(length(database_id)=16), root_nonce BLOB NOT NULL, encrypted_root BLOB NOT NULL, keyring_nonce BLOB NOT NULL, encrypted_keyring BLOB NOT NULL, active_key INTEGER NOT NULL CHECK(active_key>=1), encryptions INTEGER NOT NULL CHECK(encryptions>=1), check_nonce BLOB NOT NULL, key_check BLOB NOT NULL, generation INTEGER NOT NULL CHECK(generation>=1), unseal_encryptions INTEGER NOT NULL CHECK(unseal_encryptions>=1), receipt TEXT,keyring_commitment BLOB NOT NULL CHECK(length(keyring_commitment)=48),maintenance_format INTEGER NOT NULL DEFAULT 2 CHECK(maintenance_format=2));
            CREATE TABLE IF NOT EXISTS record_inventory (singleton INTEGER PRIMARY KEY CHECK(singleton=1),storage_key_id INTEGER NOT NULL CHECK(storage_key_id>=1),tag BLOB NOT NULL CHECK(length(tag)=48));
            CREATE TABLE IF NOT EXISTS authorization_recovery_receipts (session_id TEXT PRIMARY KEY,receipt TEXT NOT NULL,completed_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS key_maintenance_receipts (session_id TEXT NOT NULL PRIMARY KEY CHECK(length(session_id)=32 AND session_id NOT GLOB '*[^0-9a-f]*'),intent_sha384 TEXT NOT NULL UNIQUE CHECK(length(intent_sha384)=96 AND intent_sha384 NOT GLOB '*[^0-9a-f]*'),generation INTEGER NOT NULL UNIQUE CHECK(generation>=2),receipt TEXT NOT NULL CHECK(length(CAST(receipt AS BLOB))<=8192),format INTEGER NOT NULL DEFAULT 1 CHECK(format=1));
            CREATE TABLE IF NOT EXISTS unseal_key_usage (fingerprint BLOB PRIMARY KEY CHECK(length(fingerprint)=48), encryptions INTEGER NOT NULL CHECK(encryptions>=1), retired INTEGER NOT NULL CHECK(retired IN (0,1)));
            CREATE TABLE IF NOT EXISTS identity_denials (kind TEXT NOT NULL CHECK(kind IN ('identity','token')), subject TEXT NOT NULL, until INTEGER NOT NULL CHECK(until>=0), PRIMARY KEY(kind,subject));
            CREATE TABLE IF NOT EXISTS authorization_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1),format INTEGER NOT NULL CHECK(format=1),generation INTEGER NOT NULL CHECK(typeof(generation)='integer' AND generation>=0));
            CREATE TABLE IF NOT EXISTS cluster_seal_control (singleton INTEGER PRIMARY KEY CHECK(singleton=1),epoch INTEGER NOT NULL CHECK(epoch>=1),opened INTEGER NOT NULL CHECK(opened IN (0,1)),approvals_sha384 TEXT NOT NULL CHECK(length(approvals_sha384)=96));
            CREATE TABLE IF NOT EXISTS audit_policy (singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL CHECK(version=1),recipient_id TEXT NOT NULL CHECK(length(recipient_id)=96),cipher TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit (sequence INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit_delivery_cursor (singleton INTEGER PRIMARY KEY CHECK(singleton=1),cursor TEXT NOT NULL CHECK(length(CAST(cursor AS BLOB))=4096),receipt TEXT NOT NULL CHECK(length(CAST(receipt AS BLOB))=16384));
            CREATE TABLE IF NOT EXISTS profiles (id TEXT NOT NULL, revision INTEGER NOT NULL, definition_sha384 TEXT NOT NULL CHECK(typeof(definition_sha384)='text' AND length(definition_sha384)=96 AND definition_sha384 NOT GLOB '*[^0-9a-f]*'), PRIMARY KEY(id,revision));
            CREATE TABLE IF NOT EXISTS keys (tenant BLOB NOT NULL CHECK(typeof(tenant)='blob' AND length(tenant)=48), id BLOB NOT NULL CHECK(typeof(id)='blob' AND length(id)=48), metadata TEXT NOT NULL, storage_key_id INTEGER NOT NULL CHECK(storage_key_id>=1), nonce BLOB NOT NULL, encrypted BLOB NOT NULL, public_key_hash BLOB NOT NULL CHECK(length(public_key_hash)=48), PRIMARY KEY(tenant,id));
            CREATE UNIQUE INDEX IF NOT EXISTS nonce_unique ON keys(storage_key_id,nonce);
            CREATE UNIQUE INDEX IF NOT EXISTS public_key_unique ON keys(public_key_hash);"#;
pub(crate) const CLUSTER: &str = "CREATE TABLE IF NOT EXISTS cluster_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL,applied INTEGER NOT NULL,identity_policy TEXT NOT NULL DEFAULT '');CREATE TABLE IF NOT EXISTS cluster_membership(singleton INTEGER PRIMARY KEY CHECK(singleton=1),format INTEGER NOT NULL CHECK(format=1),bootstrap BLOB NOT NULL CHECK(length(bootstrap)<=1024),configuration BLOB NOT NULL CHECK(length(configuration)<=1024),configuration_index INTEGER NOT NULL CHECK(configuration_index>=0));CREATE TABLE IF NOT EXISTS cluster_authority(singleton INTEGER PRIMARY KEY CHECK(singleton=1),format INTEGER NOT NULL CHECK(format=1),root_sha384 TEXT NOT NULL CHECK(length(root_sha384)=96 AND root_sha384 NOT GLOB '*[^0-9a-f]*'),document BLOB NOT NULL CHECK(length(document)<=262144));CREATE TABLE IF NOT EXISTS cluster_membership_view(singleton INTEGER PRIMARY KEY CHECK(singleton=1),format INTEGER NOT NULL CHECK(format=2),revision INTEGER NOT NULL CHECK(revision>=0),view_sha384 TEXT NOT NULL CHECK(length(view_sha384)=96 AND view_sha384 NOT GLOB '*[^0-9a-f]*'),document BLOB NOT NULL CHECK(length(document)<=262144));CREATE TABLE IF NOT EXISTS cluster_membership_chain(singleton INTEGER PRIMARY KEY CHECK(singleton=1),format INTEGER NOT NULL CHECK(format=1),revision INTEGER NOT NULL CHECK(revision>=0),root_sha384 TEXT NOT NULL CHECK(length(root_sha384)=96 AND root_sha384 NOT GLOB '*[^0-9a-f]*'),chain_sha384 TEXT NOT NULL CHECK(length(chain_sha384)=96 AND chain_sha384 NOT GLOB '*[^0-9a-f]*'),document BLOB NOT NULL CHECK(length(document)<=262144));CREATE TABLE IF NOT EXISTS cluster_membership_receipts(operation_id TEXT NOT NULL PRIMARY KEY CHECK(length(operation_id)=96 AND operation_id NOT GLOB '*[^0-9a-f]*'),intent_sha384 TEXT NOT NULL UNIQUE CHECK(length(intent_sha384)=96 AND intent_sha384 NOT GLOB '*[^0-9a-f]*'),revision INTEGER NOT NULL UNIQUE CHECK(revision>=1),applied_index INTEGER NOT NULL UNIQUE CHECK(applied_index>=1),request_sha384 TEXT NOT NULL CHECK(length(request_sha384)=96 AND request_sha384 NOT GLOB '*[^0-9a-f]*'),receipt BLOB NOT NULL CHECK(length(receipt)<=8192),format INTEGER NOT NULL CHECK(format=1))";
pub(crate) const SIGNED_HEAD: &str = "CREATE TABLE logical_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),head TEXT NOT NULL)";

struct Expected {
    standalone: Vec<Object>,
    clustered: Vec<Object>,
}
fn objects(db: &Connection, schema: &str) -> Result<Vec<Object>> {
    let query = match schema {
        "main" => "SELECT type,name,tbl_name,length(sql),length(type),length(name),length(tbl_name),sql FROM main.sqlite_schema ORDER BY type,name LIMIT 129",
        "temp" => "SELECT type,name,tbl_name,length(sql),length(type),length(name),length(tbl_name),sql FROM temp.sqlite_schema ORDER BY type,name LIMIT 129",
        _ => return Err("invalid schema namespace"),
    };
    let mut statement = db.prepare(query).map_err(|_| "schema unavailable")?;
    let rows = statement
        .query_map([], |r| {
            let size: Option<i64> = r.get(3)?;
            if size.is_some_and(|n| !(0..=65536).contains(&n))
                || !(0..=32).contains(&r.get::<_, i64>(4)?)
                || !(0..=256).contains(&r.get::<_, i64>(5)?)
                || !(0..=256).contains(&r.get::<_, i64>(6)?)
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(7)?))
        })
        .map_err(|_| "schema unavailable")?;
    let values = rows
        .collect::<std::result::Result<Vec<Object>, _>>()
        .map_err(|_| "schema unavailable")?;
    if values.len() > 128
        || values
            .iter()
            .any(|(kind, name, table, _)| kind.len() > 32 || name.len() > 256 || table.len() > 256)
    {
        return Err("schema exceeds supported bounds");
    }
    Ok(values)
}
fn expected() -> Result<&'static Expected> {
    static EXPECTED: OnceLock<Result<Expected>> = OnceLock::new();
    EXPECTED
        .get_or_init(|| {
            let db = Connection::open_in_memory().map_err(|_| "schema unavailable")?;
            db.execute_batch(APPLICATION)
                .map_err(|_| "schema unavailable")?;
            db.execute_batch(SIGNED_HEAD)
                .map_err(|_| "schema unavailable")?;
            let standalone = objects(&db, "main")?;
            db.execute_batch(CLUSTER)
                .map_err(|_| "schema unavailable")?;
            Ok(Expected {
                standalone,
                clustered: objects(&db, "main")?,
            })
        })
        .as_ref()
        .map_err(|error| *error)
}
pub(crate) fn verify_signed(db: &Connection) -> Result<bool> {
    verify(db)
}
pub(crate) fn signed_digest(db: &Connection) -> Result<String> {
    verify_signed(db)?;
    let encoded = serde_json::to_vec(&objects(db, "main")?).map_err(|_| "schema unavailable")?;
    Ok(crate::identity::fingerprint(&encoded))
}
pub(crate) fn layout_digest() -> Result<String> {
    let encoded = serde_json::to_vec(&expected()?.standalone).map_err(|_| "schema unavailable")?;
    Ok(crate::identity::fingerprint(&encoded))
}
/// Validate object definitions before reading an application table or view.
/// Returns whether the exact recognized cluster schema is present.
pub(crate) fn verify(db: &Connection) -> Result<bool> {
    if !objects(db, "temp")?.is_empty() {
        return Err("unrecognized temporary schema");
    }
    let actual = objects(db, "main")?;
    let expected = expected()?;
    if actual == expected.standalone {
        Ok(false)
    } else if actual == expected.clustered {
        Ok(true)
    } else {
        Err("unrecognized application schema; legacy or altered databases require explicit offline handling; never discard keys")
    }
}
/// Only a genuinely empty file may receive a new schema. Missing objects in an
/// existing database are corruption, not an invitation to recreate them.
pub(crate) fn initialize(db: &Connection) -> Result<bool> {
    db.execute_batch("PRAGMA trusted_schema=OFF")
        .map_err(|_| "schema unavailable")?;
    let fresh = objects(db, "main")?.is_empty() && objects(db, "temp")?.is_empty();
    if fresh {
        let pages: i64 = db
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .map_err(|_| "schema unavailable")?;
        if pages != 0 {
            return Err("existing database has no recognized schema; never recreate initialized state implicitly");
        }
        db.execute_batch(APPLICATION)
            .map_err(|_| "storage initialization failed")?;
        db.execute_batch(SIGNED_HEAD)
            .map_err(|_| "storage initialization failed")?;
    }
    verify(db)?;
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON; PRAGMA foreign_keys=ON")
        .map_err(|_| "storage configuration failed")?;
    Ok(fresh)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_empty_files_receive_schema_and_missing_objects_are_not_recreated() {
        let db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        assert!(!verify(&db).unwrap());
        db.execute_batch(CLUSTER).unwrap();
        assert!(verify(&db).unwrap());
        db.execute_batch("DROP TABLE audit").unwrap();
        assert!(initialize(&db).is_err());
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name='audit'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn views_triggers_indexes_and_changed_constraints_are_not_trusted_schema() {
        for change in [
            "CREATE TRIGGER alter_denial AFTER INSERT ON audit BEGIN DELETE FROM identity_denials; END",
            "CREATE INDEX extra_identity_index ON identity_denials(subject)",
            "DROP TABLE identity_denials; CREATE TABLE identity_denials(kind TEXT,subject TEXT,until INTEGER)",
            "DROP TABLE storage_policy; CREATE VIEW storage_policy AS SELECT nonexistent_function() AS singleton",
            "CREATE TEMP TABLE identity_denials(kind TEXT,subject TEXT,until INTEGER)",
        ] {
            let db = Connection::open_in_memory().unwrap();
            initialize(&db).unwrap();
            db.execute_batch(change).unwrap();
            assert!(verify(&db).is_err(), "accepted {change}");
            assert!(initialize(&db).is_err(), "repaired {change}");
        }
    }

    #[test]
    fn an_existing_database_with_all_objects_removed_is_not_genesis() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE removed(value TEXT); DROP TABLE removed")
            .unwrap();
        assert!(objects(&db, "main").unwrap().is_empty());
        assert!(initialize(&db).is_err());
        assert!(objects(&db, "main").unwrap().is_empty());
    }
}
