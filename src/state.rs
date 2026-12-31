//! Signed logical-state manifests verified within pinned database transactions.
use crate::{
    identity::fingerprint,
    integrity::{Identity, Proof, Purpose, Trust},
    schema,
};
use rusqlite::{types::ValueRef, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

type Result<T> = std::result::Result<T, &'static str>;
pub(crate) const FORMAT: u32 = 2;
const MAX_HEAD_BYTES: i64 = 16384;
pub(crate) const MAX_CONTENT_BYTES: u64 = 32 * 1024 * 1024;
pub(crate) const MAX_ROWS: u64 = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stamp {
    pub sequence: u64,
    pub digest: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Head {
    version: u32,
    scope: String,
    database_id: String,
    sequence: u64,
    digest: String,
    previous_digest: Option<String>,
    proof: Proof,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Transition {
    pub before: Stamp,
    pub after: Head,
}
impl Head {
    pub fn stamp(&self) -> Stamp {
        Stamp {
            sequence: self.sequence,
            digest: self.digest.clone(),
        }
    }
    fn message(&self) -> Result<Vec<u8>> {
        frame(
            self.version,
            &self.scope,
            &self.database_id,
            self.sequence,
            &self.digest,
            self.previous_digest.as_deref(),
        )
    }
    pub(crate) fn authenticate(&self, identity: &Trust, current: bool) -> Result<()> {
        if self.version != FORMAT
            || self.scope != identity.scope()
            || self.database_id != database_id(identity.scope())
            || self.sequence > i64::MAX as u64
            || self.digest.len() != 96
            || !self
                .digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || match &self.previous_digest {
                None => self.sequence != 0,
                Some(digest) => {
                    self.sequence == 0
                        || digest.len() != 96
                        || !digest
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }
            }
        {
            return Err("invalid logical-state head");
        }
        if current {
            identity.verify_current(
                Purpose::StateManifest,
                self.sequence,
                &self.message()?,
                &self.proof,
            )
        } else {
            identity.verify(
                Purpose::StateManifest,
                self.sequence,
                &self.message()?,
                &self.proof,
            )
        }
    }
}
impl Transition {
    pub fn authenticate(&self, identity: &Trust, current: bool) -> Result<()> {
        if self.before.sequence.checked_add(1) != Some(self.after.sequence) {
            return Err("logical-state sequence mismatch");
        }
        if self.after.previous_digest.as_ref() != Some(&self.before.digest) {
            return Err("logical-state predecessor mismatch");
        }
        self.after.authenticate(identity, current)
    }
}
fn database_id(scope: &str) -> String {
    // A public installation identifier, not a derived encryption key. A unique
    // deployment scope is provisioned outside the untrusted database.
    fingerprint(
        &[
            b"keyloom:logical-database:v1\0".as_slice(),
            scope.as_bytes(),
        ]
        .concat(),
    )
}
fn frame(
    version: u32,
    scope: &str,
    database: &str,
    sequence: u64,
    digest: &str,
    previous: Option<&str>,
) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        "keyloom:logical-state-head:v1",
        version,
        scope,
        database,
        sequence,
        digest,
        previous,
    ))
    .map_err(|_| "logical-state frame unavailable")
}
fn sign(
    identity: &Identity,
    sequence: u64,
    digest: String,
    previous_digest: Option<String>,
) -> Result<Head> {
    sign_with(
        identity,
        identity.verifier(),
        sequence,
        digest,
        previous_digest,
    )
}
fn sign_with(
    identity: &Identity,
    trust: &Trust,
    sequence: u64,
    digest: String,
    previous_digest: Option<String>,
) -> Result<Head> {
    if sequence > i64::MAX as u64 {
        return Err("logical-state sequence exhausted");
    }
    let database_id = database_id(identity.scope());
    let proof = identity.sign_current_with(
        trust,
        Purpose::StateManifest,
        sequence,
        &frame(
            FORMAT,
            identity.scope(),
            &database_id,
            sequence,
            &digest,
            previous_digest.as_deref(),
        )?,
    )?;
    Ok(Head {
        version: FORMAT,
        scope: identity.scope().into(),
        database_id,
        sequence,
        digest,
        previous_digest,
        proof,
    })
}
fn require_transaction(db: &Connection) -> Result<()> {
    if db.is_autocommit() {
        Err("logical-state operations require a pinned transaction")
    } else {
        Ok(())
    }
}
fn read_head(db: &Connection) -> Result<Head> {
    // Schema validation must precede this function: logical_state must be the
    // recognized table, never an attacker-supplied view.
    let mut query=db.prepare("SELECT singleton,length(CAST(head AS BLOB)),head FROM logical_state ORDER BY singleton LIMIT 2")
        .map_err(|_|"logical-state head unavailable")?;
    let mut rows = query
        .query([])
        .map_err(|_| "logical-state head unavailable")?;
    let row = rows
        .next()
        .map_err(|_| "logical-state head unavailable")?
        .ok_or("logical-state head missing or ambiguous")?;
    let singleton: i64 = row.get(0).map_err(|_| "logical-state head unavailable")?;
    let length: i64 = row.get(1).map_err(|_| "logical-state head unavailable")?;
    if singleton != 1 || !(1..=MAX_HEAD_BYTES).contains(&length) {
        return Err("logical-state head missing or ambiguous");
    }
    let encoded: String = row.get(2).map_err(|_| "logical-state head unavailable")?;
    if rows
        .next()
        .map_err(|_| "logical-state head unavailable")?
        .is_some()
    {
        return Err("logical-state head missing or ambiguous");
    }
    serde_json::from_str(&encoded).map_err(|_| "invalid logical-state head")
}

fn write_head(db: &Connection, head: &Head) -> Result<()> {
    require_transaction(db)?;
    let encoded = serde_json::to_string(head).map_err(|_| "logical-state head unavailable")?;
    if encoded.len() > MAX_HEAD_BYTES as usize {
        return Err("logical-state head exceeds bounds");
    }
    db.execute("INSERT INTO logical_state(singleton,head) VALUES(1,?1) ON CONFLICT(singleton) DO UPDATE SET head=excluded.head", [encoded])
        .map_err(|_| "logical-state head persistence failed")?;
    Ok(())
}

// Explicit ordering covers all application values. Receipt rowid determines
// retention and latest-receipt selection and is therefore protected as data.
// The applied index is consensus bookkeeping; version and identity policy are
// application state and must not inherit that exception.
const TABLES: &[(&str, &str)] = &[
    (
        "cluster_seal_control",
        "SELECT * FROM cluster_seal_control ORDER BY singleton",
    ),
    (
        "authorization_state",
        "SELECT * FROM authorization_state ORDER BY singleton",
    ),
    (
        "storage_policy",
        "SELECT * FROM storage_policy ORDER BY singleton",
    ),
    (
        "record_inventory",
        "SELECT * FROM record_inventory ORDER BY singleton",
    ),
    (
        "authorization_recovery_receipts",
        "SELECT rowid,* FROM authorization_recovery_receipts ORDER BY rowid",
    ),
    (
        "key_maintenance_receipts",
        "SELECT * FROM key_maintenance_receipts ORDER BY generation",
    ),
    (
        "unseal_key_usage",
        "SELECT * FROM unseal_key_usage ORDER BY fingerprint",
    ),
    (
        "identity_denials",
        "SELECT * FROM identity_denials ORDER BY kind,subject",
    ),
    (
        "audit_policy",
        "SELECT * FROM audit_policy ORDER BY singleton",
    ),
    ("audit", "SELECT * FROM audit ORDER BY sequence"),
    (
        "audit_delivery_cursor",
        "SELECT * FROM audit_delivery_cursor ORDER BY singleton",
    ),
    ("profiles", "SELECT * FROM profiles ORDER BY id,revision"),
    ("keys", "SELECT * FROM keys ORDER BY tenant,id"),
    (
        "sqlite_sequence",
        "SELECT name,seq FROM sqlite_sequence ORDER BY name,seq",
    ),
];
/// All members must start with the same profile-only logical contents. A
/// previously used standalone store cannot seed independently divergent voters.
pub(crate) fn assert_initial_cluster_store(db: &Connection, identity: &Identity) -> Result<()> {
    let head = verify(db, identity.verifier())?;
    let cipher: String = db
        .query_row(
            "SELECT cipher FROM audit_policy WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(|_| "cluster audit policy missing")?;
    crate::audit::pin_policy(
        db,
        identity,
        crate::envelope::StorageCipher::from_format(&cipher)?,
        false,
    )?;
    if schema::verify_signed(db)? || head.sequence != 1 {
        return Err("cluster genesis requires fresh profile-and-audit-policy signed storage");
    }
    for (table, _) in TABLES {
        if *table == "authorization_state" {
            if crate::authorization_state::generation(db)? != 0 {
                return Err("cluster bootstrap requires initial authorization generation");
            }
            continue;
        }
        if *table == "profiles" || *table == "audit_policy" {
            continue;
        }
        let count: i64 = db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .map_err(|_| "cluster genesis inventory unavailable")?;
        if count != 0 {
            return Err("cluster genesis requires fresh profile-and-audit-policy signed storage");
        }
    }
    Ok(())
}
/// Reconstruct only the fixed public bootstrap model, never retained SQL.
/// Cluster profile definitions and the audit recipient/cipher are immutable
/// within the currently supported startup manifest.
pub(crate) fn cluster_genesis_stamp(application: &Connection) -> Result<Stamp> {
    schema::verify_signed(application)?;
    let model =
        Connection::open_in_memory().map_err(|_| "checkpoint bootstrap model unavailable")?;
    model
        .execute_batch(schema::APPLICATION)
        .map_err(|_| "checkpoint bootstrap schema unavailable")?;
    model
        .execute_batch(schema::SIGNED_HEAD)
        .map_err(|_| "checkpoint bootstrap schema unavailable")?;
    model
        .execute_batch(schema::CLUSTER)
        .map_err(|_| "checkpoint bootstrap schema unavailable")?;
    model
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|_| "checkpoint bootstrap transaction unavailable")?;
    crate::authorization_state::initialize(&model)?;
    model
        .execute("INSERT INTO cluster_state VALUES(1,0,0,'')", [])
        .map_err(|_| "checkpoint bootstrap state unavailable")?;
    crate::cluster::membership::Applied::load(application)?.copy_genesis(&model)?;
    if let Some(root) = crate::cluster::authority::runtime::Stored::load(application)? {
        root.copy_genesis(&model)?;
    }
    let (version, recipient, cipher): (u32, String, String) = application
        .query_row(
            "SELECT version,recipient_id,cipher FROM audit_policy WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|_| "checkpoint bootstrap audit policy unavailable")?;
    model
        .execute(
            "INSERT INTO audit_policy VALUES(1,?1,?2,?3)",
            rusqlite::params![version, recipient, cipher],
        )
        .map_err(|_| "checkpoint bootstrap audit policy invalid")?;
    let mut profiles = application
        .prepare("SELECT id,revision,definition_sha384 FROM profiles ORDER BY id,revision")
        .map_err(|_| "checkpoint bootstrap profiles unavailable")?;
    let mut rows = profiles
        .query([])
        .map_err(|_| "checkpoint bootstrap profiles unavailable")?;
    while let Some(row) = rows
        .next()
        .map_err(|_| "checkpoint bootstrap profile invalid")?
    {
        let (id, revision, digest): (String, u32, String) = (
            row.get(0)
                .map_err(|_| "checkpoint bootstrap profile invalid")?,
            row.get(1)
                .map_err(|_| "checkpoint bootstrap profile invalid")?,
            row.get(2)
                .map_err(|_| "checkpoint bootstrap profile invalid")?,
        );
        model
            .execute(
                "INSERT INTO profiles VALUES(?1,?2,?3)",
                rusqlite::params![id, revision, digest],
            )
            .map_err(|_| "checkpoint bootstrap profile invalid")?;
    }
    Ok(Stamp {
        sequence: 2,
        digest: content_digest(&model)?,
    })
}
pub(crate) fn content_digest(db: &Connection) -> Result<String> {
    Ok(content_observation(db)?.digest)
}
pub(crate) struct ContentObservation {
    pub digest: String,
    pub rows: u64,
    pub encoded_value_bytes: u64,
}
fn content_observation(db: &Connection) -> Result<ContentObservation> {
    let clustered = schema::verify_signed(db)?;
    crate::authorization_state::generation(db)?;
    let mut hash = Sha384::new();
    hash.update(b"keyloom:logical-state-content:v1\0");
    hash.update(schema::signed_digest(db)?.as_bytes());
    let mut bytes = 0u64;
    let mut rows = 0u64;
    for (name, sql) in TABLES.iter().copied().chain(clustered.then_some((
        "cluster_state",
        "SELECT singleton,version,identity_policy FROM cluster_state ORDER BY singleton",
    ))).chain(clustered.then_some((
        "cluster_membership",
        "SELECT singleton,format,bootstrap,configuration,configuration_index FROM cluster_membership ORDER BY singleton",
    ))).chain(clustered.then_some((
        "cluster_authority",
        "SELECT singleton,format,root_sha384,document FROM cluster_authority ORDER BY singleton",
    ))).chain(clustered.then_some((
        "cluster_membership_view",
        "SELECT singleton,format,revision,view_sha384,document FROM cluster_membership_view ORDER BY singleton",
    ))).chain(clustered.then_some((
        "cluster_membership_chain",
        "SELECT singleton,format,revision,root_sha384,chain_sha384,document FROM cluster_membership_chain ORDER BY singleton",
    ))).chain(clustered.then_some((
        "cluster_membership_receipts",
        "SELECT operation_id,intent_sha384,revision,applied_index,request_sha384,receipt,format FROM cluster_membership_receipts ORDER BY revision",
    ))) {
        hash.update([0x01]);
        hash.update((name.len() as u64).to_be_bytes());
        hash.update(name.as_bytes());
        let mut query = db
            .prepare(sql)
            .map_err(|_| "logical-state inventory unavailable")?;
        let columns = query.column_count();
        hash.update((columns as u64).to_be_bytes());
        let mut result = query
            .query([])
            .map_err(|_| "logical-state inventory unavailable")?;
        let mut table_rows = 0u64;
        while let Some(row) = result
            .next()
            .map_err(|_| "logical-state inventory unavailable")?
        {
            rows += 1;
            if rows > MAX_ROWS {
                return Err("logical-state row bound exceeded");
            }
            table_rows += 1;
            hash.update([0x02]);
            for index in 0..columns {
                let value = row
                    .get_ref(index)
                    .map_err(|_| "logical-state value unavailable")?;
                let size = match value {
                    ValueRef::Null => 1,
                    ValueRef::Integer(_) | ValueRef::Real(_) => 9,
                    ValueRef::Text(v) | ValueRef::Blob(v) => 9u64
                        .checked_add(v.len() as u64)
                        .ok_or("logical-state size exhausted")?,
                };
                bytes = bytes
                    .checked_add(size)
                    .ok_or("logical-state size exhausted")?;
                if bytes > MAX_CONTENT_BYTES {
                    return Err("logical-state content bound exceeded");
                }
                match value {
                    ValueRef::Null => hash.update([0]),
                    ValueRef::Integer(v) => {
                        hash.update([1]);
                        hash.update(v.to_be_bytes());
                    }
                    ValueRef::Real(v) => {
                        hash.update([2]);
                        hash.update(v.to_bits().to_be_bytes());
                    }
                    ValueRef::Text(v) => {
                        hash.update([3]);
                        hash.update((v.len() as u64).to_be_bytes());
                        hash.update(v);
                    }
                    ValueRef::Blob(v) => {
                        hash.update([4]);
                        hash.update((v.len() as u64).to_be_bytes());
                        hash.update(v);
                    }
                }
            }
        }
        hash.update([0x03]);
        hash.update(table_rows.to_be_bytes());
    }
    Ok(ContentObservation {
        digest: hash.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        rows,
        encoded_value_bytes: bytes,
    })
}
/// Only an explicitly new, empty logical store may receive its initial head.
/// Missing heads on populated stores must never trigger automatic adoption.
/// The constructor must independently establish that it created a new store;
/// empty tables are a secondary check, not permission to adopt an existing file.
pub(crate) fn genesis(db: &Connection, identity: &Identity) -> Result<Head> {
    require_transaction(db)?;
    let clustered = schema::verify_signed(db)?;
    let heads: i64 = db
        .query_row("SELECT count(*) FROM logical_state", [], |r| r.get(0))
        .map_err(|_| "logical-state head unavailable")?;
    if heads != 0 {
        return Err("logical-state genesis already exists");
    }
    for (name, _) in TABLES {
        let count: i64 = db
            .query_row(&format!("SELECT count(*) FROM {name}"), [], |r| r.get(0))
            .map_err(|_| "logical-state genesis unavailable")?;
        if count != 0 {
            return Err("populated database cannot receive a genesis head");
        }
    }
    if clustered {
        let valid: bool = db.query_row("SELECT count(*)=1 AND COALESCE(min(singleton=1 AND version=0 AND applied=0 AND identity_policy=''),0) FROM cluster_state", [], |r|r.get(0))
            .map_err(|_| "logical-state genesis unavailable")?;
        if !valid {
            return Err("invalid cluster genesis state");
        }
    }
    crate::authorization_state::initialize(db)?;
    let head = sign(identity, 0, content_digest(db)?, None)?;
    write_head(db, &head)?;
    Ok(head)
}
/// Verify before reading authorization state or planning any mutation, while
/// retaining the same transaction snapshot through the subsequent operation.
pub(crate) fn verify(db: &Connection, identity: &Trust) -> Result<Head> {
    Ok(verify_observed(db, identity)?.0)
}
pub(crate) fn verify_observed(
    db: &Connection,
    identity: &Trust,
) -> Result<(Head, ContentObservation)> {
    require_transaction(db)?;
    schema::verify_signed(db)?;
    let head = read_head(db)?;
    head.authenticate(identity, false)?;
    let observation = content_observation(db)?;
    if observation.digest != head.digest {
        return Err("logical-state content mismatch");
    }
    Ok((head, observation))
}
/// Cold authority re-attestation, not an application mutation. The caller must
/// independently constrain changes and bind predecessor/successor artifacts.
/// Preserving sequence and predecessor is necessary for a same-position Raft
/// checkpoint; ordinary mutations must continue to use `advance`.
pub(crate) fn reattest(db: &Connection, identity: &Identity, before: &Head) -> Result<Head> {
    reattest_with_trust(db, identity, identity.verifier(), before)
}
pub(crate) fn reattest_with_trust(
    db: &Connection,
    identity: &Identity,
    trust: &Trust,
    before: &Head,
) -> Result<Head> {
    require_transaction(db)?;
    schema::verify_signed(db)?;
    if read_head(db)? != *before {
        return Err("logical-state head changed before re-attestation");
    }
    before.authenticate(trust, false)?;
    let after = sign_with(
        identity,
        trust,
        before.sequence,
        content_digest(db)?,
        before.previous_digest.clone(),
    )?;
    write_head(db, &after)?;
    Ok(after)
}
pub(crate) fn verify_reattested(
    db: &Connection,
    identity: &Trust,
    node: u64,
    before: &Head,
    expected_digest: &str,
) -> Result<Head> {
    let after = verify(db, identity)?;
    after.authenticate(identity, true)?;
    if after.sequence != before.sequence
        || after.previous_digest != before.previous_digest
        || after.digest != expected_digest
        || after.proof.node_id != node
    {
        return Err("service transformation changed logical checkpoint semantics");
    }
    Ok(after)
}
/// Caller must have obtained `before` by verifying this pinned transaction
/// before executing its trusted application mutations.
pub(crate) fn advance(db: &Connection, identity: &Identity, before: &Head) -> Result<Transition> {
    advance_with_trust(db, identity, identity.verifier(), before)
}
pub(crate) fn advance_with_trust(
    db: &Connection,
    identity: &Identity,
    trust: &Trust,
    before: &Head,
) -> Result<Transition> {
    require_transaction(db)?;
    schema::verify_signed(db)?;
    if read_head(db)? != *before {
        return Err("logical-state head changed during mutation");
    }
    before.authenticate(trust, false)?;
    let next = before
        .sequence
        .checked_add(1)
        .ok_or("logical-state sequence exhausted")?;
    let after = sign_with(
        identity,
        trust,
        next,
        content_digest(db)?,
        Some(before.digest.clone()),
    )?;
    write_head(db, &after)?;
    Ok(Transition {
        before: before.stamp(),
        after,
    })
}
/// After authenticated, deterministic SQL has been applied in a transaction,
/// accept only the exact resulting state signed by the proposer. Historical
/// replay may verify bounded retired keys; new admission requires current keys.
pub(crate) fn accept(
    db: &Connection,
    identity: &Trust,
    before: &Head,
    transition: &Transition,
    current: bool,
) -> Result<()> {
    require_transaction(db)?;
    schema::verify_signed(db)?;
    if read_head(db)? != *before || before.stamp() != transition.before {
        return Err("logical-state transition precondition mismatch");
    }
    before.authenticate(identity, false)?;
    transition.authenticate(identity, current)?;
    if content_digest(db)? != transition.after.digest {
        return Err("logical-state transition result mismatch");
    }
    write_head(db, &transition.after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn identities() -> Vec<Arc<Identity>> {
        Identity::test_cluster("signed-state-test", &[1, 2, 3])
    }
    fn empty(identity: &Identity, clustered: bool) -> Connection {
        let db = Connection::open_in_memory().unwrap();
        schema::initialize(&db).unwrap();
        if clustered {
            db.execute_batch(schema::CLUSTER).unwrap();
            db.execute("INSERT INTO cluster_state VALUES(1,0,0,'')", [])
                .unwrap();
        }
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        genesis(&db, identity).unwrap();
        db.execute_batch("COMMIT").unwrap();
        db
    }
    fn populated(identity: &Identity) -> Connection {
        let db = empty(identity, false);
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = verify(&db, identity).unwrap();
        db.execute_batch("INSERT INTO storage_policy VALUES(1,7,'chacha20-poly1305',zeroblob(16),X'01',X'02',X'03',X'04',1,1,X'05',X'06',1,1,NULL,zeroblob(48),2);
            INSERT INTO record_inventory VALUES(1,1,zeroblob(48));
            INSERT INTO authorization_recovery_receipts VALUES('one','{}',1);
            INSERT INTO key_maintenance_receipts(session_id,intent_sha384,generation,receipt) VALUES(printf('%032d',1),printf('%096d',1),2,'{}');
            INSERT INTO unseal_key_usage VALUES(zeroblob(48),1,0);
            INSERT INTO identity_denials VALUES('identity','person',0);
            INSERT INTO audit(event) VALUES('{\"state\":\"test\"}');
            INSERT INTO profiles VALUES('profile',1,printf('%096d',0));
            INSERT INTO keys VALUES(zeroblob(48),zeroblob(48),'protected-record-v2',1,X'01',X'02',zeroblob(48));").unwrap();
        crate::audit::pin_policy(
            &db,
            identity,
            crate::envelope::StorageCipher::default(),
            true,
        )
        .unwrap();
        advance(&db, identity, &before).unwrap();
        db.execute_batch("COMMIT").unwrap();
        db
    }
    fn checked(db: &Connection, identity: &Identity) -> Result<Head> {
        db.execute_batch("BEGIN DEFERRED").unwrap();
        let result = verify(db, identity);
        db.execute_batch("ROLLBACK").unwrap();
        result
    }

    #[test]
    fn cluster_bootstrap_accepts_only_the_shared_initial_profiles_and_audit_policy() {
        let ids = identities();
        let db = empty(&ids[0], false);
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = verify(&db, ids[0].verifier()).unwrap();
        db.execute("INSERT INTO profiles VALUES('p',1,printf('%096d',0))", [])
            .unwrap();
        crate::audit::pin_policy(
            &db,
            &ids[0],
            crate::envelope::StorageCipher::default(),
            true,
        )
        .unwrap();
        advance(&db, &ids[0], &before).unwrap();
        assert_initial_cluster_store(&db, &ids[0]).unwrap();
        let before = verify(&db, ids[0].verifier()).unwrap();
        db.execute("INSERT INTO audit(event) VALUES('{}')", [])
            .unwrap();
        advance(&db, &ids[0], &before).unwrap();
        assert!(assert_initial_cluster_store(&db, &ids[0]).is_err());
        db.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn all_logical_classes_and_semantic_ordering_are_in_the_inventory() {
        let ids = identities();
        for mutation in [
            "UPDATE storage_policy SET encryptions=2",
            "UPDATE storage_policy SET generation=2",
            "UPDATE storage_policy SET receipt='{}'",
            "UPDATE storage_policy SET keyring_commitment=CAST(printf('%048d',1) AS BLOB)",
            "UPDATE record_inventory SET tag=randomblob(48)",
            "DELETE FROM record_inventory",
            "UPDATE authorization_recovery_receipts SET rowid=99",
            "UPDATE authorization_recovery_receipts SET receipt='changed'",
            "UPDATE key_maintenance_receipts SET receipt='changed'",
            "UPDATE key_maintenance_receipts SET generation=3",
            "UPDATE key_maintenance_receipts SET intent_sha384=printf('%096d',2)",
            "DELETE FROM key_maintenance_receipts",
            "UPDATE unseal_key_usage SET encryptions=2",
            "UPDATE unseal_key_usage SET retired=1",
            "DELETE FROM identity_denials",
            "UPDATE identity_denials SET until=1",
            "UPDATE audit_policy SET cipher='changed'",
            "DELETE FROM audit_policy",
            "UPDATE audit SET event='changed'",
            "UPDATE audit SET sequence=9",
            "DELETE FROM audit",
            "UPDATE sqlite_sequence SET seq=0",
            "UPDATE profiles SET definition_sha384=printf('%096d',1)",
            "UPDATE keys SET id=CAST(printf('%048d',1) AS BLOB)",
            "UPDATE keys SET metadata='changed'",
            "UPDATE keys SET encrypted=X'03'",
            "DELETE FROM keys",
            "INSERT INTO identity_denials VALUES('token','extra',100)",
        ] {
            let db = populated(&ids[0]);
            assert_eq!(checked(&db, &ids[1]).unwrap().sequence, 1);
            db.execute_batch(mutation).unwrap();
            assert!(checked(&db, &ids[1]).is_err(), "accepted {mutation}");
        }
    }

    #[test]
    fn genesis_cannot_adopt_populated_or_previously_signed_state() {
        let ids = identities();
        let db = populated(&ids[0]);
        assert!(
            genesis(&db, &ids[0]).is_err(),
            "unbounded transaction accepted"
        );
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(genesis(&db, &ids[0]).is_err(), "existing head overwritten");
        db.execute("DELETE FROM logical_state", []).unwrap();
        assert!(verify(&db, &ids[0]).is_err());
        assert!(
            genesis(&db, &ids[0]).is_err(),
            "missing head was regenerated"
        );
        db.execute_batch("ROLLBACK").unwrap();
        assert!(checked(&db, &ids[0]).is_ok());
    }

    #[test]
    fn schema_is_validated_before_a_substituted_head_view_is_queried() {
        let ids = identities();
        let db = populated(&ids[0]);
        db.execute_batch("DROP TABLE logical_state;CREATE VIEW logical_state AS SELECT nonexistent_function() AS head").unwrap();
        assert_eq!(
            checked(&db, &ids[0]).unwrap_err(),
            "unrecognized application schema; legacy or altered databases require explicit offline handling; never discard keys"
        );
    }

    #[test]
    fn head_authentication_binds_scope_identity_sequence_digest_and_purpose() {
        let ids = identities();
        let db = populated(&ids[0]);
        let head = checked(&db, &ids[1]).unwrap();
        let foreign = Identity::test_cluster("foreign-state", &[1, 2, 3]);
        assert!(checked(&db, &foreign[0]).is_err());
        let unknown = identities();
        assert!(checked(&db, &unknown[0]).is_err());
        let mut changed = head.clone();
        changed.database_id = "0".repeat(96);
        assert!(changed.authenticate(&ids[1], false).is_err());
        let mut changed = head.clone();
        changed.sequence += 1;
        assert!(changed.authenticate(&ids[1], false).is_err());
        let mut changed = head.clone();
        changed.digest = "0".repeat(96);
        assert!(changed.authenticate(&ids[1], false).is_err());
        let mut changed = head.clone();
        changed.proof = ids[0]
            .sign(Purpose::RaftEntry, head.sequence, &head.message().unwrap())
            .unwrap();
        assert!(changed.authenticate(&ids[1], false).is_err());
    }

    #[test]
    fn head_and_rows_rollback_together_and_old_heads_do_not_validate_new_rows() {
        let ids = identities();
        let db = empty(&ids[0], false);
        let original = checked(&db, &ids[0]).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = verify(&db, &ids[0]).unwrap();
        db.execute(
            "INSERT INTO identity_denials VALUES('identity','person',0)",
            [],
        )
        .unwrap();
        let change = advance(&db, &ids[0], &before).unwrap();
        assert_eq!(verify(&db, &ids[0]).unwrap(), change.after);
        db.execute_batch("ROLLBACK").unwrap();
        assert_eq!(checked(&db, &ids[0]).unwrap(), original);
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = verify(&db, &ids[0]).unwrap();
        db.execute(
            "INSERT INTO identity_denials VALUES('identity','person',0)",
            [],
        )
        .unwrap();
        advance(&db, &ids[0], &before).unwrap();
        db.execute_batch("COMMIT;BEGIN IMMEDIATE").unwrap();
        write_head(&db, &original).unwrap();
        db.execute_batch("COMMIT").unwrap();
        assert!(checked(&db, &ids[0]).is_err());
    }

    #[test]
    fn deterministic_transitions_apply_across_signers_and_reject_wrong_results() {
        let ids = identities();
        let source = empty(&ids[0], true);
        let target = empty(&ids[1], true);
        assert_eq!(
            checked(&source, &ids[0]).unwrap().stamp(),
            checked(&target, &ids[1]).unwrap().stamp()
        );
        source.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = verify(&source, &ids[0]).unwrap();
        source.execute_batch("INSERT INTO identity_denials VALUES('identity','person',0);UPDATE cluster_state SET version=1").unwrap();
        let change = advance(&source, &ids[0], &before).unwrap();
        let mut wrong_predecessor = change.clone();
        wrong_predecessor.before.digest = "0".repeat(96);
        assert!(wrong_predecessor.authenticate(&ids[1], true).is_err());
        source.execute_batch("COMMIT").unwrap();
        target.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = verify(&target, &ids[1]).unwrap();
        target.execute_batch("INSERT INTO identity_denials VALUES('identity','wrong',0);UPDATE cluster_state SET version=1").unwrap();
        assert!(accept(&target, &ids[1], &before, &change, true).is_err());
        target.execute_batch("ROLLBACK;BEGIN IMMEDIATE").unwrap();
        let before = verify(&target, &ids[1]).unwrap();
        target.execute_batch("INSERT INTO identity_denials VALUES('identity','person',0);UPDATE cluster_state SET version=1,applied=100").unwrap();
        accept(&target, &ids[1], &before, &change, true).unwrap();
        target.execute_batch("COMMIT").unwrap();
        assert_eq!(checked(&target, &ids[1]).unwrap(), change.after);
        assert_eq!(
            checked(&target, &ids[1]).unwrap(),
            checked(&source, &ids[0]).unwrap()
        );
        target.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = verify(&target, &ids[1]).unwrap();
        assert!(
            accept(&target, &ids[1], &before, &change, true).is_err(),
            "stale transition accepted"
        );
        target.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn only_applied_consensus_bookkeeping_is_excluded_not_policy_or_version() {
        let ids = identities();
        let db = empty(&ids[0], true);
        db.execute("UPDATE cluster_state SET applied=123", [])
            .unwrap();
        assert!(checked(&db, &ids[1]).is_ok());
        for sql in [
            "UPDATE cluster_state SET version=1",
            "UPDATE cluster_state SET identity_policy='changed'",
        ] {
            db.execute_batch("BEGIN IMMEDIATE").unwrap();
            db.execute_batch(sql).unwrap();
            assert!(verify(&db, &ids[1]).is_err());
            db.execute_batch("ROLLBACK").unwrap();
        }
    }

    #[test]
    fn oversized_logical_state_is_not_signed_and_can_be_rolled_back() {
        let ids = identities();
        let db = empty(&ids[0], false);
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = verify(&db, &ids[0]).unwrap();
        db.execute(
            "INSERT INTO audit(event) VALUES(zeroblob(?1))",
            [MAX_CONTENT_BYTES as i64 + 1],
        )
        .unwrap();
        assert!(advance(&db, &ids[0], &before).is_err());
        db.execute_batch("ROLLBACK").unwrap();
        assert_eq!(checked(&db, &ids[0]).unwrap(), before);
    }
}
