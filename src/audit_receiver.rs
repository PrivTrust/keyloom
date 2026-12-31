//! Durable, authenticated receiver archive. TLS and service outbox integration
//! remain separate: this module never exposes a network listener or decrypts events.
use crate::{
    audit::Stream,
    audit_delivery::{Acknowledgement, DeliveryRequest},
    audit_retention::{Retention, State as RetentionState},
    identity::fingerprint,
    integrity::{Identity, Proof, Purpose, Trust},
};
use fs2::FileExt;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};
type Result<T> = std::result::Result<T, &'static str>;
mod rollover;
pub use rollover::ReceiverPreservation;
pub(crate) use rollover::ReceiverRollover;
type Object = (String, String, String, Option<String>);
const VERSION: u32 = 3;
const MAX_HEAD_BYTES: usize = 128 * 1024;
const SCHEMA: &str = "CREATE TABLE receiver_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),head TEXT NOT NULL);
CREATE TABLE received(record_index INTEGER PRIMARY KEY CHECK(record_index>=1),source_scope TEXT NOT NULL,stream TEXT NOT NULL CHECK(stream IN ('standalone','replicated','local')),stream_node TEXT NOT NULL CHECK(length(stream_node) BETWEEN 1 AND 20),sequence INTEGER NOT NULL CHECK(sequence>=1),event_id TEXT NOT NULL CHECK(length(event_id)=32),envelope_sha384 TEXT NOT NULL CHECK(length(envelope_sha384)=96),envelope TEXT NOT NULL,first_request TEXT NOT NULL,UNIQUE(source_scope,stream,stream_node,sequence));";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub records: u64,
    pub envelope_bytes: u64,
}
impl Limits {
    pub(crate) fn validate(self) -> Result<()> {
        if self.records == 0
            || self.records > 1_000_000
            || self.envelope_bytes == 0
            || self.envelope_bytes > 128 * 1024 * 1024
        {
            return Err("invalid audit archive limits");
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    version: u32,
    admission: crate::admission::Binding,
    receiver_scope: String,
    receiver_node: u64,
    source_scope: String,
    database_id: String,
    limits: Limits,
    retention: Option<Retention>,
    source_trust_sha384: String,
    receiver_trust_sha384: String,
    recipient_id: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    anchor: Anchor,
    counter: u64,
    records: u64,
    envelope_bytes: u64,
    digest: String,
    continuity: RetentionState,
    proof: Proof,
}
#[derive(Clone, Debug, Serialize)]
pub struct Statistics {
    pub database_id: String,
    pub counter: u64,
    pub records: u64,
    pub envelope_bytes: u64,
    pub allocated: u64,
    pub pruned_records: u64,
    pub pruned_envelope_bytes: u64,
    pub protected_events: usize,
    pub protected_envelope_bytes: u64,
    pub admission_reserve_ready: bool,
    pub retention_enabled: bool,
    pub streams: Vec<StreamStatistics>,
    pub last_prune: Option<serde_json::Value>,
    pub capacity_failures: u64,
    pub reconciliation_failures: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct StreamStatistics {
    pub stream: Stream,
    pub node: u64,
    pub first_sequence: u64,
    pub accepted_events: u64,
    pub pruned_events: u64,
    pub accepted_sequence: u64,
    pub pruned_through: u64,
}
struct Inventory {
    records: u64,
    envelope_bytes: u64,
    digest: String,
}
struct Context {
    receiver: Arc<Identity>,
    source: Trust,
    anchor: Anchor,
    limits: Limits,
}
pub struct Receiver {
    db: Connection,
    context: Context,
    path: PathBuf,
    database_file: File,
    _lock: File,
    capacity_failures: u64,
    reconciliation_failures: u64,
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn hex_value(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn objects(db: &Connection, temporary: bool) -> Result<Vec<Object>> {
    let sql = if temporary {
        "SELECT type,name,tbl_name,length(sql),length(name),length(tbl_name),sql FROM temp.sqlite_schema ORDER BY type,name LIMIT 9"
    } else {
        "SELECT type,name,tbl_name,length(sql),length(name),length(tbl_name),sql FROM main.sqlite_schema ORDER BY type,name LIMIT 9"
    };
    let mut query = db
        .prepare(sql)
        .map_err(|_| "audit archive schema unavailable")?;
    let rows = query
        .query_map([], |row| {
            if row
                .get::<_, Option<i64>>(3)?
                .is_some_and(|n| !(0..=16384).contains(&n))
                || !(1..=128).contains(&row.get::<_, i64>(4)?)
                || !(1..=128).contains(&row.get::<_, i64>(5)?)
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(6)?))
        })
        .map_err(|_| "audit archive schema unavailable")?;
    let objects = rows
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| "audit archive schema unavailable")?;
    if objects.len() > 8 {
        return Err("audit archive schema exceeds bounds");
    }
    Ok(objects)
}
fn verify_schema(db: &Connection) -> Result<()> {
    static EXPECTED: OnceLock<Result<Vec<Object>>> = OnceLock::new();
    let expected = EXPECTED
        .get_or_init(|| {
            let connection =
                Connection::open_in_memory().map_err(|_| "audit archive schema unavailable")?;
            connection
                .execute_batch(SCHEMA)
                .map_err(|_| "audit archive schema unavailable")?;
            objects(&connection, false)
        })
        .as_ref()
        .map_err(|error| *error)?;
    if &objects(db, false)? != expected || !objects(db, true)?.is_empty() {
        return Err("audit archive schema mismatch");
    }
    Ok(())
}
fn unsigned(row: &rusqlite::Row<'_>, column: usize) -> Result<u64> {
    let value: i64 = row
        .get(column)
        .map_err(|_| "invalid audit archive integer")?;
    u64::try_from(value).map_err(|_| "negative audit archive integer")
}
fn inventory(db: &Connection, limits: Limits, state: &RetentionState) -> Result<Inventory> {
    if db.is_autocommit() {
        return Err("audit archive requires a pinned transaction");
    }
    let mut hash = Sha384::new();
    hash.update(b"keyloom:audit-archive-content:v2\0");
    let mut verifier = crate::audit_retention::Verifier::new(state);
    let mut previous_index = 0;
    let mut records = 0u64;
    let mut envelope_bytes = 0u64;
    let mut query=db.prepare("SELECT record_index,source_scope,stream,stream_node,sequence,event_id,envelope_sha384,length(envelope),envelope,length(source_scope),length(stream),length(event_id),length(envelope_sha384),length(stream_node),length(first_request),first_request FROM received ORDER BY record_index")
        .map_err(|_| "audit archive inventory unavailable")?;
    let mut rows = query
        .query([])
        .map_err(|_| "audit archive inventory unavailable")?;
    while let Some(row) = rows
        .next()
        .map_err(|_| "audit archive inventory unavailable")?
    {
        records = records
            .checked_add(1)
            .filter(|n| *n <= limits.records)
            .ok_or("audit archive record limit exceeded")?;
        let size = unsigned(row, 7)?;
        if size > crate::audit::MAX_ENVELOPE_BYTES as u64 {
            return Err("audit archive envelope exceeds bounds");
        }
        envelope_bytes = envelope_bytes
            .checked_add(size)
            .filter(|n| *n <= limits.envelope_bytes)
            .ok_or("audit archive byte limit exceeded")?;
        for (column, minimum, maximum) in [
            (9, 1, 64),
            (10, 1, 10),
            (11, 32, 32),
            (12, 96, 96),
            (13, 1, 20),
        ] {
            let length: i64 = row
                .get(column)
                .map_err(|_| "invalid audit archive metadata size")?;
            if !(minimum..=maximum).contains(&length) {
                return Err("audit archive metadata exceeds bounds");
            }
        }
        let request_size = unsigned(row, 14)?;
        if request_size > crate::audit_delivery::MAX_REQUEST_BYTES as u64 {
            return Err("archived delivery request exceeds bounds");
        }
        let first_request: String = row
            .get(15)
            .map_err(|_| "invalid archived delivery request")?;
        let index = unsigned(row, 0)?;
        let scope: String = row.get(1).map_err(|_| "invalid audit archive scope")?;
        let stream: String = row.get(2).map_err(|_| "invalid audit archive stream")?;
        let encoded_node: String = row.get(3).map_err(|_| "invalid audit archive node")?;
        let node: u64 = encoded_node
            .parse()
            .map_err(|_| "invalid audit archive node")?;
        if encoded_node != node.to_string() {
            return Err("noncanonical audit archive node");
        }
        let sequence = unsigned(row, 4)?;
        let event_id: String = row
            .get(5)
            .map_err(|_| "invalid audit archive event identifier")?;
        let digest: String = row
            .get(6)
            .map_err(|_| "invalid audit archive fingerprint")?;
        let envelope: String = row.get(8).map_err(|_| "invalid audit archive envelope")?;
        if index <= previous_index
            || index > state.allocated
            || (state.streams.is_empty() && index != records)
            || sequence == 0
            || !crate::profile::identifier(&scope)
            || !matches!(stream.as_str(), "standalone" | "replicated" | "local")
            || (stream == "replicated" && node != 0)
            || (stream != "replicated" && node == 0)
            || !hex_value(&event_id, 32)
            || digest != fingerprint(envelope.as_bytes())
        {
            return Err("audit archive row binding mismatch");
        }
        verifier.observe(index, &stream, node, sequence, &event_id, &digest)?;
        previous_index = index;
        let encoded = serde_json::to_vec(&(
            index,
            scope,
            stream,
            node,
            sequence,
            event_id,
            digest,
            envelope,
            first_request,
        ))
        .map_err(|_| "audit archive inventory encoding failed")?;
        hash.update((encoded.len() as u64).to_be_bytes());
        hash.update(encoded);
    }
    verifier.finish()?;
    Ok(Inventory {
        records,
        envelope_bytes,
        digest: hex(&hash.finalize()),
    })
}
fn frame(
    anchor: &Anchor,
    counter: u64,
    inventory: &Inventory,
    state: &RetentionState,
) -> Result<Vec<u8>> {
    serde_json::to_vec(&(
        "keyloom:audit-archive-head:v3",
        anchor,
        counter,
        inventory.records,
        inventory.envelope_bytes,
        &inventory.digest,
        state,
        fingerprint(SCHEMA.as_bytes()),
    ))
    .map_err(|_| "audit archive head encoding failed")
}
fn verify_head(db: &Connection, anchor: &Anchor, limits: Limits, receiver: &Trust) -> Result<Head> {
    if db.is_autocommit() {
        return Err("audit archive requires a pinned transaction");
    }
    verify_schema(db)?;
    let size: i64 = db
        .query_row(
            "SELECT length(head) FROM receiver_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(|_| "audit archive head missing; explicit recovery required")?;
    if !(1..=MAX_HEAD_BYTES as i64).contains(&size) {
        return Err("audit archive head exceeds bounds");
    }
    let encoded: String = db
        .query_row(
            "SELECT head FROM receiver_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .map_err(|_| "audit archive head unavailable")?;
    let head: Head = serde_json::from_str(&encoded).map_err(|_| "invalid audit archive head")?;
    if head.anchor != *anchor
        || head.proof.node_id != anchor.receiver_node
        || head.counter > i64::MAX as u64
        || head.records > head.counter
        || head.records > limits.records
        || head.envelope_bytes > limits.envelope_bytes
        || !hex_value(&head.digest, 96)
    {
        return Err("audit archive head binding mismatch");
    }
    head.continuity.shape(
        anchor.retention.as_ref(),
        head.counter,
        head.records,
        head.envelope_bytes,
    )?;
    let expected = Inventory {
        records: head.records,
        envelope_bytes: head.envelope_bytes,
        digest: head.digest.clone(),
    };
    receiver.verify(
        Purpose::AuditReceiverState,
        head.counter,
        &frame(&head.anchor, head.counter, &expected, &head.continuity)?,
        &head.proof,
    )?;
    let observed = inventory(db, limits, &head.continuity)?;
    if observed.records != expected.records
        || observed.envelope_bytes != expected.envelope_bytes
        || observed.digest != expected.digest
    {
        return Err("audit archive inventory mismatch");
    }
    Ok(head)
}
impl Context {
    fn verify(&self, db: &Connection) -> Result<Head> {
        verify_head(db, &self.anchor, self.limits, self.receiver.verifier())
    }
    fn write_head(&self, db: &Connection, counter: u64, state: RetentionState) -> Result<()> {
        let inventory = inventory(db, self.limits, &state)?;
        state.shape(
            self.anchor.retention.as_ref(),
            counter,
            inventory.records,
            inventory.envelope_bytes,
        )?;
        if inventory.records > counter || counter > i64::MAX as u64 {
            return Err("audit archive counter exhausted");
        }
        let proof = self.receiver.sign(
            Purpose::AuditReceiverState,
            counter,
            &frame(&self.anchor, counter, &inventory, &state)?,
        )?;
        let head = Head {
            anchor: self.anchor.clone(),
            counter,
            records: inventory.records,
            envelope_bytes: inventory.envelope_bytes,
            digest: inventory.digest,
            continuity: state,
            proof,
        };
        let encoded =
            serde_json::to_string(&head).map_err(|_| "audit archive head encoding failed")?;
        if encoded.len() > MAX_HEAD_BYTES {
            return Err("audit archive head exceeds bounds");
        }
        db.execute("INSERT INTO receiver_state(singleton,head) VALUES(1,?1) ON CONFLICT(singleton) DO UPDATE SET head=excluded.head",[encoded])
            .map_err(|_| "audit archive head persistence failed")?;
        Ok(())
    }
}
fn stream_name(stream: Stream) -> &'static str {
    match stream {
        Stream::Standalone => "standalone",
        Stream::Replicated => "replicated",
        Stream::Local => "local",
    }
}
impl Receiver {
    /// Explicit initialization refuses every existing archive or anchor file.
    pub fn create(
        path: &Path,
        receiver: Arc<Identity>,
        source: Trust,
        limits: Limits,
    ) -> Result<Self> {
        Self::load(path, receiver, source, limits, None, true)
    }
    /// Opening never initializes missing or truncated state.
    pub fn open(
        path: &Path,
        receiver: Arc<Identity>,
        source: Trust,
        limits: Limits,
    ) -> Result<Self> {
        Self::load(path, receiver, source, limits, None, false)
    }
    pub fn create_with_retention(
        path: &Path,
        receiver: Arc<Identity>,
        source: Trust,
        limits: Limits,
        retention: Option<Retention>,
    ) -> Result<Self> {
        Self::load(path, receiver, source, limits, retention, true)
    }
    pub fn open_with_retention(
        path: &Path,
        receiver: Arc<Identity>,
        source: Trust,
        limits: Limits,
        retention: Option<Retention>,
    ) -> Result<Self> {
        Self::load(path, receiver, source, limits, retention, false)
    }
    fn load(
        path: &Path,
        receiver: Arc<Identity>,
        source: Trust,
        limits: Limits,
        retention: Option<Retention>,
        create: bool,
    ) -> Result<Self> {
        crate::quarantine::reject(path)?;
        limits.validate()?;
        if let Some(policy) = &retention {
            policy.validate(&source, limits)?;
        }
        if receiver.scope() == source.scope() || source.shares_keys_with(receiver.verifier()) {
            return Err("receiver signing custody must be independent of producer trust");
        }
        if !path.is_absolute() {
            return Err("audit archive path must be absolute");
        }
        let parent = path
            .parent()
            .ok_or("invalid audit archive path")?
            .canonicalize()
            .map_err(|_| "audit archive directory unavailable")?;
        let directory =
            std::fs::metadata(&parent).map_err(|_| "audit archive directory unavailable")?;
        if !directory.is_dir() || directory.permissions().mode() & 0o022 != 0 {
            return Err("audit archive directory must not be group or world writable");
        }
        let path = parent.join(path.file_name().ok_or("invalid audit archive path")?);
        let lock_path = path.with_extension("audit.lock");
        let mut options = std::fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        if create {
            options.create_new(true);
        }
        let lock = options
            .open(&lock_path)
            .map_err(|_| "audit archive anchor unavailable or already exists")?;
        let metadata = lock
            .metadata()
            .map_err(|_| "audit archive anchor unavailable")?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.len() > 65536
        {
            return Err("invalid audit archive anchor custody");
        }
        lock.try_lock_exclusive()
            .map_err(|_| "audit archive already in use")?;
        let anchor = if create {
            Anchor {
                version: VERSION,
                admission: crate::admission::Binding::new(
                    crate::admission::Kind::Receiver,
                    &receiver,
                )?,
                receiver_scope: receiver.scope().into(),
                receiver_node: receiver.node_id(),
                source_scope: source.scope().into(),
                database_id: hex(&crate::crypto::random::<16>()?),
                limits,
                retention: retention.clone(),
                source_trust_sha384: source.trust_digest().into(),
                receiver_trust_sha384: receiver.verifier().trust_digest().into(),
                recipient_id: receiver.audit_recipient().id().into(),
            }
        } else {
            let mut bytes = Vec::new();
            (&lock)
                .take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| "audit archive anchor unavailable")?;
            serde_json::from_slice::<Anchor>(&bytes).map_err(|_| {
                "audit archive anchor missing or corrupt; explicit recovery required"
            })?
        };
        if anchor.version != VERSION
            || anchor.receiver_scope != receiver.scope()
            || anchor.receiver_node != receiver.node_id()
            || anchor.source_scope != source.scope()
            || anchor.limits != limits
            || anchor.retention != retention
            || anchor.source_trust_sha384 != source.trust_digest()
            || anchor.receiver_trust_sha384 != receiver.verifier().trust_digest()
            || anchor.recipient_id != receiver.audit_recipient().id()
            || !hex_value(&anchor.database_id, 32)
        {
            return Err("audit archive anchor scope or identity mismatch");
        }
        anchor.admission.validate(
            crate::admission::Kind::Receiver,
            receiver.scope(),
            receiver.node_id(),
        )?;
        let guard_path = crate::admission::path(&path);
        let encoded_anchor =
            serde_json::to_vec(&anchor).map_err(|_| "audit archive anchor encoding failed")?;
        if create {
            let guard = crate::admission::Guard::active(
                anchor.admission.clone(),
                &encoded_anchor,
                &receiver,
            )?;
            crate::admission::create(&guard_path, &guard)?;
            (&lock)
                .write_all(&encoded_anchor)
                .map_err(|_| "audit archive anchor persistence failed")?;
            lock.sync_all()
                .map_err(|_| "audit archive anchor persistence failed")?;
            File::open(&parent)
                .and_then(|f| f.sync_all())
                .map_err(|_| "audit archive directory sync failed")?;
        } else {
            let guard = crate::admission::read(&guard_path)?;
            guard.bind(
                &anchor.admission,
                &encoded_anchor,
                receiver.verifier(),
                receiver.audit_recipient().id(),
            )?;
            crate::admission::admit_at(
                &guard_path,
                &guard,
                receiver.verifier(),
                receiver.audit_recipient().id(),
            )?;
        }
        let database_file = options
            .open(&path)
            .map_err(|_| "audit archive unavailable or already exists")?;
        let metadata = database_file
            .metadata()
            .map_err(|_| "audit archive unavailable")?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.len() > limits.envelope_bytes.saturating_mul(8) + 16 * 1024 * 1024
            || (!create && metadata.len() == 0)
        {
            return Err("invalid audit archive file custody or size");
        }
        let mut db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|_| "audit archive unavailable")?;
        use rusqlite::limits::Limit;
        db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 196608)
            .map_err(|_| "audit archive SQLite limits unavailable")?;
        db.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 32768)
            .map_err(|_| "audit archive SQLite limits unavailable")?;
        db.set_limit(Limit::SQLITE_LIMIT_COLUMN, 32)
            .map_err(|_| "audit archive SQLite limits unavailable")?;
        db.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 32)
            .map_err(|_| "audit archive SQLite limits unavailable")?;
        db.set_limit(Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 0)
            .map_err(|_| "audit archive SQLite limits unavailable")?;
        db.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)
            .map_err(|_| "audit archive SQLite limits unavailable")?;
        db.busy_timeout(Duration::from_millis(500))
            .map_err(|_| "audit archive unavailable")?;
        db.execute_batch(
            "PRAGMA journal_mode=DELETE;PRAGMA synchronous=EXTRA;PRAGMA secure_delete=ON;",
        )
        .map_err(|_| "audit archive durability setup failed")?;
        let context = Context {
            receiver,
            source,
            anchor,
            limits,
        };
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| "audit archive transaction unavailable")?;
        if create {
            tx.execute_batch(SCHEMA)
                .map_err(|_| "audit archive initialization failed")?;
            verify_schema(&tx)?;
            context.write_head(
                &tx,
                0,
                RetentionState::initial(context.anchor.retention.as_ref()),
            )?;
        } else {
            context.verify(&tx)?;
        }
        tx.commit()
            .map_err(|_| "audit archive initialization commit failed")?;
        if create {
            database_file
                .sync_all()
                .map_err(|_| "audit archive sync failed")?;
            File::open(&parent)
                .and_then(|file| file.sync_all())
                .map_err(|_| "audit archive directory sync failed")?;
        }
        let archive = Self {
            db,
            context,
            path,
            database_file,
            _lock: lock,
            capacity_failures: 0,
            reconciliation_failures: 0,
        };
        archive.verify_path()?;
        Ok(archive)
    }
    fn verify_path(&self) -> Result<()> {
        let guard = crate::admission::read(&crate::admission::path(&self.path))?;
        let encoded = serde_json::to_vec(&self.context.anchor)
            .map_err(|_| "audit archive anchor encoding failed")?;
        guard.bind(
            &self.context.anchor.admission,
            &encoded,
            self.context.receiver.verifier(),
            self.context.receiver.audit_recipient().id(),
        )?;
        crate::admission::admit_at(
            &crate::admission::path(&self.path),
            &guard,
            self.context.receiver.verifier(),
            self.context.receiver.audit_recipient().id(),
        )?;
        let current =
            std::fs::symlink_metadata(&self.path).map_err(|_| "audit archive path missing")?;
        let opened = self
            .database_file
            .metadata()
            .map_err(|_| "audit archive file unavailable")?;
        if !current.is_file()
            || current.nlink() != 1
            || current.ino() != opened.ino()
            || current.dev() != opened.dev()
            || current.permissions().mode() & 0o077 != 0
            || current.len()
                > self.context.limits.envelope_bytes.saturating_mul(8) + 16 * 1024 * 1024
        {
            return Err("audit archive path or custody changed");
        }
        let anchor_path = self.path.with_extension("audit.lock");
        let current =
            std::fs::symlink_metadata(&anchor_path).map_err(|_| "audit archive anchor missing")?;
        let opened = self
            ._lock
            .metadata()
            .map_err(|_| "audit archive anchor unavailable")?;
        if !current.is_file()
            || current.nlink() != 1
            || current.ino() != opened.ino()
            || current.dev() != opened.dev()
            || current.len() > 65536
            || current.permissions().mode() & 0o077 != 0
        {
            return Err("audit archive anchor path or custody changed");
        }
        let bytes = crate::integrity::read_file(&anchor_path, true)
            .map_err(|_| "audit archive anchor unavailable")?;
        if bytes.as_slice()
            != serde_json::to_vec(&self.context.anchor)
                .map_err(|_| "audit archive anchor encoding failed")?
        {
            return Err("audit archive anchor changed");
        }
        Ok(())
    }
    pub fn statistics(&mut self) -> Result<Statistics> {
        self.verify_path()?;
        let tx = self
            .db
            .transaction()
            .map_err(|_| "audit archive transaction unavailable")?;
        let head = self.context.verify(&tx)?;
        let statistics = Self::head_statistics(
            &self.context,
            &tx,
            &head,
            self.capacity_failures,
            self.reconciliation_failures,
        )?;
        tx.commit()
            .map_err(|_| "audit archive read completion failed")?;
        self.verify_path()?;
        Ok(statistics)
    }
    fn head_statistics(
        context: &Context,
        db: &Connection,
        head: &Head,
        capacity_failures: u64,
        reconciliation_failures: u64,
    ) -> Result<Statistics> {
        let protected_events = head
            .continuity
            .streams
            .iter()
            .filter(|s| s.latest_index > 0)
            .count();
        let mut protected_bytes = 0u64;
        for progress in &head.continuity.streams {
            if progress.latest_index > 0 {
                let size: i64 = db
                    .query_row(
                        "SELECT length(envelope) FROM received WHERE record_index=?1",
                        [progress.latest_index as i64],
                        |r| r.get(0),
                    )
                    .map_err(|_| "protected audit tail unavailable")?;
                protected_bytes = protected_bytes
                    .checked_add(u64::try_from(size).map_err(|_| "negative audit tail size")?)
                    .ok_or("protected audit byte total exhausted")?;
            }
        }
        Ok(Statistics {
            database_id: head.anchor.database_id.clone(),
            counter: head.counter,
            records: head.records,
            envelope_bytes: head.envelope_bytes,
            allocated: head.continuity.allocated,
            pruned_records: head.continuity.pruned_records,
            pruned_envelope_bytes: head.continuity.pruned_envelope_bytes,
            protected_events,
            protected_envelope_bytes: protected_bytes,
            admission_reserve_ready: head.records < context.limits.records
                && head.envelope_bytes
                    <= context
                        .limits
                        .envelope_bytes
                        .saturating_sub(crate::audit::MAX_ENVELOPE_BYTES as u64),
            retention_enabled: head.anchor.retention.is_some(),
            streams: head
                .continuity
                .streams
                .iter()
                .zip(head.anchor.retention.iter().flat_map(|p| &p.streams))
                .map(|(s, p)| StreamStatistics {
                    stream: s.stream,
                    node: s.node,
                    first_sequence: p.first_sequence,
                    accepted_events: s.accepted_sequence - (p.first_sequence - 1),
                    pruned_events: s.pruned_through - (p.first_sequence - 1),
                    accepted_sequence: s.accepted_sequence,
                    pruned_through: s.pruned_through,
                })
                .collect(),
            last_prune: head
                .continuity
                .last_prune
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .map_err(|_| "audit pruning summary unavailable")?,
            capacity_failures,
            reconciliation_failures,
        })
    }
    /// Export the exact verified signed head, including the most recent cut.
    /// This is a point-in-time checkpoint, not a full history of older cuts.
    pub fn checkpoint(&mut self) -> Result<serde_json::Value> {
        self.verify_path()?;
        let tx = self
            .db
            .transaction()
            .map_err(|_| "audit archive transaction unavailable")?;
        let head = self.context.verify(&tx)?;
        let exported =
            serde_json::to_value(head).map_err(|_| "audit checkpoint encoding failed")?;
        tx.commit().map_err(|_| "audit checkpoint read failed")?;
        self.verify_path()?;
        Ok(exported)
    }
    /// One bounded maintenance cut. Repeat explicitly if reserve remains false.
    pub fn prune(&mut self) -> Result<Statistics> {
        self.verify_path()?;
        let policy = self
            .context
            .anchor
            .retention
            .as_ref()
            .ok_or("audit retention is not configured")?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| "audit archive transaction unavailable")?;
        let head = self.context.verify(&tx)?;
        let counter = head
            .counter
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or("audit archive counter exhausted")?;
        let previous =
            fingerprint(&serde_json::to_vec(&head).map_err(|_| "audit head encoding failed")?);
        let mut state = head.continuity.clone();
        let changed = crate::audit_retention::prune(
            &tx,
            &mut state,
            policy,
            (head.records, head.envelope_bytes),
            crate::audit_retention::Target {
                records: self.context.limits.records - 1,
                bytes: self.context.limits.envelope_bytes - crate::audit::MAX_ENVELOPE_BYTES as u64,
                partial: true,
            },
            counter,
            &previous,
        )?;
        if changed {
            self.context.write_head(&tx, counter, state)?;
        }
        tx.commit()
            .map_err(|_| "audit retention commit unavailable")?;
        self.database_file
            .sync_all()
            .map_err(|_| "audit archive sync unavailable")?;
        self.statistics()
    }
    pub fn receive(&mut self, request: &DeliveryRequest) -> Result<Acknowledgement> {
        let result = self.receive_at(request, crate::identity::now());
        if let Err(error) = result {
            if matches!(
                error,
                "audit archive capacity reached"
                    | "audit pruning budget exhausted; bounded maintenance required"
            ) {
                self.capacity_failures = self.capacity_failures.saturating_add(1);
            }
            if matches!(
                error,
                "audit history pruned; explicit reconciliation required"
                    | "audit sequence precedes configured first sequence; explicit reconciliation required"
                    | "conflicting contents for archived event identity"
                    | "audit stream sequence gap; explicit reconciliation required"
                    | "receiver behind producer checkpoint; explicit reconciliation required"
            ) {
                self.reconciliation_failures = self.reconciliation_failures.saturating_add(1);
            }
        }
        result
    }
    pub(crate) fn respond(
        &mut self,
        request: &DeliveryRequest,
    ) -> Result<crate::audit_rejection::Response> {
        match self.receive(request) {
            Ok(receipt) => Ok(crate::audit_rejection::Response::Accepted(receipt)),
            Err(error) => {
                let reason = crate::audit_rejection::Reason::from_error(error).ok_or(error)?;
                request.verify(
                    &self.context.source,
                    self.context.receiver.audit_recipient().id(),
                    crate::identity::now(),
                )?;
                let statistics = self.statistics()?;
                Ok(crate::audit_rejection::Response::Rejected(
                    crate::audit_rejection::Rejection::new(
                        &self.context.receiver,
                        request,
                        &statistics.database_id,
                        statistics.counter,
                        reason,
                    )?,
                ))
            }
        }
    }
    pub(crate) fn source_nodes(&self) -> std::collections::BTreeSet<u64> {
        self.context.source.node_ids()
    }
    fn receive_at(&mut self, request: &DeliveryRequest, now: u64) -> Result<Acknowledgement> {
        self.verify_path()?;
        request.verify(
            &self.context.source,
            self.context.receiver.audit_recipient().id(),
            now,
        )?;
        let reference = request.reference()?;
        let encoded = String::from_utf8(request.envelope.encode()?)
            .map_err(|_| "audit envelope encoding failed")?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| "audit archive transaction unavailable")?;
        let head = self.context.verify(&tx)?;
        if head.counter < request.minimum_receiver_counter {
            return Err("receiver behind producer checkpoint; explicit reconciliation required");
        }
        let counter = head
            .counter
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or("audit archive counter exhausted")?;
        let mut state = head.continuity.clone();
        let prior:Option<(i64,String,String)>=tx.query_row(
            "SELECT record_index,event_id,envelope FROM received WHERE source_scope=?1 AND stream=?2 AND stream_node=?3 AND sequence=?4",
            params![reference.source_scope,stream_name(reference.stream),reference.stream_node.to_string(),i64::try_from(reference.sequence).map_err(|_| "audit sequence exceeds archive range")?],
            |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
        ).optional().map_err(|_| "audit archive lookup failed")?;
        let record_index = if let Some((index, event_id, stored)) = prior {
            if event_id != reference.event_id || stored != encoded {
                return Err("conflicting contents for archived event identity");
            }
            u64::try_from(index).map_err(|_| "invalid audit archive record index")?
        } else {
            if self.context.anchor.retention.is_none()
                && (head.records >= self.context.limits.records
                    || head
                        .envelope_bytes
                        .checked_add(encoded.len() as u64)
                        .is_none_or(|n| n > self.context.limits.envelope_bytes))
            {
                return Err("audit archive capacity reached");
            }
            let index = state.accept(
                self.context.anchor.retention.as_ref(),
                &reference,
                encoded.len() as u64,
            )?;
            tx.execute(
                "INSERT INTO received VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    index as i64,
                    reference.source_scope,
                    stream_name(reference.stream),
                    reference.stream_node.to_string(),
                    i64::try_from(reference.sequence)
                        .map_err(|_| "audit sequence exceeds archive range")?,
                    reference.event_id,
                    reference.envelope_sha384,
                    encoded,
                    String::from_utf8(request.encode()?)
                        .map_err(|_| "delivery request encoding failed")?
                ],
            )
            .map_err(|_| "audit archive event persistence failed")?;
            if let Some(policy) = &self.context.anchor.retention {
                let previous = fingerprint(
                    &serde_json::to_vec(&head).map_err(|_| "audit head encoding failed")?,
                );
                crate::audit_retention::prune(
                    &tx,
                    &mut state,
                    policy,
                    (head.records + 1, head.envelope_bytes + encoded.len() as u64),
                    crate::audit_retention::Target {
                        records: self.context.limits.records,
                        bytes: self.context.limits.envelope_bytes,
                        partial: false,
                    },
                    counter,
                    &previous,
                )?;
            }
            index
        };
        self.context.write_head(&tx, counter, state)?;
        let acknowledgement = Acknowledgement::committed(
            &self.context.receiver,
            request,
            &self.context.anchor.database_id,
            record_index,
            counter,
        )?;
        tx.commit()
            .map_err(|_| "audit archive commit unavailable; no acknowledgement")?;
        // SQLite EXTRA syncs data and journal directory transitions before success.
        self.database_file
            .sync_all()
            .map_err(|_| "audit archive sync unavailable; no acknowledgement")?;
        self.verify_path()?;
        Ok(acknowledgement)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Inspection<'a> {
    pub database: &'a Path,
    pub source_scope: &'a str,
    pub receiver_scope: &'a str,
    pub receiver_node: u64,
    pub limits: Limits,
    pub retention: Option<&'a Retention>,
    pub expected_database_id: Option<&'a str>,
}
pub(crate) fn inspect_retained(
    input: Inspection<'_>,
    context: &crate::integrity::inspection::Context,
    sources: &mut crate::integrity::inspection::Sources,
) -> Result<()> {
    let bytes = sources.read(&input.database.with_extension("audit.lock"), 65536)?;
    let anchor = inspection_anchor(input, context, &bytes)?;
    anchor.admission.validate(
        crate::admission::Kind::Receiver,
        input.receiver_scope,
        input.receiver_node,
    )?;
    crate::integrity::inspection::inspect_admission(
        &crate::admission::path(input.database),
        &anchor.admission,
        &bytes,
        context,
        sources,
    )?;
    let db = sources.sqlite(input.database)?;
    inspection_database(input, context, &anchor, &db).map(|_| ())
}
fn inspection_anchor(
    input: Inspection<'_>,
    context: &crate::integrity::inspection::Context,
    bytes: &[u8],
) -> Result<Anchor> {
    input.limits.validate()?;
    if bytes.len() > 65536 {
        return Err("inspection receiver anchor exceeds bounds");
    }
    let source = context.keys(input.source_scope)?;
    let receiver = context.keys(input.receiver_scope)?;
    if source.current.scope() == receiver.current.scope()
        || source.current.shares_keys_with(&receiver.current)
        || source.successor.shares_keys_with(&receiver.successor)
        || !receiver.current.node_ids().contains(&input.receiver_node)
    {
        return Err("inspection receiver custody is not independent");
    }
    if let Some(retention) = input.retention {
        retention.validate(&source.current, input.limits)?;
        retention.validate(&source.successor, input.limits)?;
    }
    let anchor: Anchor =
        serde_json::from_slice(bytes).map_err(|_| "inspection receiver anchor invalid")?;
    if anchor.version != VERSION
        || anchor.receiver_scope != input.receiver_scope
        || anchor.receiver_node != input.receiver_node
        || anchor.source_scope != input.source_scope
        || anchor.limits != input.limits
        || anchor.retention.as_ref() != input.retention
        || anchor.source_trust_sha384 != source.current.trust_digest()
        || anchor.receiver_trust_sha384 != receiver.current.trust_digest()
        || anchor.recipient_id != receiver.recipient_id
        || anchor.recipient_id != source.recipient_id
        || !hex_value(&anchor.database_id, 32)
        || input
            .expected_database_id
            .is_some_and(|id| id != anchor.database_id)
    {
        return Err("inspection receiver anchor binding mismatch");
    }
    Ok(anchor)
}
fn inspection_database(
    input: Inspection<'_>,
    context: &crate::integrity::inspection::Context,
    anchor: &Anchor,
    db: &Connection,
) -> Result<Head> {
    let receiver = context.keys(input.receiver_scope)?;
    let head = verify_head(db, anchor, input.limits, &receiver.current)?;
    if receiver.current.trust_digest() != receiver.successor.trust_digest() {
        verify_head(db, anchor, input.limits, &receiver.successor)?;
    }
    inspection_requests(db, context.keys(input.source_scope)?, head.counter)?;
    crate::integrity::inspection::quick_check(db)?;
    Ok(head)
}
fn inspection_requests(
    db: &Connection,
    source: &crate::integrity::inspection::ScopeKeys,
    counter: u64,
) -> Result<()> {
    let mut statement = db
        .prepare("SELECT envelope,first_request FROM received ORDER BY record_index")
        .map_err(|_| "inspection receiver rows unavailable")?;
    let mut rows = statement
        .query([])
        .map_err(|_| "inspection receiver rows unavailable")?;
    while let Some(row) = rows.next().map_err(|_| "inspection receiver row invalid")? {
        let encoded: String = row
            .get(0)
            .map_err(|_| "inspection archived event invalid")?;
        let request: String = row
            .get(1)
            .map_err(|_| "inspection archived request invalid")?;
        let request = DeliveryRequest::parse(request.as_bytes())?;
        // Retries, maintenance and authority changes consume head counters
        // without allocating an event. Allocation indexes are not counters.
        if request.minimum_receiver_counter >= counter
            || request.envelope.encode()? != encoded.as_bytes()
        {
            return Err("inspection archived request binding mismatch");
        }
        source.verify_both(|trust| request.verify_retained(trust, &source.recipient_id))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn archive_head_requires_the_pinned_receiver_node_even_within_one_trust_scope() {
        let root = tempfile::tempdir().unwrap();
        let source = crate::integrity::Identity::test_cluster("owner-source", &[1]).remove(0);
        let receivers = crate::integrity::Identity::test_cluster_with_recipient(
            "owner-receiver",
            &[9, 10],
            source.audit_recipient().clone(),
        );
        let mut archive = super::Receiver::create(
            &root.path().join("archive.sqlite"),
            receivers[0].clone(),
            source.verifier().clone(),
            super::Limits {
                records: 8,
                envelope_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        archive.statistics().unwrap();
        let tx = archive.db.transaction().unwrap();
        let mut head = archive.context.verify(&tx).unwrap();
        tx.rollback().unwrap();
        let content = super::Inventory {
            records: head.records,
            envelope_bytes: head.envelope_bytes,
            digest: head.digest.clone(),
        };
        head.proof = receivers[1]
            .sign(
                crate::integrity::Purpose::AuditReceiverState,
                head.counter,
                &super::frame(&head.anchor, head.counter, &content, &head.continuity).unwrap(),
            )
            .unwrap();
        archive
            .db
            .execute(
                "UPDATE receiver_state SET head=?1",
                [serde_json::to_string(&head).unwrap()],
            )
            .unwrap();
        assert!(archive.statistics().is_err());
    }

    use super::*;
    use crate::{
        audit::{Envelope, Recipient},
        envelope::StorageCipher,
    };
    use serde_json::json;
    struct Fixture {
        _root: tempfile::TempDir,
        path: PathBuf,
        source: Vec<Arc<Identity>>,
        receiver: Arc<Identity>,
    }
    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let recipient = Recipient::generate().unwrap().recipient;
            let source = Identity::test_cluster_with_recipient(
                "archive-source",
                &[1, u64::MAX],
                recipient.clone(),
            );
            let receiver =
                Identity::test_cluster_with_recipient("archive-receiver", &[9], recipient)
                    .remove(0);
            let path = root.path().join("archive.sqlite");
            Self {
                _root: root,
                path,
                source,
                receiver,
            }
        }
        fn limits(&self) -> Limits {
            Limits {
                records: 100,
                envelope_bytes: 4 * 1024 * 1024,
            }
        }
        fn create(&self, limits: Limits) -> Receiver {
            Receiver::create(
                &self.path,
                self.receiver.clone(),
                self.source[0].verifier().clone(),
                limits,
            )
            .unwrap()
        }
        fn reopen(&self, limits: Limits) -> Result<Receiver> {
            Receiver::open(
                &self.path,
                self.receiver.clone(),
                self.source[0].verifier().clone(),
                limits,
            )
        }
        fn request(
            &self,
            sequence: u64,
            stream: Stream,
            cipher: StorageCipher,
            floor: u64,
            origin: usize,
        ) -> DeliveryRequest {
            let envelope=Envelope::seal(&self.source[origin],self.receiver.audit_recipient(),cipher,stream,sequence,
                &json!({"operation":"fixture","caller":"PRIVATE_ARCHIVE_ACTOR_MARKER","token":"FORBIDDEN_ARCHIVE_TOKEN_MARKER"})).unwrap();
            DeliveryRequest::new(&self.source[1], envelope, floor).unwrap()
        }
    }
    #[test]
    fn restart_and_lost_reply_deduplicate_with_fresh_durable_receipts_for_both_ciphers() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new();
            let request = fixture.request(7, Stream::Replicated, cipher, 0, 0);
            let mut archive = fixture.create(fixture.limits());
            assert!(
                fixture.reopen(fixture.limits()).is_err(),
                "second writer acquired archive"
            );
            let first = archive.receive(&request).unwrap();
            first
                .verify_for(fixture.receiver.verifier(), &request, None)
                .unwrap();
            let id = first.receiver_database_id.clone();
            assert_eq!((first.record_index, first.counter), (1, 1));
            drop(archive);
            let mut archive = fixture.reopen(fixture.limits()).unwrap();
            let retry =
                DeliveryRequest::new(&fixture.source[1], request.envelope.clone(), first.counter)
                    .unwrap();
            let second = archive.receive(&retry).unwrap();
            second
                .verify_for(fixture.receiver.verifier(), &retry, Some(&id))
                .unwrap();
            assert_eq!((second.record_index, second.counter), (1, 2));
            assert_ne!(first.nonce, second.nonce);
            let stats = archive.statistics().unwrap();
            assert_eq!((stats.records, stats.counter), (1, 2));
            assert_eq!(
                stats.envelope_bytes,
                request.envelope.encode().unwrap().len() as u64
            );
            let conflict = fixture.request(7, Stream::Replicated, cipher, 2, 0);
            assert!(archive.receive(&conflict).is_err());
            assert_eq!(archive.statistics().unwrap().counter, 2);
            drop(archive);
            let bytes = std::fs::read(&fixture.path).unwrap();
            for marker in [
                b"PRIVATE_ARCHIVE_ACTOR_MARKER".as_slice(),
                b"FORBIDDEN_ARCHIVE_TOKEN_MARKER".as_slice(),
            ] {
                assert!(!bytes.windows(marker.len()).any(|window| window == marker));
            }
            assert!(Receiver::create(
                &fixture.path,
                fixture.receiver.clone(),
                fixture.source[0].verifier().clone(),
                fixture.limits()
            )
            .is_err());
        }
    }
    fn retention_policy(
        streams: Vec<crate::audit_retention::StreamPolicy>,
        budget: usize,
    ) -> Retention {
        Retention {
            version: 1,
            max_prune_records: budget,
            streams,
        }
    }
    fn replicated_retention(budget: usize) -> Retention {
        retention_policy(
            vec![crate::audit_retention::StreamPolicy {
                stream: Stream::Replicated,
                node: 0,
                first_sequence: 1,
            }],
            budget,
        )
    }
    fn retained(fixture: &Fixture, limits: Limits, policy: Retention) -> Receiver {
        Receiver::create_with_retention(
            &fixture.path,
            fixture.receiver.clone(),
            fixture.source[0].verifier().clone(),
            limits,
            Some(policy),
        )
        .unwrap()
    }
    #[test]
    fn retention_keeps_latest_retries_and_never_reuses_record_indexes() {
        for cipher in [StorageCipher::default(), StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new();
            let limits = Limits {
                records: 3,
                envelope_bytes: 1024 * 1024,
            };
            let policy = replicated_retention(16);
            let mut archive = retained(&fixture, limits, policy.clone());
            let first = fixture.request(1, Stream::Replicated, cipher, 0, 0);
            archive.receive(&first).unwrap();
            let mut counter = 1;
            let mut newest = first.clone();
            for sequence in 2..=32 {
                newest = fixture.request(
                    sequence,
                    Stream::Replicated,
                    cipher,
                    counter,
                    sequence as usize % 2,
                );
                let receipt = archive.receive(&newest).unwrap();
                assert_eq!(receipt.record_index, sequence);
                counter = receipt.counter;
                assert!(archive.statistics().unwrap().records <= 3);
            }
            let stats = archive.statistics().unwrap();
            assert_eq!(
                (stats.allocated, stats.pruned_records, stats.records),
                (32, 29, 3)
            );
            assert_eq!(stats.streams[0].pruned_through, 29);
            let old = DeliveryRequest::new(&fixture.source[0], first.envelope, counter).unwrap();
            assert_eq!(
                archive.receive(&old).err().unwrap(),
                "audit history pruned; explicit reconciliation required"
            );
            assert_eq!(archive.statistics().unwrap().counter, counter);
            let retry =
                DeliveryRequest::new(&fixture.source[1], newest.envelope.clone(), counter).unwrap();
            let receipt = archive.receive(&retry).unwrap();
            assert_eq!((receipt.record_index, receipt.counter), (32, counter + 1));
            assert_eq!(archive.statistics().unwrap().allocated, 32);
            let conflict = fixture.request(32, Stream::Replicated, cipher, receipt.counter, 0);
            assert!(archive.receive(&conflict).is_err());
            drop(archive);
            let mut archive = Receiver::open_with_retention(
                &fixture.path,
                fixture.receiver.clone(),
                fixture.source[0].verifier().clone(),
                limits,
                Some(policy.clone()),
            )
            .unwrap();
            let next = fixture.request(33, Stream::Replicated, cipher, receipt.counter, 1);
            assert_eq!(archive.receive(&next).unwrap().record_index, 33);
            drop(archive);
            assert!(Receiver::open(
                &fixture.path,
                fixture.receiver.clone(),
                fixture.source[0].verifier().clone(),
                limits
            )
            .is_err());
            let mut changed = policy;
            changed.max_prune_records += 1;
            assert!(Receiver::open_with_retention(
                &fixture.path,
                fixture.receiver.clone(),
                fixture.source[0].verifier().clone(),
                limits,
                Some(changed)
            )
            .is_err());
        }
    }
    #[test]
    fn altered_pruning_floors_policies_and_checkpoints_are_not_authorized_cuts() {
        for mutation in [
            "UPDATE receiver_state SET head=json_set(head,'$.continuity.streams[0].pruned_through',0)",
            "UPDATE receiver_state SET head=json_set(head,'$.continuity.allocated',99)",
            "UPDATE receiver_state SET head=json_set(head,'$.continuity.last_prune.counter',0)",
            "UPDATE receiver_state SET head=json_set(head,'$.anchor.retention.max_prune_records',2)",
            "DELETE FROM received WHERE record_index=2",
        ] {
            let fixture=Fixture::new();
            let limits=Limits{records:2,envelope_bytes:1024*1024};
            let policy=replicated_retention(4);
            let mut archive=retained(&fixture,limits,policy.clone());
            for sequence in 1..=3 {archive.receive(&fixture.request(sequence,Stream::Replicated,StorageCipher::default(),0,0)).unwrap();}
            let attacker=Connection::open(&fixture.path).unwrap();
            attacker.execute_batch(mutation).unwrap();
            assert!(archive.statistics().is_err(),"accepted {mutation}");
            assert!(archive.respond(&fixture.request(4,Stream::Replicated,StorageCipher::default(),0,0)).is_err(),"signed response after {mutation}");
            drop(archive);
            assert!(Receiver::open_with_retention(&fixture.path,fixture.receiver.clone(),fixture.source[0].verifier().clone(),limits,Some(policy)).is_err());
        }
    }
    #[test]
    fn malformed_retention_policy_is_rejected_before_creating_custody_files() {
        let fixture = Fixture::new();
        let limits = Limits {
            records: 10,
            envelope_bytes: 1024 * 1024,
        };
        for mutation in 0..7 {
            let mut policy = replicated_retention(4);
            match mutation {
                0 => policy.version = 0,
                1 => policy.max_prune_records = 0,
                2 => policy.max_prune_records = 257,
                3 => policy.streams.clear(),
                4 => policy.streams.push(policy.streams[0].clone()),
                5 => policy.streams[0].first_sequence = 0,
                _ => {
                    policy.streams[0].stream = Stream::Local;
                    policy.streams[0].node = 999;
                }
            }
            assert!(Receiver::create_with_retention(
                &fixture.path,
                fixture.receiver.clone(),
                fixture.source[0].verifier().clone(),
                limits,
                Some(policy)
            )
            .is_err());
            assert!(!fixture.path.exists());
            assert!(!fixture.path.with_extension("audit.lock").exists());
        }
    }

    #[test]
    fn retention_commit_failure_preserves_event_rows_and_pruning_floor() {
        let fixture = Fixture::new();
        let mut archive = retained(
            &fixture,
            Limits {
                records: 2,
                envelope_bytes: 1024 * 1024,
            },
            replicated_retention(4),
        );
        for n in 1..=2 {
            archive
                .receive(&fixture.request(
                    n,
                    Stream::Replicated,
                    StorageCipher::default(),
                    n - 1,
                    0,
                ))
                .unwrap();
        }
        let previous: String = archive
            .db
            .query_row("SELECT head FROM receiver_state", [], |r| r.get(0))
            .unwrap();
        let blocker = Connection::open(&fixture.path).unwrap();
        blocker.execute_batch("BEGIN DEFERRED").unwrap();
        blocker
            .query_row("SELECT count(*) FROM received", [], |r| r.get::<_, i64>(0))
            .unwrap();
        let next = fixture.request(3, Stream::Replicated, StorageCipher::default(), 2, 0);
        assert!(archive.receive(&next).is_err());
        blocker.execute_batch("ROLLBACK").unwrap();
        assert_eq!(
            archive
                .db
                .query_row::<String, _, _>("SELECT head FROM receiver_state", [], |r| r.get(0))
                .unwrap(),
            previous
        );
        assert_eq!(archive.statistics().unwrap().pruned_records, 0);
        assert_eq!(archive.receive(&next).unwrap().record_index, 3);
        assert_eq!(archive.statistics().unwrap().pruned_records, 1);
    }
    #[test]
    fn pruning_journal_and_exported_checkpoint_do_not_contain_event_plaintext() {
        for cipher in [StorageCipher::default(), StorageCipher::Aes256Gcm] {
            let fixture = Fixture::new();
            let mut archive = retained(
                &fixture,
                Limits {
                    records: 2,
                    envelope_bytes: 1024 * 1024,
                },
                replicated_retention(4),
            );
            let first = fixture.request(1, Stream::Replicated, cipher, 0, 0);
            let encoded = serde_json::to_value(&first.envelope).unwrap();
            let payload = encoded["ciphertext"].as_str().unwrap().as_bytes();
            let samples = [
                payload[..16].to_vec(),
                payload[payload.len() - 16..].to_vec(),
            ];
            archive.receive(&first).unwrap();
            archive
                .receive(&fixture.request(2, Stream::Replicated, cipher, 0, 0))
                .unwrap();
            let blocker = Connection::open(&fixture.path).unwrap();
            blocker.execute_batch("BEGIN DEFERRED").unwrap();
            blocker
                .query_row("SELECT count(*) FROM received", [], |r| r.get::<_, i64>(0))
                .unwrap();
            let next = fixture.request(3, Stream::Replicated, cipher, 0, 0);
            let worker = std::thread::spawn(move || {
                let result = archive.receive(&next);
                (archive, result)
            });
            let journal = PathBuf::from(format!("{}-journal", fixture.path.display()));
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            let mut captured = None;
            while std::time::Instant::now() < deadline && !worker.is_finished() {
                if let Ok(bytes) = std::fs::read(&journal) {
                    if samples
                        .iter()
                        .any(|sample| bytes.windows(sample.len()).any(|w| w == sample))
                    {
                        captured = Some(bytes);
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let (mut archive, result) = worker.join().unwrap();
            assert!(result.is_err());
            blocker.execute_batch("ROLLBACK").unwrap();
            let captured = captured
                .expect("did not inspect a rollback journal containing the encrypted event");
            let checkpoint = serde_json::to_vec(&archive.checkpoint().unwrap()).unwrap();
            for bytes in [captured, checkpoint, std::fs::read(&fixture.path).unwrap()] {
                for marker in [
                    b"PRIVATE_ARCHIVE_ACTOR_MARKER".as_slice(),
                    b"FORBIDDEN_ARCHIVE_TOKEN_MARKER".as_slice(),
                ] {
                    assert!(!bytes.windows(marker.len()).any(|w| w == marker));
                }
            }
            assert_eq!(archive.statistics().unwrap().pruned_records, 0);
        }
    }

    #[test]
    fn retention_stream_tails_are_independent_and_missing_rows_fail_validation() {
        let fixture = Fixture::new();
        let policy = retention_policy(
            vec![
                crate::audit_retention::StreamPolicy {
                    stream: Stream::Local,
                    node: 1,
                    first_sequence: 1,
                },
                crate::audit_retention::StreamPolicy {
                    stream: Stream::Local,
                    node: u64::MAX,
                    first_sequence: 1,
                },
                crate::audit_retention::StreamPolicy {
                    stream: Stream::Replicated,
                    node: 0,
                    first_sequence: 1,
                },
                crate::audit_retention::StreamPolicy {
                    stream: Stream::Standalone,
                    node: u64::MAX,
                    first_sequence: 1,
                },
            ],
            16,
        );
        let mut archive = retained(
            &fixture,
            Limits {
                records: 5,
                envelope_bytes: 1024 * 1024,
            },
            policy,
        );
        for (stream, origin) in [
            (Stream::Local, 0),
            (Stream::Local, 1),
            (Stream::Replicated, 0),
            (Stream::Standalone, 1),
        ] {
            archive
                .receive(&fixture.request(1, stream, StorageCipher::default(), 0, origin))
                .unwrap();
        }
        for n in 2..=10 {
            archive
                .receive(&fixture.request(
                    n,
                    Stream::Replicated,
                    StorageCipher::default(),
                    0,
                    n as usize % 2,
                ))
                .unwrap();
        }
        let stats = archive.statistics().unwrap();
        assert_eq!(
            (stats.protected_events, stats.records, stats.allocated),
            (4, 5, 13)
        );
        assert!(archive
            .receive(&fixture.request(1, Stream::Standalone, StorageCipher::default(), 0, 0))
            .is_err());
        let attacker = Connection::open(&fixture.path).unwrap();
        attacker
            .execute("DELETE FROM received WHERE record_index=1", [])
            .unwrap();
        assert!(archive.statistics().is_err());
    }
    #[test]
    fn retention_reserve_and_initial_floor_are_explicit() {
        let fixture = Fixture::new();
        let mut policy = replicated_retention(2);
        policy.streams[0].first_sequence = 10;
        let mut archive = retained(
            &fixture,
            Limits {
                records: 2,
                envelope_bytes: 2 * crate::audit::MAX_ENVELOPE_BYTES as u64,
            },
            policy.clone(),
        );
        assert!(archive
            .receive(&fixture.request(11, Stream::Replicated, StorageCipher::default(), 0, 0))
            .is_err());
        assert!(archive
            .receive(&fixture.request(9, Stream::Replicated, StorageCipher::default(), 0, 0))
            .is_err());
        assert_eq!(
            archive
                .receive(&fixture.request(10, Stream::Replicated, StorageCipher::default(), 0, 0))
                .unwrap()
                .record_index,
            1
        );
        assert_eq!(archive.statistics().unwrap().streams[0].pruned_through, 9);
        drop(archive);
        let other = Fixture::new();
        for limits in [
            Limits {
                records: 1,
                envelope_bytes: 1024 * 1024,
            },
            Limits {
                records: 10,
                envelope_bytes: crate::audit::MAX_ENVELOPE_BYTES as u64,
            },
        ] {
            assert!(Receiver::create_with_retention(
                &other.path,
                other.receiver.clone(),
                other.source[0].verifier().clone(),
                limits,
                Some(policy.clone())
            )
            .is_err());
            assert!(!other.path.exists());
        }
    }
    #[test]
    fn bounded_maintenance_recovers_admission_without_partial_failed_pruning() {
        let fixture = Fixture::new();
        let mut requests = Vec::new();
        let mut total = 0u64;
        while total < 2 * crate::audit::MAX_ENVELOPE_BYTES as u64 {
            let next = fixture.request(
                requests.len() as u64 + 1,
                Stream::Replicated,
                StorageCipher::default(),
                0,
                0,
            );
            total += next.envelope.encode().unwrap().len() as u64;
            requests.push(next);
        }
        let mut archive = retained(
            &fixture,
            Limits {
                records: 100,
                envelope_bytes: total,
            },
            replicated_retention(1),
        );
        for request in &requests {
            archive.receive(request).unwrap();
        }
        let n = requests.len() as u64 + 1;
        let mut event = serde_json::json!({"operation":"fixture"});
        for field in [
            "actor",
            "caller",
            "tenant",
            "key_id",
            "replaces",
            "profile_id",
            "session_id",
            "kind",
            "identity",
            "intent_sha384",
            "policy_hash",
            "plane",
            "state",
            "request_id",
        ] {
            event[field] = "x".repeat(256).into();
        }
        let envelope = Envelope::seal(
            &fixture.source[0],
            fixture.source[0].audit_recipient(),
            StorageCipher::default(),
            Stream::Replicated,
            n,
            &event,
        )
        .unwrap();
        let request = DeliveryRequest::new(&fixture.source[0], envelope, 0).unwrap();
        assert!(
            request.envelope.encode().unwrap().len() > requests[0].envelope.encode().unwrap().len()
        );
        let previous: String = archive
            .db
            .query_row("SELECT head FROM receiver_state", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            archive.receive(&request).err().unwrap(),
            "audit pruning budget exhausted; bounded maintenance required"
        );
        assert_eq!(
            archive
                .db
                .query_row::<String, _, _>("SELECT head FROM receiver_state", [], |r| r.get(0))
                .unwrap(),
            previous
        );
        let mut cuts = 0;
        while !archive.statistics().unwrap().admission_reserve_ready {
            let before = archive.statistics().unwrap().pruned_records;
            let after = archive.prune().unwrap();
            assert_eq!(after.pruned_records, before + 1);
            cuts += 1;
            assert!(cuts < requests.len());
        }
        assert!(cuts > 1);
        assert_eq!(archive.receive(&request).unwrap().record_index, n);
        assert_eq!(archive.statistics().unwrap().allocated, n);
    }
    #[test]
    fn stream_keys_preserve_shared_leader_order_and_full_unsigned_node_identifiers() {
        let fixture = Fixture::new();
        let mut archive = fixture.create(fixture.limits());
        for (stream, origin) in [
            (Stream::Replicated, 0),
            (Stream::Local, 0),
            (Stream::Local, 1),
            (Stream::Standalone, 1),
        ] {
            let request = fixture.request(1, stream, StorageCipher::default(), 0, origin);
            archive.receive(&request).unwrap();
        }
        assert_eq!(archive.statistics().unwrap().records, 4);
        let conflict = fixture.request(1, Stream::Replicated, StorageCipher::default(), 0, 1);
        assert!(
            archive.receive(&conflict).is_err(),
            "another leader reused a replicated sequence"
        );
        assert_eq!(archive.statistics().unwrap().records, 4);
    }
    #[test]
    fn capacity_and_receiver_checkpoint_failures_do_not_acknowledge_or_mutate_archive() {
        for limit_records in [false, true] {
            let fixture = Fixture::new();
            let request = fixture.request(1, Stream::Replicated, StorageCipher::default(), 0, 0);
            let limits = Limits {
                records: if limit_records { 1 } else { 100 },
                envelope_bytes: if limit_records {
                    4 * 1024 * 1024
                } else {
                    request.envelope.encode().unwrap().len() as u64
                },
            };
            let mut archive = fixture.create(limits);
            let ahead =
                DeliveryRequest::new(&fixture.source[1], request.envelope.clone(), 1).unwrap();
            assert!(archive.receive(&ahead).is_err());
            assert_eq!(archive.statistics().unwrap().counter, 0);
            archive.receive(&request).unwrap();
            // A full archive can still recognize a duplicate without reserving another row.
            archive.receive(&request).unwrap();
            let next = fixture.request(2, Stream::Replicated, StorageCipher::default(), 2, 0);
            assert!(archive.receive(&next).is_err());
            let stats = archive.statistics().unwrap();
            assert_eq!((stats.records, stats.counter), (1, 2));
            assert!(archive
                .receive_at(&request, request.issued_at + 121)
                .is_err());
            assert_eq!(archive.statistics().unwrap().counter, 2);
        }
    }
    #[test]
    fn sqlite_commit_failure_returns_no_receipt_and_retry_has_no_partial_reservation() {
        let fixture = Fixture::new();
        let mut archive = fixture.create(fixture.limits());
        let request = fixture.request(1, Stream::Replicated, StorageCipher::default(), 0, 0);
        let blocker = Connection::open(&fixture.path).unwrap();
        blocker.execute_batch("BEGIN DEFERRED").unwrap();
        blocker
            .query_row("SELECT count(*) FROM received", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap();
        assert!(
            archive.receive(&request).is_err(),
            "locked commit exposed a receipt"
        );
        blocker.execute_batch("ROLLBACK").unwrap();
        let stats = archive.statistics().unwrap();
        assert_eq!((stats.records, stats.counter), (0, 0));
        let receipt = archive.receive(&request).unwrap();
        assert_eq!((receipt.record_index, receipt.counter), (1, 1));
    }
    #[test]
    fn missing_altered_and_substituted_archive_state_is_not_adopted_or_acknowledged() {
        for mutation in [
            "DELETE FROM received",
            "UPDATE received SET envelope='{}'",
            "UPDATE received SET first_request='{}'",
            "UPDATE received SET sequence=99",
            "UPDATE received SET record_index=99",
            "UPDATE received SET stream_node='01'",
            "DELETE FROM receiver_state",
            "UPDATE receiver_state SET head='{}'",
            "CREATE TRIGGER unexpected AFTER INSERT ON received BEGIN DELETE FROM received; END",
        ] {
            let fixture = Fixture::new();
            let mut archive = fixture.create(fixture.limits());
            archive
                .receive(&fixture.request(1, Stream::Local, StorageCipher::default(), 0, 0))
                .unwrap();
            let attacker = Connection::open(&fixture.path).unwrap();
            attacker.execute_batch(mutation).unwrap();
            assert!(archive.statistics().is_err(), "accepted {mutation}");
            assert!(
                archive
                    .receive(&fixture.request(
                        2,
                        Stream::Replicated,
                        StorageCipher::default(),
                        1,
                        0
                    ))
                    .is_err(),
                "acknowledged {mutation}"
            );
            drop(archive);
            assert!(
                fixture.reopen(fixture.limits()).is_err(),
                "reopened {mutation}"
            );
        }
    }
    #[test]
    fn explicit_initialization_private_files_and_independent_signing_custody_are_required() {
        let fixture = Fixture::new();
        assert!(fixture.reopen(fixture.limits()).is_err());
        assert!(!fixture.path.exists());
        assert!(!fixture.path.with_extension("audit.lock").exists());
        assert!(Receiver::create(
            &fixture.path,
            fixture.source[0].clone(),
            fixture.source[0].verifier().clone(),
            fixture.limits()
        )
        .is_err());
        let archive = fixture.create(fixture.limits());
        assert_eq!(
            std::fs::metadata(&fixture.path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(fixture.path.with_extension("audit.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(archive);
        let alias = fixture.path.with_extension("alias");
        std::fs::hard_link(&fixture.path, &alias).unwrap();
        assert!(fixture.reopen(fixture.limits()).is_err());
        std::fs::remove_file(alias).unwrap();
        let alias = fixture.path.with_extension("lock-alias");
        std::fs::hard_link(fixture.path.with_extension("audit.lock"), &alias).unwrap();
        assert!(fixture.reopen(fixture.limits()).is_err());
        std::fs::remove_file(alias).unwrap();
        let original = std::fs::read(&fixture.path).unwrap();
        std::fs::write(fixture.path.with_extension("audit.lock"), []).unwrap();
        assert!(fixture.reopen(fixture.limits()).is_err());
        assert_eq!(std::fs::read(&fixture.path).unwrap(), original);
    }
    #[test]
    fn path_replacement_and_counter_exhaustion_return_no_receipt() {
        let fixture = Fixture::new();
        let mut archive = fixture.create(fixture.limits());
        let request = fixture.request(1, Stream::Replicated, StorageCipher::default(), 0, 0);
        let saved = fixture.path.with_extension("saved");
        std::fs::rename(&fixture.path, &saved).unwrap();
        let replacement = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&fixture.path)
            .unwrap();
        assert!(archive.receive(&request).is_err());
        drop(replacement);
        std::fs::remove_file(&fixture.path).unwrap();
        std::fs::rename(saved, &fixture.path).unwrap();
        archive.receive(&request).unwrap();
        let tx = archive.db.transaction().unwrap();
        let state = archive.context.verify(&tx).unwrap().continuity;
        archive
            .context
            .write_head(&tx, i64::MAX as u64, state)
            .unwrap();
        tx.commit().unwrap();
        assert!(archive.receive(&request).is_err());
        let stats = archive.statistics().unwrap();
        assert_eq!((stats.records, stats.counter), (1, i64::MAX as u64));
    }
    #[test]
    fn oversized_rows_and_live_anchor_changes_fail_without_exposing_a_receipt() {
        let fixture = Fixture::new();
        let mut archive = fixture.create(fixture.limits());
        let request = fixture.request(1, Stream::Replicated, StorageCipher::default(), 0, 0);
        archive.receive(&request).unwrap();
        let attacker = Connection::open(&fixture.path).unwrap();
        attacker
            .execute(
                "UPDATE received SET first_request=?1",
                ["x".repeat(256 * 1024)],
            )
            .unwrap();
        assert!(archive.statistics().is_err());
        assert!(archive.receive(&request).is_err());
        drop(archive);
        assert!(fixture.reopen(fixture.limits()).is_err());

        let fixture = Fixture::new();
        let mut archive = fixture.create(fixture.limits());
        std::fs::write(fixture.path.with_extension("audit.lock"), []).unwrap();
        assert!(archive
            .receive(&fixture.request(1, Stream::Replicated, StorageCipher::default(), 0, 0))
            .is_err());
        let db = Connection::open(&fixture.path).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM received", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
