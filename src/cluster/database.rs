//! Plan mutations in an isolated SQLite copy. Only Raft's committed state machine
//! writes the authoritative database; never publish speculative local commits.
use super::{Command, Node};
use rusqlite::{backup::Backup, Connection, Params};
use std::{
    cell::{Cell, RefCell},
    ops::Deref,
    sync::Arc,
    time::Duration,
};

/// Explicit test-only failure points. No service endpoint or configuration can
/// enable these; production builds must omit the `test-faults` feature.
#[derive(Clone, Default)]
pub(crate) struct Faults {
    #[cfg(feature = "test-faults")]
    selected: Option<(String, Option<String>, Option<String>)>,
}
impl Faults {
    fn check_audit_event(&self, _event: &serde_json::Value) -> rusqlite::Result<()> {
        #[cfg(feature = "test-faults")]
        if let Some((table, operation, state)) = &self.selected {
            let matches = |field: &str, expected: &Option<String>| {
                expected.as_ref().is_none_or(|value| {
                    _event.get(field).and_then(serde_json::Value::as_str) == Some(value.as_str())
                })
            };
            if table == "audit" && matches("operation", operation) && matches("state", state) {
                return Err(rusqlite::Error::InvalidQuery);
            }
        }
        Ok(())
    }
    #[cfg(feature = "test-faults")]
    pub fn set(
        &mut self,
        table: &str,
        operation: Option<&str>,
        state: Option<&str>,
    ) -> rusqlite::Result<()> {
        if !matches!(
            table,
            "audit" | "record_inventory" | "storage_policy" | "audit_delivery_cursor"
        ) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        self.selected = Some((
            table.into(),
            operation.map(str::to_owned),
            state.map(str::to_owned),
        ));
        Ok(())
    }
    fn check(&self, _statement: &rusqlite::Statement<'_>) -> rusqlite::Result<()> {
        #[cfg(feature = "test-faults")]
        if let Some((table, operation, state)) = &self.selected {
            let sql = _statement
                .expanded_sql()
                .ok_or(rusqlite::Error::InvalidQuery)?;
            let matches_table = [
                format!("INSERT INTO {table}"),
                format!("UPDATE {table}"),
                format!("DELETE FROM {table}"),
            ]
            .iter()
            .any(|prefix| {
                sql.strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.starts_with([' ', '(']))
            });
            let field_matches = |name: &str, expected: &Option<String>| {
                expected.as_ref().is_none_or(|value| {
                    let encoded = serde_json::to_string(value).unwrap();
                    sql.contains(&format!("\"{name}\":{encoded}"))
                })
            };
            if matches_table
                && field_matches("operation", operation)
                && field_matches("state", state)
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
        }
        Ok(())
    }
}

pub(crate) trait Execute {
    fn execute<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize>;
}
impl Execute for Connection {
    fn execute<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        Connection::execute(self, sql, params)
    }
}
pub(crate) struct Database {
    pub(crate) observations: Arc<crate::telemetry::LogicalMetrics>,
    local: Connection,
    identity: Arc<crate::integrity::Identity>,
    node: Option<Arc<Node>>,
    root: Option<crate::admission::ApplicationRoot>,
    opening: Option<PreAttachment>,
    read_requested: Cell<bool>,
    pub(crate) faults: Faults,
    pub(crate) audit_limits: Option<crate::audit_outbox::Limits>,
}
struct PreAttachment {
    verification: Option<Arc<super::authority::runtime::Cached>>,
}
struct ReadSnapshot {
    head: crate::state::Head,
    verification: Option<Arc<super::authority::runtime::Cached>>,
}
fn db_error<T>(result: crate::store::StoreResult<T>) -> rusqlite::Result<T> {
    result.map_err(|_| rusqlite::Error::InvalidQuery)
}
impl Database {
    #[cfg(test)]
    pub fn new(local: Connection, identity: Arc<crate::integrity::Identity>) -> Self {
        let root = local
            .path()
            .filter(|path| !path.is_empty())
            .and_then(|path| {
                crate::admission::ApplicationRoot::open(std::path::Path::new(path), &identity).ok()
            });
        Self::build(local, identity, root)
    }
    pub(crate) fn opened(
        local: Connection,
        identity: Arc<crate::integrity::Identity>,
        root: crate::admission::ApplicationRoot,
    ) -> Self {
        Self::build(local, identity, Some(root))
    }
    fn build(
        local: Connection,
        identity: Arc<crate::integrity::Identity>,
        root: Option<crate::admission::ApplicationRoot>,
    ) -> Self {
        Self {
            observations: Arc::new(Default::default()),
            local,
            identity,
            node: None,
            root,
            opening: None,
            read_requested: Cell::new(false),
            faults: Faults::default(),
            audit_limits: None,
        }
    }
    pub(crate) fn pending_cluster(
        local: Connection,
        identity: Arc<crate::integrity::Identity>,
        verification: Option<Arc<super::authority::runtime::Cached>>,
        root: crate::admission::ApplicationRoot,
    ) -> Self {
        let mut database = Self::opened(local, identity, root);
        database.opening = Some(PreAttachment { verification });
        database
    }
    #[cfg(test)]
    pub(crate) fn reject_next_audit_commit_for_test(&mut self) {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
        let armed = Cell::new(false);
        self.local
            .authorizer(Some(move |context: AuthContext<'_>| {
                match context.action {
                    AuthAction::Insert {
                        table_name: "audit",
                    } => armed.set(true),
                    // This SQLite binding represents COMMIT/END as Unknown, while
                    // BEGIN and ROLLBACK retain distinct operations. Reject only
                    // the first commit after a real audit insert was authorized.
                    AuthAction::Transaction {
                        operation: TransactionOperation::Unknown,
                    } if armed.replace(false) => return Authorization::Deny,
                    _ => {}
                }
                Authorization::Allow
            }))
            .unwrap();
    }
    fn release_snapshot(&self) {
        if !self.local.is_autocommit() {
            let _ = self.local.execute_batch("ROLLBACK");
        }
    }
    fn resume_read(&self) -> crate::store::StoreResult<ReadSnapshot> {
        self.resume_read_using(|| match &self.node {
            Some(node) => Ok(Some(node.application_verification()?)),
            None => Ok(self
                .opening
                .as_ref()
                .and_then(|opening| opening.verification.clone())),
        })
    }
    fn resume_read_using(
        &self,
        verification: impl FnOnce() -> crate::store::StoreResult<
            Option<Arc<super::authority::runtime::Cached>>,
        >,
    ) -> crate::store::StoreResult<ReadSnapshot> {
        if self.local.is_autocommit() {
            self.local
                .execute_batch("BEGIN DEFERRED")
                .map_err(|_| "storage snapshot unavailable")?;
        }
        let verified = (|| {
            let verification = verification()?;
            let (head, observation) = match &verification {
                Some(view) => view.verify_observed(&self.local)?,
                None => crate::state::verify_observed(&self.local, self.identity.verifier())?,
            };
            if let Some(node) = &self.node {
                node.require_runtime_read(&self.local)?;
            }
            Ok((ReadSnapshot { head, verification }, observation))
        })();
        match verified {
            Ok((snapshot, observation)) => {
                self.observations
                    .verified(snapshot.head.stamp().sequence, &observation);
                Ok(snapshot)
            }
            Err(error) => {
                self.observations.failed();
                self.release_snapshot();
                Err(error)
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn verify_cached_read_for_test(
        &self,
        verification: Arc<super::authority::runtime::Cached>,
    ) -> crate::store::StoreResult<crate::state::Head> {
        let result = self
            .resume_read_using(|| Ok(Some(verification)))
            .map(|snapshot| snapshot.head);
        self.release_snapshot();
        result
    }
    pub(crate) fn install_fresh_backup(
        &mut self,
        source: &Connection,
    ) -> crate::store::StoreResult<()> {
        if self.node.is_some() || crate::schema::verify(&self.local)? {
            return Err("restore requires a fresh standalone database");
        }
        let initialized: bool = self
            .local
            .query_row("SELECT EXISTS(SELECT 1 FROM storage_policy)", [], |r| {
                r.get(0)
            })
            .map_err(|_| "restore storage unavailable")?;
        if initialized {
            return Err("restore refuses initialized storage");
        }
        self.release_snapshot();
        Backup::new(source, &mut self.local)
            .and_then(|backup| {
                backup.run_to_completion(128, std::time::Duration::from_millis(1), None)
            })
            .map_err(|_| "backup restore failed")
    }
    pub fn begin_read(
        &self,
    ) -> crate::store::StoreResult<Option<Arc<super::authority::runtime::Cached>>> {
        if self.read_requested.replace(true) {
            return Err("nested storage read guard");
        }
        match self.resume_read() {
            Ok(snapshot) => Ok(snapshot.verification),
            Err(error) => {
                self.read_requested.set(false);
                Err(error)
            }
        }
    }
    pub(crate) fn replace_pending_verification(
        &mut self,
        verification: Arc<super::authority::runtime::Cached>,
    ) -> crate::store::StoreResult<()> {
        if self.node.is_some() || self.opening.is_none() || self.read_requested.get() {
            return Err("pending verification replacement requires an unattached owner");
        }
        self.release_snapshot();
        self.resume_read_using(|| Ok(Some(verification.clone())))?;
        self.release_snapshot();
        self.opening = Some(PreAttachment {
            verification: Some(verification),
        });
        Ok(())
    }
    pub fn end_read(&self) {
        self.release_snapshot();
        self.read_requested.set(false);
    }
    pub fn probe_snapshot(&self, check: impl FnOnce(&Connection) -> bool) -> bool {
        struct TimeoutRestore<'a>(&'a Connection);
        impl Drop for TimeoutRestore<'_> {
            fn drop(&mut self) {
                let _ = self.0.busy_timeout(Duration::from_secs(5));
            }
        }
        if self.local.busy_timeout(Duration::ZERO).is_err() {
            return false;
        }
        let _restore = TimeoutRestore(&self.local);
        if self.begin_read().is_err() {
            return false;
        }
        let ready = matches!(
            self.local.query_row("SELECT 1", [], |r| r.get::<_, i64>(0)),
            Ok(1)
        ) && check(&self.local);
        self.end_read();
        ready
    }
    fn restore_guard(&self) -> rusqlite::Result<()> {
        if self.read_requested.get() {
            db_error(self.resume_read())?;
        }
        Ok(())
    }
    pub fn attach(
        &mut self,
        node: Arc<Node>,
        cipher: crate::envelope::StorageCipher,
    ) -> rusqlite::Result<()> {
        let root = self.root.as_ref().ok_or(rusqlite::Error::InvalidQuery)?;
        db_error(node.require_application_root(root))?;
        if node.integrity.scope() != self.identity.scope()
            || node.integrity.node_id() != self.identity.node_id()
            || node.integrity.trust_digest() != self.identity.trust_digest()
            || node.integrity.audit_recipient().id() != self.identity.audit_recipient().id()
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        db_error(self.resume_read_using(|| Ok(Some(node.application_verification()?))))?;
        db_error(node.require_runtime_read(&self.local))?;
        if let Err(error) = db_error(crate::audit::pin_policy(
            &self.local,
            &self.identity,
            cipher,
            false,
        )) {
            self.release_snapshot();
            return Err(error);
        }
        if !self.read_requested.get() {
            self.release_snapshot();
        }
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        self.local
            .authorizer(Some(|context: AuthContext<'_>| match context.action {
                AuthAction::Read { .. }
                | AuthAction::Select
                | AuthAction::Function { .. }
                | AuthAction::Transaction { .. }
                | AuthAction::Savepoint { .. }
                | AuthAction::Recursive => Authorization::Allow,
                _ => Authorization::Deny,
            }))?;
        self.node = Some(node);
        self.opening = None;
        Ok(())
    }
    fn begin_transaction(&self) -> rusqlite::Result<Transaction<'_>> {
        if self.node.is_none() && self.opening.is_some() {
            return Err(rusqlite::Error::InvalidQuery);
        }
        if let Some(node) = &self.node {
            let planned = (|| {
                let snapshot = db_error(self.resume_read())?;
                let before = snapshot.head;
                let verification = snapshot.verification.ok_or(rusqlite::Error::InvalidQuery)?;
                let version = self.local.query_row(
                    "SELECT version FROM cluster_state WHERE singleton=1",
                    [],
                    |r| r.get::<_, i64>(0),
                )?;
                let mut stage = Connection::open_in_memory()?;
                Backup::new(&self.local, &mut stage)?.run_to_completion(
                    128,
                    Duration::from_millis(1),
                    None,
                )?;
                stage.execute_batch("PRAGMA max_page_count=8186; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; BEGIN IMMEDIATE")?;
                Ok::<_, rusqlite::Error>((stage, before, version, verification))
            })();
            // Never retain the source read lock while consensus applies SQL.
            self.release_snapshot();
            let (stage, before, version, verification) = planned?;
            let authorization_before =
                db_error(crate::authorization_state::Boundary::capture(&stage))?;
            Ok(Transaction::Replicated {
                authorization_before,
                source: self,
                stage,
                before,
                verification,
                version,
                node: node.clone(),
                statements: RefCell::new(Vec::new()),
                failed: Cell::new(false),
            })
        } else {
            if self.local.is_autocommit() {
                self.local.execute_batch("BEGIN IMMEDIATE")?;
            }
            let before = match db_error(crate::state::verify(&self.local, self.identity.verifier()))
            {
                Ok(before) => before,
                Err(error) => {
                    self.release_snapshot();
                    return Err(error);
                }
            };
            let clustered = match db_error(crate::schema::verify(&self.local)) {
                Ok(clustered) => clustered,
                Err(error) => {
                    self.release_snapshot();
                    return Err(error);
                }
            };
            if clustered {
                self.release_snapshot();
                return Err(rusqlite::Error::InvalidQuery);
            }
            let authorization_before =
                match db_error(crate::authorization_state::Boundary::capture(&self.local)) {
                    Ok(value) => value,
                    Err(error) => {
                        self.release_snapshot();
                        return Err(error);
                    }
                };
            Ok(Transaction::Local {
                authorization_before,
                source: self,
                before,
                failed: Cell::new(false),
                committed: false,
            })
        }
    }
    pub fn transaction(&mut self) -> rusqlite::Result<Transaction<'_>> {
        self.begin_transaction()
    }
    pub fn execute<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        let tx = self.begin_transaction()?;
        let count = tx.execute(sql, params)?;
        tx.commit()?;
        Ok(count)
    }
}
impl Deref for Database {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.local
    }
}
pub(crate) enum Transaction<'a> {
    Local {
        authorization_before: crate::authorization_state::Boundary,
        source: &'a Database,
        before: crate::state::Head,
        failed: Cell<bool>,
        committed: bool,
    },
    Replicated {
        authorization_before: crate::authorization_state::Boundary,
        source: &'a Database,
        stage: Connection,
        before: crate::state::Head,
        verification: Arc<super::authority::runtime::Cached>,
        version: i64,
        node: Arc<Node>,
        statements: RefCell<Vec<String>>,
        failed: Cell<bool>,
    },
}
impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if let Self::Local {
            source,
            committed: false,
            ..
        } = self
        {
            source.release_snapshot();
        }
    }
}
impl Deref for Transaction<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            Self::Local { source, .. } => &source.local,
            Self::Replicated { stage, .. } => stage,
        }
    }
}
impl Execute for Transaction<'_> {
    fn execute<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.execute_inner(sql, params, false)
    }
}
impl Transaction<'_> {
    pub(crate) fn prune_audit_rows(&self, through: u64) -> rusqlite::Result<()> {
        let through = i64::try_from(through).map_err(|_| rusqlite::Error::InvalidQuery)?;
        self.execute_inner("DELETE FROM audit WHERE sequence<=?1", [through], true)?;
        Ok(())
    }
    fn execute_inner<P: Params>(
        &self,
        sql: &str,
        params: P,
        audit_writer: bool,
    ) -> rusqlite::Result<usize> {
        let (connection, source, failed, statements) = match self {
            Self::Local { source, failed, .. } => (&source.local, *source, failed, None),
            Self::Replicated {
                stage,
                source,
                failed,
                statements,
                ..
            } => (stage, *source, failed, Some(statements)),
        };
        let result = (|| {
            // Reject accidental plaintext audit SQL through the general mutation API.
            // SQL is application-owned; this is not a sandbox for hostile voting members.
            let tokens: Vec<_> = sql
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|token| !token.is_empty())
                .collect();
            let protected = |token: &str| {
                token.eq_ignore_ascii_case("audit")
                    || token.eq_ignore_ascii_case("audit_policy")
                    || token.eq_ignore_ascii_case("audit_delivery_cursor")
            };
            let target = |token: &str| {
                ["into", "update", "from"]
                    .iter()
                    .any(|keyword| token.eq_ignore_ascii_case(keyword))
            };
            let protected_target = tokens
                .windows(2)
                .any(|parts| target(parts[0]) && protected(parts[1]))
                || tokens.windows(3).any(|parts| {
                    target(parts[0]) && parts[1].eq_ignore_ascii_case("main") && protected(parts[2])
                });
            if !audit_writer && protected_target {
                return Err(rusqlite::Error::InvalidQuery);
            }
            let mut query = connection.prepare(sql)?;
            let count = query.execute(params)?;
            source.faults.check(&query)?;
            if let Some(statements) = statements {
                statements
                    .borrow_mut()
                    .push(query.expanded_sql().ok_or(rusqlite::Error::InvalidQuery)?);
            }
            Ok(count)
        })();
        if result.is_err() {
            failed.set(true);
        }
        result
    }
}
impl Transaction<'_> {
    /// Cursor writes use the same signed transaction and replication path as
    /// application data. Only a verified source checkpoint may reach this path.
    pub(crate) fn write_audit_cursor(
        &self,
        cursor: &crate::audit_delivery::Cursor,
        receipt: Option<&crate::audit_delivery::Acknowledgement>,
    ) -> rusqlite::Result<()> {
        db_error(cursor.validate())?;
        let mut cursor =
            serde_json::to_string(cursor).map_err(|_| rusqlite::Error::InvalidQuery)?;
        let mut receipt = match receipt {
            Some(receipt) => String::from_utf8(db_error(receipt.encode())?)
                .map_err(|_| rusqlite::Error::InvalidQuery)?,
            None => "null".to_string(),
        };
        // Reserve the complete future checkpoint/receipt footprint at explicit
        // provisioning. Growing counters or a first receipt must not consume
        // the remaining signed-state capacity when the outbox is already full.
        let cursor_padding = crate::audit_delivery::MAX_CURSOR_BYTES
            .checked_sub(cursor.len())
            .ok_or(rusqlite::Error::InvalidQuery)?;
        let receipt_padding = crate::audit_delivery::MAX_ACK_BYTES
            .checked_sub(receipt.len())
            .ok_or(rusqlite::Error::InvalidQuery)?;
        cursor.extend(std::iter::repeat_n(' ', cursor_padding));
        receipt.extend(std::iter::repeat_n(' ', receipt_padding));
        self.execute_inner("INSERT INTO audit_delivery_cursor(singleton,cursor,receipt) VALUES(1,?1,?2) ON CONFLICT(singleton) DO UPDATE SET cursor=excluded.cursor,receipt=excluded.receipt", rusqlite::params![cursor,receipt], true)?;
        Ok(())
    }
    /// Encrypt before preparing SQL, so speculative replicated statements never
    /// contain the event plaintext. The caller commits this alongside its mutation.
    /// Only the recipient's public encryption material is needed by the producer.
    pub(crate) fn append_encrypted_audit(
        &self,
        recipient: &crate::audit::Recipient,
        cipher: crate::envelope::StorageCipher,
        event: &serde_json::Value,
    ) -> rusqlite::Result<u64> {
        let (source, failed, stream, trust) = match self {
            Self::Local { source, failed, .. } => (
                *source,
                failed,
                crate::audit::Stream::Standalone,
                source.identity.verifier(),
            ),
            Self::Replicated {
                source,
                failed,
                verification,
                ..
            } => (
                *source,
                failed,
                crate::audit::Stream::Replicated,
                &verification.trust,
            ),
        };
        let result = (|| {
            db_error(crate::audit::pin_policy(
                self,
                &source.identity,
                cipher,
                false,
            ))?;
            if recipient.id() != source.identity.audit_recipient().id() {
                return Err(rusqlite::Error::InvalidQuery);
            }
            source.faults.check_audit_event(event)?;
            let (limits, cursor) =
                db_error(crate::audit_outbox::policy(self, source.audit_limits))?;
            let counts = db_error(crate::audit_outbox::counts(self, limits, cursor.as_ref()))?;
            if counts.pending_events >= limits.max_pending_events {
                return Err(rusqlite::Error::InvalidQuery);
            }
            // AUTOINCREMENT's retained allocator survives pruning. MAX(sequence)
            // also covers explicitly imported rows; neither may be reused.
            let last: i64 = self.query_row(
                "SELECT max(COALESCE((SELECT seq FROM sqlite_sequence WHERE name='audit'),0),COALESCE((SELECT max(sequence) FROM audit),0))",
                [],
                |row| row.get(0),
            )?;
            let next = last
                .checked_add(1)
                .filter(|v| *v > 0)
                .ok_or(rusqlite::Error::InvalidQuery)?;
            let envelope = db_error(crate::audit::Envelope::seal_with_trust(
                &source.identity,
                trust,
                recipient,
                cipher,
                stream,
                next as u64,
                event,
            ))?;
            let encoded = db_error(envelope.encode())?;
            if counts
                .pending_bytes
                .checked_add(encoded.len() as u64)
                .is_none_or(|size| size > limits.max_pending_bytes)
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
            let encoded = String::from_utf8(encoded).map_err(|_| rusqlite::Error::InvalidQuery)?;
            self.execute_inner(
                "INSERT INTO audit(sequence,event) VALUES(?1,?2)",
                rusqlite::params![next, encoded],
                true,
            )?;
            Ok(next as u64)
        })();
        if result.is_err() {
            failed.set(true);
        }
        result
    }
    pub fn execute<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        Execute::execute(self, sql, params)
    }
    pub fn commit(mut self) -> rusqlite::Result<()> {
        match &mut self {
            Self::Local {
                authorization_before,
                source,
                before,
                failed,
                committed,
            } => {
                if failed.get() {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                db_error(authorization_before.validate(&source.local))?;
                db_error(crate::state::advance(
                    &source.local,
                    &source.identity,
                    before,
                ))?;
                source.local.execute_batch("COMMIT")?;
                *committed = true;
                source.restore_guard()
            }
            Self::Replicated {
                authorization_before,
                source,
                stage,
                before,
                verification,
                version,
                node,
                statements,
                failed,
            } => {
                if failed.get() || *version == i64::MAX {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                db_error(authorization_before.validate(stage))?;
                stage.execute(
                    "UPDATE cluster_state SET version=version+1 WHERE singleton=1",
                    [],
                )?;
                let transition = db_error(crate::state::advance_with_trust(
                    stage,
                    &source.identity,
                    &verification.trust,
                    before,
                ))?;
                stage.execute_batch("COMMIT")?;
                let outcome = node
                    .write(
                        Command::Sql {
                            version: *version,
                            statements: statements.take(),
                            transition: Box::new(transition),
                        },
                        true,
                    )
                    .map_err(|_| rusqlite::Error::InvalidQuery);
                let restored = source.restore_guard();
                outcome.and(restored)
            }
        }
    }
}

impl Execute for rusqlite::Transaction<'_> {
    fn execute<P: Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        Connection::execute(self, sql, params)
    }
}

#[cfg(test)]
mod observation_tests {
    use super::*;

    #[test]
    fn logical_metrics_cache_only_verified_content_and_preserve_failure_evidence() {
        let connection = Connection::open_in_memory().unwrap();
        crate::schema::initialize(&connection).unwrap();
        let identity =
            crate::integrity::Identity::test_cluster("state-observation-test", &[1]).remove(0);
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let head = crate::state::genesis(&connection, &identity).unwrap();
        connection.execute_batch("COMMIT").unwrap();
        let db = Database::new(connection, identity.clone());
        assert_eq!(db.observations.snapshot().latest_verification, "unknown");
        db.begin_read().unwrap();
        db.end_read();
        assert_eq!(db.observations.snapshot().last_verified_rows, Some(1));
        db.local
            .execute("INSERT INTO profiles VALUES('é',1,printf('%096d',0))", [])
            .unwrap();
        assert!(db.begin_read().is_err());
        let failed = db.observations.snapshot();
        assert_eq!(failed.latest_verification, "failed");
        assert_eq!(failed.last_verified_rows, Some(1));
        assert_eq!(failed.verification_failures_total, 1);
        db.local.execute_batch("BEGIN IMMEDIATE").unwrap();
        crate::state::advance(&db.local, &identity, &head).unwrap();
        db.local.execute_batch("COMMIT").unwrap();
        db.begin_read().unwrap();
        db.end_read();
        let current = db.observations.snapshot();
        assert_eq!(current.latest_verification, "succeeded");
        assert_eq!(current.last_verified_sequence, Some(1));
        assert_eq!(current.last_verified_rows, Some(2));
        // Two UTF-8 bytes plus framing, one integer, and 96 digest bytes plus framing.
        // The authorization singleton contributes three encoded integers.
        assert_eq!(current.last_verified_encoded_value_bytes, Some(152));
        assert_eq!(current.verification_failures_total, 1);
    }
}

#[cfg(all(test, feature = "test-faults"))]
mod fault_tests {
    use super::*;

    #[test]
    fn encrypted_audit_failure_rolls_back_mutation_without_exposing_event_to_sql() {
        let connection = Connection::open_in_memory().unwrap();
        crate::schema::initialize(&connection).unwrap();
        let identity = crate::integrity::Identity::test_cluster("audit-fault-test", &[1]).remove(0);
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        let head = crate::state::genesis(&connection, &identity).unwrap();
        crate::audit::pin_policy(
            &connection,
            &identity,
            crate::envelope::StorageCipher::default(),
            true,
        )
        .unwrap();
        crate::state::advance(&connection, &identity, &head).unwrap();
        connection.execute_batch("COMMIT").unwrap();
        let mut db = Database::new(connection, identity.clone());
        let recipient = identity.audit_recipient().clone();
        db.faults
            .set("audit", Some("seal"), Some("sealed"))
            .unwrap();
        let transaction = db.transaction().unwrap();
        transaction
            .execute(
                "INSERT INTO identity_denials VALUES('token','test-token',100)",
                [],
            )
            .unwrap();
        assert!(transaction
            .append_encrypted_audit(
                &recipient,
                crate::envelope::StorageCipher::default(),
                &serde_json::json!({"operation":"seal","state":"sealed"})
            )
            .is_err());
        assert!(transaction.commit().is_err());
        for table in ["audit", "identity_denials"] {
            let count: i64 = db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0);
        }
        db.faults = Faults::default();
        let transaction = db.transaction().unwrap();
        assert_eq!(
            transaction
                .append_encrypted_audit(
                    &recipient,
                    crate::envelope::StorageCipher::default(),
                    &serde_json::json!({"operation":"seal","state":"sealed"})
                )
                .unwrap(),
            1
        );
        transaction.commit().unwrap();
    }

    #[test]
    fn raw_audit_mutations_cannot_bypass_the_encrypted_writer() {
        let connection = Connection::open_in_memory().unwrap();
        crate::schema::initialize(&connection).unwrap();
        let identity = crate::integrity::Identity::test_cluster("raw-audit-test", &[1]).remove(0);
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        crate::state::genesis(&connection, &identity).unwrap();
        connection.execute_batch("COMMIT").unwrap();
        let mut db = Database::new(connection, identity);
        for sql in [
            "INSERT INTO audit(event) VALUES('{}')",
            "insert into AUDIT(event) values('{}')",
            "DELETE FROM audit",
            "UPDATE audit SET event='{}'",
            "INSERT INTO main.audit(event) VALUES('{}')",
            "DELETE FROM audit_policy",
            "DELETE FROM audit_delivery_cursor",
            "UPDATE audit_delivery_cursor SET cursor='{}'",
        ] {
            let tx = db.transaction().unwrap();
            tx.execute(
                "INSERT INTO identity_denials VALUES('token','test-token',100)",
                [],
            )
            .unwrap();
            assert!(tx.execute(sql, []).is_err());
            assert!(tx.commit().is_err());
            assert_eq!(
                db.query_row("SELECT count(*) FROM identity_denials", [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
    }
}
