//! Protected administrative generation, independent of ordinary application
//! writes and of the current (possibly already cleared) denial set.
use crate::cluster::database::Transaction;
use rusqlite::Connection;
type Result<T> = std::result::Result<T, &'static str>;

pub(crate) fn initialize(db: &Connection) -> Result<()> {
    db.execute("INSERT INTO authorization_state VALUES(1,1,0)", [])
        .map_err(|_| "authorization generation initialization failed")?;
    Ok(())
}
pub(crate) fn generation(db: &Connection) -> Result<u64> {
    let (format, generation, count): (i64,i64,i64)=db.query_row(
        "SELECT format,generation,(SELECT count(*) FROM authorization_state) FROM authorization_state WHERE singleton=1",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))
        .map_err(|_|"authorization generation unavailable")?;
    if format != 1 || generation < 0 || count != 1 {
        return Err("invalid authorization generation");
    }
    Ok(generation as u64)
}
pub(crate) fn advance(tx: &Transaction<'_>) -> Result<u64> {
    let before = generation(tx)?;
    let next = before
        .checked_add(1)
        .filter(|n| *n <= i64::MAX as u64)
        .ok_or("authorization generation exhausted")?;
    let changed = tx
        .execute(
            "UPDATE authorization_state SET generation=?1 WHERE singleton=1 AND generation=?2",
            rusqlite::params![next as i64, before as i64],
        )
        .map_err(|_| "authorization generation update failed")?;
    if changed != 1 {
        return Err("authorization generation changed");
    }
    Ok(next)
}

/// Retained by the transaction owner before any speculative statement executes.
pub(crate) struct Boundary {
    generation: u64,
    semantic: String,
    audit_sequence: i64,
}
impl Boundary {
    pub(crate) fn capture(db: &Connection) -> Result<Self> {
        let mut data = Vec::new();
        for (query,maximum) in [
            ("SELECT kind,subject,until,length(CAST(kind AS BLOB))+length(CAST(subject AS BLOB)) FROM identity_denials ORDER BY kind,subject LIMIT 10001",10000),
            ("SELECT session_id,receipt,completed_at,length(CAST(session_id AS BLOB))+length(CAST(receipt AS BLOB)) FROM authorization_recovery_receipts ORDER BY session_id LIMIT 33",32),
        ] {
            let mut statement=db.prepare(query).map_err(|_|"authorization state unavailable")?;
            let rows=statement.query_map([],|r| {
                if !(0..=crate::state::MAX_CONTENT_BYTES as i64).contains(&r.get::<_,i64>(3)?) {return Err(rusqlite::Error::InvalidQuery);}
                Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?))
            })
                .map_err(|_|"authorization state unavailable")?;
            let mut values=Vec::new();
            for row in rows {values.push(row.map_err(|_|"authorization state unavailable")?);}
            if values.len()>maximum {return Err("authorization state exceeds bound");}
            data.push(crate::identity::fingerprint(&serde_json::to_vec(&values).map_err(|_|"authorization state encoding failed")?));
        }
        let policy = if crate::schema::verify_signed(db)? {
            db.query_row(
                "SELECT identity_policy FROM cluster_state WHERE singleton=1",
                [],
                |r| r.get::<_, String>(0),
            )
            .map_err(|_| "authorization policy unavailable")?
        } else {
            String::new()
        };
        let semantic = crate::identity::fingerprint(
            &serde_json::to_vec(&(data, policy))
                .map_err(|_| "authorization state encoding failed")?,
        );
        let audit_sequence = db
            .query_row("SELECT COALESCE(max(sequence),0) FROM audit", [], |r| {
                r.get(0)
            })
            .map_err(|_| "authorization audit unavailable")?;
        Ok(Self {
            generation: generation(db)?,
            semantic,
            audit_sequence,
        })
    }
    pub(crate) fn validate(&self, db: &Connection) -> Result<()> {
        let next = Self::capture(db)?;
        if next.generation == self.generation {
            if next.semantic != self.semantic {
                return Err("authorization mutation requires a new generation");
            }
        } else if self.generation.checked_add(1) != Some(next.generation)
            || next.audit_sequence <= self.audit_sequence
        {
            return Err("authorization generation requires one atomic audited advance");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::database::Database;
    fn fixture() -> (Database, std::sync::Arc<crate::integrity::Identity>) {
        let identity =
            crate::integrity::Identity::test_cluster("authorization-generation-test", &[1])
                .remove(0);
        let db = Connection::open_in_memory().unwrap();
        crate::schema::initialize(&db).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let head = crate::state::genesis(&db, &identity).unwrap();
        crate::audit::pin_policy(&db, &identity, Default::default(), true).unwrap();
        crate::state::advance(&db, &identity, &head).unwrap();
        db.execute_batch("COMMIT").unwrap();
        (Database::new(db, identity.clone()), identity)
    }
    fn audit(tx: &Transaction<'_>, identity: &crate::integrity::Identity) {
        tx.append_encrypted_audit(
            identity.audit_recipient(),
            Default::default(),
            &serde_json::json!({"operation":"identity_policy","state":"revoked"}),
        )
        .unwrap();
    }
    #[test]
    fn authorization_generation_advances_atomically_and_preserves_round_trip_history() {
        let (mut db, identity) = fixture();
        for remove in [false, true] {
            let tx = db.transaction().unwrap();
            if remove {
                tx.execute("DELETE FROM identity_denials", []).unwrap();
            } else {
                tx.execute(
                    "INSERT INTO identity_denials VALUES('identity','operator',0)",
                    [],
                )
                .unwrap();
            }
            let next = advance(&tx).unwrap();
            audit(&tx, &identity);
            tx.commit().unwrap();
            assert_eq!(generation(&db).unwrap(), next);
        }
        assert_eq!(generation(&db).unwrap(), 2);
        assert_eq!(
            db.query_row("SELECT count(*) FROM identity_denials", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        // An ordinary audit/write has no administrative-generation side effect.
        let tx = db.transaction().unwrap();
        audit(&tx, &identity);
        tx.commit().unwrap();
        assert_eq!(generation(&db).unwrap(), 2);
    }
    #[test]
    fn authorization_generation_owner_refuses_unversioned_unaudited_and_missing_state() {
        let (mut db, identity) = fixture();
        for statement in [
            "INSERT INTO identity_denials VALUES('identity','operator',0)",
            "DELETE FROM authorization_state",
            "UPDATE authorization_state SET generation=2",
        ] {
            let tx = db.transaction().unwrap();
            tx.execute(statement, []).unwrap();
            audit(&tx, &identity);
            assert!(tx.commit().is_err());
            assert_eq!(generation(&db).unwrap(), 0);
        }
        let tx = db.transaction().unwrap();
        advance(&tx).unwrap();
        assert!(tx.commit().is_err());
        assert_eq!(generation(&db).unwrap(), 0);
    }
    #[test]
    fn authorization_generation_exhaustion_and_signed_row_deletion_fail_closed() {
        let (mut db, identity) = fixture();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = crate::state::verify(&db, identity.verifier()).unwrap();
        db.execute_batch("UPDATE authorization_state SET generation=9223372036854775807")
            .unwrap();
        crate::state::advance(&db, &identity, &before).unwrap();
        db.execute_batch("COMMIT").unwrap();
        {
            let tx = db.transaction().unwrap();
            assert!(advance(&tx).is_err());
        }
        assert_eq!(generation(&db).unwrap(), i64::MAX as u64);
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = crate::state::verify(&db, identity.verifier()).unwrap();
        db.execute_batch("DELETE FROM authorization_state").unwrap();
        assert!(crate::state::advance(&db, &identity, &before).is_err());
        db.execute_batch("ROLLBACK").unwrap();
        assert_eq!(generation(&db).unwrap(), i64::MAX as u64);
    }
    #[cfg(feature = "test-faults")]
    #[test]
    fn authorization_generation_audit_failure_rolls_back_denial_and_counter() {
        let (mut db, identity) = fixture();
        db.faults.set("audit", None, None).unwrap();
        let tx = db.transaction().unwrap();
        advance(&tx).unwrap();
        tx.execute(
            "INSERT INTO identity_denials VALUES('identity','operator',0)",
            [],
        )
        .unwrap();
        assert!(tx
            .append_encrypted_audit(
                identity.audit_recipient(),
                Default::default(),
                &serde_json::json!({"operation":"identity_policy"})
            )
            .is_err());
        assert!(tx.commit().is_err());
        assert_eq!(generation(&db).unwrap(), 0);
        assert_eq!(
            db.query_row("SELECT count(*) FROM identity_denials", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}
