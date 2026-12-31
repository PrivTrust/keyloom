//! Bounded public receipts committed alongside the protected key hierarchy.
use super::*;

const RETAIN: i64 = 32;

pub(in crate::store) fn persist_receipt(
    tx: &crate::cluster::database::Transaction<'_>,
    receipt: &Receipt,
) -> StoreResult<()> {
    receipt.validate()?;
    let encoded = serde_json::to_string(receipt).map_err(|_| "maintenance receipt unavailable")?;
    if encoded.len() > 8192 {
        return Err("maintenance receipt exceeds limit");
    }
    tx.execute(
        "INSERT INTO key_maintenance_receipts(session_id,intent_sha384,generation,receipt) VALUES(?1,?2,?3,?4)",
        params![receipt.session_id,receipt.intent_sha384,i64::try_from(receipt.generation).map_err(|_| "invalid receipt generation")?,encoded],
    ).map_err(|_| "maintenance receipt persistence failed")?;
    tx.execute(
        "DELETE FROM key_maintenance_receipts WHERE session_id NOT IN (SELECT session_id FROM key_maintenance_receipts ORDER BY generation DESC LIMIT ?1)",
        [RETAIN],
    ).map_err(|_| "maintenance receipt retention failed")?;
    Ok(())
}

/// The caller must hold a verified application read view. Absence is unknown:
/// retention, rollback, and an unobserved commit cannot be distinguished here.
pub(in crate::store) fn receipt_in_view(
    db: &Connection,
    session: &str,
    digest: &str,
) -> StoreResult<Option<Receipt>> {
    let row: Option<(String, u64, i64)> = db.query_row(
        "SELECT receipt,generation,format FROM key_maintenance_receipts WHERE session_id=?1 AND intent_sha384=?2",
        params![session,digest],
        |r| Ok((r.get(0)?,u64::try_from(r.get::<_,i64>(1)?).map_err(|_|rusqlite::Error::InvalidQuery)?,r.get(2)?)),
    ).optional().map_err(|_| "maintenance receipt lookup failed")?;
    row.map(|(encoded, generation, format)| {
        if format != 1 || encoded.len() > 8192 {
            return Err("invalid maintenance receipt format");
        }
        let receipt: Receipt =
            serde_json::from_str(&encoded).map_err(|_| "invalid maintenance receipt")?;
        receipt.validate()?;
        if receipt.session_id != session
            || receipt.intent_sha384 != digest
            || receipt.generation != generation
        {
            return Err("maintenance receipt binding mismatch");
        }
        let policy = Policy::read(db)?.ok_or("maintenance receipt hierarchy missing")?;
        if !policy.matches_database_context(&receipt.intent)
            || receipt.generation > policy.generation
            || receipt.storage_key_version > policy.active_id()
            || (receipt.generation == policy.generation
                && !policy.receipt.as_deref().is_some_and(|encoded| {
                    serde_json::from_str::<Receipt>(encoded)
                        .is_ok_and(|latest| latest.intent_sha384 == receipt.intent_sha384)
                }))
        {
            return Err("maintenance receipt/hierarchy mismatch");
        }
        Ok(receipt)
    })
    .transpose()
}

/// Current participants may observe historical commitment only in a verified,
/// pinned application held under its owner fence. Absence remains unknown.
pub(in crate::store) fn committed_with_authority(
    db: &Connection,
    authority: &crate::cluster::peer_authority::Capture,
    intent: &Intent,
) -> StoreResult<Option<Receipt>> {
    authority.require_control_intent(intent)?;
    authority.require_application(db)?;
    receipt_in_view(db, &intent.session_id, &intent.digest()?)
}

impl Store {
    pub(crate) fn maintenance_receipt(&self, intent: &Intent) -> StoreResult<Option<Receipt>> {
        let digest = intent.digest()?;
        if intent.scope != self.integrity.scope() || intent.cipher != self.cipher {
            return Err("maintenance receipt context mismatch");
        }
        let known = {
            let db = self.lock_db()?;
            receipt_in_view(&db, &intent.session_id, &digest)?
        };
        if known.is_some() {
            return Ok(known);
        }
        if let Some(node) = self.cluster() {
            node.barrier(false)?;
        }
        let db = self.lock_db()?;
        receipt_in_view(&db, &intent.session_id, &digest)
    }
}
