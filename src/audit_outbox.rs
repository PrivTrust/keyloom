//! Queue admission and deterministic acknowledged-record retention.
use crate::audit_delivery::Cursor;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_pending_events: u64,
    pub max_pending_bytes: u64,
    pub retain_acknowledged_events: u64,
    pub retain_acknowledged_bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_pending_events: 4096,
            max_pending_bytes: 8 * 1024 * 1024,
            retain_acknowledged_events: 64,
            retain_acknowledged_bytes: 512 * 1024,
        }
    }
}
impl Limits {
    pub fn validate(self) -> Result<()> {
        if !(1..=100_000).contains(&self.max_pending_events)
            || !(1..=8 * 1024 * 1024).contains(&self.max_pending_bytes)
            || self.retain_acknowledged_events > 10_000
            || self.retain_acknowledged_bytes > 4 * 1024 * 1024
        {
            return Err("invalid audit outbox limits");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statistics {
    pub limits: Limits,
    pub delivery_provisioned: bool,
    /// Conservative capacity for one maximum-sized envelope, not a promise that
    /// a multi-event customer operation will fit or that disk writes will succeed.
    pub admission_headroom: bool,
    pub pending_events: u64,
    pub pending_bytes: u64,
    pub retained_events: u64,
    pub retained_bytes: u64,
    pub allocated_sequence: u64,
    pub acknowledged_sequence: u64,
    pub receiver_counter: u64,
    pub pruned_through: u64,
    pub oldest_pending_timestamp: Option<u64>,
    pub oldest_pending_age_seconds: Option<u64>,
}

pub(crate) fn cursor(db: &Connection) -> Result<Option<Cursor>> {
    let value: Option<String> = db
        .query_row(
            "SELECT cursor FROM audit_delivery_cursor WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| "audit cursor unavailable")?;
    value
        .map(|value| {
            let cursor: Cursor =
                serde_json::from_str(&value).map_err(|_| "invalid audit cursor")?;
            cursor.validate()?;
            Ok(cursor)
        })
        .transpose()
}
pub(crate) fn policy(
    db: &Connection,
    configured: Option<Limits>,
) -> Result<(Limits, Option<Cursor>)> {
    let cursor = cursor(db)?;
    let limits = match &cursor {
        Some(cursor) => {
            if configured.is_some_and(|limits| limits != cursor.limits()) {
                return Err("audit outbox policy mismatch");
            }
            cursor.limits()
        }
        None => configured.unwrap_or_default(),
    };
    limits.validate()?;
    Ok((limits, cursor))
}
pub(crate) fn counts(
    db: &Connection,
    limits: Limits,
    cursor: Option<&Cursor>,
) -> Result<Statistics> {
    let acknowledged = cursor.map_or(0, |c| c.acknowledged_sequence());
    let pruned = cursor.map_or(0, |c| c.pruned_through());
    let (pending,pending_bytes,retained,retained_bytes,min,max):(i64,i64,i64,i64,Option<i64>,Option<i64>)=db.query_row(
        "SELECT COALESCE(sum(sequence>?1),0),COALESCE(sum(CASE WHEN sequence>?1 THEN length(CAST(event AS BLOB)) ELSE 0 END),0),COALESCE(sum(sequence<=?1),0),COALESCE(sum(CASE WHEN sequence<=?1 THEN length(CAST(event AS BLOB)) ELSE 0 END),0),min(sequence),max(sequence) FROM audit",
        [acknowledged as i64],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))
    ).map_err(|_|"audit outbox unavailable")?;
    let allocated: i64 = db
        .query_row(
            "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='audit'),0)",
            [],
            |r| r.get(0),
        )
        .map_err(|_| "audit allocator unavailable")?;
    if [pending, pending_bytes, retained, retained_bytes, allocated]
        .iter()
        .any(|n| *n < 0)
    {
        return Err("invalid audit outbox counters");
    }
    if cursor.is_some() {
        let total = pending
            .checked_add(retained)
            .ok_or("audit outbox count overflow")? as u64;
        let allocated = allocated as u64;
        if allocated < acknowledged
            || allocated.checked_sub(pruned) != Some(total)
            || if total == 0 {
                min.is_some() || max.is_some()
            } else {
                min != Some((pruned + 1) as i64) || max != Some(allocated as i64)
            }
        {
            return Err("audit outbox has a sequence gap");
        }
    }
    Ok(Statistics {
        limits,
        delivery_provisioned: cursor.is_some(),
        admission_headroom: (pending as u64) < limits.max_pending_events
            && (pending_bytes as u64)
                .checked_add(crate::audit::MAX_ENVELOPE_BYTES as u64)
                .is_some_and(|n| n <= limits.max_pending_bytes),
        pending_events: pending as u64,
        pending_bytes: pending_bytes as u64,
        retained_events: retained as u64,
        retained_bytes: retained_bytes as u64,
        allocated_sequence: allocated as u64,
        acknowledged_sequence: acknowledged,
        receiver_counter: cursor.map_or(0, |c| c.receiver_counter()),
        pruned_through: pruned,
        oldest_pending_timestamp: None,
        oldest_pending_age_seconds: None,
    })
}
/// Compute a contiguous oldest prefix to remove. Keep the newest acknowledged
/// suffix only while both configured retention limits fit; never skip a large
/// recent row to retain older ones, or include an unacknowledged row.
pub(crate) fn retention_cut(db: &Connection, cursor: &Cursor) -> Result<u64> {
    let limits = cursor.limits();
    let mut query=db.prepare("SELECT sequence,length(CAST(event AS BLOB)) FROM audit WHERE sequence<=?1 AND sequence>?2 ORDER BY sequence DESC LIMIT ?3").map_err(|_|"audit retention unavailable")?;
    let mut rows = query
        .query(rusqlite::params![
            cursor.acknowledged_sequence() as i64,
            cursor.pruned_through() as i64,
            (limits.retain_acknowledged_events + 1) as i64
        ])
        .map_err(|_| "audit retention unavailable")?;
    let mut cut = cursor.acknowledged_sequence();
    let mut kept = 0;
    let mut bytes = 0u64;
    while let Some(row) = rows.next().map_err(|_| "audit retention unavailable")? {
        let sequence: i64 = row.get(0).map_err(|_| "audit retention unavailable")?;
        let size: i64 = row.get(1).map_err(|_| "audit retention unavailable")?;
        if sequence <= 0 || size < 0 {
            return Err("invalid retained audit record");
        }
        let next = bytes
            .checked_add(size as u64)
            .ok_or("audit retention overflow")?;
        if kept >= limits.retain_acknowledged_events || next > limits.retain_acknowledged_bytes {
            break;
        }
        kept += 1;
        bytes = next;
        cut = (sequence as u64) - 1;
    }
    Ok(cut.max(cursor.pruned_through()))
}
