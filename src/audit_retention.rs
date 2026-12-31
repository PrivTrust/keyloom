//! Explicit receiver pruning policy and bounded, signed continuity state.
use crate::{audit::Stream, audit_delivery::Reference, audit_receiver::Limits, integrity::Trust};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
type Result<T> = std::result::Result<T, &'static str>;
pub(crate) const MAX_STREAMS: usize = 129;
pub(crate) fn name(stream: Stream) -> &'static str {
    match stream {
        Stream::Standalone => "standalone",
        Stream::Replicated => "replicated",
        Stream::Local => "local",
    }
}
fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamPolicy {
    pub stream: Stream,
    pub node: u64,
    pub first_sequence: u64,
}
impl StreamPolicy {
    pub(crate) fn key(&self) -> (&'static str, u64) {
        (name(self.stream), self.node)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    pub version: u32,
    pub max_prune_records: usize,
    pub streams: Vec<StreamPolicy>,
}
impl Retention {
    pub(crate) fn validate(&self, source: &Trust, limits: Limits) -> Result<()> {
        if self.version != 1
            || !(1..=256).contains(&self.max_prune_records)
            || self.streams.is_empty()
            || self.streams.len() > MAX_STREAMS
            || limits.records < self.streams.len() as u64 + 1
            || limits.envelope_bytes
                < (self.streams.len() as u64 + 1) * crate::audit::MAX_ENVELOPE_BYTES as u64
        {
            return Err("invalid audit retention policy or protected-tail reserve");
        }
        let nodes = source.node_ids();
        let mut previous = None;
        for stream in &self.streams {
            let key = stream.key();
            if previous.is_some_and(|old| old >= key)
                || stream.first_sequence == 0
                || stream.first_sequence > i64::MAX as u64
                || if stream.stream == Stream::Replicated {
                    stream.node != 0
                } else {
                    !nodes.contains(&stream.node)
                }
            {
                return Err("invalid or noncanonical audit retention stream policy");
            }
            previous = Some(key);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Progress {
    pub stream: Stream,
    pub node: u64,
    pub accepted_sequence: u64,
    pub pruned_through: u64,
    pub latest_index: u64,
    pub latest_event_id: String,
    pub latest_sha384: String,
}
impl Progress {
    fn key(&self) -> (&'static str, u64) {
        (name(self.stream), self.node)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cut {
    pub stream: Stream,
    pub node: u64,
    pub from: u64,
    pub through: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pruning {
    pub counter: u64,
    pub previous_head_sha384: String,
    pub removed_records: u64,
    pub removed_envelope_bytes: u64,
    pub cuts: Vec<Cut>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    pub allocated: u64,
    pub allocated_envelope_bytes: u64,
    pub pruned_records: u64,
    pub pruned_envelope_bytes: u64,
    pub streams: Vec<Progress>,
    pub last_prune: Option<Pruning>,
}
impl State {
    pub fn initial(policy: Option<&Retention>) -> Self {
        Self {
            allocated: 0,
            allocated_envelope_bytes: 0,
            pruned_records: 0,
            pruned_envelope_bytes: 0,
            streams: policy
                .map(|p| {
                    p.streams
                        .iter()
                        .map(|s| Progress {
                            stream: s.stream,
                            node: s.node,
                            accepted_sequence: s.first_sequence - 1,
                            pruned_through: s.first_sequence - 1,
                            latest_index: 0,
                            latest_event_id: String::new(),
                            latest_sha384: String::new(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
            last_prune: None,
        }
    }
    pub fn shape(
        &self,
        policy: Option<&Retention>,
        counter: u64,
        records: u64,
        bytes: u64,
    ) -> Result<()> {
        if self.allocated > counter
            || counter > i64::MAX as u64
            || self.allocated.checked_sub(self.pruned_records) != Some(records)
            || self.allocated_envelope_bytes > i64::MAX as u64
            || self
                .allocated_envelope_bytes
                .checked_sub(self.pruned_envelope_bytes)
                != Some(bytes)
        {
            return Err("audit retention allocator or occupancy mismatch");
        }
        let Some(policy) = policy else {
            return if self.streams.is_empty()
                && self.last_prune.is_none()
                && self.pruned_records == 0
                && self.pruned_envelope_bytes == 0
            {
                Ok(())
            } else {
                Err("unexpected audit pruning state")
            };
        };
        if self.streams.len() != policy.streams.len() {
            return Err("audit stream checkpoint set mismatch");
        }
        let mut allocated = 0u64;
        let mut pruned = 0u64;
        let mut latest = BTreeSet::new();
        for (state, policy) in self.streams.iter().zip(&policy.streams) {
            let first = policy.first_sequence - 1;
            if state.key() != policy.key()
                || state.accepted_sequence < first
                || state.accepted_sequence > i64::MAX as u64
                || state.pruned_through < first
                || state.pruned_through > state.accepted_sequence
            {
                return Err("invalid audit stream checkpoint");
            }
            if state.accepted_sequence == first {
                if state.latest_index != 0
                    || !state.latest_event_id.is_empty()
                    || !state.latest_sha384.is_empty()
                    || state.pruned_through != first
                {
                    return Err("nonempty initial audit stream checkpoint");
                }
            } else if state.latest_index == 0
                || state.latest_index > self.allocated
                || !latest.insert(state.latest_index)
                || state.pruned_through == state.accepted_sequence
                || !hex(&state.latest_event_id, 32)
                || !hex(&state.latest_sha384, 96)
            {
                return Err("invalid protected audit stream tail");
            }
            allocated = allocated
                .checked_add(state.accepted_sequence - first)
                .ok_or("audit stream total exhausted")?;
            pruned = pruned
                .checked_add(state.pruned_through - first)
                .ok_or("audit stream total exhausted")?;
        }
        if allocated != self.allocated || pruned != self.pruned_records {
            return Err("audit stream totals mismatch");
        }
        match &self.last_prune {
            None if self.pruned_records == 0 && self.pruned_envelope_bytes == 0 => {}
            Some(cut)
                if cut.counter > 0
                    && cut.counter <= counter
                    && hex(&cut.previous_head_sha384, 96)
                    && cut.removed_records > 0
                    && cut.removed_records <= self.pruned_records
                    && cut.removed_records <= policy.max_prune_records as u64
                    && cut.removed_envelope_bytes > 0
                    && cut.removed_envelope_bytes <= self.pruned_envelope_bytes
                    && !cut.cuts.is_empty()
                    && cut.cuts.len() <= MAX_STREAMS =>
            {
                let mut removed = 0u64;
                let mut previous = None;
                for item in &cut.cuts {
                    let key = (name(item.stream), item.node);
                    let index = policy
                        .streams
                        .binary_search_by_key(&key, |s| s.key())
                        .map_err(|_| "unknown audit pruning stream")?;
                    if previous.is_some_and(|old| old >= key)
                        || item.from < policy.streams[index].first_sequence
                        || item.from > item.through
                        || item.through > self.streams[index].pruned_through
                    {
                        return Err("invalid audit pruning interval");
                    }
                    removed = removed
                        .checked_add(item.through - item.from + 1)
                        .ok_or("audit pruning total exhausted")?;
                    previous = Some(key);
                }
                if removed != cut.removed_records {
                    return Err("audit pruning count mismatch");
                }
            }
            _ => return Err("invalid audit pruning summary"),
        }
        Ok(())
    }
    pub fn accept(
        &mut self,
        policy: Option<&Retention>,
        reference: &Reference,
        bytes: u64,
    ) -> Result<u64> {
        let index = self
            .allocated
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or("audit archive record index exhausted")?;
        let total_bytes = self
            .allocated_envelope_bytes
            .checked_add(bytes)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or("audit archive lifetime byte count exhausted")?;
        if let Some(policy) = policy {
            let key = (name(reference.stream), reference.stream_node);
            let position = policy
                .streams
                .binary_search_by_key(&key, |s| s.key())
                .map_err(|_| "audit stream not admitted by retention policy")?;
            let progress = &mut self.streams[position];
            if reference.sequence < policy.streams[position].first_sequence {
                return Err("audit sequence precedes configured first sequence; explicit reconciliation required");
            }
            if reference.sequence <= progress.pruned_through {
                return Err("audit history pruned; explicit reconciliation required");
            }
            if progress.accepted_sequence.checked_add(1) != Some(reference.sequence) {
                return Err("audit stream sequence gap; explicit reconciliation required");
            }
            progress.accepted_sequence = reference.sequence;
            progress.latest_index = index;
            progress.latest_event_id = reference.event_id.clone();
            progress.latest_sha384 = reference.envelope_sha384.clone();
        }
        self.allocated = index;
        self.allocated_envelope_bytes = total_bytes;
        Ok(index)
    }
}
/// Only a bounded set of per-stream counters is held while scanning an archive.
pub(crate) struct Verifier<'a> {
    state: &'a State,
    next: BTreeMap<(&'static str, u64), u64>,
}
impl<'a> Verifier<'a> {
    pub fn new(state: &'a State) -> Self {
        Self {
            state,
            next: state
                .streams
                .iter()
                .map(|s| (s.key(), s.pruned_through + 1))
                .collect(),
        }
    }
    pub fn observe(
        &mut self,
        index: u64,
        stream: &str,
        node: u64,
        sequence: u64,
        event_id: &str,
        digest: &str,
    ) -> Result<()> {
        if self.state.streams.is_empty() {
            return Ok(());
        }
        let progress = self
            .state
            .streams
            .iter()
            .find(|s| s.key() == (stream, node))
            .ok_or("unadmitted retained audit stream")?;
        let next = self
            .next
            .get_mut(&progress.key())
            .ok_or("missing audit stream verifier")?;
        if sequence != *next || sequence > progress.accepted_sequence {
            return Err("retained audit stream omission or reordering");
        }
        if sequence == progress.accepted_sequence
            && (index != progress.latest_index
                || event_id != progress.latest_event_id
                || digest != progress.latest_sha384)
        {
            return Err("protected audit stream tail mismatch");
        }
        *next = sequence + 1;
        Ok(())
    }
    pub fn finish(self) -> Result<()> {
        for progress in &self.state.streams {
            if self.next.get(&progress.key()) != Some(&(progress.accepted_sequence + 1)) {
                return Err("retained audit stream tail missing");
            }
        }
        Ok(())
    }
}
fn unsigned(row: &rusqlite::Row<'_>, column: usize) -> Result<u64> {
    let value: i64 = row
        .get(column)
        .map_err(|_| "invalid audit pruning integer")?;
    u64::try_from(value).map_err(|_| "negative audit pruning integer")
}
pub(crate) struct Target {
    pub records: u64,
    pub bytes: u64,
    pub partial: bool,
}
/// Plan at most the configured number of deletions, then apply the exact prefix
/// cuts in the caller's transaction. The signed head is committed by the caller.
pub(crate) fn prune(
    db: &Connection,
    state: &mut State,
    policy: &Retention,
    current: (u64, u64),
    target: Target,
    counter: u64,
    previous_head: &str,
) -> Result<bool> {
    if current.0 <= target.records && current.1 <= target.bytes {
        return Ok(false);
    }
    let mut query=db.prepare("SELECT record_index,stream,stream_node,sequence,length(envelope) FROM received ORDER BY record_index").map_err(|_|"audit retention plan unavailable")?;
    let mut rows = query
        .query([])
        .map_err(|_| "audit retention plan unavailable")?;
    let mut remaining = current;
    let mut selected = Vec::new();
    let mut cuts = BTreeMap::<(&'static str, u64), Cut>::new();
    let mut removed_bytes = 0u64;
    while selected.len() < policy.max_prune_records
        && (remaining.0 > target.records || remaining.1 > target.bytes)
    {
        let Some(row) = rows
            .next()
            .map_err(|_| "audit retention plan unavailable")?
        else {
            break;
        };
        let index = unsigned(row, 0)?;
        let stream: String = row.get(1).map_err(|_| "invalid pruning stream")?;
        let encoded_node: String = row.get(2).map_err(|_| "invalid pruning node")?;
        let node: u64 = encoded_node.parse().map_err(|_| "invalid pruning node")?;
        let sequence = unsigned(row, 3)?;
        let bytes = unsigned(row, 4)?;
        let progress = state
            .streams
            .iter_mut()
            .find(|s| s.key() == (stream.as_str(), node))
            .ok_or("unadmitted pruning stream")?;
        if index == progress.latest_index {
            continue;
        }
        if progress.pruned_through.checked_add(1) != Some(sequence)
            || sequence >= progress.accepted_sequence
        {
            return Err("invalid audit retention prefix cut");
        }
        progress.pruned_through = sequence;
        cuts.entry(progress.key())
            .and_modify(|cut| cut.through = sequence)
            .or_insert(Cut {
                stream: progress.stream,
                node,
                from: sequence,
                through: sequence,
            });
        selected.push(index);
        remaining.0 = remaining
            .0
            .checked_sub(1)
            .ok_or("invalid pruning record count")?;
        remaining.1 = remaining
            .1
            .checked_sub(bytes)
            .ok_or("invalid pruning byte count")?;
        removed_bytes = removed_bytes
            .checked_add(bytes)
            .ok_or("audit pruning byte count exhausted")?;
    }
    drop(rows);
    drop(query);
    if !target.partial && (remaining.0 > target.records || remaining.1 > target.bytes) {
        return Err("audit pruning budget exhausted; bounded maintenance required");
    }
    if selected.is_empty() {
        return Ok(false);
    }
    for index in &selected {
        if db
            .execute(
                "DELETE FROM received WHERE record_index=?1",
                [*index as i64],
            )
            .map_err(|_| "audit retention deletion failed")?
            != 1
        {
            return Err("audit retention record disappeared");
        }
    }
    state.pruned_records = state
        .pruned_records
        .checked_add(selected.len() as u64)
        .ok_or("audit pruning count exhausted")?;
    state.pruned_envelope_bytes = state
        .pruned_envelope_bytes
        .checked_add(removed_bytes)
        .ok_or("audit pruning byte count exhausted")?;
    state.last_prune = Some(Pruning {
        counter,
        previous_head_sha384: previous_head.into(),
        removed_records: selected.len() as u64,
        removed_envelope_bytes: removed_bytes,
        cuts: cuts.into_values().collect(),
    });
    Ok(true)
}
