//! Fixed-cardinality, process-local observations. Never stores request content.
use serde::Serialize;
use std::{
    sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
    time::Instant,
};

pub(crate) const LATENCY_BOUNDS_US: [u64; 7] =
    [1_000, 5_000, 10_000, 50_000, 100_000, 500_000, 1_000_000];

/// Private diagnostics with fixed labels and no request or cryptographic data.
pub(crate) struct SlowStage(&'static str, Instant);
impl SlowStage {
    pub(crate) fn new(stage: &'static str) -> Self {
        Self(stage, Instant::now())
    }
}
impl Drop for SlowStage {
    fn drop(&mut self) {
        let elapsed = self.1.elapsed();
        if elapsed >= std::time::Duration::from_secs(1) {
            eprintln!(
                "{}",
                serde_json::json!({"measurement":"slow_stage","stage":self.0,
                    "elapsed_ms":elapsed.as_millis()})
            );
        }
    }
}

#[derive(Default)]
pub(crate) struct CustomerMetrics {
    started: AtomicU64,
    completed: AtomicU64,
    abandoned: AtomicU64,
    in_flight: AtomicU64,
    statuses: [AtomicU64; 5],
    duration_us: AtomicU64,
    buckets: [AtomicU64; 8],
}

fn add(counter: &AtomicU64, value: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
        Some(old.saturating_add(value))
    });
}

pub(crate) struct LogicalMetrics {
    started: Instant,
    observed: AtomicBool,
    latest: AtomicU8,
    sequence: AtomicU64,
    rows: AtomicU64,
    bytes: AtomicU64,
    elapsed_ms: AtomicU64,
    failures: AtomicU64,
}
impl Default for LogicalMetrics {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            observed: AtomicBool::new(false),
            latest: AtomicU8::new(0),
            sequence: AtomicU64::new(0),
            rows: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            elapsed_ms: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        }
    }
}
#[derive(Serialize)]
pub(crate) struct LogicalSnapshot {
    pub latest_verification: &'static str,
    pub last_verified_sequence: Option<u64>,
    pub last_verified_rows: Option<u64>,
    pub last_verified_encoded_value_bytes: Option<u64>,
    pub last_verified_age_milliseconds: Option<u64>,
    pub verification_failures_total: u64,
    pub counter_saturated: bool,
    pub row_limit: u64,
    pub encoded_value_byte_limit: u64,
}
impl LogicalMetrics {
    fn elapsed(&self) -> u64 {
        self.started.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
    pub(crate) fn verified(&self, sequence: u64, observation: &crate::state::ContentObservation) {
        self.sequence.store(sequence, Ordering::Relaxed);
        self.rows.store(observation.rows, Ordering::Relaxed);
        self.bytes
            .store(observation.encoded_value_bytes, Ordering::Relaxed);
        self.elapsed_ms.store(self.elapsed(), Ordering::Relaxed);
        self.observed.store(true, Ordering::Release);
        self.latest.store(1, Ordering::Release);
    }
    pub(crate) fn failed(&self) {
        add(&self.failures, 1);
        self.latest.store(2, Ordering::Release);
    }
    pub(crate) fn snapshot(&self) -> LogicalSnapshot {
        let observed = self.observed.load(Ordering::Acquire);
        let failures = self.failures.load(Ordering::Relaxed);
        LogicalSnapshot {
            latest_verification: match self.latest.load(Ordering::Acquire) {
                1 => "succeeded",
                2 => "failed",
                _ => "unknown",
            },
            last_verified_sequence: observed.then(|| self.sequence.load(Ordering::Relaxed)),
            last_verified_rows: observed.then(|| self.rows.load(Ordering::Relaxed)),
            last_verified_encoded_value_bytes: observed.then(|| self.bytes.load(Ordering::Relaxed)),
            last_verified_age_milliseconds: observed.then(|| {
                self.elapsed()
                    .saturating_sub(self.elapsed_ms.load(Ordering::Relaxed))
            }),
            verification_failures_total: failures,
            counter_saturated: failures == u64::MAX,
            row_limit: crate::state::MAX_ROWS,
            encoded_value_byte_limit: crate::state::MAX_CONTENT_BYTES,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct CustomerSnapshot {
    pub requests_started_total: u64,
    pub responses_completed_total: u64,
    pub handlers_abandoned_total: u64,
    pub in_flight: u64,
    pub responses_by_status_class: [u64; 5],
    pub completed_duration_microseconds_total: u64,
    pub completed_duration_cumulative_buckets: [u64; 8],
    pub duration_upper_bounds_microseconds: [u64; 7],
    pub counter_saturated: bool,
}

impl CustomerMetrics {
    pub(crate) fn start(&self) -> Observation<'_> {
        add(&self.started, 1);
        add(&self.in_flight, 1);
        Observation {
            metrics: self,
            started: Instant::now(),
            completed: false,
        }
    }
    pub(crate) fn snapshot(&self) -> CustomerSnapshot {
        let mut snapshot = CustomerSnapshot {
            requests_started_total: self.started.load(Ordering::Relaxed),
            responses_completed_total: self.completed.load(Ordering::Relaxed),
            handlers_abandoned_total: self.abandoned.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Relaxed),
            responses_by_status_class: std::array::from_fn(|i| {
                self.statuses[i].load(Ordering::Relaxed)
            }),
            completed_duration_microseconds_total: self.duration_us.load(Ordering::Relaxed),
            completed_duration_cumulative_buckets: std::array::from_fn(|i| {
                self.buckets[i].load(Ordering::Relaxed)
            }),
            duration_upper_bounds_microseconds: LATENCY_BOUNDS_US,
            counter_saturated: false,
        };
        snapshot.counter_saturated = [
            snapshot.requests_started_total,
            snapshot.responses_completed_total,
            snapshot.handlers_abandoned_total,
            snapshot.in_flight,
            snapshot.completed_duration_microseconds_total,
        ]
        .into_iter()
        .chain(snapshot.responses_by_status_class)
        .chain(snapshot.completed_duration_cumulative_buckets)
        .any(|v| v == u64::MAX);
        snapshot
    }
}

pub(crate) struct Observation<'a> {
    metrics: &'a CustomerMetrics,
    started: Instant,
    completed: bool,
}
impl Observation<'_> {
    pub(crate) fn finish(mut self, status: u16) {
        let elapsed = self.started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        add(&self.metrics.completed, 1);
        if (100..600).contains(&status) {
            add(&self.metrics.statuses[usize::from(status / 100 - 1)], 1);
        }
        add(&self.metrics.duration_us, elapsed);
        for (i, bound) in LATENCY_BOUNDS_US.iter().enumerate() {
            if elapsed <= *bound {
                add(&self.metrics.buckets[i], 1);
            }
        }
        add(&self.metrics.buckets[7], 1);
        self.completed = true;
    }
}
impl Drop for Observation<'_> {
    fn drop(&mut self) {
        if !self.completed {
            add(&self.metrics.abandoned, 1);
        }
        let _ = self
            .metrics
            .in_flight
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                Some(old.saturating_sub(1))
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn logical_unknown_failed_and_saturated_observations_never_invent_a_sample() {
        let metrics = LogicalMetrics::default();
        assert!(metrics.snapshot().last_verified_sequence.is_none());
        metrics.failed();
        assert_eq!(metrics.snapshot().latest_verification, "failed");
        assert!(metrics.snapshot().last_verified_rows.is_none());
        metrics.failures.store(u64::MAX, Ordering::Relaxed);
        metrics.failed();
        assert!(metrics.snapshot().counter_saturated);
        assert_eq!(metrics.snapshot().verification_failures_total, u64::MAX);
    }
    #[test]
    fn completed_abandoned_and_saturated_samples_remain_bounded() {
        let metrics = CustomerMetrics::default();
        let abandoned = metrics.start();
        metrics.start().finish(403);
        let active = metrics.snapshot();
        assert_eq!(active.in_flight, 1);
        assert_eq!(active.responses_by_status_class, [0, 0, 0, 1, 0]);
        assert_eq!(active.completed_duration_cumulative_buckets[7], 1);
        assert!(active
            .completed_duration_cumulative_buckets
            .windows(2)
            .all(|p| p[0] <= p[1]));
        drop(abandoned);
        assert_eq!(metrics.snapshot().handlers_abandoned_total, 1);
        assert_eq!(metrics.snapshot().in_flight, 0);
        metrics.completed.store(u64::MAX, Ordering::Relaxed);
        metrics.start().finish(503);
        assert!(metrics.snapshot().counter_saturated);
        assert_eq!(metrics.snapshot().responses_completed_total, u64::MAX);
    }
}
