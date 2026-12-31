//! Fixed-cardinality, nonblocking denial counters. No request-controlled text is
//! collected. Taking a batch is not a durability or external delivery claim.
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use serde::{Deserialize, Serialize};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

const MAX_COUNT: u64 = i64::MAX as u64;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Plane {
    Customer,
    Operator,
    System,
    Peer,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Authentication,
    Authorization,
    RateLimit,
    Overload,
    Unavailable,
    InvalidRequest,
    Timeout,
    Conflict,
    NotFound,
    Internal,
    SealAuditFailure,
    ShutdownAuditFailure,
    FaultSeal,
    UncertainCommitSeal,
    StaleKeyringSeal,
    UnsealCancelled,
    PeerTls,
    PeerIdentity,
    PeerProtocol,
    PeerOverload,
    PeerTimeout,
    PeerTransport,
}
impl Plane {
    const ALL: [Self; 4] = [Self::Customer, Self::Operator, Self::System, Self::Peer];
}
impl Kind {
    fn valid_for(self, plane: Plane) -> bool {
        match self {
            Self::SealAuditFailure => plane == Plane::Operator,
            Self::ShutdownAuditFailure
            | Self::FaultSeal
            | Self::UncertainCommitSeal
            | Self::StaleKeyringSeal
            | Self::UnsealCancelled => plane == Plane::System,
            Self::PeerTls
            | Self::PeerIdentity
            | Self::PeerProtocol
            | Self::PeerOverload
            | Self::PeerTimeout
            | Self::PeerTransport => plane == Plane::Peer,
            _ => matches!(plane, Plane::Customer | Plane::Operator),
        }
    }

    const ALL: [Self; 22] = [
        Self::Authentication,
        Self::Authorization,
        Self::RateLimit,
        Self::Overload,
        Self::Unavailable,
        Self::InvalidRequest,
        Self::Timeout,
        Self::Conflict,
        Self::NotFound,
        Self::Internal,
        Self::SealAuditFailure,
        Self::ShutdownAuditFailure,
        Self::FaultSeal,
        Self::UncertainCommitSeal,
        Self::StaleKeyringSeal,
        Self::UnsealCancelled,
        Self::PeerTls,
        Self::PeerIdentity,
        Self::PeerProtocol,
        Self::PeerOverload,
        Self::PeerTimeout,
        Self::PeerTransport,
    ];
    pub(crate) fn classify(status: StatusCode, code: Option<&str>) -> Self {
        match code {
            Some("overloaded") => return Self::Overload,
            Some("rate_limited") => return Self::RateLimit,
            _ => {}
        }
        match status.as_u16() {
            401 => Self::Authentication,
            403 => Self::Authorization,
            404 => Self::NotFound,
            408 | 504 => Self::Timeout,
            409 => Self::Conflict,
            429 => Self::RateLimit,
            503 => Self::Unavailable,
            500..=599 => Self::Internal,
            _ => Self::InvalidRequest,
        }
    }
}
const SLOTS: usize = Kind::ALL.len() * Plane::ALL.len();
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Count {
    pub plane: Plane,
    pub kind: Kind,
    pub count: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub version: u32,
    pub batch_id: String,
    pub observed_from: u64,
    pub observed_until: u64,
    pub counts: Vec<Count>,
    pub counter_saturated: bool,
}
impl Batch {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != 1
            || self.batch_id.len() != 32
            || !self
                .batch_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.observed_from == 0
            || self.observed_until < self.observed_from
            || self.observed_until > MAX_COUNT
            || self.counts.is_empty()
            || self.counts.len() > SLOTS
        {
            return Err("invalid denial batch");
        }
        let mut previous = None;
        for count in &self.counts {
            let key = (count.plane, count.kind);
            if count.count == 0
                || count.count > MAX_COUNT
                || !count.kind.valid_for(count.plane)
                || previous.is_some_and(|old| old >= key)
            {
                return Err("invalid denial counters");
            }
            if count.count == MAX_COUNT && !self.counter_saturated {
                return Err("denial saturation flag missing");
            }
            previous = Some(key);
        }
        Ok(())
    }
    pub(crate) fn total_count(&self) -> (u64, bool) {
        self.counts.iter().fold(
            (0u64, self.counter_saturated),
            |(total, saturated), entry| match total.checked_add(entry.count) {
                Some(total) => (total, saturated),
                None => (u64::MAX, true),
            },
        )
    }
    pub(crate) fn merge(&mut self, other: &Self) -> Result<(), &'static str> {
        self.validate()?;
        other.validate()?;
        self.observed_from = self.observed_from.min(other.observed_from);
        self.observed_until = self.observed_until.max(other.observed_until);
        self.counter_saturated |= other.counter_saturated;
        for next in &other.counts {
            match self
                .counts
                .binary_search_by_key(&(next.plane, next.kind), |v| (v.plane, v.kind))
            {
                Ok(index) => {
                    let value = self.counts[index]
                        .count
                        .saturating_add(next.count)
                        .min(MAX_COUNT);
                    self.counts[index].count = value;
                    self.counter_saturated |= value == MAX_COUNT;
                }
                Err(index) => self.counts.insert(index, next.clone()),
            }
        }
        self.validate()
    }
}
pub struct Collector {
    counts: [AtomicU64; SLOTS],
    previous_start: AtomicU64,
}
impl Default for Collector {
    fn default() -> Self {
        Self {
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
            previous_start: AtomicU64::new(crate::identity::now()),
        }
    }
}
impl Collector {
    pub fn record(&self, plane: Plane, kind: Kind) {
        if !kind.valid_for(plane) {
            return;
        }
        let index = plane as usize * Kind::ALL.len() + kind as usize;
        let _ = self.counts[index].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_add(1).min(MAX_COUNT))
        });
    }
    pub fn pending(&self) -> Vec<Count> {
        self.counts
            .iter()
            .enumerate()
            .filter_map(|(index, count)| {
                let count = count.load(Ordering::Relaxed);
                (count != 0).then_some(Count {
                    plane: Plane::ALL[index / Kind::ALL.len()],
                    kind: Kind::ALL[index % Kind::ALL.len()],
                    count,
                })
            })
            .collect()
    }
    /// One flush worker owns draining. Collection windows overlap at their
    /// boundaries because category swaps are independent; counts are not copied.
    pub(crate) fn take(&self, batch_id: String) -> Option<Batch> {
        if batch_id.len() != 32
            || !batch_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let start = crate::identity::now().clamp(1, MAX_COUNT);
        let previous = self.previous_start.swap(start, Ordering::AcqRel);
        let counts: Vec<_> = self
            .counts
            .iter()
            .enumerate()
            .filter_map(|(index, count)| {
                let count = count.swap(0, Ordering::AcqRel);
                (count != 0).then_some(Count {
                    plane: Plane::ALL[index / Kind::ALL.len()],
                    kind: Kind::ALL[index % Kind::ALL.len()],
                    count,
                })
            })
            .collect();
        if counts.is_empty() {
            return None;
        }
        Some(Batch {
            version: 1,
            batch_id,
            observed_from: previous.min(start).max(1),
            observed_until: crate::identity::now()
                .clamp(1, MAX_COUNT)
                .max(previous)
                .max(start),
            counter_saturated: counts.iter().any(|v| v.count == MAX_COUNT),
            counts,
        })
    }
}
async fn collect(
    app: Arc<crate::api::App>,
    plane: Plane,
    request: Request,
    next: Next,
) -> Response {
    let probe = plane == Plane::Operator
        && matches!(
            request.uri().path(),
            "/v1/system/health/live" | "/v1/system/health/ready" | "/v1/system/health/metrics"
        );
    let response = next.run(request).await;
    if !probe && (response.status().is_client_error() || response.status().is_server_error()) {
        let kind = response
            .extensions()
            .get::<Kind>()
            .copied()
            .unwrap_or_else(|| Kind::classify(response.status(), None));
        app.store.denial_collector().record(plane, kind);
    }
    response
}
pub(crate) async fn customer_boundary(
    State(app): State<Arc<crate::api::App>>,
    request: Request,
    next: Next,
) -> Response {
    collect(app, Plane::Customer, request, next).await
}
pub(crate) async fn operator_boundary(
    State(app): State<Arc<crate::api::App>>,
    request: Request,
    next: Next,
) -> Response {
    collect(app, Plane::Operator, request, next).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_collection_and_drain_preserve_counts() {
        let collector = Arc::new(Collector::default());
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let collector = collector.clone();
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        collector.record(Plane::Customer, Kind::Authentication);
                    }
                })
            })
            .collect();
        let mut total = 0;
        while workers.iter().any(|worker| !worker.is_finished()) {
            if let Some(batch) = collector.take("a".repeat(32)) {
                batch.validate().unwrap();
                total += batch.counts.iter().map(|c| c.count).sum::<u64>();
            }
            std::thread::yield_now();
        }
        for worker in workers {
            worker.join().unwrap();
        }
        if let Some(batch) = collector.take("b".repeat(32)) {
            total += batch.counts.iter().map(|c| c.count).sum::<u64>();
        }
        assert_eq!(total, 40_000);
        assert!(collector.pending().is_empty());
    }

    #[test]
    fn lifecycle_planes_and_total_overflow_are_explicit() {
        let collector = Collector::default();
        collector.record(Plane::Customer, Kind::SealAuditFailure);
        collector.record(Plane::System, Kind::Authentication);
        assert!(collector.pending().is_empty());
        collector.record(Plane::Operator, Kind::SealAuditFailure);
        collector.record(Plane::System, Kind::ShutdownAuditFailure);
        let batch = collector.take("c".repeat(32)).unwrap();
        batch.validate().unwrap();
        assert_eq!(batch.counts.len(), 2);
        assert_eq!(batch.counts[1].plane, Plane::System);
        let mut forged = batch.clone();
        forged.counts[0].plane = Plane::Customer;
        assert!(forged.validate().is_err());
        let mut large = batch;
        large.counts = [Kind::Authentication, Kind::Authorization, Kind::RateLimit]
            .into_iter()
            .map(|kind| Count {
                plane: Plane::Customer,
                kind,
                count: MAX_COUNT - 1,
            })
            .collect();
        large.validate().unwrap();
        assert_eq!(large.total_count(), (u64::MAX, true));
    }

    #[test]
    fn peer_and_automatic_categories_are_plane_bound_and_fixed_cardinality() {
        let collector = Collector::default();
        for plane in Plane::ALL {
            for kind in Kind::ALL {
                collector.record(plane, kind);
            }
        }
        let batch = collector.take("d".repeat(32)).unwrap();
        batch.validate().unwrap();
        assert_eq!(batch.counts.len(), 32);
        assert_eq!(
            batch
                .counts
                .iter()
                .filter(|c| c.plane == Plane::Peer)
                .count(),
            6
        );
        assert_eq!(
            batch
                .counts
                .iter()
                .filter(|c| c.plane == Plane::System)
                .count(),
            5
        );
        let mut forged = batch.clone();
        let peer = forged
            .counts
            .iter_mut()
            .find(|c| c.kind == Kind::PeerTls)
            .unwrap();
        peer.plane = Plane::Customer;
        assert!(forged.validate().is_err());
        assert!(serde_json::to_vec(&batch).unwrap().len() < 8192);
    }
    #[test]
    fn invalid_id_never_drains_and_saturation_is_explicit() {
        let collector = Collector::default();
        collector.counts[0].store(MAX_COUNT, Ordering::Relaxed);
        collector.record(Plane::Customer, Kind::Authentication);
        assert!(collector.take("invalid".into()).is_none());
        let mut batch = collector.take("a".repeat(32)).unwrap();
        assert_eq!(batch.counts[0].count, MAX_COUNT);
        assert!(batch.counter_saturated);
        batch.validate().unwrap();
        batch.counter_saturated = false;
        assert!(batch.validate().is_err());
        batch.counter_saturated = true;
        batch.counts.push(batch.counts[0].clone());
        assert!(batch.validate().is_err());
    }
}
