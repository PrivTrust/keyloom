//! Sequential source publishing with durable checkpoints and bounded retry work.
use crate::{
    audit_delivery::Cursor,
    audit_transport::{Client, ClientConfig},
    integrity::{Identity, Trust, VerificationConfig},
    store::Store,
};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::sync::watch;

type Result<T> = std::result::Result<T, &'static str>;

impl AsRef<Store> for Store {
    fn as_ref(&self) -> &Store {
        self
    }
}
impl AsRef<Store> for crate::api::App {
    fn as_ref(&self) -> &Store {
        &self.store
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub receiver: VerificationConfig,
    pub receiver_database_id: String,
    pub transport: ClientConfig,
    pub poll_ms: u64,
    pub retry_min_ms: u64,
    pub retry_max_ms: u64,
    pub batch_size: usize,
    #[serde(default)]
    pub outbox: crate::audit_outbox::Limits,
}

/// Credentials are loaded before execution confinement and runtime workers.
pub struct Prepared {
    config: Config,
    receiver: Trust,
    client: Client,
}

#[derive(Clone, Default, Debug, Serialize)]
pub struct Statistics {
    pub attempts: u64,
    pub verified_receipts: u64,
    pub committed_receipts: u64,
    pub failures: u64,
    pub leadership_waits: u64,
    pub idle_polls: u64,
    pub acknowledged_sequence: u64,
    pub receiver_counter: u64,
    pub outbox: Option<crate::audit_outbox::Statistics>,
}

pub(crate) fn validate_public_config(config: &Config) -> Result<()> {
    if !(100..=60000).contains(&config.poll_ms)
        || !(100..=60000).contains(&config.retry_min_ms)
        || !(config.retry_min_ms..=60000).contains(&config.retry_max_ms)
        || !(1..=64).contains(&config.batch_size)
    {
        return Err("invalid audit publisher scheduling bounds");
    }
    config.outbox.validate()?;
    crate::audit_transport::validate_public_client_config(&config.transport)
}

pub(crate) fn public_policy(config: &Config, receiver: &Trust) -> serde_json::Value {
    serde_json::json!({
        "version":1, "receiver_scope":receiver.scope(),
        "receiver_trust_sha384":receiver.trust_digest(),
        "receiver_database_id":config.receiver_database_id,
        "address":config.transport.address,
        "server_name":config.transport.server_name,
        "server_sha384":config.transport.server_sha384,
        "poll_ms":config.poll_ms, "retry_min_ms":config.retry_min_ms,
        "retry_max_ms":config.retry_max_ms, "batch_size":config.batch_size,
        "outbox":config.outbox,
    })
}
impl Prepared {
    pub(crate) fn local_receiver(&self, source: Arc<Identity>) -> Result<(Trust, String, Client)> {
        Ok((
            self.receiver.clone(),
            self.config.receiver_database_id.clone(),
            Client::new(self.config.transport.clone(), source, self.receiver.clone())?,
        ))
    }
    pub fn load(path: &Path, source: Arc<Identity>) -> Result<Self> {
        let bytes = crate::integrity::read_file(path, false)?;
        if bytes.len() > 65536 {
            return Err("audit publisher configuration exceeds bounds");
        }
        let config: Config =
            serde_json::from_slice(&bytes).map_err(|_| "invalid audit publisher configuration")?;
        Self::new(config, source)
    }
    pub fn new(config: Config, source: Arc<Identity>) -> Result<Self> {
        validate_public_config(&config)?;
        let receiver = Trust::load(&config.receiver.scope, &config.receiver.trusted_keys_file)?;
        Cursor::with_limits(
            &source,
            crate::audit::Stream::Standalone,
            &receiver,
            &config.receiver_database_id,
            config.outbox,
        )?;
        let client = Client::new(config.transport.clone(), source, receiver.clone())?;
        Ok(Self {
            config,
            receiver,
            client,
        })
    }
    /// Cluster-wide policy excludes node-local certificate paths and client pins.
    pub fn policy(&self) -> serde_json::Value {
        public_policy(&self.config, &self.receiver)
    }

    pub fn validate_store(&self, store: &Store) -> Result<()> {
        store.configure_audit_outbox(self.config.outbox)?;
        store.validate_audit_delivery_configuration(Some((
            &self.receiver,
            &self.config.receiver_database_id,
        )))?;
        if store.cluster().is_none() {
            store.provision_audit_delivery(&self.receiver, &self.config.receiver_database_id)?;
        }
        Ok(())
    }
    pub async fn run<S: AsRef<Store> + Send + Sync + 'static>(
        self,
        store: Arc<S>,
        mut stop: watch::Receiver<bool>,
    ) -> Result<Statistics> {
        let mut stats = Statistics::default();
        let mut delay = 0;
        let mut backoff = self.config.retry_min_ms;
        let mut batch = 0;
        let mut provisioned = false;
        let mut last_report = tokio::time::Instant::now();
        loop {
            if *stop.borrow() || stop.has_changed().is_err() {
                break;
            }
            if delay != 0 {
                tokio::select! {
                    _=tokio::time::sleep(Duration::from_millis(delay))=>{},
                    _=stop.changed()=>{continue;},
                }
                if *stop.borrow() || stop.has_changed().is_err() {
                    break;
                }
            }
            if last_report.elapsed() >= Duration::from_secs(30) {
                eprintln!(
                    "{}",
                    serde_json::json!({"component":"audit_publisher","state":"running","delivery":stats})
                );
                last_report = tokio::time::Instant::now();
            }
            // Status is only an optimization. Store APIs still perform fresh
            // majority barriers and leader-only checkpoint commits.
            if store.as_ref().as_ref().cluster().is_some_and(|node| {
                let status = node.status();
                !status.is_leader || status.faulted
            }) {
                stats.leadership_waits = stats.leadership_waits.saturating_add(1);
                delay = self.config.poll_ms;
                continue;
            }
            let source = store.clone();
            let receiver = self.receiver.clone();
            let database = self.config.receiver_database_id.clone();
            let initialize = !provisioned;
            let limits = self.config.outbox;
            // Await every blocking operation; cancellation never accumulates
            // detached disk workers. Only one request can be outstanding.
            let pending = tokio::task::spawn_blocking(move || {
                let source = source.as_ref().as_ref();
                if initialize {
                    source.configure_audit_outbox(limits)?;
                    source.provision_audit_delivery(&receiver, &database)?;
                }
                source.pending_audit_delivery_verified_snapshot(&receiver, &database)
            })
            .await
            .map_err(|_| "audit publisher source worker failed")?;
            let pending = pending.map(|(pending, outbox)| {
                provisioned = true;
                stats.acknowledged_sequence = outbox.acknowledged_sequence;
                stats.receiver_counter = outbox.receiver_counter;
                stats.outbox = Some(outbox);
                pending
            });
            let outcome = match pending {
                Ok(Some(crate::audit_delivery::Pending {
                    cursor,
                    request,
                    event_trust,
                })) => {
                    stats.acknowledged_sequence = cursor.acknowledged_sequence();
                    stats.receiver_counter = cursor.receiver_counter();
                    stats.attempts = stats.attempts.saturating_add(1);
                    match self
                        .client
                        .deliver_with_event_trust(
                            &request,
                            &event_trust,
                            Some(&self.config.receiver_database_id),
                        )
                        .await
                    {
                        Ok(receipt) => {
                            stats.verified_receipts = stats.verified_receipts.saturating_add(1);
                            let sequence = request.envelope.header.sequence;
                            let counter = receipt.counter;
                            let source = store.clone();
                            let receiver = self.receiver.clone();
                            let committed = tokio::task::spawn_blocking(move || {
                                source.as_ref().as_ref().acknowledge_audit_delivery(
                                    &receiver, &cursor, &request, &receipt,
                                )
                            })
                            .await
                            .map_err(|_| "audit publisher commit worker failed")?;
                            if committed.is_ok() {
                                stats.committed_receipts =
                                    stats.committed_receipts.saturating_add(1);
                                stats.acknowledged_sequence = sequence;
                                stats.receiver_counter = counter;
                            }
                            committed
                        }
                        Err(error) => Err(error),
                    }
                }
                Ok(None) => {
                    stats.idle_polls = stats.idle_polls.saturating_add(1);
                    batch = 0;
                    backoff = self.config.retry_min_ms;
                    delay = self.config.poll_ms;
                    continue;
                }
                Err(error) => Err(error),
            };
            if outcome.is_err() {
                stats.failures = stats.failures.saturating_add(1);
                batch = 0;
                delay = backoff;
                backoff = backoff.saturating_mul(2).min(self.config.retry_max_ms);
            } else {
                backoff = self.config.retry_min_ms;
                batch += 1;
                delay = if batch >= self.config.batch_size {
                    batch = 0;
                    self.config.poll_ms
                } else {
                    0
                };
            }
        }
        eprintln!(
            "{}",
            serde_json::json!({"component":"audit_publisher","state":"stopped","delivery":stats})
        );
        Ok(stats)
    }
}
