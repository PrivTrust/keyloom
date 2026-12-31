//! Bounded preparation with explicit caller acceptance before consensus runs.
use super::Result;
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

pub(super) const BUDGET: Duration = Duration::from_secs(60);
#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Stage {
    Storage,
    Raft,
    Tls,
    Network,
    Acceptance,
}
pub(super) struct Control {
    stop: Arc<AtomicBool>,
    phase: AtomicU8,
    started: Instant,
    budget: Duration,
    storage_ms: AtomicU64,
}
impl Control {
    pub fn new(stop: Arc<AtomicBool>, budget: Duration) -> Arc<Self> {
        Arc::new(Self {
            stop,
            phase: AtomicU8::new(Stage::Storage as u8),
            started: Instant::now(),
            budget,
            storage_ms: AtomicU64::new(u64::MAX),
        })
    }
    pub fn check(&self) -> Result<()> {
        if self.stop.load(Ordering::Acquire) {
            return Err("Raft startup cancelled");
        }
        if self.started.elapsed() >= self.budget {
            return Err("Raft startup timed out");
        }
        Ok(())
    }
    pub fn stage(&self, stage: Stage) -> Result<()> {
        self.check()?;
        self.phase.store(stage as u8, Ordering::Release);
        Ok(())
    }
    pub fn storage_verified(&self, duration: Duration) {
        self.storage_ms.store(
            duration.as_millis().min((u64::MAX - 1) as u128) as u64,
            Ordering::Release,
        );
    }
    fn cancel(&self) {
        self.stop.store(true, Ordering::Release);
    }
    fn remaining(&self) -> Duration {
        self.budget.saturating_sub(self.started.elapsed())
    }
    fn report(&self, outcome: &str) {
        if outcome == "accepted" && self.started.elapsed() < Duration::from_secs(1) {
            return;
        }
        let stage = match self.phase.load(Ordering::Acquire) {
            0 => "storage",
            1 => "raft",
            2 => "tls",
            3 => "network",
            _ => "acceptance",
        };
        let storage = self.storage_ms.load(Ordering::Acquire);
        eprintln!(
            "{}",
            serde_json::json!({"plane":"system","operation":"raft_startup",
            "outcome":outcome,"stage":stage,"elapsed_ms":self.started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            "storage_validation_ms":(storage != u64::MAX).then_some(storage),"durable_audit":false})
        );
    }
}
pub(super) struct Client {
    ready: mpsc::Receiver<Result<()>>,
    activate: Option<tokio::sync::oneshot::Sender<()>>,
    control: Arc<Control>,
}
pub(super) struct Worker {
    ready: mpsc::SyncSender<Result<()>>,
    activate: tokio::sync::oneshot::Receiver<()>,
    control: Arc<Control>,
}
pub(super) fn handshake(control: Arc<Control>) -> (Client, Worker) {
    let (ready, result) = mpsc::sync_channel(1);
    let (activate, accepted) = tokio::sync::oneshot::channel();
    (
        Client {
            ready: result,
            activate: Some(activate),
            control: control.clone(),
        },
        Worker {
            ready,
            activate: accepted,
            control,
        },
    )
}
impl Client {
    pub fn wait(mut self) -> Result<()> {
        let outcome = self
            .control
            .check()
            .and_then(|()| {
                self.ready
                    .recv_timeout(self.control.remaining())
                    .map_err(|error| match error {
                        mpsc::RecvTimeoutError::Timeout => "Raft startup timed out",
                        mpsc::RecvTimeoutError::Disconnected => {
                            "Raft startup worker ended before acceptance"
                        }
                    })?
            })
            .and_then(|()| self.control.check());
        if let Err(error) = outcome {
            self.control.cancel();
            self.control.report("failed");
            return Err(error);
        }
        let activate = self
            .activate
            .take()
            .ok_or("Raft startup acceptance unavailable")?;
        if activate.send(()).is_err() {
            self.control.cancel();
            self.control.report("failed");
            return Err("Raft startup worker ended before acceptance");
        }
        self.control.report("accepted");
        Ok(())
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        if self.activate.is_some() {
            self.control.cancel();
        }
    }
}
impl Worker {
    pub fn fail(self, error: &'static str) {
        let _ = self.ready.send(Err(error));
    }
    pub async fn prepared(self) -> Result<()> {
        if let Err(error) = self.control.stage(Stage::Acceptance) {
            let _ = self.ready.send(Err(error));
            return Err(error);
        }
        self.ready
            .send(Ok(()))
            .map_err(|_| "Raft startup caller abandoned preparation")?;
        self.activate
            .await
            .map_err(|_| "Raft startup caller abandoned preparation")?;
        if self.control.stop.load(Ordering::Acquire) {
            return Err("Raft startup cancelled");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
    #[test]
    fn timeout_cancels_slow_preparation_before_activation() {
        let stop = Arc::new(AtomicBool::new(false));
        let control = Control::new(stop.clone(), Duration::from_millis(20));
        let (client, worker) = handshake(control.clone());
        let (release, continue_work) = mpsc::channel();
        let task = std::thread::spawn(move || {
            continue_work.recv_timeout(Duration::from_secs(2)).unwrap();
            runtime().block_on(worker.prepared())
        });
        assert_eq!(client.wait().err(), Some("Raft startup timed out"));
        assert!(stop.load(Ordering::Acquire));
        release.send(()).unwrap();
        assert_eq!(task.join().unwrap().err(), Some("Raft startup cancelled"));
        assert!(control.check().is_err());
    }
    #[test]
    fn dropped_caller_cannot_leave_a_prepared_listener_or_consensus_worker() {
        let control = Control::new(Arc::new(AtomicBool::new(false)), Duration::from_secs(2));
        let (client, worker) = handshake(control);
        let (prepared, address) = mpsc::channel();
        let task = std::thread::spawn(move || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            prepared.send(listener.local_addr().unwrap()).unwrap();
            let result = runtime().block_on(worker.prepared());
            drop(listener);
            result
        });
        let address = address.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(client);
        assert!(task.join().unwrap().is_err());
        std::net::TcpListener::bind(address).unwrap();
    }
    #[test]
    fn successful_preparation_requires_acceptance_and_preserves_validation_errors() {
        let control = Control::new(Arc::new(AtomicBool::new(false)), Duration::from_secs(2));
        let (client, worker) = handshake(control);
        let activated = Arc::new(AtomicBool::new(false));
        let observed = activated.clone();
        let task = std::thread::spawn(move || {
            runtime().block_on(worker.prepared()).unwrap();
            observed.store(true, Ordering::Release);
        });
        assert!(!activated.load(Ordering::Acquire));
        client.wait().unwrap();
        task.join().unwrap();
        assert!(activated.load(Ordering::Acquire));
        let stop = Arc::new(AtomicBool::new(false));
        let (client, worker) = handshake(Control::new(stop.clone(), Duration::from_secs(2)));
        worker.fail("injected storage validation failure");
        assert_eq!(
            client.wait().err(),
            Some("injected storage validation failure")
        );
        assert!(stop.load(Ordering::Acquire));
    }
}
