//! Sealed learner replication under retained quarantine and component locks.
//! This owner exposes neither a customer Store nor a proposal/custody Node.
use super::*;
pub(super) use super::authority::enrollment::application::installation::recovery::activation::snapshot::publication::service::Certificate;

pub(super) struct Owned {
    pub certificate: Arc<Certificate>,
    pub store: crate::store::Store,
    pub config: Config,
    pub log: storage::Persistent,
    pub identity: Arc<crate::integrity::Identity>,
}

/// An already-authorized learner receiving replication while remaining sealed.
/// The worker owns the original application and log locks until it exits.
pub struct Learner {
    status: Arc<Mutex<Status>>,
    stop: Arc<AtomicBool>,
    events: channel::Sender<Event>,
    worker: Option<std::thread::JoinHandle<Result<()>>>,
}
impl Learner {
    pub fn status(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    /// Stop replication and wait for the worker to release its storage locks.
    /// A prior worker failure is returned rather than hidden by shutdown.
    pub fn shutdown(mut self) -> Result<()> {
        self.request_stop();
        self.worker
            .take()
            .ok_or("quarantined learner worker unavailable")?
            .join()
            .map_err(|_| "quarantined learner worker panicked")?
    }
    fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.events.try_send(Event::Stop);
    }
}
impl Drop for Learner {
    fn drop(&mut self) {
        // The worker retains both locks even if the caller drops this handle
        // without waiting. No later opener can borrow a half-stopped owner.
        self.request_stop();
    }
}

pub(super) fn require_learner(conf: &raft::eraftpb::ConfState, node: u64) -> Result<()> {
    if !conf.learners.contains(&node)
        || conf.voters.contains(&node)
        || conf.voters_outgoing.contains(&node)
        || conf.learners_next.contains(&node)
    {
        return Err("quarantined runtime requires a current non-voting learner");
    }
    Ok(())
}
pub(super) fn check(
    certificate: &Certificate,
    store: &storage::Persistent,
    raw: &RawNode<storage::Persistent>,
) -> Result<()> {
    certificate.require_pending_quarantine()?;
    store.require_admitted_owner()?;
    if certificate.binding().node_id != raw.raft.id || raw.raft.state != StateRole::Follower {
        return Err("quarantined runtime cannot acquire voting authority");
    }
    require_learner(&raw.raft.prs().conf().to_conf_state(), raw.raft.id)
}

pub(super) fn start(
    owned: Owned,
    authorization: service_activation::Verified,
    listener: Option<std::net::TcpListener>,
) -> Result<Learner> {
    authorization.recheck()?;
    let (events, receiver) = channel::channel(256);
    let status = Arc::new(Mutex::new(Status {
        node_id: owned.config.node_id,
        applied_index: owned.log.applied(),
        integrity_key_id: owned.identity.key_id().into(),
        integrity_trust_sha384: owned.identity.trust_digest().into(),
        ..Default::default()
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let control = startup::Control::new(stop.clone(), startup::BUDGET);
    let (started, ready) = startup::handshake(control.clone());
    let worker_events = events.clone();
    let worker_status = status.clone();
    let worker_stop = stop.clone();
    let worker = std::thread::Builder::new()
        .name("keyloom-learner".into())
        .spawn(move || {
            struct Fault(Arc<Mutex<Status>>);
            impl Drop for Fault {
                fn drop(&mut self) {
                    self.0.lock().unwrap_or_else(|p| p.into_inner()).faulted = true;
                }
            }
            let _fault = Fault(worker_status.clone());
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(_) => {
                    ready.fail("quarantined learner runtime unavailable");
                    return Err("quarantined learner runtime unavailable");
                }
            };
            runtime.block_on(async move {
                let Owned {
                    certificate,
                    store: application,
                    config,
                    log,
                    identity,
                } = owned;
                // Keep the original sealed Store and its application lock alive
                // for the entire consensus and transport lifetime.
                let _application = application;
                let key_version = Arc::new(AtomicU32::new(0));
                let (applied, _) = tokio::sync::watch::channel(log.applied());
                let audit = Arc::new(audit_rpc::Endpoint::new(
                    identity.clone(),
                    worker_status.clone(),
                    _application.denial_collector(),
                ));
                let key_preparation = Arc::new(key_preparation::Endpoint::new(
                    identity.clone(),
                    _application.denial_collector(),
                ));
                let prepared = (|| {
                    control.stage(startup::Stage::Raft)?;
                    authorization.recheck()?;
                    log.require_admitted_owner()?;
                    let cfg = raft::Config {
                        id: config.node_id,
                        election_tick: 20,
                        heartbeat_tick: 4,
                        check_quorum: true,
                        pre_vote: true,
                        applied: log.applied(),
                        max_size_per_msg: 1024 * 1024,
                        max_inflight_msgs: 32,
                        max_uncommitted_size: 16 * 1024 * 1024,
                        ..Default::default()
                    };
                    let logger = slog::Logger::root(slog::Discard, slog::o!());
                    let raw = RawNode::new(&cfg, log.clone(), &logger)
                        .map_err(|_| "quarantined learner initialization failed")?;
                    check(&certificate, &log, &raw)?;
                    log.reconcile_peer_authority(&raw.raft.prs().conf().to_conf_state())?;
                    let config = log.transport_config(config)?;
                    control.stage(startup::Stage::Tls)?;
                    let tls = transport::Tls::load(&config)?;
                    authorization.recheck()?;
                    Ok((raw, config, tls))
                })();
                let (raw, config, tls) = match prepared {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        ready.fail(error);
                        return Err(error);
                    }
                };
                if let Err(error) = control.stage(startup::Stage::Network) {
                    ready.fail(error);
                    return Err(error);
                }
                let network = match transport::Network::start(
                    config,
                    certificate.manifest().into(),
                    tls,
                    worker_events,
                    key_version.clone(),
                    listener,
                    transport::Controls {
                        authority: log.peer_authority(),
                        audit,
                        key_preparation,
                        readiness: None,
                    },
                )
                .await
                {
                    Ok(network) => network,
                    Err(error) => {
                        ready.fail(error);
                        return Err(error);
                    }
                };
                if let Err(error) = authorization
                    .recheck()
                    .and_then(|_| check(&certificate, &log, &raw))
                {
                    ready.fail(error);
                    return Err(error);
                }
                ready.prepared().await?;
                authorization.recheck()?;
                check(&certificate, &log, &raw)?;
                run(
                    raw,
                    log,
                    receiver,
                    &network,
                    worker_status,
                    Signals {
                        key_version,
                        applied,
                        stop: worker_stop,
                        quarantine: Some(certificate),
                        application_lease: None,
                        runtime: None,
                    },
                    identity,
                )
                .await
            })
        })
        .map_err(|_| "quarantined learner worker unavailable")?;
    let learner = Learner {
        status,
        stop,
        events,
        worker: Some(worker),
    };
    match started.wait() {
        Ok(()) => Ok(learner),
        Err(error) => {
            // Failed startup must finish releasing the transferred owners
            // before the caller attempts certificate-aware recovery.
            let _ = learner.shutdown();
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantined_learner_refuses_voting_removed_and_pending_demotion_roles() {
        let conf = raft::eraftpb::ConfState {
            voters: vec![1, 2, 3],
            learners: vec![4],
            ..Default::default()
        };
        require_learner(&conf, 4).unwrap();
        assert!(require_learner(&conf, 1).is_err());
        assert!(require_learner(&conf, 5).is_err());
        for incoming in [false, true] {
            let mut changed = conf.clone();
            if incoming {
                changed.voters.push(4);
            } else {
                changed.voters_outgoing.push(4);
            }
            assert!(require_learner(&changed, 4).is_err());
        }
        let mut changed = conf;
        changed.learners_next.push(4);
        assert!(require_learner(&changed, 4).is_err());
    }
}
