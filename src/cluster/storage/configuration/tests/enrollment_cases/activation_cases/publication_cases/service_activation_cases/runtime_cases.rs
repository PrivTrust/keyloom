use super::*;
use crate::cluster::{audit_rpc, key_preparation, transport, Peer};
use std::{io::BufReader, net::TcpListener, sync::atomic::AtomicU32};

enum Running {
    Restricted(Box<crate::cluster::quarantined::Learner>),
    Managed {
        store: Box<crate::store::Store>,
        node: Arc<crate::cluster::Node>,
    },
}
impl Running {
    fn status(&self) -> crate::cluster::Status {
        match self {
            Self::Restricted(worker) => worker.status(),
            Self::Managed { node, .. } => node.status(),
        }
    }
    fn shutdown(self) -> crate::cluster::Result<()> {
        match self {
            Self::Restricted(worker) => worker.shutdown(),
            Self::Managed { store, node } => {
                let faulted = node.status().faulted;
                node.shutdown();
                let deadline = Instant::now() + Duration::from_secs(10);
                while !node.status().faulted {
                    assert!(Instant::now() < deadline, "managed worker did not stop");
                    std::thread::sleep(Duration::from_millis(20));
                }
                drop(store);
                if faulted {
                    Err("managed worker faulted")
                } else {
                    Ok(())
                }
            }
        }
    }
}
struct Mode<'a> {
    managed: bool,
    fixture: &'a Fixture,
    published: &'a publication::Published,
    registry: &'a crate::profile::Registry,
    cipher: StorageCipher,
}
impl Mode<'_> {
    fn start(
        &self,
        authorized: publication::service::activation::Authorized,
        config: &Config,
        listener: Option<TcpListener>,
    ) -> crate::cluster::Result<Running> {
        if !self.managed {
            return match listener {
                Some(listener) => authorized.start_learner_with_listener(listener),
                None => authorized.start_learner(),
            }
            .map(|worker| Running::Restricted(Box::new(worker)));
        }
        let plan = self
            .fixture
            ._directory
            .path()
            .join("managed-runtime-plan.json");
        let recorded = if plan.exists() {
            authorized.resume_service_activation(&plan)?
        } else {
            let prepared = authorized.prepare_service_activation()?;
            std::fs::write(&plan, prepared.plan()?).unwrap();
            std::fs::set_permissions(&plan, std::fs::Permissions::from_mode(0o600)).unwrap();
            prepared.record(&plan)?
        };
        let mut value: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/config/example.json"
        )))
        .unwrap();
        value["database"] = serde_json::json!(self.published.root.database);
        value["cluster"] = serde_json::to_value(config).unwrap();
        value["registry"] = serde_json::to_value(self.registry).unwrap();
        value["storage_cipher"] = serde_json::to_value(self.cipher).unwrap();
        let service = serde_json::from_value(value).unwrap();
        let parts = recorded.into_runtime(&service)?;
        drop(listener);
        let node = parts.starter.start(
            &parts.store,
            "configuration-owner-test",
            &"a".repeat(96),
            &self.fixture.joining,
        )?;
        let permit = node.runtime_permit.as_ref().unwrap();
        let expired_at = permit.startup_expiry_for_test().checked_add(1).unwrap();
        assert!(permit.check_at_for_test(expired_at).is_err());
        assert!(permit.activate_at_for_test(&node, expired_at).is_err());
        assert!(
            permit
                .activate_across_expiry_for_test(&node, expired_at - 2, expired_at)
                .is_err(),
            "activation ignored expiry during owner validation"
        );
        assert!(node.peer_rpc_capture(1).is_err());
        node.activate_enrolled_runtime()?;
        assert!(
            permit.check_at_for_test(expired_at).is_ok(),
            "running worker depends on expired ceremony authorization"
        );
        assert!(
            node.activate_enrolled_runtime().is_err(),
            "startup grant was reusable"
        );
        assert!(permit.check_running().is_ok());
        assert!(
            node.peer_rpc_capture(1).is_err(),
            "learner gained voter RPC authority"
        );
        assert!(node.key_preparation.capture_authority(1).is_err());
        assert!(node.key_preparation.test_pending().is_none());
        assert_eq!(parts.store.state(), "sealed");
        assert!(!parts.store.is_available());
        let read = rusqlite::Connection::open_with_flags(
            &self.published.root.database,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|_| "test membership read unavailable")?;
        let tx = read
            .unchecked_transaction()
            .map_err(|_| "test membership transaction unavailable")?;
        let membership = node.membership_status(&tx)?;
        assert_eq!(membership.local_node, 4);
        assert_eq!(membership.configuration["learners"], serde_json::json!([4]));
        Ok(Running::Managed {
            store: Box::new(parts.store),
            node,
        })
    }
}

fn fixture_peers(listeners: &[TcpListener]) -> Vec<Peer> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    listeners
        .iter()
        .enumerate()
        .map(|(i, listener)| {
            let pem =
                std::fs::read(fixtures.join(format!("raft-test-node-{}.pem", i + 1))).unwrap();
            let certificate = rustls_pemfile::certs(&mut BufReader::new(pem.as_slice()))
                .next()
                .unwrap()
                .unwrap();
            Peer {
                id: i as u64 + 1,
                address: listener.local_addr().unwrap().to_string(),
                server_name: "localhost".into(),
                certificate_sha384: crate::identity::fingerprint(certificate.as_ref()),
                additional_certificate_sha384: vec![],
            }
        })
        .collect()
}

fn admit_transport(f: &Fixture, peer: &Peer) {
    let mut model = Connection::open_in_memory().unwrap();
    {
        let inner = f.owner.inner.lock().unwrap();
        rusqlite::backup::Backup::new(&inner.state, &mut model)
            .unwrap()
            .run_to_completion(128, Duration::ZERO, None)
            .unwrap();
    }
    model.execute_batch("BEGIN IMMEDIATE").unwrap();
    let pin = f.owner.authority.root_pin().unwrap();
    let effective = chain(f).verify(pin).unwrap();
    let identities = [f.identity.clone(), f.joining.clone()];
    let candidate = crate::cluster::authority::successor::tests::candidate(
        &effective,
        Action::AdmitLearner { node_id: peer.id },
        &identities,
    );
    let mut candidate = serde_json::to_value(candidate).unwrap();
    let descriptor = candidate["members"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|member| member["node_id"] == peer.id)
        .unwrap();
    descriptor["address"] = peer.address.clone().into();
    descriptor["server_name"] = peer.server_name.clone().into();
    descriptor["certificate_sha384"] = serde_json::json!([peer.certificate_sha384]);
    let input = application::tests::input_candidate(
        &model,
        pin,
        &identities,
        serde_json::from_value(candidate).unwrap(),
    );
    let entry = Prepared::prepare_in_model(&model, pin, &f.identity, input)
        .unwrap()
        .entry()
        .unwrap();
    f.durable(&entry, entry.index);
    let token = f.owner.apply_configuration(&entry).unwrap();
    let actual = token.configuration();
    f.owner.publish_configuration(token, &actual).unwrap();
}

#[test]
fn quarantined_learner_starts_from_owned_locks_replicates_over_tls_and_restarts_sealed() {
    runtime_workflow(false);
}

#[test]
fn managed_learner_runtime_checks_expiry_voter_rpc_and_custody_without_losing_replication() {
    runtime_workflow(true);
}

fn runtime_workflow(managed: bool) {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let mut listeners = (0..4)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect::<Vec<_>>();
        let peers = fixture_peers(&listeners);
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let f = Fixture::configured_custom(3, cipher, true, |config| {
            config.peers = peers[..3].to_vec();
            config.listen = listeners[0].local_addr().unwrap();
            config.certificate_file = fixtures.join("raft-test-node-1.pem");
            config.ca_file = fixtures.join("raft-test-ca.pem");
            config.private_key_file = config.directory.parent().unwrap().join("source.key");
            std::fs::copy(
                fixtures.join("raft-test-node-1.key"),
                &config.private_key_file,
            )
            .unwrap();
            std::fs::set_permissions(
                &config.private_key_file,
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        });
        std::fs::set_permissions(f._directory.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        f.owner
            .reconcile_peer_authority(&f.configuration().to_raft())
            .unwrap();
        admit_transport(&f, &peers[3]);
        let registry = opening_registry();
        let published = publish(&f, &registry, cipher);
        let mut config = f.config.clone();
        config.node_id = 4;
        config.listen = listeners[3].local_addr().unwrap();
        config.directory = published.root.raft_directory.clone();
        config.certificate_file = fixtures.join("raft-test-node-4.pem");
        config.private_key_file = f._directory.path().join("learner.key");
        std::fs::copy(
            fixtures.join("raft-test-node-4.key"),
            &config.private_key_file,
        )
        .unwrap();
        std::fs::set_permissions(
            &config.private_key_file,
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let open_config = |config: &Config| {
            Certificate::load(
                &published.root.database,
                &published.root.pin,
                &f.joining,
                config,
            )
            .unwrap()
            .prepare_opening(
                config.clone(),
                &registry,
                cipher,
                f.joining.clone(),
                Policies {
                    cluster: "configuration-owner-test",
                    identity_sha384: &"a".repeat(96),
                },
            )
            .unwrap()
        };
        let open = || open_config(&config);
        let mode = Mode {
            managed,
            fixture: &f,
            published: &published,
            registry: &registry,
            cipher,
        };
        let pending = open().activation_request().unwrap();
        let export = f.owner.authorize_service(pending.request()).unwrap();
        let learner_listener = listeners.pop().unwrap();
        let learner = mode
            .start(
                pending.accept(export).unwrap(),
                &config,
                Some(learner_listener),
            )
            .unwrap();
        if managed {
            let source_config = f.owner.transport_config(f.config.clone()).unwrap();
            for probe in [
                transport::RejectionProbe::AuditChannel,
                transport::RejectionProbe::PreparationChannel,
                transport::RejectionProbe::ControlChannel,
            ] {
                transport::invalid_peer_probe(&source_config, 4, &f.owner.peer_manifest, probe);
            }
        }
        for lock in [
            published.root.database.with_extension("sqlite.lock"),
            config.directory.join("node.lock"),
        ] {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(lock)
                .unwrap();
            assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());
        }
        assert!(crate::quarantine::reject(&published.root.database).is_err());

        // A real authenticated voter transport sends a committed no-op. This
        // fixture does not manufacture a live online membership commitment.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (events, _received) = tokio::sync::mpsc::channel(256);
        let denials = f._store.denial_collector();
        let source_status = Arc::new(Mutex::new(crate::cluster::Status::default()));
        let source_config = f.owner.transport_config(f.config.clone()).unwrap();
        let source = runtime
            .block_on(transport::Network::start(
                source_config.clone(),
                f.owner.peer_manifest.to_string(),
                transport::Tls::load(&source_config).unwrap(),
                events,
                Arc::new(AtomicU32::new(0)),
                Some(listeners.remove(0)),
                transport::Controls {
                    authority: f.owner.peer_authority(),
                    audit: Arc::new(audit_rpc::Endpoint::new(
                        f.identity.clone(),
                        source_status,
                        denials.clone(),
                    )),
                    key_preparation: Arc::new(key_preparation::Endpoint::new(
                        f.identity.clone(),
                        denials,
                    )),
                    readiness: None,
                },
            ))
            .unwrap();
        let prior = f.owner.applied();
        let entry = Entry {
            index: prior + 1,
            term: 2,
            ..Default::default()
        };
        f.durable(&entry, entry.index);
        f.owner.apply(entry.index, None).unwrap().unwrap();
        let mut message = raft::eraftpb::Message {
            from: 1,
            to: 4,
            term: 2,
            index: prior,
            log_term: 2,
            commit: entry.index,
            entries: vec![entry.clone()],
            ..Default::default()
        };
        message.set_msg_type(raft::eraftpb::MessageType::MsgAppend);
        let deadline = Instant::now() + Duration::from_secs(30);
        while learner.status().applied_index < entry.index {
            assert!(!learner.status().faulted, "learner replication faulted");
            assert!(Instant::now() < deadline, "learner replication timed out");
            runtime.block_on(async { source.send(message.clone()) });
            std::thread::sleep(Duration::from_millis(200));
        }
        let status = learner.status();
        assert!(!status.is_leader);
        assert!(!status.key_ready);
        learner.shutdown().unwrap();
        if cipher == StorageCipher::default() {
            let mut wrong = config.clone();
            wrong.certificate_file = fixtures.join("raft-test-node-1.pem");
            let pending = open_config(&wrong).activation_request().unwrap();
            let export = f.owner.authorize_service(pending.request()).unwrap();
            assert_eq!(
                mode.start(pending.accept(export).unwrap(), &wrong, None)
                    .err(),
                Some("Raft local certificate does not match member identity")
            );
            // A failed startup has joined its worker before returning: this
            // immediate cold reopen must own both original lock files again.
        }
        let reopened = open();
        assert_eq!(reopened.observe().unwrap().applied_index(), entry.index);
        assert_eq!(reopened.pending_store().state(), "sealed");
        assert!(!reopened.pending_store().is_available());
        let pending = reopened.activation_request().unwrap();
        let export = f.owner.authorize_service(pending.request()).unwrap();
        let learner = mode
            .start(pending.accept(export).unwrap(), &config, None)
            .unwrap();
        let marker = published
            .root
            .database
            .parent()
            .unwrap()
            .join(crate::quarantine::MARKER);
        let held = marker.with_extension("held");
        std::fs::rename(&marker, &held).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !learner.status().faulted {
            assert!(
                Instant::now() < deadline,
                "missing quarantine was not detected"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(learner.shutdown().is_err());
        std::fs::rename(held, marker).unwrap();
        assert_eq!(open().pending_store().state(), "sealed");
        drop(source);
        drop(runtime);
    }
}
