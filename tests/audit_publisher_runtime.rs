mod common;
use pqc_service::{
    audit_publisher::{Config, Prepared},
    audit_receiver::{Limits, Receiver},
    audit_transport::{ClientCertificate, ClientConfig, Server, ServerConfig},
    envelope::StorageCipher,
    integrity::{Identity, VerificationConfig},
    profile::Registry,
    store::Store,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}
fn pin(node: usize) -> String {
    let bytes = fs::read(fixture(&format!("raft-test-node-{node}.pem"))).unwrap();
    let cert = rustls_pemfile::certs(&mut std::io::BufReader::new(bytes.as_slice()))
        .next()
        .unwrap()
        .unwrap();
    pqc_service::identity::fingerprint(cert.as_ref())
}
fn key(root: &Path, node: usize) -> PathBuf {
    let path = root.join(format!("node-{node}.key"));
    fs::copy(fixture(&format!("raft-test-node-{node}.key")), &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap()
}
async fn acknowledged(store: &Store, sequence: u64) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if store
                .audit_delivery_checkpoint()
                .unwrap()
                .is_some_and(|c| c.acknowledged_sequence() >= sequence)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("source checkpoint did not advance");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sealed_publisher_retries_outage_commits_exact_receipts_and_restarts_from_checkpoint() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let root = tempfile::tempdir().unwrap();
        let source_dir = root.path().join("source");
        let receiver_dir = root.path().join("receiver");
        fs::create_dir(&source_dir).unwrap();
        fs::create_dir(&receiver_dir).unwrap();
        let source_path = source_dir.join("source.sqlite");
        let source_config = common::config(&source_path);
        let source = Arc::new(Identity::load(&source_config).unwrap());
        let mut receiver_config = common::config(&receiver_dir.join("unused.sqlite"));
        receiver_config.audit_recipient_file = source_config.audit_recipient_file.clone();
        let receiver = Arc::new(Identity::load(&receiver_config).unwrap());
        let archive_path = receiver_dir.join("archive.sqlite");
        let limits = Limits {
            records: 100,
            envelope_bytes: 4 * 1024 * 1024,
        };
        let mut archive = Receiver::create(
            &archive_path,
            receiver.clone(),
            source.verifier().clone(),
            limits,
        )
        .unwrap();
        let archive_id = archive.statistics().unwrap().database_id;
        let mut server_config = ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            certificate_file: fixture("raft-test-node-3.pem"),
            private_key_file: key(root.path(), 3),
            client_ca_file: fixture("raft-test-ca.pem"),
            clients: vec![ClientCertificate {
                node_id: source.node_id(),
                sha384: vec![pin(1)],
            }],
            max_connections: 2,
            timeout_ms: 1000,
        };
        let server = Server::bind(server_config.clone(), archive).await.unwrap();
        server_config.listen = server.address();
        server.shutdown().await.unwrap();
        let config = Config {
            receiver: VerificationConfig {
                scope: receiver_config.scope,
                trusted_keys_file: receiver_config.trusted_keys_file,
            },
            receiver_database_id: archive_id.clone(),
            transport: ClientConfig {
                address: server_config.listen,
                server_name: "localhost".into(),
                server_ca_file: fixture("raft-test-ca.pem"),
                server_sha384: vec![pin(3)],
                certificate_file: fixture("raft-test-node-1.pem"),
                private_key_file: key(root.path(), 1),
                timeout_ms: 1000,
            },
            poll_ms: 100,
            retry_min_ms: 100,
            retry_max_ms: 200,
            batch_size: 2,
            outbox: pqc_service::audit_outbox::Limits {
                retain_acknowledged_events: 0,
                retain_acknowledged_bytes: 0,
                ..Default::default()
            },
        };
        let store = Arc::new(
            Store::sealed_with_cipher(&source_path, &registry(), cipher, source.clone()).unwrap(),
        );
        for _ in 0..2 {
            store
                .audit(
                    &serde_json::json!({"operation":"fixture","caller":"PRIVATE_PUBLISHER_ACTOR"}),
                )
                .unwrap();
        }
        let prepared = Prepared::new(config.clone(), source.clone()).unwrap();
        prepared.validate_store(&store).unwrap();
        assert!(store.validate_audit_delivery_configuration(None).is_err());
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(prepared.run(store.clone(), rx));
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert_eq!(
            store
                .audit_delivery_checkpoint()
                .unwrap()
                .unwrap()
                .acknowledged_sequence(),
            0
        );
        let archive = Receiver::open(
            &archive_path,
            receiver.clone(),
            source.verifier().clone(),
            limits,
        )
        .unwrap();
        let server = Server::bind(server_config, archive).await.unwrap();
        acknowledged(&store, 2).await;
        stop.send(true).unwrap();
        let stats = task.await.unwrap().unwrap();
        assert!(stats.failures >= 1);
        assert!(stats.attempts > stats.committed_receipts);
        assert_eq!(stats.verified_receipts, 2);
        assert_eq!(stats.committed_receipts, 2);
        assert!(!store.is_available(), "publishing unsealed customer keys");
        // The restarted idle worker must load its durable checkpoint even when
        // there is no next event, and shutdown must interrupt a long idle poll.
        let mut idle_config = config.clone();
        idle_config.poll_ms = 60000;
        let prepared = Prepared::new(idle_config, source.clone()).unwrap();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(prepared.run(store.clone(), rx));
        tokio::time::sleep(Duration::from_millis(150)).await;
        stop.send(true).unwrap();
        let idle = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(idle.acknowledged_sequence, 2);
        assert_eq!(idle.attempts, 0);
        let prepared = Prepared::new(config.clone(), source.clone()).unwrap();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(prepared.run(store.clone(), rx));
        store
            .audit(&serde_json::json!({"operation":"fixture"}))
            .unwrap();
        acknowledged(&store, 3).await;
        stop.send(true).unwrap();
        assert_eq!(task.await.unwrap().unwrap().committed_receipts, 1);
        assert_eq!(server.shutdown().await.unwrap().durable_receipts, 3);
        let stats = Receiver::open(
            &archive_path,
            receiver.clone(),
            source.verifier().clone(),
            limits,
        )
        .unwrap()
        .statistics()
        .unwrap();
        assert_eq!((stats.records, stats.counter), (3, 3));
        // Exercise the actual service configuration and shutdown integration,
        // rather than counting a library-only worker as service forwarding.
        store
            .audit(&serde_json::json!({"operation":"fixture"}))
            .unwrap();
        drop(store);
        let archive =
            Receiver::open(&archive_path, receiver, source.verifier().clone(), limits).unwrap();
        let source_address = config.transport.address;
        let server = Server::bind(
            ServerConfig {
                listen: source_address,
                certificate_file: fixture("raft-test-node-3.pem"),
                private_key_file: key(root.path(), 3),
                client_ca_file: fixture("raft-test-ca.pem"),
                clients: vec![ClientCertificate {
                    node_id: source.node_id(),
                    sha384: vec![pin(1)],
                }],
                max_connections: 2,
                timeout_ms: 1000,
            },
            archive,
        )
        .await
        .unwrap();
        let delivery_file = root.path().join("publisher.json");
        fs::write(&delivery_file, serde_json::to_vec(&config).unwrap()).unwrap();
        for directory in ["api-run", "operator-run"] {
            let path = root.path().join(directory);
            fs::create_dir(&path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let client_token = root.path().join("client-token");
        let operator_token = root.path().join("operator-token");
        for (path, value) in [
            (&client_token, "publisher-client-token-000000000001"),
            (&operator_token, "publisher-operator-token-0000000001"),
        ] {
            fs::write(path, value).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut service_config: serde_json::Value =
            serde_json::from_str(include_str!("../config/example.json")).unwrap();
        service_config
            .as_object_mut()
            .unwrap()
            .remove("identity_file");
        service_config["integrity"] = serde_json::to_value(&source_config).unwrap();
        service_config["database"] = serde_json::json!(source_path);
        service_config["storage_cipher"] = serde_json::to_value(cipher).unwrap();
        service_config["socket"] = serde_json::json!(root.path().join("api-run/api.sock"));
        service_config["operator_socket"] =
            serde_json::json!(root.path().join("operator-run/operator.sock"));
        service_config["operator_token_file"] = serde_json::json!(operator_token);
        service_config["clients"][0]["token_file"] = serde_json::json!(client_token);
        service_config["audit_delivery_file"] = serde_json::json!(delivery_file);
        let service_file = root.path().join("service.json");
        fs::write(&service_file, serde_json::to_vec(&service_config).unwrap()).unwrap();
        let log = root.path().join("service.log");
        let mut process = Process(
            Command::new(env!("CARGO_BIN_EXE_pqc-service"))
                .arg(&service_file)
                .arg("--insecure-development")
                .stdout(Stdio::null())
                .stderr(fs::File::create(&log).unwrap())
                .spawn()
                .unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                assert!(
                    process.0.try_wait().unwrap().is_none(),
                    "source service exited during delivery"
                );
                let db = rusqlite::Connection::open(&source_path).unwrap();
                let encoded: String = db
                    .query_row(
                        "SELECT cursor FROM audit_delivery_cursor WHERE singleton=1",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                let cursor: pqc_service::audit_delivery::Cursor =
                    serde_json::from_str(&encoded).unwrap();
                if cursor.acknowledged_sequence() >= 4 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("configured service did not publish its event");
        #[cfg(feature = "operator-cli")]
        {
            let metrics = Command::new(env!("CARGO_BIN_EXE_pqc-control"))
                .arg("audit-status")
                .arg(&service_file)
                .arg("--insecure-development")
                .output()
                .unwrap();
            assert!(
                metrics.status.success(),
                "operator audit-status CLI failed: {}",
                String::from_utf8_lossy(&metrics.stderr)
            );
            let metrics: serde_json::Value = serde_json::from_slice(&metrics.stdout).unwrap();
            assert_eq!(metrics["snapshot"], "local_committed");
            assert!(metrics["outbox"]["acknowledged_sequence"].as_u64().unwrap() >= 4);
            assert!(metrics["outbox"]["pruned_through"].as_u64().unwrap() >= 4);
            assert_eq!(metrics["outbox"]["retained_events"], 0);
        }
        assert!(Command::new("kill")
            .args(["-TERM", &process.0.id().to_string()])
            .status()
            .unwrap()
            .success());
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(status) = process.0.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("source publisher did not drain on shutdown");
        let log = fs::read_to_string(log).unwrap();
        assert!(log
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .any(|event| event["component"] == "audit_publisher"
                && event["state"] == "stopped"
                && event["delivery"]["committed_receipts"]
                    .as_u64()
                    .unwrap_or(0)
                    >= 1));
        assert!(!log.contains("PRIVATE_PUBLISHER_ACTOR"));
        service_config
            .as_object_mut()
            .unwrap()
            .remove("audit_delivery_file");
        fs::write(&service_file, serde_json::to_vec(&service_config).unwrap()).unwrap();
        let disabled = Command::new(env!("CARGO_BIN_EXE_pqc-service"))
            .arg(&service_file)
            .arg("--insecure-development")
            .output()
            .unwrap();
        assert!(
            !disabled.status.success(),
            "source silently disabled a pinned delivery policy"
        );
        assert!(
            String::from_utf8_lossy(&disabled.stderr).contains("audit delivery cannot be disabled")
        );
        server.shutdown().await.unwrap();
        for path in [&source_path, &archive_path] {
            assert!(!fs::read(path)
                .unwrap()
                .windows(b"PRIVATE_PUBLISHER_ACTOR".len())
                .any(|w| w == b"PRIVATE_PUBLISHER_ACTOR"));
        }
    }
}
