mod common;
use pqc_service::{
    audit::{Envelope, Stream},
    audit_delivery::DeliveryRequest,
    audit_receiver::{Limits, Receiver},
    audit_transport::{Client, ClientCertificate, ClientConfig, ServerConfig},
    envelope::StorageCipher,
    integrity::{Identity, Trust},
};
use serde_json::json;
use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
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
fn fingerprint(node: usize) -> String {
    let bytes = fs::read(fixture(&format!("raft-test-node-{node}.pem"))).unwrap();
    let cert = rustls_pemfile::certs(&mut std::io::BufReader::new(bytes.as_slice()))
        .next()
        .unwrap()
        .unwrap();
    pqc_service::identity::fingerprint(cert.as_ref())
}
fn private(root: &Path, node: usize) -> PathBuf {
    let path = root.join(format!("node-{node}.key"));
    fs::copy(fixture(&format!("raft-test-node-{node}.key")), &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path
}
fn executable() -> String {
    std::env::var("KEYLOOM_AUDIT_RECEIVER")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_pqc-audit-receiver").into())
}
fn spawn(config: &Path, log: &Path, initialize: bool) -> Process {
    let output = fs::File::create(log).unwrap();
    let mut command = Command::new(executable());
    command.arg(config);
    if std::env::var("KEYLOOM_RECEIVER_REQUIRE_HARDENING").as_deref() != Ok("1") {
        command.arg("--insecure-development");
    }
    command.stdout(Stdio::null()).stderr(output);
    if initialize {
        command.arg("--initialize");
    }
    Process(command.spawn().unwrap())
}
async fn ready(process: &mut Process, log: &Path) -> SocketAddr {
    let began = Instant::now();
    loop {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "receiver stopped during startup"
        );
        for line in fs::read_to_string(log).unwrap().lines() {
            if let Ok(event) = serde_json::from_str::<serde_json::Value>(line) {
                if event["state"] == "listening" {
                    return event["address"].as_str().unwrap().parse().unwrap();
                }
            }
        }
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "receiver startup timed out"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
async fn stop(process: &mut Process) {
    assert!(Command::new("kill")
        .args(["-TERM", &process.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    let began = Instant::now();
    loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            assert!(status.success());
            return;
        }
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "receiver shutdown timed out"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receiver_cli_initializes_serves_tls_drains_and_reopens_without_duplicate_events() {
    let root = tempfile::tempdir().unwrap();
    let source_dir = root.path().join("source");
    let receiver_dir = root.path().join("receiver");
    fs::create_dir(&source_dir).unwrap();
    fs::create_dir(&receiver_dir).unwrap();
    let source_config = common::config(&source_dir.join("unused.sqlite"));
    let mut receiver_config = common::config(&receiver_dir.join("unused.sqlite"));
    receiver_config.audit_recipient_file = source_config.audit_recipient_file.clone();
    let source = Arc::new(Identity::load(&source_config).unwrap());
    let receiver = Arc::new(Identity::load(&receiver_config).unwrap());
    let database = receiver_dir.join("archive.sqlite");
    let limits = Limits {
        records: 100,
        envelope_bytes: 4 * 1024 * 1024,
    };
    let server = ServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        certificate_file: fixture("raft-test-node-3.pem"),
        private_key_file: private(root.path(), 3),
        client_ca_file: fixture("raft-test-ca.pem"),
        clients: vec![ClientCertificate {
            node_id: 1,
            sha384: vec![fingerprint(1)],
        }],
        max_connections: 2,
        timeout_ms: 3000,
    };
    let config = root.path().join("receiver.json");
    fs::write(&config,serde_json::to_vec(&json!({"database":database,"identity":receiver_config,"producers":{"scope":source_config.scope,"trusted_keys_file":source_config.trusted_keys_file},"limits":limits,"transport":server})).unwrap()).unwrap();
    let key = private(root.path(), 1);
    let envelope = Envelope::seal(
        &source,
        source.audit_recipient(),
        StorageCipher::default(),
        Stream::Standalone,
        1,
        &json!({"operation":"fixture","caller":"PROCESS_PRIVATE_ACTOR"}),
    )
    .unwrap();
    let mut archive_id = None;
    for run in 0..2 {
        let log = root.path().join(format!("receiver-{run}.log"));
        let mut process = spawn(&config, &log, run == 0);
        let address = ready(&mut process, &log).await;
        let client = Client::new(
            ClientConfig {
                address,
                server_name: "localhost".into(),
                server_ca_file: fixture("raft-test-ca.pem"),
                server_sha384: vec![fingerprint(3)],
                certificate_file: fixture("raft-test-node-1.pem"),
                private_key_file: key.clone(),
                timeout_ms: 3000,
            },
            source.clone(),
            receiver.verifier().clone(),
        )
        .unwrap();
        let request = DeliveryRequest::new(&source, envelope.clone(), run).unwrap();
        let receipt = client
            .deliver(&request, archive_id.as_deref())
            .await
            .unwrap();
        assert_eq!(receipt.record_index, 1);
        assert_eq!(receipt.counter, run + 1);
        archive_id = Some(receipt.receiver_database_id);
        stop(&mut process).await;
        let log = fs::read_to_string(&log).unwrap();
        assert!(log
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .any(|event| event["state"] == "stopped"));
        assert!(!log.contains("PROCESS_PRIVATE_ACTOR"));
    }
    let public = Trust::load(&source_config.scope, &source_config.trusted_keys_file).unwrap();
    let stats = Receiver::open(&database, receiver, public, limits)
        .unwrap()
        .statistics()
        .unwrap();
    assert_eq!((stats.records, stats.counter), (1, 2));
    assert_eq!(stats.database_id, archive_id.unwrap());
    let output = Command::new(executable())
        .arg(&config)
        .arg("--initialize")
        .arg("--insecure-development")
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "initialization overwrote existing archive"
    );
}
