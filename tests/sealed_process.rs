#![cfg(feature = "operator-cli")]
mod common;
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["data", "run", "operator-run", "secrets", "operator-secrets"] {
        fs::create_dir(dir.path().join(name)).unwrap();
        fs::set_permissions(dir.path().join(name), fs::Permissions::from_mode(0o700)).unwrap();
    }
    for (name, bytes) in [
        (
            "secrets/client-token",
            b"native-client-token-000000000000000001".to_vec(),
        ),
        (
            "secrets/operator-token",
            b"native-operator-token-000000000000001".to_vec(),
        ),
    ] {
        let path = dir.path().join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut cfg: Value = serde_json::from_str(include_str!("../config/example.json")).unwrap();
    cfg.as_object_mut().unwrap().remove("manual_unseal");
    cfg.as_object_mut().unwrap().remove("identity_file");
    cfg["integrity"] =
        serde_json::to_value(common::config(&dir.path().join("data/keys.sqlite"))).unwrap();
    cfg["socket"] = json!(dir.path().join("run/api.sock"));
    cfg["operator_socket"] = json!(dir.path().join("operator-run/operator.sock"));
    cfg["database"] = json!(dir.path().join("data/keys.sqlite"));
    cfg["operator_token_file"] = json!(dir.path().join("secrets/operator-token"));
    cfg["clients"][0]["token_file"] = json!(dir.path().join("secrets/client-token"));
    let config = dir.path().join("config.json");
    fs::write(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let key = dir.path().join("operator-secrets");
    for (i, share) in pqc_service::shamir::split(&[7; 32], 3, 5)
        .unwrap()
        .iter()
        .enumerate()
    {
        let path = key.join(format!("share-{:02}.txt", i + 1));
        fs::write(&path, share.encode().as_bytes()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    (dir, config, key)
}
fn spawn(config: &Path, log: &Path) -> Process {
    Process(
        Command::new(env!("CARGO_BIN_EXE_pqc-service"))
            .arg(config)
            .arg("--insecure-development")
            .stdout(Stdio::null())
            .stderr(fs::File::create(log).unwrap())
            .spawn()
            .unwrap(),
    )
}
fn control(
    config: &Path,
    command: &str,
    key: Option<&Path>,
    initialize: bool,
) -> std::process::Output {
    if command == "unseal" && key.is_some_and(|p| p.is_dir()) {
        let directory = key.unwrap();
        let mut last = None;
        for i in 1..=3 {
            let output = control(
                config,
                "unseal",
                Some(&directory.join(format!("share-{i:02}.txt"))),
                initialize,
            );
            if !output.status.success() {
                return output;
            }
            last = Some(output);
        }
        return last.unwrap();
    }
    let mut cli = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
    cli.arg(command).arg(config);
    if let Some(key) = key {
        cli.arg(key);
    }
    if initialize {
        cli.arg("--initialize");
    }
    cli.arg("--insecure-development").output().unwrap()
}
fn ready(config: &Path, server: &mut Process, log: &Path) -> Value {
    let start = Instant::now();
    loop {
        let output = control(config, "status", None, false);
        if output.status.success() {
            return serde_json::from_slice(&output.stdout).unwrap();
        }
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "server startup failed: {}",
            fs::read_to_string(log).unwrap()
        );
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "operator did not become ready"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}
fn graceful(server: &mut Process) {
    assert!(Command::new("kill")
        .args(["-TERM", &server.0.id().to_string()])
        .status()
        .unwrap()
        .success());
    let start = Instant::now();
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            assert!(status.success());
            return;
        }
        assert!(start.elapsed() < Duration::from_secs(8));
        std::thread::sleep(Duration::from_millis(20));
    }
}
#[test]
fn real_cli_unseals_and_reseals_native_process_and_all_restarts_start_sealed() {
    let (dir, config, key) = setup();
    let log1 = dir.path().join("first.log");
    let mut server = spawn(&config, &log1);
    let state = ready(&config, &mut server, &log1);
    assert_eq!(state["state"], "sealed");
    assert_eq!(state["initialized"], false);
    let result = control(&config, "unseal", Some(&key), true);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["sealed"],
        false
    );
    assert!(control(&config, "seal", None, false).status.success());
    assert!(control(&config, "unseal", Some(&key), false)
        .status
        .success());
    graceful(&mut server);
    drop(server);
    assert!(!dir.path().join("run/api.sock").exists());
    assert!(!dir.path().join("operator-run/operator.sock").exists());
    let cleared = common::audit_events(&dir.path().join("data/keys.sqlite"))
        .iter()
        .filter(|event| event["operation"] == "shutdown" && event["state"] == "key_cleared")
        .count();
    assert_eq!(cleared, 1);
    let log2 = dir.path().join("second.log");
    let mut server = spawn(&config, &log2);
    let state = ready(&config, &mut server, &log2);
    assert_eq!(state["sealed"], true);
    assert_eq!(state["initialized"], true);
    assert!(control(&config, "unseal", Some(&key), false)
        .status
        .success());
    server.0.kill().unwrap();
    server.0.wait().unwrap();
    drop(server); // Negative control: no crash-time zeroization assertion.
    let log3 = dir.path().join("third.log");
    let mut server = spawn(&config, &log3);
    let state = ready(&config, &mut server, &log3);
    assert_eq!(state["state"], "sealed");
    assert_eq!(state["initialized"], true);
    graceful(&mut server);
    let all_logs = [log1, log2, log3]
        .into_iter()
        .map(|p| fs::read_to_string(p).unwrap())
        .collect::<String>();
    assert!(!all_logs.contains("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="));
}
#[test]
fn startup_rejects_shared_control_directory_and_shared_operator_credentials() {
    let (dir, config, _key) = setup();
    let mut value: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    value["operator_socket"] = json!(dir.path().join("run/operator.sock"));
    fs::write(&config, serde_json::to_vec(&value).unwrap()).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_pqc-service"))
        .arg(&config)
        .arg("--insecure-development")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("separate private"));
    value["operator_socket"] = json!(dir.path().join("operator-run/operator.sock"));
    value["operator_token_file"] = value["clients"][0]["token_file"].clone();
    fs::write(&config, serde_json::to_vec(&value).unwrap()).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_pqc-service"))
        .arg(&config)
        .arg("--insecure-development")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unique and separate"));
}

#[test]
fn native_process_enforces_configured_shamir_quorum_and_restarts_with_no_progress() {
    let (dir, config, key) = setup();
    let mut value: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    value["manual_unseal"] =
        json!({"mode":"shamir","threshold":3,"shares":5,"session_timeout_seconds":600});
    fs::write(&config, serde_json::to_vec(&value).unwrap()).unwrap();
    let shares = key;
    let log = dir.path().join("shamir-process.log");
    let mut server = spawn(&config, &log);
    assert_eq!(ready(&config, &mut server, &log)["unseal_mode"], "shamir");
    let raw = dir.path().join("raw-key");
    fs::write(&raw, [7; 32]).unwrap();
    fs::set_permissions(&raw, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!control(&config, "unseal", Some(&raw), true)
        .status
        .success());
    for i in 1..=3 {
        let output = control(
            &config,
            "unseal",
            Some(&shares.join(format!("share-{i:02}.txt"))),
            true,
        );
        assert!(output.status.success());
        let state: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(state["sealed"], i != 3);
    }
    server.0.kill().unwrap();
    server.0.wait().unwrap();
    drop(server);
    let mut server = spawn(&config, &log);
    let state = ready(&config, &mut server, &log);
    assert_eq!(state["sealed"], true);
    assert_eq!(state["initialized"], true);
    assert_eq!(state["unseal_progress"], 0);
    assert!(
        control(&config, "unseal", Some(&shares.join("share-01.txt")), false)
            .status
            .success()
    );
    let reset = control(&config, "reset-unseal", None, false);
    assert!(reset.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&reset.stdout).unwrap()["unseal_progress"],
        0
    );
    for i in [1, 3, 5] {
        assert!(control(
            &config,
            "unseal",
            Some(&shares.join(format!("share-{i:02}.txt"))),
            false
        )
        .status
        .success());
    }
    assert!(control(&config, "seal", None, false).status.success());
}

#[test]
fn sealing_with_unavailable_audit_clears_admission_and_records_redacted_fallback() {
    let (dir, config, key) = setup();
    let log = dir.path().join("audit-outage.log");
    let mut server = spawn(&config, &log);
    ready(&config, &mut server, &log);
    assert!(control(&config, "unseal", Some(&key), true)
        .status
        .success());
    let db = rusqlite::Connection::open(dir.path().join("data/keys.sqlite")).unwrap();
    db.execute("DROP TABLE audit", []).unwrap();
    let result = control(&config, "seal", None, false);
    assert!(
        !result.status.success(),
        "unavailable durable audit was reported as success"
    );
    let status = control(&config, "status", None, false);
    assert!(status.status.success());
    let state: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(state["state"], "sealed");
    assert_eq!(state["sealed"], true);
    assert!(server.0.try_wait().unwrap().is_none());
    let text = fs::read_to_string(&log).unwrap();
    let fallback = text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|event| event["operation"] == "seal" && event["audit_durable"] == false)
        .expect("missing explicit nondurable seal fallback");
    assert_eq!(fallback["state"], "sealed");
    assert!(fallback.get("caller").is_none());
    for name in ["secrets/client-token", "secrets/operator-token"] {
        assert!(!text.contains(&fs::read_to_string(dir.path().join(name)).unwrap()));
    }
    for index in 1..=5 {
        let share = fs::read_to_string(key.join(format!("share-{index:02}.txt"))).unwrap();
        assert!(!text.contains(&share));
    }
    graceful(&mut server);
}

#[cfg(feature = "test-faults")]
#[test]
fn persisted_cluster_marker_requires_raft_configuration_before_serving() {
    let (dir, config, _shares) = setup();
    let database = dir.path().join("data/keys.sqlite");
    let registry: pqc_service::profile::Registry = serde_json::from_value(
        serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()["registry"]
            .clone(),
    )
    .unwrap();
    let store =
        pqc_service::store::Store::sealed(&database, &registry, common::identity(&database))
            .unwrap();
    store.apply_test_state("CREATE TABLE cluster_state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL,applied INTEGER NOT NULL,identity_policy TEXT NOT NULL DEFAULT '');CREATE TABLE cluster_membership(singleton INTEGER PRIMARY KEY CHECK(singleton=1),format INTEGER NOT NULL CHECK(format=1),bootstrap BLOB NOT NULL CHECK(length(bootstrap)<=1024),configuration BLOB NOT NULL CHECK(length(configuration)<=1024),configuration_index INTEGER NOT NULL CHECK(configuration_index>=0));CREATE TABLE cluster_authority(singleton INTEGER PRIMARY KEY CHECK(singleton=1),format INTEGER NOT NULL CHECK(format=1),root_sha384 TEXT NOT NULL CHECK(length(root_sha384)=96 AND root_sha384 NOT GLOB '*[^0-9a-f]*'),document BLOB NOT NULL CHECK(length(document)<=262144));CREATE TABLE cluster_membership_view(singleton INTEGER PRIMARY KEY CHECK(singleton=1),format INTEGER NOT NULL CHECK(format=2),revision INTEGER NOT NULL CHECK(revision>=0),view_sha384 TEXT NOT NULL CHECK(length(view_sha384)=96 AND view_sha384 NOT GLOB '*[^0-9a-f]*'),document BLOB NOT NULL CHECK(length(document)<=262144));CREATE TABLE cluster_membership_chain(singleton INTEGER PRIMARY KEY CHECK(singleton=1),format INTEGER NOT NULL CHECK(format=1),revision INTEGER NOT NULL CHECK(revision>=0),root_sha384 TEXT NOT NULL CHECK(length(root_sha384)=96 AND root_sha384 NOT GLOB '*[^0-9a-f]*'),chain_sha384 TEXT NOT NULL CHECK(length(chain_sha384)=96 AND chain_sha384 NOT GLOB '*[^0-9a-f]*'),document BLOB NOT NULL CHECK(length(document)<=262144));CREATE TABLE cluster_membership_receipts(operation_id TEXT NOT NULL PRIMARY KEY CHECK(length(operation_id)=96 AND operation_id NOT GLOB '*[^0-9a-f]*'),intent_sha384 TEXT NOT NULL UNIQUE CHECK(length(intent_sha384)=96 AND intent_sha384 NOT GLOB '*[^0-9a-f]*'),revision INTEGER NOT NULL UNIQUE CHECK(revision>=1),applied_index INTEGER NOT NULL UNIQUE CHECK(applied_index>=1),request_sha384 TEXT NOT NULL CHECK(length(request_sha384)=96 AND request_sha384 NOT GLOB '*[^0-9a-f]*'),receipt BLOB NOT NULL CHECK(length(receipt)<=8192),format INTEGER NOT NULL CHECK(format=1));INSERT INTO cluster_state VALUES(1,0,0,'')").unwrap();
    assert!(store.requires_cluster().unwrap());
    drop(store);
    let output = Command::new(env!("CARGO_BIN_EXE_pqc-service"))
        .arg(&config)
        .arg("--insecure-development")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("clustered storage requires its Raft configuration"));
    assert!(!dir.path().join("run/api.sock").exists());
}
