#![cfg(feature = "operator-cli")]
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
        ("operator-secrets/wrapping-key", vec![7; 32]),
    ] {
        let path = dir.path().join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut cfg: Value = serde_json::from_str(include_str!("../config/example.json")).unwrap();
    cfg["socket"] = json!(dir.path().join("run/api.sock"));
    cfg["operator_socket"] = json!(dir.path().join("operator-run/operator.sock"));
    cfg["database"] = json!(dir.path().join("data/keys.sqlite"));
    cfg["operator_token_file"] = json!(dir.path().join("secrets/operator-token"));
    cfg["clients"][0]["token_file"] = json!(dir.path().join("secrets/client-token"));
    // Deliberately unavailable: a legacy wrapping-key setting must never be read automatically.
    cfg["wrapping_key_file"] = json!(dir.path().join("not-present-wrapping-key"));
    let config = dir.path().join("config.json");
    fs::write(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
    let key = dir.path().join("operator-secrets/wrapping-key");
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
    let db = rusqlite::Connection::open(dir.path().join("data/keys.sqlite")).unwrap();
    let cleared:i64=db.query_row("SELECT count(*) FROM audit WHERE json_extract(event,'$.operation')='shutdown' AND json_extract(event,'$.state')='key_cleared'",[],|r|r.get(0)).unwrap();
    assert_eq!(cleared, 1);
    drop(db);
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
