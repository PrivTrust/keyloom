#![cfg(feature = "operator-cli")]
mod common;
use pqc_service::{
    api::App,
    operator::{self, Operator},
    profile::Registry,
    shamir::ManualUnseal,
    store::Store,
};
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::{Command, Output},
    sync::Arc,
};
use zeroize::Zeroizing;
fn registry() -> Registry {
    serde_json::from_value(
        serde_json::from_str::<Value>(include_str!("../config/example.json")).unwrap()["registry"]
            .clone(),
    )
    .unwrap()
}
fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-control"))
        .args(args)
        .arg("--insecure-development")
        .output()
        .unwrap()
}
fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}
fn private(p: &Path, bytes: &[u8]) {
    fs::write(p, bytes).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
}
fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "control failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
#[test]
fn offline_share_files_and_verified_recovery_preserve_database_and_never_overwrite_artifacts() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("keys.sqlite");
    drop(
        Store::open(
            &database,
            Zeroizing::new([7; 32]),
            &registry(),
            common::identity(&database),
        )
        .unwrap(),
    );
    let before = fs::read(&database).unwrap();
    let key = dir.path().join("key");
    private(&key, &[7; 32]);
    let shares = dir.path().join("custodians");
    let output = success(cli(&["split-key", path(&key), path(&shares), "3", "5"]));
    assert_eq!(output["files_written"], 5);
    assert_eq!(
        fs::metadata(&shares).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let a = shares.join("share-01.txt");
    let b = shares.join("share-03.txt");
    let c = shares.join("share-05.txt");
    for file in [&a, &b, &c] {
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!output
            .to_string()
            .contains(&fs::read_to_string(file).unwrap()));
    }
    let recovered = dir.path().join("recovered");
    success(cli(&[
        "recover-key",
        path(&database),
        path(&common::verification_file(&database)),
        path(&recovered),
        path(&a),
        path(&b),
        path(&c),
    ]));
    assert_eq!(fs::read(&recovered).unwrap(), [7; 32]);
    assert_eq!(fs::read(&database).unwrap(), before);
    assert!(!cli(&[
        "recover-key",
        path(&database),
        path(&common::verification_file(&database)),
        path(&recovered),
        path(&a),
        path(&b),
        path(&c)
    ])
    .status
    .success());
    assert_eq!(fs::read(&recovered).unwrap(), [7; 32]);
    assert!(!cli(&["split-key", path(&key), path(&shares), "3", "5"])
        .status
        .success());
    let wrong = dir.path().join("wrong");
    success(cli(&["generate-shares", path(&wrong), "3", "5"]));
    let candidate = dir.path().join("must-not-exist");
    assert!(!cli(&[
        "recover-key",
        path(&database),
        path(&common::verification_file(&database)),
        path(&candidate),
        path(&wrong.join("share-01.txt")),
        path(&wrong.join("share-02.txt")),
        path(&wrong.join("share-03.txt"))
    ])
    .status
    .success());
    assert!(!candidate.exists());
    assert!(!cli(&[
        "recover-key",
        path(&database),
        path(&common::verification_file(&database)),
        path(&candidate),
        path(&a),
        path(&a),
        path(&c)
    ])
    .status
    .success());
    assert!(!candidate.exists());
    assert!(!cli(&[
        "recover-key",
        path(&dir.path().join("missing.sqlite")),
        path(&common::verification_file(
            &dir.path().join("missing.sqlite")
        )),
        path(&candidate),
        path(&a),
        path(&b),
        path(&c)
    ])
    .status
    .success());
    assert!(!dir.path().join("missing.sqlite").exists());
    let link = dir.path().join("key-link");
    symlink(&key, &link).unwrap();
    assert!(!cli(&[
        "split-key",
        path(&link),
        path(&dir.path().join("no-share-dir")),
        "3",
        "5"
    ])
    .status
    .success());
    let database_link = dir.path().join("database-link");
    symlink(&database, &database_link).unwrap();
    assert!(!cli(&[
        "recover-key",
        path(&database_link),
        path(&common::verification_file(&database_link)),
        path(&candidate),
        path(&a),
        path(&b),
        path(&c)
    ])
    .status
    .success());
    assert!(!candidate.exists());
    fs::set_permissions(&a, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!cli(&[
        "recover-key",
        path(&database),
        path(&common::verification_file(&database)),
        path(&candidate),
        path(&a),
        path(&b),
        path(&c)
    ])
    .status
    .success());
    assert_eq!(fs::read(&database).unwrap(), before);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_operator_cli_submits_shares_resets_progress_and_reseals() {
    let dir = tempfile::Builder::new()
        .prefix("kl-quorum-")
        .tempdir_in("/tmp")
        .unwrap();
    let key = dir.path().join("key");
    private(&key, &[7; 32]);
    let token = dir.path().join("token");
    private(&token, b"quorum-cli-token-000000000000000000001");
    let shares = dir.path().join("shares");
    success(cli(&["split-key", path(&key), path(&shares), "3", "5"]));
    let socket = dir.path().join("operator.sock");
    let config = dir.path().join("operator.json");
    private(
        &config,
        serde_json::to_string(&json!({"operator_socket":socket,"operator_token_file":token}))
            .unwrap()
            .as_bytes(),
    );
    let registry = registry();
    let app = Arc::new(App {
        store: Store::sealed(
            &dir.path().join("db"),
            &registry,
            common::identity(&dir.path().join("db")),
        )
        .unwrap(),
        registry,
        principals: vec![],
        capacity: Arc::new(tokio::sync::Semaphore::new(4)),
        http_capacity: Arc::new(tokio::sync::Semaphore::new(4)),
        operation_lock: Default::default(),
        identities: Default::default(),
    });
    let policy = ManualUnseal::Shamir {
        threshold: 3,
        shares: 5,
        session_timeout_seconds: 600,
    };
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let router = operator::router(
        app,
        Arc::new(Operator::with_policy(&fs::read(&token).unwrap(), policy).unwrap()),
    );
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let status = success(cli(&["status", path(&config)]));
    assert_eq!(status["unseal_mode"], "shamir");
    assert!(!cli(&["unseal", path(&config), path(&key), "--initialize"])
        .status
        .success());
    let first = shares.join("share-01.txt");
    let state = success(cli(&[
        "unseal",
        path(&config),
        path(&first),
        "--initialize",
    ]));
    assert_eq!(state["unseal_progress"], 1);
    assert_eq!(state["sealed"], true);
    assert_eq!(
        success(cli(&["reset-unseal", path(&config)]))["unseal_progress"],
        0
    );
    for i in 1..=3 {
        let file = shares.join(format!("share-{i:02}.txt"));
        let state = success(cli(&["unseal", path(&config), path(&file), "--initialize"]));
        assert_eq!(state["sealed"], i != 3);
    }
    assert_eq!(success(cli(&["seal", path(&config)]))["sealed"], true);
    for i in [1, 3, 5] {
        let file = shares.join(format!("share-{i:02}.txt"));
        success(cli(&["unseal", path(&config), path(&file)]));
    }
    assert_eq!(success(cli(&["status", path(&config)]))["sealed"], false);
    let replacement = dir.path().join("replacement");
    success(cli(&["generate-shares", path(&replacement), "3", "5"]));
    let started = success(cli(&["rekey-start", path(&config)]));
    let saved_intent = dir.path().join("maintenance-session.json");
    private(&saved_intent, &serde_json::to_vec(&started).unwrap());
    assert_eq!(
        success(cli(&[
            "maintenance-outcome",
            path(&config),
            path(&saved_intent)
        ]))["outcome"],
        "unknown"
    );
    let id = started["maintenance"]["session_id"].as_str().unwrap();
    let intent = started["maintenance"]["intent_sha384"].as_str().unwrap();
    for (kind, directory) in [("current", &shares), ("replacement", &replacement)] {
        for i in 1..=3 {
            let file = directory.join(format!("share-{i:02}.txt"));
            success(cli(&[
                "maintenance-share",
                path(&config),
                id,
                intent,
                kind,
                path(&file),
            ]));
        }
    }
    assert_eq!(
        success(cli(&["maintenance-commit", path(&config), id, intent]))["hierarchy_generation"],
        2
    );
    success(cli(&["seal", path(&config)]));
    let committed = success(cli(&[
        "maintenance-outcome",
        path(&config),
        path(&saved_intent),
    ]));
    assert_eq!(committed["outcome"], "committed");
    assert_eq!(committed["receipt"]["generation"], 2);
    assert_eq!(success(cli(&["status", path(&config)]))["sealed"], true);
    for i in 1..=2 {
        let file = shares.join(format!("share-{i:02}.txt"));
        success(cli(&["unseal", path(&config), path(&file)]));
    }
    assert!(
        !cli(&["unseal", path(&config), path(&shares.join("share-03.txt"))])
            .status
            .success()
    );
    for i in 1..=3 {
        let file = replacement.join(format!("share-{i:02}.txt"));
        success(cli(&["unseal", path(&config), path(&file)]));
    }
    let started = success(cli(&["rotate-storage-start", path(&config)]));
    let id = started["maintenance"]["session_id"].as_str().unwrap();
    let intent = started["maintenance"]["intent_sha384"].as_str().unwrap();
    for i in 1..=3 {
        let file = replacement.join(format!("share-{i:02}.txt"));
        success(cli(&[
            "maintenance-share",
            path(&config),
            id,
            intent,
            "current",
            path(&file),
        ]));
    }
    assert_eq!(
        success(cli(&["maintenance-commit", path(&config), id, intent]))["storage_key_version"],
        2
    );
    let started = success(cli(&["rekey-start", path(&config)]));
    let cancelled_intent = dir.path().join("cancelled-session.json");
    private(&cancelled_intent, &serde_json::to_vec(&started).unwrap());
    let cancelled = success(cli(&[
        "maintenance-cancel",
        path(&config),
        started["maintenance"]["session_id"].as_str().unwrap(),
        started["maintenance"]["intent_sha384"].as_str().unwrap(),
    ]));
    assert_eq!(cancelled["cancellation"]["local_session_closed"], true);
    assert_eq!(cancelled["cancellation"]["targets"], json!([]));
    assert_eq!(
        success(cli(&[
            "maintenance-outcome",
            path(&config),
            path(&cancelled_intent)
        ]))["outcome"],
        "unknown"
    );
    let historical = success(cli(&[
        "maintenance-outcome",
        path(&config),
        path(&saved_intent),
    ]));
    assert_eq!(historical["outcome"], "committed");
    assert_eq!(historical["receipt"]["generation"], 2);
    let recovered = dir.path().join("verified-new-unseal");
    let failed = dir.path().join("old-unseal-rejected");
    let old_files: (Vec<_>, Vec<_>) = (
        (1..=3)
            .map(|i| shares.join(format!("share-{i:02}.txt")))
            .collect(),
        (1..=3)
            .map(|i| replacement.join(format!("share-{i:02}.txt")))
            .collect(),
    );
    assert!(!cli(&[
        "recover-key",
        path(&dir.path().join("db")),
        path(&common::verification_file(&dir.path().join("db"))),
        path(&failed),
        path(&old_files.0[0]),
        path(&old_files.0[1]),
        path(&old_files.0[2])
    ])
    .status
    .success());
    assert!(!failed.exists());
    success(cli(&[
        "recover-key",
        path(&dir.path().join("db")),
        path(&common::verification_file(&dir.path().join("db"))),
        path(&recovered),
        path(&old_files.1[0]),
        path(&old_files.1[1]),
        path(&old_files.1[2]),
    ]));
    assert_eq!(fs::metadata(&recovered).unwrap().len(), 32);
    server.abort();
    let _ = server.await;
}

#[test]
fn offline_recovery_uses_only_public_machine_trust_and_never_needs_its_private_key() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("keys.sqlite");
    let identity = common::identity(&database);
    let machine_config = common::config(&database);
    let verification = common::verification_file(&database);
    drop(Store::open(&database, Zeroizing::new([7; 32]), &registry(), identity).unwrap());
    let key = dir.path().join("unseal-key");
    private(&key, &[7; 32]);
    let shares = dir.path().join("shares");
    success(cli(&["split-key", path(&key), path(&shares), "3", "5"]));
    fs::remove_file(&machine_config.secret_key_file).unwrap();
    let output = dir.path().join("verified");
    success(cli(&[
        "recover-key",
        path(&database),
        path(&verification),
        path(&output),
        path(&shares.join("share-01.txt")),
        path(&shares.join("share-02.txt")),
        path(&shares.join("share-03.txt")),
    ]));
    assert_eq!(fs::read(&output).unwrap(), [7; 32]);
    assert!(!machine_config.secret_key_file.exists());
}
