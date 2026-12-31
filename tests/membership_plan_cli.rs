#![cfg(feature = "operator-cli")]
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::{Command, Output},
};

fn control(args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
    command.args(args);
    if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
        command.arg("--insecure-development");
    }
    command.output().unwrap()
}
fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn membership_plan_cli_is_offline_canonical_pinned_and_non_overwriting() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.json");
    let plan = dir.path().join("plan.json");
    fs::write(
        &input,
        json!({"version":1,"configuration":{"voters":[1,2,3],"learners":[],
        "voters_outgoing":[],"learners_next":[],"auto_leave":false},"retired_node_ids":[9],
        "action":{"operation":"admit-learner","node_id":4}})
        .to_string(),
    )
    .unwrap();
    let output = control(&["membership-plan", text(&input), text(&plan)]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["runtime_authorization"], "none");
    let digest = summary["plan_sha384"].as_str().unwrap();
    let original = fs::read(&plan).unwrap();
    assert_eq!(
        fs::metadata(&plan).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let decoded: Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(decoded["configuration"]["learners"], json!([4]));
    assert!(control(&["membership-plan-verify", text(&plan), digest])
        .status
        .success());
    assert!(
        !control(&["membership-plan-verify", text(&plan), &"0".repeat(96)])
            .status
            .success()
    );
    assert!(!control(&["membership-plan", text(&input), text(&plan)])
        .status
        .success());
    assert_eq!(fs::read(&plan).unwrap(), original);
    let link = dir.path().join("link");
    symlink(&plan, &link).unwrap();
    assert!(!control(&["membership-plan-verify", text(&link), digest])
        .status
        .success());
    let mut tampered = decoded;
    tampered["retired_node_ids"] = json!([]);
    fs::write(&plan, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(!control(&["membership-plan-verify", text(&plan), digest])
        .status
        .success());
}
