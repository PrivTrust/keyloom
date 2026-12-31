#![cfg(feature = "operator-cli")]

use pqc_service::{
    cluster::{Config, Peer},
    integrity::TrustedKeys,
};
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
fn founding_root_cli_is_public_only_pinned_private_and_non_overwriting() {
    let directory = tempfile::tempdir().unwrap();
    let scope = "root-cli-test";
    let generated = (1..=3)
        .map(|id| pqc_service::integrity::generate(scope, id).unwrap())
        .collect::<Vec<_>>();
    let keys = TrustedKeys {
        version: 1,
        scope: scope.into(),
        keys: generated
            .iter()
            .map(|material| material.public.clone())
            .collect(),
    };
    let cluster = Config {
        authority: None,
        cluster_id: scope.into(),
        node_id: 1,
        listen: "127.0.0.1:10001".parse().unwrap(),
        directory: directory.path().join("uncreated-state"),
        certificate_file: directory.path().join("unopened-certificate"),
        private_key_file: directory.path().join("unopened-private-key"),
        ca_file: directory.path().join("unopened-ca"),
        peers: (1..=3)
            .map(|id| Peer {
                id,
                address: format!("127.0.0.1:{}", 10000 + id),
                server_name: format!("node-{id}.invalid"),
                certificate_sha384: format!("{id:096x}"),
                additional_certificate_sha384: vec![],
            })
            .collect(),
    };
    let input = directory.path().join("input.json");
    fs::write(&input,serde_json::to_vec(&serde_json::json!({"version":1,"cluster":cluster,"founding_keys":keys,"identity_policy_sha384":"a".repeat(96),"minimum_distinct_approvers":2})).unwrap()).unwrap();
    fs::set_permissions(&input, fs::Permissions::from_mode(0o600)).unwrap();
    let document = directory.path().join("root.json");
    let output = control(&["membership-root-prepare", text(&input), text(&document)]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["runtime_installation"], "not_checked");
    assert_eq!(summary["minimum_distinct_approvers"], 2);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("public_key"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("secret_key"));
    assert!(!cluster.directory.exists());
    assert!(!cluster.private_key_file.exists());
    assert_eq!(
        fs::metadata(&document).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let before = fs::read(&document).unwrap();
    let pin = summary["root_sha384"].as_str().unwrap();
    let verified = control(&["membership-root-verify", text(&document), pin]);
    assert!(verified.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&verified.stdout).unwrap(),
        summary
    );
    let trust_file = directory.path().join("explicit-trust.json");
    let exported = control(&[
        "membership-root-export-trust",
        text(&document),
        pin,
        text(&trust_file),
    ]);
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let trust: TrustedKeys = serde_json::from_slice(&fs::read(&trust_file).unwrap()).unwrap();
    assert!(trust.keys.iter().all(|key| key.purposes.is_some()));
    pqc_service::integrity::Trust::load(scope, &trust_file).unwrap();
    assert_eq!(
        fs::metadata(&trust_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!control(&[
        "membership-root-export-trust",
        text(&document),
        pin,
        text(&trust_file)
    ])
    .status
    .success());
    assert!(
        !control(&["membership-root-verify", text(&document), &"0".repeat(96)])
            .status
            .success()
    );
    assert!(
        !control(&["membership-root-prepare", text(&input), text(&document)])
            .status
            .success()
    );
    assert_eq!(before, fs::read(&document).unwrap());
    let alias = directory.path().join("root-link");
    symlink(&document, &alias).unwrap();
    assert!(!control(&["membership-root-verify", text(&alias), pin])
        .status
        .success());
    assert!(
        !control(&["membership-root-prepare", text(&input), text(&alias)])
            .status
            .success()
    );
    assert_eq!(before, fs::read(&document).unwrap());
    // Public preparation verifies the rooted predecessor but never installs a
    // successor or opens the nonexistent machine credentials above.
    let chain = directory.path().join("chain.json");
    let initialized = control(&[
        "membership-chain-initialize",
        text(&document),
        pin,
        text(&chain),
    ]);
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&initialized.stdout).unwrap();
    assert_eq!(status["runtime_authorization"], "none");
    assert_eq!(status["authority"]["format"], 2);
    assert_eq!(status["authority"]["revision"], 0);
    assert!(control(&["membership-chain-verify", text(&chain), pin])
        .status
        .success());
    assert!(
        !control(&["membership-chain-verify", text(&chain), &"0".repeat(96)])
            .status
            .success()
    );
    assert!(!control(&[
        "membership-chain-initialize",
        text(&document),
        pin,
        text(&chain)
    ])
    .status
    .success());
    let root_value: serde_json::Value = serde_json::from_slice(&before).unwrap();
    let plan=pqc_service::cluster::membership_planning::Input::parse(&serde_json::to_vec(&serde_json::json!({
        "version":1,"configuration":root_value["configuration"],"retired_node_ids":[],"action":{"operation":"admit-learner","node_id":4}
    })).unwrap()).unwrap().prepare().unwrap();
    let mut learner = pqc_service::integrity::generate(scope, 4).unwrap().public;
    use pqc_service::integrity::Purpose;
    learner.purposes = Some(
        [
            Purpose::RaftEntry,
            Purpose::StateManifest,
            Purpose::Snapshot,
            Purpose::LocalAudit,
            Purpose::LocalAuditState,
            Purpose::AuditEvent,
            Purpose::MembershipPossession,
        ]
        .into_iter()
        .collect(),
    );
    let mut members = root_value["descriptors"].as_array().unwrap().clone();
    members.push(serde_json::json!({"node_id":4,"role":"learner","address":"127.0.0.1:10004","server_name":"node-4.invalid",
        "certificate_sha384":[format!("{:096x}",4)],"machine_key_id":learner.key_id}));
    let mut active_keys = trust.clone();
    active_keys.keys.push(learner);
    let proposal = directory.path().join("proposal.json");
    let value =
        serde_json::json!({"version":1,"plan":plan,"members":members,"active_keys":active_keys});
    fs::write(&proposal, serde_json::to_vec(&value).unwrap()).unwrap();
    let candidate = directory.path().join("candidate.json");
    let prepared = control(&[
        "membership-successor-prepare",
        text(&chain),
        pin,
        text(&proposal),
        text(&candidate),
    ]);
    assert!(
        prepared.status.success(),
        "{}",
        String::from_utf8_lossy(&prepared.stderr)
    );
    let candidate_summary: serde_json::Value = serde_json::from_slice(&prepared.stdout).unwrap();
    let candidate_pin = candidate_summary["candidate_sha384"].as_str().unwrap();
    assert_eq!(candidate_summary["runtime_authorization"], "none");
    assert_eq!(
        fs::metadata(&candidate).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let candidate_before = fs::read(&candidate).unwrap();
    assert!(control(&[
        "membership-successor-verify",
        text(&chain),
        pin,
        text(&candidate),
        candidate_pin
    ])
    .status
    .success());
    assert!(!control(&[
        "membership-successor-verify",
        text(&chain),
        pin,
        text(&candidate),
        &"0".repeat(96)
    ])
    .status
    .success());
    assert!(!control(&[
        "membership-successor-prepare",
        text(&chain),
        pin,
        text(&proposal),
        text(&candidate)
    ])
    .status
    .success());
    assert_eq!(fs::read(&candidate).unwrap(), candidate_before);
    let mut broad = value;
    broad["active_keys"]["keys"][3]["purposes"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("trust-transition"));
    fs::write(&proposal, serde_json::to_vec(&broad).unwrap()).unwrap();
    let refused = directory.path().join("refused-candidate.json");
    assert!(!control(&[
        "membership-successor-prepare",
        text(&chain),
        pin,
        text(&proposal),
        text(&refused)
    ])
    .status
    .success());
    assert!(!refused.exists());
    assert!(!cluster.directory.exists());
    assert!(!cluster.private_key_file.exists());
    // The real daemon must reject a permission-widening fallback before opening
    // application state, even though the signing key material itself matches.
    let private = directory.path().join("machine-private.json");
    let unrestricted = directory.path().join("unrestricted-trust.json");
    let recipient = directory.path().join("audit-recipient.json");
    fs::write(&private, generated[0].secret_document()).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    for (path, bytes) in [
        (&unrestricted, serde_json::to_vec(&keys).unwrap()),
        (
            &recipient,
            pqc_service::audit::Recipient::generate()
                .unwrap()
                .recipient
                .public_document()
                .unwrap(),
        ),
    ] {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut rooted = cluster.clone();
    rooted.authority = Some(pqc_service::cluster::authority::Pin {
        document_file: document.clone(),
        root_sha384: pin.into(),
    });
    let database = directory.path().join("never-opened.sqlite");
    let mut service: serde_json::Value =
        serde_json::from_str(include_str!("../config/example.json")).unwrap();
    service["cluster"] = serde_json::to_value(rooted).unwrap();
    service["database"] = serde_json::json!(database);
    service["socket"] = serde_json::json!(directory.path().join("never-bound.sock"));
    service["operator_socket"] =
        serde_json::json!(directory.path().join("never-bound-operator.sock"));
    service["integrity"] = serde_json::json!({"scope":scope,"node_id":1,"secret_key_file":private,"trusted_keys_file":unrestricted,"audit_recipient_file":recipient});
    let config = directory.path().join("service.json");
    fs::write(&config, serde_json::to_vec(&service).unwrap()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-service"));
    command.arg(&config).arg("--bootstrap-raft");
    if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
        command.arg("--insecure-development");
    }
    let refused = command.output().unwrap();
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("founding authority requires its exact explicit public trust"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(!database.exists());
    assert!(!cluster.directory.exists());
}
