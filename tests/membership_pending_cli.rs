#![cfg(feature = "operator-cli")]
//! Wire-contract checks use a bounded local mock. Human authorization and real
//! quorum behavior are exercised separately by the real-voter library cases.
use pqc_service::{
    cluster::{
        authority::{
            approvals::{Context, Intent, PendingProgress},
            successor::{Candidate, Chain, Proposal},
            FoundingRoot, Preparation,
        },
        membership_planning::Input,
        Config, Peer,
    },
    integrity::{Purpose, TrustedKeys},
};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::{Command, Output},
    time::{Duration, Instant},
};

fn candidate(directory: &Path) -> Candidate {
    let scope = "membership-pending-cli";
    let materials = (1..=4)
        .map(|id| pqc_service::integrity::generate(scope, id).unwrap())
        .collect::<Vec<_>>();
    let recipient = pqc_service::audit::Recipient::generate().unwrap();
    let private = directory.join("joining-private.json");
    let trust = directory.join("joining-trust.json");
    let recipient_file = directory.join("joining-recipient.json");
    std::fs::write(&private, materials[3].secret_document()).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        &trust,
        serde_json::to_vec(&TrustedKeys {
            version: 1,
            scope: scope.into(),
            keys: vec![materials[3].public.clone()],
        })
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        &recipient_file,
        recipient.recipient.public_document().unwrap(),
    )
    .unwrap();
    std::fs::write(
        directory.join("joining-config.json"),
        serde_json::to_vec(&pqc_service::integrity::Config {
            scope: scope.into(),
            node_id: 4,
            secret_key_file: private,
            trusted_keys_file: trust,
            audit_recipient_file: recipient_file,
        })
        .unwrap(),
    )
    .unwrap();
    let mut keys = TrustedKeys {
        version: 1,
        scope: scope.into(),
        keys: materials.iter().map(|m| m.public.clone()).collect(),
    };
    let mut joining = keys.keys.pop().unwrap();
    joining.purposes = Some(
        [
            Purpose::RaftEntry,
            Purpose::RaftHardState,
            Purpose::StateManifest,
            Purpose::Snapshot,
            Purpose::LocalAudit,
            Purpose::LocalAuditState,
            Purpose::AuditEvent,
            Purpose::MembershipPossession,
        ]
        .into(),
    );
    let cluster = Config {
        authority: None,
        cluster_id: scope.into(),
        node_id: 1,
        listen: "127.0.0.1:10001".parse().unwrap(),
        directory: directory.join("uncreated-state"),
        certificate_file: directory.join("unopened-cert"),
        private_key_file: directory.join("unopened-key"),
        ca_file: directory.join("unopened-ca"),
        peers: (1..=3)
            .map(|id| Peer {
                id,
                address: format!("127.0.0.1:{}", 10000 + id),
                server_name: "localhost".into(),
                certificate_sha384: format!("{id:096x}"),
                additional_certificate_sha384: vec![],
            })
            .collect(),
    };
    let root = FoundingRoot::prepare(Preparation {
        version: 1,
        cluster,
        founding_keys: keys,
        identity_policy_sha384: "a".repeat(96),
        minimum_distinct_approvers: 2,
    })
    .unwrap();
    let effective = Chain::founding(root.clone())
        .unwrap()
        .verify(&root.summary().unwrap().root_sha384)
        .unwrap();
    let plan=Input::parse(br#"{"version":1,"configuration":{"voters":[1,2,3],"learners":[],"voters_outgoing":[],"learners_next":[],"auto_leave":false},"retired_node_ids":[],"action":{"operation":"admit-learner","node_id":4}}"#).unwrap().prepare().unwrap();
    let mut members = effective.status().unwrap()["authority"]["members"]
        .as_array()
        .unwrap()
        .clone();
    members.push(json!({"node_id":4,"role":"learner","address":"127.0.0.1:10004","server_name":"localhost","certificate_sha384":[format!("{:096x}",4)],"machine_key_id":joining.key_id,"admission_instance_id":format!("{:032x}",4)}));
    let mut keys: TrustedKeys = serde_json::from_slice(&effective.encode_trust().unwrap()).unwrap();
    keys.keys.push(joining);
    let proposal: Proposal = serde_json::from_value(
        json!({"version":1,"plan":plan,"members":members,"active_keys":keys}),
    )
    .unwrap();
    effective.prepare(proposal).unwrap()
}
fn pending(candidate: &Candidate) -> PendingProgress {
    let context = Context {
        cluster_id: "membership-pending-cli".into(),
        root_sha384: "a".repeat(96),
        membership_sha384: "b".repeat(96),
        membership_revision: 0,
        machine_key_epoch: 0,
        configuration_index: 0,
        predecessor_configuration_sha384: candidate
            .plan()
            .predecessor_configuration_sha384()
            .unwrap(),
        target_authority_sha384: candidate.digest().unwrap(),
        identity_policy_sha384: "c".repeat(96),
        authorization_generation: 0,
        hierarchy_generation: 1,
        seal_epoch: 1,
        minimum_distinct_approvers: 2,
    };
    let intent = Intent::prepare(context, candidate.plan().clone()).unwrap();
    PendingProgress {
        operation_id: intent.operation_id().into(),
        intent_sha384: intent.digest().unwrap(),
        intent,
        operators: vec!["operator-1".into(), "operator-2".into()],
        approval_count: 2,
        required_approvals: 2,
        approval_quorum_met: true,
        locally_valid: true,
        leadership_term: 3,
        expires_in_seconds: 590,
        snapshot: "node_local_pending".into(),
        authorization_freshness: "not_revalidated_against_consensus".into(),
        commit_available: false,
    }
}
fn exchange(
    directory: &Path,
    args: &[&str],
    route: &str,
    expected: Option<Value>,
    reply: Value,
) -> Output {
    exchange_status(directory, args, route, expected, reply, 200)
}
fn exchange_status(
    directory: &Path,
    args: &[&str],
    route: &str,
    expected: Option<Value>,
    reply: Value,
    status: u16,
) -> Output {
    let socket = directory.join("operator.sock");
    let config = directory.join("operator.json");
    let token = directory.join("token");
    let _ = std::fs::remove_file(&socket);
    std::fs::write(&token, "x".repeat(40)).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(
        &config,
        serde_json::to_vec(&json!({"operator_socket":socket,"operator_token_file":token})).unwrap(),
    )
    .unwrap();
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let route = route.to_string();
    let server = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until, "client never connected");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("{e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = vec![];
        let mut chunk = [0; 4096];
        let split = loop {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0);
            bytes.extend_from_slice(&chunk[..read]);
            assert!(bytes.len() < 270336);
            if let Some(index) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                break index + 4;
            }
        };
        let header = std::str::from_utf8(&bytes[..split]).unwrap();
        assert!(header.starts_with(&format!(
            "{} /v1/system/{route} HTTP/1.1",
            if expected.is_some() { "POST" } else { "GET" }
        )));
        let length = header
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.trim().parse::<usize>().unwrap())
            .unwrap_or(0);
        while bytes.len() < split + length {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0);
            bytes.extend_from_slice(&chunk[..read]);
            assert!(bytes.len() < 270336);
        }
        if let Some(expected) = expected {
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes[split..split + length]).unwrap(),
                expected
            );
        }
        let body = serde_json::to_vec(&reply).unwrap();
        write!(stream,"HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
        stream.write_all(&body).unwrap();
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
    command.arg(args[0]).arg(&config).args(&args[1..]);
    if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
        command.arg("--insecure-development");
    }
    let output = command.output().unwrap();
    server.join().unwrap();
    output
}
#[test]
fn pending_membership_cli_binds_exact_requests_and_refuses_misleading_successes() {
    let dir = tempfile::tempdir().unwrap();
    let candidate = candidate(dir.path());
    let progress = pending(&candidate);
    progress.validate().unwrap();
    let file = dir.path().join("candidate.json");
    std::fs::write(&file, candidate.encode().unwrap()).unwrap();
    let reply = json!({"api_version":"v1","pending":progress,"online_changes_available":false,"online_actions":[]});
    let output = exchange(
        dir.path(),
        &["membership-start", file.to_str().unwrap()],
        "cluster/membership/start",
        Some(json!({"candidate":candidate})),
        reply.clone(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed["pending"]["commit_available"], false);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(&"x".repeat(40)));
    assert!(exchange(
        dir.path(),
        &["membership-pending"],
        "cluster/membership/pending",
        None,
        reply.clone()
    )
    .status
    .success());
    let selection =
        json!({"operation_id":progress.operation_id,"intent_sha384":progress.intent_sha384});
    assert!(exchange(
        dir.path(),
        &[
            "membership-approve",
            &progress.operation_id,
            &progress.intent_sha384
        ],
        "cluster/membership/approve",
        Some(selection.clone()),
        reply.clone()
    )
    .status
    .success());
    let changed = json!({"api_version":"v1","pending":pending(&candidate),"online_changes_available":false,"online_actions":[]});
    assert!(!exchange(
        dir.path(),
        &[
            "membership-approve",
            &progress.operation_id,
            &progress.intent_sha384
        ],
        "cluster/membership/approve",
        Some(selection.clone()),
        changed
    )
    .status
    .success());
    let mut misleading = reply.clone();
    misleading["pending"]["commit_available"] = true.into();
    assert!(!exchange(
        dir.path(),
        &["membership-pending"],
        "cluster/membership/pending",
        None,
        misleading
    )
    .status
    .success());
    assert!(!exchange(
        dir.path(),
        &[
            "membership-cancel",
            &progress.operation_id,
            &progress.intent_sha384
        ],
        "cluster/membership/cancel",
        Some(selection.clone()),
        reply
    )
    .status
    .success());
    assert!(exchange(
        dir.path(),
        &[
            "membership-cancel",
            &progress.operation_id,
            &progress.intent_sha384
        ],
        "cluster/membership/cancel",
        Some(selection),
        json!({"api_version":"v1","pending":null,"online_changes_available":false,"online_actions":[]})
    )
    .status
    .success());
}

#[test]
fn live_membership_cli_keeps_submission_distinct_from_committed_outcomes() {
    use sha2::{Digest, Sha384};
    let dir = tempfile::tempdir().unwrap();
    let candidate = candidate(dir.path());
    let progress = pending(&candidate);
    let id = progress.operation_id;
    let intent = progress.intent_sha384;
    let signer = pqc_service::integrity::Identity::load_configuration(
        &dir.path().join("joining-config.json"),
    )
    .unwrap();
    let proof = candidate.possession(&signer).unwrap();
    let file = dir.path().join("possession.json");
    std::fs::write(&file, serde_json::to_vec(&proof).unwrap()).unwrap();
    let commit_request = json!({"operation_id":id,"intent_sha384":intent,"possession":proof});
    let accepted = json!({"api_version":"v1","operation_id":id,"intent_sha384":intent,"state":"proposal_accepted","commit_confirmed":false,"membership_submission":{"term":4,"index":8},"absence_proves_rollback":false});
    let commit_args = [
        "membership-commit",
        id.as_str(),
        intent.as_str(),
        file.to_str().unwrap(),
    ];
    let output = exchange_status(
        dir.path(),
        &commit_args,
        "cluster/membership/commit",
        Some(commit_request.clone()),
        accepted.clone(),
        202,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["commit_confirmed"],
        false
    );
    for (field, value) in [
        ("operation_id", json!("a".repeat(96))),
        ("commit_confirmed", json!(true)),
        ("state", json!("committed")),
        ("absence_proves_rollback", json!(true)),
    ] {
        let mut bad = accepted.clone();
        bad[field] = value;
        assert!(!exchange_status(
            dir.path(),
            &commit_args,
            "cluster/membership/commit",
            Some(commit_request.clone()),
            bad,
            202
        )
        .status
        .success());
    }
    let mut unknown = accepted;
    unknown["state"] = "outcome_unknown".into();
    unknown["membership_submission"] = Value::Null;
    assert!(!exchange_status(
        dir.path(),
        &commit_args,
        "cluster/membership/commit",
        Some(commit_request),
        unknown,
        202
    )
    .status
    .success());
    let selection = json!({"operation_id":id,"intent_sha384":intent});
    let outcome_args = ["membership-outcome", id.as_str(), intent.as_str()];
    let absent = json!({"api_version":"v1","operation_id":id,"intent_sha384":intent,"state":"not_observed","snapshot":"majority_synchronized_local","membership_receipt":null,"absence_proves_rollback":false});
    assert!(exchange(
        dir.path(),
        &outcome_args,
        "cluster/membership/outcome",
        Some(selection.clone()),
        absent.clone()
    )
    .status
    .success());
    let mut bad = absent.clone();
    bad["state"] = "committed".into();
    assert!(!exchange(
        dir.path(),
        &outcome_args,
        "cluster/membership/outcome",
        Some(selection.clone()),
        bad
    )
    .status
    .success());

    // A structurally bound receipt fixture checks CLI interchange only. The
    // real-voter cases separately establish durable application and signatures.
    let limits = pqc_service::audit_outbox::Limits::default();
    #[derive(serde::Serialize)]
    struct Stamp {
        sequence: u64,
        digest: String,
    }
    let before = Stamp {
        sequence: 2,
        digest: "b".repeat(96),
    };
    let record = "c".repeat(96);
    let audit = "d".repeat(96);
    let mut frame = b"keyloom:membership-application-request:v1\0".to_vec();
    frame.extend(serde_json::to_vec(&(1u32, &before, &record, &audit, 1u64, limits)).unwrap());
    let request_sha384 = Sha384::digest(frame)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let receipt = json!({"version":1,"operation_id":id,"intent_sha384":intent,"candidate_sha384":"e".repeat(96),"record_sha384":record,"root_sha384":"a".repeat(96),"revision":1,"applied_index":8,"raft_term":4,"application_version":1,"state_sequence":3,"audit_sequence":1,"audit_sha384":audit,"before":before,"limits":limits,"request_sha384":request_sha384});
    let mut committed = absent;
    committed["state"] = "committed".into();
    committed["membership_receipt"] = receipt;
    assert!(exchange(
        dir.path(),
        &outcome_args,
        "cluster/membership/outcome",
        Some(selection.clone()),
        committed.clone()
    )
    .status
    .success());
    committed["membership_receipt"]["intent_sha384"] = "f".repeat(96).into();
    assert!(!exchange(
        dir.path(),
        &outcome_args,
        "cluster/membership/outcome",
        Some(selection),
        committed
    )
    .status
    .success());
}

#[test]
fn membership_possession_cli_pins_candidate_and_preserves_existing_output() {
    let dir = tempfile::tempdir().unwrap();
    let candidate = candidate(dir.path());
    let input = dir.path().join("candidate.json");
    std::fs::write(&input, candidate.encode().unwrap()).unwrap();
    let config = dir.path().join("joining-config.json");
    let output = dir.path().join("proof.json");
    let command = |digest: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-control"));
        command.args([
            "membership-possession",
            input.to_str().unwrap(),
            digest,
            config.to_str().unwrap(),
            output.to_str().unwrap(),
        ]);
        if std::env::var("KEYLOOM_REQUIRE_HARDENING").as_deref() != Ok("1") {
            command.arg("--insecure-development");
        }
        command.output().unwrap()
    };
    assert!(!command(&"a".repeat(96)).status.success());
    assert!(!output.exists());
    let result = command(&candidate.digest().unwrap());
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let bytes = std::fs::read(&output).unwrap();
    assert_eq!(
        std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let signer = pqc_service::integrity::Identity::load_configuration(&config).unwrap();
    let proof = pqc_service::integrity::Proof::load(&output).unwrap();
    let mut frame = b"keyloom:membership-possession:v1\0".to_vec();
    frame.extend(candidate.digest().unwrap().as_bytes());
    signer
        .verify_current(Purpose::MembershipPossession, 1, &frame, &proof)
        .unwrap();
    assert!(!command(&candidate.digest().unwrap()).status.success());
    assert_eq!(bytes, std::fs::read(output).unwrap());
    let secret = std::fs::read(dir.path().join("joining-private.json")).unwrap();
    let secret: Value = serde_json::from_slice(&secret).unwrap();
    assert!(
        !String::from_utf8_lossy(&result.stdout).contains(secret["secret_key"].as_str().unwrap())
    );
}
