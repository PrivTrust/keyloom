#![cfg(feature = "operator-cli")]

use pqc_service::integrity::{
    rollover::{Bundle, PURPOSES},
    Config, Trust, TrustedKeys, VersionRange,
};
use std::{os::unix::fs::PermissionsExt, path::Path, process::Command};

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-control"))
        .args(args)
        .arg("--insecure-development")
        .output()
        .unwrap()
}
fn success(args: &[&str]) -> serde_json::Value {
    let output = run(args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn write<T: serde::Serialize>(path: &Path, value: &T) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn node_local_preparation_is_non_overwriting_public_and_does_not_activate_runtime_trust() {
    let root = tempfile::tempdir().unwrap();
    let old = root.path().join("old");
    let new = root.path().join("new");
    let recipient = root.path().join("recipient");
    success(&["generate-machine-identity", text(&old), "rollover-cli", "1"]);
    success(&["generate-machine-identity", text(&new), "rollover-cli", "1"]);
    success(&["generate-audit-recipient", text(&recipient)]);
    let old_file = old.join("machine-trust.json");
    let new_file = new.join("machine-trust.json");
    let old_trust: TrustedKeys =
        serde_json::from_slice(&std::fs::read(&old_file).unwrap()).unwrap();
    let new_trust: TrustedKeys =
        serde_json::from_slice(&std::fs::read(&new_file).unwrap()).unwrap();
    let anchor = Bundle::new(old_trust.clone())
        .unwrap()
        .anchor_digest()
        .unwrap();
    let mut next = old_trust.clone();
    next.keys[0].active = false;
    next.keys[0].bounds = PURPOSES
        .into_iter()
        .map(|p| {
            (
                p,
                VersionRange {
                    from: 0,
                    through: Some(1000),
                },
            )
        })
        .collect();
    next.keys.extend(new_trust.keys);
    let next_file = root.path().join("next.json");
    write(&next_file, &next);
    let old_config = root.path().join("old-config.json");
    let new_config = root.path().join("new-config.json");
    for (config, directory, trust) in [
        (&old_config, &old, &old_file),
        (&new_config, &new, &next_file),
    ] {
        write(
            config,
            &Config {
                scope: "rollover-cli".into(),
                node_id: 1,
                secret_key_file: directory.join("machine-private.json"),
                trusted_keys_file: trust.to_owned(),
                audit_recipient_file: recipient.join("audit-recipient-public.json"),
            },
        );
    }
    let genesis = root.path().join("genesis-bundle.json");
    let initialized = success(&["machine-rollover-init", text(&old_file), text(&genesis)]);
    assert_eq!(initialized["original_anchor_sha384"], anchor);
    assert_eq!(initialized["result"], "prepared_not_activated");
    let before = std::fs::read(&genesis).unwrap();
    assert!(
        !run(&["machine-rollover-init", text(&old_file), text(&genesis)])
            .status
            .success()
    );
    assert_eq!(std::fs::read(&genesis).unwrap(), before);
    let draft = root.path().join("draft.json");
    success(&[
        "machine-rollover-plan",
        text(&genesis),
        &anchor,
        text(&next_file),
        text(&draft),
    ]);
    let old_proof = root.path().join("old-proof.json");
    let new_proof = root.path().join("new-proof.json");
    let forbidden = root.path().join("wrong-role.json");
    assert!(!run(&[
        "machine-rollover-endorse",
        text(&genesis),
        &anchor,
        text(&draft),
        text(&old_config),
        "successor",
        text(&forbidden)
    ])
    .status
    .success());
    assert!(!forbidden.exists());
    success(&[
        "machine-rollover-endorse",
        text(&genesis),
        &anchor,
        text(&draft),
        text(&old_config),
        "previous",
        text(&old_proof),
    ]);
    success(&[
        "machine-rollover-endorse",
        text(&genesis),
        &anchor,
        text(&draft),
        text(&new_config),
        "successor",
        text(&new_proof),
    ]);
    let output = root.path().join("approved.json");
    assert!(!run(&[
        "machine-rollover-finish",
        text(&genesis),
        &anchor,
        text(&draft),
        text(&output),
        text(&old_proof)
    ])
    .status
    .success());
    assert!(!output.exists());
    assert!(!run(&[
        "machine-rollover-finish",
        text(&genesis),
        &anchor,
        text(&draft),
        text(&output),
        text(&old_proof),
        text(&old_proof)
    ])
    .status
    .success());
    assert!(!output.exists());
    let symlink = root.path().join("symlink-proof.json");
    std::os::unix::fs::symlink(&new_proof, &symlink).unwrap();
    assert!(!run(&[
        "machine-rollover-finish",
        text(&genesis),
        &anchor,
        text(&draft),
        text(&output),
        text(&old_proof),
        text(&symlink)
    ])
    .status
    .success());
    assert!(!output.exists());
    let completed = success(&[
        "machine-rollover-finish",
        text(&genesis),
        &anchor,
        text(&draft),
        text(&output),
        text(&old_proof),
        text(&new_proof),
    ]);
    assert_eq!(completed["result"], "prepared_not_activated");
    assert_eq!(completed["epoch"], 1);
    assert_ne!(completed["current_trust_sha384"], anchor);
    let inspect = success(&["machine-rollover-inspect", text(&output), &anchor]);
    assert_eq!(inspect["result"], "verified_not_activated");
    assert_eq!(
        inspect["current_trust_sha384"],
        completed["current_trust_sha384"]
    );
    assert!(
        !run(&["machine-rollover-inspect", text(&output), &"0".repeat(96)])
            .status
            .success()
    );
    let approved = std::fs::read(&output).unwrap();
    assert!(!run(&[
        "machine-rollover-finish",
        text(&genesis),
        &anchor,
        text(&draft),
        text(&output),
        text(&old_proof),
        text(&new_proof)
    ])
    .status
    .success());
    assert_eq!(std::fs::read(&output).unwrap(), approved);
    let identity = std::sync::Arc::new(
        pqc_service::integrity::Identity::load_configuration(&old_config).unwrap(),
    );
    let registry: pqc_service::profile::Registry = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap();
    let database = root.path().join("inspection.sqlite");
    let store = pqc_service::store::Store::sealed(&database, &registry, identity.clone()).unwrap();
    store
        .audit(&serde_json::json!({"operation":"seal"}))
        .unwrap();
    drop(store);
    let plan = pqc_service::integrity::inspection::Plan {
        version: 2,
        scopes: vec![pqc_service::integrity::inspection::Scope {
            bundle_file: genesis.clone(),
            original_anchor_sha384: anchor.clone(),
            successor_bundle_file: None,
            recipient_id: identity.audit_recipient().id().into(),
        }],
        artifacts: vec![pqc_service::integrity::inspection::Artifact::Service {
            database: database.clone(),
            scope: "rollover-cli".into(),
            node_id: 1,
            raft: None,
        }],
    };
    let plan_file = root.path().join("inspection-plan.json");
    write(&plan_file, &plan);
    let report_file = root.path().join("inspection-report.json");
    // A public inspection must still work with the machine private files absent.
    for directory in [&old, &new] {
        std::fs::rename(
            directory.join("machine-private.json"),
            directory.join("machine-private.absent"),
        )
        .unwrap();
    }
    let inspected = success(&[
        "machine-rollover-scan",
        text(&plan_file),
        text(&report_file),
    ]);
    assert_eq!(inspected["coverage"], "declared-artifacts-only");
    assert_eq!(
        inspected["result"],
        "verified_declared_artifacts_not_activated"
    );
    let report = std::fs::read(&report_file).unwrap();
    assert!(!run(&[
        "machine-rollover-scan",
        text(&plan_file),
        text(&report_file)
    ])
    .status
    .success());
    assert_eq!(std::fs::read(&report_file).unwrap(), report);
    let blocked = root.path().join("blocked-report.json");
    let sidecar = std::path::PathBuf::from(format!("{}-journal", database.display()));
    write(&sidecar, &"unclean");
    assert!(
        !run(&["machine-rollover-scan", text(&plan_file), text(&blocked)])
            .status
            .success()
    );
    assert!(!blocked.exists());
    std::fs::remove_file(sidecar).unwrap();
    for directory in [&old, &new] {
        std::fs::rename(
            directory.join("machine-private.absent"),
            directory.join("machine-private.json"),
        )
        .unwrap();
    }
    // Deployment loaders intentionally do not accept prepared bundles yet.
    assert!(Trust::load("rollover-cli", &output).is_err());
    assert!(Trust::load("rollover-cli", &old_file).is_ok());
    for path in [&genesis, &draft, &old_proof, &new_proof, &output] {
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let bytes = std::fs::read(path).unwrap();
        let encoded = String::from_utf8_lossy(&bytes);
        assert!(!encoded.contains("secret_key"));
        for directory in [&old, &new] {
            let private: serde_json::Value = serde_json::from_slice(
                &std::fs::read(directory.join("machine-private.json")).unwrap(),
            )
            .unwrap();
            assert!(!encoded.contains(private["secret_key"].as_str().unwrap()));
        }
    }
    assert_eq!(std::fs::read(&genesis).unwrap(), before);
}
