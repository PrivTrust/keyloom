#![cfg(feature = "operator-cli")]

use std::{os::unix::fs::PermissionsExt, path::Path, process::Command};

fn control(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-control"))
        .args(args)
        .arg("--insecure-development")
        .output()
        .unwrap()
}

fn generate(path: &Path, scope: &str, node: &str) {
    let result = control(&[
        "generate-machine-identity",
        path.to_str().unwrap(),
        scope,
        node,
    ]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let private = std::fs::read(path.join("machine-private.json")).unwrap();
    let private: serde_json::Value = serde_json::from_slice(&private).unwrap();
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(!output.contains(private["secret_key"].as_str().unwrap()));
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for name in ["machine-private.json", "machine-trust.json"] {
        assert_eq!(
            std::fs::metadata(path.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let before = std::fs::read(path.join("machine-private.json")).unwrap();
    assert!(!control(&[
        "generate-machine-identity",
        path.to_str().unwrap(),
        scope,
        node
    ])
    .status
    .success());
    assert_eq!(
        before,
        std::fs::read(path.join("machine-private.json")).unwrap()
    );
}

#[test]
fn explicit_machine_provisioning_is_private_non_overwriting_and_scope_checked() {
    let dir = tempfile::tempdir().unwrap();
    let one = dir.path().join("one");
    let two = dir.path().join("two");
    let other = dir.path().join("other");
    generate(&one, "deployment-a", "1");
    generate(&two, "deployment-a", "2");
    generate(&other, "deployment-b", "3");
    let output = dir.path().join("cluster.json");
    let first = one.join("machine-trust.json");
    let second = two.join("machine-trust.json");
    let different = other.join("machine-trust.json");
    let merge = |a: &Path, b: &Path| {
        control(&[
            "merge-machine-trust",
            output.to_str().unwrap(),
            a.to_str().unwrap(),
            b.to_str().unwrap(),
        ])
    };
    assert!(!merge(&first, &first).status.success());
    assert!(!output.exists());
    assert!(!merge(&first, &different).status.success());
    assert!(!output.exists());
    assert!(merge(&first, &second).status.success());
    let original = std::fs::read(&output).unwrap();
    let trust: serde_json::Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(trust["keys"].as_array().unwrap().len(), 2);
    assert!(!merge(&first, &second).status.success());
    assert_eq!(original, std::fs::read(&output).unwrap());
}
