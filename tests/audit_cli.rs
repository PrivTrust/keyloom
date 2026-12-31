#![cfg(feature = "operator-cli")]
mod common;
use pqc_service::{
    audit::{Envelope, Recipient, Stream},
    envelope::StorageCipher,
};
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, path::Path, process::Command};
fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pqc-control"))
        .args(args)
        .arg("--insecure-development")
        .output()
        .unwrap()
}
fn path(value: &Path) -> &str {
    value.to_str().unwrap()
}
#[test]
fn recipient_generation_is_private_non_overwriting_and_does_not_print_secret_material() {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("recipient");
    let output = cli(&["generate-audit-recipient", path(&directory)]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let private = directory.join("audit-recipient-private.json");
    let public = directory.join("audit-recipient-public.json");
    let original = std::fs::read(&private).unwrap();
    let document: serde_json::Value = serde_json::from_slice(&original).unwrap();
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains(document["secret_key"].as_str().unwrap())
    );
    assert_eq!(
        std::fs::metadata(&private).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
        0o700
    );
    Recipient::load(&public).unwrap();
    assert!(!cli(&["generate-audit-recipient", path(&directory)])
        .status
        .success());
    assert_eq!(std::fs::read(&private).unwrap(), original);
}
#[test]
fn offline_decryption_checks_public_origin_then_recipient_custody_and_refuses_overwrite() {
    let root = tempfile::tempdir().unwrap();
    let database = root.path().join("unused.sqlite");
    let identity = common::identity(&database);
    let verification = common::verification_file(&database);
    let machine = common::config(&database);
    let directory = root.path().join("recipient");
    assert!(cli(&["generate-audit-recipient", path(&directory)])
        .status
        .success());
    let public = Recipient::load(&directory.join("audit-recipient-public.json")).unwrap();
    let recipient_private = directory.join("audit-recipient-private.json");
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let event=Envelope::seal(&identity,&public,cipher,Stream::Replicated,1,&json!({"operation":"seal","caller":"operator","state":"sealed","token":"MUST_NOT_APPEAR"})).unwrap();
        let input = root.path().join("envelope.json");
        std::fs::write(&input, event.encode().unwrap()).unwrap();
        let output = root.path().join(if cipher == StorageCipher::Aes256Gcm {
            "aes.json"
        } else {
            "chacha.json"
        });
        let args = [
            "audit-decrypt",
            path(&verification),
            path(&recipient_private),
            path(&input),
            path(&output),
        ];
        let result = cli(&args);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
        assert_eq!(value["operation"], "seal");
        assert!(value.get("token").is_none());
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!String::from_utf8_lossy(&result.stdout).contains("operator"));
        assert!(!cli(&args).status.success());
    }
    std::fs::remove_file(machine.secret_key_file).unwrap();
    let input = root.path().join("envelope.json");
    let output = root.path().join("public-origin-only.json");
    assert!(cli(&[
        "audit-decrypt",
        path(&verification),
        path(&recipient_private),
        path(&input),
        path(&output)
    ])
    .status
    .success());
    let mut altered: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&input).unwrap()).unwrap();
    altered["header"]["sequence"] = json!(2);
    std::fs::write(&input, serde_json::to_vec(&altered).unwrap()).unwrap();
    let denied = root.path().join("denied.json");
    assert!(!cli(&[
        "audit-decrypt",
        path(&verification),
        path(&recipient_private),
        path(&input),
        path(&denied)
    ])
    .status
    .success());
    assert!(!denied.exists());
}
