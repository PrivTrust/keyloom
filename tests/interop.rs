//! Explicit independent implementation checks; requires OpenSSL >= 3.5.
use pqc_service::{crypto, profile::Algorithm};
use std::{path::Path, process::Command};
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8)
    } else if body.len() < 256 {
        out.extend([0x81, body.len() as u8])
    } else {
        out.extend([0x82, (body.len() >> 8) as u8, body.len() as u8])
    }
    out.extend(body);
    out
}
fn spki(public: &[u8], oid: &[u8]) -> Vec<u8> {
    let mut body = der(0x30, &der(0x06, oid));
    let mut bits = vec![0];
    bits.extend(public);
    body.extend(der(0x03, &bits));
    der(0x30, &body)
}
fn openssl(args: &[&str], cwd: &Path) {
    let binary = std::env::var("PQC_OPENSSL").unwrap_or_else(|_| "openssl".into());
    let output = Command::new(binary)
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("OpenSSL executable");
    assert!(
        output.status.success(),
        "OpenSSL failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
#[test]
#[ignore = "requires independently installed OpenSSL >= 3.5; set PQC_OPENSSL"]
fn openssl_verifies_rust_signatures_with_standard_context() {
    let dir = tempfile::tempdir().unwrap();
    let (pk, sk) = crypto::generate(&Algorithm::MlDsa87).unwrap();
    let message = b"independent implementation check";
    let sig = crypto::sign(&sk, message, b"interop-v1").unwrap();
    std::fs::write(
        dir.path().join("public.der"),
        spki(&pk, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x13]),
    )
    .unwrap();
    std::fs::write(dir.path().join("message"), message).unwrap();
    std::fs::write(dir.path().join("signature"), sig).unwrap();
    openssl(
        &[
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            "public.der",
            "-keyform",
            "DER",
            "-in",
            "message",
            "-sigfile",
            "signature",
            "-pkeyopt",
            "context-string:interop-v1",
        ],
        dir.path(),
    );
}
#[test]
#[ignore = "requires independently installed OpenSSL >= 3.5; set PQC_OPENSSL"]
fn rust_decapsulates_openssl_ciphertexts() {
    let dir = tempfile::tempdir().unwrap();
    let (pk, sk) = crypto::generate(&Algorithm::MlKem1024).unwrap();
    std::fs::write(
        dir.path().join("public.der"),
        spki(&pk, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 4, 3]),
    )
    .unwrap();
    openssl(
        &[
            "pkeyutl",
            "-encap",
            "-pubin",
            "-inkey",
            "public.der",
            "-keyform",
            "DER",
            "-out",
            "ciphertext",
            "-secret",
            "shared-secret",
        ],
        dir.path(),
    );
    let ct = std::fs::read(dir.path().join("ciphertext")).unwrap();
    let expected =
        zeroize::Zeroizing::new(std::fs::read(dir.path().join("shared-secret")).unwrap());
    assert_eq!(*crypto::decapsulate(&sk, &ct).unwrap(), *expected);
}

#[test]
#[ignore = "requires independently installed OpenSSL >= 3.5; set PQC_OPENSSL"]
fn openssl_verifies_pure_mldsa_digest_envelope_without_original_document() {
    use pqc_service::profile::DigestAlgorithm;
    use sha2::{Digest, Sha384, Sha512};
    let registry: pqc_service::profile::Registry = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json")).unwrap()
            ["registry"]
            .clone(),
    )
    .unwrap();
    for profile_id in [
        "document-signing-private",
        "document-signing-private-sha512",
    ] {
        let profile = registry.resolve(profile_id, None).unwrap();
        let document = b"a document hashed on the customer system";
        let digest = match profile.digest_algorithm.unwrap() {
            DigestAlgorithm::Sha384 => Sha384::digest(document).to_vec(),
            DigestAlgorithm::Sha512 => Sha512::digest(document).to_vec(),
        };
        let message = pqc_service::digest::signing_input(
            profile,
            "00112233445566778899aabbccddeeff",
            &digest,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (pk, sk) = crypto::generate(&Algorithm::MlDsa87).unwrap();
        let sig = crypto::sign(&sk, &message, profile.context.as_bytes()).unwrap();
        std::fs::write(
            dir.path().join("public.der"),
            spki(&pk, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 0x13]),
        )
        .unwrap();
        std::fs::write(dir.path().join("message"), message).unwrap();
        std::fs::write(dir.path().join("signature"), sig).unwrap();
        openssl(
            &[
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                "public.der",
                "-keyform",
                "DER",
                "-in",
                "message",
                "-sigfile",
                "signature",
                "-pkeyopt",
                &format!("context-string:{}", profile.context),
            ],
            dir.path(),
        );
    }
}

#[test]
#[ignore = "requires independently installed OpenSSL; set PQC_OPENSSL"]
fn openssl_hkdf_matches_both_named_encryption_kdf_vectors() {
    let binary = std::env::var("PQC_OPENSSL").unwrap_or_else(|_| "openssl".into());
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/encryption-kdf.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let digest = if case["kdf"] == "hkdf-sha384" {
            "SHA384"
        } else {
            "SHA512"
        };
        let output = Command::new(&binary)
            .args([
                "kdf",
                "-keylen",
                "32",
                "-kdfopt",
                &format!("digest:{digest}"),
                "-kdfopt",
                &format!("hexkey:{}", case["shared_secret_hex"].as_str().unwrap()),
                "-kdfopt",
                &format!("hexsalt:{}", case["salt_hex"].as_str().unwrap()),
                "-kdfopt",
                &format!("hexinfo:{}", case["info_hex"].as_str().unwrap()),
                "HKDF",
            ])
            .output()
            .expect("OpenSSL executable");
        assert!(
            output.status.success(),
            "OpenSSL KDF: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result = String::from_utf8(output.stdout)
            .unwrap()
            .split_whitespace()
            .collect::<String>()
            .replace(':', "")
            .to_lowercase();
        assert_eq!(result, case["derived_key_hex"].as_str().unwrap());
    }
}
