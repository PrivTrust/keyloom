//! Generates development credentials only. Production keys must be provisioned separately.
use pqc_service::{crypto, shamir};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
};
use zeroize::Zeroizing;
fn write(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::current_dir()?.join("local");
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    for dir in [
        "secrets",
        "data",
        "run",
        "operator-run",
        "operator-shares",
        "integrity",
        "audit-reader",
    ] {
        fs::DirBuilder::new().mode(0o700).create(root.join(dir))?;
    }
    let key = Zeroizing::new(crypto::random::<32>()?);
    let token_bytes = Zeroizing::new(crypto::random::<32>()?);
    let token = Zeroizing::new(
        token_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    );
    let shares = shamir::split(&key, 3, 5)?;
    drop(key);
    for (index, share) in shares.iter().enumerate() {
        write(
            &root.join(format!("operator-shares/share-{:02}.txt", index + 1)),
            share.encode().as_bytes(),
        )?;
    }
    drop(shares);
    write(&root.join("secrets/client-token"), token.as_bytes())?;
    let operator_bytes = Zeroizing::new(crypto::random::<32>()?);
    let operator_token = Zeroizing::new(
        operator_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    );
    write(
        &root.join("secrets/operator-token"),
        operator_token.as_bytes(),
    )?;
    let scope = format!(
        "development-{}",
        crypto::random::<16>()?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let audit = pqc_service::audit::Recipient::generate()?;
    write(
        &root.join("integrity/audit-recipient-public.json"),
        &audit.recipient.public_document()?,
    )?;
    write(
        &root.join("audit-reader/audit-recipient-private.json"),
        audit.secret_document(),
    )?;
    let machine = pqc_service::integrity::generate(&scope, 1)?;
    write(
        &root.join("integrity/machine-private.json"),
        machine.secret_document(),
    )?;
    let trust = pqc_service::integrity::TrustedKeys {
        version: 1,
        scope: scope.clone(),
        keys: vec![machine.public.clone()],
    };
    write(
        &root.join("integrity/machine-trust.json"),
        &serde_json::to_vec_pretty(&trust)?,
    )?;
    write(
        &root.join("integrity/verification.json"),
        &serde_json::to_vec_pretty(
            &serde_json::json!({"scope":scope,"trusted_keys_file":root.join("integrity/machine-trust.json")}),
        )?,
    )?;
    let mut config: serde_json::Value =
        serde_json::from_slice(include_bytes!("../config/example.json"))?;
    config["integrity"] = serde_json::json!({"scope":scope,"node_id":1,"audit_recipient_file":"/config/integrity/audit-recipient-public.json","secret_key_file":"/config/integrity/machine-private.json","trusted_keys_file":"/config/integrity/machine-trust.json"});
    write(
        &root.join("config.json"),
        &serde_json::to_vec_pretty(&config)?,
    )?;
    let identity_dir = root.join("identity");
    fs::DirBuilder::new().mode(0o700).create(&identity_dir)?;
    write(
        &identity_dir.join("policy.example.json"),
        include_bytes!("../config/identity.example.json"),
    )?;
    let mut dev = config;
    dev["integrity"]["secret_key_file"] =
        serde_json::json!(root.join("integrity/machine-private.json"));
    dev["integrity"]["trusted_keys_file"] =
        serde_json::json!(root.join("integrity/machine-trust.json"));
    dev["integrity"]["audit_recipient_file"] =
        serde_json::json!(root.join("integrity/audit-recipient-public.json"));
    dev.as_object_mut().unwrap().remove("identity_file");
    dev["socket"] = root
        .join("run/api.sock")
        .to_string_lossy()
        .into_owned()
        .into();
    dev["database"] = root
        .join("data/keys.sqlite")
        .to_string_lossy()
        .into_owned()
        .into();
    dev["operator_socket"] = root
        .join("operator-run/operator.sock")
        .to_string_lossy()
        .into_owned()
        .into();
    dev["operator_token_file"] = root
        .join("secrets/operator-token")
        .to_string_lossy()
        .into_owned()
        .into();
    dev["clients"][0]["token_file"] = root
        .join("secrets/client-token")
        .to_string_lossy()
        .into_owned()
        .into();
    write(
        &root.join("config.dev.json"),
        &serde_json::to_vec_pretty(&dev)?,
    )?;
    let operator_config = serde_json::json!({"operator_socket":root.join("operator-run/operator.sock"),"operator_token_file":root.join("secrets/operator-token")});
    write(
        &root.join("operator.json"),
        &serde_json::to_vec_pretty(&operator_config)?,
    )?;
    println!("Development configuration created in local/. Credentials were not printed.");
    Ok(())
}
