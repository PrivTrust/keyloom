//! Generates development credentials only. Production keys must be provisioned separately.
use pqc_service::crypto;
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
    for dir in ["secrets", "data", "run", "operator-run"] {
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
    write(&root.join("secrets/wrapping-key"), &*key)?;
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
    let config = include_bytes!("../config/example.json");
    write(&root.join("config.json"), config)?;
    let mut dev: serde_json::Value = serde_json::from_slice(config)?;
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
