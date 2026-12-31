#![deny(unsafe_code)]
use pqc_service::{migration, platform, profile::Registry};
use serde::Deserialize;
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
#[derive(Deserialize)]
struct Config {
    database: PathBuf,
    wrapping_key_file: PathBuf,
    registry: Registry,
    integrity: Option<pqc_service::integrity::Config>,
    #[serde(default)]
    storage_cipher: pqc_service::envelope::StorageCipher,
}
fn read_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let m = std::fs::symlink_metadata(path).map_err(|_| "wrapping key unavailable")?;
    if !m.is_file() || m.len() != 32 || m.permissions().mode() & 0o077 != 0 {
        return Err("wrapping key must be a 32-byte regular file with mode 0600 or 0400");
    }
    let bytes = Zeroizing::new(std::fs::read(path).map_err(|_| "wrapping key unavailable")?);
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}
fn run() -> Result<usize, &'static str> {
    platform::restrict_umask();
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 3 && !(args.len() == 4 && args[3] == "--insecure-development") {
        return Err(
            "usage: pqc-migrate-legacy SOURCE_CONFIG DESTINATION_CONFIG [--insecure-development]",
        );
    }
    if args.len() == 3 {
        platform::harden().map_err(|_| "required Linux memory protection unavailable")?;
    } else {
        eprintln!("WARNING: development-only memory protection bypass");
    }
    let source: Config = serde_json::from_slice(
        &std::fs::read(&args[1]).map_err(|_| "source configuration unavailable")?,
    )
    .map_err(|_| "invalid source configuration")?;
    let destination: Config = serde_json::from_slice(
        &std::fs::read(&args[2]).map_err(|_| "destination configuration unavailable")?,
    )
    .map_err(|_| "invalid destination configuration")?;
    if destination.storage_cipher != pqc_service::envelope::StorageCipher::default() {
        return Err("historical converter supports only the default destination storage cipher");
    }
    let old = read_key(&source.wrapping_key_file)?;
    let new = read_key(&destination.wrapping_key_file)?;
    migration::migrate(
        &source.database,
        &destination.database,
        &old,
        new,
        &destination.registry,
        std::sync::Arc::new(pqc_service::integrity::Identity::load(
            destination
                .integrity
                .as_ref()
                .ok_or("destination machine identity required")?,
        )?),
    )
}
fn main() {
    match run() {Ok(count)=>println!("Migration completed: {count} authenticated records; original database preserved. Legacy keys remain archived; rotate them before crypto use."),Err(e)=>{eprintln!("Migration failed: {e}");std::process::exit(1);}}
}
