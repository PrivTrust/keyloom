//! Explicit offline conversion. Legacy AEAD is feature-gated out of the server image.
use crate::{
    profile::Registry,
    store::{KeyMetadata, Store},
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use fs2::FileExt;
use rusqlite::{Connection, OpenFlags};
use std::{io::Write, os::unix::fs::OpenOptionsExt, path::Path};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub fn migrate(
    source: &Path,
    destination: &Path,
    old_key: &[u8; 32],
    new_key: Zeroizing<[u8; 32]>,
    registry: &Registry,
    integrity: std::sync::Arc<crate::integrity::Identity>,
) -> Result<usize, &'static str> {
    registry.validate()?;
    if bool::from(old_key.as_slice().ct_eq(new_key.as_slice())) {
        return Err("migration requires a fresh, distinct wrapping key");
    }
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(source.with_extension("sqlite.lock"))
        .map_err(|_| "source lock unavailable")?;
    lock.try_lock_exclusive()
        .map_err(|_| "stop the source service before migration")?;
    let metadata = std::fs::symlink_metadata(source).map_err(|_| "source unavailable")?;
    if !metadata.is_file() {
        return Err("source must be a regular database file");
    }
    let db = Connection::open_with_flags(source, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| "source database unavailable")?;
    let modern:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='storage_policy')",[],|r|r.get(0)).map_err(|_|"source unavailable")?;
    if modern {
        return Err("source is not a legacy database; refusing cipher guessing");
    }
    // Ensure every historical definition survives unchanged in destination configuration.
    let mut profiles = db
        .prepare("SELECT id,revision,definition FROM profiles")
        .map_err(|_| "source profiles unavailable")?;
    let mut rows = profiles
        .query([])
        .map_err(|_| "source profiles unavailable")?;
    while let Some(row) = rows.next().map_err(|_| "source profiles unavailable")? {
        let id: String = row.get(0).map_err(|_| "invalid source profile")?;
        let rev: u32 = row.get(1).map_err(|_| "invalid source profile")?;
        let definition: String = row.get(2).map_err(|_| "invalid source profile")?;
        let profile = registry
            .get(&id, rev)
            .ok_or("historical profile missing in destination")?;
        if serde_json::to_string(profile).map_err(|_| "invalid profile")? != definition {
            return Err("historical profile changed in destination");
        }
    }
    // Reserve a genuinely new ownership anchor, not an unguarded database file.
    // Preserve failed/partial guarded output for explicit operator inspection.
    // Retrying must use another fresh destination rather than adopt partial data.
    let target = Store::create_new(destination, new_key, registry, integrity)?;
    // This marker only denies admission. It never grants transition authority.
    // Synchronize it before the first imported event or customer key is written.
    let pending = crate::admission::intent_path(&crate::admission::path(destination));
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut intent = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&pending)
        .map_err(|_| "conversion intent unavailable; preserve destination")?;
    intent
        .write_all(b"keyloom:legacy-conversion-in-progress:v1\n")
        .and_then(|_| intent.sync_all())
        .map_err(|_| "conversion intent sync uncertain; preserve destination")?;
    std::fs::File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| "conversion intent directory sync uncertain; preserve destination")?;
    let result = (|| {
        let mut audit = db
            .prepare("SELECT event FROM audit ORDER BY sequence")
            .map_err(|_| "source audit unavailable")?;
        let events = audit
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|_| "source audit unavailable")?;
        for event in events {
            let mut event: serde_json::Value =
                serde_json::from_str(&event.map_err(|_| "source audit unavailable")?)
                    .map_err(|_| "invalid source audit event")?;
            event
                .as_object_mut()
                .ok_or("invalid source audit event")?
                .entry("operation")
                .or_insert_with(|| serde_json::json!("legacy_import"));
            target.audit(&event)?;
        }
        let cipher = XChaCha20Poly1305::new(old_key.into());
        let mut statement = db
            .prepare(
                "SELECT tenant,id,metadata,nonce,encrypted,disabled FROM keys ORDER BY tenant,id",
            )
            .map_err(|_| "source keys unavailable")?;
        let mut rows = statement.query([]).map_err(|_| "source keys unavailable")?;
        let mut count = 0;
        while let Some(row) = rows.next().map_err(|_| "source keys unavailable")? {
            let tenant: String = row.get(0).map_err(|_| "invalid source record")?;
            let id: String = row.get(1).map_err(|_| "invalid source record")?;
            let aad: String = row.get(2).map_err(|_| "invalid source record")?;
            let nonce: Vec<u8> = row.get(3).map_err(|_| "invalid source record")?;
            let encrypted: Vec<u8> = row.get(4).map_err(|_| "invalid source record")?;
            let disabled: bool = row.get(5).map_err(|_| "invalid source record")?;
            if nonce.len() != 24 {
                return Err("invalid legacy nonce");
            }
            let secret = Zeroizing::new(
                cipher
                    .decrypt(
                        XNonce::from_slice(&nonce),
                        Payload {
                            msg: &encrypted,
                            aad: aad.as_bytes(),
                        },
                    )
                    .map_err(|_| "legacy authentication failed")?,
            );
            let metadata: KeyMetadata =
                serde_json::from_str(&aad).map_err(|_| "invalid source metadata")?;
            if metadata.tenant != tenant || metadata.id != id {
                return Err("source identity mismatch");
            }
            if registry.get(&metadata.profile.id, metadata.profile.revision)
                != Some(&metadata.profile)
            {
                return Err("source key profile does not match historical definition");
            }
            target.insert(metadata, &secret)?;
            if disabled {
                target.disable(&tenant, &id)?;
            }
            target.audit(&serde_json::json!({"operation":"legacy_import","state":"legacy_storage_migrated","tenant":tenant,"key_id":id,"storage_version":4}))?;
            count += 1;
        }
        // Forces actual readback/authentication before reporting success.
        let mut statement = db
            .prepare("SELECT tenant,id FROM keys")
            .map_err(|_| "source unavailable")?;
        let rows = statement
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|_| "source unavailable")?;
        for row in rows {
            let (tenant, id) = row.map_err(|_| "source unavailable")?;
            target.load(&tenant, &id)?;
        }
        Ok(count)
    })();
    let count = result?;
    // All imported records were authenticated by readback before admission.
    std::fs::remove_file(&pending)
        .map_err(|_| "conversion completed but intent removal failed; preserve destination")?;
    std::fs::File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| "conversion completion directory sync uncertain; preserve destination")?;
    Ok(count)
}
