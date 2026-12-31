//! Consistent application-image capture and verification for offline recovery.
use super::*;
use std::io::Write;
pub(crate) struct Image {
    pub db: rusqlite::Connection,
    _file: tempfile::NamedTempFile,
}
pub(crate) fn image(raw: &[u8]) -> StoreResult<Image> {
    if raw.len() > 32 * 1024 * 1024 || raw.len() < 100 || &raw[..16] != b"SQLite format 3\0" {
        return Err("invalid backup database");
    }
    let mut file =
        tempfile::NamedTempFile::new().map_err(|_| "backup verification file unavailable")?;
    file.write_all(raw)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|_| "backup verification write failed")?;
    let db = rusqlite::Connection::open_with_flags(
        file.path()
            .canonicalize()
            .map_err(|_| "backup verification path unavailable")?,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| {
        #[cfg(test)]
        eprintln!("backup SQLite verification: {error}");
        let _ = error;
        "backup database unavailable"
    })?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN DEFERRED;")
        .map_err(|error| {
            #[cfg(test)]
            eprintln!("backup SQLite verification: {error}");
            let _ = error;
            "backup database unavailable"
        })?;
    Ok(Image { db, _file: file })
}
pub(crate) fn verify_image(
    raw: &[u8],
    config: &crate::configuration::Service,
    identity: &crate::integrity::Identity,
    unseal: &[u8; 32],
    h: &crate::backup::Header,
) -> StoreResult<Image> {
    let image = image(raw)?;
    let db = &image.db;
    crate::state::verify(db, identity.verifier())?;
    if crate::schema::verify(db)? != (h.kind == crate::backup::Kind::Raft) {
        return Err("backup database mode mismatch");
    }
    Store::verify_opening_configuration(db, &config.registry, config.storage_cipher, identity)?;
    let policy = Policy::read(db)?.ok_or("backup hierarchy missing")?;
    if policy.generation != h.hierarchy_generation {
        return Err("backup hierarchy generation mismatch");
    }
    let keys = policy.unlock(unseal, h.cipher)?;
    verify_record_inventory(db, &keys)?;
    let check: String = db
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(|_| "backup integrity check failed")?;
    if check != "ok" {
        return Err("backup integrity check failed");
    }
    Ok(image)
}
pub(crate) fn verify_capture(
    db: &rusqlite::Connection,
    key: &[u8; 32],
    cipher: StorageCipher,
    generation: u64,
) -> StoreResult<()> {
    let policy = Policy::read(db)?.ok_or("backup hierarchy missing")?;
    if policy.generation != generation {
        return Err("hierarchy changed during backup capture");
    }
    let keys = policy.unlock(key, cipher)?;
    verify_record_inventory(db, &keys)
}
impl Store {
    pub(crate) fn capture_backup(
        &self,
        key: &[u8; 32],
        identity_policy: Option<&str>,
    ) -> StoreResult<Vec<u8>> {
        self.verify_current_unseal(key)?;
        match self.cluster() {
            Some(node) => node.capture_backup(
                key,
                self.cipher,
                self.hierarchy_generation(),
                identity_policy.ok_or("backup identity policy missing")?,
            ),
            None => {
                let db = self.lock_db()?;
                crate::state::verify(&db, self.integrity.verifier())?;
                verify_capture(&db, key, self.cipher, self.hierarchy_generation())?;
                let mut model =
                    rusqlite::Connection::open_in_memory().map_err(|_| "backup capture failed")?;
                rusqlite::backup::Backup::new(&db, &mut model)
                    .and_then(|backup| {
                        backup.run_to_completion(128, std::time::Duration::ZERO, None)
                    })
                    .map_err(|_| "backup capture failed")?;
                let bytes = model
                    .serialize("main")
                    .map_err(|_| "backup capture failed")?
                    .to_vec();
                Ok(bytes)
            }
        }
    }
    pub(crate) fn install_backup_image(
        &self,
        raw: &[u8],
        config: &crate::configuration::Service,
        key: &[u8; 32],
        h: &crate::backup::Header,
    ) -> StoreResult<()> {
        if self.cluster_required || self.initialized() || self.state() != "sealed" {
            return Err("restore requires fresh stopped storage");
        }
        let source = verify_image(raw, config, &self.integrity, key, h)?;
        let mut db = self.db.lock().map_err(|_| "restore storage unavailable")?;
        db.install_fresh_backup(&source.db)
    }
}
