//! Bounded, quorum-encrypted backups. Restore creates new component owners and
//! never installs an image into a running service or overwrites existing state.
use crate::{envelope::StorageCipher, shamir::Share};
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Arc};
use zeroize::Zeroizing;
pub const MAX_BYTES: usize = 34 * 1024 * 1024;
const MAGIC: &[u8; 8] = b"KLBK0001";
const DOMAIN: &[u8] = b"keyloom:quorum-backup:v1";
type Result<T> = std::result::Result<T, &'static str>;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Standalone,
    Raft,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub version: u32,
    pub backup_id: String,
    pub created_at: u64,
    pub kind: Kind,
    pub scope: String,
    pub cipher: StorageCipher,
    pub threshold: u8,
    pub shares: u8,
    pub hierarchy_generation: u64,
    pub cluster_manifest: Option<String>,
    pub identity_policy: Option<String>,
    pub approvals_sha384: String,
    pub salt: [u8; 32],
}
fn key(unseal: &[u8; 32], header: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<sha2::Sha384>::new(Some(salt), unseal)
        .expand(&[DOMAIN, header].concat(), key.as_mut())
        .map_err(|_| "backup key unavailable")?;
    Ok(key)
}
type EnvelopeParts<'a> = (Header, &'a [u8], &'a [u8], &'a [u8]);
type Opened = (Header, Zeroizing<[u8; 32]>, Zeroizing<Vec<u8>>);
fn parts(raw: &[u8]) -> Result<EnvelopeParts<'_>> {
    if raw.len() < 40 || raw.len() > MAX_BYTES || &raw[..8] != MAGIC {
        return Err("invalid backup envelope");
    }
    let n =
        u32::from_be_bytes(raw[8..12].try_into().map_err(|_| "invalid backup header")?) as usize;
    if n > 16384 || raw.len() < 12 + n + 12 + 16 {
        return Err("invalid backup bounds");
    }
    let encoded = &raw[12..12 + n];
    let h: Header = serde_json::from_slice(encoded).map_err(|_| "invalid backup header")?;
    if h.version != 1
        || h.backup_id.len() != 64
        || !h.backup_id.bytes().all(|b| b.is_ascii_hexdigit())
        || h.scope.is_empty()
        || h.scope.len() > 256
        || !(2..=16).contains(&h.threshold)
        || h.shares < h.threshold
        || h.shares > 16
        || h.hierarchy_generation == 0
        || h.approvals_sha384.len() != 96
    {
        return Err("unsupported backup header");
    }
    Ok((h, encoded, &raw[12 + n..24 + n], &raw[24 + n..]))
}
/// Metadata is unauthenticated until decrypt/restore succeeds.
pub fn inspect(raw: &[u8]) -> Result<Header> {
    parts(raw).map(|p| p.0)
}
pub(crate) fn seal(header: &Header, unseal: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > 32 * 1024 * 1024 {
        return Err("backup payload exceeds limit");
    }
    let encoded = serde_json::to_vec(header).map_err(|_| "backup header unavailable")?;
    let key = key(unseal, &encoded, &header.salt)?;
    let (nonce, ciphertext) =
        crate::envelope::seal_with_cipher(header.cipher, &key, payload, &encoded)?;
    let mut out = Vec::with_capacity(24 + encoded.len() + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    parts(&out)?;
    Ok(out)
}
pub(crate) fn open(raw: &[u8], shares: &[Share]) -> Result<Opened> {
    let (h, encoded, nonce, ciphertext) = parts(raw)?;
    if shares.len() != h.threshold as usize
        || shares
            .iter()
            .any(|s| s.threshold() != h.threshold || s.count() != h.shares)
    {
        return Err("backup requires its matching share quorum");
    }
    let unseal = crate::shamir::combine(shares)?;
    let key = key(&unseal, encoded, &h.salt)?;
    let payload = crate::envelope::open_with_cipher(h.cipher, &key, nonce, ciphertext, encoded)?;
    Ok((h, unseal, payload))
}
/// Offline recovery into a new private directory. The caller must fence the old
/// deployment and independently provision the original machine credentials.
pub fn restore(
    config: &crate::configuration::Service,
    raw: &[u8],
    shares: &[Share],
    destination: &Path,
    fenced: bool,
) -> Result<Header> {
    use std::os::unix::fs::DirBuilderExt;
    if !fenced {
        return Err("restore requires explicit original-cluster fencing acknowledgment");
    }
    let (h, unseal, payload) = open(raw, shares)?;
    if h.cipher != config.storage_cipher
        || h.threshold != config.manual_unseal.threshold()
        || h.shares != config.manual_unseal.shares()
    {
        return Err("backup policy differs from recovery configuration");
    }
    let identity = Arc::new(crate::integrity::Identity::load(
        config
            .integrity
            .as_ref()
            .ok_or("machine identity required")?,
    )?);
    if identity.scope() != h.scope {
        return Err("backup scope mismatch");
    }
    // Refuse incompatible framing before creating any destination files.
    if (h.kind == Kind::Raft) != config.cluster.is_some() {
        return Err("backup deployment mode mismatch");
    }
    let framing = if config.cluster.is_some() {
        Some(crate::configuration::backup_policies(config, &identity)?)
    } else {
        None
    };
    if let (Some(cluster), Some((policy, identity_policy))) = (&config.cluster, &framing) {
        if h.cluster_manifest.as_deref()
            != Some(
                cluster
                    .manifest_with_trust(
                        policy,
                        identity.verifier(),
                        identity.audit_recipient().id(),
                    )?
                    .as_str(),
            )
            || h.identity_policy.as_deref() != Some(identity_policy.as_str())
        {
            return Err("backup cluster or identity policy mismatch");
        }
        crate::cluster::backup::precheck(&payload, cluster, &identity, &unseal, config, &h)?;
    } else {
        crate::store::backup::verify_image(&payload, config, &identity, &unseal, &h)?;
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(destination)
        .map_err(|_| "restore destination must not exist")?;
    // Failure preserves partial evidence; it never deletes or reuses a target.
    let database = destination.join("state.sqlite");
    if let Some(mut cluster) = config.cluster.clone() {
        cluster.directory = destination.join("raft");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&cluster.directory)
            .map_err(|_| "restore Raft directory unavailable")?;
        let store = crate::store::Store::sealed_for_cluster(
            &database,
            &config.registry,
            h.cipher,
            identity.clone(),
            &cluster,
        )?;
        let (policy, identity_policy) = framing.as_ref().ok_or("restore framing unavailable")?;
        crate::cluster::backup::install(
            &cluster,
            &database,
            policy,
            identity_policy,
            identity,
            &payload,
        )?;
        drop(store);
    } else {
        let store = crate::store::Store::sealed_with_cipher(
            &database,
            &config.registry,
            h.cipher,
            identity.clone(),
        )?;
        store.install_backup_image(&payload, config, &unseal, &h)?;
        drop(store);
    }
    let receipt = serde_json::json!({"backup":h,"state":"restored_sealed","old_cluster_fenced_acknowledged":true,"customer_traffic_allowed":false,"requires_identity_and_revocation_reconciliation":true});
    crate::backup::write_new(
        &destination.join("restore-receipt.json"),
        &serde_json::to_vec_pretty(&receipt).map_err(|_| "restore receipt unavailable")?,
    )?;
    Ok(h)
}
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "refusing existing recovery output")?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "recovery output sync failed")?;
    std::fs::File::open(path.parent().ok_or("output parent unavailable")?)
        .and_then(|f| f.sync_all())
        .map_err(|_| "recovery directory sync failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        profile::Registry,
        store::{KeyMetadata, Store},
    };
    #[test]
    fn backup_standalone_roundtrip_is_encrypted_quorum_bound_and_restores_sealed() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let directory = tempfile::tempdir().unwrap();
            let source = directory.path().join("source.sqlite");
            let registry: Registry = serde_json::from_value(
                serde_json::from_str::<serde_json::Value>(include_str!("../config/example.json"))
                    .unwrap()["registry"]
                    .clone(),
            )
            .unwrap();
            let identity = crate::test_support::identity(&source);
            let store = Store::open_with_cipher(
                &source,
                Zeroizing::new([13; 32]),
                &registry,
                cipher,
                identity.clone(),
            )
            .unwrap();
            let profile = registry
                .profiles
                .iter()
                .find(|p| p.algorithm == crate::profile::Algorithm::MlDsa87)
                .unwrap()
                .clone();
            let (public, secret) = crate::crypto::generate(&profile.algorithm).unwrap();
            store
                .insert(
                    KeyMetadata {
                        tenant: "backup-test".into(),
                        id: "preserved".into(),
                        profile,
                        public_key: public,
                        created_at: crate::identity::now(),
                        replaces: None,
                    },
                    &secret,
                )
                .unwrap();
            store.disable("backup-test", "preserved").unwrap();
            let header = Header {
                version: 1,
                backup_id: "a".repeat(64),
                created_at: crate::identity::now(),
                kind: Kind::Standalone,
                scope: identity.scope().into(),
                cipher,
                threshold: 3,
                shares: 5,
                hierarchy_generation: store.hierarchy_generation(),
                cluster_manifest: None,
                identity_policy: None,
                approvals_sha384: "b".repeat(96),
                salt: crate::crypto::random::<32>().unwrap(),
            };
            let payload = store.capture_backup(&[13; 32], None).unwrap();
            let artifact = seal(&header, &[13; 32], &payload).unwrap();
            let shares = crate::shamir::split(&[13; 32], 3, 5).unwrap();
            let wrong = crate::shamir::split(&[14; 32], 3, 5).unwrap();
            assert!(open(&artifact, &shares[..2]).is_err());
            assert!(open(&artifact, &wrong[..3]).is_err());
            let mut altered = artifact.clone();
            let n = altered.len() - 1;
            altered[n] ^= 1;
            assert!(open(&altered, &shares[..3]).is_err());
            assert!(inspect(&artifact[..15]).is_err());
            let config:crate::configuration::Service=serde_json::from_value(serde_json::json!({"socket":directory.path().join("api.sock"),"operator_socket":directory.path().join("operator.sock"),"database":source,"integrity":crate::test_support::config(&source),"manual_unseal":{"mode":"shamir","threshold":3,"shares":5,"session_timeout_seconds":600},"storage_cipher":cipher,"max_inflight":4,"registry":registry,"clients":[]})).unwrap();
            drop(store);
            let destination = directory.path().join("recovered");
            assert!(restore(&config, &artifact, &shares[..3], &destination, false).is_err());
            assert!(!destination.exists());
            restore(&config, &artifact, &shares[..3], &destination, true).unwrap();
            assert!(restore(&config, &artifact, &shares[..3], &destination, true).is_err());
            let restored = Store::sealed_with_cipher(
                &destination.join("state.sqlite"),
                &registry,
                cipher,
                identity,
            )
            .unwrap();
            assert_eq!(restored.state(), "sealed");
            restored
                .prepare_unseal(Box::new(Zeroizing::new([13; 32])), false)
                .unwrap();
            restored.activate().unwrap();
            let record = restored.load("backup-test", "preserved").unwrap();
            assert_eq!(record.secret.as_slice(), secret.as_slice());
            assert!(record.disabled);
        }
    }
}
