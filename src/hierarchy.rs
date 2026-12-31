//! Independent random unseal, root and storage keys. Only the storage keyring
//! remains resident after unsealing; parent keys are temporary zeroizing values.
use crate::{
    crypto,
    envelope::{self, StorageCipher},
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub(crate) const VERSION: i64 = 7;
const ROOT_AAD: &[u8] = b"keyloom:hierarchy:v7:root\0";
const KEYRING_AAD: &[u8] = b"keyloom:hierarchy:v7:keyring\0";
const CHECK_AAD: &[u8] = b"keyloom:hierarchy:v7:check\0";
const RECORD_AAD: &[u8] = b"keyloom:hierarchy:v7:record\0";
pub(crate) const TRANSFER_BYTES: usize = 134;
const TRANSFER_MAGIC: &[u8; 8] = b"KLKR0001";

fn aad(domain: &[u8], database_id: &[u8; 16]) -> Vec<u8> {
    [domain, database_id.as_slice()].concat()
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: u32,
    key: [u8; 32],
    inventory_key: [u8; 32],
    index_key: [u8; 32],
}
impl Entry {
    fn random(id: u32) -> Result<Self, &'static str> {
        let mut entry = Self {
            id,
            key: [0; 32],
            inventory_key: [0; 32],
            index_key: [0; 32],
        };
        entry.key = crypto::random::<32>()?;
        entry.inventory_key = crypto::random::<32>()?;
        entry.index_key = crypto::random::<32>()?;
        Ok(entry)
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Keyring {
    version: u32,
    active: u32,
    keys: Vec<Entry>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct ResidentKeys {
    #[zeroize(skip)]
    cipher: StorageCipher,
    database_id: [u8; 16],
    ring: Keyring,
}
impl ResidentKeys {
    /// Canonical storage-only payload. Parent keys have no representation here.
    pub(crate) fn transfer_bytes(&self) -> Result<Zeroizing<[u8; TRANSFER_BYTES]>, &'static str> {
        if self.ring.version != 2 || self.ring.keys.len() != 1 || self.ring.active == 0 {
            return Err("unsupported storage-key transfer");
        }
        let entry = self.entry(self.ring.active)?;
        let mut out = Zeroizing::new([0; TRANSFER_BYTES]);
        out[..8].copy_from_slice(TRANSFER_MAGIC);
        out[8] = match self.cipher {
            StorageCipher::ChaCha20Poly1305 => 1,
            StorageCipher::Aes256Gcm => 2,
        };
        out[9..25].copy_from_slice(&self.database_id);
        out[25..29].copy_from_slice(&self.ring.version.to_be_bytes());
        out[29..33].copy_from_slice(&self.ring.active.to_be_bytes());
        out[33] = 1;
        out[34..38].copy_from_slice(&entry.id.to_be_bytes());
        out[38..70].copy_from_slice(&entry.key);
        out[70..102].copy_from_slice(&entry.inventory_key);
        out[102..134].copy_from_slice(&entry.index_key);
        Ok(out)
    }
    pub(crate) fn from_transfer_bytes(raw: &[u8]) -> Result<Box<Self>, &'static str> {
        if raw.len() != TRANSFER_BYTES || &raw[..8] != TRANSFER_MAGIC || raw[33] != 1 {
            return Err("invalid storage-key transfer");
        }
        let cipher = match raw[8] {
            1 => StorageCipher::ChaCha20Poly1305,
            2 => StorageCipher::Aes256Gcm,
            _ => return Err("invalid storage-key transfer cipher"),
        };
        let version = u32::from_be_bytes(
            raw[25..29]
                .try_into()
                .map_err(|_| "invalid storage-key transfer")?,
        );
        let active = u32::from_be_bytes(
            raw[29..33]
                .try_into()
                .map_err(|_| "invalid storage-key transfer")?,
        );
        let id = u32::from_be_bytes(
            raw[34..38]
                .try_into()
                .map_err(|_| "invalid storage-key transfer")?,
        );
        if version != 2 || active == 0 || id != active {
            return Err("invalid storage-key transfer version");
        }
        Ok(Box::new(Self {
            cipher,
            database_id: raw[9..25]
                .try_into()
                .map_err(|_| "invalid storage-key transfer")?,
            ring: Keyring {
                version,
                active,
                keys: vec![Entry {
                    id,
                    key: raw[38..70]
                        .try_into()
                        .map_err(|_| "invalid storage-key transfer")?,
                    inventory_key: raw[70..102]
                        .try_into()
                        .map_err(|_| "invalid storage-key transfer")?,
                    index_key: raw[102..134]
                        .try_into()
                        .map_err(|_| "invalid storage-key transfer")?,
                }],
            },
        }))
    }
    pub fn same_keys(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.cipher == other.cipher
            && self.database_id == other.database_id
            && self.ring.version == other.ring.version
            && self.ring.active == other.ring.active
            && self.ring.keys.len() == other.ring.keys.len()
            && self.ring.keys.iter().zip(&other.ring.keys).all(|(a, b)| {
                a.id == b.id
                    && bool::from(
                        a.key.ct_eq(&b.key)
                            & a.inventory_key.ct_eq(&b.inventory_key)
                            & a.index_key.ct_eq(&b.index_key),
                    )
            })
    }
    pub(crate) fn commitment(&self) -> Result<[u8; 48], &'static str> {
        use sha2::Digest;
        let frame = Zeroizing::new(
            serde_json::to_vec(&(
                "keyloom:storage-keyring-commitment:v1",
                self.cipher.format(),
                self.database_id,
                &self.ring,
            ))
            .map_err(|_| "keyring commitment encoding failed")?,
        );
        Ok(sha2::Sha384::digest(frame.as_slice()).into())
    }
    pub fn rotated(&self) -> Result<Self, &'static str> {
        let id = self
            .ring
            .active
            .checked_add(1)
            .ok_or("storage key version exhausted")?;
        Ok(Self {
            cipher: self.cipher,
            database_id: self.database_id,
            ring: Keyring {
                version: 2,
                active: id,
                keys: vec![Entry::random(id)?],
            },
        })
    }
    pub fn cipher(&self) -> StorageCipher {
        self.cipher
    }
    pub(crate) fn database_id(&self) -> &[u8; 16] {
        &self.database_id
    }
    pub fn active_id(&self) -> u32 {
        self.ring.active
    }
    fn entry(&self, id: u32) -> Result<&Entry, &'static str> {
        self.ring
            .keys
            .iter()
            .find(|e| e.id == id)
            .ok_or("unknown storage key version")
    }
    pub fn encryption_key(&self, id: u32) -> Result<&[u8; 32], &'static str> {
        Ok(&self.entry(id)?.key)
    }
    pub fn inventory_key(&self, id: u32) -> Result<&[u8; 32], &'static str> {
        Ok(&self.entry(id)?.inventory_key)
    }
    pub fn index_key(&self, id: u32) -> Result<&[u8; 32], &'static str> {
        Ok(&self.entry(id)?.index_key)
    }
    pub fn record_aad(&self, id: u32, metadata: &[u8]) -> Vec<u8> {
        let mut value = aad(RECORD_AAD, &self.database_id);
        value.extend_from_slice(&id.to_be_bytes());
        value.extend_from_slice(metadata);
        value
    }
}

// Persisted fields are public identifiers, ciphertext and trusted local usage
// accounting. No plaintext unseal/root/storage key is written to SQLite.
pub(crate) struct Policy {
    version: i64,
    pub generation: u64,
    pub unseal_encryptions: i64,
    pub receipt: Option<String>,
    keyring_commitment: Vec<u8>,
    cipher: String,
    database_id: Vec<u8>,
    root_nonce: Vec<u8>,
    encrypted_root: Vec<u8>,
    keyring_nonce: Vec<u8>,
    encrypted_keyring: Vec<u8>,
    active_key: i64,
    pub encryptions: i64,
    check_nonce: Vec<u8>,
    key_check: Vec<u8>,
}
impl Policy {
    pub(crate) fn matches_database_context(&self, intent: &crate::key_lifecycle::Intent) -> bool {
        self.cipher == intent.cipher.format()
            && self
                .database_id
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                == intent.database_id
    }
    pub(crate) fn matches_predecessor(&self, intent: &crate::key_lifecycle::Intent) -> bool {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        self.generation == intent.current_generation
            && self.active_id() == intent.current_storage_key_version
            && self.cipher == intent.cipher.format()
            && hex(&self.database_id) == intent.database_id
            && hex(&self.keyring_commitment) == intent.current_keyring_commitment
    }
    pub fn verifies_resident(&self, resident: &ResidentKeys) -> bool {
        use subtle::ConstantTimeEq;
        if self.version != VERSION
            || self.cipher != resident.cipher().format()
            || resident.database_id.as_slice() != self.database_id
            || i64::from(resident.active_id()) != self.active_key
            || !resident
                .commitment()
                .is_ok_and(|tag| bool::from(tag.as_slice().ct_eq(&self.keyring_commitment)))
        {
            return false;
        }
        resident
            .encryption_key(resident.active_id())
            .ok()
            .and_then(|key| {
                envelope::open_with_cipher(
                    resident.cipher(),
                    key,
                    &self.check_nonce,
                    &self.key_check,
                    &aad(CHECK_AAD, &resident.database_id),
                )
                .ok()
            })
            .is_some_and(|check| check.as_slice() == envelope::CHECK)
    }
    pub fn reject_check_nonce_collision(&self, db: &Connection) -> Result<(), &'static str> {
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM keys WHERE storage_key_id=?1 AND nonce=?2",
                params![self.active_key, self.check_nonce],
                |r| r.get(0),
            )
            .map_err(|_| "storage unavailable")?;
        if count != 0 {
            return Err("storage nonce collision detected");
        }
        Ok(())
    }
    pub fn active_id(&self) -> u32 {
        u32::try_from(self.active_key).unwrap_or(0)
    }
    pub fn rewrap(
        &mut self,
        unseal: &[u8; 32],
        keys: &ResidentKeys,
        encryptions: i64,
    ) -> Result<(), &'static str> {
        let cipher = self.cipher()?;
        if keys.cipher != cipher || keys.database_id.as_slice() != self.database_id {
            return Err("key hierarchy identity mismatch");
        }
        let root = Zeroizing::new(crypto::random::<32>()?);
        let (nonce, encrypted) = envelope::seal_with_cipher(
            cipher,
            unseal,
            root.as_slice(),
            &aad(ROOT_AAD, &keys.database_id),
        )?;
        if nonce.as_slice() == self.root_nonce {
            return Err("root nonce collision detected");
        }
        self.root_nonce = nonce.to_vec();
        self.encrypted_root = encrypted;
        let encoded =
            Zeroizing::new(serde_json::to_vec(&keys.ring).map_err(|_| "keyring encoding failed")?);
        let (nonce, encrypted) = envelope::seal_with_cipher(
            cipher,
            &root,
            &encoded,
            &aad(KEYRING_AAD, &keys.database_id),
        )?;
        self.keyring_nonce = nonce.to_vec();
        self.encrypted_keyring = encrypted;
        if self.active_id() != keys.active_id() {
            let (nonce, check) = envelope::seal_with_cipher(
                cipher,
                keys.encryption_key(keys.active_id())?,
                envelope::CHECK,
                &aad(CHECK_AAD, &keys.database_id),
            )?;
            self.check_nonce = nonce.to_vec();
            self.key_check = check;
        }
        self.active_key = i64::from(keys.active_id());
        self.keyring_commitment = keys.commitment()?.to_vec();
        self.encryptions = encryptions;
        Ok(())
    }
    pub fn replace(
        &self,
        db: &impl crate::cluster::database::Execute,
        previous_generation: u64,
    ) -> Result<(), &'static str> {
        let changed=db.execute("UPDATE storage_policy SET root_nonce=?1,encrypted_root=?2,keyring_nonce=?3,encrypted_keyring=?4,active_key=?5,encryptions=?6,check_nonce=?7,key_check=?8,generation=?9,unseal_encryptions=?10,receipt=?11,keyring_commitment=?12 WHERE singleton=1 AND generation=?13",
            params![self.root_nonce,self.encrypted_root,self.keyring_nonce,self.encrypted_keyring,self.active_key,self.encryptions,self.check_nonce,self.key_check,(self.generation as i64),self.unseal_encryptions,self.receipt,self.keyring_commitment,(previous_generation as i64)])
            .map_err(|_|"key hierarchy commit failed")?;
        if changed != 1 {
            return Err("key hierarchy generation changed");
        }
        Ok(())
    }
    pub fn read(db: &Connection) -> Result<Option<Self>, &'static str> {
        let result:Option<Self>=db.query_row(
            "SELECT version,cipher,database_id,root_nonce,encrypted_root,keyring_nonce,encrypted_keyring,active_key,encryptions,check_nonce,key_check,generation,unseal_encryptions,receipt,keyring_commitment FROM storage_policy WHERE singleton=1",
            [], |r| Ok(Self { version:r.get(0)?, cipher:r.get(1)?, database_id:r.get(2)?, root_nonce:r.get(3)?, encrypted_root:r.get(4)?, keyring_nonce:r.get(5)?, encrypted_keyring:r.get(6)?, active_key:r.get(7)?, encryptions:r.get(8)?, check_nonce:r.get(9)?, key_check:r.get(10)?, generation:u64::try_from(r.get::<_,i64>(11)?).map_err(|_|rusqlite::Error::InvalidQuery)?, unseal_encryptions:r.get(12)?, receipt:r.get(13)?, keyring_commitment:r.get(14)? })
        ).optional().map_err(|_| "unsupported storage hierarchy; use a fresh development database")?;
        if result
            .as_ref()
            .is_some_and(|p| p.version != VERSION || p.keyring_commitment.len() != 48)
        {
            return Err("unsupported storage hierarchy; use a fresh development database");
        }
        if let Some(policy) = &result {
            if let Some(encoded) = &policy.receipt {
                if encoded.len() > 8192 {
                    return Err("invalid key-maintenance receipt");
                }
                let receipt: crate::key_lifecycle::Receipt = serde_json::from_str(encoded)
                    .map_err(|_| {
                        "unsupported key-maintenance receipt; use fresh development storage"
                    })?;
                receipt.validate()?;
                let hex =
                    |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                if receipt.generation != policy.generation
                    || receipt.storage_key_version != policy.active_id()
                    || receipt.intent.cipher.format() != policy.cipher
                    || receipt.intent.database_id != hex(&policy.database_id)
                    || receipt.intent.proposed_keyring_commitment != hex(&policy.keyring_commitment)
                {
                    return Err("key-maintenance receipt hierarchy mismatch");
                }
            }
        }
        Ok(result)
    }
    pub fn initialize(
        unseal: &[u8; 32],
        cipher: StorageCipher,
    ) -> Result<(Self, ResidentKeys), &'static str> {
        let database_id = crypto::random::<16>()?;
        let root = Zeroizing::new(crypto::random::<32>()?);
        let entry = Entry::random(1)?;
        let resident = ResidentKeys {
            cipher,
            database_id,
            ring: Keyring {
                version: 2,
                active: 1,
                keys: vec![entry],
            },
        };
        let (root_nonce, encrypted_root) = envelope::seal_with_cipher(
            cipher,
            unseal,
            root.as_slice(),
            &aad(ROOT_AAD, &database_id),
        )?;
        let encoded = Zeroizing::new(
            serde_json::to_vec(&resident.ring).map_err(|_| "keyring encoding failed")?,
        );
        let (keyring_nonce, encrypted_keyring) =
            envelope::seal_with_cipher(cipher, &root, &encoded, &aad(KEYRING_AAD, &database_id))?;
        let (check_nonce, key_check) = envelope::seal_with_cipher(
            cipher,
            resident.encryption_key(1)?,
            envelope::CHECK,
            &aad(CHECK_AAD, &database_id),
        )?;
        Ok((
            Self {
                version: VERSION,
                generation: 1,
                unseal_encryptions: 1,
                receipt: None,
                keyring_commitment: resident.commitment()?.to_vec(),
                cipher: cipher.format().into(),
                database_id: database_id.to_vec(),
                root_nonce: root_nonce.to_vec(),
                encrypted_root,
                keyring_nonce: keyring_nonce.to_vec(),
                encrypted_keyring,
                active_key: 1,
                encryptions: 1,
                check_nonce: check_nonce.to_vec(),
                key_check,
            },
            resident,
        ))
    }
    pub fn persist(&self, db: &impl crate::cluster::database::Execute) -> Result<(), &'static str> {
        db.execute(
            "INSERT INTO storage_policy(singleton,version,cipher,database_id,root_nonce,encrypted_root,keyring_nonce,encrypted_keyring,active_key,encryptions,check_nonce,key_check,generation,unseal_encryptions,receipt,keyring_commitment) VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            params![self.version,self.cipher,self.database_id,self.root_nonce,self.encrypted_root,self.keyring_nonce,self.encrypted_keyring,self.active_key,self.encryptions,self.check_nonce,self.key_check,(self.generation as i64),self.unseal_encryptions,self.receipt,self.keyring_commitment],
        ).map_err(|_| "storage hierarchy initialization failed")?;
        Ok(())
    }
    pub fn cipher(&self) -> Result<StorageCipher, &'static str> {
        StorageCipher::from_format(&self.cipher)
    }
    pub fn unlock(
        &self,
        unseal: &[u8; 32],
        cipher: StorageCipher,
    ) -> Result<ResidentKeys, &'static str> {
        if self.version != VERSION
            || self.generation == 0
            || !(1..=envelope::MAX_ENCRYPTIONS).contains(&self.unseal_encryptions)
            || self.cipher != cipher.format()
            || !(1..=envelope::MAX_ENCRYPTIONS).contains(&self.encryptions)
            || self.encrypted_root.len() != 48
            || self.encrypted_keyring.len() > 32768
            || self.keyring_commitment.len() != 48
        {
            return Err("unsupported storage hierarchy");
        }
        let database_id: [u8; 16] = self
            .database_id
            .as_slice()
            .try_into()
            .map_err(|_| "invalid database identity")?;
        let opened = envelope::open_with_cipher(
            cipher,
            unseal,
            &self.root_nonce,
            &self.encrypted_root,
            &aad(ROOT_AAD, &database_id),
        )?;
        if opened.len() != 32 {
            return Err("invalid root key");
        }
        let mut root = Zeroizing::new([0; 32]);
        root.copy_from_slice(&opened);
        let encoded = envelope::open_with_cipher(
            cipher,
            &root,
            &self.keyring_nonce,
            &self.encrypted_keyring,
            &aad(KEYRING_AAD, &database_id),
        )?;
        let ring: Keyring =
            serde_json::from_slice(&encoded).map_err(|_| "invalid storage keyring")?;
        if ring.version != 2
            || ring.active == 0
            || i64::from(ring.active) != self.active_key
            || ring.keys.is_empty()
            || ring.keys.len() > 64
            || ring.keys.iter().any(|e| e.id == 0)
            || ring
                .keys
                .iter()
                .map(|e| e.id)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != ring.keys.len()
        {
            return Err("invalid storage keyring");
        }
        let resident = ResidentKeys {
            cipher,
            database_id,
            ring,
        };
        if !self.verifies_resident(&resident) {
            return Err("storage key verification failed");
        }
        Ok(resident)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitment_rejects_each_purpose_key_and_context_mismatch() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (policy, keys) = Policy::initialize(&[7; 32], cipher).unwrap();
            assert!(policy.verifies_resident(&keys));
            for field in 0..7 {
                let mut wrong = policy.unlock(&[7; 32], cipher).unwrap();
                match field {
                    0 => wrong.ring.keys[0].key[0] ^= 1,
                    1 => wrong.ring.keys[0].inventory_key[0] ^= 1,
                    2 => wrong.ring.keys[0].index_key[0] ^= 1,
                    3 => wrong.database_id[0] ^= 1,
                    4 => wrong.ring.active += 1,
                    5 => wrong.ring.version += 1,
                    _ => {
                        wrong.cipher = if cipher == StorageCipher::Aes256Gcm {
                            StorageCipher::ChaCha20Poly1305
                        } else {
                            StorageCipher::Aes256Gcm
                        }
                    }
                }
                assert!(
                    !policy.verifies_resident(&wrong),
                    "mismatched field {field}"
                );
            }
        }
    }
    #[test]
    fn storage_transfer_is_fixed_width_typed_and_covers_every_purpose_key() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (_policy, keys) = Policy::initialize(&[7; 32], cipher).unwrap();
            let keys = keys.rotated().unwrap();
            let raw = keys.transfer_bytes().unwrap();
            let restored = ResidentKeys::from_transfer_bytes(raw.as_slice()).unwrap();
            assert!(restored.same_keys(&keys));
            for length in 0..TRANSFER_BYTES {
                assert!(ResidentKeys::from_transfer_bytes(&raw[..length]).is_err());
            }
            let mut longer = Zeroizing::new(raw.to_vec());
            longer.push(0);
            assert!(ResidentKeys::from_transfer_bytes(&longer).is_err());
            for offset in [0, 8, 25, 29, 33, 34] {
                let mut wrong = Zeroizing::new(*raw);
                wrong[offset] = 255;
                assert!(ResidentKeys::from_transfer_bytes(wrong.as_slice()).is_err());
            }
            for offset in [38, 70, 102] {
                let mut wrong = Zeroizing::new(*raw);
                wrong[offset] ^= 1;
                let changed = ResidentKeys::from_transfer_bytes(wrong.as_slice()).unwrap();
                assert!(!changed.same_keys(&keys));
                assert!(changed.commitment().unwrap() != keys.commitment().unwrap());
            }
        }
    }

    #[test]
    fn commitment_persists_across_rekey_and_changes_with_full_rotation() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let db = Connection::open_in_memory().unwrap();
            db.execute_batch(crate::schema::APPLICATION).unwrap();
            let (policy, keys) = Policy::initialize(&[7; 32], cipher).unwrap();
            policy.persist(&db).unwrap();
            let original = policy.keyring_commitment.clone();
            let mut policy = Policy::read(&db).unwrap().unwrap();
            assert!(policy.verifies_resident(&keys));
            policy.rewrap(&[8; 32], &keys, 1).unwrap();
            policy.generation = 2;
            policy.replace(&db, 1).unwrap();
            let mut policy = Policy::read(&db).unwrap().unwrap();
            assert_eq!(policy.keyring_commitment, original);
            assert!(policy.unlock(&[7; 32], cipher).is_err());
            assert!(keys.same_keys(&policy.unlock(&[8; 32], cipher).unwrap()));
            let next = keys.rotated().unwrap();
            policy.unseal_encryptions = 2;
            policy.rewrap(&[8; 32], &next, 1).unwrap();
            policy.generation = 3;
            policy.replace(&db, 2).unwrap();
            let policy = Policy::read(&db).unwrap().unwrap();
            assert_ne!(policy.keyring_commitment, original);
            assert!(!policy.verifies_resident(&keys));
            assert!(next.same_keys(&policy.unlock(&[8; 32], cipher).unwrap()));
            db.execute(
                "UPDATE storage_policy SET keyring_commitment=?1",
                [vec![0_u8; 48]],
            )
            .unwrap();
            let policy = Policy::read(&db).unwrap().unwrap();
            assert!(!policy.verifies_resident(&next));
            assert!(policy.unlock(&[8; 32], cipher).is_err());
        }
    }

    #[test]
    fn independent_key_layers_and_roundtrip() {
        let cipher = StorageCipher::default();
        let unseal = [7; 32];
        let (policy, keys) = Policy::initialize(&unseal, cipher).unwrap();
        let opened_root = envelope::open_with_cipher(
            cipher,
            &unseal,
            &policy.root_nonce,
            &policy.encrypted_root,
            &aad(ROOT_AAD, &keys.database_id),
        )
        .unwrap();
        assert_ne!(opened_root.as_slice(), unseal);
        let storage = keys.encryption_key(keys.active_id()).unwrap();
        assert_ne!(storage, &unseal);
        assert_ne!(storage.as_slice(), opened_root.as_slice());
        // The unseal key cannot skip the root layer.
        assert!(envelope::open_with_cipher(
            cipher,
            &unseal,
            &policy.keyring_nonce,
            &policy.encrypted_keyring,
            &aad(KEYRING_AAD, &keys.database_id)
        )
        .is_err());
        let metadata = b"tenant:a:key:1";
        let record_aad = keys.record_aad(1, metadata);
        let (nonce, encrypted) =
            envelope::seal_with_cipher(cipher, storage, b"private record", &record_aad).unwrap();
        assert!(
            envelope::open_with_cipher(cipher, &unseal, &nonce, &encrypted, &record_aad).is_err()
        );
        let restored = policy.unlock(&unseal, cipher).unwrap();
        assert_eq!(
            envelope::open_with_cipher(
                cipher,
                restored.encryption_key(1).unwrap(),
                &nonce,
                &encrypted,
                &restored.record_aad(1, metadata)
            )
            .unwrap()
            .as_slice(),
            b"private record"
        );
        assert!(restored.encryption_key(2).is_err());
        assert!(policy.unlock(&[8; 32], cipher).is_err());
    }

    #[test]
    fn corrupted_layers_and_cross_database_substitution_fail_closed() {
        let cipher = StorageCipher::default();
        for field in 0..10 {
            let (mut policy, _) = Policy::initialize(&[7; 32], cipher).unwrap();
            match field {
                0 => policy.root_nonce[0] ^= 1,
                1 => policy.encrypted_root[0] ^= 1,
                2 => policy.keyring_nonce[0] ^= 1,
                3 => policy.encrypted_keyring[0] ^= 1,
                4 => policy.check_nonce[0] ^= 1,
                5 => policy.key_check[0] ^= 1,
                6 => policy.database_id[0] ^= 1,
                7 => policy.active_key = 2,
                8 => policy.version = 2,
                _ => policy.cipher = "unknown".into(),
            }
            assert!(policy.unlock(&[7; 32], cipher).is_err(), "field {field}");
        }
        let (mut first, _) = Policy::initialize(&[7; 32], cipher).unwrap();
        let (second, _) = Policy::initialize(&[7; 32], cipher).unwrap();
        first.root_nonce = second.root_nonce;
        first.encrypted_root = second.encrypted_root;
        assert!(first.unlock(&[7; 32], cipher).is_err());
        let (mut first, _) = Policy::initialize(&[7; 32], cipher).unwrap();
        let (second, _) = Policy::initialize(&[7; 32], cipher).unwrap();
        first.keyring_nonce = second.keyring_nonce;
        first.encrypted_keyring = second.encrypted_keyring;
        assert!(first.unlock(&[7; 32], cipher).is_err());
    }
}
#[test]
fn purpose_keys_are_independent_and_rotate_as_one_versioned_entry() {
    for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
        let (policy, keys) = Policy::initialize(&[7; 32], cipher).unwrap();
        assert_ne!(
            keys.encryption_key(1).unwrap(),
            keys.inventory_key(1).unwrap()
        );
        assert_ne!(keys.encryption_key(1).unwrap(), keys.index_key(1).unwrap());
        assert_ne!(keys.inventory_key(1).unwrap(), keys.index_key(1).unwrap());
        let mut unlocked = policy.unlock(&[7; 32], cipher).unwrap();
        assert!(keys.same_keys(&unlocked));
        unlocked.ring.keys[0].inventory_key[0] ^= 1;
        assert!(!keys.same_keys(&unlocked));
        assert!(!policy.verifies_resident(&unlocked));
        let mut unlocked = policy.unlock(&[7; 32], cipher).unwrap();
        unlocked.ring.keys[0].index_key[0] ^= 1;
        assert!(!keys.same_keys(&unlocked));
        assert!(!policy.verifies_resident(&unlocked));
        let next = keys.rotated().unwrap();
        assert_eq!(next.active_id(), 2);
        assert_ne!(
            keys.encryption_key(1).unwrap(),
            next.encryption_key(2).unwrap()
        );
        assert_ne!(
            keys.inventory_key(1).unwrap(),
            next.inventory_key(2).unwrap()
        );
        assert_ne!(keys.index_key(1).unwrap(), next.index_key(2).unwrap());
        assert!(next.encryption_key(1).is_err());
        assert!(next.inventory_key(1).is_err());
        assert!(next.index_key(1).is_err());
    }
}
