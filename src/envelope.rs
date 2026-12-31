//! AEAD envelope format v4 (independent of the key-hierarchy version): explicitly selected AEAD, a 96-bit random nonce, full 128-bit tag,
//! and domain-separated authenticated metadata. Never auto-detect a legacy cipher.
use crate::crypto;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use chacha20poly1305::aead::{
    Aead as ChaChaAead, KeyInit as ChaChaKeyInit, Payload as ChaChaPayload,
};
use chacha20poly1305::ChaCha20Poly1305;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageCipher {
    #[default]
    #[serde(rename = "chacha20-poly1305")]
    ChaCha20Poly1305,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
}
impl StorageCipher {
    pub(crate) fn format(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305-96-v4",
            Self::Aes256Gcm => "aes-256-gcm-96-v4",
        }
    }
    pub(crate) fn from_format(value: &str) -> Result<Self, &'static str> {
        match value {
            "chacha20-poly1305-96-v4" => Ok(Self::ChaCha20Poly1305),
            "aes-256-gcm-96-v4" => Ok(Self::Aes256Gcm),
            _ => Err("unsupported storage cipher"),
        }
    }
}
pub const MAX_ENCRYPTIONS: i64 = 1 << 24;
const DOMAIN: &[u8] = b"pqc-service:storage:v4\0";
pub const CHECK: &[u8] = b"pqc-service storage-key check v4";
fn aad(cipher: StorageCipher, metadata: &[u8]) -> Vec<u8> {
    let mut a = DOMAIN.to_vec();
    a.extend_from_slice(cipher.format().as_bytes());
    a.push(0);
    a.extend_from_slice(metadata);
    a
}
pub fn seal(
    key: &[u8; 32],
    plaintext: &[u8],
    metadata: &[u8],
) -> Result<([u8; 12], Vec<u8>), &'static str> {
    seal_with_cipher(StorageCipher::default(), key, plaintext, metadata)
}
pub(crate) fn seal_with_cipher(
    algorithm: StorageCipher,
    key: &[u8; 32],
    plaintext: &[u8],
    metadata: &[u8],
) -> Result<([u8; 12], Vec<u8>), &'static str> {
    let nonce = crypto::random::<12>()?;
    let associated = aad(algorithm, metadata);
    let payload = Payload {
        msg: plaintext,
        aad: &associated,
    };
    let encrypted = match algorithm {
        StorageCipher::Aes256Gcm => Aes256Gcm::new(key.into())
            .encrypt(&Nonce::from(nonce), payload)
            .map_err(|_| "encryption failed"),
        StorageCipher::ChaCha20Poly1305 => ChaCha20Poly1305::new(key.into())
            .encrypt(
                (&nonce).into(),
                ChaChaPayload {
                    msg: plaintext,
                    aad: &associated,
                },
            )
            .map_err(|_| "encryption failed"),
    }?;
    Ok((nonce, encrypted))
}
pub fn open(
    key: &[u8; 32],
    nonce: &[u8],
    encrypted: &[u8],
    metadata: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    open_with_cipher(StorageCipher::default(), key, nonce, encrypted, metadata)
}
pub(crate) fn open_with_cipher(
    algorithm: StorageCipher,
    key: &[u8; 32],
    nonce: &[u8],
    encrypted: &[u8],
    metadata: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| "invalid storage nonce")?;
    let associated = aad(algorithm, metadata);
    let payload = Payload {
        msg: encrypted,
        aad: &associated,
    };
    match algorithm {
        StorageCipher::Aes256Gcm => Aes256Gcm::new(key.into())
            .decrypt(&Nonce::from(nonce), payload)
            .map_err(|_| "stored record authentication failed"),
        StorageCipher::ChaCha20Poly1305 => ChaCha20Poly1305::new(key.into())
            .decrypt(
                (&nonce).into(),
                ChaChaPayload {
                    msg: encrypted,
                    aad: &associated,
                },
            )
            .map_err(|_| "stored record authentication failed"),
    }
    .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_ciphers_require_the_selected_algorithm_and_authenticated_context() {
        for cipher in [StorageCipher::ChaCha20Poly1305, StorageCipher::Aes256Gcm] {
            let (nonce, encrypted) =
                seal_with_cipher(cipher, &[7; 32], b"private", b"context").unwrap();
            assert_eq!(nonce.len(), 12);
            assert_eq!(encrypted.len(), b"private".len() + 16);
            assert_eq!(
                open_with_cipher(cipher, &[7; 32], &nonce, &encrypted, b"context")
                    .unwrap()
                    .as_slice(),
                b"private"
            );
            assert!(open_with_cipher(cipher, &[7; 32], &nonce, &encrypted, b"different").is_err());
            let other = if cipher == StorageCipher::Aes256Gcm {
                StorageCipher::ChaCha20Poly1305
            } else {
                StorageCipher::Aes256Gcm
            };
            assert!(open_with_cipher(other, &[7; 32], &nonce, &encrypted, b"context").is_err());
        }
    }
    #[test]
    fn aes256_gcm_matches_nist_zero_key_vector() {
        // NIST GCM test case: 256-bit all-zero key, 96-bit all-zero IV,
        // 128-bit all-zero plaintext, empty AAD, full 128-bit tag.
        let cipher = Aes256Gcm::new_from_slice(&[0; 32]).unwrap();
        let ct = cipher
            .encrypt(&Nonce::from([0; 12]), [0u8; 16].as_slice())
            .unwrap();
        assert_eq!(
            ct,
            vec![
                0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
                0x9d, 0x18, 0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5,
                0xd4, 0x8a, 0xb9, 0x19
            ]
        );
    }
    #[test]
    fn envelopes_authenticate_metadata_and_reject_nonce_or_cipher_changes() {
        let (nonce, ct) = seal(&[7; 32], b"secret", b"tenant-a:key1").unwrap();
        assert_eq!(
            open(&[7; 32], &nonce, &ct, b"tenant-a:key1")
                .unwrap()
                .as_slice(),
            b"secret"
        );
        assert!(open(&[7; 32], &nonce, &ct, b"tenant-b:key1").is_err());
        assert!(open(&[8; 32], &nonce, &ct, b"tenant-a:key1").is_err());
        assert!(open(&[7; 32], &[0; 24], &ct, b"tenant-a:key1").is_err());
        let mut changed = ct;
        changed[0] ^= 1;
        assert!(open(&[7; 32], &nonce, &changed, b"tenant-a:key1").is_err());
    }
}
