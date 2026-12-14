//! Storage format v2: AES-256-GCM, a 96-bit random nonce, full 128-bit tag,
//! and domain-separated authenticated metadata. Never auto-detect a legacy cipher.
use crate::crypto;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use zeroize::Zeroizing;

pub const CIPHER: &str = "aes-256-gcm-96-v2";
pub const MAX_ENCRYPTIONS: i64 = 1 << 24;
const DOMAIN: &[u8] = b"pqc-service:key-record:v2:aes-256-gcm\0";
pub const CHECK: &[u8] = b"pqc-service wrapping-key check v2";
pub const CHECK_AAD: &[u8] = b"pqc-service:wrapping-key-check:v2\0";
fn aad(metadata: &[u8]) -> Vec<u8> {
    let mut a = DOMAIN.to_vec();
    a.extend_from_slice(metadata);
    a
}
pub fn seal(
    key: &[u8; 32],
    plaintext: &[u8],
    metadata: &[u8],
) -> Result<([u8; 12], Vec<u8>), &'static str> {
    let nonce = crypto::random::<12>()?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid wrapping key")?;
    let encrypted = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad(metadata),
            },
        )
        .map_err(|_| "encryption failed")?;
    Ok((nonce, encrypted))
}
pub fn open(
    key: &[u8; 32],
    nonce: &[u8],
    encrypted: &[u8],
    metadata: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| "invalid AES-GCM nonce")?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid wrapping key")?;
    cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: encrypted,
                aad: &aad(metadata),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "stored record authentication failed")
}

#[cfg(test)]
mod tests {
    use super::*;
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
