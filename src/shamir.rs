//! Manual-unseal shares. The established vsss-rs implementation performs Shamir
//! splitting/reconstruction; this module only bounds, groups and encodes artifacts.
use crate::crypto::{self, OsRandom};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{collections::BTreeSet, panic::AssertUnwindSafe};
use subtle::ConstantTimeEq;
use vsss_rs::Gf256;
use zeroize::Zeroizing;

pub const MAX_SHARES: u8 = 16;
const HEADER: usize = 22;
const RAW_BYTES: usize = 33;
const CONFIRMATION_START: usize = HEADER + RAW_BYTES;
const CHECKSUM_START: usize = CONFIRMATION_START + 48;
const CONFIRMATION_DOMAIN: &[u8] = b"keyloom:manual-unseal:key-confirmation:v1\0";
const BYTES: usize = CHECKSUM_START + 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ManualUnseal {
    Shamir {
        threshold: u8,
        shares: u8,
        #[serde(default = "default_timeout")]
        session_timeout_seconds: u64,
    },
}
impl Default for ManualUnseal {
    fn default() -> Self {
        Self::Shamir {
            threshold: 3,
            shares: 5,
            session_timeout_seconds: 600,
        }
    }
}
fn default_timeout() -> u64 {
    600
}
impl ManualUnseal {
    pub fn validate(&self) -> Result<(), &'static str> {
        let Self::Shamir {
            threshold,
            shares,
            session_timeout_seconds,
        } = self;
        if !(1..=3600).contains(session_timeout_seconds) {
            return Err("unseal session timeout must be 1..=3600 seconds");
        }
        parameters(*threshold, *shares)
    }
    pub fn threshold(&self) -> u8 {
        let Self::Shamir { threshold, .. } = self;
        *threshold
    }
    pub fn shares(&self) -> u8 {
        let Self::Shamir { shares, .. } = self;
        *shares
    }
    pub fn timeout(&self) -> std::time::Duration {
        let Self::Shamir {
            session_timeout_seconds,
            ..
        } = self;
        std::time::Duration::from_secs(*session_timeout_seconds)
    }
    pub fn mode(&self) -> &'static str {
        "shamir"
    }
}
fn parameters(threshold: u8, shares: u8) -> Result<(), &'static str> {
    if !(2..=MAX_SHARES).contains(&threshold) || shares < threshold || shares > MAX_SHARES {
        return Err("require 2 <= threshold <= shares <= 16");
    }
    Ok(())
}

// Deliberately no Debug/Serialize: shares must not appear in logs or API replies.
pub struct Share(Zeroizing<[u8; BYTES]>);
impl Share {
    pub fn parse(encoded: &str) -> Result<Self, &'static str> {
        if encoded.len() != BYTES.div_ceil(3) * 4 {
            return Err("invalid unseal share");
        }
        let decoded = Zeroizing::new(B64.decode(encoded).map_err(|_| "invalid unseal share")?);
        let canonical = Zeroizing::new(B64.encode(&*decoded));
        if decoded.len() != BYTES || canonical.as_str() != encoded {
            return Err("invalid unseal share");
        }
        let mut bytes = Zeroizing::new([0; BYTES]);
        bytes.copy_from_slice(&decoded);
        let checksum = Sha384::digest(&bytes[..CHECKSUM_START]);
        if &bytes[..4] != b"KLS1" || !bool::from(bytes[CHECKSUM_START..].ct_eq(&checksum[..16])) {
            return Err("invalid unseal share");
        }
        parameters(bytes[20], bytes[21])?;
        if bytes[HEADER] == 0 || bytes[HEADER] > bytes[21] {
            return Err("invalid unseal share");
        }
        Ok(Self(bytes))
    }
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(B64.encode(self.0.as_slice()))
    }
    pub fn threshold(&self) -> u8 {
        self.0[20]
    }
    pub fn count(&self) -> u8 {
        self.0[21]
    }
    pub fn identifier(&self) -> u8 {
        self.0[HEADER]
    }
    pub fn set_id(&self) -> [u8; 16] {
        self.0[4..20].try_into().expect("fixed share header")
    }
    pub fn same_set(&self, other: &Self) -> bool {
        self.threshold() == other.threshold()
            && self.count() == other.count()
            && self.set_id() == other.set_id()
            && bool::from(
                self.0[CONFIRMATION_START..CHECKSUM_START]
                    .ct_eq(&other.0[CONFIRMATION_START..CHECKSUM_START]),
            )
    }
}

pub fn split(key: &[u8; 32], threshold: u8, shares: u8) -> Result<Vec<Share>, &'static str> {
    split_with_rng(key, threshold, shares, &mut OsRandom)
}
pub fn split_with_rng(
    key: &[u8; 32],
    threshold: u8,
    shares: u8,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Vec<Share>, &'static str> {
    parameters(threshold, shares)?;
    let set_id = crypto::random::<16>()?;
    // vsss-rs uses the infallible RNG trait. OS acquisition failure unwinds and
    // fails this offline operation; no bytes are replaced with a weak fallback.
    let raw = std::panic::catch_unwind(AssertUnwindSafe(|| {
        Gf256::split_array(threshold as usize, shares as usize, key, rng)
    }))
    .map_err(|_| "share randomness unavailable")?
    .map_err(|_| "share generation failed")?;
    let raw = Zeroizing::new(raw);
    raw.iter()
        .map(|share| {
            if share.len() != RAW_BYTES {
                return Err("unexpected share encoding");
            }
            let mut bytes = Zeroizing::new([0; BYTES]);
            bytes[..4].copy_from_slice(b"KLS1");
            bytes[4..20].copy_from_slice(&set_id);
            bytes[20] = threshold;
            bytes[21] = shares;
            bytes[HEADER..CONFIRMATION_START].copy_from_slice(share);
            let mut confirmation = <Hmac<Sha384> as Mac>::new_from_slice(key)
                .map_err(|_| "key confirmation failed")?;
            confirmation.update(CONFIRMATION_DOMAIN);
            confirmation.update(&bytes[4..HEADER]);
            bytes[CONFIRMATION_START..CHECKSUM_START]
                .copy_from_slice(&confirmation.finalize().into_bytes());
            let checksum = Sha384::digest(&bytes[..CHECKSUM_START]);
            bytes[CHECKSUM_START..].copy_from_slice(&checksum[..16]);
            Ok(Share(bytes))
        })
        .collect()
}
pub fn combine(shares: &[Share]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let first = shares.first().ok_or("no shares supplied")?;
    if shares.len() < first.threshold() as usize || shares.len() > first.count() as usize {
        return Err("insufficient or excessive shares");
    }
    let mut seen = BTreeSet::new();
    for share in shares {
        if !first.same_set(share) || !seen.insert(share.identifier()) {
            return Err("mixed or duplicate shares");
        }
    }
    let raw = Zeroizing::new(
        shares
            .iter()
            .map(|s| s.0[HEADER..CONFIRMATION_START].to_vec())
            .collect::<Vec<_>>(),
    );
    let recovered =
        Zeroizing::new(Gf256::combine_array(&*raw).map_err(|_| "share recovery failed")?);
    if recovered.len() != 32 {
        return Err("invalid recovered key");
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&recovered);
    let mut confirmation =
        <Hmac<Sha384> as Mac>::new_from_slice(&*key).map_err(|_| "key confirmation failed")?;
    confirmation.update(CONFIRMATION_DOMAIN);
    confirmation.update(&first.0[4..HEADER]);
    confirmation
        .verify_slice(&first.0[CONFIRMATION_START..CHECKSUM_START])
        .map_err(|_| "recovered key confirmation failed")?;
    Ok(key)
}
