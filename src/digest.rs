//! A versioned, purpose-bound application signing format using pure ML-DSA.
//! This is not FIPS 204 HashML-DSA. SDKs must independently reconstruct these bytes.
use crate::profile::{DataPolicy, Profile};
pub const FORMAT: &str = "pqc-digest-envelope-v1";
const DOMAIN: &[u8] = b"PQC-DIGEST-SIGNATURE\0\x01";
fn field(out: &mut Vec<u8>, value: &[u8]) -> Result<(), &'static str> {
    let size: u16 = value
        .len()
        .try_into()
        .map_err(|_| "digest envelope field too large")?;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}
pub fn signing_input(
    profile: &Profile,
    key_id: &str,
    digest: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if profile.algorithm.is_kem()
        || !profile.algorithm.descriptor().implemented
        || profile.effective_data_policy() != DataPolicy::DigestOnly
    {
        return Err("not a digest signing profile");
    }
    profile.validate_data_policy()?;
    let algorithm = profile.digest_algorithm.ok_or("digest algorithm missing")?;
    if digest.len() != algorithm.byte_len()
        || key_id.len() != 32
        || !key_id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid digest or key identifier");
    }
    let mut out = DOMAIN.to_vec();
    for value in [
        b"v1".as_slice(),
        profile.algorithm.name().as_bytes(),
        profile.id.as_bytes(),
    ] {
        field(&mut out, value)?;
    }
    out.extend_from_slice(&profile.revision.to_be_bytes());
    for value in [
        key_id.as_bytes(),
        profile.context.as_bytes(),
        algorithm.name().as_bytes(),
        digest,
    ] {
        field(&mut out, value)?;
    }
    Ok(out)
}
