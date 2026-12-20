use crate::profile::Algorithm;
use fips203::{
    ml_kem_1024 as kem,
    traits::{Decaps, Encaps, KeyGen as KemGen, SerDes as KemBytes},
};
use fips204::{
    ml_dsa_87 as dsa,
    traits::{KeyGen as DsaGen, SerDes as DsaBytes, Signer, Verifier},
};
use rand_core::{CryptoRng, Error, RngCore};
use zeroize::Zeroizing;

// Always request fresh OS bytes; never retain a seeded userspace generator.
pub struct OsRandom;
impl CryptoRng for OsRandom {}
impl RngCore for OsRandom {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // Required trait method; selected crypto APIs use try_fill_bytes instead.
        // A failure here unwinds the operation, never supplies fallback bytes.
        self.try_fill_bytes(dest)
            .expect("operating system randomness unavailable")
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let started = std::time::Instant::now();
        let result = getrandom::getrandom(dest).map_err(Error::new);
        eprintln!(
            "{{\"measurement\":\"rng_acquisition\",\"elapsed_us\":{},\"success\":{}}}",
            started.elapsed().as_micros(),
            result.is_ok()
        );
        result
    }
}
pub type CryptoResult<T> = Result<T, &'static str>;
pub fn random<const N: usize>() -> CryptoResult<[u8; N]> {
    let mut b = [0; N];
    getrandom::getrandom(&mut b).map_err(|_| "randomness unavailable")?;
    Ok(b)
}
pub fn generate(a: &Algorithm) -> CryptoResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    generate_with_rng(a, &mut OsRandom)
}
pub fn generate_with_rng(
    a: &Algorithm,
    rng: &mut impl CryptoRngCore,
) -> CryptoResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    match a {
        Algorithm::MlKem768 | Algorithm::MlDsa65 => Err("algorithm provider unavailable"),
        Algorithm::MlKem1024 => {
            let (pk, sk) = kem::KG::try_keygen_with_rng(rng)?;
            let bytes = Zeroizing::new(sk.into_bytes());
            Ok((pk.into_bytes().to_vec(), Zeroizing::new(bytes.to_vec())))
        }
        Algorithm::MlDsa87 => {
            let (pk, sk) = dsa::KG::try_keygen_with_rng(rng)?;
            let bytes = Zeroizing::new(sk.into_bytes());
            Ok((pk.into_bytes().to_vec(), Zeroizing::new(bytes.to_vec())))
        }
    }
}
pub trait CryptoRngCore: CryptoRng + RngCore {}
impl<T: CryptoRng + RngCore> CryptoRngCore for T {}
pub fn sign(secret: &[u8], message: &[u8], context: &[u8]) -> CryptoResult<Vec<u8>> {
    sign_with_rng(secret, message, context, &mut OsRandom)
}
pub fn sign_with_rng(
    secret: &[u8],
    message: &[u8],
    context: &[u8],
    rng: &mut impl CryptoRngCore,
) -> CryptoResult<Vec<u8>> {
    let bytes = Zeroizing::new(secret.try_into().map_err(|_| "invalid key")?);
    let sk = dsa::PrivateKey::try_from_bytes(*bytes)?;
    Ok(sk.try_sign_with_rng(rng, message, context)?.to_vec())
}
pub fn verify(
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> CryptoResult<bool> {
    let pk = dsa::PublicKey::try_from_bytes(public.try_into().map_err(|_| "invalid key")?)?;
    let sig = signature
        .try_into()
        .map_err(|_| "invalid signature length")?;
    Ok(pk.verify(message, &sig, context))
}
pub fn encapsulate(public: &[u8]) -> CryptoResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    encapsulate_with_rng(public, &mut OsRandom)
}
pub fn encapsulate_with_rng(
    public: &[u8],
    rng: &mut impl CryptoRngCore,
) -> CryptoResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let pk = kem::EncapsKey::try_from_bytes(public.try_into().map_err(|_| "invalid key")?)?;
    let (ss, ct) = pk.try_encaps_with_rng(rng)?;
    let bytes = Zeroizing::new(ss.into_bytes());
    Ok((ct.into_bytes().to_vec(), Zeroizing::new(bytes.to_vec())))
}
pub fn decapsulate(secret: &[u8], ciphertext: &[u8]) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(secret.try_into().map_err(|_| "invalid key")?);
    let sk = kem::DecapsKey::try_from_bytes(*bytes)?;
    let ct = kem::CipherText::try_from_bytes(
        ciphertext
            .try_into()
            .map_err(|_| "invalid ciphertext length")?,
    )?;
    let bytes = Zeroizing::new(sk.try_decaps(&ct)?.into_bytes());
    Ok(Zeroizing::new(bytes.to_vec()))
}

/// ML-KEM-1024 ciphertext length in bytes, defined by FIPS 203.
pub const KEM_CIPHERTEXT_BYTES: usize = 1568;

/// Validate the final-standard ML-KEM-1024 public-key encoding before registration.
pub fn validate_kem_public(public: &[u8]) -> CryptoResult<()> {
    kem::EncapsKey::try_from_bytes(public.try_into().map_err(|_| "invalid public key length")?)
        .map(|_| ())
}

/// Algorithm-aware entry points used by the API. Never infer an algorithm from bytes.
pub fn encapsulate_for(
    a: &Algorithm,
    public: &[u8],
) -> CryptoResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    match a {
        Algorithm::MlKem1024 => encapsulate(public),
        _ => Err("unsupported KEM provider"),
    }
}
pub fn decapsulate_for(
    a: &Algorithm,
    secret: &[u8],
    ciphertext: &[u8],
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    match a {
        Algorithm::MlKem1024 => decapsulate(secret, ciphertext),
        _ => Err("unsupported KEM provider"),
    }
}
pub fn validate_public_for(a: &Algorithm, public: &[u8]) -> CryptoResult<()> {
    match a {
        Algorithm::MlKem1024 => validate_kem_public(public),
        _ => Err("unsupported KEM provider"),
    }
}
pub fn sign_for(
    a: &Algorithm,
    secret: &[u8],
    message: &[u8],
    context: &[u8],
) -> CryptoResult<Vec<u8>> {
    match a {
        Algorithm::MlDsa87 => sign(secret, message, context),
        _ => Err("unsupported signature provider"),
    }
}
pub fn verify_for(
    a: &Algorithm,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> CryptoResult<bool> {
    match a {
        Algorithm::MlDsa87 => verify(public, message, signature, context),
        _ => Err("unsupported signature provider"),
    }
}
