//! Published NIST ACVP example seeds/keys, not production secrets.
//! The deterministic RNG below exists only in this integration-test executable.
use pqc_service::{crypto, profile::Algorithm};
use rand_core::{CryptoRng, Error, RngCore};
use serde_json::Value;
struct KatRng {
    bytes: Vec<u8>,
    offset: usize,
}
impl CryptoRng for KatRng {}
impl RngCore for KatRng {
    fn next_u32(&mut self) -> u32 {
        panic!("unexpected RNG interface")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("unexpected RNG interface")
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).unwrap()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let end = self.offset + dest.len();
        let source = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| Error::new(std::io::Error::other("vector seed exhausted")))?;
        dest.copy_from_slice(source);
        self.offset = end;
        Ok(())
    }
}
fn hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}
fn field(case: &Value, name: &str) -> Vec<u8> {
    hex(case[name].as_str().unwrap())
}
#[test]
fn mlkem1024_matches_all_selected_nist_keygen_examples() {
    let vectors: Value = serde_json::from_str(include_str!("fixtures/nist-keygen.json")).unwrap();
    let cases = vectors["mlkem"]["tests"].as_array().unwrap();
    assert_eq!(cases.len(), 25);
    for case in cases {
        let mut seed = field(case, "d");
        seed.extend(field(case, "z"));
        let mut rng = KatRng {
            bytes: seed,
            offset: 0,
        };
        let (public, secret) = crypto::generate_with_rng(&Algorithm::MlKem1024, &mut rng).unwrap();
        assert_eq!(public, field(case, "ek"), "NIST tcId {}", case["tcId"]);
        assert_eq!(secret.as_slice(), field(case, "dk"));
        assert_eq!(rng.offset, 64);
    }
}
#[test]
fn mldsa87_matches_all_selected_nist_keygen_examples() {
    let vectors: Value = serde_json::from_str(include_str!("fixtures/nist-keygen.json")).unwrap();
    let cases = vectors["mldsa"]["tests"].as_array().unwrap();
    assert_eq!(cases.len(), 25);
    for case in cases {
        let mut rng = KatRng {
            bytes: field(case, "seed"),
            offset: 0,
        };
        let (public, secret) = crypto::generate_with_rng(&Algorithm::MlDsa87, &mut rng).unwrap();
        assert_eq!(public, field(case, "pk"), "NIST tcId {}", case["tcId"]);
        assert_eq!(secret.as_slice(), field(case, "sk"));
        assert_eq!(rng.offset, 32);
    }
}
