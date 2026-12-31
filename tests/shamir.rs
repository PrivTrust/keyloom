use pqc_service::shamir::{self, ManualUnseal, Share};
use rand_core::{CryptoRng, Error, RngCore};
use serde_json::json;

fn selected(shares: &[Share], indices: &[usize]) -> Vec<Share> {
    indices
        .iter()
        .map(|&i| Share::parse(shares[i].encode().as_str()).unwrap())
        .collect()
}
#[test]
fn every_threshold_subset_recovers_the_key_but_insufficient_duplicate_and_mixed_sets_fail() {
    let shares = shamir::split(&[7; 32], 3, 5).unwrap();
    assert_eq!(shares.len(), 5);
    for a in 0..3 {
        for b in a + 1..4 {
            for c in b + 1..5 {
                assert_eq!(
                    *shamir::combine(&selected(&shares, &[a, b, c])).unwrap(),
                    [7; 32]
                );
            }
        }
    }
    assert!(shamir::combine(&selected(&shares, &[0, 1])).is_err());
    assert!(shamir::combine(&selected(&shares, &[0, 0, 1])).is_err());
    let other = shamir::split(&[7; 32], 3, 5).unwrap();
    let mut mixed = selected(&shares, &[0, 1]);
    mixed.push(Share::parse(other[2].encode().as_str()).unwrap());
    assert!(shamir::combine(&mixed).is_err());
    assert_ne!(shares[0].set_id(), other[0].set_id());
    assert!(Share::parse("not-a-share").is_err());
    let mut corrupted = shares[0].encode().as_bytes().to_vec();
    corrupted[40] = if corrupted[40] == b'A' { b'B' } else { b'A' };
    assert!(Share::parse(std::str::from_utf8(&corrupted).unwrap()).is_err());
}
struct FailedRng;
impl CryptoRng for FailedRng {}
impl RngCore for FailedRng {
    fn next_u32(&mut self) -> u32 {
        panic!("test RNG unavailable")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("test RNG unavailable")
    }
    fn fill_bytes(&mut self, _: &mut [u8]) {
        panic!("test RNG unavailable")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::new(std::io::Error::other("test RNG unavailable")))
    }
}
#[test]
fn policy_bounds_and_randomness_fail_closed() {
    assert_eq!(ManualUnseal::default().threshold(), 3);
    assert_eq!(ManualUnseal::default().shares(), 5);
    assert_eq!(ManualUnseal::default().mode(), "shamir");
    assert!(serde_json::from_value::<ManualUnseal>(json!({"mode":"single-key"})).is_err());
    assert!(shamir::split_with_rng(&[7; 32], 3, 5, &mut FailedRng).is_err());
    for (threshold, shares) in [(0, 5), (1, 5), (3, 2), (3, 17)] {
        assert!(shamir::split(&[7; 32], threshold, shares).is_err());
    }
    for timeout in [0, 3601] {
        let policy: ManualUnseal = serde_json::from_value(
            json!({"mode":"shamir","threshold":3,"shares":5,"session_timeout_seconds":timeout}),
        )
        .unwrap();
        assert!(policy.validate().is_err());
    }
    assert!(
        serde_json::from_value::<ManualUnseal>(json!({"mode":"single-key","threshold":3})).is_err()
    );
    assert!(serde_json::from_value::<ManualUnseal>(json!({"mode":"automatic"})).is_err());
    assert!(serde_json::from_value::<ManualUnseal>(json!({"mode":"single-key"})).is_err());
    assert_eq!(ManualUnseal::default().threshold(), 3);
    assert_eq!(ManualUnseal::default().shares(), 5);
}
