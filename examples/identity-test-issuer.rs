//! Disposable interoperability-test issuer. Never use its output in production.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use pqc_service::{crypto, profile::Algorithm};
use serde_json::{json, Value};
use std::io::{self, Read};
use zeroize::Zeroizing;
fn main() {
    let mut input = Zeroizing::new(String::new());
    io::stdin().take(32768).read_to_string(&mut input).unwrap();
    let request: Value = serde_json::from_str(&input).unwrap();
    if request["operation"] == "generate" {
        let (public, secret) = crypto::generate(&Algorithm::MlDsa87).unwrap();
        println!(
            "{}",
            json!({"jwks":{"keys":[{"kid":"fixture","kty":"AKP","alg":"ML-DSA-87","pub":B64.encode(public)}]},"secret":B64.encode(&*secret)})
        );
    } else {
        let secret = Zeroizing::new(B64.decode(request["secret"].as_str().unwrap()).unwrap());
        let data = request["input"].as_str().unwrap();
        println!(
            "{}",
            B64.encode(crypto::sign(&secret, data.as_bytes(), b"").unwrap())
        );
    }
}
