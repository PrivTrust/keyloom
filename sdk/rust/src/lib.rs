//! Customer v1 API. No operator operations, telemetry, redirects or retries.
//! Native blocking client plus portable local cryptography and browser WASM bindings.
#![forbid(unsafe_code)]
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha384, Sha512};
use zeroize::Zeroizing;
pub const SERVICE_ERROR_CODES: &[&str] = &[
    "forbidden",
    "invalid_request",
    "key_disabled",
    "not_found",
    "operation_failed",
    "overloaded",
    "payload_too_large",
    "randomness_unavailable",
    "rate_limited",
    "request_timeout",
    "sealed",
    "unauthorized",
    "unavailable",
];
pub type Object = Value;
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
pub enum Error {
    Protocol,
    Api { status: u16, code: String },
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol => write!(f, "invalid or unsupported protocol data"),
            Self::Api { status, code } => write!(f, "Keyloom request failed ({status}, {code})"),
        }
    }
}
impl std::error::Error for Error {}
fn need(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Protocol)
    }
}
fn s<'a>(o: &'a Value, k: &str) -> &'a str {
    o[k].as_str().unwrap_or("")
}
fn rev(v: &Value) -> Result<[u8; 4]> {
    let n = v.as_u64().ok_or(Error::Protocol)?;
    need(n > 0 && n <= u32::MAX as u64)?;
    Ok((n as u32).to_be_bytes())
}
fn id(value: &str) -> Result<&str> {
    need(value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Ok(value)
}
fn fields(out: &mut Vec<u8>, values: &[&[u8]]) -> Result<()> {
    for v in values {
        let len: u16 = v.len().try_into().map_err(|_| Error::Protocol)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(v)
    }
    Ok(())
}
pub fn decode64(value: &str, length: Option<usize>) -> Result<Vec<u8>> {
    let b = B64.decode(value).map_err(|_| Error::Protocol)?;
    need(B64.encode(&b) == value && length.is_none_or(|l| l == b.len()))?;
    Ok(b)
}
const PARAMETER_FIELDS: &[&str] = &[
    "kem",
    "kdf",
    "cipher",
    "key_bytes",
    "hkdf_salt_bytes",
    "nonce_bytes",
    "tag_bytes",
    "execution",
    "fresh_key_per_object_required",
    "protocol_context_binding_required",
];
fn parameters_match(left: &Value, right: &Value) -> bool {
    left.is_object()
        && right.is_object()
        && PARAMETER_FIELDS
            .iter()
            .all(|k| left.get(*k).is_some() && right.get(*k).is_some() && left[*k] == right[*k])
}
pub fn check_expected_aad(key: &Value, packet: &Value, expected_aad: &[u8]) -> Result<()> {
    need(expected_aad.len() <= 65535)?;
    encryption_header(key, packet)?;
    need(decode64(s(packet, "aad"), None)? == expected_aad)
}
pub fn validate_key<'a>(key: &'a Value, policy: &str) -> Result<&'a Value> {
    need(s(key, "api_version") == "v1" && s(key, "data_policy") == policy)?;
    id(s(key, "key_id"))?;
    need(["service", "customer"].contains(&s(key, "key_custody")))?;
    let p = &key["profile_configuration"];
    need(
        !s(p, "id").is_empty()
            && s(p, "id").len() <= 64
            && s(p, "id")
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
    )?;
    rev(&p["revision"])?;
    need(
        p["id"] == key["profile_id"]
            && p["revision"] == key["profile_revision"]
            && p["algorithm"] == key["algorithm"]
            && p["context"] == key["context"]
            && p["context"].is_string()
            && s(p, "context").len() <= 255
            && s(p, "data_policy") == policy
            && p["key_custody"] == key["key_custody"],
    )?;
    match policy {
        "digest-only" => need(
            s(p, "algorithm") == "ml-dsa-87"
                && s(key, "signature_format") == "pqc-digest-envelope-v1"
                && ["sha-384", "sha-512"].contains(&s(p, "digest_algorithm"))
                && p["digest_algorithm"] == key["digest_algorithm"],
        )?,
        "local-encryption" => {
            let suite = &p["encryption_suite"];
            need(
                s(p, "algorithm") == "ml-kem-1024"
                    && ["hkdf-sha384", "hkdf-sha512"].contains(&s(suite, "kdf"))
                    && ["aes-256-gcm", "chacha20-poly1305"].contains(&s(suite, "cipher")),
            )?;
            need(parameters_match(
                &key["encryption_parameters"],
                &json!({"kem":"ml-kem-1024","kdf":suite["kdf"],"cipher":suite["cipher"],"key_bytes":32,"hkdf_salt_bytes":32,"nonce_bytes":12,"tag_bytes":16,"execution":"customer-side","fresh_key_per_object_required":true,"protocol_context_binding_required":true}),
            ))?
        }
        _ => return Err(Error::Protocol),
    };
    Ok(p)
}
pub fn signing_input(p: &Value, identifier: &str, digest: &[u8]) -> Result<Vec<u8>> {
    let alg = s(p, "digest_algorithm");
    need(
        s(p, "algorithm") == "ml-dsa-87"
            && s(p, "data_policy") == "digest-only"
            && ((alg == "sha-384" && digest.len() == 48)
                || (alg == "sha-512" && digest.len() == 64)),
    )?;
    let mut out = b"PQC-DIGEST-SIGNATURE\0\x01".to_vec();
    fields(&mut out, &[b"v1", b"ml-dsa-87", s(p, "id").as_bytes()])?;
    out.extend_from_slice(&rev(&p["revision"])?);
    fields(
        &mut out,
        &[
            id(identifier)?.as_bytes(),
            s(p, "context").as_bytes(),
            alg.as_bytes(),
            digest,
        ],
    )?;
    Ok(out)
}
pub fn hash_document(key: &Value, data: &[u8]) -> Result<Vec<u8>> {
    let p = validate_key(key, "digest-only")?;
    Ok(if s(p, "digest_algorithm") == "sha-384" {
        Sha384::digest(data).to_vec()
    } else {
        Sha512::digest(data).to_vec()
    })
}
fn match_operation(key: &Value, response: &Value) -> Result<()> {
    need(
        [
            "api_version",
            "key_id",
            "profile_id",
            "profile_revision",
            "profile_configuration",
        ]
        .iter()
        .all(|k| key[*k] == response[*k]),
    )
}
pub fn check_signature(key: &Value, digest: &[u8], sig: &Value) -> Result<Vec<u8>> {
    let p = validate_key(key, "digest-only")?;
    match_operation(key, sig)?;
    need(
        s(sig, "signature_format") == "pqc-digest-envelope-v1"
            && s(sig, "algorithm") == "ml-dsa-87"
            && sig["digest_algorithm"] == p["digest_algorithm"]
            && decode64(s(sig, "digest"), None)? == digest
            && decode64(s(sig, "signing_input"), None)?
                == signing_input(p, s(key, "key_id"), digest)?,
    )?;
    decode64(s(sig, "signature"), Some(4627))
}
pub fn derive_key(
    kdf: &str,
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    need(secret.len() == 32 && salt.len() == 32 && !info.is_empty())?;
    let mut out = Zeroizing::new([0; 32]);
    match kdf {
        "hkdf-sha384" => hkdf::Hkdf::<Sha384>::new(Some(salt), secret).expand(info, &mut *out),
        "hkdf-sha512" => hkdf::Hkdf::<Sha512>::new(Some(salt), secret).expand(info, &mut *out),
        _ => return Err(Error::Protocol),
    }
    .map_err(|_| Error::Protocol)?;
    Ok(out)
}
fn local_format(cipher: &str) -> Result<(&'static str, &'static [u8])> {
    match cipher {
        "aes-256-gcm" => Ok(("keyloom-local-aes-v1", b"KEYLOOM-LOCAL-AES\0\x01")),
        "chacha20-poly1305" => Ok((
            "keyloom-local-chacha20poly1305-v1",
            b"KEYLOOM-LOCAL-CHACHA20POLY1305\0\x01",
        )),
        _ => Err(Error::Protocol),
    }
}
fn crypt_payload(
    name: &str,
    key: &[u8; 32],
    nonce: [u8; 12],
    data: &[u8],
    header: &[u8],
    encrypt: bool,
) -> Result<Vec<u8>> {
    match name {
        "aes-256-gcm" => {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Protocol)?;
            let payload = Payload {
                msg: data,
                aad: header,
            };
            if encrypt {
                cipher.encrypt(&Nonce::from(nonce), payload)
            } else {
                cipher.decrypt(&Nonce::from(nonce), payload)
            }
            .map_err(|_| Error::Protocol)
        }
        "chacha20-poly1305" => {
            use chacha20poly1305::{
                aead::{Aead as _, KeyInit as _, Payload},
                ChaCha20Poly1305, Nonce,
            };
            let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Protocol)?;
            let payload = Payload {
                msg: data,
                aad: header,
            };
            if encrypt {
                cipher.encrypt(&Nonce::from(nonce), payload)
            } else {
                cipher.decrypt(&Nonce::from(nonce), payload)
            }
            .map_err(|_| Error::Protocol)
        }
        _ => Err(Error::Protocol),
    }
}
pub fn encryption_header(key: &Value, packet: &Value) -> Result<Vec<u8>> {
    let p = validate_key(key, "local-encryption")?;
    let names = [
        "format",
        "key_id",
        "profile_id",
        "profile_revision",
        "kdf",
        "kem_ciphertext",
        "salt",
        "nonce",
        "aad",
        "ciphertext",
    ];
    let map = packet.as_object().ok_or(Error::Protocol)?;
    need(map.len() == names.len() && names.iter().all(|k| map.contains_key(*k)))?;
    need(
        s(packet, "format") == local_format(s(&p["encryption_suite"], "cipher"))?.0
            && packet["key_id"] == key["key_id"]
            && packet["profile_id"] == p["id"]
            && packet["profile_revision"] == p["revision"]
            && packet["kdf"] == p["encryption_suite"]["kdf"],
    )?;
    let mut out = local_format(s(&p["encryption_suite"], "cipher"))?
        .1
        .to_vec();
    fields(
        &mut out,
        &[b"v1", s(key, "key_id").as_bytes(), s(p, "id").as_bytes()],
    )?;
    out.extend_from_slice(&rev(&p["revision"])?);
    fields(
        &mut out,
        &[
            s(p, "context").as_bytes(),
            b"ml-kem-1024",
            s(packet, "kdf").as_bytes(),
            s(&p["encryption_suite"], "cipher").as_bytes(),
        ],
    )?;
    for (name, size) in [
        ("kem_ciphertext", Some(1568)),
        ("salt", Some(32)),
        ("nonce", Some(12)),
        ("aad", None),
    ] {
        fields(&mut out, &[&decode64(s(packet, name), size)?])?
    }
    Ok(out)
}
pub const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
struct LocalKey {
    object_key: Zeroizing<[u8; 32]>,
    nonce: [u8; 12],
    header: Vec<u8>,
}
fn local_key(key: &Value, exchange: &Value, packet: &Value) -> Result<LocalKey> {
    let header = encryption_header(key, packet)?;
    match_operation(key, exchange)?;
    need(parameters_match(
        &key["encryption_parameters"],
        &exchange["encryption_parameters"],
    ))?;
    let secret = Zeroizing::new(decode64(s(exchange, "shared_secret"), Some(32))?);
    let object_key = derive_key(
        s(packet, "kdf"),
        &secret,
        &decode64(s(packet, "salt"), Some(32))?,
        &header,
    )?;
    let nonce = decode64(s(packet, "nonce"), Some(12))?
        .try_into()
        .map_err(|_| Error::Protocol)?;
    Ok(LocalKey {
        object_key,
        nonce,
        header,
    })
}
pub fn encrypt_local(key: &Value, exchange: &Value, plaintext: &[u8], aad: &[u8]) -> Result<Value> {
    need(plaintext.len() <= MAX_OBJECT_BYTES && aad.len() <= 65535)?;
    let mut salt = [0; 32];
    let mut nonce = [0; 12];
    getrandom::getrandom(&mut salt).map_err(|_| Error::Protocol)?;
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Protocol)?;
    let mut packet = json!({"format":local_format(s(&key["encryption_parameters"], "cipher"))?.0,"key_id":key["key_id"],"profile_id":key["profile_id"],"profile_revision":key["profile_revision"],"kdf":key["encryption_parameters"]["kdf"],"kem_ciphertext":exchange["ciphertext"],"salt":B64.encode(salt),"nonce":B64.encode(nonce),"aad":B64.encode(aad),"ciphertext":""});
    let LocalKey {
        object_key,
        nonce,
        header,
    } = local_key(key, exchange, &packet)?;
    let ciphertext = crypt_payload(
        s(&key["encryption_parameters"], "cipher"),
        &object_key,
        nonce,
        plaintext,
        &header,
        true,
    )?;
    packet["ciphertext"] = json!(B64.encode(ciphertext));
    Ok(packet)
}
pub fn decrypt_local(
    key: &Value,
    exchange: &Value,
    packet: &Value,
    expected_aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    check_expected_aad(key, packet, expected_aad)?;
    let LocalKey {
        object_key,
        nonce,
        header,
    } = local_key(key, exchange, packet)?;
    let ciphertext = decode64(s(packet, "ciphertext"), None)?;
    need((16..=MAX_OBJECT_BYTES + 16).contains(&ciphertext.len()))?;
    crypt_payload(
        s(&key["encryption_parameters"], "cipher"),
        &object_key,
        nonce,
        &ciphertext,
        &header,
        false,
    )
    .map(Zeroizing::new)
}

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(not(target_arch = "wasm32"))]
pub use native::{Client, Options};
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod wasm;
