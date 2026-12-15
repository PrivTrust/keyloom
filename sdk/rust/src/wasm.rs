//! Checked JavaScript boundary: Uint8Array inputs, sanitized Error objects.
use super::*;
use wasm_bindgen::{prelude::*, JsCast};
fn error(_: impl std::fmt::Display) -> JsValue {
    js_sys::Error::new("invalid or unsupported Keyloom protocol data").into()
}
fn bytes(value: &js_sys::Uint8Array) -> std::result::Result<Vec<u8>, JsValue> {
    let raw: &JsValue = value.as_ref();
    raw.dyn_ref::<js_sys::Uint8Array>()
        .map(|v| v.to_vec())
        .ok_or_else(|| error("Uint8Array required"))
}
fn parse(value: &str) -> std::result::Result<Value, JsValue> {
    if value.len() > 24 * 1024 * 1024 {
        return Err(error("JSON too large"));
    }
    serde_json::from_str(value).map_err(error)
}
#[wasm_bindgen(js_name = validateKey)]
pub fn validate_key_js(key_json: &str, policy: &str) -> std::result::Result<(), JsValue> {
    validate_key(&parse(key_json)?, policy)
        .map(|_| ())
        .map_err(error)
}
#[wasm_bindgen(js_name = hashDocument)]
pub fn hash_document_js(
    key_json: &str,
    document: &js_sys::Uint8Array,
) -> std::result::Result<Vec<u8>, JsValue> {
    let document = Zeroizing::new(bytes(document)?);
    hash_document(&parse(key_json)?, &document).map_err(error)
}
#[wasm_bindgen(js_name = signingInput)]
pub fn signing_input_js(
    profile_json: &str,
    key_id: &str,
    digest: &js_sys::Uint8Array,
) -> std::result::Result<Vec<u8>, JsValue> {
    signing_input(&parse(profile_json)?, key_id, &bytes(digest)?).map_err(error)
}
#[wasm_bindgen(js_name = checkSignature)]
pub fn check_signature_js(
    key_json: &str,
    digest: &js_sys::Uint8Array,
    signature_json: &str,
) -> std::result::Result<Vec<u8>, JsValue> {
    check_signature(&parse(key_json)?, &bytes(digest)?, &parse(signature_json)?).map_err(error)
}
#[wasm_bindgen(js_name = deriveKey)]
pub fn derive_key_js(
    kdf: &str,
    secret: &js_sys::Uint8Array,
    salt: &js_sys::Uint8Array,
    info: &js_sys::Uint8Array,
) -> std::result::Result<Vec<u8>, JsValue> {
    let secret = Zeroizing::new(bytes(secret)?);
    derive_key(kdf, &secret, &bytes(salt)?, &bytes(info)?)
        .map(|k| k.to_vec())
        .map_err(error)
}
#[wasm_bindgen(js_name = encryptionHeader)]
pub fn encryption_header_js(
    key_json: &str,
    packet_json: &str,
) -> std::result::Result<Vec<u8>, JsValue> {
    encryption_header(&parse(key_json)?, &parse(packet_json)?).map_err(error)
}
#[wasm_bindgen(js_name = checkExpectedAAD)]
pub fn check_expected_aad_js(
    key_json: &str,
    packet_json: &str,
    expected_aad: &js_sys::Uint8Array,
) -> std::result::Result<(), JsValue> {
    check_expected_aad(
        &parse(key_json)?,
        &parse(packet_json)?,
        &bytes(expected_aad)?,
    )
    .map_err(error)
}
#[wasm_bindgen(js_name = encryptLocal)]
pub fn encrypt_local_js(
    key_json: &str,
    exchange_json: &str,
    plaintext: &js_sys::Uint8Array,
    aad: &js_sys::Uint8Array,
) -> std::result::Result<String, JsValue> {
    let plaintext = Zeroizing::new(bytes(plaintext)?);
    encrypt_local(
        &parse(key_json)?,
        &parse(exchange_json)?,
        &plaintext,
        &bytes(aad)?,
    )
    .map_err(error)
    .and_then(|v| serde_json::to_string(&v).map_err(error))
}
#[wasm_bindgen(js_name = decryptLocal)]
pub fn decrypt_local_js(
    key_json: &str,
    exchange_json: &str,
    packet_json: &str,
    expected_aad: &js_sys::Uint8Array,
) -> std::result::Result<Vec<u8>, JsValue> {
    decrypt_local(
        &parse(key_json)?,
        &parse(exchange_json)?,
        &parse(packet_json)?,
        &bytes(expected_aad)?,
    )
    .map(|v| v.to_vec())
    .map_err(error)
}
#[wasm_bindgen(js_name = checkOperation)]
pub fn check_operation_js(key_json: &str, response_json: &str) -> std::result::Result<(), JsValue> {
    match_operation(&parse(key_json)?, &parse(response_json)?).map_err(error)
}
