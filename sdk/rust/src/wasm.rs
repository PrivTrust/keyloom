//! JavaScript bindings use JSON for metadata and typed arrays for document bytes.
//! All errors are sanitized; no native transport or operator interface is linked.
use super::*;
use wasm_bindgen::prelude::*;
fn error(_: impl std::fmt::Display) -> JsValue {
    JsValue::from_str("invalid or unsupported Keyloom protocol data")
}
fn parse(value: &str) -> std::result::Result<Value, JsValue> {
    // Metadata and local packet JSON must be bounded before parsing.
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
pub fn hash_document_js(key_json: &str, document: &[u8]) -> std::result::Result<Vec<u8>, JsValue> {
    hash_document(&parse(key_json)?, document).map_err(error)
}
#[wasm_bindgen(js_name = signingInput)]
pub fn signing_input_js(
    profile_json: &str,
    key_id: &str,
    digest: &[u8],
) -> std::result::Result<Vec<u8>, JsValue> {
    signing_input(&parse(profile_json)?, key_id, digest).map_err(error)
}
#[wasm_bindgen(js_name = checkSignature)]
pub fn check_signature_js(
    key_json: &str,
    digest: &[u8],
    signature_json: &str,
) -> std::result::Result<Vec<u8>, JsValue> {
    check_signature(&parse(key_json)?, digest, &parse(signature_json)?).map_err(error)
}
#[wasm_bindgen(js_name = deriveKey)]
pub fn derive_key_js(
    kdf: &str,
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
) -> std::result::Result<Vec<u8>, JsValue> {
    derive_key(kdf, secret, salt, info)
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
#[wasm_bindgen(js_name = encryptLocal)]
pub fn encrypt_local_js(
    key_json: &str,
    exchange_json: &str,
    plaintext: &[u8],
    aad: &[u8],
) -> std::result::Result<String, JsValue> {
    encrypt_local(&parse(key_json)?, &parse(exchange_json)?, plaintext, aad)
        .map_err(error)
        .and_then(|v| serde_json::to_string(&v).map_err(error))
}
#[wasm_bindgen(js_name = decryptLocal)]
pub fn decrypt_local_js(
    key_json: &str,
    exchange_json: &str,
    packet_json: &str,
) -> std::result::Result<Vec<u8>, JsValue> {
    decrypt_local(
        &parse(key_json)?,
        &parse(exchange_json)?,
        &parse(packet_json)?,
    )
    .map(|v| v.to_vec())
    .map_err(error)
}
#[wasm_bindgen(js_name = checkOperation)]
pub fn check_operation_js(key_json: &str, response_json: &str) -> std::result::Result<(), JsValue> {
    match_operation(&parse(key_json)?, &parse(response_json)?).map_err(error)
}
