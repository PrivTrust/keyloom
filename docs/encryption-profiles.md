# Named encryption configurations

An encryption profile names a complete **supported algorithm composition and policy**, just as a signing profile can name SHA-512 + ML-DSA-87. The name is opaque; a business name such as `finance-vault` can select any supported configuration. Names are not parsed to infer algorithm choices.

| Example name | KEM | SDK key derivation | SDK data cipher | Private-key custody |
|---|---|---|---|---|
| `encryption-standard` | ML-KEM-1024 | HKDF-SHA-384 | AES-256-GCM | Service |
| `encryption-sha512` | ML-KEM-1024 | HKDF-SHA-512 | AES-256-GCM | Service |
| `customer-encryption-sha512` | ML-KEM-1024 | HKDF-SHA-512 | AES-256-GCM | Customer |

These definitions are independent named profiles at revision 1. `encryption-standard` is merely the example's name, not the name of a standardized encryption protocol or a compliance certificate. Additional names or revisions using supported choices can be configured without changing `/v1`. Existing names and revisions cannot be overwritten.

## Configuration and API selection

A definition uses `algorithm: ml-kem-1024`, `data_policy: local-encryption`, the appropriate `key_custody`, and an `encryption_suite` object containing `kdf` and `cipher`. The KDF choices are exactly `hkdf-sha384` and `hkdf-sha512`; the cipher choice is exactly `aes-256-gcm`. Unsupported choices, extra suite fields, AES-128, HKDF-SHA-256, or attaching an encryption suite to a signing/legacy-KEM profile fail validation. These choices do not replace the service's own storage cipher, authentication hash, or transport policy.

Use `POST /v1/keys` with a permitted `profile_id` (optionally `profile_revision`) for service custody. For customer custody, generate the ML-KEM pair locally and call `/v1/keys/register-public` under `customer-encryption-sha512`. The service never generates or imports a private key under customer custody.

Key creation, public-key registration/retrieval, encapsulation, and decapsulation responses include:

- `profile_id` and the pinned `profile_revision`.
- `profile_configuration`, the entire immutable definition recorded with the key, including `encryption_suite`.
- `encryption_parameters`, the resolved SDK requirements below.

`/encapsulate` and `/decapsulate` remain **KEM-only** endpoints: they return a shared secret plus metadata; they do not derive the customer's AES key, encrypt the customer's document, or receive the document. There is no new bulk `/encrypt` or `/decrypt` endpoint. Requests cannot override KDF/cipher settings. The existing no-body/empty-object encapsulation and ciphertext-only decapsulation schemas still apply.

A tenant can allow multiple names, or restrict its clients to a particular suite through the profile-ID allowlist. The example general and privacy allowlists include these new names explicitly. Existing installed caller grants are not broadened automatically.

## SDK parameter contract

For a complete named encryption configuration, `encryption_parameters` declares:

| Field | Required value |
|---|---|
| `kem` | `ml-kem-1024` |
| `kdf` | The selected `hkdf-sha384` or `hkdf-sha512` |
| `cipher` | `aes-256-gcm` |
| `key_bytes` | 32 (AES-256) |
| `hkdf_salt_bytes` | 32 |
| `nonce_bytes` | 12 (96-bit GCM nonce) |
| `tag_bytes` | 16 (full 128-bit authentication tag) |
| `execution` | `customer-side` |
| `fresh_key_per_object_required` | `true` |
| `protocol_context_binding_required` | `true` |

SDKs must validate these against the locally allowed and pinned configuration, fail closed on unsupported choices, and use the exact selected KDF. HKDF performs Extract and Expand over the 32-byte ML-KEM shared secret and produces a 32-byte AES key. The customer generates fresh salt/nonce material locally. The SDK must never reuse an AES key/nonce pair; this contract requires a fresh derived key per object. No AES keys, plaintext, bulk file ciphertext, salt, nonce, or arbitrary application metadata need to be sent to the service for these KEM APIs.

A **reviewed application protocol is still required** to define the precise HKDF `info`, context/transcript binding, AEAD associated data, object identity, authenticated metadata encoding, nonce/key lifecycle, data envelope, size limits, and streaming/chunking rules. Algorithm selection alone is not a complete encryption protocol. Bind the relevant purpose/context, profile identity and revision, algorithms, key identity, and KEM/application transcript as specified by that protocol. Do not concatenate ambiguous strings or assume an unreviewed test format is a standard. This change does not claim to implement HPKE, CMS, or another standardized file/message encryption envelope.

The server enforces definition validity and API policy; it cannot inspect or prove how the customer's SDK performed local HKDF/AES. These descriptor flags are client requirements, not remote attestation that a client complied. [SDK 0.1.0](../sdk/README.md) now implements local HKDF/AES helpers and a versioned application packet in five languages. That packet remains provisional pending independent protocol review; it is not a production-qualified encryption protocol.

## Custody and data boundary

With service-held private keys, the service can decapsulate the KEM ciphertext. With either custody model, requesting **server encapsulation** means the service knows that exchange's shared secret. Selecting HKDF-SHA-512 does not remove that trust: public salt/info should not be treated as secrets intended to hide the derived key from a party that knows the shared secret.

Customer-held profiles reject server decapsulation even when the caller has a generic decapsulation scope. For stronger separation, the customer encapsulates locally to its own locally pinned public key, keeps its private key local, and performs decapsulation/KDF/AES locally. The service then receives neither side's secret or the document. Public-key ownership, client authenticity/pinning, and SDK delivery remain customer responsibilities. See customer-data-boundaries.md for the exact assurance and limits, including rejected HTTP requests and low-entropy metadata.

## Immutable revisions and compatibility

All operation metadata comes from the key's stored profile, not the latest active default. If `encryption-standard` revision 2 selects HKDF-SHA-512, a revision-1 key keeps HKDF-SHA-384. Existing encrypted objects must retain their matching key/configuration and application protocol metadata locally. Rotation creates a new key; it does not re-encrypt existing customer data or silently switch its KDF.

Historical `session-kem`, `local-encryption`, and `customer-held-kem` definitions are retained byte-semantically unchanged. They do not declare a complete AES/KDF composition: `encryption_parameters` is `null`, and `profile_configuration` has no `encryption_suite`. SDKs requiring a full named suite must choose an explicit new definition rather than invent defaults. New metadata is additive to `/v1`; clients should tolerate unknown ordinary response metadata but must reject unsupported cryptographic configurations.

## Validation and qualification

Rust tests follow each selected named configuration through KEM, local HKDF, local AES-GCM encryption, API decapsulation, and local decryption without submitting document bytes. The wrong KDF produces a different key and fails GCM authentication. Tests also cover arbitrary names, forbidden overrides, unsupported combinations, public-only customer custody, revision pinning after restart, and immutability. Independently computed Python HMAC Extract/Expand fixtures are in `tests/fixtures/encryption-kdf.json`, and OpenSSL verifies both HKDF outputs. Their fixed inputs and `info` are public test vectors, not production parameters or a published encryption protocol.

CNSA algorithm alignment and tested composition do not establish cryptographic module validation, product/system approval, or an approved end-to-end protocol. Existing gates in cnsa2.md and security.md remain open.
