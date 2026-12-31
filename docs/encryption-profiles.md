# Named encryption configurations

An encryption profile names a complete **supported algorithm composition and policy**, just as a signing profile can name SHA-512 + ML-DSA-87. The name is opaque; a business name such as `finance-records` can select any supported configuration. Names are not parsed to infer algorithm choices.

| Profile | KEM | Key derivation | Local data cipher | Private-key custody | Description | Suggested use | Original plaintext received? |
|---|---|---|---|---|---|---|---|
| `encryption-aes-sha384` | ML-KEM-1024 | HKDF-SHA-384 | AES-256-GCM | Service | General AES option with service-managed KEM keys. | Everyday application records; financial records when policy selects AES and service custody. | No |
| `encryption-aes-sha512` | ML-KEM-1024 | HKDF-SHA-512 | AES-256-GCM | Service | AES option for integrations that explicitly require HKDF-SHA-512. | Reviewed financial/enterprise integrations with that hash requirement. | No |
| `encryption-chacha20-poly1305-sha384` | ML-KEM-1024 | HKDF-SHA-384 | ChaCha20-Poly1305 | Service | General ChaCha alternative with service-managed KEM keys. | Native/browser applications whose policy and tested clients select ChaCha. | No |
| `encryption-chacha20-poly1305-sha512` | ML-KEM-1024 | HKDF-SHA-512 | ChaCha20-Poly1305 | Service | ChaCha option for integrations that explicitly require HKDF-SHA-512. | ChaCha applications with a specified SHA-512 derivation requirement. | No |
| `customer-encryption-aes-sha512` | ML-KEM-1024 | HKDF-SHA-512 | AES-256-GCM | Customer | AES with customer-controlled KEM private keys. | Customer-controlled records or archives with an approved local KEM and key-recovery integration. | No |
| `customer-encryption-chacha20-poly1305-sha512` | ML-KEM-1024 | HKDF-SHA-512 | ChaCha20-Poly1305 | Customer | ChaCha with customer-controlled KEM private keys. | The same customer custody requirement where ChaCha is explicitly permitted. | No |

**Visibility means original document/message plaintext received by the service in
supported, authorized API requests.** Yes/No does not describe all customer data
or the service's ability to recover encryption keys. All six encryption profiles
use local document encryption, so they are **No**. The service still receives
credentials, IDs, profile metadata and KEM material and knows shared secrets
from server encapsulation. With service-held private keys it can also decapsulate
when authorized and can recover document plaintext if it obtains the matching
encrypted packet. Customer custody alone does not hide secrets from server
encapsulation. See the [API-by-API visibility table](api.md#http-api-v1).

These definitions are independent named profiles at revision 1. `encryption-aes-sha384` is merely the example's name, not the name of a standardized encryption protocol or a compliance certificate. Additional names or revisions using supported choices can be configured without changing `/v1`. Existing names and revisions cannot be overwritten.

## Choosing a profile

**Everyday encryption:** `encryption-aes-sha384` is the starting example when
service-held KEM keys and an AES-based policy fit the application. Choose a
ChaCha profile when the application's policy and supported clients explicitly
select ChaCha20-Poly1305. Benchmark actual devices when performance matters;
this catalog does not establish device performance.

**Financial or regulated records:** choose the composition and key custody
permitted by the organization's reviewed policy. The AES profiles are candidates
when that policy specifies AES. Review module validation, access controls,
approvals and audit requirements for the complete deployment. Neither the domain
label nor this table establishes regulatory compliance. Choose SHA-512 derivation
when required by policy/integration; its label alone does not establish a longer
retention lifetime. ChaCha20-Poly1305 is not a CNSA 2.0-approved data cipher.

**Long-term storage:** select custody first. Service-managed archives require
recoverable service-store and wrapping-key backups. Customer-held archives require
customer private-key backups and a working local ML-KEM integration; this SDK does
not bundle customer key generation or local decapsulation. Server encapsulation
still knows the shared secret even with customer-held private keys. If that
separation is required, use a separately selected local KEM provider.

For either cipher, retain complete packets, pinned profile metadata and required
private-key history, test restoration over the retention period, and plan explicit
migration/re-encryption. Keep service keys needed for restoration enabled and
authorized; decapsulation is blocked after disable, and deletion removes the
stored key. Key rotation does not re-encrypt existing objects. There
is no universal archive profile or promised retention duration. Current SDK
helpers buffer objects up to 16 MiB; larger archives need a separately designed
and tested storage/chunking integration.

## Profile discovery API

`GET /v1/profiles` is the existing authenticated discovery endpoint. It requires
the `profiles` operation and returns only profile IDs granted to the caller.
For a named-encryption-only view, select catalog entries whose
`profile.encryption_suite` is present. The `catalog` array contains each configured revision, its description, complete
composition/custody policy, capabilities, active/available flags and nullable
`usage_guidance`. No key creation or automatic recommendation selection occurs.

```sh
curl --unix-socket /run/pqc/api.sock \
  --header @/secrets/customer-auth.header \
  http://localhost/v1/profiles
```

The private header file contains the customer `Authorization: Bearer ...` header
and should be mode 0600/0400. Use the configured customer socket path.

Read the following fields on each `catalog` entry:

| Field | Meaning |
|---|---|
| `profile` | Complete pinned definition, including `algorithm`, `encryption_suite`, `key_custody`, operations, ID and revision. |
| `description` | Short description, with an algorithm-description fallback for historical profiles. |
| `document_plaintext_received` | Boolean counterpart of the table's Yes/No column. True for declared original-message signing/verification; false for digest-only and local-encryption workflows. It is not a claim of no metadata/secret visibility. |
| `usage_guidance.summary` | Advisory explanation of when to consider the profile. |
| `usage_guidance.recommended_uses` | Suggested application scenarios, conditional on organizational policy and custody requirements. |
| `usage_guidance.considerations` | Selection caveats, including policy, client support and custody boundaries. |
| `usage_guidance.operational_requirements` | Required local providers, backup, restore and migration planning. |
| `available`, `active` | Provider/policy availability and whether the revision is the current default; caller operation authorization still applies. |

Guidance is operator-authored advisory metadata configured in
`registry.profile_guidance`, keyed by `profile_id` and `profile_revision`. It is
not a cryptographic input or an authorization rule. It may be updated independently
of stored keys, unlike the immutable profile definition/description. Guidance
never falls back from another revision: `usage_guidance` is `null` when the exact
revision has no entry, including historical KEM-only/signing profiles in the
example. Advice for profiles outside a caller's grants is not returned. Existing
SDK `profiles()`/`Profiles()` methods expose this JSON without a new SDK operation.

The service rejects duplicate guidance bindings, unknown profiles/revisions,
blank text, more than 16 strings in any list, and text over 1,024 UTF-8 bytes.
All three lists and the summary are required for a configured guidance entry.
The optional registry list defaults to empty for existing configurations. The
API's `profiles`, `archived_profiles` and `active` fields remain available.

## Configuration and API selection

A definition uses `algorithm: ml-kem-1024`, `data_policy: local-encryption`, the appropriate `key_custody`, and an `encryption_suite` object containing `kdf` and `cipher`. The KDF choices are exactly `hkdf-sha384` and `hkdf-sha512`; the cipher choices are exactly `aes-256-gcm` and `chacha20-poly1305`. Unsupported choices, extra suite fields, AES-128, HKDF-SHA-256, or attaching an encryption suite to a signing/legacy-KEM profile fail validation. These choices do not replace the service's own storage cipher, authentication hash, or transport policy.

Use `POST /v1/keys` with a permitted `profile_id` (optionally `profile_revision`) for service custody. For customer custody, generate the ML-KEM pair locally and call `/v1/keys/register-public` under `customer-encryption-aes-sha512` or `customer-encryption-chacha20-poly1305-sha512`. The service never generates or imports a private key under customer custody.

Key creation, public-key registration/retrieval, encapsulation, and decapsulation responses include:

- `profile_id` and the pinned `profile_revision`.
- `profile_configuration`, the entire immutable definition recorded with the key, including `encryption_suite`.
- `encryption_parameters`, the resolved SDK requirements below.

`/encapsulate` and `/decapsulate` remain **KEM-only** endpoints: they return a shared secret plus metadata; they do not derive the customer's encryption key, encrypt the customer's document, or receive the document. There is no new bulk `/encrypt` or `/decrypt` endpoint. Requests cannot override KDF/cipher settings. The existing no-body/empty-object encapsulation and ciphertext-only decapsulation schemas still apply.

A tenant can allow multiple names, or restrict its clients to a particular suite through the profile-ID allowlist. The example general and privacy allowlists include these new names explicitly. Existing installed caller grants are not broadened automatically.

## SDK parameter contract

For a complete named encryption configuration, `encryption_parameters` declares:

| Field | Required value |
|---|---|
| `kem` | `ml-kem-1024` |
| `kdf` | The selected `hkdf-sha384` or `hkdf-sha512` |
| `cipher` | Selected `aes-256-gcm` or `chacha20-poly1305` |
| `key_bytes` | 32 (256-bit encryption key) |
| `hkdf_salt_bytes` | 32 |
| `nonce_bytes` | 12 (96-bit nonce) |
| `tag_bytes` | 16 (full 128-bit authentication tag) |
| `execution` | `customer-side` |
| `fresh_key_per_object_required` | `true` |
| `protocol_context_binding_required` | `true` |

SDKs must validate these against the locally allowed and pinned configuration, fail closed on unsupported choices, and use the exact selected KDF. HKDF performs Extract and Expand over the 32-byte ML-KEM shared secret and produces a 32-byte encryption key. The customer generates fresh salt/nonce material locally. The SDK must never reuse an encryption key/nonce pair; this contract requires a fresh derived key per object. No derived encryption keys, plaintext, bulk file ciphertext, salt, nonce, or arbitrary application metadata need to be sent to the service for these KEM APIs.

A **reviewed application protocol is still required** to define the precise HKDF `info`, context/transcript binding, AEAD associated data, object identity, authenticated metadata encoding, nonce/key lifecycle, data envelope, size limits, and streaming/chunking rules. Algorithm selection alone is not a complete encryption protocol. Bind the relevant purpose/context, profile identity and revision, algorithms, key identity, and KEM/application transcript as specified by that protocol. Do not concatenate ambiguous strings or assume an unreviewed test format is a standard. This change does not claim to implement HPKE, CMS, or another standardized file/message encryption envelope.

The server enforces definition validity and API policy; it cannot inspect or prove how the customer's SDK performed local HKDF/AEAD. These descriptor flags are client requirements, not remote attestation that a client complied. [SDK 0.1.0](../sdk/README.md) now implements local HKDF/AEAD helpers and a versioned application packet in five languages. That packet remains provisional pending independent protocol review; it is not a production-qualified encryption protocol.

## Custody and data boundary

With service-held private keys, the service can decapsulate the KEM ciphertext. With either custody model, requesting **server encapsulation** means the service knows that exchange's shared secret. Selecting HKDF-SHA-512 does not remove that trust: public salt/info should not be treated as secrets intended to hide the derived key from a party that knows the shared secret.

Customer-held profiles reject server decapsulation even when the caller has a generic decapsulation scope. For stronger separation, the customer encapsulates locally to its own locally pinned public key, keeps its private key local, and performs decapsulation/KDF/AEAD locally. The service then receives neither side's secret or the document. Public-key ownership, client authenticity/pinning, and SDK delivery remain customer responsibilities. See customer-data-boundaries.md for the exact assurance and limits, including rejected HTTP requests and low-entropy metadata.

## Immutable revisions and compatibility

All operation metadata comes from the key's stored profile, not the latest active default. If `encryption-aes-sha384` revision 2 selects HKDF-SHA-512, a revision-1 key keeps HKDF-SHA-384. Existing encrypted objects must retain their matching key/configuration and application protocol metadata locally. Rotation creates a new key; it does not re-encrypt existing customer data or silently switch its KDF.

Historical `session-kem`, `local-encryption`, and `customer-held-kem` definitions are retained byte-semantically unchanged. They do not declare a complete AES/KDF composition: `encryption_parameters` is `null`, and `profile_configuration` has no `encryption_suite`. SDKs requiring a full named suite must choose an explicit new definition rather than invent defaults. New metadata is additive to `/v1`; clients should tolerate unknown ordinary response metadata but must reject unsupported cryptographic configurations.

## Validation and qualification

Rust tests follow each selected named configuration through KEM, local HKDF, local AES-GCM encryption, API decapsulation, and local decryption without submitting document bytes. The wrong KDF produces a different key and fails GCM authentication. Tests also cover arbitrary names, forbidden overrides, unsupported combinations, public-only customer custody, revision pinning after restart, and immutability. Independently computed Python HMAC Extract/Expand fixtures are in `tests/fixtures/encryption-kdf.json`, and OpenSSL verifies both HKDF outputs. Their fixed inputs and `info` are public test vectors, not production parameters or a published encryption protocol.

CNSA algorithm alignment and tested composition do not establish cryptographic module validation, product/system approval, or an approved end-to-end protocol. Existing gates in cnsa2.md and security.md remain open.


## ChaCha20-Poly1305 selection

Create a key with `profile_id: encryption-chacha20-poly1305-sha384` and optional
`profile_revision: 1`. Existing document encryption/decryption SDK methods select
ChaCha20-Poly1305 from the key's pinned suite. Discover this profile and its
description through `GET /v1/profiles`; callers still need the profile grant.

This is RFC 8439 ChaCha20-Poly1305 with a 256-bit key, 96-bit nonce, and full
128-bit tag. Bare ChaCha20 and XChaCha20-Poly1305 are not enabled. The SDK packet
format is `keyloom-local-chacha20poly1305-v1`, defined in `sdk/protocol.md`.
Existing AES profile definitions and `keyloom-local-aes-v1` bytes stay unchanged.
Both HKDF choices are supported when configuring additional named profiles.

The registry's historical `cnsa-2.0-algorithms` policy gates the asymmetric
algorithm identifier; it does not certify the entire encryption suite.
ChaCha20-Poly1305 is not a CNSA 2.0-approved data cipher. The new profile must not
be represented as a CNSA-compliant encryption composition. Service-side key
wrapping continues to use its independently versioned AES-GCM storage format.


## Pre-release naming change

The six names above replace the earlier ambiguous AES and unsuffixed ChaCha
profile names. No compatibility aliases are provided. This deliberately changes
pre-release profile selection; update application configuration and caller grants
together. Existing key stores are not automatically rewritten or deleted.
If reusing pre-release data, preserve its required historical definitions or
perform an explicit migration; use a fresh store for disposable development data.

The names make both cipher and HKDF hash visible, but the implementation continues
to select cryptography from the typed pinned definition, never by parsing a name.
All six profiles are revision 1 and have descriptions in discovery. Both ciphers
have service-held SHA-384/SHA-512 profiles and a customer-held SHA-512 profile.
Customer-held profiles support public-key registration and encapsulation; they
reject service-side private-key creation and decapsulation. Storage encryption
and the two SDK packet formats are unchanged by this naming update.
