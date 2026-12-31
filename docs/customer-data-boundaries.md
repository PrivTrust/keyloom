# Customer data-boundary profiles and SDK API contract

Customers select a permitted profile when creating or registering a key. The API remains `/v1`; policy is pinned to that key's immutable profile revision. Existing profile definitions and existing keys are unchanged. New definitions can be added through configuration and restart without an API version change.

## Available workflows

| Example profile | What the customer sends | Processing on our service | Private-key custody | Original plaintext received? |
|---|---|---|---|---|
| `document-signing` | Bounded purpose-bound message | Signs/verifies the original message envelope | Service | Yes |
| `document-signing-private` | SHA-384 digest only | Signs/verifies a purpose-bound digest statement using pure ML-DSA-87 | Service | No |
| `document-signing-private-sha512` | SHA-512 digest only | Signs/verifies a purpose-bound digest statement using pure ML-DSA-87 | Service | No |
| `local-encryption` | Public-key requests or ML-KEM ciphertext | Returns KEM material for AES encryption/decryption on the customer system | Service | No |
| `customer-held-kem` | Customer-generated ML-KEM-1024 public key; optionally a request to encapsulate | Registers the public key; may encapsulate; cannot decapsulate | Customer/external | No |

**Yes/No refers to receiving the original document/message plaintext, not all
customer data or decryptability.** Digests, KEM material and operational metadata
remain visible. The [API table](api.md#http-api-v1) lists every customer endpoint
and the request fields it receives. All six named AES/ChaCha encryption profiles
are No; original-message sign and verify are Yes.

All document/file encryption and decryption is customer-side. There is no customer-data AES encryption/decryption/upload endpoint on this service. Its internal authenticated key-record storage is a separate operation.

A privacy-sensitive tenant should have its own identity/credentials and a profile/operation allowlist like [config/privacy-client.example.json](../config/privacy-client.example.json). It excludes general message-signing profiles and `sign`/`verify` scopes. The file is a client-policy fragment, not a complete server configuration; insert it into the `clients` list only after separately provisioning its unique token file. Do not reuse another tenant's token. The default example identity intentionally demonstrates all modes and is not a restricted-tenant policy.

A profile name denotes a complete configuration; it is not parsed as an algorithm name. The API's key metadata includes the full immutable `profile_configuration` and reports effective `data_policy`, `key_custody`, `digest_algorithm`, `signature_format`, SHA-384 public-key fingerprint, and `data_handling`. The latter states whether message input is accepted for signing, whether the service holds private material/can decapsulate, and whether a server encapsulation exposes the shared secret to the service. SDKs must check these values against the customer's required policy before submitting an operation. Older definitions with no explicit policy retain their historical meaning: message signing for DSA and local encryption with service custody for KEM.

## Digest-only signing

1. Create a key with `POST /v1/keys`, body `{"profile_id":"document-signing-private"}`. An optional `profile_revision` pins the requested approved revision; omission selects the active revision once.
2. Hash the original document locally using the key's pinned digest algorithm. The `document-signing-private` example uses SHA-384 (48 bytes); `document-signing-private-sha512` uses SHA-512 (64 bytes) under its own independent name. Other permitted names can define the same supported combinations. The service never receives the document in this workflow.
3. Call `POST /v1/keys/{key_id}/sign-digest` with only `{"digest":"<standard padded base64>"}`. There is no filename, document, arbitrary metadata, algorithm override, or prehash-mode field. The request limit is 512 bytes. Extra fields and wrong-length digests are rejected.
4. Receive a versioned digest-statement signature: `signature_format`, `digest_algorithm`, normalized `digest`, base64 `signing_input`, base64 `signature`, key/profile IDs, pinned revision, and algorithm. Retain the signature envelope locally with the document.
5. To verify locally, hash the local document, independently reconstruct the signing input below from authenticated/pinned key metadata, and verify pure ML-DSA-87 using the public key and the profile's standard context. Do not trust a returned `signing_input` without reconstructing and comparing it to the expected statement.
6. Alternatively, `POST /v1/keys/{key_id}/verify-digest` accepts exactly `digest` and `signature` and returns `valid`. It reconstructs the same statement without receiving the original document. Its request limit is 8192 bytes.

The signature attests to a **digest statement**, not an ordinary ML-DSA signature directly over the original document. It is pure FIPS 204 ML-DSA over an application envelope, not HashML-DSA and not a standard CMS/PDF/JWS signature format. Consumers must understand the statement format. This does not itself establish CNSA/module/product qualification.

Profiles with `data_policy: digest-only` allow only `sign-digest`/`verify-digest`. Their raw `/sign` and `/verify` requests are rejected before JSON/body extraction; caller permissions alone cannot bypass the pinned profile. The check repeats inside the operation to cover lifecycle races. Conversely, a message-signing key cannot be used on the digest endpoints. Disabled digest keys cannot sign but can still verify. `max_message_bytes` governs service-message signing; the original document's size is not known or enforceable by a digest-only service.

The service cannot inspect or enforce content-based rules against an unseen document. It authorizes the caller, tenant, key, operation, profile, and application purpose. Customers needing content approval must perform it locally before authorizing the signing request.

## Frozen digest-statement encoding

`pqc-digest-envelope-v1` uses the following exact bytes. `LP(value)` means an unsigned **16-bit big-endian byte length**, then the value. All text is UTF-8 without normalization or a trailing newline. Lengths count bytes, not characters.

1. Literal bytes `PQC-DIGEST-SIGNATURE`, a zero byte, then byte `0x01`.
2. `LP("v1")`.
3. `LP("ml-dsa-87")`.
4. `LP(profile_id)`.
5. Profile revision as an unsigned 32-bit big-endian integer (no length prefix).
6. `LP(key_id)` (32 ASCII hexadecimal characters).
7. `LP(profile.context)`.
8. `LP("sha-384")` or `LP("sha-512")`, taken from the pinned profile.
9. `LP(raw_digest_bytes)` (exactly 48 or 64 bytes respectively).

The profile context is also passed as the standard ML-DSA context. The envelope domain, algorithm, key ID, purpose, profile identity/revision, and digest choice are therefore unambiguous application inputs. Original documents are never re-sent for verification. The encoding is independent of programming-language JSON serialization or map ordering.

[tests/fixtures/digest-envelope-v1.json](../tests/fixtures/digest-envelope-v1.json) contains independently generated SHA-384 and SHA-512 golden byte vectors, including a non-ASCII context. Rust checks them byte-for-byte, and an opt-in OpenSSL check verifies a digest-envelope signature using pure ML-DSA. SDK implementations in other languages must pass the same vectors. The small Rust reconstruction function is in `src/digest.rs`.

## Local encryption with a managed KEM key

Create `local-encryption`, retrieve its authenticated ML-KEM-1024 public key, and choose either workflow:

- **Local encapsulation:** the SDK encapsulates locally to the service-held public key, derives an AES-256 key using the reviewed application protocol/KDF, and encrypts data locally. Later it sends only the 1568-byte KEM ciphertext to `/decapsulate`; the service returns the shared secret for local decryption. The service holds the decapsulation key and can recover the secret if it receives that KEM ciphertext.
- **Requested server encapsulation:** `POST /v1/keys/{id}/encapsulate` accepts no body or an empty JSON object and returns `ciphertext` plus `shared_secret`. The SDK derives its AES key and encrypts locally. Both parties know the shared secret when our service performs encapsulation.

`/decapsulate` accepts only `{"ciphertext":"<base64 ML-KEM ciphertext>"}`. It does not accept the file ciphertext, file plaintext, AES key, filename, or arbitrary metadata. `/encapsulate` rejects non-empty input objects and has a 64-byte body limit. The decapsulation ciphertext must decode to exactly 1568 bytes. Standard implicit-rejection behavior is retained.

ML-KEM is not an API to directly wrap an already chosen AES key. A complete SDK may derive an AES-256 key from its shared secret, or use a reviewed envelope-encryption protocol to protect a locally generated data-encryption key. New named encryption profiles pin the KDF and AES choices; context binding, AES nonce management, data envelope, file streaming, and authenticated transport still need a reviewed SDK protocol. The test-only local HKDF/AES demonstration is not a published production encryption protocol. These APIs neither receive nor store customer encrypted files.

**This mode keeps document plaintext local but does not make our service unable to recover AES keys.** Keep shared-secret responses out of gateway/APM logs and protect transport. Customers keep data, encrypted data, nonce/salt/KDF parameters, KEM ciphertext, key/profile identifiers, and versioned application envelopes locally.

## Customer-held KEM private keys

1. Generate an ML-KEM-1024 key pair locally in the SDK. Keep the private key in the customer's storage; never include it in API requests.
2. `POST /v1/keys/register-public` accepts `profile_id: customer-held-kem`, optional `profile_revision`, and base64 `public_key`. The public key must be a valid final-standard ML-KEM-1024 encoding. The request limit is 8192 bytes. Private-key fields, document fields, and extra fields are rejected. Only the public key and authenticated metadata are stored; the private-material slot is empty.
3. The response records customer/external custody, `service_holds_private_key: false`, `service_can_decapsulate: false`, and a SHA-384 public-key fingerprint. Public-key registration does not prove possession of the corresponding private key; the customer must validate ownership, key origin, and expected fingerprint locally.
4. The customer can ask `/encapsulate` and then decapsulate locally. In that case the service knew the shared secret during encapsulation; customer custody does not retroactively hide that secret.
5. For stronger separation, encapsulate locally to the customer's own locally pinned public key and decapsulate locally. Do not send the resulting secret or document/data-encryption key to us. The service then performs neither side of that KEM exchange. TLS/pinning and trusted SDK delivery still matter.
6. The service rejects `/decapsulate` for customer-held keys even if the caller has a generic decapsulation scope. It also rejects `/v1/keys` generation for a customer-custody profile: use the explicit public-key registration API.

To rotate a customer-held key, generate the replacement locally and register it with optional `replaces: <old_key_id>`. This additionally requires `rotate` permission and authorization for that old key in the same tenant. The old record remains unchanged until disabled/deleted. The generic generation-based `/rotate` cannot generate a customer-held private key. Removing a registration does not erase the private key on the customer's system. Re-registering an already registered public-key fingerprint is rejected; the API does not disclose another tenant's matching key record.

## Customer assurance and limits

Supported with a correctly implemented SDK: **“Your document plaintext is processed within your premises. Only the specified digests, public keys, KEM ciphertexts/shared-secret exchanges, and key-management metadata are transmitted to our service.”** SDK transport clients must expose typed operations and omit document upload/telemetry. Pin the customer's required profile and reject metadata inconsistent with it before collecting/sending content. Use a dedicated privacy tenant allowlist, not just a UI toggle.

A server cannot stop a caller from transmitting arbitrary bytes. A caller could place document bytes in an arbitrary HTTP request or even encode a short message in a correctly sized digest field; the service cannot establish that a digest was honestly computed. Reverse proxies and networking libraries may buffer rejected requests. Pre-extractor route rejection is not proof that no bytes reached a network interface. This is why the assurance depends on the SDK implementation, network/telemetry controls, and customer deployment verification as well as server schema/policy checks.

Digests and operational metadata can themselves be sensitive; predictable documents can be recognized from their hashes. The service never logs or audits request bodies, digests, signatures' signed input, public-key registration bodies, private keys, AES keys, or shared secrets. Audit records contain caller/tenant, key/profile identity and revision, operation, request ID, outcome, and time. Existing general message-signing customers intentionally transmit their signing messages, and must not be told that their profile is digest-only.

The repository now includes [Python, TypeScript, Go, Rust and Java SDKs](../sdk/README.md), a machine-readable OpenAPI contract and language-neutral test vectors. The SDK 0.1.0 local encryption format is provisional and requires independent protocol review before production use; packages have not been published to external registries. Existing CNSA qualification and independent protocol/security-review gates remain open; see `cnsa2.md` and `security.md`.

## Selecting a named composition

Use the name appropriate for the customer and read the returned `profile_configuration`; do not hard-code SHA-384 for all private keys. The SDK computes SHA-512 when that configuration says `sha-512`, and the service enforces its digest length and uses ML-DSA-87 to sign the bound statement. The service cannot recompute the customer document hash without receiving the document, so it cannot prove the client honestly hashed its document. Algorithm labels, profile identity/revision, and purpose are cryptographically included in the signed statement. See profiles.md for named combinations and lifecycle rules.

## Named encryption settings

The six named suites in [encryption-profiles.md](encryption-profiles.md) provide
matching AES-256-GCM and ChaCha20-Poly1305 choices: service-held keys with
HKDF-SHA-384/SHA-512, and customer-held keys with HKDF-SHA-512. All use
ML-KEM-1024. The API returns immutable configuration and SDK requirements on
key/KEM responses. Encryption and HKDF execute locally; data and custody
boundaries remain the same for either cipher. Customer-held profiles reject
service-side key creation and decapsulation. KEM-only profiles gain no assumed
cipher or KDF defaults.

The explicit names supersede earlier pre-release names without aliases. This
configuration change does not rewrite stored key definitions or change the two
packet formats specified in `sdk/protocol.md`.


## Pending membership operator data boundary

These routes use the private operator socket and explicit human membership-admin
authorization. They do not receive customer document/message plaintext. The
service does receive authentication credentials and sees their validated claims,
operator identities and the public configuration metadata described below.

| Operator route | Request data visible to the service | Original customer document plaintext received? |
| --- | --- | --- |
| `POST /v1/system/cluster/membership/start` | Public successor candidate: configuration, endpoints, certificate pins and public machine keys; human authentication | No |
| `POST /v1/system/cluster/membership/approve` | Exact operation ID and intent digest; human authentication | No |
| `GET /v1/system/cluster/membership/pending` | Human authentication; returns local intent and approval diagnostics | No |
| `POST /v1/system/cluster/membership/cancel` | Exact operation ID and intent digest; human authentication | No |
| `POST /v1/system/cluster/membership/commit` | Original selection, public target-machine possession proof and human authentication | No |
| `POST /v1/system/cluster/membership/outcome` | Original selection and human authentication; returns public protected receipt metadata | No |

Bearer tokens are not retained in pending collections or audit records. Redacted
authorization metadata and credential fingerprints are retained by the collector.
No unseal share, private machine key, root key or storage key belongs in these
requests. Collections remain inert until supported live submission. A possession
proof is a public signature, not the private machine key. See
[the operator procedure](membership-approvals.md) for expiry and failure behavior.
