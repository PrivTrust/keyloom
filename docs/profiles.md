# Named configuration profiles and version contract

A **profile is a uniquely named configuration**, not an algorithm name. It assigns algorithms to roles and binds them to the input/data-boundary policy, key custody, purpose/context, permitted operations, and limits. Multiple profiles can use the same key algorithm with different document hashes and policies. A name such as `finance-document-policy` is valid; the service never parses algorithm choices from the name.

Three concepts are independent:

| Concept | Example | Meaning |
|---|---|---|
| API version | `/v1` | HTTP request/response and operation semantics |
| Profile identity | `document-signing` | Stable, application-selected use case |
| Profile revision | `1`, `2` | Immutable algorithm and policy definition |

Each generated key has an immutable, unique ID. `key_version: 1` describes that immutable key object; rotation creates a new object with a different ID and a `replaces` link. There is no mutable key alias that could silently change the material under an existing ID. Storage schema changes and wrapping-key rotation are separate concerns.

## Defining profiles

`registry.profiles` contains definitions. `registry.active` maps a profile ID to the default revision. Allowed IDs are 1–64 ASCII letters, numbers, hyphens, or underscores. Revisions are positive integers. Each definition has:

| Field | Behavior |
|---|---|
| `algorithm` | `ml-dsa-87` or `ml-kem-1024` for all new keys and active definitions; old `ml-dsa-65` / `ml-kem-768` definitions are retained only as immutable archives |
| `operations` | A non-empty subset of `sign, verify` or `encapsulate, decapsulate` respectively |
| `context` | Non-empty UTF-8 application-purpose string, maximum 255 bytes |
| `max_message_bytes` | Decoded signing-message limit, 1–65536 bytes |
| `shared_secret_policy` | `none` for signing; explicit `return-to-authorized-caller` for KEM |

Server-message signing profiles use the `purpose-json-v1` envelope; digest-only profiles use `pqc-digest-envelope-v1`, both documented in api.md and customer-data-boundaries.md. This format is fixed for the initial implementation; defining a profile does not install code or a new protocol. ML-DSA context is cryptographically included using the standard library interface. ML-KEM context is policy metadata only: raw ML-KEM does not bind it into the returned shared secret. A reviewed higher-level protocol and KDF must bind the relevant identities, purpose, algorithm, and transcript before application use.

## Publishing an update

1. Copy the existing definition, keep its ID, and assign a new revision.
2. Change the new definition's policy or context.
3. Retain the old definition unchanged.
4. Point `registry.active[id]` at the new revision.
5. Restart under the existing configuration-management approval process.

No routes or API version change. Clients omitting `profile_revision` receive the new default for future keys. Clients may explicitly request a historical revision only if its algorithm remains within the enforced CNSA 2.0 suite and their caller policy permits it. Archived ML-KEM-768 / ML-DSA-65 revisions cannot be selected explicitly or made active. This release does not support an additional operator-defined issuance denylist per approved revision. Remove an active mapping to require explicit revision selection; this does not disable existing keys.

The database persists canonical definitions and rejects attempts to mutate an existing `(id, revision)` or omit a historical definition. Changes that fail startup leave prior definitions unmodified. Keys store their complete profile inside authenticated metadata, preserving their original context and policy after restart. An algorithm change requires a new revision and new keys; existing private keys cannot be reinterpreted as a different algorithm.

## Rotation and policy changes

Rotation creates a new key using the requested profile/revision, or the requested profile's current default, and records the old ID as `replaces`. It does not disable or delete the old key: applications migrate first, then explicitly disable it. Disabling blocks signing, encapsulation, and decapsulation, while public-key access and verification remain available. Deletion requires disabling first.

Caller policy is independent of profile policy. Each caller has a fixed tenant, an operation allowlist, a profile-ID allowlist, and a per-minute request limit. Tightening caller permissions takes effect at restart and applies to existing keys. A profile revision is immutable; emergency operation revocation uses caller policy or key disabling. A suite-policy upgrade can archive an algorithm without rewriting its historical definition. Archived keys retain their metadata and public keys but cannot sign, verify, encapsulate, or decapsulate in this service. Standalone mode supports one writer process. [Raft mode](raft.md) replicates committed changes under an elected leader. Each node holds its own exclusive file lock and serializes lifecycle operations with crypto execution; online cluster catalog/client-policy updates are not yet supported.

Breaking HTTP or cryptographic operation semantics require a new API version. Adding a configured profile using existing supported policies does not. Unsupported profile fields or algorithms fail closed rather than being ignored. There is no hot reload in this release.

## CNSA 2.0 transition

The supplied configuration retains the original revision 1 definitions unchanged and adds revision 2 under the same stable profile IDs. The active mappings point to revision 2. `/v1` remains the HTTP contract. Profiles discovery returns usable definitions in `profiles`, immutable non-suite definitions in `archived_profiles`, and states `security_policy: cnsa-2.0-algorithms` plus `module_validation: not-established`. Those fields distinguish enforced algorithm selection from unproven implementation validation. Existing applications must rotate keys; existing key IDs are never rebound to stronger algorithms.

## Data-boundary and custody policies

Optional `data_policy`, `key_custody`, and `digest_algorithm` fields support privacy-specific definitions. They are omitted when absent so historical definitions and encrypted-record AAD stay byte-identical. Explicit policy changes require a new revision; existing keys remain pinned. `server-message` supports `sign`/`verify`, `digest-only` supports `sign-digest`/`verify-digest` with a pinned `sha-384` or `sha-512`, and `local-encryption` supports KEM operations only. Signing keys use service custody; customer-custody KEM profiles permit only encapsulation and explicit public-key registration. Invalid combinations fail startup.

The supplied new IDs are `document-signing-private`, `local-encryption`, and `customer-held-kem`, all initially revision 1. They coexist with the existing revision-2 CNSA profiles and do not change those definitions. Profile policy is enforced together with the caller allowlists. SDK-visible key metadata always reports effective policy/custody, including historical defaults. See customer-data-boundaries.md.

## Named algorithm combinations

| Profile name in the example configuration | Customer document hashing | Service signature algorithm | Input policy |
|---|---|---|---|
| `document-signing-private` | SHA-384 | Pure ML-DSA-87 over a digest statement | Digest only |
| `document-signing-private-sha512` | SHA-512 | Pure ML-DSA-87 over a digest statement | Digest only |

Both names coexist at revision 1. Another name can select the same combination with a different purpose, custody policy where supported, or operation allowlist. Configuration uses role-specific fields (`algorithm`, `digest_algorithm`, `data_policy`, `key_custody`, etc.) so the processing relationship is explicit; an untyped list of algorithm strings would not define how they work together.

Clients select a permitted name with `profile_id` when creating a key, with optional `profile_revision`. Creation and key retrieval return the complete pinned definition as `profile_configuration`. Digest signing and verification also return that same definition. The SDK reads `profile_configuration.digest_algorithm` to hash locally, constructs the defined statement, and uses `profile_configuration.algorithm` for signature handling. A SHA-512 profile requires a 64-byte digest; supplying a SHA-384 digest is rejected. There is no algorithm fallback or guessing from the name.

The key's stored definition, not the latest registry default, controls every operation. Moving a name's active revision to SHA-512 leaves earlier SHA-384 keys unchanged; they retain SHA-384 in their metadata and operations. Adding a different uniquely named configuration needs neither a new API version nor a changed existing revision. Replacing an existing definition requires a new internal profile revision and new keys/rotation. Duplicate `(id, revision)` definitions are rejected.

SHA-512 here is the customer's **external document hash**. ML-DSA-87 still executes its standardized internals unchanged; it is pure ML-DSA on the purpose-bound digest statement, not HashML-DSA. The profile does not override server-wide authentication hashes, storage wrapping ciphers, or TLS configuration. Client KEM/KDF/AES choices are now configurable through the named encryption suites described in encryption-profiles.md; a production file-envelope/context-binding protocol and packaged SDK remain separate work. Only combinations supported and validated by this implementation can be selected; adding an unsupported cryptographic primitive still requires code/provider work and review.

## Named encryption combinations

The six named encryption profiles provide matching AES-256-GCM and
ChaCha20-Poly1305 choices: service-held ML-KEM-1024 keys with HKDF-SHA-384 or
HKDF-SHA-512, and customer-held private keys with HKDF-SHA-512. Names explicitly
identify the cipher and hash; cryptographic selection still uses the typed,
pinned `encryption_suite`, never name parsing. Descriptions and complete
configurations are returned by discovery, with `encryption_parameters` on key
and KEM responses. HKDF and authenticated data encryption execute in the SDK.
These names supersede earlier pre-release names without compatibility aliases.
See [encryption-profiles.md](encryption-profiles.md) for the complete list,
custody semantics, fixed sizes and protocol requirements.

## Algorithm agility and profile discovery

`GET /v1/profiles` is the authenticated profile discovery API (requires the
`profiles` operation). It lists only profile IDs granted to the caller. Its
existing `profiles`, `archived_profiles`, and `active` fields are preserved.
The additive `catalog` field includes every visible configured revision:

- `profile`: the complete immutable profile definition.
- `description`: the configured description, or a built-in algorithm description
  for historical profiles without that optional field.
- `document_plaintext_received`: whether the profile declares original-message
  sign/verify input (true); digest-only/local encryption are false. This describes
  plaintext submission, not absence of metadata or service-known encryption secrets.
- `usage_guidance`: advisory summary, recommended uses, considerations and operational
  requirements for the exact revision, or null when none is configured. This is
  separate from stored key definitions and may be updated without rewriting keys.
- `capabilities`: provider kind, implementation availability, public-key size,
  KEM ciphertext size or signature size, and algorithm description.
- `available`: the provider is implemented and allowed by deployment policy.
  Per-caller operation permissions, custody, disabled keys and sealed state
  remain independently enforced.
- `active`: this revision is the default for its profile ID. An available pinned
  revision can still be used when it is not the default.

A profile can include an optional nonblank UTF-8 `description` of at most 1,024
bytes. This field is part of its immutable definition: add a new revision when
adding or changing it on an existing persisted profile. Absent descriptions are
not serialized, preserving historical definitions and authenticated metadata.
Do not edit an existing deployed example profile revision to add a description.

The optional registry-level `security_policy` defaults to
`cnsa-2.0-algorithms`, preserving the existing algorithm allowlist. An explicit
`supported-algorithms` policy permits implemented providers independently of
CNSA alignment. Neither policy enables missing providers or establishes module
validation. Unknown algorithm identifiers fail configuration parsing.

### Adding an algorithm provider

1. Add an exact, parameter-set-specific identifier to `Algorithm`, with its name
   and capability descriptor in `src/profile.rs`. Keep identifiers stable.
2. Implement key generation and the applicable algorithm-aware entry points in
   `src/crypto.rs`. Unsupported operations must fail closed. API routing uses the
   pinned key algorithm; it must never infer an algorithm from key lengths.
3. Review deployment policy explicitly; do not automatically label a new
   algorithm CNSA-aligned. Add new immutable profile revisions and active defaults.
4. Update OpenAPI identifiers, algorithm-specific request limits, provider vectors,
   malformed-input and RNG-failure tests, persistence/restart tests, and SDK support.
   Registration and digest-verification JSON limits scale with configured provider
   sizes, with an 8,192-byte floor and a 100,000-byte ceiling. General requests
   also have a 100,000-byte limit; review this ceiling for larger providers.
5. For a new encryption cipher, extend `EncryptionCipher` and its size descriptor,
   implement the customer-side SDK primitive, and define an explicitly supported
   packet format. Keep `keyloom-local-aes-v1` and its golden vectors unchanged.
   Digest formats likewise require semantic review for any new signing algorithm.

HQC remains a future KEM provider. ChaCha20-Poly1305 is supported as a
customer-side authenticated cipher through the separately named encryption profile.
Profiles select registered implementations; configuration alone cannot supply
new cryptography. Adding a provider does not require changing `/v1`, existing
key IDs, operation shapes, or old ciphertext formats. Clients must explicitly
support new algorithm identifiers and formats and reject unknown choices.
