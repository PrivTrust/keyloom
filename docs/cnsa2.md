# CNSA 2.0 requirements and qualification status

Status as of 10 December 2026: **CNSA 2.0 algorithm alignment is implemented; full compliance is not established.** Correct algorithm names and sizes do not establish validated implementation, approved key management, compliant transport, or authorization to protect National Security Systems (NSS) information.

## Owning guidance

The baseline is the NSA *Commercial National Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions*, October 2026, version 2.2, as linked by the current [NSA PQC Resource Hub](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/):

[NSA CNSA 2.0 FAQ v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF).

The FAQ's algorithm table appears on pages 7–8; implementation/approval requirements on pages 9–10; ML-DSA usage and HashML-DSA restrictions on pages 15–16; hybrid restrictions on page 28. Direct HTTP retrieval returned 403 from this environment, so the public NSA hub and PDF text were read through Jina's public text mirror on 10 December 2026. The authoritative source remains NSA; check the current original and any applicable policy/profile before certification or procurement. The old date embedded in the PDF's URL is not its revision date.

Other normative references include [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203), [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), FIPS 197, FIPS 180-4, NIST SP 800-38D, and the deployment's applicable NSA protocol guidance, NIAP Protection Profile, CNSS policy, and approving authority requirements. This document does not substitute for that system-specific assessment.

## Implemented algorithm policy

| Use | Enforced choice | Implementation boundary |
|---|---|---|
| Public-key key establishment | ML-KEM-1024 | FIPS 203 primitive; 1568-byte ciphertext; implicit rejection preserved |
| General signatures | Pure ML-DSA-87 | FIPS 204 context; randomized signing; no HashML-DSA/prehash API |
| Private-key record encryption | ChaCha20-Poly1305 by default; AES-256-GCM explicitly selectable | 256-bit key, random 96-bit nonce, 128-bit tag, authenticated metadata, explicit v2 envelope |
| General application hashing | SHA-384 | Bearer-token hashing uses the approved hash size |
| Randomness | Fallible Linux OS CSPRNG interface | Good engineering baseline; validated entropy/DRBG boundary **not established** |

The server build enables only the ML-KEM-1024 and ML-DSA-87 library parameter sets. It rejects legacy algorithms even if a caller explicitly asks for an old revision. Archived key material cannot be used for signing, verification, encapsulation, or decapsulation. There is no configuration switch that enables weaker operations.

The default ChaCha20-Poly1305 storage mode is **not** an AES/CNSA-aligned storage choice. Select `storage_cipher: "aes-256-gcm"` explicitly before initializing a database when AES is required by the intended policy. Selecting AES alone does not establish module or product qualification. Both storage choices use the independent unseal → root → storage-keyring hierarchy, random 96-bit nonces and a conservative persisted 2^24-encryption cap for the active storage key, including its verification record and failed persistence attempts. Each database receives fresh root and storage keys. Do not reset counters or create independently writable copies under the same storage keys. Lifecycle/usage counters remain trusted local state; privileged rollback is outside this boundary.

The standardized ML-KEM/ML-DSA internals use SHA-3/SHAKE as defined by their standards. Those internals must not be replaced with SHA-384. Their standardized internal use is different from choosing an unrelated SHA-3 application hash. The Linux kernel's internal RNG construction also does not become a CMVP-validated CNSA random-bit-generation boundary merely because it supplies these algorithms.

The October 2026 FAQ explicitly permits **validated ML-DSA for software and firmware signing**, in addition to the approved LMS/XMSS options. It does not require adding stateful LMS/XMSS to this service for every signing use. This service does not implement LMS, XMSS, HashML-DSA, novel hybrid/composite algorithms, or a software/firmware signature packaging standard. Product delivery signatures and secure boot still require their own approved process.

## Qualification blockers

| Requirement | Current status | Evidence needed before a formal claim |
|---|---|---|
| Algorithm parameter selection | Enforced and tested | Independent review and complete applicable operation/negative-vector coverage |
| Cryptographic module validation | **Not established** | Exact CMVP certificate and security policy covering the deployed module version, algorithms/parameter sets, modes, operational environment, and approved-mode configuration |
| Algorithm validation | Not claimed | Applicable CAVP/ACVP validation evidence; passing public example vectors does not supply a validation certificate |
| Entropy and DRBG | **Not established** | Approved validated boundary and applicable entropy-source/DRBG assurance, startup health tests, error handling, and provisioning evidence |
| Key management | Software-held keys | Approved wrapping-key generation/provisioning, non-export policy, usage limits, recovery, rotation, destruction, backup, and administrative controls |
| Transport/protocol | Unix socket only; TLS gateway absent | Correct NSA-approved protocol profile, key establishment, certificate chain/signatures, symmetric ciphers, negotiation/downgrade controls, and validated endpoint implementation |
| Product/system approval | **Not established** | Applicable NIAP evaluation, CSfC requirements if used, and system approving-authority acceptance; criteria depend on the actual NSS deployment |
| Release supply chain | Local build only | Reproducible artifacts, SBOM, suitable cryptographic release signatures, vulnerability management, and provenance |

A validated **software module** may meet the applicable implementation requirement if its certificate/security policy and operational environment cover the use case; there is no blanket conclusion here that every ML-KEM/ML-DSA deployment must have a customer-operated HSM. Conversely, software that implements a FIPS-published algorithm is not automatically a FIPS 140-validated module. The current fips203/fips204/RustCrypto integration has no CMVP qualification claim.

Formal NSS deployment cannot be declared ready on the evidence in this repository. The next external qualification decision is selection and verification of a validated provider covering the required PQ algorithms, AES/SHA, randomness, target platform, and approved key-management boundary; identify the applicable product/system approval path at the same time. No candidate certificate has been verified or selected in this task.

## Transport is a separate requirement

The crypto container has no TCP listener and no outbound network. A trusted local Unix socket is an internal IPC boundary; it does not make a client network connection CNSA compliant. A TLS gateway must follow the current applicable NSA/IETF profile and validated implementation requirements. AES-256 and SHA-384 cipher-suite names alone are insufficient: key exchange, authentication, full certificate chain, protocol negotiation, and implementation validation matter too. An ordinary gateway negotiating X25519MLKEM768 or classical-only certificates must not be represented as a fully CNSA 2.0 protected connection. Do not invent a hybrid/KDF/TLS construction around the raw shared secret returned by this primitive API.

## Existing data and profile migration

API version and algorithm policy remain independent. `/v1` is unchanged. The example configuration retains the original `document-signing` and `session-kem` revision 1 definitions, adds CNSA parameter sets as revision 2, and moves the active mappings to revision 2. Existing key identities, algorithm metadata, and public keys are never rewritten as stronger keys. Rotate them to create real new ML-DSA-87 / ML-KEM-1024 key material.

The current pre-release storage layout is version 4, with an encrypted root key and versioned storage keyring. Direct-key version-2 layouts are rejected; use a fresh development database and initialize it explicitly. No version-2 migration path is provided or required for this development-stage change. Existing files are never automatically deleted or rewritten.

The separately feature-gated historical XChaCha conversion utility remains an offline tool for its older input format. Its current destination uses the default ChaCha20-Poly1305 hierarchy and a fresh unseal key. It is not a version-2 converter, AES storage converter or production recovery workflow. Its `wrapping_key_file` field is tool-specific and must not be included in running-server configuration. Quorum-authorized unseal-key rekeying and full storage rotation are implemented; approved disaster recovery and independent review remain required.

## Claim language

Supported: “Rust cryptographic API with ML-KEM-1024/ML-DSA-87 parameter sets, immutable versioned profiles, and a hierarchical key store using ChaCha20-Poly1305 by default or explicitly configured AES-256-GCM.”

Unsupported on current evidence: “CNSA 2.0 compliant/certified,” “FIPS 140 validated,” “NSA approved,” “NIAP evaluated,” “CSfC approved,” “HSM equivalent,” or “quantum-resistant end-to-end transport.”

## Customer-local data processing

Privacy profiles add local document hashing and local data-encryption workflows while retaining the same CNSA algorithm parameter choices. The digest-signing API uses pure ML-DSA-87 on a versioned application digest statement; it is not HashML-DSA and is not a direct document-format signature. This additional application format needs its own independent review. Public-key-only customer registrations can eliminate service custody of the corresponding KEM private key, but a service-requested encapsulation still reveals its shared secret to the service. Local AES/KDF/envelope and client-side module qualification remain customer SDK/deployment requirements, not established by the API profile. No existing validation/approval blocker is removed by moving plaintext processing to the customer side.

## Named encryption configuration status

The profile model additionally pins HKDF-SHA-384 or HKDF-SHA-512 with ML-KEM-1024 and AES-256-GCM for customer-side encryption. This declares algorithm roles and fixed sizes; the service still does not process customer document plaintext or derive customer AES keys. The API does not establish that a client followed the required KDF/context/nonce policy. KDF applicability in an approved protocol, module certificate scope, client execution environment, complete envelope design, and system/product approval remain required; selecting this metadata is not a CNSA compliance certificate.

## Explicit unseal lifecycle

The server starts sealed and requires a separately authenticated local operator to submit a Shamir quorum. Shares reconstruct an unseal key that opens a random root key, which opens the storage keyring. The unseal and root keys are temporary; only storage keys remain resident while unsealed. Controlled reseal/graceful shutdown drains operations and clears the managed keyring. These controls do not guarantee crash-time erasure, a validated module, hardware isolation or system/product qualification. The running server rejects the historical `wrapping_key_file` field. See [sealing.md](sealing.md) for custody and configuration details.

## Identity boundary

Production authentication now uses algorithm-allowlisted ML-DSA-87, RS256, ES256 and ES384 access JWT verification with
separate human/workload audiences, immutable subject policy, operator MFA and
local revocation. Classical algorithms require explicit opt-in and can be disabled
with one policy flag. ML-DSA identity also requires a compatible issuer; neither
this integration nor selecting AES storage establishes end-to-end PQC or CNSA system
qualification. See [identity.md](identity.md) for the exact supported claims and
remaining deployment/IdP interoperability requirements.

### Interrupted legacy conversion

The optional offline converter reserves a new guarded ownership anchor before
creating its destination database. An existing destination database, anchor or
guard is refused, including an empty file. Ordinary startup still refuses
unguarded state; conversion does not grant a legacy-admission exception.

If conversion fails after initialization, it preserves the partial destination
and admission evidence for inspection. A durable in-progress admission intent is
installed before importing records and removed only after successful readback;
a failure or interruption after that point refuses normal startup. A partial result is not a completed
conversion and must not be served. Preserve it, investigate the reported failure,
and choose another explicitly fresh destination for a new attempt. Never delete
guards, intents or existing data to make a retry pass. The source database is
not rewritten. This optional legacy converter does not migrate intermediate
development formats or activate transformed machine-trust artifacts.
