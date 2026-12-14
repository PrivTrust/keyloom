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
| Private-key record encryption | AES-256-GCM | 256-bit key, random 96-bit nonce, 128-bit tag, authenticated metadata, explicit v2 envelope |
| General application hashing | SHA-384 | Bearer-token hashing uses the approved hash size |
| Randomness | Fallible Linux OS CSPRNG interface | Good engineering baseline; validated entropy/DRBG boundary **not established** |

The server build enables only the ML-KEM-1024 and ML-DSA-87 library parameter sets. It rejects legacy algorithms even if a caller explicitly asks for an old revision. Archived key material cannot be used for signing, verification, encapsulation, or decapsulation. There is no configuration switch that enables weaker operations.

AES-GCM encryption consumes a persistent usage budget before encryption. Its conservative 2^24-encryption lifetime cap includes the wrapping-key verification record and operations whose subsequent key persistence fails. A unique nonce index detects repetition among retained records. This does not replace correct randomness, key-usage accounting across backups/restores, or per-key isolation across databases. Never reset the budget, reuse a wrapping key for a second database, or create independently writable restored branches with the same wrapping key. Re-encryption under a fresh key and audited operational recovery are required before budget reuse. The storage file's unauthenticated lifecycle/usage counters remain trusted local state; privileged rollback is outside this software boundary.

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

The old private-key storage format was XChaCha20-Poly1305 with a 24-byte nonce and no v2 storage marker. The server now accepts only authenticated AES-256-GCM storage v2 and refuses a populated legacy database before modifying its schema or interpreting its keys. It never silently tries the legacy cipher. Legacy enum values exist only to retain historical definitions/metadata; the normal server dependency graph and production image exclude the old cipher.

The separate, feature-gated Rust conversion tool provides an explicit **offline** path:

1. Stop the old service and preserve an independently encrypted, consistent backup and its old wrapping-key recovery material.
2. Prepare a destination configuration containing all historical profile definitions unchanged, the new active revision 2 definitions, a **new database path**, and a **fresh distinct 32-byte wrapping-key file**. Follow the deployment's approved provisioning process; never reuse the old key. Destination storage must not exist.
3. Build the conversion tool with `cargo build --locked --features legacy-migration --bin pqc-migrate-legacy`.
4. Run `target/debug/pqc-migrate-legacy SOURCE_CONFIG DESTINATION_CONFIG` under the required Linux memory policy. The optional `--insecure-development` argument is for local tests only.
5. The tool obtains an exclusive source-service lock, authenticates old ciphertext/metadata, preserves IDs and disabled state, retains historical definitions and audit events, writes new AES-encrypted records, and authenticates destination readback. The source is opened read-only and is not rewritten. Failures remove the newly created destination; the original remains intact. Existing destinations are never overwritten.
6. Review the migration result in isolation. Start the new service with the destination configuration, retrieve public metadata, and explicitly rotate archived keys using `/v1/keys/{id}/rotate` with the desired active profile. Old keys remain archived; storage conversion alone does not upgrade their algorithms or establish compliance.
7. Migrate applications and then disable/delete old keys under the approved retention/recovery policy. Protect or destroy old backups and wrapping keys according to that policy; the tool does not destroy them.

The source configuration can still name legacy active revisions because it is read as migration input, not accepted as a running server's policy. Destination policy must pass current CNSA algorithm enforcement. An empty legacy database can be initialized as v2 because it contains no ciphertext, while its historical profile definitions still must be retained. AES-to-AES wrapping-key rotation automation and full approved recovery procedures remain release work; this converter is scoped to the legacy format transition.

## Claim language

Supported: “Rust cryptographic API with enforced CNSA 2.0 algorithm parameter sets, AES-256-GCM key storage, and immutable versioned profiles.”

Unsupported on current evidence: “CNSA 2.0 compliant/certified,” “FIPS 140 validated,” “NSA approved,” “NIAP evaluated,” “CSfC approved,” “HSM equivalent,” or “quantum-resistant end-to-end transport.”

## Customer-local data processing

Privacy profiles add local document hashing and local data-encryption workflows while retaining the same CNSA algorithm parameter choices. The digest-signing API uses pure ML-DSA-87 on a versioned application digest statement; it is not HashML-DSA and is not a direct document-format signature. This additional application format needs its own independent review. Public-key-only customer registrations can eliminate service custody of the corresponding KEM private key, but a service-requested encapsulation still reveals its shared secret to the service. Local AES/KDF/envelope and client-side module qualification remain customer SDK/deployment requirements, not established by the API profile. No existing validation/approval blocker is removed by moving plaintext processing to the customer side.

## Named encryption configuration status

The profile model additionally pins HKDF-SHA-384 or HKDF-SHA-512 with ML-KEM-1024 and AES-256-GCM for customer-side encryption. This declares algorithm roles and fixed sizes; the service still does not process customer document plaintext or derive customer AES keys. The API does not establish that a client followed the required KDF/context/nonce policy. KDF applicability in an approved protocol, module certificate scope, client execution environment, complete envelope design, and system/product approval remain required; selecting this metadata is not a CNSA compliance certificate.

## Explicit unseal lifecycle

The server now starts sealed and requires a separately authenticated local operator to supply the wrapping key before data APIs open. The production template excludes the wrapping-key file. Controlled reseal/graceful shutdown drains operations and wipes managed resident key memory; it cannot guarantee crash-time erasure or remove every compiler/transport copy. This improves operational custody but does not supply threshold control, a validated module, hardware isolation, or system/product qualification. Offline migration configurations still need explicit wrapping_key_file fields for the converter; the running server ignores that legacy field and never uses it to auto-unseal. See sealing.md.
