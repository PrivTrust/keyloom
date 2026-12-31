# Security model and release gates

## Boundary

This service holds software keys in ordinary process memory. It protects against unauthorized API callers, accidental private-key export through the API, offline private-key record disclosure, and several container/process inspection risks. Host root, a malicious kernel, compromised service code, privileged snapshot/restore, side channels, and misuse by an authorized caller remain material risks. It is not an HSM, cannot be made impossible to exploit, and cannot guarantee crash-time erasure.

The API and crypto code currently share one process. A separate crypto-worker process, stronger tenant execution boundaries, and an HSM/confidential-computing backend are not implemented. A dedicated deployment per sensitive tenant is recommended. Socket directory access, caller configuration, database lifecycle state, and unseal-share provisioning are trusted administrative boundaries.

## Implemented controls
- Manifest-28 [signed local voting metadata](raft-hard-state.md) binds term/vote/commit to the service admission and manifest using a dedicated machine-signing purpose. New writes need current authority; historical reads enforce the applied authorization boundary. Missing or altered values are refused before mutable log startup. This does not encrypt the metadata or prevent whole valid checkpoint replay.

- Pure Rust application and cryptographic integration, using `fips203` 0.5 and `fips204` 0.4 for final-standard ML-KEM-1024 and pure ML-DSA-87. SQLite is a bundled C dependency. Cargo.lock pins exact versions. Application unsafe is restricted to the small reviewed-in-source OS-hardening module; dependencies have their own unsafe/trust boundary.
- Direct, fallible OS randomness for key generation, encapsulation, randomized signing, identifiers, and AEAD nonces. No persistent seeded userspace RNG, random-byte pool, key image assets, or insecure fallback. A startup OS-RNG probe must succeed before readiness. RNG acquisition and key-generation duration are recorded separately. None of this is an entropy certification.
- Version-5 storage uses independent OS-random 256-bit unseal, root and storage keys. Shamir shares reconstruct only the unseal key. That key decrypts the root key, which decrypts the versioned storage keyring. Each storage version contains independent record-encryption, inventory-HMAC and index-HMAC keys. Only the storage keyring remains resident after successful unseal. Quorum-authorized rekey and full storage rotation use durable operation receipts and transactional completion audits. An unseal-key fingerprint ledger tracks wrapping uses across failed attempts and rejects reuse of retired keys; its counters and retirement flags are covered by the signed logical-state inventory. ChaCha20-Poly1305 is the default for both wrapping layers and private-key records; explicit `storage_cipher: "aes-256-gcm"` selects AES-256-GCM throughout. Initialization pins the cipher; a mismatched configuration fails closed without reinterpretation or automatic conversion. Both choices use random 96-bit nonces, full 128-bit tags and separate authenticated domains binding the database identity, layer, cipher and record storage-key version. Protected record format 2 encrypts complete key metadata with private material and authenticates tenant/key routing context and disabled status. An HMAC-authenticated inventory detects record omission or modification, and a verified keyed public-key index preserves duplicate detection. Inventory verification scans current records; replay of a complete previously valid inventory is not prevented without an independent checkpoint. Audit, profile and identity-policy rows are authenticated by the machine-signed inventory; their remaining confidentiality limits are documented separately. The active storage key has a conservative persisted 2^24-encryption budget, including its verification record and failed persistence attempts, consumed durably before encryption. A per-storage-key unique nonce index detects collisions among retained records; check-record nonce collisions are also rejected. Do not reset usage accounting or create independently writable copies of a database under the same storage keys. Startup is sealed; authenticated hierarchy verification and a stored-record probe precede activation. A unique public-key index rejects duplicate stored public keys; an external dedicated duplicate-fingerprint alarm still needs operational integration.
- Secrets use zeroizing wrappers; private-key serialized temporary arrays, raw shared-secret buffers, and owned decoded signing buffers are wiped on drop. Library key types have zeroize-on-drop implementations. This is not a guarantee for every compiler temporary, library stack variable, base64/JSON/HTTP buffer, register, kernel socket buffer, or allocator copy. Response encoding currently creates ordinary owned strings, including shared secrets; callers and gateways must protect those responses.
- Production startup sets RLIMIT_CORE=0, PR_SET_DUMPABLE=0, and `mlockall(MCL_CURRENT|MCL_FUTURE)` on Linux, failing if any step fails. Locking applies process-wide, including future mappings and worker stacks. A sufficiently low memory-lock limit prevents startup, and later allocation failures can terminate the process. Required host crash-collector behavior, swap/hibernation policy, and privileged checkpoint controls must be verified separately. Dedicated secret mappings with MADV_DONTDUMP are not yet implemented; current dump protection is process-wide. No crash handler attempts erasure.
- A statically linked executable in scratch, non-root UID/GID, Unix socket mode 0600, no TCP listener or outbound networking. The supplied deployment template mounts only configuration/public identity policy, state and sockets and uses a read-only root, dropped capabilities, no-new-privileges, default seccomp, and CPU/memory/PID/FD limits. Required writable mounts contain only state and the socket. Host LSM configuration remains deployment-specific.
- Tenant-bound workload JWT identity, separate MFA-backed operator identity and independent operation/profile allowlists. Development-only static tokens use SHA-384 hashing and constant-time comparison. strict JSON inputs, bounded bodies, bounded HTTP and blocking capacities, timeouts, rate limits, and a tenant key-count quota. Keys cannot be exported. Timed-out mutations may have completed; no exactly-once/idempotency contract is provided.
- Immutable profile revisions persisted in SQLite; existing keys stay pinned. CNSA 2.0 algorithm restrictions cannot be disabled in configuration: old profiles remain archived but cannot perform cryptographic operations. Seal/unseal/shutdown take exclusive lifecycle access; normal crypto uses shared admission. Bounded tenant/key lock stripes serialize key lifecycle mutations against key use. Panic fault sealing closes admission and drains concurrent workers before clearing storage-key memory. SQLite and durable audit access remain serialized. A sidecar lock prevents a second cooperating service process opening the same database. Use local supported filesystems, not network filesystems with unverified locking semantics.
- Durable audit intent and completion records for routed operations; key authorization records include the pinned profile revision. Audit insertion must succeed before work starts, and completion insertion must succeed before returning success. A crash may leave a `started` record without completion; reconcile this with state before retrying. If completion insertion fails after a mutation, the mutation may already have occurred. This is explicitly not a transactional, exactly-once API.
- Structured operational stderr excludes bodies, tokens, keys, RNG seeds, wrapping keys, and shared secrets. Invalid key identifiers are not copied into audit identifiers. Early authentication/rate-limit failures are recorded in operational logs; they are not yet persisted to the SQLite audit table. Local audit rows are authenticated by the machine-signed inventory, but trusted-host or signing-key compromise remains outside that boundary; audit payloads are encrypted to a separately provisioned public recipient before
SQLite/Raft persistence, but external delivery and durable acknowledgement remain
unimplemented. The audit table requires disk monitoring, externally governed retention, and secure forwarding before production.

## Dependency and cryptographic assurance

Library documentation describes FIPS algorithm implementations; this service is not FIPS validated. Dependency source inspection and successful interoperability checks do not prove constant-time behavior or comprehensive buffer wiping. Independent review must examine timing behavior, internal temporary handling, upstream maintenance/security advisories, licensing, and platform-specific implementation details. The selected libraries' default RNG features are disabled; all random production operations explicitly use the service's OS-backed fallible RNG adapter.

Only standard ML-DSA application-context signing is implemented. Signing accepts a bounded JSON purpose envelope, not arbitrary unscoped bytes; per-business-message authorization is still the integrating application's responsibility. ML-KEM implicit rejection is preserved for full-length ciphertexts. Neither primitive alone authenticates a remote peer or establishes a safe application protocol. TLS and the consuming KDF/protocol need independent review.

## Backup, recovery, and deletion

The hierarchy encrypts private-key contents and complete key metadata, and encrypts lifecycle state. The signed logical inventory authenticates the other protected rows, counters and denials. Audit payloads use recipient encryption. Profile persistence now uses immutable
fingerprints with [engineering qualification](profile-persistence.md); full profile text
stays in trusted configuration and encrypted key metadata. Opaque keyed routing is implemented and engineering-qualified
([record routing](record-routing.md)). Equality, sizes, counts and other fields
in [the visibility inventory](visible-state.md) remain visible,
so database-wide confidentiality is not provided.

Back up only with the service stopped cleanly, or use a reviewed SQLite-consistent snapshot procedure. Encrypt the entire backup with the organization's approved backup system; hierarchical private-key row encryption alone does not conceal audit and other metadata. Keep the unseal shares separately protected. A restore requires the correct unseal-key quorum and the complete historical profile definitions. Test recovery in an isolated deployment with no production callers before returning it to service.

Tests exercise an offline database copy and successful crypto use after restore. Quorum-authorized unseal-key rekeying and full storage-key rotation are implemented, with explicit replacement-quorum proof, atomic completion audit and durable receipts. Full backup-system encryption, custodian practice and disaster-recovery exercises remain deployment/release work. The feature-gated offline migration tool converts the old XChaCha20 format into a new default-ChaCha hierarchy using a fresh unseal key without modifying the source. See cnsa2.md. Before a restored database accepts new writes, reconcile the total storage-key encryption budget across its history or re-encrypt it under a fresh unique storage key; do not reset the persisted budget or branch databases under the same key. Key rotation through the API creates new private-key material; it does not rotate the storage keyring.

Deletion removes the active database row; SQLite secure_delete is enabled and decrypted service buffers are short-lived. It cannot promise erasure from SSD remapping, backups, replicas, external snapshots, audit records, HTTP buffers, or previously captured memory. Public-key fingerprint uniqueness covers current records, not all deleted history. Disabling/deletion state is trusted database state and can be rolled back by a privileged restore; apply administrative recovery controls and reconcile revocations after restore.

## Validation record

Validation uses the implementation's real cryptographic libraries, temporary local databases, and injected failing RNG implementations. The integration suite covers profile-default changes under `/v1`, immutable historical definitions, key pinning over restart, explicit rotation, cross-tenant access, independent caller permissions, signature context enforcement, disabling/deletion, malformed/oversized inputs, key-record authentication, failed audit persistence, exclusive access, encrypted-record backup recovery, and ML-KEM implicit rejection.

`tests/interop.rs` contains opt-in independent checks requiring OpenSSL >=3.5. Run with `PQC_OPENSSL=/path/to/openssl cargo test --test interop --locked -- --ignored`. These verify Rust ML-DSA signatures with a non-empty standard context in OpenSSL, and decapsulate OpenSSL-generated ML-KEM ciphertexts with the Rust implementation. The NIST vector suite additionally checks 25 ML-KEM-1024 and 25 ML-DSA-87 key-generation examples byte-for-byte; this does not establish full operation/negative-vector coverage or algorithm/module validation.

`scripts/container-smoke.py` creates and removes its own uniquely named Docker fixtures. It uses development credentials generated by `cargo run --example init`, requires existing busybox/curl helper images, and verifies real HTTP operations, restart persistence, and runtime protection metadata without printing credentials or shared secrets. These helpers are test infrastructure, absent from the production image.

## Remaining production release gates

1. Formal CNSA 2.0 qualification: validated modules covering ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, randomness, platform, operational mode, and approved key management; applicable NIAP/CSfC/system-authority approval. Current Rust libraries and OS RNG are not asserted to satisfy those requirements. See cnsa2.md. Independent crypto/API/deployment review, upstream security/licensing assessment, SBOM, continuous vulnerability policy, provenance, and suitable release signatures remain required.
2. Complete applicable standard known-answer vectors and broader interoperability/malformed-input corpus coverage; coverage-guided parser/integration fuzzing with retained evidence. No fuzz campaign has been run yet.
3. Host crash-collector, swap/hibernation, Linux LSM policy, dedicated secret-allocation/dump-exclusion assessment, fault/OOM/kill tests, and deeper library/serialization memory-copy review on supported production kernels and architectures.
4. TLS gateway/certificate provisioning, secure production unseal-share provisioning/escrow, externally protected audit forwarding/retention, dedicated duplicate-key alarm integration, backup encryption/recovery exercises, and operational rekey/rotation exercises and incident-response procedures.
5. Target-hardware latency/throughput and sustained overload/storage-exhaustion testing, operator limits, failure alerts, and key-state reconciliation after timeouts or interrupted operations. Single-process serialization is a deliberate baseline, not a measured performance claim.
6. Decide whether isolated workers, per-tenant processes/deployments, hardware protection, an issuance denylist per profile revision, idempotency, and stronger business-message policies are required for the intended threat model.

Do not market this implementation as CNSA 2.0 compliant, production-qualified, exploit-proof, host-compromise-resistant, FIPS validated, or HSM-equivalent while these gates remain open.

## Privacy-profile enforcement

The new digest-only APIs never require the original document. They validate a fixed-length digest, reconstruct a frozen purpose/profile/key-bound application statement, and use pure ML-DSA-87. Input-policy authorization occurs before JSON/body extraction and again at execution; a regression test uses a body that panics if polled to verify denial of raw-message routes for private keys. Caller-scoped profile allowlists prevent a restricted tenant choosing the general signing mode. Historical default policies remain immutable and are not silently tightened or relabeled.

Customer-held KEM profiles store only validated public keys and authenticated metadata, with empty private-material slots; server-side generation and decapsulation are rejected. Server encapsulation still knows its shared secret. Full separation requires customer-side encapsulation and customer-held private keys, with client-pinned public keys and reviewed SDK/transport controls. The service does not accept customer file plaintext, file ciphertext, AES keys, or arbitrary metadata on KEM operations. Digests/metadata can still be sensitive. An arbitrary sender can transmit bytes despite rejection, and proxies may buffer them, so profile enforcement alone is not an absolute information-flow guarantee.

The frozen digest statement and future client encryption/KDF/file envelopes require independent application/protocol review. OpenAPI transport-client generation alone does not implement local hashing/encryption; the repository SDKs provide the documented local-processing workflows and their live validation matrix. Release packaging and gateway qualification are separate from those source-level checks. Existing CNSA qualification gates remain open. See customer-data-boundaries.md for exact claims and limits.

## Named encryption configuration boundary

Typed named encryption profiles now declare ML-KEM-1024 with HKDF-SHA-384/SHA-512 and AES-256-GCM, plus fixed 256-bit key/96-bit nonce/128-bit tag requirements and custody. These are returned from the immutable stored key profile on creation, registration/retrieval, encapsulation, and decapsulation. They cannot be selected by overriding an operation body, attached to signing/legacy-KEM configurations, or silently applied to old records. Tests cover both client HKDF/AES pipelines and authenticated failure with the wrong KDF.

The server performs only KEM operations for customer data and cannot remotely attest local AES/KDF execution. Reviewed client context/AAD binding, fresh per-object derived keys, nonce management, full data/file envelope, size/chunking controls, and validated SDK/provider/transport remain production requirements. Server encapsulation still knows its shared secret, regardless of private-key custody. Metadata requirements and the test-only HKDF/AES pipeline are not a standardized or independently approved encryption protocol. See encryption-profiles.md.

## Sealed lifecycle and controlled cleanup

The service now starts sealed, retaining no managed storage keyring. A separate authenticated local operator socket accepts distinct shares under the configured Shamir policy; customer SDK credentials cannot use that control plane. Compose mounts no custodian shares or complete unseal key and uses disjoint API/operator directories plus individual token-file mounts. A first initialization needs an explicit flag; existing stores can only be unsealed with their verified hierarchy, never reinitialized in place.

Reseal blocks new work, drains crypto and key preflights under the common operation gate, zeroizes the resident heap allocation in place, and removes it. Older admitted unseal requests are fenced out across closure requests. Completion-audit failure cannot leave prepared keys open or prevent reseal wiping. A controlled unwinding worker fault seals and requires restart; a poisoned operation gate cannot prevent shutdown/administrative removal. Operator capacity is separate from customer admission. Graceful SIGTERM/SIGINT/listener failure follows the same key-removal path.

This does not guarantee fatal-crash erasure or cleanup of every compiler/library/register/HTTP copy. SIGKILL/abort/OOM/power failures may skip all destructors; a killed instance restarts sealed and safely handles refused stale Unix sockets. Manual unseal accepts only Shamir shares; the default quorum is 3-of-5. Quorum counts distinct shares, not independently authenticated people. Neither mode establishes FIPS validation, HSM isolation or host-compromise protection. The sharing implementation, artifact key-confirmation layer, custody, recovery and deployment require independent review. See sealing.md for the exact state/timeout/custody/cleanup guarantees and remaining operator, host, and approval requirements.

## Single-service execution confinement
On Linux arm64 and x86-64, the service installs a seccomp BPF filter before creating the Tokio runtime or accepting requests. Installation sets no-new-privileges and uses TSYNC for existing threads; future threads inherit the restriction. Failure prevents startup. Linux development mode retains this filter; non-Linux development mode cannot provide it.

The filter denies execve/execveat, denies fork/vfork where present, and permits clone only with shared address-space/signal-handler/thread-group flags and an explicit allowlist of ordinary pthread flags. Namespace, vfork, signal-exit and other clone flags are rejected. clone3 returns ENOSYS so libc can fall back to the inspectable clone syscall. Alternate architectures are rejected, including x32 syscall numbers on x86-64. This is an additional execution-denial filter, not a complete syscall allowlist; Docker's default seccomp remains required.

This restricts the service and its threads, not independently launched Docker exec processes. A Docker/host administrator can replace the image, start other processes, inspect memory, or change deployment controls. The filter does not prevent malicious code running within an already compromised service. Keep the scratch image, non-root user, read-only root, dropped capabilities, resource bounds and private Unix sockets. No shell or management executable is added.

Run Linux regression tests with `docker build --target test .`; the final default image remains scratch with only the service executable. Tests exercise direct execution denial, process-clone denial, clone3 fallback, new worker threads and synchronization to an existing thread. Full container smoke additionally verifies sealed/unsealed crypto and restart behavior.

## Separate operator and workload identity

Production requires configured JWT issuers/public keys and explicit algorithm policy, purpose-specific
audiences and exact immutable subject bindings. Human operators require signed
MFA and recent authentication claims, explicit roles and a unique custodian slot.
Distinct issuer/subject approvals are enforced for each quorum. Workloads retain
tenant/operation/profile restrictions and have no operator privileges. Local
identity and credential denials persist with audit records, pending approvals
are invalidated, and queued work rechecks authorization. Human login expiry and
offboarding do not seal the store. Public-key refresh is local/offline; role
policy requires explicit authenticated reload. All SDKs support renewed-credential
getters without rebuilding clients. See [identity.md](identity.md).

The service does not implement an interactive OIDC login flow, opaque-token
introspection, Kubernetes TokenReview or real-time upstream directory revocation.
External issuers/agents renew machine credentials; unexpired tokens are verified
locally, and expiry fails closed. ML-DSA-87 identity requires a compatible issuer;
RS256/ES256/ES384 require explicit classical opt-in. Neither mode establishes
module or system qualification, nor FAPI 2.0 compliance. Sender-constrained
access tokens require future mTLS or DPoP enforcement; unverified `cnf` tokens
are rejected. Multi-account human control,
IdP compromise, trusted policy/storage rollback and deployment compromise remain
outside a guarantee of independent human participation. External audit,
backup/restore reconciliation and production HA qualification remain separate work.
Optional [Raft mode](raft.md) now provides committed replication and leader fencing
for fixed voter groups; production qualification and the documented operational
and recovery limits remain.


### Signed logical state and machine custody

Every service instance requires a separately provisioned, scoped ML-DSA-87
machine identity. Its private key authenticates state and replication while
sealed but cannot decrypt customer records or reconstruct the manual-unseal
key. Public-only verification is available for offline recovery. Deployment
configuration and public trust are pinned outside the mutable database.

Known schema is checked before a signed head is queried. Protected reads use a
verified SQLite snapshot; local and replicated commits authenticate the exact
resulting logical inventory. Profiles, denials, usage/retirement accounting,
receipts, audit events, key records and sequence allocators are covered. The
cluster applied index is an explicit consensus exception; application version
and authorization-policy digest are protected. Snapshot production verifies
source state, and installation verifies the staged state before publication.

A retained scope anchor refuses implicit genesis after database loss/truncation.
It is not a monotonic checkpoint and does not prevent replacement or replay of
a complete previously valid installation. Trusted-host compromise and malicious
configured voting members remain outside this model. In-place machine trust
rollover is not a completed workflow. Full inventory scans have engineering
bounds and still need capacity qualification.

Integrity does not imply database-wide confidentiality. Audit payloads are
encrypted to the external recipient before persistence. Configured delivery uses
a bounded durable outbox, authenticated acknowledgements and explicit receiver
retention. A configured local recorder can preserve exact or aggregate evidence
when shared seal/shutdown auditing is unconfirmed; memory-only or buffered
fallbacks are not durable. See [lifecycle evidence](lifecycle-audit.md) for the
covered paths and limits, and [peer auditing](peer-audit.md) for standby requests.
Automatic resident-key clearing and peer observations passed
[engineering qualification](automatic-observations.md), with explicit crash and
buffering limits. Broader logical-state confidentiality and trust rollover remain
incomplete. See `logical-state-design.md`, `monitoring.md`
and the current validation evidence.


The optional founding-authority record is a signed public bootstrap exception.
It contains public machine keys/permissions, node IDs, approved transport
descriptors, an identity-policy fingerprint and an approval requirement. It
contains no signing secret, unseal/root key, JWT or customer document. Its
canonical body remains readable while sealed and is covered by the signed-state
inventory and independent configured pin. This is integrity and setup authority,
not encryption of every logical value or an independent rollback witness.
