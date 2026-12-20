# Sealed lifecycle and cryptographic API validation

## Execution confinement (2026-12-14)
- Mandatory in-service seccomp installation passed on Linux arm64 before runtime creation. Execution and process creation are denied; existing and new worker threads retain the filter. Installation failure is a startup error. Linux development mode also retains the filter.
- Linux all-feature suite: 55 tests passed (including 2 execution-confinement tests); 4 optional OpenSSL tests were skipped in this run. Host suite, formatting, host and Linux Clippy, and Compose configuration checks passed. Earlier explicit OpenSSL results below remain historical evidence.
- Direct syscall tests cover execve/execveat rejection, process clone rejection, clone3 ENOSYS fallback, existing-thread synchronization and new thread creation. The x86-64 fork/vfork and x32 rules are implemented but were not runtime-validated on x86-64 in this run.
- Full hardened-container smoke passed cryptographic/profile operations, unseal/reseal, graceful and SIGKILL restart-sealed checks. Runtime status confirms stacked seccomp filters. No smoke service remains running.
- Validated image: `pqc-service:confined`, also tagged `pqc-service:local` for Compose. Older feature tags below retain their previous images. Image ID: `sha256:c9423fe03dae6fa0905aacb7f1025307ef1b252093e5587be452ced9ce954fee`; arm64; reported image content 2,300,578 bytes; static stripped executable 4,214,624 bytes. Production Dockerfile still copies only the service executable into scratch.
- Docker/host administrators can launch independent processes and bypass deployment controls. This policy confines the service and its threads; it does not protect against the Docker owner or arbitrary code executing inside a compromised service. See [security.md](security.md#single-service-execution-confinement).

## Earlier sealed lifecycle and profile evidence


This is local implementation evidence for the privacy-profile APIs. **Formal CNSA 2.0 compliance, module validation, and a production SDK/encryption protocol remain unestablished.** See [customer-data-boundaries.md](customer-data-boundaries.md) for the customer assurance and limits, [openapi.json](openapi.json) for the transport contract, and [cnsa2.md](cnsa2.md) for qualification gates.

| Check | Observed result |
|---|---|
| Formatting/lint | `cargo fmt --check` and `cargo clippy --all-targets --all-features --locked -- -D warnings` passed |
| Full Rust suite | 53 tests passed, including 10 sealing tests and 2 native-process lifecycle tests; four optional OpenSSL interop tests also passed |
| Private input boundary | A request body that panics if polled confirms raw sign/verify routes are rejected for digest-only keys before body extraction |
| Digest signing | Customer-local SHA-384 hashing; purpose-bound pure ML-DSA statement; independent local verification; wrong digest, algorithm, extra fields, cross-tenant access, and route misuse rejected |
| Policy lifecycle | SHA-384/SHA-512 length policies and immutable revisions preserved through restart; disabled keys cannot sign but can verify; restricted tenant cannot select general message profiles |
| Local encryption | Test-only client HKDF/AES demonstration retains plaintext and bulk ciphertext locally, sending only the KEM ciphertext to service decapsulation; recovered secret decrypts locally |
| Customer-held keys | Valid public-only registration, empty private-material slot, customer-local decapsulation, server decapsulation denial, private-import/invalid-public-key rejection, and explicit public-key rotation passed |
| No document/digest audit | Privacy tests confirm document markers and submitted digest values are absent from persisted audit events |
| SDK byte contract | Independent SHA-384/SHA-512 golden vectors, including a UTF-8 context, match the frozen digest-statement encoding byte-for-byte |
| OpenSSL interop | Four opt-in tests passed with OpenSSL 3.6.2, including pure ML-DSA verification of both SHA-384 and SHA-512 named digest configurations without the original document, plus independently checked HKDF-SHA-384/SHA-512 encryption KDF outputs |
| NIST examples | 25 ML-KEM-1024 and 25 ML-DSA-87 key-generation examples still match byte-for-byte |
| Dependency audit | cargo-audit 0.23.0 reports no known vulnerabilities and no warnings, including development and optional migration dependencies |
| OpenAPI | JSON syntax, local schema references, and 13 customer operations and 3 separate operator operations checked |

The advisory database commit was `9af89d8dc6de67777f9d58b78106c8add835ea2b` (last updated `2026-12-11T09:57:40+01:00`). Public example vectors, interoperability, and a clean advisory scan do not establish CMVP/NIAP/CSfC qualification or absence of vulnerabilities.

## Sealed lifecycle evidence (2026-12-11)
- Startup opens encrypted storage without loading a wrapping key. Customer operations reject requests while sealed, before polling request bodies.
- A separate private operator Unix socket supports authenticated status, explicit unseal/initialization, and reseal. Customer/operator credentials and socket directories must be separate.
- Tests cover wrong keys, initialization safeguards, stale queued unseal fencing, audit failures, capacity isolation, drain-before-seal, and guarded panic fault-sealing.
- Native process and container checks confirm graceful restart and SIGKILL restart both start sealed. Existing keys and immutable profiles remain usable after explicit re-unseal; stale sockets recover safely.
- The wrapping-key file is not mounted into the service container. The host operator CLI supplies it only during explicit unseal.
- Reseal and graceful shutdown close admission, drain active operations, and zeroize the managed resident key in place before release. **SIGKILL, abort, fatal crashes, some OOM conditions, and kernel/power failures can skip cleanup; restart-sealed checks do not prove crash-time memory erasure.**
- See [sealing.md](sealing.md) for commands, custody, state semantics, and limits. No production deployment or formal certification is established.

## Hardened-container evidence

- Earlier sealed-image tags: `pqc-service:sealed`, `pqc-service:encryption-profiles`, `pqc-service:profiles`, `pqc-service:privacy`, `pqc-service:local`, `pqc-service:cnsa2`.
- Image ID: `sha256:7132d2d158c0814bb5e94db7cd2c7d3f6cb7e8bdfeebe192222fee1e3eaa8a39`.
- Linux architecture: `arm64`. The daemon reports 2,299,160 bytes of image content; the extracted static executable is 4,214,624 bytes.
- Final layer contains only `pqc-service`; ELF has no interpreter requirement. No shell, SDK, test fixtures, migration binary, or runtime legacy cipher dependency is included.
- Actual Unix-socket HTTP smoke passed for general signing, KEM roundtrip, digest signing/verification, rejection of a digest key's raw-sign route, extra-field rejection, customer-public-key registration, and denial of server decapsulation for customer-held keys.
- Python independently reconstructed the digest statement and matched the response bytes. Restart checks preserved the original CNSA profile revision and new digest/custody policies.
- Runtime checks confirmed non-root UID/GID 65532, read-only root, no networking/ports, zero effective capabilities, no-new-privileges, seccomp filtering, and nonzero locked memory.
- Smoke-created containers and volume were removed. No service is left running by these checks. Production LSM/crash-collector behavior, x86-64, sustained performance, and complete application/protocol assurance remain unverified.

Generated development configurations were updated only with new registry definitions/active mappings. Existing caller permissions, token files, wrapping keys, and paths were preserved. The example configuration and separate restricted-client fragment show the explicit new grants. No customer database or credentials were migrated or exported.

The previous algorithm-alignment record is preserved in [validation-cnsa2.md](validation-cnsa2.md); the initial implementation's record is in [validation-initial.md](validation-initial.md). Their image IDs are historical evidence, not validation of this source. Existing broader production release gates remain in [security.md](security.md).

## Named algorithm-combination evidence

- Both `document-signing-private` (SHA-384 + ML-DSA-87) and `document-signing-private-sha512` (SHA-512 + ML-DSA-87) coexist as independent revision-1 configurations.
- An arbitrary business name `finance-document-policy` also selects SHA-512 + ML-DSA-87 through fields, demonstrating that no algorithm is inferred from a profile name.
- Creation, retrieval, signing, and verification expose the complete stored `profile_configuration`. Local verification reconstructs the statement using that same definition.
- SHA-384 digests are rejected for SHA-512 configurations and vice versa; there is no fallback. Duplicate name/revision definitions are rejected.
- Advancing an active name's revision to SHA-512 leaves an existing SHA-384 key signing with SHA-384 after restart, including its returned configuration; supplying the new default digest to that old key is rejected.
- The final container smoke exercises the independent SHA-512 name through creation, signing, verification, wrong-digest rejection, and restart persistence alongside the existing privacy/KEM controls.
- No dependency versions changed in this named-configuration update; the dependency audit above remains the recorded lockfile scan. OpenAPI schema references and new pinned-configuration fields were checked; the HTTP routes and API version remain unchanged.
- Generated development registries were refreshed while existing credentials, caller grants, and paths were preserved. Example client allowlists explicitly include the new name; installed customer grants are not expanded automatically.

## Named encryption suite evidence

- `encryption-aes-sha384` pins ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM. `encryption-aes-sha512` pins HKDF-SHA-512 with the same KEM/cipher. `customer-encryption-aes-sha512` uses customer-held private-key custody.
- Key creation, public-key registration/retrieval, encapsulation, and decapsulation return the immutable configuration and resolved client-side parameters. Named configurations can use opaque business names.
- Client-side test pipelines follow each selected KDF, derive 32-byte keys, encrypt/decrypt locally with AES-256-GCM and full tags, and send only KEM material through the API. A wrong KDF fails authenticated decryption. The test-only binding/AAD is not a production protocol.
- Python-standard-library HMAC Extract/Expand vectors and OpenSSL agree with the Rust HKDF outputs for both choices.
- Tests reject unsupported ciphers/KDFs, extra key-size fields, incompatible signing/legacy-KEM compositions, per-request overrides, and customer-custody server decapsulation.
- An active revision change to HKDF-SHA-512 leaves previously created keys using HKDF-SHA-384 through restart. Historical KEM-only profiles retain null parameters; no algorithm defaults are inserted or old definitions rewritten.
- The hardened-container smoke exercises both named encryption choices and a public-only customer-custody suite, verifies returned settings on KEM operations, denies overrides/forbidden decapsulation, and confirms configuration persistence after restart.
- No runtime or dependency versions changed for encryption-profile support. OpenAPI references, 13 operation contracts, formatting/lint, and the minimal image checks passed. All smoke fixtures were removed; no service remains running from validation.
- This evidence establishes configuration selection and local test interoperability, not remote attestation of client behavior, a reviewed encrypted-file protocol, packaged SDK delivery, or formal CNSA/module qualification. See encryption-profiles.md.
