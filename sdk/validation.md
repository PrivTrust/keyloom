# SDK 0.1.0 validation — 2026-12-14

Scope: Python, TypeScript/Node.js, Go, Rust and Java clients on `feature/clientv1`. This records local source validation, not a registry publication, production deployment, independent protocol review or CNSA/module certification.

## Verified locally

- All five implementations match the existing Rust service's frozen SHA-384/SHA-512 digest-statement vectors, including UTF-8 context byte lengths.
- All five match independently computed RFC 5869 HKDF-SHA-384/SHA-512 vectors and independently generated provisional local AES-GCM packet/header vectors.
- Tests reject altered ciphertext, salt, nonce, AAD, KEM ciphertext, format, key/profile revision and unsupported KDFs; strict base64 and raw-message opt-in guards are exercised. Local encryption round trips use fresh randomness.
- Python, TypeScript, Go and Java transport tests reject default HTTP-over-TCP, do not follow redirects and sanitize error responses; Rust exercises default transport/message/policy guards and real Unix-socket service requests. HTTPS certificate acceptance/rotation, proxies and a real remote gateway were not end-to-end tested.
- A disposable actual Rust service starts sealed, is explicitly initialized/unsealed using fixture-only operator material, and serves SDK requests through an inspecting Unix-socket proxy. No real credentials/customer data are used.
- Every SDK exercised all 13 customer API operations: discovery; key create/get/rotate/disable/delete; public registration; digest sign/verify; explicit opt-in message sign/verify; encapsulate/decapsulate. Customer-held server decapsulation was rejected with 403 in each SDK.
- Each SDK produced signatures and encryption packets for both digest/KDF choices. Every SDK then verified/decrypted all five producers: **50 signature checks + 50 decryption checks**. These signature checks call the real service; they do not establish bundled offline ML-DSA verification.
- The proxy inspected **185 customer requests**, checked allowed request field names and rejected the original document marker/base64 document if submitted. High-level document operations transmitted digests or KEM material only. Separate raw-message tests intentionally sent a public purpose-bound test message after explicit opt-in.
- All five SDKs surfaced the actual service's authenticated `503 sealed` response after manual reseal. The fixture service, Unix proxy, keys and temporary outputs were cleaned up.
- Rust SDK formatting and all-target Clippy passed. Go formatting, tests and vet passed. Python syntax/undefined-name checks passed; TypeScript compiled with strict checking. Java compiled/tests ran targeting JDK 17 on JDK 21. Package/runtime metadata includes ELv2; production service code and dependencies were unchanged.
- Rust SDK dependency audit reported zero known vulnerabilities and no warnings using advisory commit `65a1036c9f9dd0462391d097dc7c0933d33e7e65` (database updated `2026-12-14T16:56:49+01:00`). npm reported no known dependency vulnerabilities during installation. This is point-in-time advisory evidence, not proof of absence of defects.

Linux ARM64 validation used the SDK development image with the current SDK source snapshot copied in and rebuilt before tests, retaining cached toolchain dependencies. The development image is deliberately separate from the hardened production image. The inspection proxy closes responses and supports concurrent SDK connections; its test-only behavior is not a production gateway implementation. Hosted GitHub Actions checks were configured but had not run at the time of this local validation.

Evidence logs from this run:

- `/tmp/keyloom-sdk-current-live2.log`: all five producer/consumer and sealed-state phases plus matrix summary.
- `/tmp/keyloom-all-sdk-build-final.log`: Linux development build and language tests.
- `/tmp/keyloom-rust-clippy-final.log`, `/tmp/keyloom-rust-audit.json`: Rust lint/advisories.
- `/tmp/keyloom-go-tests.log`: Go tests/vet.

## Remaining release gates

The application-specific `keyloom-local-aes-v1` format remains **provisional pending independent cryptographic/protocol review**. No standardized encryption-protocol, replay protection, offline ML-DSA verifier, bundled local ML-KEM provider, production browser-gateway qualification, streaming file API, HSM assurance or complete memory-erasure guarantee is claimed. Minimum runtime versions and non-ARM64 operating environments still need a release matrix beyond the local runtimes tested here. External package registries and Go module tags have not been published. See [README.md](README.md) and [protocol.md](protocol.md) for the exact supported interfaces and custody boundaries.

## WebAssembly extension (2026-12-14)

The Rust SDK now builds a release `wasm32-unknown-unknown` module with wasm-bindgen 0.2.130. Native HTTP/Unix transport is isolated into a native-only module; the existing public native SDK API and shared local cryptography are retained. Native Rust tests and Clippy pass. WASM-target Clippy also passes.

Four Node tests execute the generated web-target module and cover digest/HKDF/AES golden vectors, local fresh-random encryption, tampered packets and sanitized errors. A separate Fetch adapter test fixture checks digest/KEM-only document requests, raw-message opt-in, sealed errors, redirects, deadlines and response-size limits. Real headless Chromium executes the module for both digest/KDF/encryption choices and hashes a selected local file with no upload observed by the local fixture server. These tests do not establish browser-to-production TLS/CORS gateway interoperability; that deployment integration remains open. The prior five-language actual-service matrix above was not repeated for the browser adapter.

Evidence: `/tmp/keyloom-wasm-build-final.log` (release build; the subsequent Clippy command initially lacked its tool component), `/tmp/keyloom-wasm-clippy.log` (successful WASM lint after installing the component), `/tmp/keyloom-wasm-native-tests.log`, `/tmp/keyloom-wasm-native-clippy.log`, `/tmp/keyloom-wasm-node-tests.log`, `/tmp/keyloom-wasm-browser-tests.log`. Chromium required running the isolated local test outside the desktop sandbox because sandboxed browser launch was denied. The separate WASM GitHub Actions job was configured but had not run at the time of this local validation. Generated WASM/JS artifacts are ignored, not committed or published. The service remains native, and the existing provisional encryption-format review gate remains unchanged.

## PR #1 review fixes (2026-12-15)

The review fixes preserve the existing packet bytes, algorithm choices and profile revisions. Because SDK 0.1.0 is not published, local/high-level decryption signatures now require an explicit trusted expected-AAD argument before decapsulation; callers must update their source. Empty context must also be acknowledged explicitly. Cross-record substitution is rejected, while replay/version authorization remains an application responsibility.

- All five SDKs passed 16 MiB local round trips, wrong-record AAD rejection and additive descriptor-metadata checks. Known sizes, KDF/cipher choices and safety flags still fail closed. Canonical base64 validation remains intact without the V8 regex stack failure.
- The five-language real-service matrix was rerun: 50 cross-language signature checks, 50 decryption checks, all 13 customer operations, 185 inspected customer requests and all five sealed-state checks passed. Expected AAD never appears in decapsulation requests.
- A shared service error-code fixture is checked against OpenAPI, the service catalog and every SDK. HTTP 408 retains `request_timeout`. Native transport failures use sanitized diagnostic categories; Go context cancellation/deadline identity is preserved, Java Unix interruption is restored, and Rust response I/O failures remain transport errors. These categories do not establish that retrying a mutation is safe.
- Python slow-header/body tests enforce an overall deadline, and a delayed-connect test confirms no application request is sent after expiry. One in-flight worker per client bounds background DNS/connect work. Python/Node/Go connection reuse is enabled and checked; explicit connection cleanup is documented. Go authentication and entropy errors have stable exported identities.
- Python now requires cryptography 51.0.1 or newer without the obsolete major-version cap. The audited environment was upgraded to patched pip as well; Python audit reported no known vulnerabilities. Rust audit reported zero known vulnerabilities/no warnings with advisory commit `e38d1f9528843c0beafa140dfd9f646e74728dec`.
- WASM accepts only checked Uint8Array inputs, including direct exports. ArrayBuffer/string/other typed-array inputs are rejected before document operations can send a request. Direct exports throw JavaScript Error objects; the browser facade normalizes them to ProtocolError. The library dependency permits compatible wasm-bindgen versions; the project lockfile and matching CLI still reproduce its own build.
- Six generated-WASM Node tests passed, including the 16 MiB boundary and typed error assertions. Actual Chromium tests passed both algorithm choices and local file hashing with no upload observed by the fixture server. Native service all-feature tests, native/WASM SDK lint and language regressions passed locally.
- Hosted CI uses Ubuntu 24.04, supported by the pinned Playwright release, and runs independent Rust service tests with two harness threads to reduce runner resource contention without increasing production request deadlines. Hosted results are verified separately on the pushed PR head.

Evidence: `/tmp/keyloom-review-live.log`, `/tmp/keyloom-review-sdk-build2.log`, `/tmp/keyloom-review-root-tests-final.log`, `/tmp/keyloom-review-rust-final.log`, `/tmp/keyloom-review-clippy.log`, `/tmp/keyloom-review-python-final.log`, `/tmp/keyloom-review-ts-final.log`, `/tmp/keyloom-review-wasm-tests.log`, `/tmp/keyloom-review-browser.log`, `/tmp/keyloom-review-python-full-audit.json`, `/tmp/keyloom-review-rust-audit.json`. The provisional encryption-protocol review, production TLS/CORS gateway and broader minimum-runtime qualification gates remain open.

## Follow-up transport and contract review (2026-12-15)

The remaining review findings were reproduced against `9907af4` and addressed without changing packet bytes, profile revisions or the API major version:

- Node's overall deadline now reports `timeout` before destroying the request. Regression tests cover a server that never sends headers and one that stalls during the response body; a timed-out mutation is sent once and is not retried.
- Python discards closed or unexpectedly readable idle sockets before reuse, including checking buffered TLS data. Its shared client now permits eight concurrent exchanges, keeps a bounded idle connection list and cancels every active exchange on close. Tests cover peer closure, twelve concurrent callers with an eight-request limit, and cancellation of four active requests. The previous single-worker statement above describes the earlier implementation and is superseded by this bounded concurrency model.
- The OpenAPI error code remains a string; current values are documented in `x-known-values` rather than a closed enum. The Rust contract test checks that the enum is absent and that the extension still matches the service and SDK fixture.

The new stale-connection and concurrency tests fail on the previous Python transport, and the new Node deadline test fails on the previous TypeScript transport. With the fixes, host and Linux Python/TypeScript suites pass; live-only tests skipped in the standalone suites are covered by the separate integration matrix. The Rust API contract test, Rust formatting and README link checks pass. The updated SDK test image builds successfully, including Rust, Go and Java tests.

The five-language real-service matrix also passes in the updated image with container networking disabled: 50 cross-language signature checks, 50 decryption checks, 185 inspected customer requests, all five sealed-state checks and no document plaintext upload in the tested private workflows. This does not change the provisional-protocol or production gateway review gates.

Evidence: `/tmp/keyloom-baseline-python-regression.log`, `/tmp/keyloom-baseline-node-regression.log`, `/tmp/keyloom-current-python-all.log`, `/tmp/keyloom-current-node-review.log`, `/tmp/keyloom-current-api-contract.log`, `/tmp/keyloom-current-image-build.log` and `/tmp/keyloom-current-live-checks.log`.

## Concurrency and cancellation follow-up (2026-12-15)

Two shutdown defects were reproduced against `5358061`: Node dispatched four agent-queued mutations after closing a client with twelve requests, and Python left nine callers waiting through stalled connection deadlines, misclassifying the capacity waiter as a timeout. The fixes preserve customer API signatures, profile definitions and packet formats.

- Node tracks pending requests explicitly, settles both active and queued requests as canceled on close, and destroys their request objects before destroying the agent. The regression checks twelve mutations, eight dispatched requests, cancellation of all twelve and rejection of subsequent calls.
- Python uses close-aware condition waits for its eight worker slots and publishes cancellation directly to waiting callers. Late DNS/connect workers cannot block on a full result queue, cannot send after cancellation and retain capacity until they exit. The regression holds eight connects, queues another caller, closes the client and checks prompt cancellation, final capacity cleanup and no late requests.
- The service now uses shared lifecycle admission and a fixed collection of tenant/key lock stripes. Normal key use can overlap; disable, delete, rotation and public-key replacement registration coordinate exclusively with use of the affected key. SQLite and durable audit writes remain serialized. Operator lifecycle transitions use exclusive admission.
- Replacement registration keeps separate lock and audit identities: it locks the replaced key while the completion audit identifies the newly registered key. The audit regression fails on the initial concurrency implementation and passes after separating those identifiers.
- Data-worker panic handling marks the service faulted, releases its shared admission and drains peers before clearing wrapping-key memory. It preserves shutdown state and avoids trying to acquire an exclusive lifecycle lock while retaining its own reader.
- Service regressions cover parallel same-key crypto, disable waiting for private work, reseal waiting for every parallel reader, a worker panic while another private operation is active, and simultaneous worker panics. All fourteen sealing/lifecycle tests pass on the host and Linux.
- Host Python and TypeScript suites pass. A clean pinned-toolchain Linux rebuild passes formatting, all-target/all-feature Clippy and the all-feature service suite. SDK image construction also passes Rust, Go and Java tests. Standalone SDK suites skip their live-only fixture; the separate five-language live-service matrix covers those operations.
- The five-language matrix passes with container networking disabled: 50 signature checks, 50 decryption checks, 185 inspected customer requests, all five sealed-state checks and no plaintext document upload in the tested private workflows.

The new [async integration guide](async.md) documents blocking-client lifetimes, bounded executors, Node/browser CPU offload, ownership and cancellation limits. It does not introduce native async APIs for the blocking SDKs or automatic worker offload for Node/WASM. Those execution models and the existing protocol/production qualification gates remain explicit.

Evidence: `/tmp/keyloom-concurrency-python.log`, `/tmp/keyloom-concurrency-node.log`, `/tmp/keyloom-concurrency-service.log`, `/tmp/keyloom-concurrency-sealing.log`, `/tmp/keyloom-concurrency-linux-build.log`, `/tmp/keyloom-concurrency-linux-live.log` `/tmp/keyloom-concurrency-linux-final.log`, `/tmp/keyloom-concurrency-audit-baseline.log`, `/tmp/keyloom-concurrency-service-final.log` and `/tmp/keyloom-concurrency-linux-audit-final.log`.

## ChaCha20-Poly1305 profile (2026-12-15)

The separate `encryption-chacha20-poly1305-sha384` example profile pins ML-KEM-1024,
HKDF-SHA-384 and customer-side RFC 8439 ChaCha20-Poly1305. Both HKDF choices are
supported for additional configurations. The existing API operation shapes, AES
profiles, storage wrapping cipher and `local-aes-v1.json` golden bytes are
preserved. The new packet domain and format are specified in `protocol.md`.

- Native service default/all-feature tests and service/SDK native Clippy passed.
  The service integration test covers discovery, metadata, key persistence,
  revision pinning across restart/default changes, local ChaCha encryption and
  authentication failure for tampering or wrong AAD.
- Python, TypeScript, Go, Rust and Java share independent ChaCha packet/header
  vectors for HKDF-SHA-384 and HKDF-SHA-512, alongside the unchanged AES vectors.
  Their tests cover fresh randomness, empty plaintext, altered packet fields,
  unsupported choices and swapping the known AES/ChaCha packet format names.
- The actual-service five-language matrix passed **50 signature checks and 75
  cross-language decryption checks**, with **215 inspected customer requests**,
  no document plaintext upload, and sealed-state handling in every SDK.
- The generated WASM module passed six Node tests. Real Chromium passed four
  encryption vectors (two ciphers times two KDFs), digest/KDF vectors and local
  file hashing with no document upload observed.
- Go now requires 1.26 and uses pinned `golang.org/x/crypto` v0.61.0 for
  ChaCha20-Poly1305. The SDK test container permits automatic Go toolchain
  selection; hosted CI already selects Go 1.26.

These are local validation results, including a Linux ARM64 container and local
Chromium. They do not establish hosted CI results, registry publication,
production deployment, independent protocol qualification or CNSA approval of
ChaCha20-Poly1305.

## Pre-release profile parity and explicit naming (2026-12-15)

Encryption configuration now has six explicitly named profiles: AES and
ChaCha20-Poly1305 each have service-held SHA-384/SHA-512 choices and a
customer-held SHA-512 choice. The earlier ambiguous names are removed without
aliases. This intentionally breaks pre-release profile selection; it does not
change the two SDK packet formats or their golden bytes.

- Service tests verify all six discovery entries, descriptions, active revisions,
  suite parameters and example caller grants. Superseded names are absent and
  rejected. Both customer profiles reject service key creation/decapsulation,
  while public registration and encapsulation work.
- Both ChaCha KDF profiles pass actual-service local encryption and restart/default
  revision-pinning tests. Existing AES, sealing and immutable-profile checks pass
  with the explicit AES names.
- The five-language live matrix passes four encryption choices: **100
  cross-language decryption checks**, 50 signature checks and **245 inspected
  customer requests**, with no document plaintext upload. Each SDK exercises the
  customer-held ChaCha profile and rejects server decapsulation; all five handle
  resealing. Go tests/vet, native Rust SDK lint and TypeScript tests pass.

See `docs/encryption-profiles.md` for the six names and the explicit treatment of
pre-release stores. This validation does not perform a data migration or deploy
an existing installation.

The production `scratch` image also passed the hardened-container smoke test with
all four managed suites and both customer suites, including restart persistence,
manual resealing, read-only root, capability restrictions and locked-memory checks.
The test used disposable Docker fixtures and removed them on completion.

## Discovery descriptions and usage guidance (2026-12-19)

The named-encryption table now includes descriptions and suggested application
uses, with separate financial-policy, everyday-encryption and retention guidance.
The existing authenticated `GET /v1/profiles` catalog exposes matching advisory
metadata through `usage_guidance`: a summary, recommended uses, considerations
and operational requirements for each exact profile ID/revision.

Guidance is operator-authored registry metadata, not a stored key definition or
authorization rule. All six configured encryption profiles have guidance;
unconfigured revisions return null. Configuration rejects duplicate/unbound
entries, blank or oversized strings and empty/oversized lists.

Default/all-feature service tests and native Clippy passed. Tests cover all six
discovery entries, caller filtering, malformed configuration, no cross-revision
fallback, and advice changes across a restart without changing stored key
metadata or operations. The five-language live matrix passed again with the
current service: Python also reads and checks guidance through its existing
profile-discovery method; all languages interoperate and handle resealing.
The table/guidance does not claim regulatory approval or a retention guarantee.

## Original-plaintext visibility labels (2026-12-20)

Profile/workflow and customer endpoint tables now include an explicit Yes/No
column for original document/message plaintext received in supported requests.
Original-message signing and verification are Yes; digest-only and local document
encryption workflows are No. The endpoint table also lists actual received fields.

Discovery exposes the same definition in `catalog[].document_plaintext_received`,
a boolean derived from the profile's declared message sign/verify permissions.
Tests verify original-message, digest-only and KEM classifications and all six
named encryption profiles. The field is informational metadata outside immutable
key definitions; it does not alter request handling or authorization. Default
policy/availability and caller restrictions still apply independently.

The documentation explicitly distinguishes plaintext submission from metadata,
digest and KEM-secret visibility, and from possible recovery when the service
has the required secret and encrypted packet. All-feature service tests passed.

## WASM in the live service matrix — 20 December 2026

The live matrix now includes Python, TypeScript, Go, native Rust, WASM and Java.
WASM executes the freshly built Rust release module and the public Fetch
adapter under Node, through an ephemeral loopback HTTP bridge to the same
request-inspecting proxy and real service used by the Unix-socket clients.
The fixture gives each participant a distinct public registration key.
All six output artifacts must contain both signature choices and all four
AES/ChaCha encryption choices before cross-runtime verification starts.

The six-runtime run passed with container networking disabled: **72 signature
checks, 144 decryption checks, 330 inspected customer requests**, and sealed-state
handling for every participant. No document plaintext upload was observed.
WASM also passed all six standalone module/Fetch tests, including golden
vectors, fresh random encryption, packet rejection and transport errors.
The SDK test image builds the pinned WASM tools/module; the shared CI SDK job
builds WASM before the mandatory live matrix. Generated binaries remain ignored.

Evidence: `/tmp/keyloom-wasm-live-final.log`, `/tmp/keyloom-wasm-unit.log`,
`/tmp/keyloom-wasm-live-build.log`. This run exercises Fetch under Node, not a
production browser TLS/CORS gateway; that deployment qualification and the
existing independent protocol review gates remain open.

## Both hierarchical storage ciphers — 20 December 2026

The six-runtime live matrix passed against version-3 hierarchical service storage
in two independent disposable runs: default ChaCha20-Poly1305 and explicitly
configured AES-256-GCM. **Each run passed 72 signature checks, 144 decryption
checks, 330 inspected requests and all six sealed-state checks**, with no
plaintext document upload observed. Customer AES and ChaCha profiles remain
independent of this service-storage choice. CI now executes both runs; local
operators can select AES with `KEYLOOM_STORAGE_CIPHER=aes-256-gcm`.
Evidence: `/tmp/keyloom-hierarchy-sdk-live.log`. WASM executes its generated
module and Fetch adapter under Node; production browser TLS/CORS qualification
remains separate.

## Live operator key-lifecycle boundary — 20 December 2026

The six-runtime matrix now rotates service storage and performs verified rekeying
between SDK production and cross-runtime verification. It checks old-quorum
rejection and replacement-quorum unsealing before consuming all existing
signatures and encryption packets. This exercises unchanged customer identities
and private-key contents across both key-maintenance workflows. The same runner
is used by CI for default ChaCha and explicit AES storage. See service validation
for final evidence and the remaining production review gates.

Final evidence: `/tmp/keyloom-lifecycle-sdk-final.log` passed both storage choices.
Each run completed 72 cross-runtime signature checks, 144 decryption checks and
all six sealed-state checks after rotation and verified rekeying; 330 customer
requests were inspected with no document plaintext upload observed.

## Renewable JWT credential matrix — 20 December 2026

All six runtimes passed with per-request credential getters, a purpose-bound
workload JWT and distinct MFA-backed operator identities. Between production
and verification, the fixture rotates storage, rekeys with replacement proof,
rejects old shares, replaces the workload token file and locally revokes the
original token. Every SDK then verifies existing signatures and decrypts packets
using the replacement credential. Both storage choices passed: 72 signature
checks, 144 decryption checks, 330 inspected requests and all sealed-state checks
per run, with no observed document plaintext upload. Getter rotation and invalid
value cases also pass for each runtime. Evidence:
`/tmp/keyloom-identity-sdk-live.log`, `/tmp/keyloom-identity-sdk-lint.log`.

Issuers/credential agents perform renewal; SDK getters read bounded local state
and fail closed without credential fallback. These runs use a public test issuer
and Node/WASM, not a real vendor login or production browser gateway.

## Integrated Raft live matrix

Set `KEYLOOM_RAFT=1` for `sdk/tests/run_live.py` to run three actual service
processes with pinned mutual TLS and per-node durable storage. Build the
`identity-test-issuer` example and set `KEYLOOM_JWT_ALGORITHM=ML-DSA-87` for PQC
credentials. The fixture unseals standbys, kills the leader after packet
production, rotates/rekeys on the elected replacement, restarts/catches up the
failed process, unseals current keyrings, then forces another leader failure.
All six SDKs verify cross-language artifacts with refreshed credentials against
the new leader, while the previous credential remains revoked. The final seal
check is local to the addressed pod. Run separately with default ChaCha storage
and `KEYLOOM_STORAGE_CIPHER=aes-256-gcm`. These tests use disposable public TLS
issuer fixtures; they do not qualify production PKI, gateways or Kubernetes HA.

For the additional hardened-process smoke, `KEYLOOM_REQUIRE_HARDENING=1` starts
the three fixture services without the development bypass. It requires Linux
memory-lock capability and an unlimited memory-lock allowance. This is separate
from the default disposable SDK fixture and from qualification of production
UIDs, volumes, PKI and orchestration.
## Protected key-record storage — 20 December 2026

The six-SDK live matrix passed against protected record format 1 and its
authenticated key inventory on three Raft service processes, separately for
default ChaCha20-Poly1305 and explicit AES-256-GCM storage. Each run passed 72
cross-runtime signature checks, 144 decryption checks, 330 inspected requests,
two forced leader failovers, rotation/rekey and credential revocation/refresh.
All six runtimes passed sealed-state checks; no document plaintext upload was
observed. Evidence: `/tmp/keyloom-capability-sdk-live.log`. Earlier development
databases require reset for this format. WASM ran under Node; browser TLS/CORS
qualification remains separate. See [QA handoff](../docs/qa-handoff.md).
## Recovery control plane and shared cluster fixtures — 20 December 2026

Both six-runtime live matrices passed with the current recovery-enabled-capable
service, ML-DSA-87 JWTs and three Raft processes. Each cipher run passed 72
cross-runtime signature checks, 144 decryptions, 330 inspected requests, two
forced leader failovers, key maintenance, credential refresh and sealed-state
handling. Recovery remains an explicit deployment opt-in, not a workload-SDK
privilege. No document plaintext upload was observed.

The shared fixture now polls dedicated majority-confirmed readiness and checks
standby unseal progress before retrying uncertain responses. The SDK image
explicitly builds the test issuer example for fresh post-quantum JWT runs.
Both hardened Linux three-process authorization-recovery drills also passed,
including full operator lockout, persistent denials, durable receipts and
same-process leadership-term replay rejection. Evidence:
`/tmp/keyloom-recovery-sdk-hardened-final.log`. See
[QA instructions](../docs/qa-handoff.md) and the
[recovery runbook](../docs/authorization-recovery.md). Browser qualification
remains separate from WASM execution under Node.
## Version-5 hierarchy and purpose keys — 20 December 2026

Both six-runtime live matrices passed against hierarchy 5/keyring 2, where record
encryption, inventory authentication and public-key indexing use independent
random keys. Each cipher run passed 72 cross-runtime signatures, 144 decryptions,
330 inspected requests, two forced leader failovers, storage rotation/rekey,
credential refresh and all six sealed-state checks. No document plaintext upload
was observed. Both hardened recovery drills also passed. Evidence:
`/tmp/keyloom-purpose-keys-sdk.log`. Customer API/profile and packet formats stay
unchanged; earlier development databases require reset. WASM ran under Node;
browser qualification remains separate.

## Bounded source audit delivery and retention — 2026-12-21

Both storage modes passed the hardened optimized three-process Raft matrix with
an independent local TLS receiver and unchanged source queue limits. Each mode
passed all six runtimes (including Node WASM), 72 cross-runtime signatures,
144 decryptions, 330 inspected customer requests, two forced leader losses,
rotation/rekey, credential refresh and sealed-state checks. No document plaintext
upload was observed within the inspected request scope.

Before teardown the ChaCha source acknowledged all 1571 committed workload audit
events and pruned 1516, retaining 55 events/521070 bytes. AES acknowledged 1572,
pruned 1517 and retained 55 events/520944 bytes. One AES seal response exercised
the documented nondurable audit fallback after key removal; this is not counted
as a durable external audit event. Shutdown events appended after the workload
drain are outside that observation.

The old fixture without a receiver exhausted its 8 MiB pending budget during Go
verification; that run is not a passed matrix. A subsequent receiver-backed run
passed customer phases but missed a 180-second final-drain wait and also is not
counted as fully passed. The fixture now provisions a receiver by default for
standalone/Raft and permits up to 900 seconds for progressing final drain, with
30-second numeric progress and failure after a minute without receipt progress.
Neither per-request deadlines nor source limits were increased. This functional
wait does not establish throughput or recovery-time service objectives.

The combined final build/live command exited zero. A separate hardened standalone
check forwarded and pruned ten operator-reset audit events with customer keys
remaining sealed. The receiver process uses separate generated machine custody
and loads only the public recipient descriptor. Fixture credentials are disposable;
no customer data or real credentials were used. Source queues, new private metrics
and their configuration are documented in the [source queue guide](../docs/audit-outbox.md). Browser,
gateway, capacity and independent security qualification remain separate.

Evidence: `/tmp/keyloom-outbox-sdk-final.log`,
`/tmp/keyloom-outbox-standalone-final.log` and the detailed root validation record.

## Node-local audit queue regression

Both hardened three-node storage-mode matrices passed with independently
provisioned local HTTP-denial state on every node. Each mode passed all six
runtimes including Node WASM, 72 cross-runtime signatures, 144 decryptions,
credential revocation/refresh, sealed handling and two forced leader failovers.
No document plaintext upload was observed within the 330 inspected requests per
mode. In each mode all 1571 shared audit events were acknowledged, pruning
through 1516 with 55 retained events. Final live-node local queues also drained:
ChaCha nodes 1/2 acknowledged 1/16 envelopes; AES nodes 1/3 acknowledged 7/7.
Neither mode observed a nondurable seal fallback. Abruptly stopped nodes remain
subject to the collector's documented pre-flush loss window.

The standalone local-audit smoke also passed both ciphers without unsealing
customer keys, including independent receipt, inspected-file marker absence and
graceful shutdown. See [local audit procedures](../docs/local-denial-audit.md) and
[validation scope](../docs/validation.md).

## Receiver retention regression

Both hardened three-node storage modes passed the six-runtime matrix with
explicit receiver retention (64 records / 1 MiB, protected newest stream tails).
Each mode passed 72 cross-runtime signatures, 144 decryptions, two forced leader
failovers, key lifecycle, credential refresh/revocation and sealed handling. No
document plaintext upload was observed in 330 inspected requests per mode.
Both receiver archives reached lifetime allocation 1607, retained 64, and
authorized pruning of 1543 records. ChaCha retained 606757 bytes, AES 606113.
Source and surviving local queues drained in each mode. One nondurable seal
fallback was observed in ChaCha and none in AES; this remains outside HTTP-denial
aggregation and is not durable external audit evidence.

The hardened standalone smoke passed both ciphers with a four-record receiver,
actual pruning, forced receiver stop/restart at the pinned address and identity,
queued work during outage, verified stopped checkpoint export and bounded
maintenance. See [receiver procedures](../docs/audit-receiver-retention.md) and
[full validation scope](../docs/validation.md).
