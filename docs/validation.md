# Sealed lifecycle and cryptographic API validation

## Encrypted backup and offline recovery checkpoint

The [backup and recovery runbook](backup-recovery.md) covers human-quorum
administrative export and offline fresh-directory restore. Current native tests
passed in **59.55 seconds**: standalone recovery with both storage ciphers, and
three-member fixed-roster recovery in both rooted and unrooted modes with both
ciphers. Every recovered member starts sealed and retains the exact customer
private-key record and authenticated disabled status after manual unsealing.

The focused checks also cover missing quorum, duplicate approvals, an operator
without the backup role, wrong share sets, altered/truncated artifacts, refusing
existing destinations, explicit fencing acknowledgment and consumed export grants.
Reproduce with `cargo test --lib backup_ -- --nocapture`.

The source checks the wrapping hierarchy and identity policy inside the same
pinned capture view. Restore authenticates the snapshot and logical state before
creating destination files, then creates fresh component owners and locally
signed voting metadata. It preserves membership rather than inventing a new
roster or copying another node's local voting identity.

Application and operator CLI lint passed with all features and warnings denied.
The existing both-cipher centralized-custody regression passed in 99.93 seconds.
Formatting and JSON/operation-ID checks passed.

Evidence is recorded under `target/validation/backup-recovery/`. Earlier failed
runs are preserved: temporary verification paths needed canonicalization on the
native host, logical-state verification required a pinned read transaction, and
the recovered group needed leader-first manual unsealing to avoid normal
leadership transfer during the fixture. No application mutation is retried.

This is focused native evidence. Current-source Linux/container and six-SDK
backup qualification, independent external audit component recovery, measured
large-state performance and operational QA remain separate. No rare VM-crash
or elaborate network-failure campaign was added.

## Centralized cluster custody checkpoint

The opt-in [centralized custody runbook](centralized-unseal.md) describes the new
operator APIs, CLI commands, role requirements and rolling restart procedure.
This changes the signed application inventory; use fresh development state.
Earlier container and SDK images do not qualify this checkpoint.

Current native three-voter checks passed with both configured storage ciphers:

| Check | Result | Runtime |
|---|---|---|
| Central ceremony, scope and role separation, automatic member unlock, member restart, preserved disabled customer record, local inhibit, cluster lockdown, stale/altered bundle rejection, and recovery without a warm holder | Passed | 105.45 s |
| Customer forwarding with original authorization | Passed, both ciphers | 41.22 s |
| Local replica reads and leader-controlled writes | Passed, both ciphers | 17.03 s |
| Private health and metrics regressions | Four passed | 0.34 s |

Reproduce the focused checks with `cargo test --lib centralized_cluster_custody`,
`cargo test --lib any_voter_forwards_customer_writes_and_crypto_with_original_authorization`,
`cargo test --lib replica_reads_use_local_committed_state_and_preserve_leader_only_writes`,
and `cargo test --lib operator::health::tests`. Application lint uses
`cargo clippy --lib --bins --all-features -- -D warnings`; formatting uses
`cargo fmt --all -- --check`.

Application and host operator CLI lint passed with all features and warnings
denied. Formatting, JSON contract checks and patch whitespace checks passed.

Evidence and hashes are in `target/validation/centralized-unseal/`. Source hashes
cover source, tests, configuration and Cargo inputs. Earlier failed setup runs
are preserved separately: the fixture initially addressed a follower before its
leader/policy bootstrap was settled, and then reused a leader selected before
sealing triggered normal leadership handoff. The final fixture initializes the
committed identity policy and selects the current leader after handoff; it does
not retry mutations.

These results qualify focused native workflows. They do not qualify a new Linux
container, the full six-SDK matrix, external mesh/load-balancer deployment, or
hardware/backup recovery. No new rare-failure campaign was added. Cluster seal
acknowledges committed policy; local clearing on unreachable members remains
unconfirmed. A fully cold group still needs a new human quorum ceremony.

## Current validation boundary

This document preserves results from different source checkpoints. An older
passing run does not qualify later edits, and an older statement that a feature
is unavailable may describe a stage that has since been implemented. Use the
[capability roadmap](capability-roadmap.md) for current implementation status and
the [QA handoff](qa-handoff.md) for reproduction requirements.

Local successor handoff preparation and active cutover have native and actual
Linux standalone both-cipher checkpoints. The frozen cutover workflows passed
in 3537.56 seconds (native) and 3335.72 seconds (Linux); they predate later
private-output, health-metrics, endpoint-validation and startup changes. Those
later changes have their own focused checkpoints below. The earlier Linux
real-voter run recovered the preserved customer key but failed cold restart at
the old startup deadline. The corrected startup path has native/Linux focused
checks and separate real-voter reruns in progress. No latest-source full suite,
real-voter full pass, hardened-container or six-SDK cutover pass is claimed.
Results do not establish physical power-loss resilience or finish the roadmap.

Current development code uses hierarchy version 7: complete-keyring binding,
immutable maintenance intents, version-2 receipts and new schema/cluster
contracts. Fresh development state is required. Earlier version-5/6 cutover,
SDK and deployment checkpoints do not qualify this layout. The version-7
maintenance work has its own scoped evidence below; no full current-source
handover, SDK or deployment qualification is claimed.

## Authorized source quiescence checkpoint

The offline phase now approves a fresh, exact-roster source-quiescence draft,
pins the original file identities/directories and complete prepared output graph,
and writes source-local intent, replacement guard and signed receipt under
ownership locks. A complete certificate requires every actual source guard and
receipt. Ordinary inspection still refuses transitioned sources; only the
explicit operation validator accepts its narrowly authorized guard/intent delta.
All seven CLI commands and operator procedures are in
[source quiescence](source-quiescence.md).

Final affected checks passed on native and hardened Linux builds: three unit
tests and two integration tests. The positive integration case runs both storage
ciphers, every CLI command, complete/incomplete/duplicate approval sets, wrong
signers, busy source/output locks, a bit-identical non-guard inode replacement,
four interruption/resume boundaries, corrupt-intent preservation, exact receipt
retries, staged-output checking and complete-certificate publication/retries.
Every original non-guard source file remains byte-identical. The negative case
allows a still-active source to make a valid signed audit mutation after partial
quiescence; subsequent status/apply/finish refuse without overwriting that newer
state or inventing a common checkpoint.

The real three-voter test also passed natively and on Linux with and without an
existing snapshot, using default storage. It requires all six current/successor
approvals, refuses incomplete quiescence, checks the exact admission-intent error
on attempted Raft restart, and compares every original non-guard file, including
hard state, retained log and snapshot bytes. AES-backed three-voter quiescence
has not been separately qualified by this checkpoint; AES is covered by the
standalone workflow.

The source review added bounded custody headroom for transition sidecars and the
certificate, operator-owner checks and owner-stability rechecks. A final review
then added freshness checks immediately before intent/certificate publication,
after potentially long verification/encoding. Both-cipher affected pipelines and
unit tests passed again after those last checks. Three-voter runs preceded only
those two final pre-publication freshness checks; the evidence records this
source difference rather than claiming one complete final-byte suite. Existing
startup, optional conversion and security regression suites passed 27 tests on
each platform. Final lint/format/link outcomes are recorded in the checkpoint
archive; no complete current-source regression or six-SDK activation matrix is
claimed here.

Evidence is retained in ignored `target/validation/quiescence` and packaged as
`target/validation/keyloom-quiescence-evidence.tar`: successful and failed
prototype logs, exact commands/image identity, source fingerprints, production
review differences and terminal job outcomes. Linux uses the offline engineering
image, two build jobs/test threads, IPC_LOCK, unlimited memlock and
no-new-privileges; the standalone CLI run requires default memory protection.
This is not a minimal non-root runtime-image qualification.

Authorized abort, retirement, runtime configuration/readiness pins and activation
remain unimplemented. The [abort design](source-abort-design.md) specifies fresh
current-state approval, no retirement ambiguity, a complete original-graph return
decision and safe delayed local reconciliation without data rollback. Interruptions
at every individual filesystem sync, actual forced process exits, power-loss,
capacity and complete activated six-SDK workflows remain separate gates. The
broader implementation roadmap remains active.

## Mandatory admission guards: engineering checkpoint

Startup requires signed, component-bound admission guards for the service,
local outbox and receiver. Raft checks its service guard before opening the log
or binding transport, rechecks after acquiring node ownership, and binds its
persistent identity to the service root instance. Active genesis requires zero
revision and authority epoch. Missing/interrupted state is not implicit genesis.
Transformed outputs receive new staged instances and remain non-runnable after
quarantine-marker removal. See [formats and operator actions](component-admission.md).

### Checks and regression repairs

Three guard codec/custody tests, three startup integration tests covering both
storage ciphers, the Raft pre-listener refusal test and seven public inspection
tests passed natively. Startup checks also passed on Linux. The guarded real
three-voter workflow passed with and without an existing snapshot. The four-case
standalone transformation/preparation pipeline passed natively and in the
hardened Linux container, covering both storage ciphers with receiver retention
enabled and disabled and staged-output refusal after marker removal.

Broad regression first found an optional legacy-conversion incompatibility:
reserving an empty SQLite file conflicted with mandatory fresh-root admission.
Conversion now atomically reserves a new ownership anchor instead, preserves
failed output and durably installs an in-progress admission intent before
importing events or keys. Only successful authenticated readback permits intent
removal. Three conversion tests and all three startup integration tests passed;
the conversion tests also run in the native/Linux follow-ups.

Native/Linux follow-ups used all features and no-fail-fast, excluding only the
two separately passed long graph pipelines. They reported **302 / 305 passed**,
one failure per platform and four optional interoperability tests ignored per
platform. The remaining failure was the old restore fixture copying SQLite
without its mandatory anchor/guard. The fixture now verifies that an incomplete
copy refuses, then copies the complete stopped guarded state. The entire
21-test security suite passed on both platforms afterward. No other failures
were reported by the follow-ups. Ignored checks are not passes.

### Source chronology and limits

This is combined checkpoint evidence, not a claim that one complete suite ran
against the final bytes. The first broad runs preceded the zero-genesis-epoch
and post-node-lock guard refinements; focused checks and subsequent follow-ups
cover those changes. The long graph pipelines preceded the conversion repair.
Their only later production differences are the new-root-only constructor and
optional converter; ordinary constructors delegate with fresh-only disabled.
The follow-ups include those production changes. Only the security fixture
changed afterward, and its complete suite passed on both platforms.

Strict all-target/all-feature lint, formatting, whitespace and local guide-link
checks are recorded with their final outcomes in the evidence archive. The
ignored `target/validation/admission` directory retains failed and passing logs,
commands, container image identity, source fingerprints and change lists;
`target/validation/keyloom-admission-evidence.tar` packages that checkpoint.
Linux checks used an offline ARM64 tool image, two build jobs/test threads,
IPC_LOCK, unlimited memlock, dropped remaining capabilities and no-new-privileges.
The hardened standalone pipeline required default CLI memory protection. Fixture
preparation is not a minimal runtime-image or non-root deployment qualification.

Use fresh guarded development state; no automatic reset or in-place upgrade is
provided. No current-source runtime-image rebuild or six-SDK activation matrix
is claimed. At that earlier checkpoint, quiescence, retirement, abort, readiness
pins and activation were unimplemented. The newer section above records current
quiescence work; the other transitions remain open. Earlier checkpoints below
apply to their original formats.

## Complete artifact-graph preparation checkpoint

The new preparation phase verifies every transformed component under simultaneous
output ownership locks, binds directory custody and all receipt/manifest hashes,
checks one shared successor Raft checkpoint per cohort, and collects the exact
current/successor approval rosters in a separate version-1 signing domain.
Finishing writes and synchronizes a private aggregate record outside the graphs.
An identical completed retry returns historical verification rather than renewed
source freshness. Partial/conflicting records remain untouched. See
[operator procedures](artifact-graph-preparation.md).

The real native three-voter preparation test passed with and without an existing
snapshot, including aggregate verification with original node directories
unavailable. Both full native/Linux regression suites passed **297 / 300 tests**,
with four optional external interoperability checks ignored per platform. The
full suites also exercise the three-voter preparation test on both platforms.
Initial native runs exposed temporary-directory alias handling; publication now
normalizes the parent before custody checks.

Final affected four-case pipelines passed natively and in the hardened Linux
container for both storage ciphers, with retention enabled and disabled. These
cover initialized customer storage, disabled customer keys, operator/token
denials, pending service/local audit work, missing/busy outputs, exact and partial
rosters, duplicate approvals, phase-separated signatures, altered drafts, wrong
recorded hashes, immutable/conflicting/partial record files and reordered-input
idempotence. Bit-identical payloads in a replaced directory are refused. Historical
checking and identical completed retries succeed with originals unavailable and
freshness false; creating a new fresh draft from those unavailable originals
refuses. All results keep fencing, runtime configuration and activation false.

The final pre-write witness-expiry check followed the full regressions, and a
subsequent test-only extension added the final refusal cases. The current-source
affected pipelines and strict all-target/all-feature lint checks passed after
both changes. Only preparation publication and the integration test differ from
the full-regression source checkpoint. All 128 final source/configuration/test/
harness fingerprints stayed unchanged from their final recording through the
last affected-test and lint checks. Formatting, whitespace and local guide-link
checks passed.

Ignored evidence is archived in
`target/validation/keyloom-preparation-evidence.tar`: full-suite, final affected
pipeline and lint logs, environment/reproduction commands, source-checkpoint
fingerprints and the explicit two-file review difference list. Linux checks used
the existing offline image, two build jobs/test threads, IPC_LOCK, unlimited
memlock, dropped remaining capabilities and no-new-privileges. The final hardened
pipeline uses default CLI memory protection; fixture preparation in the test
process is not a runtime-image or non-root deployment qualification. No runtime
image rebuild, source-retirement ceremony or current-source six-SDK activation
matrix has run.

Source retirement, epoch pins, runtime configuration and activation remain
unimplemented. The proposed [source admission contract](source-admission-design.md)
defines complete quiescence before retirement and complete readiness before an
activation commit. Earlier evidence below applies to earlier sources.

## Service and Raft transformation checkpoint

Version-3 authorization adds standalone and clustered service transformation.
Version-1 and version-2 transformation artifacts are rejected; independent
copy/output-location formats remain unchanged. The writer preserves customer
ciphertext and hierarchy wrappers, rebinds only the approved delivery trust
pointer and re-attests the logical head at its existing sequence. Raft outputs
preserve voting state and retained entry bytes while installing a same-position
successor checkpoint. See [operator procedures](service-state-transformation.md).

The real three-voter test passed on native and Linux builds with and without
an existing snapshot, including independent output verification with original
node directories unavailable. Full native/Linux regression suites passed
**297 / 300 tests**, with four optional external interoperability checks ignored
per platform. Both final strict all-target/all-feature lint checks, formatting
and whitespace checks passed.

The final affected-test reruns passed natively and in the hardened Linux
container for both storage ciphers with retention enabled and disabled. They
include initialized customer storage, a disabled customer key, a disabled
operator, a revoked token, pending service/local audit state and exact preserved
table/acknowledgement comparisons. A checkpoint sequence change carrying valid
successor state and receipt signatures is rejected by permitted-change checking.
The final denial-state fixture extension followed the full regressions; only
`tests/installation_inventory.rs` changed between those runs and the final
pipeline, and production source fingerprints remained identical. All 127 final
source/configuration/test/harness fingerprints stayed unchanged from their
recording through the final affected-test and lint checks.

Ignored evidence is archived in
`target/validation/keyloom-service-transformation-evidence.tar`: full-suite,
final pipeline and lint logs, commands/environment, regression/final source
fingerprints and the explicit test-only difference list. Linux checks used the
existing offline image, two build jobs/test threads, IPC_LOCK, unlimited memlock,
dropped remaining capabilities and no-new-privileges. The hardened pipeline
used default CLI memory protection. Fixture preparation in the test process is
not a runtime-image or non-root deployment qualification.

All outputs remain quarantined, unfenced and not activated. Complete preparation,
source retirement, reconciliation, epoch pins and supported runtime activation
remain open. No current-source six-SDK run, runtime-image rebuild or activation
ceremony has been performed. Earlier evidence below describes earlier sources.

## Receiver archive transformation checkpoint

Version-2 transformation authorization adds a receiver archive writer and tagged
component preservation evidence. Local-only version-1 transformation artifacts
are rejected rather than reinterpreted. Copy/output-location formats remain
independent. The receiver updates approved trust fingerprints and the signed
head counter once; events, original requests, allocation and pruning continuity
stay unchanged. Outputs remain quarantined, unfenced and not activated.

The focused native pipeline passed both storage ciphers with retention enabled
and disabled, including rotations in both scopes, source/local queue state,
receiver transformation, exact row/request comparisons, real pruning and lost
reply retries. Valid successor signatures over a second counter advance or an
altered last-prune fingerprint are rejected by permitted-change validation.
An exhausted-counter test passed without modifying captured input bytes, and
strict native lint passed. The final full native/Linux suites passed
**297 / 300 tests**, with four optional external-OpenSSL checks ignored per
platform. Both strict all-target/all-feature lint runs, formatting and whitespace
checks passed. All 117 source/configuration/test and seven process-harness
fingerprints stayed unchanged through qualification. Both suites used the
existing two-thread budget and task-local/offline toolchains.

The hardened Linux four-case component pipeline passed all six transformation
commands with default CLI memory protection. Hardened standalone service and
receiver process smokes passed for both ciphers, including sealed startup,
receiver outage/restart, persistence/drain, retention and stopped maintenance.
Disposable fixture provisioning in those smokes uses the explicit development
option; it is not part of the default-hardening claim. The runs used the existing
offline test image, IPC_LOCK, unlimited memlock, dropped capabilities and
no-new-privileges. No runtime-image rebuild or non-root image qualification was
performed.

Ignored evidence is archived in
`target/validation/keyloom-receiver-transformation-evidence.tar`: full suite/lint
logs, hardened CLI/process output, formatting, source/harness before-after
fingerprints and environment identity.

Retained request checking now compares its minimum receiver counter with the
verified archive head counter, not its event allocation index. Retries,
maintenance and transformation can advance the former without the latter.
The pipeline explicitly creates that divergence before inspection.

Service/Raft transformation, complete preparation, source retirement and
activation remain unavailable. No current-source six-SDK matrix or active
rollover ceremony has run. Prior checkpoint evidence below applies to earlier
sources. See [receiver procedures and limits](receiver-archive-transformation.md).

## Authorized local-audit transformation checkpoint

Complete-graph output planning and separate exact-roster machine authorization
now gate a local-audit component writer. The writer changes only approved
authority pointers, advances the state revision once and signs under the active
successor. An independent expected-value validator preserves encrypted events,
delivery positions, pending batches and retry checkpoints. Its component receipt
and new directory remain quarantined, unfenced and not activated. Other component
writers and complete deployment rollover remain unavailable.

The native eight-test installation/inventory integration suite and strict lint
passed before final qualification. The new real-CLI pipeline covers both
storage ciphers, rotations in both scopes, acknowledged/queued/pending state,
complete and partial authorization, cross-domain signatures, changed inputs and
parents, exclusive publication, historical verification without originals,
runtime quarantine refusal and an altered denial count with valid successor
state/receipt signatures. The latter is rejected by permitted-change comparison.

The final full native/Linux suites passed **296 / 299 tests**, with four optional
external-OpenSSL checks ignored per platform. Both strict all-target/all-feature
lint runs, formatting and whitespace checks passed. All 116 frozen source,
configuration and test fingerprints, plus the seven process-smoke harness
fingerprints, remained unchanged through final qualification. Both suites used
the existing two-thread budget. Earlier runs preceded the final publication
strengthening; the final logs and hashes identify the qualified source.

The Linux focused real-CLI flow also passed with default memory protection
enabled for all five new commands. Hardened standalone service/receiver process
smokes passed for both ciphers, covering sealed startup, receiver outage and
restart, persisted denial delivery, draining, retention and stopped maintenance.
Disposable fixture provisioning in those process smokes still uses the explicit
development option; it is not included in the default-hardening claim. These
checks used the existing offline test image with IPC_LOCK, unlimited memlock,
dropped capabilities and no-new-privileges. They are not a new runtime-image
build or a non-root runtime-image qualification.

Marker directory entries and their temporary parents are now synced before
payload writes in both capture and transformation. Directory verification stops
at the expected entry count plus one. Full power-loss/fault injection at every
durability boundary remains unqualified; success and refusal tests do not close
that gate.

Ignored evidence is in
`target/validation/keyloom-local-transformation-evidence.tar`: final full-suite
and lint logs, the hardened CLI/process run, formatting, before/after source and
harness hashes, and environment identity. Prior checkpoint counts below apply
to earlier sources. No six-SDK matrix or activation ceremony has run for this
writer. See
[operator procedures and limits](local-audit-transformation.md).

## Captured component reinspection checkpoint

`machine-rollover-stage-inventory` rebuilds the configuration-derived typed graph
from approved captured descriptors and reruns retained-state verification. It
requires the exact witnessed installation and exact original report digest.
Logical original paths are not followed, incomplete maps have no filesystem
fallback, and unconsumed payloads are rejected. The output remains historical,
quarantined and not transformed; freshness, fencing and activation stay false.

Focused native checks passed for both storage ciphers, the non-overwriting CLI,
private-reference exclusion and payload corruption. A real three-voter capture
passed retained-state/common-checkpoint reinspection with all original node
directories unavailable. Two custody checks cover missing logical inputs,
unclassified payloads, private references, permission changes and same-content
inode replacement. Inspection now also captures the bounded Raft ownership file;
earlier capture maps without it cannot pass expanded typed reinspection.

Full native/Linux regressions passed **295 / 298 tests**, with four optional
external-OpenSSL checks ignored per platform. Both strict all-target/all-feature
lint runs, formatting and whitespace checks passed. All 114 frozen source,
configuration and test fingerprints remained unchanged. Both suites used the
existing two-thread budget, task-local native toolchain and offline Linux test
image. No current-source six-SDK matrix, runtime-image rebuild or transformed
runtime ceremony has run. Live admission/storage behavior was not changed by
this offline inspector checkpoint.

Ignored evidence is in
`target/validation/keyloom-captured-inventory-evidence.tar`: full native/Linux
test logs, strict lint, focused custody and real-cohort checks, formatting,
source hashes and environment identity. The full installation-inventory
integration suites include both ciphers and the new CLI checks. Earlier
checkpoint counts below apply to their earlier sources.

## Approved quarantined-copy checkpoint

Output plans now bind the complete captured map, new canonical output root and
parent identity to fresh inspection witnesses. Exact old/new rosters approve a
distinct copy-only frame. Directory-relative exclusive creation and no-replace
publication create a private quarantined capture without touching originals.
Runtime constructors reject quarantined data paths; the capture retains original
signatures and is not a transformed or activatable graph. Focused integration
and publication/custody checks passed: all seven installation-inventory integration
tests, exclusive publication, quarantine path guards, native strict lint,
formatting and whitespace checks. Hardened standalone local-audit process smokes
passed for both storage ciphers in the existing offline test container, covering
sealed startup, receiver outage/restart, persisted denial delivery, draining,
retention and stopped maintenance. These are not a new runtime-image build or a
six-SDK matrix. Full native/Linux regressions passed **293 / 296 tests**, with
four optional external-OpenSSL checks ignored per platform. Both strict lint runs
passed. All 114 frozen source/configuration/test fingerprints remained unchanged.
The Dockerfile test-thread adjustment was not qualified by rebuilding its test
target; the suites themselves used the two-thread budget. See
`quarantined-staging.md` for procedures and limitations.

Ignored evidence is archived in
`target/validation/keyloom-quarantined-copy-evidence.tar`: full suite and lint
logs, focused checks, both hardened-process smokes, source hashes and environment
identity. Successor transformation and runtime rollover remain unimplemented;
their next-step requirements are in `successor-transformation-design.md`.

## Fresh inspection-witness checkpoint — 28 December 2026

Inspection intents and signed current/successor witnesses bind fresh nonces,
expiry, exact authority rosters and the configuration-derived graph. Real
component custody lasts through signing/verification and a final unchanged-input
check. Each collection and check rebuilds current evidence; an imported report
cannot authorize the operation. The phase is explicitly `inspected-not-fenced`,
with success `verified_inspection_witnesses_not_prepared`.
See [operator procedures and limits](inspection-witnesses.md).

The full native suite passed **289 tests** and Linux passed **292**, with four
optional external-OpenSSL checks ignored on each. Both strict all-target,
all-feature lint runs, formatting and whitespace checks passed. Both suites used
the existing two-thread CI budget. Source fingerprints remained unchanged
through final qualification. Native used the task-local Rust 1.93.1 toolchain;
Linux used the existing offline test image and registry volume. No system
installation was changed. The six-SDK matrices were not rerun for this offline
administrative feature; they remain a gate for the runtime rollover workflow.

Both storage ciphers pass the real graph/CLI witness checks. They require exact
current/successor rosters, including unchanged counterpart scopes, and reject
missing or duplicate roles, wrong signers, altered signatures/timestamps, changed
inputs, cross-intent reuse and cross-domain substitution with topology
endorsements. A real stopped three-voter cohort requires six distinct old/new
key witnesses and rejects five. Clock/shape checks exercise expiry, permitted
skew, lifetime bounds, malformed fingerprints/epochs and unknown phases. The
callback test confirms competing ownership remains blocked and a configuration
changed during signing prevents the artifact from returning. CLI checks cover
new mode-0600 outputs, no overwrite, complete-set requirements and no output on
failed collection. No private key or secret value is included in the set.

Ignored local evidence is in
`target/validation/keyloom-inspection-witness-evidence.tar`: full native/Linux
logs, native strict lint, formatting, environment/image identity, before/after
source hashes and a checkpoint manifest. Linux's suite log includes strict lint.

These are expiring machine-key inspection attestations, not final component
preparation receipts or independent human approvals. Each command still needs
the complete graph and real ownership locks accessible to its inspector;
namespace-aware per-host preparation is not implemented. Intended output-graph
binding, non-overwriting staging, source fencing, epoch pins and durable
completion/recovery receipts remain open. Runtime activation and bundle loading
remain disabled. The full capability roadmap remains partial.

## Stopped cluster consistency checkpoint — 28 December 2026

Configuration-derived inventory now requires matching, fully applied stopped
Raft state across every active voter. Each node's application stamp and state
version are derived from authenticated snapshots or the fixed supported public
bootstrap model and accepted signed transitions through its applied index.
Committed conflicting proposals remain no-ops, and retained SQL is never
executed. Current configuration bindings apply to the live application image;
a historical snapshot can retain an older JWT policy followed by a valid
committed reload. Reports expose per-node observations and common checkpoints.
See [checkpoint procedures and limits](stopped-cluster-checkpoint.md).

The full native suite passed **285 tests** and Linux passed **288**, with four
optional external-OpenSSL checks ignored on each. Both strict all-target,
all-feature lint runs, formatting and whitespace checks passed. Both suites used
the existing two-thread CI budget. Recorded source fingerprints remained
unchanged through final qualification. Native used the task-local Rust 1.93.1
toolchain; Linux used the existing offline test image and registry volume. No
system installation was changed. The six-SDK matrices were not rerun for this
read-only preparation change and remain a gate for runtime activation work.

Real three-node coverage exercises snapshot and uncompacted bootstrap bases,
a later JWT reload, unapplied committed barriers, an applied counter moved
behind an accepted mutation, an authenticated uncommitted suffix and an invalid
vote. The retained-artifact scan may describe a consistent logical image with
an unapplied barrier; the stricter inventory refuses it. Skipping a state-changing
entry rejects the current application/transition mismatch even in the general
scan. The conflict regression verifies committed stale proposals as no-ops.
The common-checkpoint test refuses omitted/duplicate voters, zero or differing
positions/terms, inconsistent heads/versions/manifests/policies, wrong trust and
uncommitted tails. Existing both-cipher, unchanged-input, custody, CLI and
retained-evidence checks also pass.

Ignored local evidence is in
`target/validation/keyloom-stopped-checkpoint-evidence.tar`: complete native and
Linux suite logs, native strict lint, formatting, environment/image identity,
before/after source hashes and a checkpoint manifest. The Linux suite log also
contains its successful strict lint run.

This is matching stopped-state evidence, not a fresh live quorum certificate,
signed local preparation receipt or activation grant. Coordinated quiescence,
non-overwriting staging, epoch pins, retirement of original serving roots,
exact old/new roster approvals and durable completion/recovery receipts remain
open. An embedded publisher can still move the log until shutdown; matching
status observations do not guarantee a stable stopped checkpoint. Runtime bundle
loading/activation remain disabled, and the full roadmap remains partial.

## Configuration-derived inventory checkpoint — 28 December 2026

`machine-rollover-inventory` derives stopped artifacts from independently pinned
component configurations and current public bundles. It captures and reuses
public configuration/trust/JWKS/certificate dependencies, then retains custody
checks through artifact verification. Captured private references are never
opened for contents. Its bounded coverage is explicitly
`configured-components-in-pinned-scopes-only`; it is not an activation grant.
See [operator procedures and limits](machine-inspection.md).

The full native suite passed **284 tests** and Linux passed **287**, with four
optional external-OpenSSL checks ignored on each. Both strict all-target,
all-feature lint runs and formatting passed. Both functional suites used the
existing two-thread CI budget. Source fingerprints remained unchanged through
final evidence capture. Native used the task-local Rust 1.93.1 toolchain; Linux
used the existing offline test image and registry volume. No system installation
was changed. Current-source SDK matrices were not rerun for this preparation
checkpoint; they remain an activation gate for the eventual runtime workflow.

Coverage includes both storage ciphers, all three artifact classes, private
files absent, unchanged input fingerprints, new mode-0600 non-overwriting CLI
output and no partial report on failure. Failure cases cover omitted receivers
and voters, changed configuration pins, differing cluster policies, configured
cipher/profile/destination mismatches, wrong archive identity, missing local
storage, live custody, writable public files and private aliases. A real stopped
three-voter test derives actual startup manifests separately from the committed
JWT policy. Public capture checks deduplicate exact inputs and reject final
changed-file custody, hard links and private aliases through directory links.
The original declared-artifact tests also pass with their private-file, sidecar,
replaced-lock-path, tampering and retained-evidence assertions intact.

Ignored local evidence is in
`target/validation/keyloom-configured-inventory-evidence.tar`: complete native
and Linux regression logs, native strict lint, formatting, environment/image
identity, before/after source hashes and a checkpoint manifest. The Linux log
includes its successful strict lint run after the suite.

A fresh common applied cluster checkpoint, non-overwriting staged graph,
authenticated epoch/trust-tip pins, retirement of original serving roots,
approved publication and durable completion/recovery receipts remain open.
Runtime bundle loading and activation remain disabled. This checkpoint cannot
discover undeclared installations, abandoned directories or external backups,
verify private-key custody or establish customer-key recovery. The full
[capability roadmap](capability-roadmap.md) remains partial.

## Configuration-policy binding checkpoint — 28 December 2026

Shared startup configuration and cluster-policy framing now preserve the existing
manifest vector. Raft inspection independently checks the expected startup
manifest fingerprint and committed JWT identity-policy digest. The stopped-node
test uses distinct values and rejects an incorrect expectation for either; the
previous placeholder fixture did not establish this production binding.

The identity validator accepts captured public policy/JWKS bytes using the same
runtime content validation, with absolute-path and byte bounds. Focused coverage
requires no files at those paths and rejects malformed/private keys, mismatched
workloads or custodians, oversized content and relative paths. File custody and
stable deduplicated captures remain the caller's responsibility. Publisher and
local-audit policy framing are shared with their existing runtime paths.

The full native suite passed **279 tests** and Linux passed **282**, with four
optional external-OpenSSL checks ignored on each. Both strict all-target,
all-feature lint checks and formatting passed. Functional suites used the
existing two-thread CI budget. Source fingerprints remained unchanged through
final evidence capture. Linux used the existing offline test image and restored
registry volume; native used the task-local Rust 1.93.1 toolchain. No system
installation was modified. The six-SDK matrices were not rerun for this
preparation-only change.

Ignored local evidence is in
`target/validation/keyloom-inventory-policy-evidence.tar`, including complete
native/Linux test and lint logs, focused checks and source fingerprints.
Configuration-derived inventory is **still in progress**: complete configured
node coverage, counterpart bindings and stable public configuration capture are
not yet implemented. The CLI still covers declared artifacts only. Runtime
rollover activation remains disabled. See [inspection limits](machine-inspection.md).

## Previous declared-artifact inspection checkpoint — 28 December 2026

`machine-rollover-scan` is implemented and engineering-validated for explicitly
declared stopped artifacts. It checks service logical state and retained audit
receipts, local audit files, receiver archives and nested delivery requests,
and real Raft entries/snapshots. Current and approved successor public contexts
are checked independently. The report records verified per-purpose boundaries,
file fingerprints and the canonical plan fingerprint. No signing/decryption
identity is loaded, no retained SQL is replayed and no input file is rewritten.
See [offline inspection](machine-inspection.md) for exact coverage and limits.

At that checkpoint, the native suite passed **277 tests** and Linux passed **280**,
with four optional external-OpenSSL tests ignored on each platform. Both passed
strict all-target/all-feature lint. Linux used the existing CI functional-test
budget, `--test-threads=2`; tests retain their own internal concurrency and
negative assertions. Native used an isolated Rust 1.93.1 toolchain after the
system build tool could not start; the system installation was not changed.
Both toolchains and compiler versions are recorded in the evidence environment
file. Source hashes remained unchanged through the final qualification.

Focused coverage includes both storage ciphers, before/after fingerprints,
active-owner refusal, replaced ownership-lock paths, sidecars, aliases, missing
contexts, tampering, retained requests and receipts, successor bounds derived
from observed proofs, and undersized-bound rejection. The three-node check
inspects actual stopped logs and snapshots. The CLI scan succeeds with machine
private-key files absent, refuses existing outputs and publishes no report on
failure. Receiver heads require the pinned receiver node even within a shared
trust scope; fresh signed decline replies reject retired receiver keys.

Rollover tests now select retired keys by identity state rather than random
fingerprint sort position. The archive-timeout test keeps its short blocked-work
budget and verifies durable retry after reopening with the normal timeout.
Maintenance expiry is isolated from initialization and wrong-quorum checks;
initialization success and continued unsealed state are asserted. Earlier
unconstrained parallel Linux attempts reported deadline/setup failures; their
logs are diagnostic evidence, not passing results. The final Linux run follows
the repository's existing two-thread CI setting. This is functional validation,
not a throughput or arbitrary-host-load qualification.

Local ignored evidence: `target/validation/keyloom-inspection-evidence.tar`.
It contains final native/Linux suites and lint logs, earlier Linux failure logs,
source hashes and environment versions. It is intentionally outside version
control. The new [example plan](../config/machine-inspection.example.json) uses
placeholder fingerprints and is only a minimal standalone shape.

The scan covers **declared artifacts only**. It does not establish a complete
installation manifest, validate customer-key recovery, sign an activation grant,
or reserve the scanned state after locks are released. Runtime bundle loading,
authenticated current-epoch pins, staged publication, source-root retirement and
coordinated activation/restart remain unimplemented. The full six-SDK matrices
were not rerun for this offline checkpoint and remain a gate for the completed
runtime rollover workflow; the earlier routing checkpoint below records their
prior results. Hardware and backup implementation remain outside this workstream.
The [roadmap](capability-roadmap.md) remains partial.

## Earlier transition-preparation checkpoint — 21 December 2026

The transition verifier and preparation-only commands passed twelve focused
checks per platform (ten integrity/transition and two CLI checks), plus both
strict lint checks. Public bundles bind the independently pinned original
anchor, ordered approvals and successor possession, exact signer roles and
rosters, immutable historical keys and finite purpose/version boundaries.
The CLI refuses missing/duplicate approvals, wrong roles/anchors, symlinks and
existing outputs. Deployment loaders still reject prepared bundles. See
[machine rollover design](machine-rollover-design.md).

## Previous qualified routing checkpoint — 21 December 2026

Protected-record-v2 stores opaque 48-byte keyed tenant/key locators and encrypts
fixed-width lifecycle state with the complete key metadata and private material.
Customer API identifiers are unchanged. Enabled and disabled records have equal
ciphertext lengths for otherwise identical contents. See [record routing](record-routing.md)
and [visible state](visible-state.md) for the design, reproduction commands and
remaining equality/count/size/access-pattern leakage.

The frozen-source native suite passed **263 tests**, Linux passed **266**, with
four optional external-OpenSSL tests ignored on each. Both platforms passed
strict all-target/all-feature lint. The Linux release build passed. Both hardened
three-node six-SDK matrices passed, including WASM under Node, cross-SDK
signing/decryption, sealed handling, rekey/rotation, old-share rejection,
credential refresh/revocation, standby restart and two forced leader failovers.

Focused coverage includes 24 records across three tenants for both ciphers,
scoped/purpose-separated indexes, rekey-stable locators, all-row locator and
public-index replacement, failed-rotation rollback, restart and deletion.
The three-node snapshot recovery test deliberately assigns different local
SQLite rowids before rotation; replicated mutations remain locator-based.
Tenant/key and profile markers were absent from real database, journal, Raft
log and snapshot artifacts. Existing corruption/substitution and inventory
checks remain covered. The source hash manifest remained unchanged during the
live matrices.

Each matrix recorded one unconfirmed shared seal append backed by exact durable
local evidence, with no aggregate or buffered lifecycle fallbacks. External
delivery passed, and all observed surviving local queues had zero pending events
and buffered counts at the drain checkpoint. This does not claim all shared
appends succeeded or that killed nodes had no pending events.

Evidence: `/tmp/keyloom-routing-evidence.tar` contains native/Linux test logs,
both strict lint logs, release and matrix logs, the live driver and a SHA-384
source manifest. The matrix uses the hardened SDK test container and a mounted
source release build; this is not a fresh qualification of the full production
image packaging. WASM browser gateway and load/capacity qualification remain
separate. See [QA handoff](qa-handoff.md).

This is a breaking development schema: provision fresh disposable storage
explicitly; do not delete an existing key database as troubleshooting. The
broader [roadmap](capability-roadmap.md) remains partial, including supported
machine-trust/audit-recipient rollover, online membership, standby key
distribution through rotation, broader operational metrics and capacity work.
Hardware and backup implementation remain outside this workstream.

## Previous qualified checkpoint — 21 December 2026

Profile persistence now stores identifiers, revisions and versioned SHA-384
fingerprints instead of full definition JSON. All historical definitions remain
required in trusted configuration, and existing keys retain their original
encrypted profile metadata. The HTTP catalog still returns descriptions and
guidance. This is a breaking development schema; use fresh disposable storage.

The frozen-source native suite passed **262 tests**, Linux passed **265**, with
four optional external-OpenSSL tests ignored on each. Both platforms passed
strict all-target/all-feature lint. Both hardened three-node, six-SDK matrices
passed signing/decryption, profile behavior, sealed-state handling, rotation/rekey,
old-share rejection, restarted-standby recovery, credential refresh/revocation and
two forced leader failovers. WASM ran under Node.

Focused checks cover stable digest encoding, same-revision substitution, missing
history, signed digest changes, failed-startup preservation, legacy-source
conversion and retained old keys after activating a new revision. Description
and protocol-context markers were absent from actual database/log/journal
artifacts and real snapshots on all three nodes, including an encrypted key.

Each matrix observed one unconfirmed shared seal append with an exact durable
local fallback; neither reported aggregate or buffered lifecycle fallbacks. All
observed surviving local queues drained without pending events or buffered counts
at the reported checkpoint. Receiver retention remained enabled. This does not
claim every shared append succeeded or that a killed node had no pending data.

See [profile persistence](profile-persistence.md), the final checkpoint at the end
and [QA handoff](qa-handoff.md). The broader [roadmap](capability-roadmap.md) remains
partial. Key routing/lifecycle privacy, machine trust/recipient rollover and online
cluster/key-distribution workflows are still distinct remaining requirements;
[visible state](visible-state.md) records their actual current boundaries.

The sections below are historical checkpoints; later results supersede earlier
statements that work was pending or unimplemented.

## Earlier automatic-observation checkpoint — 21 December 2026

Automatic resident-key clearing and fixed peer observations are implemented.
The frozen-source native suite passed **255 tests**, Linux passed **258**, with
four optional external-OpenSSL tests ignored on each. Strict all-target/all-feature
lint passed on native and on the matching Linux toolchain. Both hardened three-node
six-SDK matrices and both forced lifecycle-fallback smokes passed, including WASM
under Node, key maintenance, restarted-standby recovery and two leader failovers.

ChaCha observed no shared seal confirmation failure. AES observed one, backed by
an exact durable local record. Neither matrix reported aggregate or buffered
lifecycle fallback. Every observed surviving local queue drained with zero buffered
counts. These results describe each reported drain checkpoint; a killed node and
later teardown do not turn into a claim that every possible pending event was
externally delivered.

Covered cases include parallel panics with one incident, failed hierarchy COMMIT,
prepared-key cancellation, corrupted local audit state, stale keyrings, terminal
worker detection without an applied notification, actual TLS/membership/frame/
proposal rejection, handshake flood/timeout, coalesced repeated outages and
encrypted category aggregation/restart. The late state-preservation fix passed
on both platforms and in the final full suites: stale reconciliation cannot
convert faulted, shutdown or still-sealing admission back to a state permitting unseal.
See [automatic observations](automatic-observations.md) and the detailed final
checkpoint at the end of this document.

[Persistent visibility](visible-state.md) now maps every explicit application
table and the consensus/local/receiver artifacts to their actual protection and
remaining confidentiality requirements. The [roadmap](capability-roadmap.md)
remains partial: broader logical confidentiality, machine trust rollover, public
checkpoint/recovery integration, online membership and standby key distribution
still require implementation/validation. Independent QA and deployment capacity
qualification remain separate.

The sections below are point-in-time checkpoints. Later results supersede older
statements of pending or unimplemented work; use this summary for current status.

## Earlier peer-audit checkpoint — 21 December 2026

Peer audit planning now happens on the leader under the application database
mutex, using an authenticated ephemeral ML-KEM channel and confirmed commit
references. Native/Linux full suites passed 242/245 tests, with four optional
interop tests ignored on each platform. A later lost-confirmation regression
also passed separately on both. Native strict lint passed; Linux lint could not
run because the image lacks its tool.

The AES hardened six-SDK matrix and forced lifecycle-fallback smoke passed.
Its previously failing restarted-standby recovery gate passed without changing
operator limits or disabling audit delivery. It observed one unconfirmed shared
seal append backed by an exact durable local record, with no buffered fallback.
The default ChaCha matrix and its forced fallback smoke also passed. Both
matrices fully drained shared/local queues, exercised receiver retention and
observed one exact durable lifecycle fallback each, with no buffered fallback.
The follower-audit recovery regression is resolved at this checkpoint. See the
peer-audit entries at the end
of this document for detailed evidence and [the protocol](peer-audit.md) for
identity, confidentiality, limits and reconciliation behavior.

The [capability roadmap](capability-roadmap.md) remains the scope/status source:
broader logical-state confidentiality, automatic fault/peer-denial coverage,
trust rollover and online cluster/key-distribution work are still incomplete.
The sections below are point-in-time checkpoints; later results supersede older
statements of pending or unimplemented work. They are not all current status.

## Independent storage-purpose keys — 20 December 2026

Hierarchy version **5**, keyring version **2**, stores independent random
256-bit keys for record AEAD, inventory HMAC and public-key-indexing HMAC in each
storage version. Parent unseal/root keys remain independent. Unseal rekeying
preserves the complete entry; storage rotation replaces all three purpose keys,
rewrites records/indexes/inventory atomically and retires the prior entry.
Resident-key equality checks include every purpose key, and their managed
buffers share the existing zeroization lifecycle. Partial generation failures
drop an already initialized zeroizing entry.

The AEAD envelope version remains 4 and the protected record payload format
remains 1; neither is an API/profile revision. Prior development hierarchy
versions are rejected without reinterpreting their wrapped keys. A dedicated
integration check verifies rejection and preservation of those encrypted fields.
Use fresh development storage; no automatic migration is introduced.

- Native all-feature suite: **127 passed**, four external-OpenSSL tests ignored.
  Evidence: `/tmp/keyloom-purpose-keys-native-final.log`.
- Linux ARM64 Docker all-feature suite: **130 passed**, four external-OpenSSL
  tests ignored. Evidence: `/tmp/keyloom-purpose-keys-linux.log`.
- Strict Clippy passed. Evidence: `/tmp/keyloom-purpose-keys-clippy.log`.
- Both six-SDK three-process Raft matrices passed with ML-DSA-87 JWTs and the
  new hierarchy. Each cipher run passed 72 cross-runtime signature checks,
  144 decryptions, 330 inspected customer requests, two forced leader failovers,
  rotation/rekey, credential revocation/refresh and all six sealed-state checks.
  No document plaintext upload was observed. WASM executed under Node.
- Both hardened Linux recovery drills passed full operator lockout/replacement,
  preserved denials and customer keys, durable receipt checks, same-process
  leadership-term replay rejection and minority cancellation/expiry.
  SDK/drill evidence: `/tmp/keyloom-purpose-keys-sdk.log`.

This closes purpose-key separation within the record-protection layer. Broader
machine-authenticated logical state and encrypted external audit delivery remain
unimplemented. Their [implementation design](logical-state-design.md) explicitly
separates sealed admission, customer-key custody, machine credentials and audit
recipient custody; it is not evidence those future controls are deployed.

## Emergency authorization recovery — 20 December 2026

The opt-in local recovery plane approves exactly one identity policy and its
verification-key files using the current share quorum. Its opaque authorization
cannot authenticate to customer APIs or ordinary operator routes. Sealed-state
preservation is exercised with both storage ciphers. Commit consumes the grant
and commits completion audit and a retained public receipt in one transaction;
clustered operation also publishes the policy digest in that transaction. Existing denials persist. An emergency share quorum establishes
possession, not distinct human identities; see the
[operator runbook](authorization-recovery.md).

- Native all-feature suite: **125 passed**, four external-OpenSSL tests ignored.
  Evidence: `/tmp/keyloom-recovery-native-verified.log`.
- Linux ARM64 Docker all-feature suite: **128 passed**, four external-OpenSSL
  tests ignored. Evidence: `/tmp/keyloom-recovery-linux-verified.log`.
- Strict all-target/all-feature Clippy passed. Evidence:
  `/tmp/keyloom-recovery-clippy-verified2.log`.
- Tests cover default-off behavior, current/wrong and duplicate share handling
  (the shared codec suite also rejects mixed sets), changed verification-key files, original session expiry, the shorter
  ready-grant lifetime, cancellation, rekey/seal/admin-change invalidation,
  operator restart, failed quorum/completion audits and retained receipts.
  They also check input/body limits, the independent 60/minute request budget,
  a real ten-second response timeout, bounded outstanding blocking work, and
  continued normal status/liveness availability. The real Unix-socket CLI test
  verifies a new mode-0600 grant file and absence of credentials in its output.
- A native macOS three-process drill passed **both ciphers with ML-DSA-87 JWTs**:
  all original operators disabled, reviewed replacement subjects approved,
  five persistent denials retained, customer key preserved, two forced leader
  failovers, completed receipt replication, incomplete-grant rejection after
  failover, and a paused leader returning in the same process under a new term.
  It also exercises minority cancellation/expiry and cold-voter quorum return.
  Evidence: `/tmp/keyloom-recovery-raft-synchronized.log`.
- The same drill passed both ciphers with Linux service-process memory and
  execution hardening required, within a network-isolated SDK runner restricted
  to `IPC_LOCK` and no-new-privileges. This qualifies the fixture's service
  processes, not a minimal production image or hardware integration.
  Evidence: `/tmp/keyloom-recovery-sdk-hardened-final.log`.
- That Linux run also passed both six-SDK live matrices with post-quantum JWTs.
  Each matrix passed **72 cross-runtime signature checks, 144 decryptions,
  330 inspected requests, two forced leader failovers, storage rotation,
  rekeying, credential revocation/refresh and all six sealed-state checks**.
  No document plaintext upload was observed. WASM executed under Node; browser
  deployment qualification remains separate.

The extended drill initially exhausted the normal operator ceremony request
budget by polling cached status too rapidly. The fixture now selects leaders
using private majority-confirmed readiness probes and checks accepted unseal
progress before retrying an uncertain response; it does not relax production
limits. A separate direct library regression covers quorum return with a cold
sealed voter after an uncertain audit write.

Native execution also exposed directory aliases being rejected by SQLite's
independent no-follow status connection. The stored read-only path now resolves
the parent directory; native and Linux regression tests still reject a symlink
at the database file itself.

Expiry events and audit-unavailable local cancellation retain their documented
redacted process-event fallback. Protected external delivery, broader logical
state protection, online cluster operations, standby rotation upgrades and
numeric operational metrics remain separate unfinished milestones. Retained
recovery receipts currently share the documented trusted-state boundary; they
are not independent tamper-proof or rollback-proof checkpoints.

## Protected key records and private probes — 20 December 2026

Protected record format 1 encrypts metadata with private material, authenticates
disabled status and verifies a keyed public-key uniqueness index. A separate
HMAC-authenticated inventory covers every key row, detecting omission as well
as changed ciphertext, indexes and flags. Mutations and their inventory update
commit atomically. A later write cannot legitimize a mismatched inventory.
Unseal verifies the inventory even when all key rows were removed. Reads use a
consistent SQLite snapshot. This breaks the previous development record layout;
use new disposable storage. Profiles, identity-policy state and audit payloads
are not covered by this record inventory. Replay of an entire previously valid
inventory remains outside this protection without an independent checkpoint.
Inventory checks scan the key table; capacity qualification remains pending.

Private liveness and readiness probes use the operator socket filesystem
boundary, expose only minimal boolean results, and do not spend ceremony rate
limits. Readiness has one outstanding blocking worker and a six-second response
bound; a timed-out worker retains its permits. It checks available worker/local
storage state and, in cluster mode, current-key leadership, a fresh committed
majority barrier and identity-policy synchronization. Tests cover sealed
startup, successful unseal, worker saturation, sealing, shutdown, customer-plane
separation, followers and an isolated former leader.

- Native all-feature suite: **113 passed**, four external-OpenSSL tests ignored.
  Evidence: `/tmp/keyloom-capability-host-final.log`.
- Strict all-target/all-feature Clippy, formatting, whitespace and vendor-neutral
  eligible-source scans passed. Evidence:
  `/tmp/keyloom-capability-clippy-final.log`.
- Linux ARM64 Docker test target: **116 passed**, four external-OpenSSL tests
  ignored. Evidence: `/tmp/keyloom-capability-linux-clean.log`.
- Shared Docker target-cache reuse exposed outdated project test artifacts.
  Docker now cleans this package before service/test builds while retaining
  dependency caches; the successful Linux result above is from that corrected
  source build. Earlier failed cached runs are not counted as passes.
- All six SDKs passed live produce/verify and sealed-state checks on three actual
  Raft service processes for **both** storage ciphers using ML-DSA-87 JWTs. Each
  run passed two forced leader failovers, storage rotation, rekeying, old-share
  rejection, replacement-quorum unseal and refreshed credentials after revocation.
  Each run included **72 cross-runtime signature checks, 144 decryption checks
  and 330 inspected customer requests**; no document plaintext upload was observed.
  Evidence: `/tmp/keyloom-capability-sdk-live.log`. WASM ran in Node; browser
  deployment qualification remains separate.

The [capability specification](capability-roadmap.md), [operator guide](operations.md),
[monitoring guide](monitoring.md) and [QA handoff](qa-handoff.md) distinguish these
completed record/probe checks from remaining engineering work and QA approval.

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

## Manual Shamir quorum and operator recovery — 20 December 2026

Manual unsealing uses Shamir shares only, defaulting to 3-of-5 with a
600-second collection timeout. The single-key API and compatibility layer are
removed. Development bootstrap creates five private share files and does not
write a complete wrapping-key file. `vsss-rs` supplies the Shamir operations,
with bounded versioned artifacts and HMAC-SHA-384 key confirmation before
initialization. Auto-unseal and multi-pod coordination remain outside this scope.

Validation covers every 3-of-5 subset, insufficient/duplicate/mixed shares,
randomness failure, corrupted-share initialization rejection, policy bounds,
whole-key request rejection, progress/reset/expiry, restart and reseal,
generation fencing, idle/shutdown cleanup without status polling, failed audit
handling and preservation of stored keys across Shamir restarts. Native process
and real CLI tests cover threshold initialization, reset and restart. Offline
recovery verifies the initialized database key check read-only before creating
a protected key file; wrong shares, missing stores, weak-permission/symlink
inputs and existing outputs are rejected. This key check does not constitute
a full restore verification. Resharing does not revoke old share quorums.

Default and all-feature native tests, formatting and strict Clippy passed.
The Linux ARM64 Docker test target passed the full all-feature suite. Fresh
bootstrap verification confirmed five private share files and no complete key
file. The five-language live SDK matrix passed 50 cross-language signature
checks and 100 decryption checks; 245 inspected customer requests contained no
plaintext uploads. The hardened production image passed the Shamir-only
container smoke checks, including authenticated Unix-socket operations,
resealing, restart persistence, no mounted wrapping key, locked memory,
read-only root, dropped capabilities and execution confinement.

These are functional/source validation results. Independent review of the
sharing integration, artifact format, operator custody and deployment remains
part of the existing release gates. Thresholds count shares rather than
independently authenticated people. No existing database or operator artifacts
were automatically replaced.

The subsequent WASM matrix extension also passed: all six runtimes completed
72 signature checks, 144 decryption checks and sealed-state handling, with
330 inspected requests and no plaintext document upload observed. See
[`sdk/validation.md`](../sdk/validation.md) for the Node/WASM execution scope
and remaining browser gateway qualification boundary.

## Hierarchical storage keys and cipher selection — 20 December 2026

Version-3 storage separates independent random 256-bit unseal, root and storage
keys. Shamir reconstructs the unseal key, which opens the root envelope; the
root opens the encrypted, versioned storage keyring. Only storage keys remain
resident while serving requests. ChaCha20-Poly1305 is the default for every
layer; `storage_cipher: "aes-256-gcm"` explicitly selects AES throughout.
Initialized storage pins the choice and rejects configuration mismatches.
There is no automatic conversion of pre-release direct-key databases.

Native default/all-feature suites and strict all-target/all-feature Clippy
passed. The Linux ARM64 Docker test target also passed the full all-feature
suite. Dedicated checks cover independent key roles, altered root/keyring/check
envelopes, database-identity binding, mixed records, unknown storage-key versions,
atomic initialization failure, both cipher choices, usage limits, offline
recovery, and rejection of older layouts without rewriting them. Existing
quorum, lifecycle, crash/restart and recovery CLI coverage remains passing.

The hardened production image passed container smoke checks with both default
ChaCha and explicit AES storage, including reseal, graceful/SIGKILL restart,
wrong-key rejection, locked memory, read-only root and execution confinement.
Each storage mode also passed the six-runtime live SDK matrix: 72 signature
checks, 144 decryption checks, 330 inspected requests, every sealed-state check,
and no plaintext document upload observed. CI runs both storage choices.

Evidence: `/tmp/keyloom-hierarchy-native.log`,
`/tmp/keyloom-hierarchy-default.log`, `/tmp/keyloom-hierarchy-clippy.log`,
`/tmp/keyloom-hierarchy-linux-final.log`,
`/tmp/keyloom-hierarchy-container-chacha.log`,
`/tmp/keyloom-hierarchy-container-aes.log`, and
`/tmp/keyloom-hierarchy-sdk-live.log`.

The hierarchy provides separate key roles; operator storage-key rotation and
unseal-key rekey/revocation are still separate unimplemented workflows. Audit,
profile and disabled-state metadata are not covered by a database-wide encrypted
barrier. Independent review and the existing release gates remain open. Default
ChaCha storage is not an AES/CNSA-aligned configuration; explicitly selecting AES
does not establish qualification. Browser production TLS/CORS qualification is
unchanged by the Node/WASM live checks.

## Quorum key maintenance and recovery — 20 December 2026

The version-4 layout adds verified unseal-key rekeying and full storage-key
rotation through a private operator session API and host CLI. Both require a
current quorum; rekey also requires a replacement quorum and explicit commit.
Rekey replaces the unseal/root keys, preserves existing data-key use accounting,
and retires the old unseal-key fingerprint. Rotation creates a new storage key
version and root and transactionally re-encrypts every private-key row, retaining
logical key identities, contents, profiles and disabled state. The new keyring
contains no retired storage key. Cipher selection remains pinned to the store.

A durable fingerprint ledger reserves unseal-key AEAD uses before encryption,
including bootstrap/commit failures and retries with a replacement key. It
prevents reactivation of retired unseal keys. Successful key changes, completion
audits and operation receipts commit together. A commit error with uncertain
outcome fault-seals the process; the operator restarts and checks the durable
receipt. Cancelled, expired, stale and sealed sessions cannot apply a change.

Native default/all-feature suites and strict Clippy pass. New checks cover both
ciphers, replacement proof, wrong/mixed/duplicate shares, same-key and retired-key
rejection, retry accounting, exhausted budgets, corrupt later records, audit
rollback, restart receipts, background expiry/shutdown cleanup without polling,
a queued commit racing with reseal, real CLI ceremonies and verified recovery.

Evidence: `/tmp/keyloom-lifecycle-native-final.log`,
`/tmp/keyloom-lifecycle-default-final.log`,
`/tmp/keyloom-lifecycle-clippy-final.log`. Final Linux ARM64 all-feature validation also passed in
`/tmp/keyloom-lifecycle-linux-final.log`. The hardened production image passed
both complete maintenance ceremonies, old-share rejection, graceful/SIGKILL
restart and persisted receipt checks in
`/tmp/keyloom-lifecycle-container-chacha-final.log` and
`/tmp/keyloom-lifecycle-container-aes-final.log`.

Both final six-runtime SDK runs passed after storage rotation and verified
rekeying: each completed 72 signature checks, 144 decryption checks and every
sealed-state check, with 330 inspected requests and no observed plaintext upload.
Evidence: `/tmp/keyloom-lifecycle-sdk-final.log`. WASM uses its real generated
module and Fetch adapter under Node; production browser TLS/CORS qualification
remains separate.

These controls revoke old shares for the current store; old backups still
require their corresponding old quorum and may reveal the logical private keys
they contain. Reconcile backup custody and rotate logical keys when exposure is
suspected. They do not supply hardware protection, HA, independently identified
human approvals, external audit protection or a database-wide encrypted barrier.
Those broader product/deployment gaps and independent release review remain.

## Generic identity and unattended credentials — 20 December 2026

Production now requires purpose-bound algorithm-allowlisted access JWTs and local public
verification keys. Human operators require signed MFA/recent-authentication
claims, exact immutable subjects, explicit roles, unique custodian slots and
distinct issuer/subject approvals. Workloads retain their tenant/operation/profile
policy and cannot use the operator listener. Human expiry/offboarding does not
seal an open store. Identity and credential denials persist with audit; queued
requests recheck authorization. Explicit policy reload is audited before role
activation, while the 30-second watcher refreshes public keys only. The operator
status path remains independent of the private blocking-worker pool.

Native all-feature and default suites pass, as does strict all-target/all-feature
Clippy. Seven dedicated identity tests cover issuer/audience/time/MFA/purpose
validation, distinct custody, offboarding/rekey, persisted revocation, cached-key
refresh, audit-gated role reload and stuck-private-worker status availability.
An isolated initializer run confirmed production JWT policy templates and static
development configuration are separate, with five private unseal-share files.

All six SDKs support bounded per-request credential getters. The live matrix
passed for both default ChaCha and explicit AES storage, using JWT identities
and distinct custodians. Each run completed storage rotation, verified rekey,
old-share rejection, replacement unseal, revocation of the original workload
credential and consumption of its refreshed file by every SDK. Each also passed
72 signature checks, 144 decryption checks and all six sealed-state checks;
330 inspected customer requests contained no observed document plaintext upload.
Rust SDK Clippy and Go vet passed; SDK getter rotation/failure cases passed in
all six runtimes. WASM executes its real module/Fetch adapter under Node.

Evidence: `/tmp/keyloom-identity-native-final.log`,
`/tmp/keyloom-identity-default.log`, `/tmp/keyloom-identity-tests-final.log`,
`/tmp/keyloom-identity-clippy.log`, `/tmp/keyloom-identity-sdk-live.log`,
`/tmp/keyloom-identity-sdk-lint.log`. Final hardened-container ceremonies passed
for both modes in `/tmp/keyloom-identity-container-chacha-final.log` and
`/tmp/keyloom-identity-container-aes-final.log`. Linux validation is recorded in
`/tmp/keyloom-identity-linux-verified.log`.

These tests use the deliberately public disposable issuer fixtures, not an
organization's actual IdP. Provider claim mapping, secure verification-key
provisioning, clock/renewal operation and vendor-specific end-to-end testing
remain deployment work. There is no opaque-token introspection or Kubernetes
TokenReview; local denial provides immediate cutoff and otherwise upstream
changes are bounded by accepted JWT lifetime. This does not add HA, external
protected audit, encrypted logical-state barriers or production browser TLS/CORS
qualification, and does not establish end-to-end PQC identity or system approval.

## JWT algorithm agility validation — 2026-12-20

The identity verifier supports standardized RFC 9964 ML-DSA-87 JWS/JWK, RS256,
ES256 and ES384. Providers have explicit algorithm allowlists; the global
`allow_classical_algorithms` flag defaults to false. Classical-compatible example
policies opt in explicitly. Every provider must retain usable verification keys.

Validation for this change:

- Native default suite: 95 passed; all-features suite: 102 passed. Four existing
  external-OpenSSL tests remain ignored without their configured external tool.
- Nine identity tests include the independently published RFC 9964 Appendix A.1
  vector, valid PQC/RSA/EC credentials, algorithm/key mismatch rejection,
  audience/issuer/time/MFA checks, classical retirement on reload, rejected
  unusable key refresh, and strict access-token claims.
- Strict all-targets/all-features Clippy, formatting and diff checks passed.
- Linux live matrices passed for ML-DSA-87 authentication with both ChaCha storage
  and AES storage, and RS256 authentication with ChaCha storage. Each matrix ran
  Python, TypeScript, Go, Rust, WASM and Java, with 72 cross-language signature
  checks, 144 decryption checks and 330 inspected customer requests. Credential
  replacement/revocation, operator key lifecycle and sealed-state checks passed;
  no observed document plaintext uploads. The AES/PQC matrix additionally checked
  the operator CLI authenticating with its full-size JWT.
- All six SDKs and the operator CLI now accept credentials up to 16384 bytes.
  The test-only issuer example supplies disposable ML-DSA JWTs; no issuer private
  keys are added to the production service or deployment.

Logs for this local run are `/tmp/keyloom-jwt-default-final.log`,
`/tmp/keyloom-jwt-all-final.log`, `/tmp/keyloom-jwt-tests.log`,
`/tmp/keyloom-jwt-clippy.log`, `/tmp/keyloom-pqc-jwt-sdk-live.log`, and
`/tmp/keyloom-pqc-jwt-aes-sdk-live.log`.

## FAPI 2.0 standards review — 2026-12-20

The review used the final OpenID FAPI 2.0 Security Profile and RFCs 7519, 8725,
9068 and 9964. All algorithms enforce required identity/audience/time claims;
`at+jwt` always requires `client_id` and `jti`. Provider settings can require
`at+jwt`, scopes and an exact authentication context. A signed claim does not
replace local authorization policy.

This is **not FAPI conformance validation**. The resource server still lacks
mTLS/DPoP sender-constraint enforcement and has no OAuth authorization-server or
browser client flow. Tokens with any `cnf` claim are rejected because the binding
cannot yet be enforced. Enabling PQC JWT verification is also not an end-to-end
PQC or production security qualification.

## JWT claim contract review — 2026-12-20

`identity.md` is the identity requirements reference, with header requirements,
a claim/type/validation table, provider settings, illustrative human and workload
payloads, custody/offboarding and credential-renewal requirements. Full FAPI 2.0
work remains deferred.

This review tightens optional known claims to reject explicit nulls, checks OAuth
scope syntax even without required scopes, rejects unusable scope/assurance
settings, requires `nbf < exp`, and prevents human `auth_time` being later than
`iat` beyond the five-second clock tolerance. Both RFC 9068 type forms (`at+jwt`
and `application/at+jwt`) receive the same mandatory access-token claim checks.
The projected-token example now reads one byte beyond the full 16384-byte limit
so oversized credentials are rejected rather than truncated.

The all-features suite passed 103 tests, with the same four external-OpenSSL
checks ignored. The final focused identity suite passed all ten tests and strict
all-targets/all-features Clippy passed. New claim-contract cases run against
ML-DSA-87, RS256, ES256 and ES384: missing/null/duplicate known claims, invalid
claim types and numeric dates, audience arrays, scope syntax and case, required
assurance, access-token identifiers, sender-binding rejection, and human MFA /
authentication timing. Logs: `/tmp/keyloom-jwt-claims-all.log`,
`/tmp/keyloom-jwt-claims-tests.log`, `/tmp/keyloom-jwt-claims-clippy.log`.

## Integrated Raft storage and leadership — 2026-12-20

Implemented fixed three-/five-voter integrated storage with TiKV Raft, durable
terms/votes/logs, majority commitment, an atomic SQLite state machine and applied
index, snapshots/compaction, pinned mutual TLS, leader-only customer admission and
per-node manual unsealing. Mutation planning uses an isolated encrypted-data image;
usage reservations reach consensus before encryption. Raft state includes encrypted
hierarchies, records, denials and durable maintenance receipts. Shares and plaintext
application keyrings are not replicated.

Identity policy digests and denials synchronize from committed state. Cache views
carry applied-index fences so delayed background/status views cannot undo newer
revocations, enables or role-policy changes. A local independent read connection
keeps operator status/sealing separate from private-worker admission. Replicated
storage rotation retires stale resident keyrings; a reachable, current unsealed
standby can receive leadership when the active node is sealed.

Verified checks:

- Native default tests: 102 passed. Native all-features tests: 109 passed. Strict
  all-targets/all-features Clippy, formatting and diff checks passed.
- Linux ARM64 Docker test target: 112 passed. The same four configured-external-
  OpenSSL interoperability checks remain ignored; these are not counted as passed.
- Five Raft unit/integration cases exercised actual three-node TLS groups:
  majority persistence and pre-unsealed failover; minority rejection; live network
  isolation while the majority elects/commits; reconciliation after healing;
  disconnected-replica snapshot recovery after rekey/rotation; sealed-leader
  handover; rejected direct local writes; missing-voting-state refusal; duplicate
  membership/certificate rejection; and overlapping certificate-pin configuration
  acceptance (not a complete production PKI renewal qualification).
- The full six-SDK matrix passed on three real Linux service processes for both
  default ChaCha storage and explicit AES storage, authenticated with ML-DSA-87
  JWTs. Each run checked 72 cross-language signatures, 144 cross-language decryptions,
  330 inspected customer requests, two forced leader kills, restart/catch-up,
  storage rotation, verified rekey, old-share rejection, replicated token revocation,
  refreshed token getters, operator CLI authentication and per-node sealed handling.
  Python, TypeScript, Go, Rust, WASM and Java passed; no observed document plaintext
  uploads. The fixture updates its routing alias to the elected leader; automatic
  customer routing is not a new SDK or service feature.
- An additional three-process Linux check enabled production memory hardening and
  execution confinement, without the development bypass, using memory-lock
  capability and allowance. Sign/verify, two forced failovers, restart/catch-up and
  replicated revocation passed. This ran in the SDK runner, not a production
  Kubernetes deployment.
- Scratch-container standalone regressions passed for both storage ciphers,
  including non-root/read-only operation, zero effective capabilities, no-new-
  privileges, execution confinement, locked memory, rotation/rekey, resealing,
  graceful restart and SIGKILL restart. The local production image is
  `pqc-service:raft`; the Linux test target is `pqc-service:raft-tests`.

Local evidence: `/tmp/keyloom-raft-default-final.log`,
`/tmp/keyloom-raft-native-final.log`, `/tmp/keyloom-raft-clippy-final.log`,
`/tmp/keyloom-raft-linux-final.log`, `/tmp/keyloom-raft-partition-final.log`,
`/tmp/keyloom-raft-sdk-final.log`, `/tmp/keyloom-raft-hardened-processes.log`,
`/tmp/keyloom-raft-container-chacha.log` and
`/tmp/keyloom-raft-container-aes.log`.

The mode is an initial bounded implementation: static three/five voters,
8190-page SQLite state capacity (just under 32 MiB), bounded whole-image snapshots,
and externally arranged leader routing. Online voter replacement, lost-PVC
recovery, dynamic catalog/client-policy transitions, complete backup/restore,
capacity qualification, independent review and production orchestration remain.
Passing these checks does not establish production HA qualification. See [Raft operations and limits](raft.md) and
[the configuration example](../config/raft.example.json).

## Machine-signed Raft artifact checkpoint (2026-12-21)

Implemented explicit per-node ML-DSA-87 machine identities independent of the
manual-unseal hierarchy. Complete replicated SQL proposals bind command identity
and logical version. Persisted entries (including no-ops) and snapshots carry
purpose-separated signed capsules. Startup/replay and snapshot staging reject
altered artifacts before SQL execution or SQLite snapshot parsing. Retired keys
have bounded historical verification and cannot authorize new mutations.

Engineering evidence for this checkpoint:

- Native all-feature regression: 134 passed; four optional external OpenSSL
  checks ignored. The subsequently added offline provisioning integration test
  passed separately (one test). Evidence: `/tmp/keyloom-machine-all-tests.log`
  and `/tmp/keyloom-machine-cli-tests.log`.
- Linux ARM64 all-feature regression: 138 passed, including the new provisioning
  check; four optional external OpenSSL checks ignored.
  Evidence: `/tmp/keyloom-machine-linux.log`.
- Strict all-target/all-feature Clippy, formatting and diff checks passed.
  Evidence: `/tmp/keyloom-machine-clippy.log`.
- Negative checks cover scope/node/purpose/sequence/content substitution,
  retired-key authority, file permissions and symlinks, altered persisted log
  entries, unsigned/altered SQL proposals, and snapshot content/metadata changes
  rejected before staging. Provisioning checks cover no overwrite, private file
  modes, scope/duplicate rejection and no private key in stdout.

These checks establish bounded artifact authentication, not complete logical
state protection. Live database/schema manifests, protected audit payloads and
external delivery remain incomplete. A signed snapshot does not independently
validate the producer's live database. Whole-installation valid rollback remains
outside this boundary. Deployment instructions are in `raft.md`; QA steps are
in `qa-handoff.md`. Use fresh development Raft state with explicit provisioned
credentials. No production-readiness claim is made.

The machine-signing checkpoint also passed both Linux hardened three-node
six-SDK live matrices (ChaCha20-Poly1305 and AES-256-GCM). Each matrix exercised
72 cross-language signature checks, 144 decryption checks, two forced leader
failovers, storage rotation, verified rekeying, old-share rejection, replacement
unseal, credential revocation/refresh and sealed-state handling. The fixture
inspected 330 customer requests per mode and observed no document plaintext
uploads. Both hardened three-node authorization-recovery drills passed, including
operator lockout, durable receipts, revocation preservation, grant replay
rejection, minority cancellation/expiry and preservation of customer keys.
Evidence: `/tmp/keyloom-machine-sdk.log`. These runs precede the subsequent
schema-enforcement changes, which require their own regression evidence.

## Code-defined application schema checkpoint (2026-12-21)

Centralized the expected standalone and clustered application schema in code.
Startup validates object types, names, definitions, indexes and constraints
before querying policy/profile state. Runtime Store access, transaction planning,
committed Raft application, recovery reads and snapshot production/installation
also validate the schema. Unrecognized views, triggers, indexes and constraints
fail closed. Missing objects in an existing database are not repaired implicitly;
an existing nonempty SQLite file whose objects were all removed is not genesis.

A received snapshot is signature-checked before staging and its SQLite schema
and applied position are validated in a pinned read transaction before durable
log/snapshot replacement. Correctly signed but structurally altered images are
rejected and their temporary staging file is removed. Existing cached snapshots
are checked on restart even when the local application is already caught up.

Failure tests now use explicit `test-faults` harness hooks instead of installing
untrusted main-schema triggers. Rejected writes abort their transactions, including
when a caller ignores an injected statement error and attempts commit. Normal
service builds omit this feature; it has no remote API or configuration switch.

Evidence:

- Native all-feature regression: 140 passed, four optional external OpenSSL
  checks ignored (`/tmp/keyloom-schema-native.log`).
- Native default-feature regression: 122 passed, four optional external OpenSSL
  checks ignored (`/tmp/keyloom-schema-default.log`).
- Linux ARM64 all-feature regression: 143 passed, four optional external OpenSSL
  checks ignored (test portion of `/tmp/keyloom-schema-linux-sdk.log`).
- After adding the existing-empty-schema guard and bounding schema field reads,
  the focused final schema suite passed all three tests natively and on Linux
  (`/tmp/keyloom-schema-focused-final.log`,
  `/tmp/keyloom-schema-linux-focused.log`).
- Strict all-target/all-feature Clippy, formatting and diff checks passed
  (`/tmp/keyloom-schema-clippy-final.log`).

Structural validation is not a cryptographic manifest over live rows. Changes
to recognized denial rows, policy counters, audit events and other logical state
still need the planned signed-state and confidentiality protections. This
checkpoint does not complete milestone 1 or establish production readiness.

The schema checkpoint's two hardened six-SDK live matrices passed (both storage
ciphers), with 72 cross-language signature checks, 144 decryption checks and 330
inspected customer requests per mode, no observed document plaintext uploads,
forced failover, key lifecycle, credential refresh and sealed-state handling.
Evidence is in the live-matrix portion of `/tmp/keyloom-schema-linux-sdk.log`.
That combined run subsequently stopped on a 503 seal response during the AES
recovery drill, so the entire combined command is not recorded as passed.

The recovery fixture previously assumed every handover seal returned HTTP 200.
It now permits a 503 only while positively confirming sealed state, a nonfaulted
consensus worker and denied customer admission. Other errors still fail the
fixture. Its summary separately reports nondurable handover-seal completions;
these are not reported as successful durable audits. Both hardened recovery
drills then passed (`/tmp/keyloom-schema-recovery-final.log`). The subsequent
explicit process fallback described below has its own evidence.

## Signed-state primitives and public-only verification (2026-12-21)

The internal manifest engine passed eight focused tests natively and on Linux
(`/tmp/keyloom-state-tests.log`, `/tmp/keyloom-state-linux.log`). Checks cover
modification/omission across every planned logical table, counters and allocator
state, receipt ordering, head/view substitution, scope/key/purpose binding,
predecessor/result matching, optimistic stale transitions, rollback and bounded
content. The head and content format is described in `logical-state-design.md`.

Machine verification now has an explicitly scoped public-only trust context;
loading it does not open or require a private-key file. Tests verify ordinary
proofs and bounded historical retired-key proofs with that context, while
rejecting current authority for retired keys and mismatched scope/content.
The final Linux all-feature library suite passed 37 tests
(`/tmp/keyloom-state-linux-final.log`); native library checks passed 36 default-
feature tests (`/tmp/keyloom-public-trust-tests.log`).

These are internal building blocks. Serving constructors, pinned read guards,
local/replicated transaction boundaries, sealed admission, recovery and snapshot
paths have not yet been connected to signed live-state manifests. The current
serving layout retains its earlier structural and key-record protections. No
complete live-row protection or confidentiality claim follows from these tests.

## Seal audit failure fallback (2026-12-21)

The service now emits an explicitly nondurable, redacted process event if a seal
completion audit fails after keys have been cleared. The HTTP error remains;
the event is not a durable-audit success. A deterministic process-level test
removes the audit table, verifies the seal request reports failure, confirms
sealed status and a still-running process, and checks the fallback event omits
caller identity, credentials and shares. This passed natively and on Linux
(`/tmp/keyloom-seal-fallback-process.log`, process-test portion of
`/tmp/keyloom-state-recovery-final.log`). The existing injected audit-failure
lifecycle check also passed (`/tmp/keyloom-seal-audit-test.log`).

Operational handling is documented in `monitoring.md`. Protected external audit
delivery and durable acknowledgement remain unfinished. Strict all-target/all-
feature Clippy passed (`/tmp/keyloom-state-final-clippy.log`).

The native all-feature regression at the public-verification checkpoint passed
150 tests with four optional external OpenSSL checks ignored
(`/tmp/keyloom-state-regression-final.log`). The additional process-level seal
fallback case was then validated separately on both native and Linux builds as
described above. Formatting, fixture syntax and diff checks passed.

Both hardened three-node recovery drills also passed with the explicit process
fallback and strengthened handover verification
(`/tmp/keyloom-state-recovery-final.log`, both cipher summaries). These runs
observed zero nondurable handover-seal completions; the forced audit-outage
process test independently exercised the fallback branch.

## Signed live-state transaction integration (2026-12-21)

The earlier internal-engine checkpoint is now superseded: signed manifests are
connected to serving Store constructors, pinned protected reads, local writes,
Raft proposals/application, independent identity snapshots, readiness, snapshot
production/installation and public-only offline recovery. All constructors require
explicit machine context; standalone/development server startup also requires it.
There is no unsigned compatibility fallback. Older development layouts need a
fresh disposable data directory.

New-store genesis precedes profile installation; existing state verifies before
policy/profile reads. Unchanged sealed restart retains the exact signed head.
A scope anchor in the existing lock file refuses implicit genesis after a missing
or truncated database while that anchor is retained. Complete valid installation
rollback and trusted-host compromise remain excluded. The anchor is not a
monotonic checkpoint and must not be deleted to force initialization.

Replicated proposals bind both optimistic application version and signed logical
predecessor/result. A pinned source snapshot is verified before staging, and its
read lock is released before consensus waits. Committed application verifies its
predecessor before SQL and accepts only the exact signed result atomically.
Stale version/predecessor proposals conflict without faulting healthy consensus.
Bootstrap accepts only fresh profile-only state and refuses an existing signed
cluster store with missing voting metadata, even with the bootstrap flag. The
cluster manifest now binds schema digest and signed-state format as well as
trusted configuration. Snapshot producers verify source rows; receivers verify
staged rows before durable log/application replacement.

New integration checks exercise modification/omission of profiles, denials,
usage/retirement flags, receipts, audit rows, sequence allocators and inventory.
They confirm failed writes/recovery/restart do not bless tampered state; missing
heads are not regenerated; unchanged startup is stable; retained anchors reject
database loss/truncation; public-only recovery works with the disposable machine
private file removed; and readiness fails promptly under an external SQLite lock
or when resident keys disagree with the signed storage policy. Fixture-only budget
mutations now use authenticated test transactions; raw tampering is rejected
before consuming additional usage. There is no production endpoint for these
`test-faults` hooks.

Completed evidence:

- Native all-feature regression: 160 passed, four optional external OpenSSL
  checks ignored (`/tmp/keyloom-state-final-native.log`).
- Native default-feature regression: 135 passed, four optional external OpenSSL
  checks ignored (`/tmp/keyloom-state-final-default.log`).
- Strict all-target/all-feature Clippy passed (`/tmp/keyloom-state-final-clippy.log`).
  Formatting, diff, fixture syntax and configuration JSON checks passed.
- Focused public-only CLI recovery passed after removing its machine private-key
  file (`/tmp/keyloom-state-public-recovery.log`). Both readiness regressions
  passed (`/tmp/keyloom-state-readiness-final.log`). The new bootstrap check
  passed (`/tmp/keyloom-state-bootstrap.log`).
- The development initializer was executed in an isolated temporary directory;
  its service/dev/public-verification configurations share the generated scope,
  private files have mode 0600, and the verification configuration has no private
  key path. Existing local user state was not touched.

An initial Linux integration run passed its 159-test regression checkpoint and
all six SDK production/cross-verification phases, then stopped at an assumed
HTTP-200 final seal. The fixture now checks sealed state independently, rejects
non-audit errors/consensus faults, requires an explicit redacted fallback for any
503 completion, and reports nondurable seal counts separately. That failed
combined command is not counted as a passed matrix. Final Linux regression,
both-cipher six-SDK matrices and hardened recovery drills are being rerun in
`/tmp/keyloom-state-final-linux-sdk.log`; their completion is not claimed here.

This implements live-state integrity, not database-wide confidentiality. Profile
text, audit payloads and minimal indexes retain their stated visibility. Encrypted
external audit, retention/acknowledgements, machine trust rollover, larger cluster
operations, rotation-time standby readiness and the remaining roadmap milestones
remain unfinished. Capacity qualification and independent security review are
not established by these engineering checks.
# Completed validation checkpoint

The final signed-state validation run completed successfully. Linux all-feature
tests passed (163 passed; four optional external-tool checks ignored). Both
ChaCha20-Poly1305 and AES-256-GCM passed the six-SDK live matrix, including
72 cross-language signature checks and 144 decryption checks per mode, two
forced leader failovers, rekeying, storage rotation, credential refresh and
revocation, and sealed-state handling. Inspection of 330 customer requests per
mode found no document plaintext uploads within that test scope.

The hardened three-node authorization-recovery drill also passed in both modes:
quorum recovery, preserved revocations and customer keys, durable recovery
receipts, replay rejection, minority cancellation or expiry, and two forced
failovers. Each matrix and recovery drill observed one seal completion whose
audit was unavailable. The fixture independently confirmed sealing and the
redacted process fallback; this is **not** successful durable audit delivery.

Subsequent audit-envelope and standalone-mode guard changes passed the native
all-feature suite (170 passed; four optional checks ignored), 46 Linux library
tests, two explicit audit CLI tests, focused cluster-mode unit and process
tests, and strict lint checks. The earlier live matrix predates these subsequent
changes; it must not be described as their full end-to-end validation.

Audit recipient provisioning and authenticated offline decryption are available
building blocks. At that checkpoint, service audit persistence was still plaintext with signed-state
integrity protection. Runtime encryption, durable external delivery,
acknowledgements, retention, and disconnected-node audit handling remain pending.
These results establish a development checkpoint, not whole-roadmap completion
or production qualification.
# Encrypted audit transaction writer checkpoint

The internal encrypted append path passed all 51 library tests on native macOS
and Linux, with all features enabled. Strict lint checks across all targets and
features passed. Formatting and whitespace checks also passed.

New checks cover both storage ciphers, recipient-only decryption, producer
redaction, retained sequences after pruning, sequence exhaustion, and rollback
of a paired state change after invalid events or an injected audit failure.
A three-node test confirms identical origin-authenticated encrypted events on
all replicas and absence of the test actor/token markers in their application
database and replicated-log files. These marker checks establish the stated
test cases; they are not a general proof of confidentiality.

The writer encrypts before SQL preparation and replicated statement capture.
This checkpoint does not connect existing service audit producers, pin recipient
policy, implement delivery or acknowledgements, or qualify retention. At that checkpoint, runtime
audit persistence remained plaintext pending that integration.
# Runtime encrypted audit integration checkpoint

Runtime producers now route audit events through the encrypted transaction
writer. The schema includes a signed `audit_policy` row binding recipient,
envelope version and cipher. Public recipient configuration is mandatory;
startup, protected access, append planning and readiness reject policy mismatch.
Raft manifests bind the recipient fingerprint, and fresh cluster bootstrap
permits only the agreed initial profiles and audit policy. This breaks earlier
development schemas and configurations; there is no plaintext conversion.

The 126 native integration checks passed, with four optional external-tool
checks ignored. These include two new runtime tests covering both ciphers,
sealed-state encryption, redaction after recipient decryption, restart,
recipient/cipher mismatch and policy tampering. Strict all-target/all-feature
lint checks passed. Formatting, whitespace and Python fixture syntax checks
passed. The documented development initializer was exercised in a disposable
short-path directory through sealed startup, encrypted shutdown audit and
offline decryption using the separately stored recipient private key.

Initial broad runs exposed a test allocator statement rejected by an overly
broad raw-audit guard. The guard was corrected to distinguish mutation targets
from allocator values; the exhaustion test then passed. Earlier failed broad
runs are not counted as passes. The subsequent clean full native regression
passed: 177 tests, with four optional external-tool checks ignored. The clean
Linux regression also passed: 180 tests, with four optional external-tool checks
ignored. Initial SDK launcher attempts used the wrong Python environment or an
older installed SDK copy; those are not matrix passes. The corrected prepared
interpreter with the current checkout on PYTHONPATH is running both six-SDK
storage-mode matrices and hardened recovery drills. Record terminal outcomes
before claiming those gates passed. Its service binaries predate the subsequent
customer-mutation atomicity changes.

External delivery, durable acknowledgements, retention, disconnected-node denial
handling, recipient rollover and customer-key mutation/completion-audit atomicity
remain pending. Existing identity, recovery and key-maintenance completion events
retain their transaction boundaries. This checkpoint does not complete the
audit milestone or the full capability roadmap.
# Customer mutation/audit atomicity checkpoint

Creation, rotation, public-only registration, disable and deletion now append
successful encrypted completion events within the key/inventory transaction.
Direct Store mutations also emit a service completion. Request-local context
binds tenant and operation, records the new key and predecessor for replacement,
and suppresses duplicate post-commit success audits. Failed mutation requests use
`request_failed`; this does not assert rollback of an uncertain consensus commit.
Encryption-use reservations deliberately remain consumed on failure.

Native focused checks passed: 38 integration tests across security, privacy,
migration and runtime audit, plus the new three-node paired mutation/audit
failure test. Targeted completion-append failures cover every customer mutation
under both ciphers, compare retained record contents, verify consumed-use
accounting, and require exactly one completion after success. Registration retry
with the same public key proves a failed append left no duplicate-fingerprint
reservation. Migration assertions include its newly required service mutation
audits rather than suppressing them. Strict lint checks passed.

The full native regression passed: 180 tests, with four optional external-tool
checks ignored. Linux/SDK validation of this newer code
must follow the earlier audit-runtime SDK/recovery run without replacing its
live executable. The earlier passing Linux regression and currently running
matrix must not be attributed to these newer atomicity changes.

External audit delivery, acknowledgements, retention, disconnected-node denial
handling, recipient rollover, and explicit customer-request idempotency or
receipt lookup remain unfinished. Operator-assisted reconciliation is documented
for ambiguous outcomes. This is an engineering checkpoint, not completion of the
full capability roadmap.


# Audit delivery protocol checkpoint and matrix follow-up

Five focused native protocol tests passed, with strict all-target/all-feature
lint checks. Tests cover an active node forwarding another node's event, exact
nonce/request/reference/database binding, counter floors, freshness and bounds,
unknown fields, wrong purposes and scopes, and retired keys. The retirement case
first verifies retained historical signatures, then confirms they cannot authorize
fresh delivery or acknowledgement. These are library protocol checks; durable
receiver storage, TLS, source delivery cursors and retention remain unimplemented.
The engineering contract is in `audit-delivery-design.md`.

The earlier encrypted-runtime SDK run used its prepared interpreter and current
Python source. All six producer phases, storage rotation/rekey, two forced leader
failovers and credential revocation/refresh progressed. Python's subsequent live
verification phase failed with a transport error. This run is not a passed matrix,
and no later cipher or recovery step in that chained command is counted as run.
The fixture now collects bounded, redacted diagnostics for request timing, node
process state, audit sizes and Raft status. A fresh run with the newer atomicity
service binary is investigating the failure. It must reach a terminal result
before SDK, Linux atomicity, or hardened recovery gates are marked complete.
# Durable receiver archive checkpoint

The receiver archive library now explicitly creates or opens protected state,
authenticates current delivery authority and historical event origin, and commits
encrypted envelopes, first-request provenance, archive indexes and a signed
inventory before returning a nonce-bound receipt. Duplicate events retain one
record; conflicting identities fail. Receiver-counter floors, archive identity,
schema and complete inventory are checked. Filesystem custody includes immutable
anchors, inode continuity, single links, permissions and size limits. SQLite
value/statement limits bound malformed persisted rows.

Eight focused native receiver tests passed, including both ciphers, restart/lost
reply, full-width unsigned node IDs, deduplication, conflicts, capacity and counter
exhaustion, expired requests, state/schema/anchor tampering, oversized rows and a
real SQLite commit failure followed by a clean retry. Strict lint checks passed.
The full native all-feature suite passed 193 tests, and the Linux regression
phase passed 196 tests; four optional external-tool checks were ignored on each.
These totals cover the current protocol and archive changes. Setup, scope and
limits are documented in `audit-receiver.md`. There is no network receiver,
source publishing cursor or automatic pruning yet.

The instrumented debug SDK rerun failed: recent upstream calls took about
8–10 seconds and one decapsulation exceeded the unchanged 10-second proxy
deadline. The active stores had roughly 6 MiB of audit events; the two surviving
processes remained alive with modest resident memory. The intentionally killed
old leader is not counted as a new failure. Operator status diagnostics were
unavailable, so these observations do not establish that every cluster-health
condition was satisfactory. The run remains a failed matrix.

An optimized production-build comparison is running with identical request
coverage, deadlines and integrity verification, explicit service hardening,
current SDK Python source, and normal credential renewal at phase/ceremony
boundaries. Human/workload token lifetimes and the revoked shared producer-token
check are unchanged. The release build completed and the previously failing
Python verification phase passed, followed by TypeScript verification. This is
not yet a whole-matrix or both-mode pass; record terminal outcomes for the
remaining SDKs and recovery drills. Full-inventory performance qualification,
durable network delivery and the other roadmap milestones remain unfinished.


The optimized hardened ChaCha service subsequently completed the entire six-SDK
matrix: 72 cross-language signature checks, 144 decryption checks, 330 inspected
customer requests, two forced leader failovers, rekey/rotation, credential refresh
and sealed-state handling passed. No document plaintext uploads were observed in
that inspection scope. One sealing completion lacked durable audit and was
accepted only after independent sealed-state verification and a matching redacted
fallback; it is not durable audit delivery. The debug transport failure did not
recur in this production-build run. The AES matrix has started; its result and
both hardened recovery drills remain pending. This is not yet a passed full
multi-mode chain or capacity qualification.


# Completed production-build audit integration validation

The optimized, hardened service completed both six-SDK matrices: default ChaCha
and explicit AES. Each mode passed 72 cross-language signature checks, 144
cross-language decryption checks, 330 inspected customer requests, two forced
leader failovers, key maintenance, credential refresh and sealed-state handling.
No document plaintext uploads were observed in that inspection scope. Each mode
recorded one nondurable seal completion, independently verified as sealed with
the required redacted fallback; neither is durable external audit success.
Both hardened three-node recovery drills also passed, including lockout recovery,
preserved revocations/customer keys, durable receipts, replay rejection, two
failovers and minority cancellation/expiry. Their handover-seal audit-unavailable
counts were zero. The combined command exited successfully. This validates the
earlier archive/atomicity checkpoint; the subsequent TLS receiver changes are
qualified separately below. The debug deadline failure remains recorded.

# TLS audit receiver checkpoint

Implemented TLS 1.3 mutual authentication with CA/name validation, explicit leaf
pins, ALPN and certificate-to-current-sender binding. Early data/resumption are
disabled. Frames, concurrent connections, completed-task bookkeeping and deadlines
are bounded. Timed-out blocking archive work retains its resource permit until
completion and graceful shutdown drains it. Transport counters distinguish
committed archive receipts from responses written; neither substitutes for a
verified source cursor.

Eight focused native transport tests passed, including absent/wrong client
certificates, wrong server identity, mismatched certificate/application node,
untrusted receipt authority despite valid TLS, malformed/oversized frames,
restart/retry and timeout/capacity behavior. The explicit process test passed
initialization, TLS delivery, SIGTERM drain and restart without duplicate events.
A filtered combined command ran zero process tests and is not counted for that
claim; the subsequent explicit process command ran the test successfully.

The full native all-feature run passed 202 tests, and Linux passed 205; four
optional external-tool checks were ignored on each. These broad runs preceded
the final completed-task admission bound; the eight focused transport checks and
strict lint were rerun afterward. The Linux release receiver process test then
passed with memory protection/execution confinement required and no development
bypass. All current-target lint, formatting and whitespace checks passed.

The dedicated scratch image built successfully. A separate smoke check started
it as UID/GID 65532 with a read-only root filesystem, read-only receiver-only
credentials, writable private archive volume, dropped capabilities except
IPC_LOCK, unlimited memory-lock allowance and no-new-privileges. It initialized,
reported its listener, drained/exited zero on SIGTERM, reopened the persistent
archive without initialization and again exited zero. This image check exercised
startup/restart, not event transmission; end-to-end transmission was checked by
the separate native/Linux process tests. Disposable containers and credential/
data volumes were removed. Task-local buildx state was used because the default
host builder activity directory was not writable in this environment.

Setup and limits are in `audit-receiver.md` and the example configuration. The
source outbox, publishing cursor, retries, local-denial handling and retention
remain unfinished; starting the receiver alone does not forward source events.
This checkpoint does not establish capacity qualification, production readiness
or completion of the broader roadmap.

## Source delivery checkpoint core

The source now exposes explicit receiver provisioning, verified contiguous pending
reads and atomic receipt/cursor commits. Receiver scope, verification-roster
fingerprint and independently provisioned archive database ID are pinned in the
signed source state. Pending reads release the database before network work;
receipt commits compare the expected cursor and exact retained event. The cursor
table participates in the authoritative schema and signed inventory, and generic
audit SQL cannot modify it. This development schema requires fresh disposable
databases; no migration is supplied.

Focused native checks passed for both storage ciphers, sealed-state use, restart,
lost-response retry preparation, changed receipt/request, stale publisher,
contiguous ordering, receiver reset, replacement receiver trust under the same
scope, cursor tampering and forbidden raw cursor writes. A three-node test passed
receipt/cursor replication while customer keys remained sealed and rejected
follower publishing. The extended partition test passed rejection of pending
reads on the isolated former leader and forwarding of the original event by the
new majority leader, followed by a committed receipt.

A broad native all-feature run passed 205 tests with four optional checks ignored.
It preceded the final receiver-roster pin and added cluster assertions; focused
delivery, source cursor, raw-write guard and partition checks cover those changes
separately. Linux focused checks passed two source cursor tests and seven delivery
message/cursor tests. Strict lint, formatting and whitespace checks passed. This
checkpoint did not rerun the six-SDK live matrices or qualify source-to-receiver
automatic forwarding.

The source APIs are library integration points. No background sender, service
configuration, retry/backoff scheduler, pruning or bounded local-denial outbox is
connected yet. An archive receipt alone is not a committed source checkpoint;
provisioning or starting a receiver does not enable forwarding. Operator-facing
setup and remaining integration requirements are in `audit-delivery-design.md`.

## Configured automatic audit publisher

The service now accepts an optional `audit_delivery_file`. Credentials and TLS
configuration are loaded before runtime workers/execution confinement. The
receiver roster, archive ID, endpoint, server pins and scheduling values enter the
cluster policy. Standalone startup explicitly pins the source checkpoint; later
startup rejects removal or redirection of its receiver policy. A configured
cluster publisher waits for eligible leadership and uses the fresh majority
barriers and leader-only checkpoint commits already required by Store APIs.

One worker processes one request at a time with bounded batches and capped
exponential retry delay. It awaits blocking source work and drains an in-flight
network/commit attempt on shutdown. Poll/backoff waits are interruptible. Receipt
verification and source commit have separate counters. An unexpected worker exit
causes service shutdown/sealing. Cursor and latest-receipt fields reserve fixed
4096/16384-byte footprints at provisioning, enforced by the authoritative schema.
This is another incompatible development format, without migration.

The runtime test passed on native and Linux for both ciphers. It exercised a
receiver outage with queued events, ordered retry, exact source receipt commits,
restart from the persisted checkpoint, loading an idle checkpoint, prompt shutdown
from a long idle poll, ciphertext-only persistence, actual source-service
configuration/delivery, graceful source shutdown and rejection of a restart with
delivery disabled. The receiver process test also passed on Linux with its
verified archive ID now included in the listening log.

The stable native broad all-feature run passed 207 tests with four optional
external-tool checks ignored. The stable Linux broad run passed 210 tests, also
with four optional checks ignored. An earlier broad run was invalidated by rebuilding
schema-dependent binaries during that run: three CLI checks rejected older test
fixtures. That run is not counted as a pass. The stable rerun rebuilt all targets
consistently and passed those checks. Strict current-target lint, formatting,
example JSON and whitespace checks passed.

The additional automatic-publisher cluster test passed on native and Linux. It kept all
customer keys sealed, stopped the receiver, queued an event on the old leader,
stopped that leader, elected a replacement and restarted the same receiver
archive. The replacement publisher forwarded the old node's original event using
its own current machine/TLS identity, and committed the contiguous receipt.
Receiver first-request provenance verified the original event node and replacement
delivery node separately. This additional test was run separately from the 207
native broad-test count or the 210 Linux broad-test count.

Setup, statistics and limitations are documented in `audit-publisher.md`, linked
from the receiver, audit, operations and QA guides. This checkpoint does not add
pruning, configurable queue quotas, numeric backlog APIs, bounded local-denial
aggregation, receiver retention or trust rollover. The six-SDK live matrices,
hardened-container delivery and capacity qualification were not rerun here.

## Bounded source outbox, acknowledged retention and private queue status

Source audit insertion now enforces pending event/serialized-envelope byte
limits before commit. Defaults apply without a publisher; explicitly configured
limits are pinned in its signed checkpoint and shared cluster policy. A receipt
commit retains only the newest acknowledged suffix fitting both retention
bounds, deletes the older prefix, advances `pruned_through` and stores the exact
receipt/cursor in one signed transaction. The allocator survives an empty audit
table. Queue/receipt/prune state remains readable with customer keys sealed.

Focused checks passed under both ciphers for count and byte exhaustion, customer
mutation rollback, no sequence allocation after rejection, retained count/byte
limits, no unacknowledged deletion, immutable limits on restart, sequence
continuity after complete acknowledged pruning, and receipt-commit failure after
deletion. The latter preserved the prior rows/checkpoint and accepted an exact
retry after the injected failure was removed. Reserved key-encryption uses are
still consumed independently of a rejected completion audit.

Private `GET /v1/system/audit` and `pqc-control audit-status` expose verified local
queue counts/bytes, delivery and prune watermarks, oldest pending age and
conservative maximum-envelope headroom. The endpoint requires operator status
authorization, stays local during a minority and uses a separate one-worker
permit retained through HTTP cancellation. Tests passed operator authentication,
no queue mutation/plaintext disclosure, rejection of concurrent blocked audit
reads and continued liveness. Full-queue readiness is unavailable while resident
keys can remain unsealed; publishing can restore headroom without human unsealing.

The automatic Raft publisher test now retains one acknowledged event and verifies
that source pruning remains committed across receiver outage and leader handover,
while the receiver retains both original events and their forwarding provenance.
The real source-process test uses zero acknowledged source retention and checks
the private CLI reports the advanced receipt and prune watermarks.

Linux process validation first caught a strict CLI parser still limited to
lifecycle replies. It was extended with typed queue/snapshot fields while keeping
unknown-field rejection; the subsequent focused native process run passed.
A later Linux broad attempt hit an existing fixture startup port-reservation
race before the affected node bound its listener. The focused partition check
passed. Fixture initialization now transfers each still-reserved socket directly
to its actual TLS node listener; ordinary production startup still binds its
configured address normally. Those failed runs are not counted as broad passes.

The stable native broad run passed 212 tests and Linux passed 215, each with four
optional external checks ignored. Strict lint, formatting, JSON/schema references
and guide-link checks passed. Python fixture files compile successfully.

The first hardened live attempt used the prior fixture without a receiver and
reached 8380764 pending bytes: Go verification then received HTTP 503. That run is
not a passing matrix; it confirmed why continuous operation requires delivery.
The fixture now provisions independent local receiver credentials/TLS and source
publisher settings by default in both standalone and Raft modes, retaining the
unchanged 8 MiB pending limit and 64-event/512 KiB source retained-tail limits.

A receiver-backed attempt passed all six customer runtime phases but missed its
initial 180-second final-drain deadline. It is not counted as a full passed
matrix. The functional wait now allows up to 900 seconds for a progressing bounded
backlog, reports counts every 30 seconds and fails after 60 seconds without receipt
progress. No per-request deadline, source quota or required final condition was
relaxed. This wait is not a capacity/recovery-time service objective.

The subsequent hardened ChaCha20 run passed all six SDKs, including WebAssembly,
72 cross-language signature checks, 144 decryption checks, two forced leader losses,
rotation/rekey and sealed-state checks. All 1571 observed workload audit events
were acknowledged before teardown; 1516 were pruned and the retained tail was
55 events/521070 bytes. Its 330 inspected customer requests showed no document
plaintext uploads within that inspection scope, and no nondurable seal fallback
was required. The equivalent AES-GCM run also passed all six runtimes and the
same 72 signature/144 decryption/330 inspected-request checks, two forced leader
losses and lifecycle/credential checks. Its 1572 committed workload audit events
were acknowledged, 1517 pruned, and 55 events/520944 bytes retained. One AES seal
request exercised key removal with an explicit nondurable audit fallback; that
fallback is not claimed as an external durable acknowledgement. Final source
shutdown events happen after the workload drain observation and are not included
in its all-committed-workload-events-acknowledged claim. The combined optimized
Linux build and both live modes completed with exit zero.

A separate hardened standalone loopback check generated ten operator-reset audit
events without unsealing customer keys and committed/pruned all ten. An initial
version using unaudited `whoami` requests generated no events and did not qualify
publishing; that empty-workload attempt is not counted as a passed delivery check.

The current setup and operational limits are in `audit-outbox.md`, publisher and
receiver guides, operator OpenAPI, monitoring and QA handoff. Local-denial
aggregation, receiver retention, controlled trust/policy rollover, broader cluster
operations and the rest of the roadmap remain unfinished.

Evidence: `/tmp/keyloom-outbox-native-final.log`,
`/tmp/keyloom-outbox-linux-stable.log`,
`/tmp/keyloom-outbox-clippy-stable.log`,
`/tmp/keyloom-outbox-focused-final.log`,
`/tmp/keyloom-outbox-sdk-final.log` and
`/tmp/keyloom-outbox-standalone-final.log`. Earlier nonpassing live attempts are
preserved in `/tmp/keyloom-outbox-sdk-live.log` and
`/tmp/keyloom-outbox-sdk-delivery.log`. Capacity qualification and independent
security review remain separate; these checks do not establish production
readiness or completion of the broader roadmap.

### Local denial audit implementation checkpoint

The node-local HTTP collector, explicit signed-file provisioning, aggregate
coalescing, separate persistence/delivery workers, and CLI are implemented.
Focused native audit tests passed (47 tests at the initial checkpoint), including
receiver acceptance and pruning, full-queue coalescing, state tampering, both
cipher persistence paths, and interrupted-write refusal. Strict all-target,
all-feature lint passed at that checkpoint. The native all-feature regression run passed 218 tests with four ignored.
Subsequent focused checks passed six local persistence/worker tests and the two
HTTP boundary/probe tests, including additions made after the broad run. The
worker check covers periodic persistence and graceful final flush without
customer keys or consensus. The Linux all-feature regression run passed 222 tests with four ignored; the
subsequently added worker-only test was covered natively. The hardened standalone local-denial smoke passed for both storage ciphers,
without unsealing customer keys: one local aggregate was independently
acknowledged, ten shared events acknowledged/pruned, the sensitive test marker
was absent from the inspected source/log/archive files, and graceful shutdown
succeeded in each mode. Both six-SDK cluster matrices subsequently passed as recorded below; earlier
shared-outbox-only matrices remain separate evidence. See `local-denial-audit.md` for the explicit
plaintext-count exception, optional memory-only mode, loss windows, and limits.

The default ChaCha20-Poly1305 hardened three-node matrix subsequently passed
with explicitly provisioned local queues: all six runtimes (Python, TypeScript,
Go, Rust, Node WASM, Java), 72 cross-language signature checks, 144 decryption
checks, 330 inspected customer requests, two forced leader failovers, lifecycle
and credential changes, and sealed-state handling. No document plaintext upload
was observed in that 330-request scope. The shared stream acknowledged all 1571
events, pruned through 1516, and retained 55 events / 521070 bytes. Surviving
nodes 1 and 2 independently acknowledged 1 and 16 local envelopes respectively,
with no frozen or buffered local backlog at the final observation. This does
not qualify counts lost on abruptly stopped nodes. No nondurable seal fallback
was observed in this run. The corresponding AES matrix also passed; details follow.

The AES-256-GCM hardened three-node matrix also passed all six runtimes, 72
cross-language signature checks, 144 decryption checks, 330 inspected customer
requests, two forced leader failovers, lifecycle and credential changes, and
sealed-state handling. No document plaintext upload was observed in that
330-request scope. All 1571 shared events were acknowledged, pruning through
1516 and retaining 55 events / 520740 bytes. Surviving nodes 1 and 3 each
acknowledged seven local envelopes, with no frozen or buffered local backlog. No
nondurable seal fallback was observed. The combined container job exited zero.

Reproducible entry points are `sdk/tests/run_live.py` (receiver-backed Raft, all
six runtimes) and `sdk/tests/run_local_audit_smoke.py` (sealed standalone). The
local feature remains optional and does not cover peer TLS denials or lifecycle
emergency logging. Receiver retention, protected trust rollover and broader
logical-state confidentiality remain separate unfinished requirements.

### Receiver retention implementation checkpoint

Archive format 2 implements pinned explicit retention policy, bounded stream
checkpoints, immutable newest-event retry tails, monotonic lifetime indexes,
atomic prefix pruning and a bounded rolling signed pruning summary. Sources
verify signed request-bound decline replies before reporting unavailable history,
sequence conflicts or maintenance needs; declines never authorize cursor
advancement. Stopped `--status` and `--prune` modes export the verified checkpoint.

Forty focused native audit tests passed, including both ciphers, TLS delivery
with pruning and receiver restart, signed-decline tampering/replay rejection,
protected stream tails, exact rollback on failed commit, and repeated bounded
maintenance after an admission exceeded its deletion budget. Strict all-target,
all-feature lint passed at that checkpoint. The native all-feature regression run passed 227 tests with four ignored; Linux
passed 230 with four ignored. Subsequent focused native and Linux runs each
passed 15 receiver tests, including the added floor/policy tampering and malformed
policy cases. The final native audit transport rerun also passed, including the
status-worker admission guard; strict all-target/all-feature lint is clean.
The hardened standalone and both six-SDK results subsequently passed as recorded
below; earlier local-outbox-only matrices remain separate evidence.

The final hardened standalone retention smoke passed both storage modes using
an explicitly provisioned four-record archive. It kept customer keys sealed,
observed actual receiver pruning, forcibly stopped the receiver after a cut,
queued additional shared/local audit work during the outage, and reopened the
same receiver database at its pinned address. Both queues drained after restart.
Each mode observed lifetime allocation 16, retained occupancy four and cumulative
pruning 12; stopped `--status` verified the checkpoint and `--prune` advanced the
signed counter from 16 to 17 without changing lifetime allocation, retaining
three records and increasing cumulative pruning to 13. Both stream tails
remained protected. Marker inspection and graceful source shutdown passed.
Both six-SDK retention-enabled matrices subsequently passed as recorded below.

The retention-enabled ChaCha20-Poly1305 hardened three-node matrix passed all
six runtimes, including Node WASM, 72 cross-runtime signature checks, 144
decryptions, lifecycle/credential changes, two forced leader failovers and
sealed-state handling. No document plaintext upload was observed in the 330
inspected customer requests. The shared outbox acknowledged all 1586 events,
pruned through 1531 and retained 55 events / 521274 bytes. Surviving local queues
(nodes 2/3) acknowledged 1/19 envelopes and drained. The receiver's independent
lifetime allocator reached 1607 while retaining 64 envelopes / 606757 bytes,
with 1543 authorized pruned records and counter 1629. Thus pruning was actually
exercised, not merely enabled below capacity. One nondurable seal fallback was
observed during failover. That emergency lifecycle case is outside the HTTP
denial collector and is not independent durable audit evidence. The AES matrix also passed; details follow.

The retention-enabled AES-256-GCM hardened matrix passed all six runtimes,
including Node WASM, 72 cross-runtime signatures, 144 decryptions, lifecycle and
credential changes, two forced leader failovers, and sealed-state handling. No
document plaintext upload was observed within its 330 inspected customer
requests. The source acknowledged all 1585 shared events, pruned through 1530,
and retained 55 events / 520740 bytes. Surviving local queues (nodes 1/2)
acknowledged 15/5 envelopes and drained. Receiver lifetime allocation reached
1607, retaining 64 envelopes / 606113 bytes with 1543 authorized pruned records
and counter 1624. No nondurable seal fallback was observed in this mode. The
combined hardened build/smoke/matrix job exited zero.

A final native and Linux journal test exercises both ciphers, captures a real
SQLite rollback journal containing encrypted event bytes during an attempted
pruning transaction, and inspects that journal, the exported verified checkpoint
and archive for the fixture's plaintext actor/token markers. This is a stated
marker-inspection scope, not a universal data-leakage proof. The full regression
counts above precede this added test; its focused results are recorded separately.

The final journal/checkpoint marker test passed natively and on Linux for both
ciphers (one looped test per platform). Strict all-target/all-feature lint and
format checks passed after that test was added. No process job remains running
from this checkpoint. Emergency lifecycle audit fallbacks, broader peer-denial
coverage, public-only exported-checkpoint verification, trust rollover and
broader logical-state confidentiality remain separate work.

### Local lifecycle fallback implementation checkpoint

Local file policy format 2 reserves up to four maximum envelopes for explicit
seal/shutdown confirmation-failure records. The independent writer flushes and
verifies the fixed-category evidence before attempting an immutable encrypted
record. Full exact capacity degrades to a confirmed signed aggregate; unavailable
or unverifiable local state remains explicitly buffered. Key removal precedes
all local persistence. Periodic and emergency operations share one retry owner.
The API's existing shared-audit failure response remains unchanged.

The native all-feature regression run passed 235 tests with four ignored; Linux
passed 238 with four ignored. The final native local suite passed nine tests,
including the added corruption-after-drainage case; its Linux rerun also passed.
The two explicit lifecycle sealing integration tests passed both ciphers,
including real resident-key removal when both audit paths fail. The counter
suite passed three tests, including lifecycle plane validation and aggregate
sum overflow across unsaturated categories. Strict all-target/all-feature lint
is clean. Hardened forced-fallback and six-SDK results for this change are still
pending; earlier receiver-retention matrices do not establish this feature.

The hardened forced-fallback smoke passed for both storage ciphers. With the
receiver offline and the shared outbox deliberately limited to one event, the
service returned unavailable for shared seal confirmation, cleared its keys,
and persisted exact local records for both seal and shutdown. The fixture
verified/decrypted those two envelopes using external recipient custody, then
restarted the same receiver/service and checked acceptance of the identical
ciphertexts. Each mode drained one shared event and three local envelopes (the
two exact records plus the aggregate), with four receiver allocations. The
existing forced-receiver-restart/retention smoke also passed both modes again.
The six-SDK cluster matrices with the new extent checks are still running.

The updated ChaCha20-Poly1305 hardened three-node six-SDK matrix passed all
runtimes including Node WASM, 72 cross-runtime signatures, 144 decryptions,
credential/lifecycle changes, two forced leader failovers and sealed handling.
No document plaintext upload was observed within 330 inspected customer
requests. This run observed zero shared seal-audit failures and zero local
lifecycle fallbacks; the separate mandatory smoke above supplies actual forced
fallback coverage. All 1573 shared events were acknowledged, pruning through
1518 with 55 events / 521070 bytes retained. Surviving local queues (nodes 1/3)
acknowledged 9/6 envelopes and drained. Receiver lifetime allocation reached
1590 with 64 retained / 606495 bytes, 1526 pruned records and counter 1604.
The matching AES matrix is still running.

### Follower audit contention investigation — resolved by the final checkpoint

The initial combined lifecycle matrix job passed ChaCha but failed the AES
restarted-standby unseal gate after rotation/rekey. A diagnostic rerun reproduced
the timeout with a live, caught-up, sealed node and a final operator `429`.
A subsequent run captured 15 `503 unseal_rejected` responses before 73
`429 rate_limited` responses. Replica audit-commit diagnostics identified repeated
`replicated state changed; retry operation` rejections while the leader advanced
its audit-delivery state. This is not evidence of invalid replacement shares or
of a crashed receiver.

A targeted concurrent leader/follower audit regression now reproduces the
contention. Known no-apply stale-transition results are distinguished from
unknown outcomes, and bounded audit-only replanning is implemented experimentally
(up to eight attempts, starting retries only within a two-second budget).
Unknown commit outcomes and key/identity mutations are never automatically
replayed through this path. The new concurrency test still fails under sustained
writes, so that retry mechanism is not a completed recovery fix. The current
tree therefore does not have a final passing full regression/matrix result.

The earlier 235/238-test and hardened fallback results remain point-in-time
coverage for the lifecycle feature before this contention investigation. The
next work must resolve audit sequencing/fairness and repeat the new regression,
existing uncertainty/failure checks, native/Linux suites and both full matrices.
Do not raise operator rate limits, bypass quorum/audit activation, ignore a
failed standby, or label the current AES gate passed. The fixture now preserves
bounded status/error history and redacted audit-commit diagnostics on failure.


### Peer audit sequencing replacement: validation in progress

The bounded retry experiment was removed. Standby audit metadata now uses a
single-use, machine-signed, pinned-TLS request to the current leader. The leader
plans and encrypts under its application database mutex, then uses the unchanged
signed-state/version checks and leader-only commit gate. A signed response binds
the exact request and committed envelope reference. Unknown outcomes are never
automatically resent. See [protocol and operating limits](peer-audit.md).

The previously failing concurrent leader/follower reproducer passed after this
replacement (32 committed events, all replicas verified). Strict native lint also
passed. Full native/Linux suites and both hardened six-SDK matrices remain in
progress; this does not yet close the AES recovery regression.


### Peer audit protected channel: service checkpoint

The peer channel now uses an ephemeral ML-KEM-1024 keypair authenticated by the
active receiving machine key before sending metadata. HKDF-SHA384 and the signed
storage-cipher choice protect the signed intent inside TLS. No external audit
recipient private key is loaded. Challenge/context/cipher/key substitution,
modified ciphertext and both-cipher round trips pass focused tests.

Full native validation passed 242 tests with four intentional ignores; Linux
passed 245 with the same four ignores. The subsequently added lost-confirmation
regression passed separately on both platforms: the leader commits exactly one
event, drops its response, and the source reports an unknown outcome without
replaying it. The full suites include concurrent leader/follower ordering,
full-outbox rejection, signed-response binding, snapshots, key retirement and
existing quorum/recovery tests. Final native strict all-target/all-feature lint
passed. The Linux image does not contain `cargo-clippy`; its lint step could
not run. This tooling limitation does not turn into a passing Linux lint result.

Logs for this checkpoint: `/tmp/keyloom-peer-audit-final-native.log`,
`/tmp/keyloom-peer-audit-final-linux.log`,
`/tmp/keyloom-peer-audit-lost-reply.log` and the test volume's
`peer-audit-lost-reply-linux.log`. Hardened release rebuilding and both live
six-SDK/recovery matrices are pending. Do not close the AES recovery gate based
solely on these service tests.


### Final peer audit recovery checkpoint — 21 December 2026

The protected leader-planned audit path passed both hardened three-node, six-SDK
matrices with ML-DSA-87 workload/operator JWTs. Each run passed Python, TypeScript,
Go, Rust, WASM under Node and Java production/verification/sealed-state phases,
72 cross-SDK signature checks, 144 cross-SDK decryptions and 330 inspected
customer requests without observed document plaintext uploads. Both completed
two forced leader failovers, storage rotation, rekeying, old-share rejection,
replacement unsealing, restarted-standby recovery and workload revocation/refresh.
Operator authentication, quorum requirements and the request budget were not
relaxed. This closes the reproduced follower audit-contention recovery gate.

Each matrix observed **one** unconfirmed shared seal append and **one exact
durable local lifecycle fallback**. Neither observed aggregate or buffered
lifecycle fallbacks. This is not evidence that every shared audit append
succeeded. All surviving local queues drained without buffered counters.

| Storage cipher | Shared allocated / acknowledged | Shared pruned / retained | Receiver allocated / retained / pruned | Receiver counter |
| --- | --- | --- | --- | --- |
| AES-256-GCM | 1570 / 1570 | 1515 / 55 | 1584 / 64 / 1520 | 1585 |
| ChaCha20-Poly1305 | 1570 / 1570 | 1515 / 55 | 1585 / 64 / 1521 | 1587 |

Receiver retention stayed enabled. AES retained 606375 archive bytes and ChaCha
retained 606759. The separately forced hardened lifecycle smoke passed both
ciphers: receiver offline, shared quota one, real key clearing, exactly two
local seal/shutdown records verified/decrypted by the external test recipient,
then restart and external acceptance of those same envelopes. Each forced run
delivered three local envelopes (two exact and one aggregate) and its one shared
envelope without pending events or buffered counters.

Evidence is preserved in `/tmp/keyloom-peer-audit-evidence.tar` and extracted
`/tmp/peer-audit-live-aes-256-gcm.log`,
`/tmp/peer-audit-live-chacha20-poly1305.log`,
`/tmp/peer-audit-lifecycle-aes-256-gcm.log` and
`/tmp/peer-audit-lifecycle-chacha20-poly1305.log`. Final service-suite evidence
and the Linux lint-tool limitation are recorded in the preceding checkpoint.
These are engineering checks; the broader capability roadmap remains partial.


### Automatic key clearing and peer observations — qualification started

The new fixed categories use the existing independent local writer and emergency
reserve. Automatic records describe historical resident-key clearing and do not
assert a shared audit attempt. A terminal consensus-worker poll closes admissions
and drains operations even without another applied-index notification, while
full reconciliation remains notification-driven. Peer callbacks only increment
fixed counters; raw remote labels are not retained. Outbound repeated failures
coalesce per configured peer outage until a successful frame write.

Focused native tests passed four automatic-clearing tests (each both ciphers),
actual TLS/membership/frame/proposal rejection, handshake flood/timeout with
continued quorum, stale-keyring observation, terminal worker detection without
an applied notification, encrypted category aggregation/restart and two successive
peer outages with bounded observations. The quota/uncertain-confirmation peer
regressions still pass. Native strict lint passed before the late outage-coalescing
test and is being rerun against the frozen source.

The SDK test image and engineering test target now install compatible Clippy and
rustfmt and copy example sources before requesting example builds. A derived
local image successfully installed those tools; Linux validation uses that image
with current mounted source. Rebuilding the complete standalone SDK image from
its Dockerfile remains a separate packaging check. No production-image tool
installation was added. Current logs use the `/tmp/keyloom-observations-*` prefix
and `observations-*` files in the Linux target volume.


The initial native all-feature observation run passed 253 tests with four optional
interop ignores. Outage-coalescing and terminal/draining-state regressions were
added later and passed focused runs; the latter exercises faulted, shutdown and
still-sealing states against an actual replicated storage rotation. Native sealing
integration and strict lint passed again after that state-preservation fix. A
fresh full native run is now repeating the frozen source. The first Linux full
run and strict lint both passed with the newly installed matching toolchain;
focused late-state tests and release/matrix checks are in progress.

The Docker build context now admits `examples/`. A minimal build using the real
repository context successfully packaged both example files, and their exported
bytes matched the working tree. This validates the previously missing context
and COPY path; it is not a claim that the complete SDK image was rebuilt.


### Final automatic-observation checkpoint — 21 December 2026

Fresh native/Linux full regressions passed **255 / 258** tests with **four ignored**
on each. Both platforms passed strict all-target/all-feature lint. The new Linux
tooling image uses the base image's matching Clippy/rustfmt components, resolving
the previous missing-tool limitation. The isolated examples packaging probe
passed using the real repository build context; complete SDK-image rebuilding
is still a separate packaging gate, not implied by the mounted-source matrices.

Both hardened six-SDK runs passed production, verification, sealed-state handling,
72 cross-runtime signature checks, 144 decryptions and 330 inspected customer
requests with no observed document plaintext uploads. Both completed storage
rotation/rekey, old-share rejection, replacement unseal, restarted-standby recovery,
credential revocation/refresh and two forced failovers. Operator budgets and
quorum/audit requirements were not relaxed. The automatic/peer counters and
terminal-status monitor stayed enabled.

| Storage cipher | Shared allocated / acknowledged | Shared pruned / retained | Receiver allocated / retained / pruned | Seal failure / exact local fallback / buffered |
| --- | --- | --- | --- | --- |
| ChaCha20-Poly1305 | 1571 / 1571 | 1516 / 55 | 1591 / 64 / 1527 | 0 / 0 / 0 |
| AES-256-GCM | 1570 / 1570 | 1515 / 55 | 1594 / 64 / 1530 | 1 / 1 / 0 |

All observed surviving local queues drained without pending events or buffered
counts. The separately forced lifecycle smoke again passed both storage ciphers:
receiver offline, shared quota one, keys removed, two exact seal/shutdown records
verified/decrypted by the separate test recipient, followed by restart and external
acceptance of those same envelopes. Each forced run delivered its three local
envelopes (two exact plus one aggregate) and one shared envelope.

Final native/lint logs: `/tmp/keyloom-observations-final-native.log` and
`/tmp/keyloom-observations-final-lint.log`. Linux and live evidence is preserved
in `/tmp/keyloom-observations-evidence.tar` and extracted `/tmp/observations-*`
logs, including `observations-final-linux.log`, `observations-linux-lint.log`,
`observations-live-{chacha20-poly1305,aes-256-gcm}.log` and the matching lifecycle
smoke logs. The terminal-race focused log separately records all three closed
admission states. The visibility inventory covers all twelve explicit production
application tables; its schema-presence check is a documentation coverage check,
not proof of complete confidentiality.


### Profile persistence qualification started

The profile table now stores only identifiers, revisions and lowercase 96-character
definition fingerprints. Its schema constrains the digest representation, and
startup compares the versioned fingerprint of every configured typed definition.
Full profile metadata remains in trusted configuration and encrypted key payloads.
A fixed representation vector guards stable encoding; input key/set order changes
do not alter its canonical typed content. Schema identity already enters the peer
manifest, so the old plaintext-definition schema fails closed without rewriting.

Focused native runs passed nine state-inventory tests, five profile persistence
tests (both ciphers), the digest-vector test, a real three-node snapshot marker
test, four live-state tests and two legacy-migration tests. They cover historical
keys under a new active revision, full-text marker absence, same-revision
description substitution, missing history, and signed digest substitution against
trusted configuration. Native strict all-target/all-feature lint passed. Full
platform and six-SDK checks are in progress. Logs use the
`/tmp/keyloom-profile-*` prefix and the target volume's `profile-digest-*` names.


### Final profile persistence checkpoint — 21 December 2026

The fingerprint-only schema passed **262 native** and **265 Linux** tests, with
four optional interoperability ignores on each. Native and matching Linux strict
all-target/all-feature lint passed. The old plaintext profile schema is rejected
without automatic rewriting. Legacy conversion remains explicitly source-format
specific and its destination uses the fingerprint schema.

Both hardened three-node six-SDK matrices passed all production, verification and
sealed-state phases for Python, TypeScript, Go, Rust, WASM under Node and Java.
Each ran 72 cross-language signature checks, 144 cross-language decryption checks
and 330 inspected customer requests without observed document plaintext uploads.
Key maintenance/recovery, operator CLI authentication, distinct JWT identities,
credential revocation/refresh and two forced leader losses passed. No API/profile
revision was changed to implement the persistence fingerprint.

| Storage cipher | Shared allocated / acknowledged | Shared pruned / retained | Receiver allocated / retained / pruned | Shared seal failure / exact local fallback / buffered |
| --- | --- | --- | --- | --- |
| ChaCha20-Poly1305 | 1570 / 1570 | 1515 / 55 | 1596 / 64 / 1532 | 1 / 1 / 0 |
| AES-256-GCM | 1570 / 1570 | 1515 / 55 | 1594 / 64 / 1530 | 1 / 1 / 0 |

All observed surviving local queues drained at the matrix checkpoint. The
previous automatic-observation forced fallback smokes remain point-in-time
evidence; they were not relabelled as rerun for this profile-only schema change.
The current full suites and live gates exercise the resulting startup, normal
lifecycle and any observed shared-seal fallback behavior.

Evidence: `/tmp/keyloom-profile-digest-native.log`,
`/tmp/keyloom-profile-digest-lint.log`, `/tmp/keyloom-profile-persistence.log`,
`/tmp/keyloom-profile-digest-vector.log`,
`/tmp/keyloom-profile-digest-cluster.log`, and
`/tmp/keyloom-profile-digest-evidence.tar` containing the extracted
`/tmp/profile-digest-linux.log`, `profile-digest-linux-lint.log`, release log and
both `profile-digest-live-*` matrix logs. Complete packaged SDK image rebuilding
and wider capacity/deployment qualification remain separate gates.

### Abort inventory and approval checkpoint

Abort planning now inspects current original-epoch signed state after partial
quiescence without replacing it with the historical capture. Fresh, bounded
authorization requires the complete original current and successor rosters.
Successful checking explicitly reports authorization without source restoration
or successor activation. See [the scope and commands](source-abort-design.md).

Native checks passed: two focused abort unit tests, seven ordinary inspection
tests, and 26 admission/schema/security regression tests. The corresponding 26
Linux regression tests, both focused Linux abort unit tests and seven ordinary
Linux inspection tests passed. Strict
all-target/all-feature lint passed on native and Linux; formatting and whitespace
checks passed. The standalone both-cipher CLI scenario passed on native
(199.36 seconds) and hardened Linux (207.86 seconds). It covers newer signed
state, complete approvals, altered evidence, cross-domain approval refusal,
rollback refusal, uncertain retirement refusal and unchanged source files.

Evidence logs and a SHA-384 manifest are retained in the ignored
`target/validation/abort-planning` directory. The native real three-voter original-majority
advancement check passed (533.31 seconds), including snapshots and uneven applied
positions. The matching Linux check also passed (559.36 seconds). These are focused
engineering results, not a complete final-source suite or deployment qualification.
Durable abort preparation, commit, finalization and runtime return remain open.

### Abort readiness and decision implementation checkpoint — format 1

Durable per-source abort preparation and immutable all-source commit publication
are implemented. Sources keep their original guards and payloads; startup intent
is installed first for an unfenced source, existing quiescence intent is retained,
and distinct signed intent/ready domains bind the exact approved inventory. A
complete durable ready set is mandatory for publishing a decision. Neither phase
restores admission. See [commands and remaining limits](source-abort-design.md).

The native prepare-only both-cipher integration passed (320.60 seconds). Native
ordinary inspection (7 tests), quiescence/abort unit regression (5 tests), and
admission/schema/security regression (26 tests) passed, as did strict lint and
a no-default-features build. These runs preceded a final directory-custody
postcheck added during source review. The expanded CLI/commit run subsequently passed (379.68 seconds), and the real
three-voter run passed with and without snapshots (714.72 seconds). Both were
built before that final custody postcheck. The same-payload stale-quiescence
refusal passed after the postcheck (184.28 seconds), as did current strict lint.
This is split-source engineering evidence, not a complete final-source suite.

Both new Linux attempts failed during staging, with the container backend
reporting storage metadata I/O errors while the host was nearly full. The backend
then stopped responding to bounded health checks. Those failures are retained,
not relabelled as passes. Removing only the workspace's incremental compiler
cache recovered approximately 14 GiB; no database, credential, source or
validation evidence was removed. Backend recovery and a fresh Linux rerun remain
required. Earlier Linux abort-planning passes do not qualify this newer phase.

The ignored `target/validation/abort-readiness` directory retains copied logs,
source fingerprints and explicit pending-run/source-chronology information.
At this format-1 checkpoint, renewal after partial preparation, local return
finalization, runtime admission, retirement and successor activation remained open.
The subsequent format-2 renewal work has separate evidence below.

### Bounded abort renewal checkpoint — format 2

Renewal now binds a fresh nonce and approval set to the complete predecessor
authorization chain, current original-epoch signed state, and immutable previous
preparation evidence. Each attempt has separate nonce-named intent/ready files;
the primary startup blocker and first anchor remain unchanged. Logical and Raft
positions cannot regress below any earlier approval. Old receipts do not count
as current readiness, and unknown later-attempt files prevent stale operations.
This is a development format break; format-1 abort artifacts are not converted.

Native focused checks passed:

- Both-cipher, three-attempt renewal with two partial preparations and subsequent
  signed writes: **344.87 seconds**. The scenario covers predecessor fingerprint
  mismatch, unknown files, stale approvals, repeated nonce refusal, valid older
  image rollback, missing pinned evidence, interrupted anchor publication,
  unchanged predecessor receipts/data, and a complete new decision.
- The expanded existing both-cipher CLI/preparation/commit regression:
  **392.40 seconds**.
- Same-payload stale-quiescence refusal for both ciphers: **184.93 seconds**.
- Six quiescence/abort unit tests, including bounded directory enumeration and
  preservation of unknown evidence; seven ordinary inspection tests; and 26
  admission/schema/security regression tests.
- Current strict all-target/all-feature lint, formatting and whitespace checks,
  and the no-default-features build.

The integration builds preceded a validation-only check on the public readiness
path helper and the added directory-bound unit test. Subsequent unit, ordinary
inspection, lint and no-default-features builds include those changes. These
focused results are not a complete final-source suite.

The expanded real three-voter renewal case subsequently passed with and without
snapshots (**876.42 seconds**). It restarts the still-unfenced majority after
partial abort preparation, makes another signed commit, then obtains new
full-roster approvals and completes the new ready set. This result predates the
separate public-only decision verifier.

Linux validation remains outstanding: the earlier container storage I/O failure
and unresponsive backend have not been recovered. Native success and earlier
format-1 Linux evidence do not qualify this format on Linux.

The supported chain bound is eight total attempts, with 4096 directory entries
per source root; exhaustion recovery/compaction is unfinished. Local return
finalization, proof-aware runtime admission, retirement and successor activation
also remain open. See [the operator workflow and limits](source-abort-design.md).
Evidence is retained under the ignored `target/validation/abort-renewal`
directory with source fingerprints and explicit pending-run scope.

### Public abort decision verification checkpoint

The public-only verifier checks the complete signed authority chain against
independently supplied local machine trust, audit-recipient and component pins.
It verifies historical witnesses without renewing their inspection authority,
then capture, transformation, preparation, quiescence, renewal and complete
ready-set signatures. It validates original component/guard lineage and
structured Raft positions. It opens no declared source, capture, output or
original configuration path and never supplies admission or root custody.

The expanded native both-cipher, three-attempt scenario passed **373.44 seconds**.
It includes API and CLI checks while the entire original fixture root is moved
out of reach, with only separately retained public pins and decision bytes
available. Wrong fingerprints, wrong trust/recipient pins, missing current or
historical approvals and cross-domain proof substitution refuse. Successful
results explicitly report no state inspection, root custody, source restoration
or successor activation.

Two preliminary runs failed because of test-harness mistakes: service and
receiver fixtures intentionally share the same recipient, and a new CLI launcher
initially omitted the existing native development option. The negative pin is
now distinct and the launcher follows the existing hardening gate. This does
not bypass Linux hardening when `KEYLOOM_REQUIRE_HARDENING=1`. Both failed logs
are retained separately from the successful corrected run.

Native shared regressions passed: two witness tests (including genuine expired
historical signatures remaining invalid for fresh inspection), six
quiescence/abort tests, seven ordinary inspection tests and 26
admission/schema/security tests. Current strict all-target/all-feature lint,
formatting, whitespace checks and the no-default-features build passed.

The matching three-voter public-decision case subsequently passed with and
without snapshots (**894.39 seconds**). This result predates local return
preparation and its shared-inspector extraction. The earlier 876.42-second
renewal-only result remains a separate checkpoint.
Linux execution still awaits recovery of the unresponsive container backend;
no Linux pass is claimed for this phase.

Evidence and source fingerprints are retained under the ignored
`target/validation/abort-public-decision` directory. These are focused
engineering checks, not a final-source full suite. At this checkpoint local
finalization and proof-aware runtime admission were still unimplemented; see the
newer implementation checkpoint below.

### Local return preparation checkpoint

The local preparer verifies the complete public decision using the original
component's independently loaded machine identity, takes only that component's
ownership locks, and verifies its exact approved directories, data, guard and
fencing files. The same single-artifact schema/signature/retained-state inspector
now serves both ordinary installation inspection and local preparation. Local
reads use an explicit allowlist; Raft-root ownership is bound by the original
node-anchor hash. No remote source, capture or successor root is required.

It atomically publishes a signed `abort-return.pending` record containing the
complete public decision, local artifact, local pins and inactive active-guard
candidate. Existing guard and primary startup blocker bytes remain unchanged.
Unpublished temporary records are non-authoritative and preserved. Published
retries return identical preparation/candidate fingerprints; malformed published
records refuse without repair. No guard is activated or intent archived.

The expanded native both-cipher scenario passed **476.72 seconds**, covering all
three component kinds, wrong owner/fingerprint, interruption before/after atomic
publication, exact retries, malformed-record preservation, unavailable receiver
root during service preparation, CLI retry, unchanged preexisting files, and
continued sealed-startup refusal. Eight ordinary-inspection tests passed,
including the new allowlist gate; six quiescence/abort tests, two witness tests,
and 26 admission/schema/security regressions passed. Strict all-target/all-feature
lint, formatting, whitespace checks and no-default-features build passed.

Complete readiness now closes renewal: a completed predecessor must be delivered
rather than superseded. Packaging the full durable ready set requires no renewed
clock window. This closes the boundary before independent local delivery. A later
review also bounded predecessor evidence before filename construction and made
complete-set lookup use an ordered set. The updated both-cipher run with invalid
identifier/oversized-graph refusals passed in 466.10 seconds. Current
bounded-source lint passed.

The real three-voter local-preparation test passed in 922.19 seconds with and
without snapshots. It prepares one original node while the other voter
directories are unavailable, then verifies exact retry and preservation.
This run predates the archive-plan addition and the final extra byte-preservation
assertions; it does not validate archive execution.
Linux still requires backend recovery and a fresh hardened run; native success
and earlier Linux checkpoints do not substitute for that gate.

Evidence is retained in the ignored `target/validation/local-return-preparation`
directory, with source chronology and handles. This preparation-only checkpoint
did not implement active-guard publication or runtime admission. The newer
implementation is described below; other lifecycle/capability milestones remain open.


### Local archive planning checkpoint

The both-cipher archive-plan integration passed in **515.53 seconds**, covering
all three component kinds, exact retries, wrong signer, malformed-plan refusal,
no file moves, and preservation of original guards and startup blockers. This
run predates the final owner/input-bound checks and the archive execution/runtime
addition. Its build and lint checks are not relabelled as full final-source
recovery validation.

### Local delivery and completion implementation — validation in progress

Local delivery now validates the signed exact metadata inventory, creates a private
archive with a pinned directory identity, and publishes a signed immutable execution
record before any move. Every move is non-overwriting and synchronizes both
directories. The original guard and primary startup blocker remain during this step.

Completion verifies unchanged prepared local data, publishes the exact candidate
guard, publishes a signed durable completion proof, and archives the primary blocker
last. Exact retries recognize only the authorized before/after guard and original/
archive placements. Completed retries read static proof and ownership anchors without
locking or reading mutable payloads, allowing a running service and newer legitimate
state. Retry success resynchronizes durable evidence after uncertain earlier results.
All startup consumers and ordinary live public inspection use the proof-aware path;
the generic guard admission remains genesis-only.

Current focused native evidence: three guard unit tests, eight ordinary-inspection
regressions, one archive-custody unit test, and 26 admission/schema/security tests
passed. The final admission-only rerun, including retained-archive refusal, passed
in 0.71 seconds. Strict all-target lint and minimal-feature build passed at their
recorded checkpoints. The source lint rerun passed in 19.72 seconds, and the
minimal-feature rerun passed in 4.27 seconds. The latest strict all-target lint,
after test/CLI refinements, passed in 5.25 seconds.

The first delivery integration exposed canonical versus system-alias directory
comparison failures. Early runtime/cluster builds also exposed a historical-capture
regression that reopened original logical paths; it was corrected. The initial
both-cipher workflow passed in **845.29 seconds**. The expanded workflow, including
all three runtime component types, ordinary public inspection, live completed
retries, CLI retry and proof/archive refusals, subsequently passed in
**976.11 seconds** after correcting the local-audit canonical-path comparison.

The real three-voter delayed-delivery/catch-up test passed in **1126.81 seconds**
with and without snapshots. It completes one node while peers' source directories
are unavailable, resumes a majority, advances signed data/policy, then delivers the
third node and verifies catch-up. An earlier run reached third-node startup but
failed an immediate barrier assertion; the corrected test uses bounded synchronization.
This cluster build precedes the local-audit alias correction and later durability
refinements. Passing results are not relabelled as a final-source full suite.

A later refinement synchronizes existing archived files/directories before publishing
a candidate guard, covering retries after an earlier uncertain directory sync.
That expanded both-cipher rerun passed in **976.50 seconds**, recorded separately
from the earlier builds.

Hardened Linux verification remains blocked by the unavailable container backend.
No power-loss, production-filesystem or deployment qualification is inferred from
native tests. Repeated machine-trust rollover from a returned root still needs
proof-aware historical capture support. Successor readiness/activation, attempt-bound compaction/recovery and the remaining
roadmap are open. Retirement has the implementation checkpoint below.


Current logs and source fingerprints are retained in the ignored
`target/validation/local-return-completion` directory. Pending log copies are
snapshots, not terminal evidence. The directory distinguishes passing focused
checks, the earlier passing workflow and failed versus active cluster runs.


### Terminal retirement format 2 — validation in progress

Fresh exact-roster retirement approval binds a complete quiescence certificate and
unchanged source/output custody. A signed selection decision binds the selector,
permit and an in-window selection time. Every source marker carries that identical
decision; every retirement receipt signs its fingerprint and the complete certificate
retains it. The first durable selection closes abort. Every marker is synchronized
before any guard becomes terminal. The protocol retains quiescence evidence and
never rewrites payloads or customer wrapping keys.

Seven offline CLI commands provide planning, approval, authorization, local terminal
transition, status, complete certificate publication and exact certificate checking.
The format-2 both-cipher CLI/API scenario passed in **390.18 seconds**. Its expanded
rerun, including retained-retirement refusal after a signed genesis replay, passed
in **400.78 seconds**. The real three-voter/snapshot test passed in **739.10 seconds**,
with both snapshot variants, incomplete-certificate refusal, byte preservation,
abort refusal and service/consensus startup denial. Builds and later additions are
recorded separately; these results do not establish a final-source full suite. Preliminary
format-1 runs found a quarantined-capture boundary-check error and a missing explicit
certificate-output read allowlist; both were repaired. Those failed runs remain
separate and are not counted as passing format-2 evidence.

Format-2 tests also cover authenticated selection, competing valid authorization,
unknown/tampered evidence, interrupted selection/guard/receipt publication, exact
retries, incomplete certificate refusal, payload preservation and startup refusal.
The latest admission-only run passed three tests in 0.80 seconds, including retained
retirement-marker refusal under a genesis guard. Strict all-target lint and a
minimal-feature build passed at their recorded source checkpoints; final-source
results must remain tied to the actual log/build. Hardware, backup implementation,
power-loss and deployment qualification are not inferred from native results.


Public retirement verification is implemented with explicit independent original/
successor trust roles, historical authority checking, common signed selection and
complete receipt coverage. It grants no custody/readiness/admission. Its expanded
both-cipher API/CLI test with every original path unavailable passed in
**393.42 seconds**, covering both API pin roles, original-role CLI verification,
wrong pins/recipient/role and tampered selection. The later explicit CLI matrix for
both roles on both ciphers passed in **394.31 seconds**, including verification
with the original fixture tree unavailable. The
underlying public verifier compiled with all features and strict all-target lint
passed in 20.85 seconds at its recorded build. Hardened Linux remains unavailable;
a fresh two-second backend probe timed out, and no restart was performed.


Retirement evidence and source fingerprints are retained in the ignored
`target/validation/terminal-retirement-v2` directory. The initial public-only test and expanded CLI-role matrix both passed. The
expanded matrix finished in **394.31 seconds**; its completed log is retained. The local-return evidence directory now
records the completed 976.50-second synchronization rerun and the earlier qualified
scopes without relabelling them as one final-source suite.


The refreshed native admission/schema/security run passed 26 tests. The final
public-test source also passed strict all-target lint in 1.95 seconds. The latest
minimal-feature check is recorded separately. These focused checks do not close
successor readiness/activation or the other open roadmap milestones.

## Successor layout structural preflight

The successor-layout helper now checks exact prepared-root and component-roster
mapping without filesystem access. Six focused native all-feature library tests
passed: complete reordered coverage, all three component kinds, missing/duplicate/
foreign members, redirected payloads and Raft directories, traversal/noncanonical
paths, overlapping roots and mismatched admission bindings. The test binary
compiled in 12.45 seconds and the six tests finished in 0.00 seconds. This is a
structural helper, not an authenticated staged-inspection capability, integrated
configuration approval, readiness ceremony or successor admission. Runtime
admission is unchanged. The contract and remaining gates are documented in
`source-successor-configuration.md`.

Strict native all-target, all-feature lint passed in 19.67 seconds at this
checkpoint. Local documentation links and whitespace checks passed. Focused
logs and the implementation fingerprint are retained under the ignored
`target/validation/successor-layout` directory. Hardened Linux verification
remains unavailable; no container-backend restart was performed.

## Authenticated successor public-configuration inspection

The staged inspector now constructs an opaque capability only inside the
authenticated complete prepared-graph custody callback. It binds exact staged
guard hashes, requires complete consumption, validates roots before component
locks/anchors are opened, compares the preserved logical startup policy and
successor trust, and pins external identity dependencies as well as raw identity
policy bytes. Configuration dependencies must stay outside prepared payload
roots, including filesystem aliases. Neither ordinary admission nor runtime
startup receives this capability. A separate output-custody callback preserves
the existing predecessor-capture callback contract.

The native both-cipher API/CLI integration passed in **100.59 seconds**. It
covered exact proposed settings and relocated unchanged identity bytes without
private signing/TLS credentials, preserved every fixture file hash, and rejected
wrong preparation pins, redirected data paths, missing local-audit coverage,
changed client policy, changed raw identity bytes and modified external JWKS
bytes. Ordinary inspection and runtime Store startup still rejected staged
state. Successful results explicitly kept private-credential verification,
readiness and activation false. The earlier failed prototype used predecessor
capture custody for an output read; its log is retained separately and is not
passing evidence.

Three pre-existing installation-inventory regressions passed in **2.46 seconds**.
Strict native all-target/all-feature lint passed in **20.71 seconds** at this
checkpoint. The extended real three-voter retirement workflow, with snapshots
false/true, now includes proposed successor configuration, missing-voter and
changed-topology checks while original node directories are unavailable. That
run passed in **753.87 seconds** using the default ChaCha storage mode. The first
prototype exposed that the retained manifest does not bind transport addresses;
an explicit captured-topology comparison repaired that gap. Its failed
131.37-second log is separate from the passing run. Both snapshot cases passed
configuration checks and terminal retirement. This is not an AES real-voter
qualification or a configuration-authorization test.

The expanded standalone alias scenario passed in **109.12 seconds**. A subsequent
both-cipher API/CLI rerun with the topology comparison compiled passed in
**110.75 seconds**. Seven focused layout/transport unit checks passed; they cover
listener, peer address, server name, primary/additional TLS pins and cluster/node
identity, with path/credential checks kept separate. Strict all-target lint at
that checkpoint passed in **37.04 seconds**. The real-voter run began before the
later topology digest domain label/unit additions and configuration-authorization
module; preserve this source chronology rather than claiming one final-source
full suite. Local readiness, activation and hardened Linux gates remain open.

## Exact successor configuration authorization

Configuration draft, full-successor-roster approvals, collection, current-file
checking and independent public verification now have an implementation. Drafts
bind the complete retirement authority, exact proposed installation, observed
public file hashes and private reference metadata. Approval issuance verifies
public authority and signs an immutable proposal using the local custodian's
key; it does not claim current filesystem custody or runtime credential
possession. Collection validates the complete signer set before reinspecting
the exact prepared observation. New artifact locations exclude data roots and
configuration/credential inputs. Public verification opens no embedded paths.

The initial extended both-cipher retirement/configuration integration passed in
**526.89 seconds**, recorded in
`/tmp/keyloom-successor-authorization-integration.log`. It covers CLI planning,
both successor approvals, authorization and current checking; API refusal of
former signers, expired proposals, missing/duplicate/cross-proposal approvals;
ordered-set reproducibility; public verification from both scopes; tampering;
and independent public API/CLI verification with the entire original fixture
tree unavailable. Public success kept current-source inspection, private
credential verification, readiness and activation false.

Later artifact-location protections and independent pin-verification refinements
have a separate run in
`/tmp/keyloom-successor-authorization-final-integration.log`, which passed in
**472.19 seconds**. It includes refusal of artifact locations inside component
roots and private reference locations, wrong independent recipients/nodes/trust,
and the same both-cipher API/CLI and unavailable-original-tree workflow. Do not
treat the initial pass as covering those later changes. Strict all-target/
all-feature lint passed **20.18 seconds** after those refinements; the final
minimal-feature check passed **21.66 seconds**, including build-lock waiting.
The container backend's fresh read-only ping timed
out after two seconds; it was not restarted. This authorization checkpoint
predates the subsequent public settings generator. Local readiness, final
activation and the broader roadmap remain open.

## Successor public settings generation

The generator authenticates the capture/prepared graph and compiles public
service, receiver, publisher and local-audit settings from captured bytes.
Custodians supply complete per-component private credential references and
service socket paths. Referenced private files are neither read nor generated.
Profiles, storage cipher, logical policy, peer transport and raw identity-policy
bytes are preserved. External JWKS copies retain their original logical path
requirements and are reported for separate provisioning. An unsigned inventory
manifest records file hashes and directory identity; it is not authorization.

The standalone native both-cipher API/CLI integration passed in **103.92 seconds**.
It exercised generated inventory/current public inspection with invalid private
canary files present, exact raw identity preservation, copied external JWKS
bytes, retained completed output reconciliation, missing/duplicate references,
future private references beneath the public output, source-root references,
unknown inline-material fields, unexpected output files and incomplete retained
directories. Every pre-existing fixture file hash remained unchanged. Generation
reported its own completion but kept public configuration checking, private
credential verification, readiness and activation false; a separate public
inspection then validated the proposed graph without loading those canaries.

Eight focused layout/transport/planned-path checks passed in **0.00 seconds**.
They include namespace aliases into nonexistent future output directories and
invalid path forms. The focused unit source adds NUL/path-length refusal after
the standalone build; those additions have separate unit/lint evidence.
Strict all-target/all-feature lint passed in **20.42 seconds** at that checkpoint.
The extended real-voter retirement workflow now generates its settings through
this API and checks them with old node roots unavailable, missing voters and
modified peer transport. It passed in **755.32 seconds**, recorded in
`/tmp/keyloom-successor-generation-cluster.log`, with snapshots false/true and
default ChaCha storage. Both cases completed generation, public configuration
inspection and terminal retirement. Final native all-target/all-feature lint
passed **6.81 seconds**, and the minimal-feature check passed **9.98 seconds**
including build-lock waiting. Local readiness and activation remain open.

## Isolated Linux successor checks

An existing x86-64 Linux guest was reachable despite stale local management
status. A separate guest had insufficient free storage; no existing data was
removed, no services were restarted and no system packages were installed.
The selected guest had Linux **6.8.0-147-generic**, non-root UID **501**, and an
inherited **512536576-byte** locked-memory limit. A fresh `/tmp` source tree was
used. Source and executable checks verified **192 source files and 5 binaries**
against the host snapshot before execution.

The test binaries were cross-built with Rust **1.93.1**, target
`x86_64-unknown-linux-gnu`, a verified Zig **0.14.1** C/linker tool, GNU libc
2.28 target compatibility and optimized level-1 test/development profiles with
debug information and incremental compilation disabled. Build scripts used the
host protocol compiler. The initial compiler-target spelling mismatch was
repaired in the isolated wrapper, not in cryptographic or application code; the
successful build finished in **2 minutes 30 seconds**. Build/source/binary hashes
and logs are retained separately. Cross-building alone is not execution evidence.

On the actual guest, eight focused successor checks passed in **0.03 seconds**.
The both-cipher generator API/CLI workflow passed in **110.50 seconds** with
`KEYLOOM_REQUIRE_HARDENING=1` and `umask 077`: operator subprocesses did not receive
the development bypass and used normal memory protections. The first attempt
under the guest's group-writable default umask correctly refused weak fixture
identity permissions; that failed log is separate. Application permission checks
were not relaxed. These are functional observations on an emulated CPU, not
capacity measurements, independent review or hardened-container qualification.

The extended both-cipher retirement/configuration-authorization matrix passed
on that guest in **476.12 seconds**, recorded in
`/tmp/keyloom-successor-linux-authorization.log`, with the same hardened operator
settings. This run predates the credential-preflight implementation. The original container backend remains unavailable and was not restarted;
container and activated six-SDK qualification remain separate gates.


## Component-local successor credential preflight

The local API and operator commands verify an independently pinned configuration
permit, the selected component assignment, exact public dependency bytes and
local machine-signing/TLS credentials. They neither open component data nor
connect to peers or bind listeners. A signed five-minute observation binds the
permit, preparation, component, selected configuration, nonce and checked public
files. Public verification checks that attestation without opening embedded paths;
it does not repeat private-key loading or establish custody/readiness/activation.

The native both-cipher API/CLI integration passed in **551.63 seconds** in
`/tmp/keyloom-successor-credentials-integration.log`. It covers service,
local-audit and receiver roles; missing/wrong signing keys; weak permissions;
mismatched TLS keys; changed public bytes; nonce, expiry and proof tampering;
and local checks with all prepared roots and the capture root unavailable.
Public verification also succeeds with the original fixture tree unavailable.
Existing fixture hashes remain unchanged. A separate real-three-voter TLS helper
test passed in **0.63 seconds**, loading the runtime transport credentials without
binding a listener while the fixture's listener/ownership lock remains held.
That helper test is not a complete Raft credential-observation lifecycle test.

The baseline inventory checks passed **3 tests in 2.56 seconds**. Final strict
all-target/all-feature lint passed **10.49 seconds**; the minimal-feature check
passed **5.28 seconds**, including build-lock waiting. These checks are separate
from the earlier generation/authorization checkpoints. Local readiness writes,
final activation and runtime successor admission remain unimplemented.


The updated Linux credential build finished in **1 minute 24 seconds**. All
**193 source files and 5 executables** matched the transferred host hashes before
execution. The actual Linux runtime Raft TLS-loader check passed in **1.44
seconds**, with restrictive umask and the normal hardening flag. The full Linux
both-cipher credential API/CLI matrix passed in **546.38 seconds**, recorded in
`/tmp/keyloom-successor-linux-credentials-integration.log`. This result predates
the local readiness writer and does not validate it. The subsequent local readiness writer has separate implementation and validation
status below; the credential matrix does not validate it.


## Component-local successor readiness implementation

A new local writer/status path holds only the assigned prepared root's staging
and runtime locks. It authenticates the exact prepared manifest, receipt, marker
and immutable payloads, freshly checks local credentials and public inputs,
and verifies unoccupied local Unix endpoints and parent custody. A signed
selection binds the configuration and preparation before a non-admitting
`successor-ready` guard, pin and ready receipt are synchronized in order. Exact
retries reuse retained bytes. Public receipt verification opens no embedded
paths and attests historical local readiness without claiming current custody
or activation. Full activation and successor runtime admission are not implemented.

An initial native integration attempt failed after **288.74 seconds** because
it used the generic staging-directory opener, which correctly refuses quarantined
roots. The failure is retained in
`/tmp/keyloom-successor-readiness-initial-quarantine-failure.log`; it is not passing
readiness evidence. The implementation now uses a private exact-bound prepared
root opener reached only after independent public permit verification. A focused
test confirms quarantine preservation, alias refusal and private directory
permissions. Its corrected native run passed **1 test in 0.00 seconds**;
the preceding fixture-only alias failure is retained separately. The fixture
uses a canonical prepared path; application alias checks were not relaxed.

Both-cipher API/CLI integration, current strict lint and minimal-feature checks
are running separately. Earlier lint passes (**23.52 seconds** and **22.92
seconds**) predate the final endpoint/custody refinements. No current final-source
readiness matrix or Linux readiness pass is claimed. The integration includes
all three component kinds, unavailable remote/capture roots, held runtime locks,
changed payloads, interrupted intent/guard/pin/receipt publication, exact retry,
conflicting evidence and staged-guard replay. Its completed gates, actual Linux,
real-voter readiness lifecycle, activation, hardened-container and SDK checks
remain distinct from the already passed credential-only checks.


The focused admission regression passed **3 tests in 0.25 seconds**, including
refusal of `successor-ready` guards by ordinary admission. The corrected local
prepared-directory test passed in **0.00 seconds**. The subsequent strict lint
and minimal-feature checks passed in **25.62 seconds** and **4.78 seconds**;
these predate the final completion-signature ordering refinement. A review of
the initial protocol found that a precomputed receipt in the intent could be
mistaken for completed readiness. The current implementation separates an intent
without a completion signature from the ready receipt, which is signed only
after guard/pin durability and fresh custody checks. Its all-feature compilation
passed in **5.44 seconds**; the revised failure matrix also checks that intent
bytes and selection-domain proofs cannot be accepted as ready receipts.


Current application source passed strict all-target/all-feature lint in **25.54
seconds** and minimal-feature compilation in **5.00 seconds**, including build-lock
waiting. A second earlier readiness matrix failed in **276.03 seconds** because
the hand-built successor fixture retained sockets under the retired original data
root. That refusal was expected under the new endpoint policy. The fixture now
chooses separate successor runtime paths before configuration approval, matching
the public generator; no endpoint protection was relaxed. The failed log is
`/tmp/keyloom-successor-readiness-original-endpoint-fixture-failure.log`.

The current both-cipher API/CLI matrix is running in
`/tmp/keyloom-successor-readiness-completion-order-integration.log`. It includes
post-durability completion signatures, intermediate status checks, rejection of
intent/selection proofs as ready receipts, separate successor sockets, exact
retries and unavailable embedded paths. Its build passed in **17.46 seconds**;
this is not yet terminal workflow evidence. An updated **194-file** isolated Linux
source snapshot is cross-building separately. That source/build has not yet
been transferred or executed on the Linux guest. Prior Linux credential results
remain valid for their earlier source, not this readiness writer.


## Successor local readiness native and Linux checkpoints

The corrected native standalone both-cipher API/CLI workflow passed in **906.41
seconds**, recorded in
`/tmp/keyloom-successor-readiness-completion-order-integration.log`. It covers
service/local-audit/receiver custody, unavailable other/capture roots, blocked
runtime locks, unknown/tampered payloads, occupied endpoints, intermediate status,
intent/guard/pin/receipt interruption, exact byte-preserving retries, refusal of
intent-domain proofs as completed receipts, staged-guard replay and offline public
verification. This checkpoint predates complete-set activation authorization.

The matching isolated **194-file** Linux source cross-built in **1 minute 24
seconds**. All **5 executables** and every source hash matched before execution.
Its focused prepared-directory check passed in **0.02 seconds**. The actual Linux
standalone both-cipher API/CLI workflow then passed in **893.72 seconds**, recorded
in `/tmp/keyloom-successor-readiness-linux-integration.log`, with `umask 077` and
`KEYLOOM_REQUIRE_HARDENING=1`. Operator subprocesses used normal memory hardening,
not the development bypass. No guest packages/services or unrelated data changed.
These observations do not establish hardened-container qualification, performance,
physical power-loss resilience or a complete real-voter readiness lifecycle.

## Complete-set successor activation authorization implementation

The activation draft binds the complete canonical readiness set, approved
configuration use, service/local-audit configuration equality, complete successor
machine roster, nonce and bounded collection window. Fresh separate-domain
approvals from every successor identity authorize the exact draft. Exclusive
commit publication preserves uncertainty and reconciles only the same retained
canonical decision and approval set, including historical completion after the
collection window closes. Public checking opens no embedded paths and explicitly
reports authorization without local installation/admission. The operator guide
is `successor-activation.md`; local delivery/runtime successor admission remain
unimplemented.

Two focused window/input tests passed in **0.00 seconds**. All-feature compilation
passed **6.59 seconds**, initial strict lint passed **21.82 seconds**, and the CLI
check passed **5.67 seconds**. Later all-target/all-feature lint passed **25.97
seconds**, and minimal-feature compilation passed **5.57 seconds**. These are
separate checks, not a full workflow result.

The expanded native both-cipher API/CLI integration is running in
`/tmp/keyloom-successor-activation-integration.log`; its build passed in **20.66
seconds**. It includes partial/duplicate receipt sets, explicit receipt pins,
missing/duplicate/old/cross-proposal approvals, readiness-domain signature reuse,
conflicting publication, interrupted file/directory synchronization, exact finish
retry and public checking with original/prepared/configuration paths unavailable.
A final refinement rechecks the collection deadline after new-set validation and
immediately before first publication; all-feature compilation passed **6.25
seconds** after that change. The running native integration predates those last
two deadline checks. No completed activation workflow pass or Linux activation
run is claimed yet. The already-passed Linux/native readiness results remain
scoped to their earlier pinned source.


The updated **196-file** activation-authorization Linux source cross-built in
**1 minute 26 seconds**. All source files and **5 executables** matched transferred
host hashes before execution. The actual Linux focused activation tests passed
**2 tests in 0.01 seconds** with the usual restrictive umask/hardening flag.
The full actual Linux both-cipher authorization workflow is running separately in
`/tmp/keyloom-successor-activation-linux-integration.log`; it has no terminal
result yet. This Linux build includes the final deadline rechecks. The native
workflow has completed its ChaCha case and is running AES; only its eventual
terminal result can establish the complete matrix. Local delivery/admission,
complete real-voter lifecycle and hardened/container/SDK qualification remain
separate gates.


## Complete-set activation authorization checkpoints

The standalone native both-cipher API/CLI workflow passed **1001.35 seconds** in
`/tmp/keyloom-successor-activation-integration.log`. The matching actual Linux
workflow passed **956.96 seconds** in
`/tmp/keyloom-successor-activation-linux-integration.log`, with restrictive umask
and normal operator memory hardening. Both cover the complete earlier retirement,
configuration, credential and three-component readiness workflow plus complete
activation authorization, exact publication retries and offline public checking.
The native binary predates the final collection-deadline rechecks; the Linux
196-file/5-executable pinned build includes them. These remain separate scoped
source checkpoints, not a single final-byte full-suite result. Local active cutover
and runtime successor admission are still unimplemented.

## Signed local handoff preparation implementation

A non-deserializable internal preparation capability authorizes inspection of
one exact local delivery-proposal sidecar. Ordinary staged inspection stays
strict. The proposal binds the complete public activation decision, component,
local ready receipt and signed candidate active guard. Local preparation freshly
loads configured signing/TLS credentials and endpoint provisioning, acquires only
its assigned staging/runtime locks, verifies initial immutable payloads and
publishes/reconciles the exact retained proposal with file/directory synchronization.
No current guard, quarantine marker or customer data is changed. Public checking
attests candidate authorization without claiming preparation durability, current
custody, private-file opening or startup permission. There is no completion
signature in this proposal.

All-feature compilation passed **8.10 seconds**. The first strict lint attempt
refused helper items after an existing test module; the helpers were moved before
that module without suppressing the lint. The corrected all-target/all-feature
lint passed **20.73 seconds**. The expanded native standalone both-cipher API/CLI
matrix is running in `/tmp/keyloom-successor-local-delivery-integration.log`, with
a **19.14-second** build. It adds unavailable other/capture roots, blocked locks,
unknown/conflicting proposals, both file/directory interruption boundaries, exact
proposal retries, unchanged original file hashes, competing global decisions and
offline public candidate checking for all three component kinds. It has no
terminal result yet. No actual Linux local-handoff or real-voter cutover evidence
is claimed. The operator commands are documented in `successor-activation.md`.


The local-handoff minimal-feature check passed **5.24 seconds**. Its updated
**197-file** Linux source cross-built in **1 minute 26 seconds**, and all source
and **5 executable** hashes matched after transfer. The normal-hardening Linux
handoff-preparation workflow is running separately in
`/tmp/keyloom-successor-local-delivery-linux-integration.log`; there is no terminal
Linux preparation result yet. The native preparation run completed its ChaCha
case and is running AES. These runs do not install an active guard or remove
quarantine. Active cutover/completion, runtime successor admission and completed
retries after legitimate active mutations remain implementation work.


### Active successor cutover: implementation under validation

The dedicated local completion, active-status and detached public completion
commands are implemented, with startup-blocker retirement after durable guard
and completion publication. Proof-aware runtime admission and completed retries
allow legitimate mutable state changes. The native standalone both-cipher
cutover workflow is running; no passing cutover result is recorded yet. Earlier
statements that cutover is unimplemented describe older source checkpoints.
Actual Linux cutover, real-voter lifecycle, hardened-container and six-SDK
qualification remain separate pending gates. See [operator procedure](successor-activation.md#complete-one-local-handoff).


### Actual Linux local-handoff preparation checkpoint

The preparation-only 197-file source checkpoint passed the standalone
installation-inventory workflow under required normal operator hardening on
actual x86-64 Linux in **1406.62 seconds**. Both ChaCha20-Poly1305 and AES-256-GCM
passes completed. This checkpoint predates active cutover/completion and runtime
successor admission. It is not cutover, real-voter, container or SDK evidence.
The source and executable fingerprints are retained with the local-delivery
validation artifacts.


### Shared operator output failure preservation

The shared private-output helper now retains uncertain files after write or
synchronization failures and refuses replacement on retry. Three native
operator unit tests passed in **0.01 seconds**, following a **3.07-second** build,
covering partial writes, injected file/directory sync failures, existing-file
retry refusal and symlink preservation. Strict operator/tests lint passed in
**16.53 seconds**. This later helper checkpoint is separate from the frozen
executables used by the in-progress native/Linux cutover matrices. It does not
establish physical power-loss resilience. See [operator guidance](operations.md#uncertain-operator-output).


The follow-up caller review also removed cleanup of partial share sets and
generated identity/recipient directories. Successful identity/recipient
generation synchronizes the parent directory before reporting success. Four
operator unit tests passed in **0.02 seconds** after a **2.32-second** build;
strict lint passed in **1.62 seconds**. The additional failure test retains a
complete first share and a partial second share and refuses directory reuse.
Earlier three-test evidence describes the preceding helper-only checkpoint.


The matching four-test operator checkpoint also passed on actual x86-64 Linux
in **0.05 seconds**, after a **1.86-second** optimized cross-build. Before
execution, all 198 source files and the isolated test executable were SHA-384
verified. The test used a separate scratch root, without replacing any active
cutover executable. Required hardening was configured and no development
bypass supplied; these filesystem unit tests do not initialize or qualify the
daemon memory-hardening path. Container, cutover and physical power-loss
qualification remain distinct.


### Private fixed health metrics: native checkpoint

`GET /v1/system/health/metrics` is implemented on the private operator socket.
It exposes fixed saturating health counters, readiness handler duration and
capacity gauges without database reads, consensus or a human session. The
operator API contract and collector semantics are in `operator-openapi.json`
and [monitoring](monitoring.md#fixed-health-metrics-for-automated-collectors).
Two native health tests passed in **0.30 seconds** after a **14.92-second**
build: sealed-state/audit invariance, private/customer route separation,
bounded fixed fields, busy probe/worker capacity, recovered readiness and
counter saturation. Four denial-collector regression tests passed in
**0.01 seconds**. Strict all-features library/binaries/tests lint passed in
**20.33 seconds**. The initial test-helper compile failure is retained in
ignored checkpoint evidence; the passing run uses the corrected source.

Actual Linux metrics checks are building independently. This newer checkpoint
is not included in the frozen native/Linux cutover matrices already running.
It does not establish timeout-counter behavior in a real partition, collector
integration, workload latency, disk-capacity safety or production load limits.


The matching actual x86-64 Linux health-metrics checkpoint passed both focused
health tests in **0.86 seconds** and four denial-collector regressions in
**0.01 seconds**, after a **47.74-second** optimized build. All 198 source files
and one isolated test executable were SHA-384 verified before execution. The
required-hardening flag was configured without a development bypass, but these
in-process router tests do not initialize or qualify the daemon hardening path.
The separate active cutover tree/executables were not replaced. This is not
real-voter, container, collector/load or full-readiness-regression evidence.


### Real-voter successor cutover: gate running

The dedicated three-voter service/Raft test initializes an actual customer
hierarchy and disabled signing key before capture, then tests complete
successor configuration authorization/readiness and activation, majority
progress before delayed-node delivery, catch-up, exact key preservation,
failover, completed retries and a full sealed restart. It runs default storage
with and without an existing snapshot. It is implemented under validation;
no passing functional result is recorded yet. The corrected native test
compiled in **15.43 seconds**, and strict all-features library/tests lint
passed in **5.99 seconds**. An initial missing local test-helper compilation
failure is retained in ignored evidence.

The matching actual Linux test is running separately after a **50.93-second**
optimized build. All 198 source files and one isolated executable were
SHA-384 verified. Its source tree preserves the compiled fixture path, and
it does not replace the active standalone cutover tree or executables. These
are service/Raft-root checks, not external collector, SDK, alternate-cipher,
container or physical power-loss qualification. Both earlier standalone
cutover runs have completed their ChaCha pass and are running AES; those
partial passes are not terminal full-run success.


### Native fixture path failure and early socket validation

The initial real-voter cutover run failed after terminal retirement in
**708.27 seconds**: readiness correctly refused an unsupported local Unix-socket
path. The fixture now declares shorter endpoints. Public settings generation
also rejects oversized declared and resolved socket paths before publishing
settings, including aliases with an oversized resolved location. Runtime
readiness checks were not weakened. See the path guidance in
[source successor configuration](source-successor-configuration.md).

Two native generation checks passed in **0.00 seconds** after a
**17.48-second** build, covering planned private-path aliasing and oversized
socket paths without creating leaves. Strict all-features library/tests lint
passed in **19.85 seconds**. Matching actual Linux checks passed two tests in
**0.03 seconds** after a **51.22-second** optimized build. All 198 source files
and one isolated executable were SHA-384 verified. These unit tests do not
initialize or qualify daemon hardening.

The corrected native real-voter run is in progress. The earlier frozen Linux
real-voter run continues and has reached successor readiness; it predates the
new early generation check. Neither has a passing full lifecycle result yet.
The failure log and source checkpoints are retained separately; this is not
latest-source CLI, container, SDK or full-suite qualification.


### Standalone cutover terminal checkpoints

The frozen native standalone full workflow passed both storage ciphers in
**3537.56 seconds**. The matching actual Linux standalone workflow passed both
in **3335.72 seconds**. The workflow covers service, local-audit and receiver
roots, interruption/reconciliation boundaries, cold sealed store startup,
explicit unsealing, preservation of the disabled customer key, ordinary audit
mutations/delivery and completed retries while runtime locks are held. See the
source/executable manifests in ignored successor-cutover evidence. These runs
predate the later private-output, health-metrics, endpoint-validation and
startup-handshake edits; they are not latest-source full-suite results.

### Real-voter cold-start failure and corrected startup control

The earlier actual Linux real-voter run failed in **1065.52 seconds** with
`Raft startup timed out` during cold restart. It had already verified delayed
voter catch-up and exact preservation of the disabled customer key. The old
startup path waited ten seconds and could continue into its worker after the
caller abandoned that wait. The failure log is retained.

The corrected path requires explicit caller acceptance before the consensus
loop runs, checks cancellation between storage phases/log entries, retains an
independent stop signal even when the ordinary queue is full, and stops on
final node-handle drop. Its preparation budget is 60 seconds, with bounded
redacted phase/elapsed/storage-validation observations. This is a worker
preparation bound, not a whole-process or readiness objective. Individual
filesystem/cryptographic operations may still need to finish during cleanup.

Native focused results: three handshake tests passed in **0.03 seconds** after
a **19.99-second** build; admission refusal passed in **0.86 seconds**; quorum
replication/failover passed in **16.02 seconds**. Strict all-features
library/binaries/tests lint passed in **22.85 seconds**. Matching actual Linux
results: three handshake tests in **0.04 seconds**, admission refusal in
**1.44 seconds**, and quorum/failover in **21.65 seconds**, after a
**50.05-second** optimized build. All 199 source files and one isolated
executable were SHA-384 verified. In-process tests do not initialize or qualify
daemon memory hardening.

An additional native regression dropped the final node handle and verified
worker termination plus release of the actual voting ownership lock. It passed
in **0.65 seconds** after a **17.55-second** build; strict lint for that
test-only follow-up passed in **6.56 seconds**. That added test is not in the
earlier Linux focused checkpoint. Corrected-source real-voter reruns are now
running separately on native and Linux. Full cutover, container, SDK and capacity
qualification remain distinct gates.


### Native real-voter terminal checkpoint before startup refactor

The shortened-endpoint native three-voter lifecycle passed both existing-snapshot
and no-snapshot variants in **1883.61 seconds**. It preserves exact disabled-key
metadata and private bytes across complete successor activation, majority
progress before delayed delivery, catch-up, failover and full sealed restart.
This checkpoint uses default storage, hierarchy version 5 and the earlier
ten-second startup path; it does not qualify the new startup handshake or
version-6 hierarchy. The initial oversized-path and Linux cold-start timeout
failures remain retained separately.

### Complete purpose-key binding: version-6 native checkpoint

Hierarchy version 6 stores a domain-separated SHA-384 commitment over the typed
complete storage keyring, database identity and cipher. Resident validation and
unseal check this binding in addition to the AEAD key check, so a mismatched
inventory or index key cannot be accepted merely because the record key matches.
The commitment is covered by signed logical state, is unchanged when rekeying
retains the keyring, and changes when storage rotation replaces it. The schema
digest and hierarchy wrapping/record contexts are versioned accordingly; earlier
development state is rejected without automatic conversion.

Five native hierarchy tests passed in **0.01 seconds** after a
**16.90-second** build, covering every purpose key/context mismatch, persistence,
rekey/rotation behavior, corruption and independent layers. Nine signed-state
checks passed in **1.66 seconds**, including commitment-column tampering. The
scoped routing/rekey/rotation/restart check passed in **18.45 seconds**, and
real-voter snapshot catch-up/old-key retirement passed in **114.04 seconds**.
Strict all-features library/binaries/tests lint passed in **23.31 seconds**.
The matching actual Linux version-6 build is running separately.

This is a prerequisite for the standby distribution contract, not an implemented
secret-transfer channel, target authorization, staging or adoption flow. Full
version-6 handover, CLI, SDK and deployment gates remain separate.


The version-6 actual Linux focused sequence is running after a
**50.61-second** optimized build. All 199 source files and one isolated
executable were SHA-384 verified. Its completed stages are five hierarchy
checks (**0.08 seconds**), nine signed-state checks (**3.86 seconds**),
routing/rekey/rotation/restart (**22.80 seconds**) and the actual final-node
handle/ownership release check (**1.36 seconds**). Snapshot catch-up/retired-key
validation is still running. Required hardening is configured without a
development bypass, but these in-process tests do not qualify daemon memory
hardening. There is no terminal full-sequence result yet.


The version-6 actual Linux focused sequence completed successfully. Its final
real-voter snapshot/retired-key-material test passed in **249.31 seconds**. All
five stages, totaling 17 tests/cases, passed. The expected stale-keyring sealing
observation is retained in the log; it is not evidence of automatic adoption.
This checkpoint predates the subsequent shared resident-state ownership refactor
and does not qualify an automatic transfer or full version-6 handover.


## Shared resident ownership and local custody identity

Resident keys, phase and generation observations now support shared worker
state without transferring ownership of the service. Closing the store marks
shutdown, advances its epoch, clears an attached voter's key advertisement and
wipes its managed keyring even while shared state handles remain. Retaining a
voter can continue sealed metadata consensus; final node-handle release is a
separate worker-shutdown boundary.

The shared-ownership snapshot passed focused native checks: two resident tests
(0.42 seconds), retained-voter readiness (3.58 seconds), routing/rekey/rotation/
restart (17.13 seconds), final-node release (0.69 seconds), and strict lint
(7.31 seconds). Matching actual Linux checks passed after a 53.61-second build:
two resident tests (1.04 seconds), retained-voter readiness (8.10 seconds),
final-node release (1.28 seconds), routing/rekey/rotation/restart (22.89 seconds).
All 199 source files and the isolated executable were SHA-384 verified.
Evidence is in `target/validation/resident-ownership`.

A subsequent change gives each opened store an independent random memory-only
custody identity, obtained before persistent changes. Readiness observations
bind this identity and the epoch. This is not peer authorization. Four native
resident tests passed (0.82 seconds after a 19.15-second build), including
same-database reopen with a reset counter and poisoned-lock cleanup. Two native
private-health tests passed (0.40 seconds), and strict all-features library,
binary and test lint passed (22.91 seconds). Matching Linux checks for this
subsequent source are pending at this entry.

These are library/in-process evidence, separate from hardened daemon execution,
containers and SDK matrices. No automatic peer transfer, operator approval,
pending-key staging or committed-state adoption is implemented by this change.
Hierarchy version 6 still requires fresh development storage. Earlier version-5
handover matrices do not qualify this version-6 source.


The subsequent custody-instance actual Linux sequence also passed: four resident
checks in **1.72 seconds** and two private-health checks in **0.53 seconds**,
after a **52.74-second** build from an isolated `/tmp` source root. All 199
source files and one executable were SHA-384 verified before execution. Evidence
is in `target/validation/custody-instance`. These checks include both pinned
ciphers for owner close, lifecycle invalidation and same-database reopen; lock
poisoning is checked with the default cipher. This closes the focused custody
checkpoint, not milestone 4 or the overall roadmap.


## Version-7 immutable manual-maintenance intents

The existing manual workflow now prepares one immutable proposal before share
collection. Storage rotation prepares its exact new complete purpose-keyring in
memory; commit cannot silently generate a different replacement. The public
intent binds the operation, manual-only distribution mode/empty target list,
database and cipher, current/proposed hierarchy and storage-key versions,
complete-keyring commitments, machine authority, fixed effective roster,
initiating node/leader term and cluster manifest, approval policy and expiry.
Share, commit and cancel require the matching digest. A wrong digest cannot
clear an otherwise valid quorum. Both monotonic and wall-clock expiry are
checked, with policy and approval revalidation immediately before commitment.
Version-2 durable receipts retain the full intent; bounded scalar completion
receipts in encrypted audit bind its digest. Surrounding signed state provides
authenticity; a digest or copied JSON receipt is not an authorization token.

Hierarchy version **7**, a required maintenance-format schema marker and an
updated cluster manifest make this an explicit breaking development contract.
Use fresh storage and do not mix peer versions. Version-5/6 deployment, SDK and
handover checkpoints do not qualify this layout. The current mode is still
**manual-only**; automatic target authorization, KEM channel, staging, adoption,
availability-oriented rotation and compromise-recovery flows are not available.

The initial regression sequence exposed an old audit-receipt decoder and test
requests missing the required digest. Both were repaired; failed logs are kept.
A strict-lint finding in a test comparison was also corrected. Native version-7
integration checks passed: identity **20 tests / 25.21 s**, CLI **3 / 5.53 s**,
sealing **36 / 29.41 s**, storage hierarchy **8 / 2.63 s**, after a **25.45 s**
build. Signed-state **9 / 1.58 s** and hierarchy **4 / 0.01 s** checks passed.
The later owner-close/start-revalidation follow-up has separate final focused
checks: preparation **4 / 1.76 s**, cleanup **2 / 1.67 s**, audit filter
**23 / 7.33 s**, and strict all-features lib/bins/tests lint **24.68 s**.
This preserves source chronology rather than claiming one final-byte full suite.

Latest native real-voter checks passed: snapshot catch-up and retired key
material **111.56 s**, stale-key observation **3.52 s**, and terminal/draining
reconciliation **11.33 s**. All are functional engineering evidence. The matching
Linux library sequence is still running after a **55.44 s** optimized build;
all **200 source files and one executable** were SHA-384 verified before guest
execution. Evidence and exact pending handles are recorded under
`target/validation/maintenance-intents-v7`. No new hardened-daemon, container,
SDK matrix or production qualification is claimed.


The final version-7 Linux sequence completed successfully: **45 tests** across
eight filters. Exact results are retained in
`target/validation/maintenance-intents-v7/STATUS.md`: store::maintenance::tests **4 / 3.37 s**; operator::maintenance::tests **2 / 1.91 s**; hierarchy::tests **4 / 0.03 s**; state::tests **9 / 2.62 s**; audit::tests **23 / 8.30 s**; snapshots_catch_up_a_disconnected_replica_and_retire_old_key_material **1 / 168.09 s**; stale_storage_keyrings_emit_one_local_observation_and_remain_sealed **1 / 6.60 s**; stale_key_reconciliation_preserves_terminal_and_draining_admission_states **1 / 17.16 s**. Runtime source, configuration and fixtures match the captured snapshot; six
documentation files have later runbook/evidence updates and are recorded
separately. Latest native API digest/quorum (**1 / 1.27 s**) and offboarding/rekey
(**1 / 2.56 s**) follow-ups passed. All controlled sessions are terminal. This
closes the local immutable-maintenance checkpoint, not milestone 4 or the full
roadmap.


## Internal standby preparation receiver

The peer listener now implements a dedicated authenticated preparation receiver,
with separate ML-DSA signature purposes and a transcript-bound ephemeral ML-KEM
channel. The fixed 134-byte storage-only payload carries no parent keys. Four
exchanges and one pending candidate per target are bounded; the candidate lease
is at most 60 seconds and exact retries do not extend it. Sixteen public replay
entries are retained until intent expiry without evicting live entries. Manual
and compromise-recovery intents cannot request automatic distribution.

Review found that an exchange-owned KEM secret could outlive sealing. Challenge
secrets are now owner-managed, wiped through retained handles on invalidation,
and consumed only while a resident lifecycle read guard drains local plaintext
work before seal completion. Voter shutdown/worker exit invalidates preparation
admission. The poison-state check was strengthened to reject challenge creation;
a stale test expectation was repaired. A further reset-under-lock fix makes
explicit sealing recover poison even without an intervening status/cleanup call.

Native checks passed with source chronology retained: seven managed receiver
checks **20.36 s**, seven poison-reset checks **21.35 s**, final reset follow-up
**1 / 5.47 s**, strict all-features lib/bins/tests lint and its final cached
check **0.38 s**. Post-managed integration passed sealing **36 / 29.19 s** and
stopped-worker fault observation **1 / 3.94 s**. Earlier affected hierarchy,
rollover, audit, startup and quorum checks are recorded separately.

The broader actual Linux snapshot passed **32 tests in ten filters**. A separate
freshly forced final build (**51.48 s**) then passed **16 tests in three filters**:
key_preparation **7 / 51.59 s**; resident_ownership_tests **4 / 1.39 s**; hierarchy::tests **5 / 0.02 s**. Each isolated guest snapshot had **204 files and one executable** SHA-384
verified before execution. All final captured files matched the workspace before
this evidence append. Tables, source/executable manifests, failures and source
chronology are in `target/validation/peer-key-preparation/STATUS.md`.

These are functional library/in-process results, not hardened-daemon execution,
container/SDK matrices, capacity or production qualification. The operator mode
still starts only manual-only intents. Source ceremony/quorum integration,
remote cancellation/status and authoritative commit/adoption remain incomplete.
See `peer-key-preparation.md`; this does not close milestone 4 or the roadmap.

## Internal quorum-gated standby sending and committed adoption

The internal source now issues a storage-only transfer capability only after
verifying the current unseal quorum against the live hierarchy. It revalidates
operator authority during delivery, requires acknowledgements from every exact
approved target and rejects missing or expired preparations at commitment.
Authoritative receipt reconciliation can adopt a matching unexpired candidate
without requiring its initiating leader or human session to remain active.
Adoption checks the complete policy/keyring commitment, inventory and decrypted
record routing bindings, and cannot reopen closed custody. Effective local and
peer key-readiness advertisements also require current open custody.

Current native `key_preparation` passed **11 / 43.95 s**. Actual x86_64 Linux
passed the same **11 / 85.99 s**, plus resident ownership **4 / 1.43 s** and
hierarchy **5 / 0.02 s**. Both pinned ciphers are exercised by adoption and real
TLS preparation cases. Strict all-features lib/bins/tests lint passed **4m45s**;
the subsequent comment-only edit passed formatting. These are scoped checks,
not a complete final-source all-features suite.

The isolated Linux primary crate was forcibly rebuilt from its own absolute
source path (**51.81 s**). The guest verified **204 captured source files and one
executable** using SHA-384 before running with
`KEYLOOM_REQUIRE_HARDENING=1`. Later documentation changes are tracked separately;
compiled source, configuration, dependency manifests and captured fixtures were
verified unchanged. See `target/validation/standby-adoption/STATUS.md` for logs,
source/executable manifests and environment details. These are functional
library/in-process results, not daemon, container, SDK or capacity qualification.
Docker was not restarted.

The complete default-feature native library regression is still running; its
outcome must be collected before claiming a complete-suite result. Public start
requests still create manual-only intents. Remote cancellation/status, uncertain
outcome reconciliation, public mode/target selection, distinct compromise
recovery and broader deployment gates remain unfinished. The cancellation gate
in `standby-key-distribution-design.md` specifies commit-race protection and
retirement of in-flight challenges; it is not yet implemented. This checkpoint
does not complete milestone 4 or the seven-milestone roadmap.

## Internal standby cancellation/status and local application fence

A dedicated signed control channel now reports exact-intent preparation,
commitment, adoption, sealing, retirement/expiry or unknown outcomes. Requests
bind action, target, nonce and bounded expiry under two new independent machine
signature purposes; replies bind the complete request. The fixed-roster manifest
is now version 9. Hierarchy/keyring/receipt formats remain 7/2/2. Older manifests
are not a compatible rolling-upgrade path; preserve old development state and
provision a homogeneous fresh cluster.

Cancellation obtains a fresh majority barrier, then examines protected policy
under a local consensus application fence and verified database read view. A
matching committed receipt takes precedence and preserves its pending candidate.
Otherwise exact retirement invalidates matching pending/challenge secrets and
prevents late registration/staging. The fence is acquired after the local
resident/database locks, and contains no peer wait. Its idle handle is weak, so
it does not retain voting ownership after worker exit. A failed source
preparation attempts cancellation within its original total budget; unreachable
targets remain unknown and bounded by their original leases.

Review found that a SQLite WAL snapshot alone did not exclude local Raft
application. Preliminary 16-case native/Linux passes are retained separately;
they do not prove that boundary. The final test explicitly checks exclusion of
local application while the other voters make majority progress. An initial
fixture integer-type error was corrected before the successful final runs.

Final native checks passed preparation **17 / 66.21 s**, voting-owner release
**1 / 0.65 s**, strict all-features lib/bins/tests lint **1m17s** and formatting.
The final actual x86_64 Linux snapshot passed preparation **17 / 125.54 s**,
rollover **5 / 1.75 s**, hierarchy **5 / 0.02 s**, voting-owner release
**1 / 1.01 s**, and resident ownership **4 / 1.42 s**. The primary crate was
forcibly rebuilt from its own isolated source path (**59.58 s**), and the guest
verified **207 captured source files and one executable** before execution.
Source/configuration/fixture bytes remained unchanged; later documentation
changes are listed separately in `target/validation/standby-control/STATUS.md`.

These are functional library/in-process results using Linux
`KEYLOOM_REQUIRE_HARDENING=1`, not daemon/container, SDK, capacity or production
qualification. Docker was not restarted. The earlier broad native library run
is still running on its pre-control source; it is not a final-source full-suite
pass. Public start still creates manual-only intents. Operator cancellation and
status, uncertain-outcome reconciliation, public mode selection, distinct recovery
and full three-/five-voter workflows remain incomplete. This checkpoint does not
close milestone 4 or the full roadmap.

## Bounded maintenance receipt history and operator outcome lookup

The authenticated application schema now retains the latest 32 committed
maintenance generations in a format-1 history. Receipt insertion/pruning,
hierarchy change, inventory and completion audit commit together. The exact
historical receipt can be queried after later operations, sealing and restart;
absence is unknown, not rollback. Peer control reports `superseded` for a
retained receipt older than the current hierarchy. The manifest is now 10;
hierarchy/keyring/receipt formats remain 7/2/2. Use fresh homogeneous development
stores; existing files are not repaired or overwritten implicitly.

`POST /v1/system/key-maintenance/outcome` requires a human status role and the
saved complete intent/digest. It has an 8-KiB body limit and dedicated one-worker
budget, keeping ordinary body limits and lifecycle-worker slots unchanged.
Cancellation returns local-session closure and exact-target observations, which
are recorded in its protected audit. Unreachable peers are distinct from
verified unknown replies. The CLI reads private bounded saved-intent files and
validates outcome, receipt and target binding before reporting it. See
`key-maintenance-outcomes.md` and the operator OpenAPI contract.

The first API check exposed the earlier 512-byte ordinary body limit; a scoped
override fixed it. Later review made the new text primary key explicitly
non-null, because null IDs could defeat retention pruning. Final retention tests
reject a null ID and preserve the 32-row bound. Final native and actual Linux
checks both passed **35 cases**: API **2**, history **3**, preparation/control
**18**, signed logical state **9**, cancellation audit **1**, JWT role integration
**1**, and the real operator CLI **1**. The native preparation group took
**70.68 s**, Linux **146.84 s**. Strict all-features lib/bins/tests lint passed
**45.12 s**; formatting passed.

The isolated Linux build was forced from its own absolute source path
(**1m43s**). Before execution the guest verified **209 captured source files,
four ELF binaries and the runner**. Linux used `operator-cli,test-faults`,
`KEYLOOM_REQUIRE_HARDENING=1`, restrictive umask and two test threads; native used
all features. Exact per-filter counts/timings, source/executable hashes,
environment and chronology are in
`target/validation/maintenance-outcomes/STATUS.md`. These are library/in-process
operator API and real CLI results, not hardened-service/container, SDK, capacity
or production qualification. Docker was not restarted.

The earlier broad default-feature native run also completed: **200 passed,
0 failed / 2757.76 s**. That source predates control/history changes and does not
establish a complete-suite pass for this final source. Its retained log resolves
the running-baseline notes in the preceding checkpoints.

Public start still creates only manual-only intents. Public distribution/target
selection, complete availability/recovery ceremonies, three-/five-voter and full
route/CLI failure gates remain unfinished. This checkpoint does not complete
milestone 4 or the seven-milestone roadmap.

## Public distribution selection and customer HTTP observations

This is a scoped engineering checkpoint, not a final-source full-suite or
production qualification result. Runtime membership remains fixed.

The public maintenance start contract now binds `manual-only` (default), explicit
`availability` recipients, or `compromise-recovery` before approvals. Availability
and compromise recovery apply only to storage rotation. Invalid recipient sets
are rejected; a failed required target is never silently removed. Completion adds
`maintenance_result` with the durable receipt and exact excluded nodes. Use the
saved-intent outcome lookup to inspect adoption separately from commitment.

Native all-feature evidence for the distribution checkpoint:

- Six public workflow tests passed in 161.00 seconds. Each covers three/five
  voters and both storage ciphers. Coverage includes distinct human quorums,
  invalid selections, failed required targets, completion-audit rollback,
  disconnected commit replies, failover after commitment, leadership loss after
  the first prepared acknowledgement, obsolete-share rejection before transfer,
  and manual recovery of excluded peers.
- The real CLI ceremony passed in 111.76 seconds on the preceding checkpoint
  with the same production workflow. Later changes added failure tests. It uses
  a child CLI against in-process private servers, not a hardened daemon image.
- Eighteen preparation, seven store-maintenance, four operator-maintenance,
  five hierarchy and four resident-owner cleanup checks passed separately.
- Strict all-target/all-feature lint passed before customer telemetry was added.

The immutable distribution source snapshot is
`/tmp/keyloom-operator-distribution-source-20261230-021831`; its 225-file SHA-384
manifest and the Linux executable manifest are retained under
`target/validation/operator-distribution`. Linux binaries compiled successfully
and source/binary hashes were checked on the two-CPU x86_64 guest. Its concurrent
public matrix finished with two passes and four failures in 558.91 seconds
(unavailable responses, timeouts and a paused-reply observer timeout). The gate
remains open; compilation and hash verification are not execution success.
A serial rerun is in progress without changing production deadlines. Complete
diagnostics and any reruns must be recorded explicitly. Earlier internal-protocol Linux evidence does not qualify
this public workflow.

The next monitoring increment adds fixed private `customer_http` observations:
started/completed/abandoned handlers, in-flight count, status classes, completed
handler duration and fixed cumulative buckets. Scrapes perform no database,
quorum or identity-provider operation and retain no request content or labels.
Native cancellation/saturation (two), private metrics (three), privacy (13) and
security (21) checks passed. The sealing regression initially passed 35/36; the
one-second expiry fixture could expire before start returned under load. Its
test-only lifetime was increased to five seconds and the isolated expiry check
passed in 6.05 seconds. This is split-run evidence. Strict lint passed before
that test-only lifetime adjustment. Actual Linux telemetry execution is pending.
See `target/validation/customer-http-metrics` for scoped native logs and source
hashes. No final-source broad-suite or container success is claimed here.

Operator instructions are in `key-maintenance-outcomes.md`, metrics semantics in
`monitoring.md`, and reproducible checks and remaining gates in `qa-handoff.md`.
No Docker restart was performed. Dynamic membership, remaining logical-state and
audit gates, state-size/alert delivery work and deployment qualification remain.


### Cached state-size observations follow-up

The private metrics response now also contains a cached `logical_state` sample:
last successful signed-state sequence, row count, typed-cell byte count and age,
plus verification failure observations and the existing scan bounds. It reuses
the required verification scan; metrics collection acquires no database lock.
Failed verification never publishes unverified counts. Cached older values are
not proof of current integrity, commitment, readiness, quorum or disk capacity.
The hash input and persistent signed-state format are unchanged.

At `/tmp/keyloom-monitoring-source-20261230-024037`, scoped native checks passed:
signed-state 9, database 3, telemetry/cancellation 3, hierarchy 5, store maintenance
7, private metrics 4, privacy 13, sealing 36, security 21 and public distribution 6
(107 total). The combined distribution run took 161.47 seconds. Strict
all-target/all-feature lint, formatting and whitespace checks passed. The
183 local links in the affected operator/QA/roadmap documentation resolve.
JSON syntax is checked; no independent JSON Schema validator was installed.
This is not the full library suite, container, SDK or deployment qualification.
The selected Linux harnesses compiled; actual execution is still pending.
Source/executable manifests and scoped native logs are retained under
`target/validation/monitoring-observations`.

On the earlier distribution-only Linux snapshot, all six public cases passed
serially, each across both ciphers and three/five voters. The initial concurrent
run's 2 passes/4 failures remain recorded as resource-pressure evidence on the
two-CPU colocated test guest. No production deadline was widened. Supporting
preparation, identity and real CLI gates are still in progress. Results from
that earlier snapshot are not a Linux pass for the later monitoring source.


### Completed scoped Linux checkpoints

The distribution-only snapshot completed all 49 scoped Linux tests, including
both real CLI gates. Its distribution CLI matrix took 284.66 seconds. Per-group
counts, logs and the retained concurrent failures are under
`target/validation/operator-distribution`. Serial execution passed without
widening production deadlines; the concurrent two-CPU result remains capacity
evidence. Removed-node behavior still depends on online membership work.

The later combined monitoring snapshot
`/tmp/keyloom-monitoring-source-20261230-024037` completed all 102 scoped Linux
tests in ten nonempty groups: state 9, database 3, telemetry 3, health 4, hierarchy
5, maintenance 7, privacy 13, sealing 36, security 21 and public distribution 1.
The public test loops over three/five voters and both ciphers; it took 145.32
seconds. Its 226 source-file hashes and seven artifact hashes (four ELF harnesses
plus scripts/instructions) were verified on the guest before and after execution.
Native scoped checks for the same production changes total 107 passes.

Linux used a non-root account on the dedicated two-CPU guest, serial test
execution and `KEYLOOM_REQUIRE_HARDENING=1`; exact OS/resource details are in the
recorded environment JSON. Native all-feature checks and the Linux
`operator-cli,test-faults` build are separate. These are in-process server and
functional harness checks, not hardened daemon/container, SDK, throughput or
final release qualification. No Docker restart was performed.

`target/validation/monitoring-observations` contains manifests, environment,
per-group counts, logs, reproduction instructions and
`source-and-harnesses.tar.gz`. The capsule keeps the exact source and embedded
fixture path used by the prebuilt Linux harnesses. Documentation inside it is
frozen for that build; the working-tree runbooks include later validation notes.
The wider seven-milestone roadmap remains open.


The service CI test commands now use `--test-threads=1`, matching the passing
small-guest execution mode rather than the reproduced concurrent timeout setup.
This configuration change does not widen production deadlines. The entire hosted
CI job was not run in this session; the scoped actual Linux commands above were.


## Complete Raft configuration boundary foundation

The runtime snapshot validator and offline inspector now share a bounded,
canonical full-ConfState model. It preserves incoming/outgoing voters, learners,
next learners and automatic joint exit. Invalid role combinations, duplicate or
zero identifiers, and excessive membership are rejected. Fixed-roster admission
still requires exactly the trusted three/five voters, with all learner/joint
fields and automatic exit absent. This strengthens the current boundary; it does
not authorize or enable dynamic membership.

The source at `/tmp/keyloom-membership-shape-source-20261230-031441` passed 14
native and 14 actual Linux checks: configuration shape 3, authenticated snapshot
artifacts 2, offline inspection 8, and the real TLS fixed-roster workflow 1. The
last test loops over both ciphers and three/five voters, including rotation,
failover and compromise recovery. Strict all-target/all-feature native lint and
formatting passed. The 227-file source manifest and three artifact hashes were
checked on the guest before and after serial execution. Scoped logs and counts
are under `target/validation/membership-configuration`. No Docker restart occurred.

This later source checkpoint does not inherit a current full-suite pass from the
preceding monitoring snapshot. No persistent format or customer API changed.
Startup still reconstructs fixed membership from pinned bootstrap settings;
durable applied configuration, rooted authority, approvals, transport integration
and membership operation receipts remain open. The online membership contract
and the full seven-milestone roadmap remain active.


## Authenticated applied configuration persistence

Development cluster manifest 11 persists complete applied membership and its
immutable bootstrap in the signed application inventory. Restart uses that record
rather than seed configuration. Missing records, ordinary SQL changes, mismatched
snapshot metadata and invalid application boundaries fail closed. Cold
transformation copies complete configuration; its long-running workflow validation
is still pending. Online configuration changes remain disabled.

The source at `/tmp/keyloom-applied-membership-source-20261230-034600` passed
40 scoped Linux tests in nine nonempty groups: membership 5, storage 6, state 9,
schema 3, inspection 8, identity rekey 1, manual CLI 1, cluster marker 1 and
distribution 6. The distribution group took 755 seconds. Source and artifact
hashes were verified on the guest before and after execution. Logs and counts
are under `target/validation/applied-membership`.

That snapshot predates subsequent development/test PQC optimization overrides.
After the profile change, the five focused native groups passed 31 tests,
all six native distribution workflows passed (247.81 seconds), and strict native
all-feature/all-target lint and formatting passed. The optimized public
known-answer selection passed two cases covering 50 key-generation examples.
The fresh optimized Linux snapshot at
`/tmp/keyloom-applied-membership-optimized-source-20261230-040449` passed the
same 40 scoped checks. Its six-case distribution group took 776.05 seconds.
The 227 source and 10 artifact hashes matched before and after execution.
Its separate logs/counts are under the checkpoint's `optimized-linux` directory;
these are two runs of the same cases, not 80 distinct tests.
The earlier unoptimized cold-handoff run failed at 1710.86 seconds with
`audit commit unavailable` in its snapshot-enabled variant; its non-snapshot
variant completed. Its failed log is retained. The separate optimized native
cold-handoff run passed both variants in 1458.66 seconds for the immutable
applied-membership source checkpoint. The corresponding optimized Linux cold-handoff passed both variants in
1915.91 seconds with matching post-run source/artifact hashes.
Later purpose-restriction Rust changes are a separate checkpoint and are not
qualified by this earlier pass. Separate logs and results are recorded in the checkpoint status. No zero-match selection is counted. These are scoped functional
checks, not a final-source full-suite or release-qualification result.


## Explicit machine-key purpose restrictions

Machine public keys now support an explicit nonempty purpose set. Signing,
public/historical verification and capsules enforce it before accepting a proof;
active status and version bounds cannot grant excluded purposes. Null, empty,
duplicate and unknown permissions are rejected. Omitted permissions preserve
founding-key encoding and behavior. Restrictions are included in the pinned
trust digest. Fixed-roster machine rollover preserves them for retained and
replacement keys and rejects implicit changes. This is not rooted membership
admission or an enabled online roster operation.

Source snapshot `/tmp/keyloom-purpose-restrictions-source-20261230-042858` passed
46 native checks across trust 8, rollover 6, state 9, membership 5, storage 6,
schema 3, inspection 8 and the real TLS fixed-roster workflow 1. That final
workflow covered both ciphers and three/five voters in 51.08 seconds. Strict
all-target/all-feature native lint, formatting and the Linux cross-build passed.
Actual Linux execution and corresponding post-run evidence remain pending
until the preceding cold-handoff run finishes on the dedicated small guest. Logs and the source manifest
are under `target/validation/purpose-restrictions`. Preceding cold-handoff
results do not qualify this later source change.


## Public-only founding authority preparation

The host operator client now prepares canonical public founding documents and
verifies them against an independently supplied root digest. The document binds
the cluster, complete initial configuration, public machine keys and explicit
purposes, transport descriptors, identity policy fingerprint and an independent
distinct-approver requirement. These commands do not read referenced signing/TLS
secrets, initialize storage or install runtime authority. Manifest 11 remains
fixed-roster; startup root consumption and the revision chain are still open.

The immutable source at
`/tmp/keyloom-founding-authority-source-20261230-044423` passed 51 scoped native
checks: authority 4, trust 8, rollover 6, state 9, membership 5, storage 6,
schema 3, inspection 8, fixed-roster TLS workflow 1 and actual root CLI 1.
The TLS workflow covers both ciphers and three/five voters in 51.14 seconds.
Strict all-target/all-feature lint, formatting and the Linux cross-build passed.
Actual Linux execution remains pending behind the earlier active cold-handoff
run on the small guest; its absolute service/control binaries are preserved.
Logs, counts and the source manifest are in `target/validation/founding-authority`.

The prepared Linux matrix includes every purpose-restriction group plus the new
authority and CLI checks. That older purpose snapshot was staged but has not
executed; do not label it passed by borrowing this newer source's results.


The founding-authority snapshot subsequently passed the corresponding 51 actual
Linux checks in ten nonempty groups, including root CLI with normal memory
protections and the real TLS workflow (144.93 seconds). Its pre/post verification
matched 231 source files and six artifact/dependency entries. Full logs/counts are
in `target/validation/founding-authority/linux`. The snapshot is unchanged from
the native run; later edits are documentation/evidence only. This is a scoped
functional checkpoint, not a full-suite, SDK, container or release qualification.
The earlier purpose-only snapshot was staged but not executed separately.


## Runtime founding-root binding, manifest 12

Optional rooted fixed-roster startup now requires an independently pinned public
root, its exact explicit trust file and a configured identity policy. Machine
preflight precedes application-state opening. Fresh bootstrap persists canonical
root/digest in signed inventory; later startup checks committed identity policy.
Root removal/replacement, missing rows even with a newly signed head, ordinary
SQL root changes and snapshot substitution are refused. Transport descriptors
come from the root rather than advisory seeds. Public inspection verifies the
stored body and pin without loading the external root file. Rooted cold
machine-authority transformation is refused until the revision path exists.

Development manifest 12 applies to rooted and unrooted fixed clusters; older
cluster formats are rejected without migration. Preserve valuable directories.
The new signed root is public bootstrap metadata, not the secret wrapping root.
Offline command summaries now say runtime installation is not checked.

The source `/tmp/keyloom-runtime-root-source-20261230-052631` passed 59 scoped
native checks in fifteen nonempty groups: authority 4, trust 8, rollover 6, state
9, membership 5, storage 9, schema 3, inspection 8, fixed TLS 1, rooted TLS 1,
stopped inspection 1, root CLI/daemon preflight 1, cluster marker 1, rekey 1 and
manual CLI 1. Rooted TLS covers three/five voters and both ciphers, including
policy reload/restart, wrong old policy, seed edits, snapshots and removal refusal.
Stopped inspection covers unrooted three and rooted three/five voters. Actual
daemon preflight refuses unrestricted fallback before creating state.

Strict all-feature/all-target lint, formatting and Linux cross-build passed.
The 233-file source and eleven artifact/dependency manifest entries were verified
on the guest before the current serial Linux matrix; execution is still running.
Root CLI/negative-daemon helpers respect the hardening flag; older integration
helpers may explicitly use development mode. These in-process functional checks
do not establish hardened daemon/container, SDK, capacity or release qualification.
Logs/counts and a source/harness capsule are in `target/validation/runtime-root`.
Full revisions, effective mutable membership trust, approvals, join/promotion/
removal/replacement and the other open roadmap milestones remain incomplete.


The runtime-root 052631 snapshot subsequently passed all 59 actual Linux checks
in fifteen nonempty groups. Pre/post manifests matched 233 source files and
eleven artifact/dependency entries. The rooted/unrooted TLS, stopped inspection
and real root CLI/daemon checks all passed. Exact per-group times/counts/logs are
under `target/validation/runtime-root/linux`; their protection limits above remain.
No Docker, SDK or release qualification is implied. No Rust changes occurred
after the validated snapshot; later clarification is documentation/evidence only.

## Durable current membership view, manifest 13

This checkpoint adds a separately persisted root-derived membership view and the
private human-status membership read API/CLI. Only exact genesis/revision zero
is accepted; online transitions remain disabled. Missing view state and signed
ordinary-SQL attempts to introduce a later revision are rejected.

Frozen source: `/tmp/keyloom-membership-view-source-20261230-055949` (234 files).
Evidence: `target/validation/membership-view/`. All 62 scoped native checks passed
in sixteen nonempty groups, including eleven storage artifact checks and the
new authenticated membership API/real CLI check. Strict all-feature/all-target
native lint, formatting and whitespace checks passed. This is scoped engineering
evidence, not a full-suite, SDK, container, capacity or production qualification.

Linux uses the same frozen source and cross-built artifacts on the non-root
validation VM. Its initial run passed eight groups, then stopped because TLS
fixtures were absent at the compiled-in absolute path. The frozen fixtures were
verified and provisioned there; the remaining groups resume separately. Preserve
the initial failed attempt and resumed results. All 62 Linux checks ultimately passed across sixteen nonempty groups. Post-run
hashes matched 234 source files, eleven artifact/dependency entries and all 33
provisioned fixture copies. The evidence status file records this split run.

Later working-tree documentation clarifies the operator API error descriptions
and records this evidence; Rust source is unchanged from the frozen capsule.
The broader roadmap, including authorized online membership transitions, remains
incomplete.

## Offline transition planning and human approval collection

Frozen source: `/tmp/keyloom-membership-planning-source-20261230-062023`
(239 files). Evidence: `target/validation/membership-planning/`. All 94 scoped
native and 94 actual Linux checks passed across sixteen nonempty groups each.
Both selections include all 25 identity integration tests, eleven membership
checks (six new planning checks), six authority checks (two new intent checks),
and the actual plan CLI, plus retained trust, storage, inspection, fixed/rooted
cluster and operator regressions. Strict all-feature/all-target native lint,
formatting and whitespace checks passed.

Linux pre/post hashes matched all 239 source files, twelve artifact/harness
entries and 33 provisioned fixture copies. Native post-run hashes matched nine
executable/harness entries. The complete Linux selection ran without failure.
A retained pre-final source failure led to checking current configured human
role/slot bindings instead of trusting mutable authorization fields; final
identity tests cover that refusal. Review also found and corrected unknown-field
handling for the no-argument joint-exit action.

The implementation computes learner/joint/exit plans through the consensus
library, preserves deferred learners, bounds membership/retirement inventories
and retires outgoing identities only after final exit. The collector binds
random expiring intents to the exact plan, current coordinates and complete
target-authority digest; it counts distinct configured humans/custodian slots
and revalidates policy, expiry, roles and live denials. No bearer token is held
or serialized in assertions.

These are preparation/authorization building blocks. No online membership API,
rooted successor revision, durable configuration-entry application or joining
node admission is enabled. Plan and assertion output is not permission to bypass
the current fixed-roster, genesis-only or normal-entry guards. The broader
roadmap remains incomplete. Later changes are QA/evidence documentation only;
no SDK/container/full-suite/capacity/production qualification is claimed.

## Rooted public successor verification, manifest 14

Frozen source: `/tmp/keyloom-membership-successor-source-20261230-064902`
(241 files). Evidence: `target/validation/membership-successor/`. All 100
final-source scoped native and 100 actual Linux checks passed across sixteen
nonempty groups each. Both include twelve authority tests with six successor
cases, the complete 25-test identity suite, eleven membership tests, eleven
storage artifact tests, schema/trust/rollover/inspection and fixed/rooted
cluster regressions, stopped inspection and actual operator/root/successor/plan
CLI workflows. Strict all-feature/all-target native lint, formatting and
whitespace checks passed.

Linux pre/post hashes matched all 241 source files and twelve artifact/harness
entries, and all 33 provisioned fixture copies matched before and afterward.
Native post-run hashes matched nine executable/harness entries. A previous
passing native run is preserved separately; it does not qualify the final
mutation-retirement end bound. The corrected source was rebuilt and all
selections rerun. Later working-tree changes are evidence documentation only.

Manifest 14 uses format-2 membership views with effective trust and authorizing
transition digests and distinct membership-transition/possession purposes.
Public verification checks rooted predecessors, exact planned complete
configurations, descriptor/key restrictions, distinct assertion structure,
application boundary coordinates, possession, and finite per-purpose history.
Admission/promotion grants have start bounds; retirement preserves those starts.
Mutation retirement ends at the last pre-change expected application version,
not a Raft index or an unrelated counter.

Successor tests cover three/five-voter replacement, joint preservation, finite
history, retirement after promotion, retroactive grants, self-authorized
admission, transplanted predecessors/epochs, unrelated purpose grants, duplicate
assertions, altered boundaries, retired ID/key/pin/endpoint reuse, gaps/reordering,
canonical/bounded chains and failed-append preservation. Actual public CLI checks
require no referenced private machine/TLS files or application state.

This does not install successors or prove durable commit, actual captured
artifact counters, independent human signatures or live quorum. Runtime still
requires genesis authority and refuses non-normal entries. Server-backed pending
operations, durable configuration-entry apply/replay/snapshot/receipt/audit and
effective transport publication remain open, as do other roadmap milestones.
No SDK/container/full-suite/capacity/production qualification is claimed. Use
fresh development state and newly prepared roots; no migration is supplied.

## Durable authority-chain inventory, manifest 15

Frozen source: `/tmp/keyloom-membership-chain-source-20261230-071036`
(243 files). Evidence: `target/validation/membership-chain/`. All 106 scoped
native and 106 actual Linux checks passed across sixteen nonempty groups each.
Both include fifteen authority checks, fourteen storage-artifact checks, the
complete 25-test identity integration suite, eleven membership checks, plus
trust/rollover/state/schema/inspection, fixed/rooted cluster workflows, stopped
inspection and actual root/successor/plan/operator CLI checks. Strict native
all-feature/all-target lint, formatting and whitespace checks passed.

Linux pre/post hashes matched all 243 source files and twelve artifact/harness
entries; 33 fixture copies matched before and afterward. Native post-run hashes
matched nine executable/harness entries. The retained capsule and exact group
counts identify the tested bytes. Later changes are QA/evidence documentation
only, not Rust or runtime configuration.

Fresh rooted initialization persists the canonical revision-zero chain with root
and view in one transaction. Every chain column participates in signed logical
inventory. Pinned reads validate bounded canonical documents, singleton,
root/revision/digest bindings and exact independent root/current-view agreement.
Missing chain state is not reconstructed even with a new otherwise valid signed
head. Tests cover replacement by another valid public chain through ordinary
signed SQL, deletion, rollback and unchanged application/head boundaries.
Replicated statements cannot control the owner's transaction or connection
policy; scope cleanup permits the owner to roll back or commit normally.

Snapshot and public inspection paths include this inventory; synthetic genesis
derives the zero-revision chain from the immutable root rather than copying a
current successor. A valid successor plus matching view is not a live permit:
runtime still requires exact genesis/fixed configuration and rejects non-normal
entries. Server-backed pending operations, atomic configuration-entry
chain/view/configuration/receipt/completion audit, replay/snapshot effective
trust and transport/join readiness remain open. Other roadmap milestones also
remain incomplete. No SDK/container/full-suite/capacity/release qualification
is claimed. Use fresh development stores; no migration or silent repair exists.


## Atomic membership application engine, manifest 16

Frozen source: `/tmp/keyloom-membership-application-source-20261230-075719`
(245 files). Evidence: `target/validation/membership-application/`. All 113 scoped
native checks passed across sixteen nonempty groups. This includes 21 authority
checks (six application cases), fifteen storage-artifact checks, the complete
25-test identity integration suite, fixed/rooted cluster workflows, stopped
inspection and actual root/successor/plan/operator CLI checks. Strict native
all-feature/all-target lint passed for the frozen implementation; formatting
and whitespace checks passed afterward. Native post-run hashes matched nine
executable/harness entries. All 113 actual Linux checks also passed across the
same sixteen groups, with required process hardening enabled. Linux pre/post
hashes matched all 245 frozen source files and twelve artifact/harness entries.
Only roadmap, operator guidance and validation documentation differ from the
frozen source after collection; Rust and runtime configuration are unchanged.

Preparation and committed-entry application are library components, not a live
cluster administration route. Tests stage real canonical `ConfChangeV2` entries
for three/five voters and both storage ciphers, compare independent replicas,
decrypt completion audits and reconcile repeated packets without another event.
Savepoint/head/receipt and outer-commit failure cases preserve prior state.
Receipts participate in signed inventory, and ordinary SQL cannot manufacture
them. Effective trust preserves retained audit verification across retirement.

The caller must still establish consensus and final authorization, own the outer
transaction and publish only after commit. Live pending approvals, writer fencing,
worker dispatch, Raft reconciliation, replay/snapshot effective authority,
transport publication, removed-member draining and learner admission remain open.
Runtime refuses successor authority and non-normal entries. No SDK, container,
full-suite, capacity or production qualification is claimed for this increment.
Use fresh development stores; no migration or silent repair is supplied.


## Pending membership collector and short capture fence

Frozen source: `/tmp/keyloom-membership-pending-source-20261230-083156`
(251 files). Evidence: `target/validation/membership-pending/`. All 120 scoped
native checks passed across nineteen nonempty groups. These include the prior
113-case authority/integrity/identity/operator selection plus three real-voter
fence cases, three real-voter pending-operator cases and one actual client wire
case. Native pre/post hashes matched 251 captured source files and thirteen
executable/harness entries. Strict native all-feature/all-target lint passed.
All 120 actual Linux checks also passed across the same nineteen groups with
required process hardening enabled. Linux pre/post hashes matched all 251 frozen
source files and thirteen executable/harness entries; post-run hashes matched
33 fixture copies at the compiled-in source path. Later working-tree edits are
documentation only; Rust and runtime configuration match the frozen source.

The private start/approve/pending/cancel routes require a configured human
membership-admin and custodian slot. The server binds the exact reviewed candidate
to verified rooted state and revalidates policy/denials under a short worker-owned
reservation of the next log position. A majority-confirmed drained leader is
required in the same term. Local writes, forwarded proposals and peer audit
writes are refused during capture; normal writes continue between approvals.
Expiry, leadership loss and an inspection error cannot retain a valid capture.

Pending changes are published only after protected audit persistence. Tests cover
both ciphers and three/five voters, duplicate or mismatched approvals, old IDs,
observed invalidation, account re-enablement, sealing, failover and audit failure.
The real CLI test uses a bounded local mock to check requests and response binding;
it does not establish human authentication or consensus. Those are exercised by
the real-voter library cases. The native preliminary failure exposed collection
revival after re-enablement; observed invalidation is now permanent locally.
The seal case separately verifies key clearing when leadership transfer causes
the existing seal audit to report failure.

Collections remain in memory and inert. An approval quorum does not authorize
configuration changes, and no proposal/commit route is enabled. A durable
authorization-change watermark is still required to detect a remote disable/enable
interval missed between synchronizations. Final proposal fencing, committed-entry
dispatch, Raft reconciliation, replay/snapshots, effective transport publication,
removed-member draining and learner admission remain open. Other roadmap
milestones remain incomplete. No SDK, container, full-suite, measured-capacity or
production qualification is claimed for this increment. The development storage
format remains manifest 16. See `membership-approvals.md` for use and failure
procedures and `qa-handoff.md` for commands and current limitations.


## Durable authorization generation, manifest 17

Frozen source: `/tmp/keyloom-authorization-generation-source-20261230-091541`
(252 files). Evidence: `target/validation/authorization-generation/`. All 50
selected native and 50 actual Linux checks passed across eight nonempty groups
each: generation behavior (8), logical state (9), schema (3), metrics (1), audit
failure handling (2), identity/recovery (25), rooted restart workflow (1), and
actual client wire contract (1). The logical-state selection excludes the new
authorization-state module to avoid double counting. Linux required process
hardening. Native strict all-feature/all-target lint passed. Both pre/post
verifiers matched 252 captured source files and nine executable/harness entries;
Linux post-verification also matched 33 fixture copies at the compiled-in path.
Later edits are documentation only, not Rust or runtime configuration.

Logical-head format 2 and manifest 17 make the signed authorization singleton
mandatory. Successful administrative changes and their encrypted audit advance
one generation atomically, including same-policy reload and idempotent accepted
requests. Planner and replicated apply reject missing advances, jumps, deletion
and unaudited advances. Missing state is not reconstructed. Exhaustion and audit
failure preserve prior committed state. Membership intent version 2 and human
authorization observations bind the generation; workload observations do not
become invalid merely because it changes.

The real-voter test deliberately disables the identity monitor, collects an
approval quorum, commits a disable/enable interval directly through the store and
proves that the cache missed it while the final denial set matches the initial
set. Old approvals are still refused after synchronization. Ordinary writes and
barriers preserve the generation; same-policy reload advances it. Snapshot
generation and leader failover preserve the protected value. A separate model
test refuses stale membership preparation and accepts a fresh intent. The rooted
workflow covers three/five voters and both storage ciphers with restart checks.

This is a focused increment, not a repeat of the complete prior regression or
SDK/container release gate. Use fresh development stores and preserve existing
valuable state; old formats and intents are rejected without migration. The
internal counter is not an independent witness against full older-state restore.
Live membership proposal/commit, replay/effective authority, transport publication,
removed-node draining and learner admission remain unfinished. The overall
seven-milestone goal remains active; final production qualification belongs to QA.


## Durable membership storage-owner checkpoint

The frozen source capsule `keyloom-configuration-owner-source-20261230-094757`
contains 254 source entries and three library artifact/harness entries. The
selected native and Linux runs each passed 23 checks: five storage-owner cases,
16 storage-artifact cases, one rooted three/five-voter both-cipher restart
workflow and one invalid membership/TLS identity case. Results and logs are
retained locally under `target/validation/configuration-owner/{native,linux}/`.
Source/artifact verification passed before and after both runs; the 33 Linux
compiled-in fixtures also matched the frozen source hashes.

Owner coverage checks exact authenticated owned log bytes and durable commit
coordinates, refusal of absent/uncommitted/different entries, atomic SQL and
outer-commit rollback, exact retry, canonical consensus-library reconciliation,
and stale/cross-owner publication tokens. Unknown integer protocol kinds are
refused before generated getters or consensus dispatch. Synthetic owner staging
is not evidence of a live quorum or independently authenticated human approval.

Strict native lint passed after a test-initialization style change. The selected
capsules predate that style-only change; its exact delta and hashes are retained
as `test-style-only.diff` and `test-style-only-sha384.json` in the evidence
directory. No production change is covered by that style-only qualification.
Later outcome-lookup work has separate evidence and is not included in these
23-check results.

Fixed-runtime refusal remains enabled. This checkpoint does not complete live
proposal authorization, restart/replay/snapshot integration, transport updates,
removed-member draining or learner admission. It is not an RC or a new complete
SDK/container regression gate.

### Local durable membership outcome increment

After the frozen owner checkpoint, a separate native run passed all six owner
cases, including the new outcome lookup. It removes the synthetic retained log
entry, verifies the original receipt remains readable, confirms exact application
retry still requires that log, and proves lookup has no application/audit side
effects. Deleted required receipts cause errors for both known and unknown
operation IDs. These checks exercise the storage owner; they do not establish
majority-consistent outcomes. Strict all-target native lint, formatting and
whitespace checks passed. The outcome source copies/hashes and native logs are
under `target/validation/configuration-owner/`. The earlier Linux capsule does
not include this additional increment.

The additional rooted worker test also passed natively across three/five voters
and both ciphers. It exercises local outcome requests on each running node,
malformed-ID rejection and refusal after shutdown, alongside existing policy
restart/snapshot checks. The worker source had only an assertion-formatting
change during compilation; runtime logic was unchanged. This is one additional
real-voter test, not a repeat of the full earlier Linux selection.


## Live-authorized membership preparation checkpoint

A focused native real-voter test passed with three voters and default storage:
`membership_preparation_revalidates_live_quorum_under_the_reserved_writer_fence`.
It creates an actual JWT-authenticated human collection, requires distinct current
operators, refreshes protected authorization generation and builds the packet
under the worker's all-source reservation. Coverage includes incomplete quorum,
wrong leadership term, blocked normal local/peer writes, successful isolated
preparation, callback error without live receipt/audit changes, server-configured
audit capacity, missing joining-machine possession and stale approvals after a
missed disable/enable interval. The packet is parsed back canonically.

Source copies/hashes and results are retained locally under
`target/validation/membership-preparation/`. This test does not propose or commit
a membership change. It does not replace existing both-cipher model tests or
fence expiry/leadership-loss tests, and no new Linux/SDK/container/full regression
run is claimed. The final worker submission action, effective runtime authority,
transport publication, learner ownership/catch-up and removed-member draining
remain open. The seven-milestone goal remains active.

Strict native all-target lint with warnings denied passed for this increment.
Formatting, whitespace and changed-document local-link checks also passed.


## Guarded worker membership submission checkpoint

The final native seven-check selection passed. It includes one synthetic
one-shot reservation test, the real-voter preparation/guarded-refusal workflow,
all-source fence checks, expiry, leadership-loss handling and two identity
generation/revocation ordering tests. The all-source case covers three/five
voters and both ciphers; the guarded library workflow uses three voters/default
storage. Strict all-target native lint with warnings denied, formatting,
whitespace and changed-document local-link checks passed.

The reservation model refuses unrelated owners, missing/stale positions, altered
coordinates, expired leases, failed runtime validation, authorization changes
during validation and duplicate consumption. Its successful proposal callback
is injected and is not evidence of a real configuration reaching consensus.
The real-voter workflow builds from actual JWT-authenticated approval collection,
attempts the library submit path and verifies the unchanged fixed-runtime
refusal, continued normal operation and no live receipt/audit mutation. Shared
identity handles observe the refreshed generation after a missed disable/enable
interval. No operator commit route is exposed.

Evidence is retained under `target/validation/membership-submission/`: seven
changed source copies/hashes, native library artifact/harness hashes, individual
logs, structured results and strict lint output. Current source and artifact
hashes matched after the final run. Initial seven-check evidence is retained
separately under `initial/`; the final run additionally checks authorization on
both sides of proposal validation. Earlier lint findings were corrected before
the final build. No new Linux, full regression, SDK or container run is claimed.

Proposal acceptance is distinct from durable commit and protected receipt
publication. Complete effective authority through startup/replay/snapshots and
ordinary operations, dynamic transport, removed-member drain/key clearing,
fresh learner ownership/state transfer/catch-up and operator outcome
reconciliation remain required. Do not remove runtime refusal guards. This
increment introduces no new persistent format and does not complete milestone 3
or the overall seven-milestone goal.


## Rooted storage restart/replay engineering increment

The owner now verifies committed rooted authority and receipts across retained
configuration logs, ordinary application, compaction and storage reopen. Pending
configuration verification advances only a private log cursor; daemon transport
admission remains fixed. New owner cases exercise three/five founding voters,
both ciphers, barrier/compaction/reopen/receipt preservation, older-snapshot
refusal and pending entries not being applied or published on open. Retained
retry now verifies actual audit bytes and transition against the protected
receipt. Snapshot authentication uses known local trust before SQLite and then
checks its outer signer against payload-derived verified authority. Unknown new
snapshot signers remain unsupported pending rooted state-transfer bootstrap.

Repeated full-chain verification in the consensus hot path initially caused a
real-voter synchronization deadline failure. It was replaced with a pinned
immutable storage-authority cache: exact bounded authority-row binding, full
signed logical-inventory verification and rooted application boundary checks.
Cache updates occur only after owned commit or snapshot installation. A newly
signed inventory cannot authorize altered authority rows. The real rooted
workflow then passed under unchanged deadlines. This is functional evidence,
not a production throughput benchmark.

The cached-source selection recorded 36 passing checks: one real rooted workflow,
two capsule checks, 16 storage artifacts, nine owner cases and eight application
cases. Snapshot catch-up failed during its 270-audit preparation workload with
`audit commit unavailable`; the fail-fast selection did not reach log tampering.
An isolated diagnostic rerun of snapshot catch-up subsequently passed, with only
failure-reporting detail changed and no runtime/workload/deadline changes. Treat
the availability observation as intermittent and unresolved for qualification;
do not describe that 38-check selection as green.

Earlier evidence is retained under `target/validation/rooted-storage-replay/`: the
initial run's diagnostic/fixture failures under `initial/`, the pre-cache runtime
synchronization failure under `pre-cache/`, and the cached selection at the root.
The first fixture advanced a signed head without matching version/index; it was
corrected to consistent synthetic committed coordinates rather than weakening
the new invariant. Missing-chain/view diagnostics were preserved.

A final focused selection is recorded separately under `hotpath/`. Its exact
two-file delta contains a diagnostic-only test change and removal of a duplicate
schema check already performed by signed-inventory verification. Both inventory
and authority binding remain mandatory in the same pinned transaction. The
selection covers cache tampering, 16 storage artifacts, real rooted restart,
snapshot catch-up and retained-log tampering (20 checks total). Consult its
structured results for the final outcome. Each capsule includes 192 source/
configuration/test entries and native artifact/harness hashes. No Linux, SDK,
container, complete regression or release qualification is claimed here.

Effective live service/database/transport views, unknown-signer state-transfer
bootstrap, new senders/stale-connection closure, role enforcement, fresh learner
ownership/catch-up/promotion, removed-member drain/key clearing and operator
commit/majority receipt reconciliation remain open. No runtime refusal guard was
removed, and no new schema/capsule wire format was introduced. The complete
seven-milestone objective remains active and incomplete.

The final `hotpath/` selection passed all 20 checks across five groups. Current
source and artifact/harness hashes matched after execution. Strict native
all-target lint with warnings denied, formatting, whitespace and changed-document
local links passed. Snapshot catch-up also passed this final selection with its
original workload/deadlines; the earlier intermittent availability failure remains
in the QA notes and is not erased by subsequent passes. The earlier 36-check
results and this final focused result are separate evidence, not a claim that one
clean complete 38-check run occurred.


## Attached effective-authority planning checkpoint

The frozen native selection passed 21 tests across eleven groups: effective
planning (2), database observation (1), audit envelopes (10), stale signed-state
conflicts (1), rooted real-voter workflow (1), quorum failover (1), worker lifetime
(1), replicated audit privacy (1), attachment denial (1), standby observations
(1) and application-fence behavior (1). Strict all-target native lint with
warnings denied, formatting, whitespace and changed-document local links passed.
192 source/configuration/test entries and the native artifact/harness matched
recorded hashes before and after execution. Evidence is retained locally under
`target/validation/effective-planning/`.

The model uses real rooted learner admission/removal records to exercise a new
member state-manifest signature, failure under founding trust alone, stale-view
refusal, voter proposal signing, learner mutation denial, historical audit
verification after retirement and refusal of fresh retired signing. It also
reads under the held owner application fence and confirms closed-owner refusal.
Those staged owned log/commit coordinates are not actual online configuration
consensus. Separate real-voter cases exercise the ordinary attached pipeline.

Initial selector accounting assumed two database tests gated behind test-faults;
the default build has one. Corrected the count and excluded unrelated *_audit
modules from the substring selector. That was a selection issue, not a passing
claim for unexecuted tests. A subsequent real restart exposed reliance on the
stopped old owner during attachment. Attachment now verifies the replacement
owner and recipient/cipher directly. Prior selector evidence is preserved under
`initial-selector/`; the restart failure is under `before-reattach-fix/`.
The final passing case keeps the original deadlines.

The immutable public verification pointer is published independently of the
application mutex, after the same owned commit/install boundary. This prevents
standby observers from trying to reacquire their held application fence. The
returned context cannot retain voting ownership and is not a mutation permit.
No Linux, SDK, container or complete release regression was repeated. The earlier
intermittent snapshot audit-workload availability observation remains in QA
notes and is not resolved or requalified by this selection.

Initial service opening, ceremony/status admission, effective transport/control
channels, role enforcement, new senders/stale connection closure, learner
ownership/state transfer/catch-up, removed-member drain/key clearing and operator
commit/majority-consistent outcome reconciliation remain open. No runtime refusal
guard was removed and no schema or wire format changed. The seven-milestone goal
remains active and incomplete.


## Peer RPC authority checkpoint

The manifest-18 promotion/compatibility increment passed 18 focused native
checks and strict all-target lint. The frozen 192-entry source/configuration
capsule and two harness/artifact hashes matched after execution. Evidence is in
`target/validation/peer-rpc-authority/`. See [the QA handoff](qa-handoff.md)
for coverage and limits. Online membership remains guarded; no new complete
regression, Linux, container or SDK validation is claimed.

## Live peer publication and transport admission checkpoint

The final source passed seven focused native checks: three publication/capture/
owner-lifetime cases, rooted real-cluster restart, snapshot catch-up with key
retirement, peer-audit serialization and standby control binding. Strict
all-target lint passed. All 193 source/configuration/test hashes and both copied
harness/artifact hashes matched after execution. Formatting, whitespace and
updated relative document target checks passed. Evidence is under
`target/validation/live-peer-authority/final/`.

Before the exact-instance capture refinement, a separate native selection passed
20 checks: 14 owner/configuration cases and six real-cluster checks covering
restart, quorum failover, snapshot catch-up, audit, standby controls and bounded
handshakes. That earlier source/artifact capsule is retained under
`target/validation/live-peer-authority/`; it is not presented as a final-source
20-check result. The final refinement requires the exact published view for
admission, preserves idempotent publication and binds local identity into the
public authority digest.

The new publication cases stage durable membership synthetically. They validate
publication boundaries, stale/copied captures, learner role restrictions,
notification rearming and owner closure, but do not establish online membership
consensus or end-to-end publication-triggered socket teardown. The real-cluster
checks retain a fixed roster. Earlier intermittent snapshot workload failures
remain a QA observation; successful runs here do not explain their cause.

No new Linux, hardened-container, SDK or full-release gate is claimed. Dynamic
sender creation, current control signing/verification and blocking side-effect
fencing, effective initial opening, learner bootstrap and removed-member
service/key teardown remain incomplete. Runtime refusal guards and the absence
of an operator commit endpoint remain unchanged. See
[the implementation contract](live-peer-authority-design.md) and
[QA procedures](qa-handoff.md).

## Peer-audit effective authority checkpoint

Manifest 19 / `keyloom:peer-audit:v2` passed 16 focused native checks: three wire
cases, three capture/promotion/compatibility cases, three publication/lifetime
cases, the dispatched-work race and full-outbox refusal, lost-confirmation
handling, concurrent forwarded appends, rooted forwarding/restart, ciphertext-only
persistence and standby control binding. Strict all-target lint, formatting and
whitespace checks passed. All 193 frozen source/configuration/test hashes and
both copied artifact/harness hashes matched after execution. Updated relative
document targets exist. Evidence: `target/validation/peer-audit-authority/`.

The race test invalidates authority while an already dispatched blocking audit
worker is paused before planning. It verifies no append from that request and
successful fresh local/forwarded operations afterward. The promotion case uses
synthetically staged durable transitions to demonstrate effective-trust signature
verification and stale-capture refusal. Rooted fixed-roster forwarding/restart
covers three/five voters and both storage ciphers. None of these cases enables
or proves online membership consensus.

No new Linux, container, SDK, capacity or full-release gate was run. Key-
preparation/control intent/custody authorization remains static and must adopt
the same capture before runtime membership can be enabled. Dynamic sender
creation, initial effective opening, learner state transfer and removed-member
service/key teardown also remain incomplete. Fresh disposable development cluster
stores are required for manifest 19; preserve valuable older directories.

## Captured custody and maintenance authority checkpoint

The final source passed 32 focused native checks: the complete preparation/control
module (20), default standalone maintenance cases (6), publication/lifetime cases
(3), rooted forwarding/restart, dispatched-audit fencing and concurrent forwarded
audits. Strict all-target lint, formatting and whitespace checks passed. All 193
source/configuration/test hashes and both copied artifact/harness hashes matched
after execution. Updated relative document targets exist. Final evidence is under
`target/validation/custody-authority/final/`.

An earlier 33-check selection passed before the pinned-application-binding
refinement; its separate source/artifact capsule is retained at the parent path.
It is not a final-source 33-check result. The final publication case explicitly
verifies a newer durable membership can pass storage verification while its
pinned model is refused under the old live capture, then accepted after canonical
publication. A decode-race case verifies authority replacement prevents staging
or confirmation, leaves resident admission unchanged and permits a fresh retry.
The source-proposal case verifies a replacement capture invalidates unfinished
maintenance and refuses further distribution.

The final native selection includes default maintenance coverage, not all optional
`test-faults` cases. Real cluster cases retain fixed rosters; rooted membership
changes are staged synthetically. No new Linux, container, SDK, capacity or
full-release gate is claimed. Outgoing preparation/control client/transcript
binding, historical pending-key adoption across membership changes, dynamic
senders, learner bootstrap and removed-member teardown remain incomplete.
Manifest 19 and customer API fields are unchanged; membership runtime guards
remain enforced. See [the custody boundary](peer-key-preparation.md) and
[QA procedures](qa-handoff.md).

## Preparation/control captured transcript checkpoint

Manifest 20 passed 30 focused native checks: the complete preparation/control
module (22), RPC capture/promotion/compatibility cases (3), publication/lifetime
cases (3), rooted forwarding/restart and the public operator quorum/adoption/
failover workflow. Strict all-target lint, formatting and whitespace checks
passed. All 193 frozen source/configuration/test hashes and both copied artifact/
harness hashes matched after execution. Updated relative document targets and
new section anchors exist. Evidence: `target/validation/preparation-transcript/`.

New cases reject otherwise equal-trust/role/intent exchanges under a different
committed authority digest at Begin, control request, challenge and confirmation.
Preparation confirmation also rejects a bound context from a different capture.
A rooted real preparation/commit/adoption/status case covers both storage ciphers.
The public operator case covers three/five voters and both ciphers, including
adoption, failover and keeping compromise recovery manual. Existing cancellation,
seal/drain, replay/expiry, complete-target and lost-outcome rules passed in the
preparation/control module.

These are fixed-roster live workflows plus synthetic rooted membership models,
not enabled online membership consensus. No new Linux, container, SDK, capacity
or full-release gate was run. Historical adoption/control across membership
changes, dynamic consensus sender creation, learner bootstrap and removed-member
service/key teardown remain incomplete. Runtime refusal guards remain enforced.
Use fresh disposable development cluster stores for manifest 20 and preserve
valuable older directories. Standalone format and customer/SDK API fields are
unchanged. See [the transcript contract](peer-key-preparation.md#authority-bound-transcript)
and [QA procedures](qa-handoff.md).

## Historical maintenance and fenced adoption checkpoint

Manifest 21 passed 38 focused native checks: preparation/control (24), default
standalone maintenance (6), publication/lifetime (3), RPC role/trust/compatibility
(3), rooted forwarding/restart and the public operator quorum/adoption/failover
workflow. Strict all-target lint, formatting and whitespace checks passed. All
193 frozen source/configuration/test hashes and both artifact/harness hashes
matched after execution. Updated relative document targets and the historical
section anchor exist. Evidence: `target/validation/historical-adoption/`.

The new model case starts with a real rooted fixed-roster rotation and pending
candidate, then applies verified signed admission/joint/exit transitions in a
separate model for both storage ciphers. It verifies a newly promoted observer,
old-capture refusal, removed-recipient denial, exact retained receipt and candidate
authorization/consumption. It explicitly checks no keys were installed in the
live service. A live fixed-roster control case returns unknown without retiring
a candidate for an unmatched older-authority intent, and rejects wrong database/
scope. Existing actual adoption, seal/drain, lease, restart, superseded history,
cancellation and three/five-voter public workflows passed.

These checks prove the scoped authorization paths, not live online membership
consensus, removed-node teardown or complete HA qualification. Default maintenance
coverage does not include every optional test-faults case. No new Linux, container,
SDK, capacity or full-release gate was run. Dynamic consensus sender creation,
effective learner opening/bootstrap and removed-member service/key clearing
remain incomplete. Existing runtime guards remain enforced. Use fresh disposable
development stores for manifest 21 and preserve valuable older directories.
Standalone format and customer/SDK API fields are unchanged. See
[the historical contract](peer-key-preparation.md#historical-commit-and-current-membership)
and [QA procedures](qa-handoff.md).

## Dynamic consensus sender checkpoint

Six focused native checks passed: dynamic sender publication/lifetime, rooted
restart (three/five voters and both storage ciphers), quorum failover/minority
write refusal, snapshot catch-up with rekey/storage rotation, outbound outage
coalescing and handshake bounds. Each filter matched exactly one test. Strict
all-target lint, formatting and whitespace checks passed. All 194 frozen
source/configuration/test hashes and both executable/harness hashes matched
after execution. Evidence: `target/validation/dynamic-senders/`.

The new synthetic publication case uses real pinned local TLS to send to a newly
published peer, retire stale queues, report snapshot success, cancel a queued
snapshot with failure notification and byte-budget return, recover from temporary
authority suspension, and clear the pool on owner closure. It does not change a
live consensus roster or validate learner bootstrap. Status reporting uses the
existing bounded event channel and is not guaranteed durable delivery.

No new Linux, container, SDK, capacity or full-release gate was run. Initial
service opening, fresh learner ownership/bootstrap/transfer/promotion,
removed-member service/key teardown and majority-consistent operator outcome
reconciliation remain incomplete. Runtime membership refusal guards remain
in force. Manifest 21, standalone format and customer/SDK fields are unchanged.

## Current membership observation and approval-context checkpoint

Development manifest 22 passed 12 focused native checks: current observation
(one both-cipher backend case), membership operators (4), writer fences (3),
publication/lifetime (3) and rooted restart (one three/five-voter, both-cipher
case). Strict all-target lint, formatting and whitespace checks passed. Updated
relative document targets and new section anchors exist. All 194 frozen
source/configuration/test hashes and both executable/harness hashes matched
after execution. Evidence: `target/validation/membership-observation/`.

The new model case applies verified signed learner admission/removal through
the owned storage backend. It refuses the gap between durable successor commit
and live consensus publication, rejects superseded observations and a corrupt
receipt inventory, and projects actual current configuration. A synthetic
learner-local watch publication can read verified status while voter RPC capture
is denied; publishing removal denies that local observation. This does not
initialize a learner service or enable live reconfiguration. Existing operator
cases cover distinct approvals, live revocation/generation changes, expiry,
sealing and leadership loss; writer-fence cases retain proposal exclusion.

Status reads retain their majority barrier and pin the application read only
after acquiring the owner fence. Approval-context derivation requires current
local voter authority and matching verified state. `mode=managed-rooted` denotes
a verified successor configuration, while `online_changes_available=false`
and the runtime membership refusal guards remain. No operator commit route was
added. Standalone format and customer/SDK fields are unchanged.

No new Linux, container, SDK, capacity or full-release gate was run. Effective
initial service opening, learner ownership and rooted snapshot bootstrap/state
transfer/promotion, removed-member service/key teardown and majority-consistent
operator submission/outcome reconciliation remain incomplete. Use fresh
disposable manifest-22 development stores and preserve valuable older directories.
See [status semantics](raft.md#current-local-membership-observation) and
[the effective opening contract](cluster-membership-design.md#effective-service-opening-contract).

## Root-aware opening and effective transport checkpoint

Development manifest 23 passed 53 targeted native checks on one frozen source
snapshot: storage/configuration owner (21), standalone lifecycle (17), schema (3),
startup control (3), guarded startup refusal (1), membership operators (4), rooted
restart (1), quorum/minority-write refusal (1), snapshot catch-up with rekey/storage
rotation (1), and public quorum/adoption/failover (1). Strict all-target lint,
formatting and whitespace checks passed. After the main run, all 194 workspace
and copied source/configuration/test hashes and the executable/harness hashes
matched. Evidence: `target/validation/root-aware-opening/`.

The new cases cover exact independent root/trust verification; active local role
and key possession; read-only metadata opening with pre-attachment write/unseal
refusal; wrong root/scope/cipher/profile input with unchanged checked files;
successor-attested state unknown to the founding verifier alone; re-signed
cache-binding tampering; and valid retained history that no longer authorizes the
removed local member. Both ciphers and three/five-voter source stores are covered.
A real TLS case restarts and attaches an existing voter from backend-applied signed
successor state. It remains sealed and non-serving without a majority, refuses
learner voter RPC authority and refuses old-cache fallback after owner closure.
These tests do not perform a live learner join or live configuration change.

The additional successor-activation/delayed-voter/failover/restart regression
passed both snapshot/no-snapshot variants with default storage in **1499.71
seconds** on the same frozen manifest-23 executable. Total scoped native coverage
is 54 checks. Its first wrapper stopped after a 600-second work budget and did
not establish a functional result; that interrupted evidence is retained. The
longer 3600-second-budget run completed successfully. All 194 copied source and
four executable/harness hashes matched after the long run. The worktree had
already advanced to manifest-24 owner-binding changes, recorded separately; this
is a manifest-23 checkpoint and does not qualify later edits.

Manifest 23 adds root-aware opening/effective-transport compatibility markers.
Standalone format and customer/SDK fields are unchanged. Use fresh disposable
cluster stores and preserve valuable older directories. Fresh learner ownership,
rooted unknown-signer snapshot bootstrap/state transfer/promotion, complete
new-member startup, removed-member runtime service/key teardown and consistent
operator submit/outcome reconciliation remain incomplete. Live refusal guards
and the absent operator commit route remain. No new Linux, container, SDK,
capacity or full-release gate was run. See [opening behavior](raft.md#root-aware-opening-and-consensus-attachment)
and [QA procedures](qa-handoff.md#root-aware-opening-and-effective-descriptors).

## Exact application-owner binding checkpoint

Development manifest 24 passed 35 focused native checks: opened-file identity (1),
attachment workflows (3), weak owner-view lifetime/voting-lock release (1),
root-aware opening (4), direct database fencing (1), standalone lifecycle (17),
startup control (3), guarded startup refusal (1), rooted restart (1), quorum (1),
snapshot catch-up/rekey/storage rotation (1), and public quorum/adoption/failover
(1). Strict all-target lint, formatting and whitespace checks passed. All 195
current and copied source/configuration/test hashes and both executable/harness
hashes matched after execution. Updated relative document targets and attachment
section anchors exist. Evidence: `target/validation/application-owner-binding/`.

The new workflows cover both storage ciphers. An independently admitted file with
copied generated signed contents cannot attach another file's owner even with the
same machine credentials and intentionally shared denial collector. Rejection
preserves the pending store's epoch, sealed/key state and checked database bytes,
and does not stop that other owner. Exact live-owner retry preserves resident
keys, custody epoch and majority progress. After a database switch, incomplete
callbacks stop the new owner, fault-seal and clear the actual resident allocation.
The file case covers parent aliases, copied files, changed admission instances,
replacement, unsafe permissions and links. The retained application view refuses
a closed owner and does not retain its real voting ownership lock.

This is a manifest-24 source checkpoint. The separate full successor activation
run passed on its earlier manifest-23 executable and is recorded above; it was
not repeated as a manifest-24 full activation qualification. No new Linux,
container, SDK, capacity or full-release gate was run. Fresh learner ownership,
rooted unknown-signer snapshot bootstrap/transfer/promotion, removed-member runtime
service/key teardown and majority-consistent operator submit/outcome reconciliation
remain incomplete. Live refusal guards and the absent operator commit route remain.
Use fresh disposable development stores and preserve valuable older directories.
Standalone format and customer/SDK fields are unchanged. See
[the attachment contract](raft.md#application-owner-binding) and
[QA procedures](qa-handoff.md#application-owner-binding).


## Learner enrollment export foundation (manifest 25)

Development manifest 25 binds newly admitted learners to a canonical unique
logical admission instance, retained through promotion. The Rust enrollment API
binds an exact committed learner/key/instance to one snapshot under a rooted
current source voter. Verification requires an independently provisioned artifact
digest and root pin, and authenticates bytes before SQLite parsing. Export runs
from owned committed storage behind a fresh majority leader reservation; it
makes no application/audit changes. See [the contract](learner-enrollment.md).

The frozen native checkpoint passed 34 check executions covering 33 distinct
tests: enrollment 3, successor authority 7, application authority 8, attachment 4,
fence 1 and membership planning 11. Enrollment's live-leader refusal case also
appears in the attachment group. Exact nonzero counts were enforced. A separate
initial enrollment run passed 3 tests and the explicit admission-instance test
passed 1; these are earlier runs, not additional distinct coverage. Strict
all-target lint, formatting, whitespace and relative file targets in eight edited
documents passed. All 198 current/copied source hashes and two executable/harness
hashes matched after execution. Local evidence is retained under
`target/validation/learner-enrollment/`.

This is a scoped native export/authentication checkpoint. It does not implement
fresh learner installation, runtime opening, catch-up, promotion or removal, and
adds no HTTP join/operator commit endpoint. Existing refusal guards remain.
No new Linux, container, SDK, capacity or full-release qualification is claimed.
The artifact is a trusted-server assertion with an independent provisioning pin,
not a threshold cryptographic consensus proof. Valuable older stores must be
preserved; use fresh disposable manifest-25 development stores.


## Learner application image validation (manifest 25)

The enrollment verifier now provides `Verified::validate_application`, a
read-only, bounded in-memory check before persistent learner installation. It
requires exact cluster schema and protected state, the complete committed
membership chain and receipt inventory, chain equality with the independently
pinned enrollment, snapshot configuration/index and version/head boundaries,
local learner key equality and fresh possession, SQLite integrity/page bounds,
and configured cipher, audit recipient and retained profiles. The resulting
non-deserializable `Application` can recheck its pinned state and expiry. It
contains no persistent root, voting owner or customer readiness permission.

The final-source enrollment filter passed 3 tests in 72.51 seconds. The owned
export case covers both ciphers and three-/five-voter source rosters, wrong local
identity/cipher/registry, expiry and unchanged source state. It also rejects
correctly signed malformed payloads: non-SQLite bytes, missing schema or receipts,
changed application boundary and deleted profiles. An initial failure exposed
an assumption that new learners carry founding trust; the validator now uses the
current rooted verifier established by independent enrollment provisioning,
then checks the exact local key and fresh possession. Generic opening trust
verification remains unchanged.

Strict all-target lint, formatting, whitespace and edited relative document
target checks passed. The frozen source/executable capsule is retained under
`target/validation/learner-application/`. Standalone storage regression checks
passed 17 tests and root-aware opening passed 4, for 24 distinct final-source
native checks including enrollment. All 199 current/copied source hashes and
two executable/harness hashes matched after execution. This is scoped native engineering
evidence, not new Linux/container/SDK/capacity or complete release qualification.
Fresh learner root publication, role-specific admission, log ownership, runtime
opening and live membership remain incomplete.


## Quarantined learner-root preparation (manifest 25)

`Application::prepare_installation` now writes the authenticated encrypted image
and exact enrolled instance anchor, creates a fresh locally owned Raft snapshot
log (no copied entries or recorded vote), and signs a preparation receipt using
the learner's existing membership-possession purpose. File/directory sync,
inspection and a final expiry check precede a no-overwrite rename. The published
root remains quarantined. An independently retained receipt pin supports initial
bundle inspection; exact inventory, custody and hashes reject changes and SQLite
sidecars. No generic admission privilege or runtime activation is introduced.
See [learner preparation procedures](learner-enrollment.md#quarantined-root-preparation).

The frozen final-source native checkpoint passed 5 distinct checks: enrollment 4
in 112.17 seconds and quarantine 1. Exact nonzero counts were enforced. The new
preparation case covers both ciphers and three-/five-voter source rosters, fresh
target log ownership and snapshot hard-state boundary, wrong identity, unsafe
parent, existing destination refusal, independent receipt pins, an injected
pre-publication failure, tampering, hard links, unsafe permissions, unexpected
sidecars and refusal of live/standalone opening. Removing quarantine in a
disposable test still cannot make the version-3 learner anchor ordinary genesis.
Strict all-target lint, formatting, whitespace and four edited documents'
relative file targets passed. All 200 current/copied source hashes and two
executable/harness hashes matched after execution; evidence is retained under
`target/validation/learner-installation/`.

These scoped checks do not qualify runtime activation, uncertain-result
reconciliation, live join, promotion, removal or deployment capacity. Earlier
24-check application and 34-execution export results remain separate source
checkpoints. No new Linux/container/SDK matrix or full-release gate was run.
Preserve files after uncertain preparation; automated reconciliation and current
membership authorization before releasing quarantine remain required work.


## Learner preparation uncertainty reconciliation (manifest 25)

Complete quarantined preparations can now recover their local receipt pin from
independently retained enrollment pins. The reconciliation API holds both real
component locks, verifies unchanged initial files, authenticates the log's exact
snapshot against the independent enrollment, and validates the full application.
It requires a fresh local log with exact known schema/metadata, zero entries and
no recorded vote. A local signature alone cannot authorize a substituted snapshot
or application. Missing, incomplete or changed files are preserved and refused.
Publication rechecks held lock identity and all files, requires an absent sibling
destination and unexpired enrollment, and uses a no-overwrite rename. The exact
already-renamed result is a durability reconciliation, not a new publication or
renewal. Both cases retain quarantine. See [the recovery procedure](learner-enrollment.md#reconcile-uncertain-preparation).

Six distinct final-source native checks passed: the dedicated recovery case in
61.61 seconds, four remaining enrollment regressions in 110.11 seconds and the
quarantine check. The recovery test was skipped in the second group to avoid a
duplicate run. It exercises both ciphers and three-/five-voter source rosters,
failures before publication and after rename, independent pins, competing owners,
expired publication versus idempotent existing results, physical lock replacement,
changes after recovery, missing receipts and locally re-signed substitutions of
snapshot/application/log entries. Strict all-target lint, formatting, whitespace
and three edited documents' relative targets passed. All 201 current/copied
source hashes and two executable/harness hashes matched after execution. Evidence
is retained under `target/validation/learner-preparation-recovery/`; the dedicated
case ran from unchanged final source before the executable was copied, and the
remaining groups used that copied executable.

This provides complete-bundle preparation recovery, not reconstruction of
incomplete files, current-member authorization or live activation. Non-founding
runtime opening, catch-up, promotion, removal and operator integration remain
incomplete. No new Linux/container/SDK, capacity or full-release gate is claimed.


## Fresh learner activation authorization (manifest 26)

Manifest 26 pins receipt-bound local activation challenges and short-lived
current-cluster authorization. The owned producer requires exact committed and
published application authority behind a fresh majority-confirmed drained-leader
reservation. The issuer must be trusted as a voter by both the independently
provisioned enrollment and the extending current chain. Pending challenges retain
real component locks and are consumed when accepting an exactly matching grant.
Authorization evidence does not release quarantine or admit/start a learner.
See [the authorization contract](learner-enrollment.md#fresh-activation-authorization).

The preliminary owned-backend workflow passed for both ciphers and three-/five-
voter source rosters, including real leader/follower foreign-request refusal and
normal majority work after refusal. A separate public transcript check passed
before adding explicit valid-fork coverage. These are scoped preliminary results,
not a final-source full gate. Final strict all-target lint, formatting, whitespace
and eight edited documents' relative targets passed.

The frozen 203-file source/executable checkpoint passed 20 exact-count checks:
enrollment 7, successor authority 7, root-aware opening 4, fence 1 and quarantine 1.
Evidence is retained under `target/validation/learner-activation/`. All 203 current/copied source hashes and both executable/harness hashes matched
after execution. Runtime admission, a consistent current
application/snapshot/log boundary, non-founding opening, catch-up, promotion and
removal remain incomplete. No new Linux/container/SDK/capacity or release gate is
claimed. Preserve valuable older stores and use fresh manifest-26 development
stores for validation.


## Snapshot boundary under fresh learner authorization (manifest 26)

The target can now request and authenticate an exported snapshot for the exact
chain and minimum committed boundary of an accepted activation grant. The grant's
independently authenticated current verifier checks the source before SQLite
parsing. A new voter absent from original enrollment can supply the image only
through that already authenticated current authority; the export cannot supply
its own new trust or digest as an independent pin. Existing full enrollment,
capsule and application validation still follows. The typed current image retains
original local ownership and both deadlines, changes no prepared/source files,
and grants no runtime admission. Snapshot metadata is capped at 4 KiB.

Three distinct current-source native checks passed: the new handoff workflow in
286.28 seconds, independent artifact pin verification, and owned committed/export
application validation. The workflow covers both ciphers and three-/five-voter
source rosters, including a new-voter signature absent from original trust,
stale/mismatched/damaged and fully signed non-SQLite images, unchanged source and
original files, and expiration. The new-voter signature is a transcript over
owned-export SQLite state, not a live newly joined server. Strict all-target lint,
formatting, whitespace and edited document targets passed. All 204 current/copied
source hashes and two executable/harness hashes matched after execution. The new
case ran from unchanged final source before the executable was copied; the two
regressions used that copy. Evidence is retained under
`target/validation/activation-current-snapshot/`.

The preceding 20-check manifest-26 checkpoint remains separate source evidence.
This handoff still needs atomic active-root publication, role-specific admission,
non-founding runtime opening and catch-up. No new Linux/container/SDK/capacity or
full-release qualification is claimed.


## Consistent current-root publication and recovery (manifest 26)

An authorized current image can now publish a separate quarantined candidate with
a version-4 anchor, fresh matching snapshot log and a target-signed receipt linking
original preparation, fresh authorization and current image. The original root is
preserved. Publication uses no-overwrite rename after verification/sync. Complete
uncertain results on either side of rename can be reconciled from independently
retained original enrollment pins while holding both real new-root locks. Source
snapshot/app equality, full application validation, exact initial files and lock
identity remain required. No existing destination is overwritten; quarantine is
retained and ordinary/standalone opening still refuses these roots.

The broad current-image publication workflow passed for both ciphers and three-/
five-voter source rosters in a preliminary 291.84-second run, before a borrow-only
lint correction and the added recovery test collection. This is not represented
as a final-byte broad regression gate. The final frozen checkpoint passed three
distinct checks: original preparation, original recovery and new current-root
publication/recovery. Faults before publication and after rename, independent pins,
competing owners, expiry versus idempotent durability reconciliation, changed data,
replaced locks, missing evidence and runtime refusal are covered. Strict all-target
lint, formatting, whitespace and edited document targets passed. All 206 current/
copied source hashes and two executable/harness hashes matched after execution.
Evidence is retained under `target/validation/current-root-publication/`.

Immutable accepted grant verification is cached in the non-deserializable local
owner; later checks still enforce deadlines and actual files/ownership. Cold
receipt inspection still performs complete cryptographic verification. No
privilege or signing-purpose expansion was introduced. Runtime admission,
non-founding startup, live catch-up/promotion/removal and operator integration
remain open. No new Linux/container/SDK/capacity or full-release gate is claimed.


## Role-specific service certificate reader (manifest 27, completed checkpoint)

Manifest 27 introduces version-2 enrollment with a source-signed logical-state
minimum and a role-specific immutable certificate reader for actual mutable
application data. The reader verifies independent publication/root pins, schema,
complete protected history/state, local key/instance/role and minimum index/head.
Equal logical sequences require the exact attested digest. It derives effective
peers from the actual signed application and keeps generic startup trust strict.
It creates no voting owner, Store, listener, custody or quarantine release.

The preliminary focused case passed both ciphers, including no-op progress,
valid same-sequence alternative refusal, actual older-image refusal, wrong pin/
identity/file, protected promotion/removal models and symlink refusal. Two fixture
errors were corrected: an alleged old snapshot was identical, and NOFOLLOW failed
at open before an unwrap-based helper could inspect it. A final explicit schema
precheck and schema-damage assertion were added afterward. Final strict lint,
build, formatting, whitespace and edited relative document targets passed.

The frozen 208-file source/executable checkpoint passed eight exact-count
checks: role reader 1, owned export 1, current recovery 1, root-aware opening 4 and
independent artifact pin 1. The runner exited successfully. All 208 current and
copied source hashes and both executable/harness hashes matched after execution;
evidence and `post-check.json` are retained under
`target/validation/role-service-certificate/`.
This is not a completed live admission/startup path. Preserve valuable earlier
data and use fresh manifest-27 stores. No new Linux/container/SDK/capacity or
full-release qualification is claimed.


## Separate authenticated state from local service authorization

The internal certificate state verifier now retains pinned receipt/root/context,
actual application file, transaction/schema, complete rooted history and source
logical-minimum checks without granting a local role. Public service observation
still requires current local membership, key possession and instance binding.
This permits validation of authenticated removal state while refusing the removed
identity service access; live apply, drain and resident-key clearing remain open.

The updated focused role-certificate test passed once, exercising both storage
ciphers, including successful removal-state validation, failed removed-member
possession/service checks and wrong-identity refusal. Strict all-target lint and
whitespace checks passed. Both changed-source hashes and their retained copies
matched after execution. This is a targeted increment, not a new frozen full-suite
or release gate; the preceding eight-check checkpoint remains separate historical
evidence. Logs and results are in `target/validation/role-removal-state/`.


## Actual sealed Store ownership for a pinned learner certificate

`Certificate::prepare_opening` now checks the locally configured cluster policy
against the enrolled manifest and obtains both actual component locks before
mutable SQLite startup. The same application-lock descriptor transfers into a
sealed, cluster-required Store. Current identity policy, exact profiles/cipher,
audit recipient and protected current state are validated without granting any
new generic startup privilege. The public owner exposes observations and drop,
with no production Store accessor, Node, listener, unseal or activation method.
The current-root quarantine marker remains required. The consensus log is not
opened or changed by this stage; log replay and active runtime admission remain
separate unfinished work.

The expanded role-certificate test passed once in 151.15 seconds for both storage
ciphers, covering policy mismatch before mutable startup, competing node ownership,
application/node lock contention and inode substitution, sealed custody refusal,
marker removal, unchanged log bytes and ownership reacquisition after drop. Four
ordinary root-aware startup regressions also passed in 83.01 seconds, including
the existing real-TLS voter-attachment workflow. The first compile attempt failed
because a sibling test referenced a private recovery helper; the test now acquires
its own actual flock without widening production visibility. Strict all-target
lint, formatting, whitespace and edited relative document file targets passed.

The 209-file source capsule and same-build test executable were captured during
the focused run, after compilation; source remained unchanged afterward. All
209 current/copied source hashes and the copied executable hash matched after
execution. Evidence is under `target/validation/role-owned-opening/`. These five
checks are distinct from the earlier eight-check reader and removal-state
checkpoints. No new Linux/container/SDK/capacity or full-release gate is claimed.


## Certificate-aware learner log replay and cached source minimum

The sealed opening owner now transfers its actual held node-lock descriptor into
persistent Raft storage and requires the Store and log to share the same physical
application root. The admitted-only path uses certificate-derived founding public
trust to verify current authority, retained entry capsules and snapshots. Exact
existing log schema, protected custody and enrolled manifest/application identity
are checked before mutable log startup. Missing log tables are refused rather
than recreated. Ordinary startup keeps its configured-trust rules.

The source-attested chain prefix, applied index and logical-state floor now apply
to staged snapshots and cached reads as well as actual application verification.
Cached equal-sequence alternatives and unchanged-head index rollback are refused.
This is a certificate minimum, not an external monotonic anti-rollback witness.
No public Store/log accessor, Node, listener, unseal or activation method is
exposed by the opening owner. Quarantine and live membership guards remain.

The preliminary expanded case passed once in 198.10 seconds for both ciphers.
It verifies the cache floors, preserves a damaged log instead of rebuilding its
schema, independently authenticates a genuine older snapshot before checking
minimum-prefix refusal, and uses a local learner RawNode for Ready/LightReady
persistence and no-op apply. It then cold-reopens a learner-signed retained log,
compacts a learner-signed snapshot and cold-reopens again. The first fixture
attempt failed by expecting committed entries before persistence; the corrected
fixture follows the service worker's Ready/LightReady ordering. Four ordinary
root-aware startup checks passed in 91.11 seconds, and the existing configuration
owner replay/compaction case passed in 56.18 seconds. This preliminary source and
artifact scope is retained under `target/validation/role-log-opening/`.

Strict lint then identified a redundant Vec identity conversion in the test.
Removing it changed no production source. Final strict all-target lint passed in
14.02 seconds and the same-source test rebuild passed in 5.73 seconds. A final
209-source/executable/harness capsule was frozen before the corrected focused
case; that exact one case passed in 191.79 seconds for both ciphers. All 209
current/copied source hashes and both artifacts matched afterward; formatting,
whitespace and edited relative document targets passed. Final evidence is under
`target/validation/role-log-opening-checked/`. Keep its one scoped result separate
from the five preliminary regressions on identical production source; do not
claim one final-binary full-suite result.

These are local storage/engine checks, not live networked learner admission,
promotion, removal or release qualification. Mutable hard-state term/vote/commit
metadata still lacks a dedicated signed capsule; signed entries/snapshots and
replay consistency do not establish authenticity of those values. That gap is
now explicit in the roadmap, learner contract, Raft guide and QA handoff. No new
Linux/container/SDK/capacity gate is claimed.


## Signed local hard state (manifest 28, native checkpoint)

A dedicated `raft-hard-state` purpose now signs local term/vote/commit metadata,
bound to service admission, manifest and applied-index authorization. Genesis,
Ready/LightReady writes, learner preparation/recovery, runtime readers, stopped
inspection and machine transformation use the signed format. New writes require
current authority; historical reads enforce the recorded applied boundary.
Writers reject term/commit regression and a same-term vote reset/change. Existing
logs verify metadata read-only before mutable startup and refuse missing,
unsigned, malformed or wrong-bound values without repair. Parent directories are
canonicalized for SQLite NOFOLLOW while final-file symlinks stay refused; the
owner test exposed and resolved the platform parent-alias issue.

The original frozen 210-source checkpoint passed 18 exact-count cases: codec and
owner failure tests, seven successor-authority cases, four ordinary startup
cases, both-cipher learner storage/restart/compaction, configuration replay,
learner preparation/publication recovery and stopped-state inspection. Its last
configured-inventory case failed at an older expected error because the new
signature correctly rejected a rewound applied boundary earlier. The corrected
fixture tests that earlier refusal, then independently exercises the original
signed-transition mismatch using a valid earlier signing boundary and restores
original state. The complete corrected configured-inventory workflow passed once
in 399.94 seconds, including stopped service/Raft machine transformation.
Production source remained unchanged throughout this fixture correction.

The only edit after that long run compiled was an equivalent positive-index
comparison cleanup in the test. Final strict all-target lint passed in 10.84
seconds and the current-source test rebuild in 7.46 seconds. A final 210-source
capsule was frozen before nine quick checks: both hard-state cases passed in
3.24 seconds and seven authority cases in 7.98 seconds. All 210 current/copied
source hashes and both executable/harness hashes matched afterward. Formatting,
whitespace, edited document targets and both operator-schema purpose enums
matched the 24 runtime purposes.

Evidence and the original failure are retained under
`target/validation/signed-hard-state/`; the final source, quick results and hashes
are under `target/validation/signed-hard-state-checked/`. Nineteen distinct native
cases have scoped passing evidence on identical production source across these
chronological variants. This is not one final-binary full-suite result; repeated
quick checks are not additional distinct coverage. Signatures do not encrypt
voting metadata, prove a quorum, or prevent complete valid checkpoint replay.
Actual active learner Node startup, controlled quarantine release, live membership
and the remaining roadmap gates stay open. No new Linux/container/SDK/capacity or
production-release qualification is claimed.

## Fresh service snapshot refresh (manifest 29, native checkpoint)

An owned quarantined candidate can request a fresh receipt-bound challenge and
accept a consistent current snapshot. Acceptance authenticates independent old
and current voter authority, exact target membership and snapshot bytes before
installation. Locally signed hard state preserves voting progress. Cold owned
opening reconciles a committed log update interrupted before application copy.
Quarantine and sealed storage remain in place; no live Node is attached.

The focused
`service_activation_refreshes_owned_state_with_fresh_challenge_and_recovers_uncertain_copy`
case passed for both ciphers in 215.43 seconds: exactly one test passed, none
failed, 337 were filtered. Strict locked/offline all-target lint passed in
76 seconds. Formatting, whitespace and edited document-link targets passed.
The run used Rust 1.93.0 and the existing bootstrap `protoc` explicitly; initial
build attempts stopped before tests because of local Cargo library and missing
`protoc` path issues. No dependency or authorization-policy change was required.

An earlier run reached authorization expiry instead of the injected SQL error.
Temporary diagnostics measured request validation around 0.24–0.34 seconds,
pre-install acceptance around 0.51–0.66 seconds, and installation around seven
seconds; that instrumented case passed in 210.59 seconds. The final run removed
those diagnostics and passed without changing freshness limits. These reruns do
not establish the earlier expiry's cause or qualify behavior under load.
Preserve it as an unresolved timing observation rather than counting the failed
run as SQL-fault coverage.

Logs, the earlier failure and post-run source hashes are retained under
`target/validation/service-activation-final/`. The hashes describe the checked
source after execution, not a pre-run frozen release capsule. This is a native
local-storage checkpoint, not a full-suite, Linux/container/SDK, live-membership,
capacity or release-candidate qualification. Runtime attachment, controlled
quarantine release and online membership remain open.

## Quarantined learner replication (manifest 29, native and Linux checkpoint)

Fresh service authorization can now be consumed by `start_learner`. The worker
takes the existing persistent log and sealed Store rather than reopening their
component locks. Its public owner exposes status and shutdown, with no customer,
proposal, voting, unseal or custody handle. Startup checks the grant deadline
through caller acceptance. Runtime checks preserve quarantine and a non-voting
learner role; proposal messages are refused and key readiness remains false.
Failed startup waits for the worker to release both locks before returning.

The native `quarantined_learner_` group passed exactly two cases in 123.13
seconds. The role case refuses voters, outgoing voters, pending demotions and
absent members. The runtime case covers both storage ciphers with three prepared
source voters and one learner: real mutually authenticated TLS no-op delivery,
held physical locks, sealed restart, wrong local certificate refusal, immediate
reopen after failed startup and shutdown after quarantine-marker removal. Its
source voter uses owned test storage and a real peer sender, not a live quorum
membership-commit workflow. The preliminary one-case run before adding startup
failure coverage also passed; it is not an additional distinct case.

Four existing rooted-startup cases passed in 87.62 seconds. Three exact native
runtime regressions passed separately: guarded startup in 0.93 seconds, voter
replication/failover in 14.52 seconds and disconnected snapshot catch-up with
rekey/rotation and stale-key rejection in 152.77 seconds. These are nine distinct
scoped native cases, not a full-suite run. Strict all-target lint passed for both
default and all-feature builds; all-feature lint took 36.51 seconds. Formatting,
whitespace and edited document-link targets passed.

A clean-package Docker build on Linux arm64/musl passed the same two learner
cases in 126.14 seconds, four rooted-startup cases in 93.63 seconds, voter
replication/failover in 16.22 seconds and snapshot catch-up in 149.49 seconds.
Those eight distinct Linux cases passed with exact group counts 2/4/1/1. The
guarded-startup case was native-only in this batch. The initial local builder
activity-file refusal was resolved with a temporary `BUILDX_CONFIG`; no product
permission or policy change was needed.

Evidence, the focused Dockerfile, image identity/architecture and post-run
source hashes are under `target/validation/quarantined-learner/`. The Docker
image is a local development test image, not the hardened production image.
These results do not establish a final-source full-suite pass, five-voter
learner deployment, new SDK qualification, capacity, durable peer-denial audit
publishing, live join/promotion/removal or release readiness. Customer-service
attachment still needs current-state/cache reconciliation, custody/audit
attachment and controlled quarantine release under current authorization.

## Live learner admission (manifest 30, native and Linux checkpoint)

Rooted clusters now expose only `admit-learner` through the actual server-owned
approval collection and a target-machine possession proof. Preparation and
proposal acceptance use the same one-shot leader reservation. Committed
application atomically records the configuration, completion audit and protected
receipt before publishing reconciled peer authority. Other role changes remain
refused. Learner transport may only acknowledge replication/heartbeats, and
leader transfer selects voters. Unrooted clusters retain fixed membership.

The private operator commit route returns HTTP 202 for attempted submission:
accepted coordinates or `outcome_unknown`, always without commitment confirmation.
The outcome route verifies the retained receipt after majority synchronization;
absence explicitly does not prove rollback. Submitted pending trackers cannot
be approved or resubmitted. A matching committed lookup can clear local tracking;
explicit cancellation after an attempt closes tracking rather than undoing Raft.
CLI possession output is candidate-pinned, private and non-overwriting. Its
submission/outcome parsing binds the original operation and intent and refuses
misleading completion claims. Operator OpenAPI and current runbooks are updated.

Four native operator cases passed in the initial five-case batch; its remaining
case still expected the previously absent commit route's 404. That assertion now
requires 422 for a missing possession proof, retains the unchanged-roster checks,
and also checks eligibility after the approval quorum. The corrected exact case
passed in 68.85 seconds. Production source was unchanged by that fixture fix.
Nine additional all-feature native cases passed: audit-failure handling (one),
transport roles (one), writer fences (three), one-shot reservation (one) and CLI
contracts (three). These are fourteen distinct scoped native passes across the
recorded runs, not a single all-green full-suite run. Final all-feature/all-target
strict lint passed in 8.39 seconds.

Linux arm64/musl passed all-feature groups 6/1/3/1/3 in one focused Docker build:
six operator cases in 272.05 seconds; transport roles in under 0.01 seconds;
three fences in 48.66 seconds; reservation in 1.14 seconds; three CLI cases in
0.44 seconds. Linux all-target/all-feature strict lint passed in 50.41 seconds.
The clean-package build avoids treating an old cached service binary as new
evidence. Fourteen distinct Linux cases passed. Formatting, whitespace,
documentation targets, JSON parsing and OpenAPI reference resolution passed.

The actual live case runs both storage ciphers on three voters plus a learner.
It proves commitment with two distinct configured human approvers, target
possession and durable outcome lookup; installs current snapshots through the
enrollment Rust APIs; and receives real TLS replication while quarantined. A
stored signing key remains readable after admission, a founding-voter restart
and leader failover. Unsupported removal remains refused even after approvals.
The separate inert-collection case covers three/five-voter groups and both
ciphers. Early development fixture fixes made the target parent private and
waited for the restarted voter to establish a successful barrier; no production
ownership, deadline or quorum requirement was relaxed.

Evidence, the original assertion failure, its corrected result, the focused
Dockerfile, image identity/architecture and post-run source hashes are in
`target/validation/live-learner-admission/`. This is a development test image and
selected native/Linux qualification, not a pre-run frozen release capsule,
full-suite, hardened production image, new SDK matrix or capacity qualification.
At that checkpoint, complete target provisioning/service CLI, customer-service activation,
promotion/removal, lost-voter replacement and five-voter target deployment remain
open. The live case does not qualify every network acknowledgement-loss or
partition scenario; the CLI unknown-outcome cases are bounded wire-contract
checks, not a replacement for those failure tests.

## Target provisioning CLI (native development checkpoint)

The private operator provisioning transport and actual target CLI now connect
committed learner enrollment, snapshot installation, durable verified pins and
quarantined runtime startup. `docs/learner-enrollment.md` documents commands,
credential requirements, storage layout, restart and deployment limits.

The all-feature `learner_provision_cli` integration test passed in 186.54 seconds.
It starts three real source service processes and the actual `pqc-control`
binary, for both ChaCha20-Poly1305 and AES-256-GCM storage. It checks committed
admission, target startup, replicated progress, private saved pins, absence of
customer/operator sockets, operator disablement, refusal of restart under the
disabled identity, successful restart under another authorized identity and
graceful termination. The running learner catches up after operator disablement.
Fixture corrections used the typed public document, signed SQLite index reads,
explicit founding purpose grants and pre-created private source Raft directories;
production trust checks were not relaxed.

The focused all-feature response-budget unit test passed: a retained clone of
response bytes keeps the provisioning permit after body consumption, and dropping
the final clone releases it. Strict Clippy for the integration target passed with
warnings denied. The final lint-only fixture change replaces indexed share
iteration with equivalent iterator access. These checks used Rust 1.93.0 from
the existing temporary toolchain because system Cargo cannot load a required
host library. The host run uses the explicit development hardening bypass.

This is scoped native validation, not Linux hardening qualification, a full-suite
run, a new SDK matrix, remote cross-host provisioning qualification, capacity
testing or a release candidate declaration. Customer-service activation, voter
promotion/removal, lost-voter replacement and five-voter deployment remain open.

## Provisioning custody, execution confinement and private API contracts

The long-running learner CLI now installs the daemon's Linux execution filter
before creating runtime threads. Journal creation and resume require a private,
owned parent as well as a private journal and exclusive real lock file. The new
custody test refuses a public parent before creating any journal, concurrent
owners, journal symlinks and lock-file symlinks. No service, voting or key-custody
rights were added to the learner.

The final all-feature native CLI unit run passed all five cases in 0.04 seconds,
including the new custody case and the existing private-output durability cases.
Final native strict Clippy passed across all targets and features in 3.08 seconds.
Formatting and whitespace checks passed. Native checks used the existing Rust
1.93.0 toolchain rather than the host Cargo with a missing dynamic dependency.

The final arm64/musl image passed the exact response-budget test, exact journal
custody test and actual daemon/CLI process test. The process case passed in
194.68 seconds and covers both storage ciphers. It explicitly checks the target's
locked memory, no-new-privileges state and an additional seccomp filter relative
to the test parent. The image ran as UID/GID 65532 with a read-only root, all
capabilities dropped, no-new-privileges, zero core limit, unlimited memory-lock
allowance and a writable noexec/nosuid temporary filesystem. The hardening bypass
was disabled for source daemons and target CLI. Earlier intermediate image runs
passed in 207.51 and 201.53 seconds; they are historical checkpoints, not extra
coverage of the final source. The initial image failed to read root-owned
disposable fixtures; the test image now makes fixture inputs readable and the
test copies each node's private material into mode-0600 files. Production custody
checks were not relaxed.

Private OpenAPI now describes the chain, enrollment, installation-authorization
and startup-refresh routes, with signed nested request/grant structures, role
requirements, body bounds, overload behavior and quarantine limits. Validation
against actual live artifacts exposed a missing `admission_instance_id` field
in the existing member-descriptor schema; it is now documented. Four actual
public artifacts per cipher (enrollment, activation grant, independent pin and
rooted chain) passed JSON Schema checks during the final live run. Their nested
requests, proofs and logical minima are checked too. This is not a separate
wire-level validation of every refresh reply. All 73 component schemas passed
schema validation and 453 local references resolved. The updated runbooks also
passed local-target checks for 202 documentation links.

Evidence is under `target/validation/learner-provision-cli/`, including the focused
Dockerfile, build/run logs, schema-check helper and dependency versions, final
native lint/unit logs and hashes of 220 source/contract inputs. Final image:
`sha256:c70d0645617d6f03bab632465da9c788c58638c49d383bb20d6750d60088fecb`.
The recorded input hashes were rechecked after testing. This is scoped native
and hardened Linux engineering evidence, not a full-suite, SDK, capacity,
cross-host or release-candidate qualification.

The [enrolled-service design](learner-service-design.md) specifies durable
activation receipt/pin recovery, original-owner transfer, common daemon policy
attachment, role-bound service/custody behavior and failure gates. It is design
work only. Customer-service activation, promotion/removal, lost-voter replacement,
five-voter target deployment and the other roadmap milestones remain incomplete.

## Enrolled-service receipt preparation and recovery (native and Linux checkpoint)

The [receipt API](enrolled-service-receipts.md) now prepares a separately signed
activation receipt while retaining the original sealed Store and Raft owners.
Its independently retained plan contains the exact prepared bytes and their pin.
Recording/resume requires current source authorization and verifies the historical
receipt at its signed preparation time. Only an exact retained prefix may be
completed; evidence is never truncated or replaced. Digest-bound filenames and
the bounded local inventory prevent a different operation from claiming even an
empty interrupted record. The saved plan is decoded once for the selected
operation. Quarantine and all customer/voting/custody restrictions remain.

The final native all-feature receipt group passed exactly two cases in 315.06
seconds. Both storage ciphers are exercised. Coverage includes missing/wrong or
misplaced independent plans, actual component-lock retention, receipt and pin
tampering, legitimate committed progress, removal refusal, conflicting plans
against empty and complete records, and exact-prefix completion. One prepared
operation per cipher is retried under fresh source grants after interruptions
following creation, writing, file sync and directory sync. This avoids repeating
the full cluster fixture for each crash point without removing those checkpoints.

The existing snapshot-refresh/copy-recovery case passed natively in 220.28
seconds with the shared grant validator. Final all-feature/all-target native
strict Clippy passed in 24.98 seconds. Formatting and whitespace checks passed.
The common daemon entry point now lives in `src/service.rs`; `src/main.rs`
delegates to it, preserving its policy, identity, audit and shutdown behavior.
The actual daemon/CLI gate for this extraction remains part of the active Linux
run rather than being inferred from compilation.

The focused Linux image built successfully:
`sha256:815ad9a13df80468a0992adca566737b0a0d06460b86b7e209cdf63cc2a8da23`
(arm64/musl, UID/GID 65532). Its receipt group passed two cases in 325.00
seconds; snapshot-refresh recovery passed one case in 228.10 seconds; and the
actual daemon/CLI process case passed in 204.40 seconds, for both storage ciphers.
The completed pipeline ran in `keyloom-service-receipts-reconciled` with a
read-only root, no capabilities,
no-new-privileges, zero core limit, unlimited memory-lock allowance and a private
writable noexec/nosuid temporary filesystem. The source/target hardening bypass
is disabled for the process case. Earlier development runs were interrupted
when the plan/recovery contract changed; they are not counted as passes.

Evidence and the focused Dockerfile are under
`target/validation/enrolled-service-receipts/`. The final input map records 221
source/configuration/test files and was rechecked after the native results.
This capsule predates the worker-held lock-lease increment; that work has
separate evidence. This is selected engineering validation, not a full-suite, SDK, capacity or
release-candidate qualification. Runtime service/audit/custody attachment,
worker-held application-lock lifetime, controlled release and an enabled
service-activation command remain pending. The overall roadmap remains open.

## Worker-held application lock lifetime

Successful Store attachment now transfers a duplicate of the actual
flock-bearing anchor descriptor into a worker-owned lease slot. Same-owner
retries verify and preserve it. The lease checks physical application/anchor
identity, private ownership and single-link custody. Replacing the anchor with
identical bytes does not preserve ownership. Application views and peer capture
recheck the live lease, and the consensus loop stops on a mismatched lease.

Dropping a Store still clears resident data keys and readiness while allowing an
explicitly retained voter to continue replication. Its worker keeps the original
application lock. Shutdown closes request admission before runtime teardown;
the worker releases the lease after teardown and then publishes terminal
`faulted` status. A retained terminal Node handle cannot keep the lease alive or
install another one. A live Store retains its separate original descriptor.
This adds no learner, customer-service, unseal or voting permissions.

Three native lease cases passed in 1.55 seconds: real descriptor retention and
terminal release, identical-byte anchor replacement, and deterministic held
worker teardown after Store drop. Three existing attachment regressions passed
in 9.37 seconds; retained-voter key clearing passed in 3.75 seconds; quarantined
TLS replication/restart passed in 118.42 seconds. These are eight distinct native
cases across the recorded runs. The private runtime argument tuple was then
replaced by named fields to satisfy strict lint; final admission-close cleanup
and the three lease cases were checked again. Final all-feature/all-target
strict Clippy passed in 24.69 seconds. Whole-crate formatting and whitespace
checks passed, including the shared-module declaration ordering fix.

The final frozen arm64/musl image passed all nine scoped Linux cases: lease group
3 in 1.37 seconds, attachment regressions 3 in 8.21 seconds, key-owner clearing 1
in 3.03 seconds, quarantined TLS runtime 1 in 125.25 seconds and the actual
daemon/control-CLI process case 1 in 192.06 seconds. The process case covers both
storage ciphers with memory locking and the target's own execution filter. The
container ran as UID/GID 65532 with a read-only root, no capabilities,
no-new-privileges, zero core limit, unlimited memory-lock allowance and a writable
noexec/nosuid temporary filesystem. Fixture TLS-startup refusals in the runtime
case are intentional negative checks, followed by successful sealed restarts.

Evidence is under `target/validation/application-worker-lease/`, including the
focused Dockerfile, final build/run logs, native logs, formatting output and a
222-file frozen source/configuration/test hash map. Final image:
`sha256:bed30b785c22d9e2be61e180725c6a14670c24d60f318559ed3ea2df5ba58553`.
The source hashes were rechecked after validation; 91 local runbook/design
targets resolved. One earlier image build was interrupted for the formatting-only
module-order fix and is not the final image's evidence.

Read [the ownership procedure](raft.md#worker-held-application-lock) and
[QA instructions](qa-handoff.md#application-owner-binding). This is scoped native
and Linux engineering evidence, not a full-suite, SDK, capacity or release-candidate
qualification. The enrolled runtime must still consume the recorded activation
owner through common service/audit/custody attachment and controlled release;
service activation and the remaining roadmap are not complete.
## Managed enrolled runtime: native checkpoint

Manifest 32 adds explicit managed startup from recorded enrolled ownership.
The shared daemon consumes the original sealed application/log owners and a
fresh source grant; it does not reopen component locks. Startup validates common
identity, client and audit policy before publishing sockets. The learner remains
sealed/non-ready. A cleanup guard requests worker shutdown when later startup
steps fail. The receipt and quarantine marker remain intact.

Scoped native results:

- `cargo check --locked --all-features --all-targets`: passed.
- Strict all-target/all-feature Clippy and whole-crate formatting: passed.
- `learner_provision_cli`: one process test passed, exercising both ciphers,
  revoked-operator refusal, managed restart under another operator, socket
  publication, committed replication and graceful termination; 200.05 seconds.
- Terminal/draining-state reconciliation: one regression passed; 12.22 seconds.
- Cold sealed-voter quorum recovery: one regression passed; 9.42 seconds.

Logs are retained under `target/validation/managed-enrolled-runtime/`.
The first process run exposed an obsolete helper assumption that every learner
must lack sockets; that assertion now applies only to restricted replication.
The corrected test passed. This is a scoped native checkpoint, not a full-suite
or hardened-container result for this source. Repeat managed restart/receipt
recovery, direct endpoint/custody denial, startup failure injection, configured
audit attachment and hardened Linux gates remain open. Promotion, removal and
lost-voter replacement remain separate unfinished work.

## Managed enrolled runtime: expanded process and hardened checkpoint

The expanded `learner_provision_cli` test passes with both storage ciphers:
native 332.82 seconds; hardened Linux 339.28 seconds. It exercises authenticated
operator status, denial of a valid unseal-share quorum from distinct currently
authorized operators, unchanged sealed/key-not-ready state, graceful shutdown,
failure against an occupied regular API-socket path, preservation of that file
and exact `service-plan.json`, and subsequent successful managed restart using
the saved plan. This extends the earlier managed-startup checkpoint; it does not
claim all service-activation acceptance gates.

The Linux image ran as UID/GID 65532 with a read-only root, all capabilities
dropped, no-new-privileges, core dumps disabled, unlimited locked-memory allowance
and a noexec/nosuid temporary filesystem. The process test verifies positive
locked memory and a target-installed execution filter beyond its parent's
filter. The Linux terminal/draining-state and cold sealed-voter recovery tests
also passed (12.27 and 10.75 seconds respectively). Strict native
all-target/all-feature Clippy passed after the expanded test edits.

Image: `sha256:e04de5e85e9c36a7bec18c392ef41e9714dddb9b399ad03db01b1f929eda8fa9`.
Logs, Dockerfile, image identity and hashes of 226 build inputs are retained in
`target/validation/managed-enrolled-runtime/`. The recorded inputs were checked
against the worktree without differences after validation. Remaining gates
include configured audit attachments, additional startup failure injection,
authorization-expiry boundaries, direct voter RPC/custody checks and the wider
activation contract. Promotion, removal and replacement remain unfinished.

## Managed startup with audit: reservation race and validated fix

The configured-audit process workflow now passes with both storage ciphers:
native 363.69 seconds; hardened Linux 371.60 seconds. All source nodes and the
learner have protected local recording and a pinned external publisher. The
receiver remains offline. The test reopens the target's protected local outbox
after graceful shutdown and verifies persisted pending events and zero receiver
acknowledgements. Omitting either pinned audit subsystem is refused before
listeners appear, without changing the exact activation plan. The workflow also
checks valid-quorum unseal denial, revoked ceremony-operator refusal, socket
conflict preservation and successful managed restart from the saved plan.

Earlier runs failed and remain retained. Native observed a refresh HTTP 409;
Linux repeatedly failed during source membership approval/commit. Bounded
diagnostics reproduced the Linux cause: background audit barriers could append
after the caller's majority barrier, making the immediate drained-position check
refuse a healthy leader. Reservation acquisition now fences new proposals while
already accepted work drains, without stopping heartbeats or replication. The
original caller then receives the exact next position. Drain and lease limits,
leadership checks, cancellation and one-shot submission remain enforced. The
initial native 409 was not individually attributed; its diagnostic evidence is
preserved rather than treated as proof of that same cause.

Three focused reservation tests pass natively (1.10 seconds) and in hardened
Linux. They cover drain completion, competing ownership, expiry, leadership loss,
disconnected callers and exact one-shot submission. Strict native all-target,
all-feature Clippy and formatting passed for the fixed source.

The Linux run used UID/GID 65532, read-only root, no capabilities,
no-new-privileges, disabled core dumps, locked-memory allowance and a
noexec/nosuid temporary filesystem. The process test verifies locked memory and
its own execution filter. Image:
`sha256:1da6d3fa0133a2cc3dafd960aa587ffe3f2da2c207ffea1324ba7f3544582ea1`.
Logs for failed and passing runs, Dockerfile, image identity and hashes of 226
build inputs are retained under `target/validation/managed-enrolled-audit/`.
The recorded inputs were checked against the worktree without changes after
the runs. These are scoped functional checks, not capacity qualification.

This establishes configured startup and local retention during a receiver
outage; it does not establish successful external delivery from an enrolled
learner. Direct voter RPC/custody checks, authorization-expiry boundaries and
additional failure injection remain open, along with promotion/removal and the
remaining roadmap milestones.

## Managed startup grant lifetime and learner authority

Activation now changes pending authorization to active authority under one lock.
The previous independent flag and grant could, by inspection, let a concurrent
worker mistake successful consumption for missing authorization. This change
removes that intermediate state. Continuing receipt, file-owner and membership
validation remains mandatory.

Two runtime cases cover both ciphers: the managed service and restricted worker.
The managed case checks a genuine signed startup grant against controlled
deadlines before activation and during its final validation. It also checks
single-use consumption and independence from that deadline after activation.
Clock injection exists only in test builds; production checks current time at
both validation points.

Authenticated voter TLS connections cannot open the learner's audit,
key-preparation or key-control channels. Voter captures remain unavailable and
custody stays empty. The same worker receives normal replication, restarts
sealed, rejects a mismatched TLS identity and faults on a missing quarantine
marker. These checks cover learners, not future voting promotion or removal.

The live configured-audit case disables the activation operator, synchronizes the
learner and verifies continued process health. It rejects that operator's next
startup attempt while preserving the plan, then resumes under another operator.
Workload JWT expiration is unchanged; this is not a duration or load soak.

| Selection | Native elapsed time | Linux arm64 elapsed time |
| --- | --- | --- |
| Both runtime cases, 2 passing tests | 285.42 seconds | 293.54 seconds |
| Credential revocation process case, 1 passing test | 380.17 seconds | 385.14 seconds |

All-feature/all-target strict native lint and format checks passed. The Linux
container used UID/GID 65532, a read-only root, no capabilities,
no-new-privileges, disabled core dumps, unlimited locked-memory allowance and
noexec/nosuid temporary storage. The real daemon/control process checks include
locked memory and a separately installed execution filter. Library tests do not
by themselves qualify the complete daemon hardening path.

Image identity and source hashes are in
`target/validation/managed-enrolled-authority/image-id.txt` and `source-map.json`
in that directory. Its 226 input hashes matched current source after the runs.
The directory retains final native/Linux logs and the earlier preliminary native
log; the preliminary run predates the atomic activation change and is excluded
from this checkpoint. External delivery from an enrolled learner, additional
failure injection and wider deployment qualification remain unfinished.

## Enrolled learner external local-audit delivery

The configured-audit process case now recovers an actual receiver outage with
both storage ciphers. Its receiver is a separate process with independent signing
credentials and a distinct TLS certificate/CA. Producer trust admits the learner
for local-audit and delivery purposes without replicated-audit signing authority.

The workflow retains encrypted events while the receiver is unavailable, starts
the receiver, and waits for signed acknowledgements to advance the learner's
durable cursor. The learner stays sealed and key-not-ready. After stopping both
ends, the test verifies receiver custody, schema and signed inventory, then
checks the retained local sequence prefix for gaps and duplicate sequences.
Both processes restart with the same protected checkpoints and activation plan.
A rejected credential request requires further acknowledged sequence progress
beyond the former allocation boundary. The stopped archive is verified again.
The existing ceremony-revocation, policy omission and socket-conflict cases remain
part of the same workflow.

One process test covering both ciphers passed natively in 540.61 seconds and in
hardened Linux arm64 in 557.47 seconds. Strict all-feature/all-target native
Clippy and formatting passed. Linux ran as UID/GID 65532 with read-only root,
all capabilities dropped, no-new-privileges, disabled core dumps, locked-memory
allowance and noexec/nosuid temporary storage. The receiver starts with its normal
memory/execution hardening enabled; target daemon/control checks retain their
positive memory-lock and execution-filter assertions.

The reusable recipe is `tests/runtime.Dockerfile`; QA commands are in
`qa-handoff.md`. Image identity, 227 build-input hashes and chronological logs are
in `target/validation/enrolled-local-delivery/`. The hashes matched current inputs
after validation. An earlier test incorrectly expected non-retention archives to
report configured retention-stream statistics; delivery had already advanced,
but that assertion failed. The corrected assertions verify the stopped archive
and its retained local records. Failed runs/builds remain separate from passing
evidence.

This proves scoped delivery and checkpoint recovery for the enrolled learner's
local stream. It does not qualify arbitrary membership changes, capacity or
latency. A final shutdown may leave a protected audit tail for later delivery;
the test does not require an empty queue on exit. Preserve that queue and its
credentials when restarting. Further startup failure injection, leader-change
and deployment gates, promotion/removal and the wider roadmap remain open.

## Managed learner across a graceful source leader change

The configured-audit process workflow now stops the current voting leader after
external local-audit delivery has begun. It elects a different surviving voter,
checks an increased term, commits a fresh majority barrier and waits for the
learner's applied state. The learner observes that leader while remaining sealed,
key-not-ready and alive. Its saved activation plan is unchanged.

The learner and receiver then stop and reopen their protected checkpoints. The
learner obtains fresh startup authorization from the new leader while retaining
its receipt originally prepared under the former one. Further local audit events
are acknowledged and independently retained in the verified receiver archive.
This exercises the surviving two-of-three majority; the learner does not vote or
gain resident keys as a side effect of the election.

The single process case covers both ciphers. It passed natively in 537.39 seconds
and on hardened Linux arm64 in 554.88 seconds. Strict all-target/all-feature native
Clippy and formatting passed. The existing receiver recovery, revoked-operator
refusal, missing-policy refusal, socket-conflict preservation and exact-plan
checks remain in this case. Linux uses the checked-in runtime recipe and the
previously documented non-root, memory-lock, execution-filter, read-only-root,
no-capability and no-new-privileges settings.

Image identity, 227 input hashes and native/Linux logs are retained in
`target/validation/enrolled-leader-change/`. Input hashes matched the worktree
after validation. This is a SIGTERM/graceful-stop election check with original
voters, not an abrupt-crash, partition, arbitrary new-issuer, five-voter, capacity
or customer-routing qualification. The failed voter is not replaced in this
workflow. Promotion, removal, replacement and remaining activation/deployment
requirements stay open.

## Manifest 33 learner readiness checkpoint

The separate readiness channel collects a short-lived signed managed-learner
observation under a drained majority-confirmed leader reservation. It does not
authorize promotion; online promotion and removal remain disabled.

Native checks passed for request/response binding, expiry, signer identity,
canonical bounded input, authority closure, and role rejection (two readiness
unit tests). The worker-application-lease regression also passed for both storage
ciphers, including readiness-custody refusal after the Store owner is dropped.
Strict all-feature/all-target Clippy passed with the additional owner-drop
assertions.

The first live run found that the CLI validated a successful readiness reply
then incorrectly parsed it as the general operator reply. The CLI now returns
the validated diagnostic directly. The native process rerun passed both ciphers
in 562.27 seconds, including readiness from a new majority leader. The hardened
Linux image built successfully and both readiness unit tests passed there.
The hardened Linux process run passed both ciphers in 567.08 seconds under a
read-only non-root container with all capabilities dropped, no-new-privileges,
core dumps disabled and a bounded temporary filesystem. Image identity:
`sha256:c6fe1f4f91f0f95f8aa006f5b2376d14398b1f37509c4d50c6c4ff5b43a17d2a`.

Evidence is in `target/validation/learner-readiness/`, including source hashes,
checkpoint scope and captured logs. The image was built before the extra
owner-drop assertions; those assertions passed natively. Protocol and process
source were unchanged. This is scoped checkpoint evidence, not a complete
final-source suite or release qualification.

## Manifest 34 promotion: scoped hardened release-process checkpoint

The explicit three-to-five promotion and joint completion actions now collect
both managed learners' signed readiness under the same proposal reservation.
Version-2 revisions retain those observations; atomic application binds them to
the prior head. Live acceptance independently rechecks current authority,
approvals, custody and observation deadlines. No joining node is automatically
unsealed.

Recorded native results include seven planning tests, nine rooted-history/cache
tests, replica application for both ciphers, two readiness tests, the independent
local-source-history test and six operator tests. The cold activation/recovery
regression passed with the local-source voter requirement. Hardened Linux
rooted-history/cache tests also passed. These are scoped results, not one final
whole-tree suite.

Process validation exposed repeated immutable-history verification in the
proposal path. The verifier now retains at most eight exact public documents
and pinned-root matches; it retains no live authority or key custody. A promoted
leader also exposed three callers using standalone local trust where current
owner-published cluster trust was required. Those callers now use the verified
publication bound to their application read. The enrolled-runtime regression
covering the local membership read passed for both ciphers.

The broader default-feature run initially found six assertions retained from the
former fixed-roster admission guard. Each was reproduced and corrected to distinguish
historical frame validation/capability discovery from actual owned application
and live publication. Their focused reruns passed. The original broad run finished
with 349 passing and nine failing library tests in 4517.61 seconds; it cannot
qualify the corrected current source. Eight failures were the assertion cases
described here. The ninth was an unavailable audit commit during successor
recovery; its current-source retained-log and snapshot rerun passed as recorded
below. That later pass is scoped evidence, not proof that every earlier timing
failure has been eliminated.

Two later failures were also reproduced: rooted restart expected no available
online actions, and stopped-worker activation expected a particular error string
after keys had been cleared. The corrected checks require the exact supported
action list and directly assert that resident keys are absent, service admission
is closed and activation is refused. Their focused native reruns passed
(60.87 and 3.87 seconds respectively). The rooted-history/cache suite (nine),
planning (seven), readiness (two), independent source-history (one) and final
response-deadline (one) checks also passed on the instrumented source. Strict
all-target, all-feature Clippy passed after the fixture corrections.

The current-source default-feature successor-recovery regression also passed
both retained-log and snapshot variants in 1674.16 seconds. It covers customer
key preservation, delayed voter catch-up, failover and sealed restart through the
configured transformation workflow. This is a scoped regression result, not a
whole default-feature suite pass.

Debug-profile process runs exposed cumulative request latency: authorization,
auditing, synchronization and final majority verification can exhaust the
unchanged 15-second deadline. Private fixed-label `slow_stage` diagnostics now
record elapsed stages without request content. These failures are retained;
there is no current-source clean debug process result for the strengthened
second-promoted-issuer scenario. The optimized image's first process attempt
then exposed the fixture exceeding the existing 60-request/minute operator cap.
The five-node fixture now paces direct operator requests, leaving room for
managed startup's internal calls. The service limit and all protocol deadlines
remain unchanged. Optimized-image validation was repeated with that pacing.

The current-source optimized hardened-container process check passed both storage
ciphers in 262.59 seconds. It includes joint restart, manual key recovery,
customer leader admission, promoted leader transfer and restart through a locally
known promoted issuer. The second variant forces node five to lead and node four
to restart through that issuer, which was absent from its original enrollment.
The service limits and evidence deadlines were unchanged. Image and source
manifests are retained under `target/validation/learner-promotion/`.

The earlier paced diagnostic also passed both ciphers in 390.12 seconds, but used
a separate CLI pacing wrapper and evidence mount. It is retained as diagnostic
evidence, distinct from the current-source fixture's process result above.
The same current-source hardened release image passed all 366 all-feature library
tests in 812.32 seconds, with no failures or ignored tests, and all five CLI unit
tests. This includes the nine cases that failed in the earlier default-feature
binary. Source format and diff-whitespace checks also passed. These results are
one current-image library/CLI/process checkpoint; they do not include every
integration test or the six-SDK live matrix. No clean current-source whole-tree
default/all-feature suite is claimed. Removal, replacement, forwarding and wider
failure/capacity qualification remain open.


## Manifest 35 removal and replacement: native boundary checks

This development increment implements typed learner removal, five-to-three
removal and one-voter replacement, explicit joint completions, version-3 rooted
revisions and deterministic cluster-scoped historical revocations. It also adds
a monotone local-owner removal fence and an authenticated terminal snapshot path
that exits the worker and drains private work before clearing resident keys.
Independent local audit/delivery and global machine retirement remain separate.

Native checks used Rust 1.93.0 and the existing bootstrap `protoc` through an
explicit `PROTOC` path. Scope and results:

| Check | Result |
| --- | --- |
| `--all-features --lib revocation_cases` | 6 passed, 17.34 s; both ciphers for owner/snapshot cases, plus pure progress-boundary checks |
| `--all-features --lib cluster::authority::` | 31 passed, 22.39 s |
| `authenticated_removal_snapshot_stops_worker_and_drains_resident_keys` | 1 passed, 15.17 s; both ciphers with a real worker and modeled authenticated history |
| `--all-features --bin pqc-control` | 5 passed, 0.04 s |
| strict all-feature/all-target Clippy | Passed |
| operator API JSON | Parsed; both discovery schemas list eight typed actions |

The first release process build failed to locate `protoc`; setting its explicit
path resolved the build prerequisite without a source/policy workaround. The
first five-voter process run failed because the test reconciled on another node
but left its original submitting node's local tracker pending. The corrected
helper reconciles on the original node first, with surviving-node fallback for
actual self-removal. The subsequent five-to-three case passed both ciphers
(123.40 s for the two-test invocation, whose learner case failed separately).
That learner fixture initially attempted managed startup without first running
the existing quarantined provisioning workflow; it was corrected to provision,
stop and then start the managed service. These failures remain retained as
fixture diagnostics rather than hidden or counted as passes.

The final native release invocation passed all three scenarios, 349.74 s,
serially: lost-voter replacement/manual unseal/ready-leader handoff and retained
customer signing, offline managed-learner removal without a target response, and
five-to-three removal of the original leader plus an offline follower. Each
scenario covers both storage ciphers. This increment's hardened-container results
and updated-roster rotation remain separate gates. Historical manifest-34 image results do not qualify
manifest 35. No current full default/all-feature suite pass, capacity result or
release readiness is claimed by these focused checks. Reproduction commands and
remaining gates are in [QA handoff](qa-handoff.md#manifest-35-removal-and-replacement-validation).
Local evidence is retained under `target/validation/member-removal/`; the initial
failed process log does not claim the corrected helper's source provenance.


### Manifest 35 hardened release image

The release runtime image built successfully in 11 m 32 s. The immutable image
ID is `sha256:ab3bcffca2ccd2f0e5dc6442876424c711a05d27cfa3f3364d2bc55935cdb5e0`.
Against that image, the focused authority, owner-revocation and removal-worker
filters passed together: **38 passed**, 13.07 s, serially. The run used a
read-only root, no Linux capabilities, `no-new-privileges`, disabled core dumps,
unlimited memory-lock allowance and a writable non-executable `/tmp`.
These are selected library cases, not the full 376-case library suite.
The three live daemon/CLI scenarios passed serially against this same image:
**3 passed**, 353.60 s, each covering both storage ciphers. They cover lost-voter
replacement with managed startup, manual unseal and replacement-leader customer
signing/verification; offline learner removal; and five-to-three removal with
an offline follower and the original submitting leader. The managed-service
fixtures assert locked memory, no-new-privileges and the additional syscall
filter on Linux. The same image's CLI unit suite also passed: **5 passed**,
0.00 s. Logs, final source fingerprints and environment metadata are retained in
`target/validation/member-removal/`.

This closes the scoped native/hardened removal/replacement process checkpoint.
Updated-roster storage rotation, shared external audit delivery across changed
signer rosters, remote deployment, chain compaction, routing and broader
capacity/failure qualification remain open. No full 376-case current library
run, whole-tree suite result, new six-SDK matrix or release readiness is claimed.


## Membership-aware rotation and split shared-audit verification

This increment carries the immutable public verification context from the exact
verified application read into backlog status, pending request preparation,
transport verification and receipt advancement. Ordinary read guards retain an
`Arc` to that existing public cache rather than copying the machine key inventory.
Event-origin history uses this context; current delivery signatures continue
using independently provisioned machine trust. Public delivery/request/cursor
APIs and wire formats retain their existing shapes. Standalone/local forwarding
retains its existing machine context. No receiver trust or machine-retirement
scope is broadened by membership admission.

The native rotation-only replacement case passed both ciphers (175.25 s) before
the shared-delivery changes. The combined outage case initially failed because
backlog status still verified its oldest event with standalone trust. That check
now uses the same pinned read context as request preparation and acknowledgement.
The corrected native release process passed both ciphers, 199.57 s: current-roster
rotation, removed-recipient refusal, adoption by all three current voters,
replacement-leader service, intent reconciliation, receiver outage/recovery and
contiguous shared archive containing old and new origins forwarded by node four.
The receiver explicitly approves producer permissions at archive initialization;
there is no automatic trust upload or archive anchor rewrite.

Focused checks also passed: eight audit-delivery unit cases, thirteen selected
context/database/partition/cursor regressions (19.07 s), and three standalone
outbox retention/retry/rollback tests (6.72 s). The full native all-feature library
run and current hardened image are in progress. Evidence is retained separately
under `target/validation/membership-rotation-audit/`; historical member-removal
source fingerprints and image results remain unchanged.


### Hardened current-source context checks

The current release image built successfully (15 m 12 s cargo build) as
`sha256:ec664f57b46fda3d07747cc230daef114e940371db4a7915358b972b93cd8adc`,
Linux ARM64. With read-only root, all capabilities dropped,
`no-new-privileges`, disabled core dumps, unlimited memory-lock allowance and a
writable non-executable temporary filesystem, **21 selected library cases
passed**, 92.72 s. These include split event/delivery purposes, cursor policy,
database rollback/metrics, quorum fencing, removal/snapshot ownership, operation
draining and the original-epoch recovery variant. The same image's CLI unit
suite passed all five cases. This is selected release-library evidence, not a
full 377-case library result. The native debug-profile full library run remains
active and is recorded independently. The hardened live combined scenario is
passed against the same immutable image: **1 process scenario passed**, 206.68 s,
covering both storage ciphers. Managed startup also asserts locked memory,
no-new-privileges and the additional syscall filter. The scenario checks removed
recipient refusal, exact current roster/targets, adoption by all current voters,
manual unseal, replacement-leader customer operations and maintenance outcome,
then receiver recovery and authenticated contiguous shared history with older
and replacement origins forwarded by the replacement. The receiver's producer
policy was explicitly approved before archive creation. General policy changes
on used receiver archives remain a separate operational gate.

Final source fingerprints match the recorded source for this checkpoint.
Strict all-feature/all-target Clippy, format and whitespace checks passed.
The full native all-feature library invocation is still live at the long
original-epoch recovery case (179 completed cases at last output). Its selected
release counterpart passed, but there is no terminal native full-suite result;
no full-library pass is claimed. The exact handle/log and remaining collection
steps are retained in the local evidence metadata. Do not restart that invocation
merely because a polling observation expires.


## Activated-successor historical capture checkpoint

Historical capture verification now accepts a completed non-genesis successor
only through a capture-only evidence path. The runtime admission path still
refuses historical input. This does not grant startup or another activation.

The final native `installation_inventory` filter
`retirement_selects_terminal_forward_path_and_preserves_all_payloads` passed
**1 case**, covering both storage ciphers, in **123.74 s**. After activation,
runtime mutation and sealed restart, the fixture approves genuine next-epoch
trust changes, captures all three component kinds, makes the entire original
installation unavailable and reconstructs the inventory exclusively from capture.
It then restores originals, removes a captured completion blob and requires
refusal rather than fallback; restoring the blob restores verification.

The initial fixture attempt failed because its proposed trust change was a
no-op. That failure did not reproduce a historical-admission rejection. The
corrected fixture advances the actual trust epoch while preserving prior retired
keys and bounds. Captured-source unit invariants passed **2 cases**. Strict
all-feature/all-target Clippy, format and whitespace checks passed. Source
fingerprints match `target/validation/activated-capture/source-sha384.json`.
The dedicated release validation image is
`sha256:06da01a9ec002175d5841d8da2674e044a415d061e92b66f8880debbcf7935bc`.
Its CLI harness passed **5 cases**. This image intentionally omits the library
harness (`RUNTIME_LIBRARY_TESTS=0`); no library-suite result is implied.
The hardened inventory filter passed **1 case**, covering both ciphers, in
**130.60 s**, using the read-only root, dropped capabilities,
no-new-privileges, disabled core dumps and noexec/nosuid temporary filesystem.
The older 377-case native library run belongs to the preceding source checkpoint.

Complete second transformation through activation, repeated abort/return,
rooted membership/machine-epoch integration and deployment qualification remain
open. See [the capture contract](activated-capture.md).

## Second standalone rollover checkpoint

The expanded optimized `installation_inventory` scenario reached second-epoch
service transformation and failed in **66.20 s** with
`component admission is not active`. This is a reproduced transformation
restriction, not a passing second-rollover result. The initial correction to
quiescence alone was insufficient. Transformation, staged-guard verification
and ceremony predecessor checks now distinguish authenticated active predecessors
from genesis-only runtime admission. Runtime admission remains unchanged.
The corrected optimized scenario passed **1 case**, covering both storage
ciphers, in **190.43 s**. It completes both independent ceremonies and checks
exact disabled-key secret and metadata preservation, enabled-key signing and
verification, sealed restart, retired-predecessor refusal and service/local-audit
delivery to the second receiver. Strict all-feature/all-target Clippy passed in
**3m12s** against the corrected source. Source fingerprints match
`target/validation/second-rollover/corrected-source-sha384.json`. Native admission checks passed **3 cases** in **0.02 s**. The frozen hardened Linux image
`sha256:2df3a2da84073587a3bfe3c6f4fdef09a1ad7deb795c41ebbb7baed287297adc`
passed the same both-cipher scenario in **197.30 s**, **3 admission cases** in
**0.02 s** and **5 CLI cases** in **0.00 s**. This image predates the later
learner-assertion correction and returned-capture implementation; its evidence
qualifies only the frozen second-rollover checkpoint. This does not qualify returned
roots, second-epoch interruption recovery or rooted cluster authority integration.
Evidence is retained in `target/validation/second-rollover/`.

The older full native library run's terminal failure and focused correction are
recorded below. Its source predates this second-ceremony increment; neither the
older run nor the focused correction establishes a final-source full-suite pass.


The earlier full native library invocation is now terminal: **376 passed, 1
failed**, in **5676.11 s**, against its earlier source checkpoint. The failure is
in the live learner-admission scenario's later removal approvals: it expected
`commit_available` to stay false after quorum, while learner removal is now an
available online action. The same scenario also retains an outdated expected
response for an extraneous possession proof. The assertions have been corrected; the exact scenario passed in optimized
native mode for both ciphers (**1 case, 14.27 s**). The approval check now follows
the two-person quorum, and an extraneous removal possession proof must receive
`400 Bad Request`. The operation is still cancelled and the learner remains
healthy. Evidence is in `target/validation/learner-assertions/`. No fresh final-source
full-suite pass is inferred from the earlier 376 passing cases plus this rerun. This
result does not qualify later second-ceremony source and is not a full-suite pass.

## Returned-root historical capture increment in progress

The initial pre-correction debug second-ceremony invocation also reached service
transformation and reproduced `component admission is not active`, terminating
in **1799.63 s**. It was preserved to completion rather than restarted for
slowness. The corrected optimized both-cipher result remains the separate
190.43 s checkpoint above.

Returned-root capture now has an independent historical verifier for signed
return plans, archive execution/completion, candidate guards and exact archived
metadata. Runtime return admission explicitly refuses historical inputs and
retains its physical custody checks. The expanded return scenario and strict
lint are running. This source is later than the still-building second-rollover
Linux image and cannot be qualified by that frozen image. See
[the contract and operator procedure](returned-capture.md) and local evidence in
`target/validation/returned-capture/`. No returned-capture pass or complete
subsequent rollover is claimed yet.

The first returned-capture run reached historical reconstruction after a real
completed return and failed in **24.52 s**: the logical root did not equal its
canonical directory path. The initial inference was insufficient for aliases.
Local-return preparation format 2 now signs explicit logical-to-canonical root
bindings. Live verification still resolves and checks actual custody; historical
verification checks those signed bindings only. The corrected expanded scenario
also attempts a complete subsequent rollover, not only inventory reconstruction.
Its terminal result and hardened qualification remain pending. The first strict
lint invocation passed before this format correction and does not qualify it.

The signed-root correction also exposed the archive's canonical path binding;
it now derives from the signed logical-root mapping. Capture reconstruction
then succeeded for the first cipher, but the subsequent ceremony correctly
refused fixture TLS paths inside original data roots (**40.22 s**). The fixture
now provisions matching synthetic TLS keys outside lifecycle roots. The next
run reached retirement and found an unconditional refusal of retained return
records (**48.96 s**). Retirement now requires exact, unchanged records from the
authenticated capture and approved live-file inventory, while unexpected records
remain refused. The expanded test also changes a retained completion temporarily
and requires refusal without any retirement publication before restoring that
disposable fixture. The complete corrected run and strict lint are active; no
complete returned-root rollover pass is claimed.

## Complete standalone rollover after local return: native checkpoint

The corrected optimized integration filter
`abort_renewal_preserves_two_interrupted_preparations_and_newer_signed_state`
passed **1 case**, covering both storage ciphers, in **120.96 s**. It exercises
renewed/interrupted preparations and completed return, newer signed runtime
state, a fresh independently approved transition, capture with all originals
unavailable, missing-completion refusal with originals restored, transformation
and preservation of every component, new quiescence and retirement, independent
configuration/readiness/activation and component-local completion. A changed
retained completion must refuse retirement without changing any fixture files;
restoring that disposable record permits the valid operation. Customer metadata
and exact secret bytes survive, an enabled signing key signs and verifies, restart
remains sealed, explicit unseal works, both audit streams deliver to the new
receiver, and the retired predecessor store refuses reopening.

Strict all-feature/all-target Clippy passed in **2m53s**. Format and whitespace
checks passed. Source fingerprints match
`target/validation/returned-capture/retirement-source-sha384.json`; logs and failed
attempts remain beside that fingerprint. The current Linux image build uses
`installation_inventory`, release mode and `RUNTIME_LIBRARY_TESTS=0`. It has no
library harness. Run both this filter and the activated-second-rollover filter
against its immutable ID after build success. Hardened evidence is pending;
the earlier second-rollover image predates these return-format changes.
Repeated abort/return attempts, bounded history/compaction, rooted cluster epochs,
remote deployment and the broader operational gates remain open.

## Returned-root and activated-successor Linux checkpoint

Immutable image
`sha256:949c43b4df7fa009c699e4ed025a26a5b102631a637ba1662675bbd0e7ddea3c`
passed both complete integration filters with a read-only root, capabilities
dropped, no-new-privileges, core dumps disabled, unlimited memlock and a
512 MiB noexec/nosuid temporary filesystem:

- Returned-root capture and subsequent complete rollover: **1 case**, both
  storage ciphers, **135.65 s**.
- Activated-successor complete second rollover regression: **1 case**, both
  storage ciphers, **203.73 s**.
- CLI unit harness: **5 cases**, **0.00 s**.

The image contains no library harness by explicit build configuration. These
results match the current source fingerprints in
`target/validation/returned-capture/retirement-source-sha384.json`; logs and build
output are retained beside them. The optimized native all-feature library invocation passed **377 cases**,
**0 failed**, in **749.06 s**, against its recorded snapshot,
`full-library-source-sha384.json`.
The earlier 376-pass/one-failure run and its focused correction do not substitute
for this run. Repeated abort/return, bounded-history recovery, rooted cluster
epoch integration and the remaining roadmap gates are still open.

The same checkpoint's Rust validation inputs are preserved locally as
`target/validation/returned-capture/frozen-source.tar.gz`, with matching native
service, control and receiver executables in `native-bin/`. SHA-384 values and
scope are recorded in `frozen-artifacts.json`. This is an ignored local QA
artifact, not a complete SDK export, committed build distribution or production
qualification. Preserve it before changing source or using valuable development
state with a different return format.

## Repeated-return retention groundwork: separate development source

The working tree now has format-3 abort evidence and return preparation. It tracks
immutable inputs consumed by successful admission verification and retains their
exact approved pins through abort inventory and local preparation. This is a
necessary substep, not repeated-return support. Shared proof filenames, current
operation selection, older archive custody, explicit history bounds and two-cycle
native/Linux acceptance remain unfinished.

The retained-input pin unit passed **1 case** in **0.00 s**, covering changed
bytes, identical-byte file replacement and undeclared reads without writes.
Strict all-target lint passed before a final placement adjustment of the nested
scope guard. An existing single-return/capture/forward-rollover regression is
running against its separately fingerprinted current source. Neither this unit
nor the prior format-2 377-case/image results qualify the complete new feature.
Evidence and actual running handles are in `target/validation/repeated-return/`.


## Decision-bound repeated-return implementation in progress

The retention-stage single-return/capture/forward regression passed both ciphers
(**1 case, 121.59 s**) before the subsequent proof-path changes. Decision-bound
proofs, current-operation selection, older archive custody and exact predecessor
history closure are now under validation. The expanded scenario has four paths:
original return/forward and two-returns/forward, each with both storage ciphers.
It adds stale-completion refusal after new quiescence and older archive/proof
substitution checks. The native scenario and strict lint are running. Their
actual handles and source snapshots are in `target/validation/repeated-return/`.
The first selection compile found an extra permit traversal, and the first lint
found two fixture borrows; both were corrected and retained as failed checks.
No complete repeated-return result or history-exhaustion recovery is claimed.
# Fixed-roster HA candidate pass

The current bounded release queue is in
[the HA completion checklist](ha-release-checklist.md). Local candidate inputs
are recorded in `target/validation/ha-candidate/source-sha384.json`; the native
harness digest and terminal results are alongside it. This pass does not reuse
the older full-library result to qualify current source.

Five selected optimized native regressions passed: ordinary quorum
replication/failover/minority refusal, rooted configuration restart,
snapshot catch-up and retired-key rejection, sealing-triggered leader handover,
and committed storage-key preparation/adoption with customer-key preservation
through failover. Rooted restart covers three/five voters and both ciphers;
the preparation/adoption case covers both ciphers. This is focused evidence,
not a new full-suite run or external gateway qualification.

The minimal Linux service and audit-receiver images built successfully with
non-root UID 65532. Their production binaries were extracted unchanged and
used in the hardened three-process live fixture, with no external network,
all capabilities dropped except IPC_LOCK and an unlimited memory-lock allowance.
The test harness itself supplies SDK tooling; it is not the production image.

Both six-SDK live runs passed: ChaCha storage in 546.35 seconds and AES storage
in 566.41 seconds. Each covers Python, TypeScript, Go, Rust, WASM and Java;
two leader losses/takeovers; returning-node recovery; rotation/rekey/old-share
rejection; workload credential replacement/revocation; sealed handling;
72 cross-language signature checks and 144 cross-language decryption checks.
Each inspected 330 customer requests without observed document plaintext
uploads. This observation is not a formal zero-knowledge claim.

Both runs drained replicated and live-node local audit delivery with retention.
Each recorded one sealing response without replicated completion audit and one
exact local lifecycle fallback. The fixture independently verified sealed state
and eventual local delivery; it does not treat a 503 response as proof of rollback.
Immutable image IDs, binary hashes, summaries and logs are preserved under
`target/validation/ha-candidate/`. Candidate source inputs remained unchanged.

This closes the bounded engineering pass, not target production qualification.
External gateway/TLS routing, actual persistent-volume/network deployment,
capacity expectations and QA approval remain deployment acceptance tasks.
The pass did not rerun a whole-tree suite or add extended VM-crash/partition
campaigns. A previously running advanced repeated-return test exited with a
failure; its disposition is recorded in `deferred-work.json`. That unsupported
workflow was neither retried nor claimed passing by this HA checkpoint.
# Member replica-read increment

The next source increment permits only the three explicit customer GET routes
on synchronized members. It does not enable customer mutation forwarding or
local cryptographic execution on followers. The private `read-ready` route
qualifies a read pool; existing `ready` remains leader-only. Public profile
discovery must no longer be used as a leader detector.

The real three-voter HTTP regression passed both storage ciphers on native
(16.81 seconds) and Linux (19.10 seconds). It covers member-local profile,
identity and public-key reads without manual post-write synchronization,
visibility of a leader-committed disabled flag, leader-only writes, the two
readiness meanings and sealed-node refusal. Linux used the immutable image
`sha256:8d07a9c4fce274f7d0323d125b1d5bca408b7b7e0b0103affb5d84f45da48135`,
with its configured non-root user and bounded hardened-container flags.

The existing standalone probe regression passed (0.65 seconds), as did the
quorum replication/failover/minority-write regression (16.65 seconds).
Strict all-target/all-feature lint, selected-source formatting and whitespace
checks passed. Local source hashes and logs are under
`target/validation/replica-reads/`. The non-root production service image built
as `keyloom-service:replica-reads`, with immutable ID
`sha256:14211211899360c28d83082cc052a9583ecae0d7a65160bbd3bfa5a9cde26c6a`.
No new full-suite or six-SDK run is claimed for this increment. Earlier frozen
image results above retain their own source boundary.
# Any-voter customer write forwarding

The next increment accepts customer writes and cryptographic requests through
eligible unsealed voters. Execution and shared writes remain on the leader;
followers transport the original request over pinned peer mTLS. Both accepting
node and leader enforce normal authentication and applicable input/key policy.
The accepting node checks input mode before buffering a body. One-hop dispatch,
bounded frames/concurrency and no automatic mutation replay preserve the normal
uncertain-outcome behavior. Operator APIs are excluded.

The current native three-voter forwarding regression passed both storage
ciphers in 56.70 seconds. It covers create/sign/verify/disable, caller/tenant
isolation, a forged caller header, the internal one-hop marker, refusal to read
a forbidden raw body for a digest-only key, readiness, ordinary leader loss and
sealed ingress. The same regression passed on non-root Linux in 44.01 seconds,
using image
`sha256:76d745ab3c79d4b34d3166b17a256f9a780f03f0a70f2a95a6ed18c1d2b1f67c`.
The replica-read regression passed both ciphers in 21.54 seconds and standalone
probes passed in 0.75 seconds. Strict all-target/all-feature lint passed on the
current Rust source; final formatting and whitespace checks are recorded with
the increment evidence. Build/queue time is separate from these test times.

The six-SDK live run passed in 815.39 seconds using the corrected production
service and receiver binaries, default ChaCha storage and ML-DSA-87 JWTs. The
fixture deliberately selected nonleaders as customer ingress, retained leader
operator routing, exercised two leader losses, rotation/rekey/old-share rejection,
returning-node catch-up, credential revocation/refresh, 72 cross-language
signature checks, 144 cross-language decryptions and sealed-state handling in
Python, TypeScript, Go, Rust, WASM and Java. It inspected 330 customer requests
without observed document plaintext uploads; this is not a formal privacy proof.
Replicated audit delivery reached its allocated sequence of 2112, and live-node
local queues drained. Source and receiver retention checks passed. Every live
member was sealed before the final sealed-state SDK phase.

The runtime service image is
`sha256:5fa2d27a76e84db5187cebd3dbca210f8da65c5e379a42637c0e3052554824d2`;
the receiver image is
`sha256:f3392ab15da894f623b2ef55ccf468f79bdaab2a76747264a4db8bda794ac22d`.
The SDK tool/fixture image is
`sha256:e180df3fd34f47b913c1acac48b5fc27605555bae97c96610cdb3668ba998c34`.
Its bundled older service was not executed; explicit environment overrides used
the extracted production binaries. The SDK fixture runs three processes in one
container; non-root library checks and production-image UID configuration are
separate evidence, not a complete target deployment qualification.

Two earlier live attempts stopped at fixture selection. One selected a follower
before unsealing standbys after deliberately unprepared key maintenance. The
other treated a single readiness 503 during election as terminal. The fixture
now performs the required standby unseal and waits up to 35 seconds for health
selection; it never retries customer mutations. Runtime source/binaries stayed
unchanged across these fixture corrections. Failed logs, fixture source changes,
immutable image IDs, source hashes and successful results are preserved under
`target/validation/customer-forward/`. Earlier builds cancelled after the
authorization-before-body fix are explicitly superseded, not qualifying results.

This pass did not rerun a whole-tree suite or the full six-SDK matrix with AES
storage. AES has the current native/Linux forwarding regression evidence above.
Rare VM crashes, exhaustive partitions and advanced membership/recovery remain
outside this increment. See [customer forwarding](customer-forwarding.md) for
the current readiness contract and [the deployment handoff](ha-deployment.md)
for the target-environment checks owned by QA/deployment operators.
