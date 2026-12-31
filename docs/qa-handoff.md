# Engineering validation and QA handoff

## Release-candidate scope

The immediate deliverable is fixed-roster Raft HA, with standalone operation
as the existing baseline. Use the [release plan](release-plan.md) for exact
acceptance gates: replication, election/failover, quorum safety, routing,
durable restart, cluster key lifecycle, deployment and all six SDK contracts.
Advanced online membership and recovery ceremonies are later-release scope.

Use the [HA completion checklist](ha-release-checklist.md) for this candidate's
current results and the [three-voter handoff](ha-deployment.md) for setup,
leader routing and ordinary operator procedures. Historical advanced-workflow
sections below are not additional blockers for this bounded candidate.

Freeze source and artifacts, resolve unexplained supported-path failures,
and record passing, failing and unrun checks separately. Historical evidence
below qualifies only its recorded source. Production approval additionally
requires QA and the deployment's recovery and operating requirements.

## Development checkpoint

### Target provisioning CLI checks

Follow [the target CLI procedure](learner-enrollment.md#target-cli) for setup,
storage paths, private source socket access and restart behavior. The four
private provisioning routes and signed request/reply structures are described
in [operator OpenAPI](operator-openapi.json). They require a human
`membership-admin`; workload credentials have no ceremony privileges.

Run the native checks from the repository root with Rust 1.93 or newer:

```sh
cargo test --locked --all-features --test learner_provision_cli -- --nocapture
cargo test --locked --all-features --lib operator::provisioning::tests::provisioning_response_budget_follows_retained_bytes_after_body_consumption -- --exact --nocapture
cargo test --locked --all-features --bin pqc-control learner::tests::provisioning_journal_requires_private_parent_and_exclusive_real_lock -- --exact --nocapture
cargo clippy --locked --all-features --test learner_provision_cli -- -D warnings
```

Require exactly one passing process test, one passing response-budget test and
one passing journal-custody test.
The process case exercises three actual source daemons, the actual target CLI,
both configured storage ciphers, saved pins, authorization revocation and
restart with another authorized identity. It checks that the target catches up
without customer/operator sockets. Native non-Linux runs explicitly bypass
Linux hardening; they cannot qualify the hardened deployment.

For Linux, run the same process executable as a non-root user with a read-only
root filesystem, no capabilities, no-new-privileges, core dumps disabled and an
unlimited memory-lock allowance. Set `KEYLOOM_REQUIRE_HARDENING=1` so neither
CLI nor source daemons receive the development bypass. The temporary filesystem
must be private and writable for test state. Disposable fixture files must be
readable by the test user; each node copies its private inputs into mode-0600
files. A fixture-read failure is not a service hardening result. Require the
test's assertions on the target's locked memory, no-new-privileges state and
additional execution filter rather than relying on container options alone.
Preserve the source digest, actual test counts, image identity, command and exit status with
the validation record. This scope does not qualify cross-host provisioning,
capacity, customer-service activation or membership promotion/removal.

### Enrolled-service receipt checks

Follow [the receipt procedure](enrolled-service-receipts.md) for independent plan
custody and exact-prefix recovery. Require two passing `service_activation_receipt_`
library cases, the existing snapshot-refresh recovery case and the actual
`learner_provision_cli` process case on the recorded source. Exercise both storage
ciphers and retain the original component-lock assertions. Source grant
verification is shared between live refresh and historical receipt checking;
historical verification must never satisfy the fresh-grant requirement.

The common daemon startup now lives in `src/service.rs`; the service executable
delegates to it. The real-process gate must exercise this entry point, including
non-root Linux hardening and the target's own execution filter. Do not infer
complete service activation from a successful receipt: listener publication,
service/audit/custody attachment and controlled release remain pending.

### Format and earlier checkpoint history

Current development state uses **cluster manifest 30, logical-head format 2,
and membership intent version 2**. Use fresh stores and preserve existing valuable
state; there is no migration. Versioned checkpoint sections below retain earlier
evidence. Start with [application-owner binding](#application-owner-binding)
for the current attachment policy; authorization generation remains mandatory.

The [learner enrollment contract](learner-enrollment.md) describes the new
manifest-25 export foundation. Reproduce its focused checks with the library
test filters `enrollment` (10 tests) and
`learner_admission_instance_is_required_unique_and_cannot_change_on_promotion`
(1 test). Require nonzero exact counts. These are authentication/export checks,
not a live learner-join qualification. Independently provision artifact digests;
never derive the expected digest from the bundle being checked.

The owned-export case also validates the authenticated application image for
both ciphers and three-/five-voter source rosters. It rejects wrong local
identities, cipher/profile mismatches, expiry, and correctly signed malformed
payloads (non-SQLite bytes, damaged schema, changed application boundary, missing
receipts and deleted profiles). Successful validation stays in query-only memory;
it creates no learner files, consensus owner or readiness permission.

The additional `learner_installation_owns` case (one test, included in the ten
enrollment tests) prepares quarantined roots for both ciphers and three-/five-voter
source rosters. It checks fresh target log identity, zero copied entries, snapshot
hard-state boundary, interrupted publication, private-parent policy, existing
destination refusal, independent receipt pins, tampering, hard links, permissions,
unexpected sidecars and refusal of live/standalone opening. The destination stays
quarantined. This does not qualify runtime activation or online join. Keep the
returned receipt pin separately; never use an inspected bundle as its own trust
source. Preserve files after uncertain preparation; complete-bundle reconciliation is
available through the reconciliation API described below.

The `learner_preparation_recovery` case (one of the ten enrollment tests) covers
complete hidden-stage recovery and a failed result after rename, for both ciphers
and source roster sizes. It checks independent enrollment pins, competing owners,
expired new publication versus idempotent existing-result inspection, physical
lock replacement, changed files after recovery, missing receipts, and locally
re-signed substitutions of snapshots, application bytes and log entries. Keep
the enrollment pin before preparation; recovery derives the local receipt pin
only after linking the bundle back to that independently authorized snapshot.
It preserves incomplete files and retains quarantine. This remains distinct
from current-membership authorization and live runtime activation.

The two `learner_activation` cases exercise receipt-bound fresh authorization.
The owned backend case covers both ciphers and three-/five-voter source rosters,
unpublished authority, wrong/noncanonical requests, mismatched challenges,
expiration, tampered grants, learner issuers and removal. It includes a real
leader/follower check refusing a foreign request and verifies normal majority
work continues afterward. The public transcript case covers a valid extending
joint chain, rollback/fork refusal and rejection of unknown/promoted or retired
issuers. It does not install SQLite or establish live commitment. Neither test
releases quarantine or proves a completed online join. Runtime admission and
catch-up remain open. Preserve valuable earlier stores; use fresh manifest-26
development stores for these checks.

The `learner_current_snapshot` case checks the fresh-authorization snapshot
handoff for both ciphers and both source roster sizes. It exercises a newly
introduced voter absent from the original trust, authenticated through the
current grant before SQLite parsing; stale, damaged, mismatched and authenticated
non-SQLite images are refused. The original prepared files and source state stay
unchanged, and the resulting current image remains subject to the grant deadline
and quarantine. The new-voter signature is a transcript over owned-export state,
not an export from a live newly joined server. This is not active-root publication
or a live join. It now also publishes and independently inspects a version-4
current-root candidate and checks that the fresh local log matches the newer
application boundary while the original prepared root remains unchanged.

The `current_root_publication` case checks recovery before and after rename,
independent original enrollment pins, competing owners, expiry versus idempotent
durability reconciliation, replaced lock files, changed data after recovery,
missing receipts, existing destination refusal and continued refusal of runtime
opening. Candidate receipt verification rechecks the full immutable certificate
and application; live owned authorization caches verified immutable proof state
while still checking deadlines and actual file ownership on each operation.

The `role_certificate_checks` case covers the version-4 certificate reader with
both ciphers. It validates actual mutable application data, a source-attested
minimum, equal-sequence fork and older-image refusal, schema damage, no-op progress,
wrong pin/identity/file, symlinks, protected promotion and removal. These are
source-model transitions and certificate observations, not live promotion/removal
or a runnable learner. Quarantine and ordinary startup refusal remain required.
Use fresh manifest-27 stores; preserve valuable older development data.

This is the entry point for reproducing engineering checks. It is not a final
release approval. The [capability specification](capability-roadmap.md) records
completed and remaining work; [validation evidence](validation.md) records runs.
Use disposable storage and generated test identities. Never use customer shares,
credentials or production data in these checks.

## Environment

Run repository commands from its root. Native tests require the Rust toolchain
declared in `Cargo.toml`, a C compiler and `protoc` for the Raft dependency. The
container test target supplies its own build tools. Some tests bind loopback
ports and create local Unix sockets. Four optional interoperability tests require
an independently installed compatible OpenSSL; an ignored test is not a pass.
WebAssembly tests execute in Node and do not qualify browser TLS or gateway CORS.

Launch engineering tests with a restrictive `umask 077`. Fixture producers and
operator tools must not inherit group-writable identity files from a permissive
shell. On Linux, set `KEYLOOM_REQUIRE_HARDENING=1` for the integration workflows
so operator subprocesses use normal memory protections. Provide an adequate
per-process locked-memory limit; do not turn off protection to make a check pass.
Cross-built binaries count as Linux execution evidence only when actually run
on Linux with their matching fixture tree. Emulated timings are functional
observations, not capacity measurements or hardened-container qualification.

Current development storage uses a version-7 hierarchy and protected record
format 2 with an authenticated key inventory and a required signed logical-state
head. Version 7 retains the complete-keyring commitment and adds immutable
maintenance intents, version-2 receipts and a new schema/cluster contract. Fresh
development state is required; older version-5/6 checkpoints do not qualify it. Every Store constructor requires explicit machine context including the public audit
recipient, pinned with its cipher in the signed database policy. Earlier development databases
are incompatible. Profile definitions now use a fingerprint-only table; the old
plaintext-definition schema is rejected. Provision a new disposable database; do not delete an existing
database containing keys as a troubleshooting step. Migration is not part of
this development-format update.

## Native and Linux regression checks

The fixed private health-metrics slice has a focused check:
`cargo test --locked --offline --all-features --lib operator::health::tests -- --test-threads=2`.
It verifies sealed-state observation without audit mutation, private/customer
route separation, bounded fixed fields, occupied probe and worker capacity,
recovered readiness and counter saturation. It does not qualify real-voter
failure behavior, collector integration, physical storage failures or load
capacity. See [metric semantics](monitoring.md#fixed-health-metrics-for-automated-collectors).

```sh
cargo fmt --check
cargo test --locked --all-features -- --test-threads=1
cargo clippy --locked --all-targets --all-features -- -D warnings
docker build --target test -t keyloom-engineering-tests .
```

Serial execution matches the repository service CI commands and Docker test
target. The latest Docker test-target edit has not been rebuilt in this
checkpoint. Tests
that exercise concurrency or overload still create their own concurrent work;
this setting limits overlap between unrelated cases, not their assertions.
Separate capacity testing remains necessary before throughput claims.

Expected: each command exits successfully; review ignored tests separately.
The Linux target includes real loopback Raft transport, process lifecycle and
execution-confinement checks. Failure artifacts remain in the invoking terminal
or redirected log. Check which source revision was built before reusing a prior
image or claiming a result applies to changed code.

## Internal standby preparation checkpoint

Run `cargo test --locked --offline --lib key_preparation -- --test-threads=2`
for the complete internal preparation module. It covers authenticated staging,
quorum-gated source distribution, exact required targets, committed adoption,
customer-key preservation, failover, bounded replay/expiry and lifecycle wiping.
The control cases cover exact-intent retirement, late challenge/decode races,
historical commitment after leader change, minority refusal and the local
application fence. The fence must exclude target application while the remaining
voters can still advance a majority. Also run
`dropping_final_node_handle_drains_worker_and_releases_voting_ownership` to verify
that retained observation handles do not retain voting files.
Run `resident_ownership_tests`, `hierarchy::tests` and the complete library suite
for related regressions. Repeat the affected filters on actual Linux using the
same source snapshot and fixtures as the executable; record its source hashes.

Public start supports manual-only (default), availability with exact recipients,
and compromise-recovery with no recipients for storage rotation. Public workflow
checks are tracked separately from earlier internal native/Linux evidence.
Deployment qualification and removed-node behavior remain open. A prepared acknowledgement does not prove that a target adopted or will
remain available; a restart loses its candidate and starts sealed. See
[the protocol boundary](peer-key-preparation.md) and
[the remaining control gate](standby-key-distribution-design.md#cancellation-and-outcome-reconciliation-gate).

## Exact maintenance outcomes

That checkpoint used manifest 16; use the current manifest for new development stores. The format-1 authenticated
history retains the latest 32 committed maintenance generations;
hierarchy/keyring/receipt formats remain 7/2/2. The outcome endpoint has an 8-KiB body limit and requires a
human status role. Other ordinary operator bodies keep their smaller limits.

Run the all-features library filters `maintenance_receipt_history`,
`maintenance_outcome`, `key_preparation`, `state::tests` and
`cancellation_audit_targets`. Run the integration filter
`cargo test --locked --offline --all-features --test identity maintenance_outcome_accepts -- --test-threads=2`
and the real CLI filter
`cargo test --locked --offline --all-features --test manual_share_cli real_operator_cli -- --test-threads=2`.
Require history after later operations, sealing/restart, exact 32-generation
retention, signed-state tampering rejection and failed completion-audit rollback.
Require status-only human access, workload rejection, bounded request sizes,
retained target entries on failed contact and superseded historical outcomes.
A valid query/CLI exit is not a commitment assertion: inspect the outcome field.
See [the runbook](key-maintenance-outcomes.md).

## Admission-guard qualification

Startup/shutdown changes have focused library-test filters:
`cluster::startup::tests`,
`guarded_raft_startup_refuses_before_transport_binding_or_log_changes`,
`quorum_replication_preunsealed_failover_and_no_minority_writes`, and
`dropping_final_node_handle_drains_worker_and_releases_voting_ownership`.
Run them with the same locked/offline, all-features and two-thread settings as
the other library checks. The last case verifies actual voting-lock release
after the final node handle is dropped. These checks complement the real-voter
cutover gate; they do not replace its cold-restart, delayed-node and snapshot
cases. Preserve timeout diagnostics and confirm old ownership has drained before
retrying; never clear voting files to make startup succeed.

For resident key custody, run `resident_ownership_tests` and
`dropping_key_owner_clears_readiness_signal_on_retained_voter`. Require key
removal even with retained shared state or a poisoned key lock, and verify that
an open voter advertises no usable keys after its store owner closes. Reopening
the same database must produce a different custody observation even when its
local epoch counter resets. Run `operator::health::tests` for the bounded private
probe behavior. These checks do not establish standby preparation or adoption;
those routes remain unimplemented. Preserve native and actual Linux evidence
separately from daemon hardening, container and SDK matrices.

For immutable maintenance, run `store::maintenance::tests`,
`operator::maintenance::tests`, the `sealing`, `identity`, `manual_share_cli`
and `storage_hierarchy` integration targets, plus `state::tests` and
`hierarchy::tests`. In particular, require the original proposed complete
keyring commitment in the final receipt, preservation of records created after
preparation, wrong/missing intent-digest rejection without losing an approved
quorum, late-authorization rollback with conservative usage accounting, and
rejection after expiry, seal/reopen or cross-database substitution. Retain an
operator after closing its application and require bounded cleanup of its
collected shares and proposal. Test three-voter snapshot catch-up and key
retirement separately. Version-2 receipts are historical after completion;
expired live requests cannot commit. No test in this list establishes automatic
standby distribution or adoption.

Abort planning has a separate, bounded check. Follow
[the abort planning commands and limits](source-abort-design.md). Reproduce the
standalone both-cipher CLI scenario with:

```sh
cargo test --locked --offline --all-features --test installation_inventory quiescence_partial_source_advance_refuses_without_overwriting_newer_state -- --test-threads=2
cargo test --locked --offline --all-features --test installation_inventory abort_readiness_blocks_stale_quiescence_without_any_payload_change -- --test-threads=2
cargo test --locked --offline --all-features --test installation_inventory abort_renewal_preserves_two_interrupted_preparations_and_newer_signed_state -- --test-threads=2
cargo test --locked --offline --all-features --lib abort_original_epoch_inventory_accepts_real_old_majority_advancement -- --test-threads=2
```

The second check runs real three-voter cases with and without snapshots. It must
accept valid original-epoch advancement after partial quiescence, preserve every
inspected source file, and reject an incomplete approval roster. A successful
abort check must still report that admission is **not** restored and the
successor is **not** activated. The extended scenario also checks startup-intent,
abort-intent and ready-receipt interruptions; identical retries; missing blockers;
altered receipts; rejection of partial commit sets; and conflict-preserving commit
publication. Both new commit commands and prepare/status commands are exercised.
All-source readiness and commit must still leave sources blocked and every
preexisting payload unchanged. This is preparation/decision evidence, not
completed recovery evidence. The renewal scenario uses three separate attempts,
two partial preparations and newer signed writes between them; stale approvals,
unknown phase files, missing predecessor evidence and rollback below an earlier
approval must refuse. The three-voter case also advances its original majority
after abort preparation. Local finalization and runtime restoration are not
available yet; attempt-bound exhaustion also has no supported recovery yet.

For public-only decisions, also run:

```sh
cargo test --locked --offline --all-features --lib historical_witness_proofs_do_not_renew_fresh_inspection_authority -- --test-threads=2
```

The renewal integration scenario additionally checks public verification against
independent local trust/recipient pins, missing current and historical approvals,
cross-domain proof substitution, and API/CLI operation while every original source,
capture, output and configuration path is unavailable. Successful public
verification must report no state inspection, root custody, source restoration
or successor activation. Expired witnesses may verify as historical signatures;
the same proofs must still refuse as fresh inspection authority.

The extended renewal case also exercises local return preparation for service,
local-audit and receiver artifacts under both ciphers. It must preserve every
preexisting byte, leave the live guard and primary blocker unchanged, refuse
renewal of a fully ready predecessor, and return identical published preparations.
Interruption before and after atomic publication, malformed published records,
wrong owner/fingerprint and service preparation with an unavailable receiver root
are covered. The three-voter case additionally prepares one node with its other
voter directories unavailable. These checks do not exercise active-guard
publication, intent archival or runtime return, which are unfinished.

Use fresh, disposable guarded state. See [the format and startup rules](component-admission.md)
before interpreting a refusal. Existing unguarded databases require an explicit
new development root; never delete a database or its guard to make startup pass.

Run these focused checks before the full regression suite:

```sh
cargo test --locked --offline --all-features --lib admission::tests -- --test-threads=2
cargo test --locked --offline --all-features --test admission -- --test-threads=2
cargo test --locked --offline --all-features --lib guarded_raft_startup -- --test-threads=2
cargo test --locked --offline --all-features --test installation_inventory authorized_local_transformation -- --test-threads=2
cargo test --locked --offline --all-features --lib configured_inventory_derives_real_cluster_manifests -- --test-threads=2
```

The standalone transformation test runs four cases: both storage ciphers with
receiver retention enabled and disabled. The cluster test covers a real
three-voter graph with and without an existing snapshot. They can take several
minutes; the test runner's “running for over 60 seconds” message is not a failure.
Collect the final process exit and `test result` before recording a pass.

Expected results:

- A fresh active genesis can open; a missing, invalid, non-active or pending guard
  refuses before mutable customer state is opened. Abandoned initialization is
  preserved and cannot silently become a new genesis.
- Raft refuses invalid admission before binding its peer listener or changing its
  log, and checks the guard again after acquiring node ownership.
- Transformed service, local-audit and receiver outputs have distinct staged
  instances. In disposable test fixtures only, removing the quarantine marker
  still leaves those outputs unable to open.
- Preparation verifies all component receipts and the exact approval rosters.
  It reports no source fencing, runtime configuration generation or activation.

Repeat the standalone pipeline on Linux with `KEYLOOM_REQUIRE_HARDENING=1`,
`IPC_LOCK`, unlimited memlock and no-new-privileges. Keep the capability and
memory settings from the qualified test environment; a development memory
bypass is not equivalent evidence. These guard-foundation checks do not by
themselves qualify a complete lifecycle ceremony. The separate
[source-quiescence checks](source-quiescence.md) use the commands below;
successor readiness and activation remain unimplemented; separately approved
retirement is implemented with focused validation running. Local abort return
finalization is now implemented but under expanded integration validation. Abort
inventory and approval alone do not change admission.

```sh
cargo test --locked --offline --all-features --lib quiescence::tests -- --test-threads=2
cargo test --locked --offline --all-features --test installation_inventory quiescence -- --test-threads=2
cargo test --locked --offline --all-features --lib configured_inventory_derives_real_cluster_manifests -- --test-threads=2
```

The quiescence integration checks run all seven CLI commands, both storage
ciphers, interruption/resume at four durable publication boundaries, exact-roster
and signer refusals, busy source/output locks, conflicting intent preservation,
non-guard inode replacement and a valid signed source advance after partial
quiescence. The three-voter case also checks exact Raft file preservation with
and without an existing snapshot. Final outcomes and any source differences
belong in `validation.md`; added assertions are not evidence until executed.

Record source fingerprints, toolchain/image identity, exact command, exit code,
ignored checks and log location for each run. If source changes during a run,
record which affected checks were repeated against the final bytes; do not label
an earlier full suite as a full-suite pass for later sources.

## Focused checks

```sh
cargo test --locked --test storage_hierarchy
cargo test --locked --test sealing
cargo test --locked --lib cluster::tests
cargo test --locked --test identity
cargo test --locked --all-features --test identity captured_identity_validation
cargo test --locked --all-features --test installation_inventory
cargo test --locked --all-features --test installation_inventory authorized_local_transformation
cargo test --locked --all-features --lib exhausted_counter_refuses
cargo test --locked --all-features --lib configured_inventory
cargo test --locked --all-features --lib public_capture
cargo test --locked --all-features --lib common_checkpoint
cargo test --locked --all-features --lib witness_intent
cargo test --locked --all-features --lib signing_callback
cargo test --locked --all-features --lib publication_never_replaces
cargo test --locked --all-features --lib quarantine_covers
cargo test --locked --all-features --lib captured_sources_
cargo test --locked --all-features --lib stale_signed_state_transitions
cargo test --locked --all-features --lib stopped_cluster_rollover_inspection
cargo test --locked --all-features --lib startup_policy_framing
cargo test --locked --test privacy
cargo test --locked --test audit_runtime
cargo test --locked --lib audit_receiver::tests
cargo test --locked --lib audit_delivery::tests
cargo test --locked --lib audit_cursor
cargo test --locked --all-features --test audit_publisher_runtime
cargo test --locked --lib automatic_audit_publisher
cargo test --locked --all-features --test audit_outbox
cargo test --locked --test audit_outbox_api
```

The captured identity check validates supplied public bytes without opening the
referenced paths. It must reject private JWK fields, malformed or oversized
keys, relative paths, missing workload bindings and invalid custodian mappings.
The stopped-cluster inspection check must reject both a wrong startup manifest
and a wrong committed JWT policy independently. These checks do not establish
complete deployment inventory or runtime rollover readiness. For stopped
cluster checks, see [checkpoint procedures](stopped-cluster-checkpoint.md).
[Inspection-witness procedures](inspection-witnesses.md) cover intent expiry,
exact machine rosters and the explicit inspected/not-fenced boundary. The
[Quarantined-copy procedures](quarantined-staging.md) cover approved output paths,
exclusive publication, outcome reconciliation and the non-runnable capture
boundary. The installation-inventory integration suite checks both storage ciphers, missing or
duplicate roles, changed inputs, cross-intent reuse, signature-domain separation
and non-overwriting CLI publication. The configured-inventory regression also
collects all six old/new witnesses for a real three-voter cohort.
The configured-inventory regression exercises snapshot and bootstrap bases,
later JWT reloads, unapplied barriers, a counter moved before an accepted
mutation, an authenticated uncommitted suffix and an invalid vote. The conflict
regression also inspects committed stale proposals as no-ops without SQL replay.

### Quarantined-copy review checklist

Use disposable stopped installations and a new private output parent for each
case. Preserve the permit fingerprint independently of the output directory.
Run every case with both configured storage ciphers. These are capture checks;
they do not authorize running copied state.

| Case | Required result and evidence |
| --- | --- |
| Complete fresh ceremony | Exact current/successor approvals produce one private capture; compare every approved payload hash with its source. Status remains `quarantined-copy-not-transformed`, with activation and source fencing false. |
| Incomplete or substituted approvals | Missing roles, duplicate approvals, an inspection-witness signature or an altered destination must fail without publishing the requested root. |
| Source or parent changes | Modify a source after approval, replace the approved parent, or select a source component directory. Copy must refuse; original files remain unchanged. |
| Occupied destination | Create an empty directory at the approved output root. Publication must refuse and preserve that directory. Never remove it automatically to retry. |
| Capture integrity | On separate disposable captures, alter a payload, add an entry, introduce a hard link or change private permissions. Historical checking must refuse each case. |
| Runtime exclusion | Attempt to open service, receiver, local-audit and Raft storage beneath the quarantine marker, including through a directory alias. Each must refuse before creating live state. |
| Offline historical check | Temporarily move originals, then check the capture against the independently recorded permit hash. Success must report source freshness false. Restore originals afterward. |
| Typed captured inventory | With original node directories unavailable, run `machine-rollover-stage-inventory` using the exact witnessed installation declaration. The derived graph, retained signatures and common checkpoint must verify. The outer result must keep freshness, fencing and activation false. Wrong declarations and wrong permit hashes must leave the new report absent; an existing report must not be overwritten. |
| Local component transformation | Follow [local transformation](local-audit-transformation.md) with both storage ciphers and rotations in both machine scopes. Keep an acknowledged event, a queued event and a pending batch. Only approved authority fingerprints, the revision and new proof may change. Check refusal for omitted/duplicate approvals, copied signatures, changed sources/parents and existing roots. Even a modified count with valid successor signatures must fail preservation checking. Verify read-only checking without originals and runtime rejection of the new quarantined component. The local command does not transform the receiver; service/Raft transformation and activation remain separate. |
| Receiver transformation | Follow [receiver transformation](receiver-archive-transformation.md) under version-4 authorization. Run both ciphers with retention enabled and disabled. Retry a lost reply so the head counter exceeds allocation, retain multiple streams and a real pruning cut, then compare every event and first-request string. Only approved trust pointers, one head counter advance and a new proof may change. Valid successor signatures over an extra counter advance or changed prune history must still fail checking. An exhausted input counter must refuse without changing inputs. Check historical verification without originals and runtime quarantine refusal. Service/Raft transformation and activation remain separate. |
| Service/Raft transformation | Follow [service transformation](service-state-transformation.md) with initialized customer storage and a disabled key. Compare ciphertext, hierarchy wrappers, inventory, usage counters, profiles, denials, audit queues and acknowledgement bytes exactly. Only the approved cursor trust pointer and head proof may change; sequence and previous digest must remain fixed. A valid successor signature over a moved checkpoint must fail. Run a real three-voter cohort with and without an existing snapshot; preserve term/vote/commit and every retained entry byte, and verify output without originals. Reject subtype/payload mismatches, wrong signers and incomplete checkpoints. Outputs remain quarantined; activation is not part of this test. |
| Mandatory admission guards | Follow [guarded state](component-admission.md) with both storage ciphers. Missing, malformed, substituted, hard-linked, public-permission, staged and signed non-active guards must refuse without resetting or modifying existing data. An intent file must refuse. Test interrupted initialization and legacy anchors. Raft must fail before transport binding or log mutation. Removing output quarantine markers must still leave service, local and receiver components blocked by staged guards. |
| Complete artifact preparation | Follow [graph preparation](artifact-graph-preparation.md) with all component kinds and both storage ciphers/retention settings. Missing output or busy marker must refuse without reducing the roster. Check complete and partial current/successor approvals, duplicate approvals, altered draft, wrong recorded hash, changed directory/contents and preservation of conflicting/partial record files. A repeated completed finish must return the same fingerprint with freshness false, including when originals are unavailable. Three-voter graphs must agree on one successor checkpoint with and without prior snapshots. No prepared result may imply retirement, runtime configuration generation or activation. |
| Successor public configuration | Follow [successor configuration](source-successor-configuration.md). Check API and CLI on both ciphers without private credentials. Relocated unchanged identity bytes must pass; changed identity bytes, changed external JWKS bytes, logical client policy changes, incomplete rosters and redirected roots must fail. Reject data paths before opening unapproved anchors or locks. Verify all source hashes remain unchanged, ordinary inspection and runtime startup still reject staged guards, and success keeps private-credential verification, readiness and activation false. Extend to actual three-voter checkpoints with and without retained snapshots, missing voters, altered topology and unavailable original node roots. |
| Successor settings generation | Use the complete captured/prepared graph and explicit references for every service/receiver. Provide invalid disposable private canaries to prove that generation and subsequent public inspection do not require private credential loading. Verify public output permissions, exact raw identity bytes, original logical JWKS paths and copied content, unchanged profiles/cipher/transport, stable completed retries, and unchanged source hashes. Reject missing/duplicate/foreign credential entries, inline private-material fields, private/socket paths inside lifecycle/public roots including aliases to future directories, extra output files and incomplete retained directories. Preserve refused evidence; never reset component storage to repair a settings output. |
| Successor configuration authorization | Use the exact complete retirement certificate and recorded fingerprints. Require every active successor machine identity once, counting scope and node rather than people. Reject former signers, expired/newly modified proposals, missing/duplicate/cross-proposal approvals, wrong independent pins/recipients/components, and tampering even when the altered artifact's own hash is supplied. Verify canonical approval-set ordering and private non-overwriting artifacts outside lifecycle/configuration inputs. Public checking must succeed without any original/capture/output/configuration paths and must not imply custody, private credential possession, readiness or activation. Record later artifact-location/pin refinements separately from initial workflow passes. |
| Local credential preflight | Check service, local-audit and receiver assignments independently. Reject missing/wrong signing keys, weak private permissions, mismatched TLS pairs, changed public bytes and unassigned configurations. Temporarily make every prepared/capture root unavailable; credential-only checks must still work. Verify all pre-existing file hashes remain unchanged. Public observation checking must refuse stale/tampered/wrong-nonce proofs and work with the entire original fixture tree unavailable. Successful local checking reports private credentials checked but data custody, network connectivity, readiness and activation false. Exercise Raft TLS separately on a real-voter fixture before closing that branch's gate. |
| Local successor readiness | Check each component with capture and all other prepared roots unavailable. Reject held runtime locks, changed directory identity, altered immutable payloads, unknown files and wrong independent pins before selection writes. Interrupt intent, guard temporary, guard publication, pin and receipt boundaries; exact retries must retain the same fingerprint. Verify read-only status and public API/CLI checking, including all embedded paths unavailable. Refuse staged-guard replay with completed pin/receipt, conflicting sidecars and partial evidence without deleting them. Ready guards must still refuse runtime startup. Current integration coverage is tracked separately from activation, real-voter lifecycle and physical power-loss gates. |
| Complete successor activation authorization | Collect exactly one completed readiness receipt per component. Reject wrong input fingerprints, incomplete/duplicate rosters, mismatched service/local-audit configuration choices and unused main configurations. Require fresh full-successor-roster approvals on the exact draft; refuse old authority, duplicate signers, cross-proposal and readiness-domain signatures. Interrupt file/directory publication, reconcile the exact retained decision and preserve conflicts. Verify all original/capture/output/configuration paths can be unavailable during public checking. Success authorizes later delivery only: customer keys remain sealed and no local admission is installed. Current standalone API/CLI evidence, actual Linux and real-voter gates are recorded separately. |
| Local handoff preparation | Verify exact global decision, selected configuration and local ready receipt. Keep capture/other component roots unavailable. Reject held runtime locks, unknown files, wrong pins and substituted retained proposals without writes. Interrupt file/directory synchronization; exact retry must retain the same preparation/candidate hashes. Check existing guard, quarantine and all original file hashes are unchanged. Public candidate checking must work without embedded paths and report no current custody, private-file opening, startup permission or activation. Actual active cutover and runtime admission remain separate gates. |
| Uncertain publication | Preserve any root and private build directory after an interrupted copy. Reconcile with `stage-check`; an existing root must never be adopted or overwritten by `stage-copy`. An invalid result remains quarantined. |

Record command exits, returned phase fields, before/after source hashes and
artifact permissions. Never remove the quarantine marker, rewrite captured
configuration or copy captured bytes into a live deployment as a workaround.
Crash/power-loss durability and complete successor activation remain separate
acceptance gates; ordinary success and refusal cases do not establish them.

The focused component-transformation test uses disposable credentials and the
explicit development memory option by default for portability. In the qualified
Linux test container, set `KEYLOOM_REQUIRE_HARDENING=1` to exercise default CLI
memory protection instead. Supply the existing `IPC_LOCK` capability, unlimited
memlock and no-new-privileges settings described in the validation procedures;
do not disable hardening in a real ceremony to make a failed check pass.

Expected behavior includes:

- Both storage ciphers reject changed database/record context and malformed
  encrypted state. Metadata and private-material markers are absent from current
  key-record persistence. Profiles, audit and identity state still have separate
  protection gaps; do not generalize this check to every database field.
- Runtime audit events can be encrypted while customer keys are sealed. The
  configured public recipient and cipher must match the signed bootstrap policy
  on restart and subsequent protected access. Privacy checks decrypt events with
  test-only recipient keys and verify redaction; ciphertext-only checks are not
  sufficient. No service loads the test recipient private key. Configured delivery
  checks separately exercise receiver outages, source commits, restart and
  shutdown. Queue checks cover count/byte exhaustion, mutation rollback, atomic
  receipt/pruning failure, sequence continuity across an empty pruned table and
  restart, immutable limits, private authenticated metrics and conservative
  readiness under a full queue. Bounded local-denial handling remains a gap.
  Key mutation fault checks must target
  the successful completion event, not only request admission; no record change
  or successful completion may remain after a rejected append. Reserved
  encryption uses remain consumed. Successful retries produce one completion,
  including the new key ID and predecessor for rotation.
- Direct disabled-state changes and row omission fail authentication. Subsequent
  writes cannot legitimize a mismatched inventory. Injected inventory-commit
  failure leaves record state unchanged while retaining reserved encryption use.
- Manual quorum unseal, verified rekey and storage rotation preserve customer
  keys. Old shares cannot unlock the current active hierarchy after rekey.
- The private liveness probe remains successful when sealed, while readiness
  fails. Shutdown fails both. Customer routes do not expose operator probes.
  Probe traffic does not consume the ceremony request budget.
- Followers and an isolated former leader cannot pass customer readiness. A
  current key-ready leader must confirm a fresh majority operation. Restart and
  snapshot catch-up preserve the authenticated key inventory.
- Workload credentials do not grant human ceremony permissions; identity expiry
  does not automatically seal a running service. Denial and policy-reload tests
  exercise their current trusted-state boundary.

## Six-SDK live matrix

Set `KEYLOOM_RAFT_ANY_POD=1` with `KEYLOOM_RAFT=1` to qualify customer
forwarding. The fixture deliberately chooses a ready nonleader for customer
ingress while keeping operator ceremonies directed at the leader. It waits
for readiness after election, unseals standbys after deliberately unprepared
key maintenance, and seals every live member before checking the sealed state.
Health selection is retried; customer mutations are never automatically replayed.
See [customer forwarding](customer-forwarding.md) for the supported contract.

Build the SDK test image with `sdk/tests/Dockerfile`, then run the disposable
live runner. This image contains development tools and is separate from the
minimal service image.

```sh
docker build -f sdk/tests/Dockerfile -t keyloom-sdk-tests .
docker run --rm --network none \
  -e KEYLOOM_RAFT=1 -e KEYLOOM_JWT_ALGORITHM=ML-DSA-87 -e KEYLOOM_AUDIT_DELIVERY=1 \
  keyloom-sdk-tests
docker run --rm --network none \
  -e KEYLOOM_RAFT=1 -e KEYLOOM_JWT_ALGORITHM=ML-DSA-87 -e KEYLOOM_AUDIT_DELIVERY=1 \
  -e KEYLOOM_STORAGE_CIPHER=aes-256-gcm \
  keyloom-sdk-tests
```

The runner uses three actual service processes, generated identities and public
fixtures, exercises production/verification phases for Python, TypeScript, Go,
Rust, Java and WebAssembly, and checks key-maintenance and failover boundaries.
Read its summary for actual counts and skipped cases. Network isolation still
allows loopback communication within the container. The fixture's development
mode does not qualify host memory protections; hardened-container checks are
separate. See [SDK validation](../sdk/validation.md).

The fixture starts an independent local TLS audit receiver by default in both
standalone and Raft modes. The matrix keeps normal source pending/retention
bounds and requires the observed workload backlog to drain before a passed
summary. Final drain can take up to 15 minutes; it logs progress every 30 seconds
and fails after a minute without receipt progress. This is a functional deadline,
not a capacity objective. Disabling `KEYLOOM_AUDIT_DELIVERY` is reserved for
deliberate exhaustion checks; a full default queue correctly rejects operations.

## Authorization lockout and recovery drill

The [recovery runbook](authorization-recovery.md) describes the operator-facing
ceremony. Its disposable three-process drill disables every original operator,
approves a replacement policy with current shares, verifies that denials and
customer keys persist, and checks completed receipts versus incomplete grants
across process loss and a same-process leadership round trip. It also exercises
local cancellation/expiry during majority loss and subsequent quorum recovery.

The SDK image now builds the test issuer example as well as service/CLI binaries.
After building it as described above, run the drill for both storage ciphers:

```sh
docker run --rm --network none \
  -e KEYLOOM_JWT_ALGORITHM=ML-DSA-87 \
  --entrypoint /venv/bin/python keyloom-sdk-tests sdk/tests/recovery_fixture.py
docker run --rm --network none \
  -e KEYLOOM_JWT_ALGORITHM=ML-DSA-87 \
  -e KEYLOOM_STORAGE_CIPHER=aes-256-gcm \
  --entrypoint /venv/bin/python keyloom-sdk-tests sdk/tests/recovery_fixture.py
```

For Linux service-process memory and execution confinement, add these Docker
options and require hardening in the fixture:

```sh
docker run --rm --network none --cap-drop ALL --cap-add IPC_LOCK \
  --security-opt no-new-privileges --ulimit memlock=-1 \
  -e KEYLOOM_REQUIRE_HARDENING=1 -e KEYLOOM_JWT_ALGORITHM=ML-DSA-87 \
  --entrypoint /venv/bin/python keyloom-sdk-tests sdk/tests/recovery_fixture.py
```

Repeat with `KEYLOOM_STORAGE_CIPHER=aes-256-gcm` for the other cipher. The SDK
runner contains development tools; this test qualifies the fixture's service
process hardening, not a minimal production image or hardware integration.
The drill uses generated credentials and public test TLS material, scans process
logs for test credentials/shares/grants, and removes disposable storage afterward.
Its pass summary is printed only after those checks.

Leader selection polls the private majority-confirmed readiness probe. Normal
authenticated status/ceremony requests retain their 60/minute limit. Standby
unseal retries inspect accepted progress after an uncertain response rather than
blindly submitting the same share again. Tests must not disable the production
limits merely to make rapid polling pass.

## Manual operational checks

Follow the [operator guide](operations.md) and [monitoring guide](monitoring.md)
using a disposable standalone deployment, then a disposable three-node cluster.
Record configured cipher, topology, tool versions, expected/observed outcomes,
logs and unresolved issues. Perform sealed startup, unseal, workload access,
credential expiry/revocation, reseal, graceful restart, forced restart, rotation
and rekey. Inspect receipts after uncertain mutation responses before retrying.
Repeat partition and leader-loss scenarios without modifying surviving voting
state. Current storage rotation requires manual standby unsealing; online
membership replacement is still planned, not a supported repair procedure.

Independent review, capacity/soak measurements, external audit delivery, broader
logical-state protection and final release approval remain separate work. QA
should report each milestone independently and retain failures as open items.

## Machine identity and replicated artifact checks

New Raft deployments require separately provisioned machine credentials; follow
[the Raft provisioning guide](raft.md#explicit-machine-signing-credentials).
The live fixture provisions disposable identities automatically. Keep the
machine private files separate from manual-unseal shares. Do not copy credentials
between node IDs or trust public keys supplied by a database.

Focused reproducible checks:

```sh
cargo test --locked --features operator-cli --test machine_identity_cli
cargo test --locked --lib integrity::tests
cargo test --locked --lib cluster::tests
cargo test --locked --lib cluster::storage::artifact_tests
```

Expected: provisioning refuses existing output and incompatible deployment
scopes, private files have restricted permissions, and stdout contains no private
key. Altered commands, command identifiers, persisted log bytes, snapshot bytes
and snapshot metadata must fail authentication before SQLite content is staged.
Correctly signed images with an unrecognized schema must fail before replacing
durable log or application state; their temporary staging file must be removed.
Retired public keys may
verify only bounded historical artifacts; they cannot authorize new proposals.

These focused artifact checks cover replication origin/integrity. The signed
live-state checks below separately cover producer inventory verification; neither
set establishes complete confidentiality or valid-rollback detection. Fresh development Raft state is required;
unsigned historical artifacts are intentionally incompatible.

## Recognized schema and test failure points

The application recognizes an exact, code-defined set of SQLite tables, indexes
and constraints. Additional views, triggers, indexes or changed definitions are
rejected. A missing table in an existing database is corruption; startup does
not silently recreate it. Do not add operational indexes or run schema-changing
SQL against the store. Preserve the file and use the supported operator workflow
when diagnosis is required. An empty new file may receive its initial schema.
This schema check is structural; the signed-inventory checks below authenticate
the live logical rows separately.

```sh
cargo test --locked --test schema_protection
cargo test --locked --lib schema::tests
cargo test --locked --all-features
```

The `test-faults` Cargo feature exposes explicit in-process test harness hooks for
rejected audit, hierarchy and inventory writes. Faults abort their containing
transactions; they do not install database triggers or weaken schema validation.
There is no remote API or configuration switch for these hooks. Omit this feature
from shipped service builds; use `--all-features` only for engineering tests and
lint checks. Ordinary service builds and the SDK fixture build omit it. Tests
that need injected failures are gated by this feature; run the full all-feature
suite as part of QA.

## Signed live-state checks

```sh
cargo test --locked --lib state::tests
cargo test --locked --lib integrity::tests
cargo test --locked --test live_state
cargo test --locked --lib stale_signed_state_transitions
cargo test --locked --features operator-cli --test manual_share_cli
```

The serving path now uses signed manifests with explicit machine context. Test
fixtures provision deliberate disposable credentials; there is no embedded or
database-discovered signing key. Fresh development data is required. Keep the
scope-bound store anchor; do not delete it to bypass missing/truncated state.

Expected: altered/omitted logical rows block writes, offline recovery and sealed
restart without producing a new signature. A missing head is not regenerated.
Unchanged sealed restart preserves the exact head. Stale signed proposals must
conflict without stopping healthy consensus. Public-only offline recovery must
work after the disposable machine private-key file is removed. Normal readiness
must recover after a held external SQLite lock is released.

The focused engine tests also cover typed/order framing, receipt ordering,
counters and sequence allocators, wrong scopes/keys/purposes, predecessor/result
matching, rollback, bounded content and substituted head views. Full native,
Linux, both-cipher SDK and hardened recovery checks remain the integration gate;
consult `validation.md` for which runs actually completed. Broader confidentiality,
encrypted external audit, rollback checkpoints, capacity qualification and the
remaining roadmap items are not established by these checks.

When mounting a newer checkout into an existing SDK test image, use its prepared
`/venv/bin/python` interpreter and set `PYTHONPATH=/work/sdk/python` for the mounted
source. System Python may lack the SDK, and an older installed copy can enforce
obsolete token limits. Check the revision of the compiled service and each
language artifact separately; mounting new sources does not rebuild binaries.
Do not rebuild or replace the service executable during a live SDK/recovery run.

The debug live matrix reached the proxy's 10-second upstream deadline with about
6 MiB of encrypted audit events. That run is a failure, not a matrix pass. The
optimized production-build matrix is being checked separately with the same
requests, checks and deadlines; do not suppress integrity checks or increase
request deadlines to relabel a failed run. Record build profile and archive size
with timing evidence. Full-inventory capacity qualification remains pending.
Long-running fixtures obtain fresh human MFA tokens only at ceremony boundaries
and refresh workload credential files between verification/sealed phases. Token
lifetimes and revocation checks are unchanged; the shared revoked producer
credential remains invalid for every SDK.


## Production-build SDK comparison

Use the SDK test image from `sdk/tests/Dockerfile`. Build the service and operator
CLI with `cargo build --locked --release --features operator-cli --bins --examples`
before starting a live run. Do not rebuild those executables during the run.
The image's default debug executable is a separate qualification target.

| Environment setting | Value inside the test image |
|---|---|
| `KEYLOOM_SERVICE` | `/work/target/release/pqc-service` |
| `KEYLOOM_CONTROL` | `/work/target/release/pqc-control` |
| `KEYLOOM_AUDIT_RECEIVER` | `/work/target/release/pqc-audit-receiver` |
| `KEYLOOM_AUDIT_DELIVERY` | `1` |
| `KEYLOOM_RAFT` | `1` |
| `KEYLOOM_REQUIRE_HARDENING` | `1` |
| `KEYLOOM_JWT_ALGORITHM` | `ML-DSA-87` |
| `PYTHONPATH` | `/work/sdk/python` |

The container requires `--cap-drop ALL --cap-add IPC_LOCK`,
`--security-opt no-new-privileges`, `--ulimit memlock=-1` and `--network none`
for this hardened fixture. Preparation/build dependencies must already be present
in the image. Use `/venv/bin/python sdk/tests/run_live.py` for the six-SDK matrix
and `/venv/bin/python sdk/tests/recovery_fixture.py` for the recovery drill.
Run each once with default ChaCha storage and again with
`KEYLOOM_STORAGE_CIPHER=aes-256-gcm`. Keep each command's terminal status and
summary; a passing build or first storage mode is not a pass for the whole chain.
This checks an optimized production build under a functional fixture; it is not
a throughput or production-readiness certification.

## Node-local denial evidence

Follow [local denial audit](local-denial-audit.md) for explicit per-node
provisioning and interrupted-write recovery. Verify that sealed and minority
nodes can persist aggregates without customer keys or a quorum. Exercise bad
credentials with unreadable bodies, unavailable receiver, local capacity,
restart, and a failed flush followed by new requests. Confirm private health
probes do not increment the counters. Distinguish a persisted count, a frozen
encrypted event, and an independently acknowledged event in reports. Also test
`local_audit_file: null`: this is deliberately memory-only, not durable auditing.

The live SDK fixtures now provision the local stream independently on every
node before startup. Both hardened storage-mode matrices passed with that fixture change; see
[validation evidence](validation.md). Previous shared-outbox-only matrices remain
separate evidence. The fixture also observes each surviving node's local queue
drain, while abruptly stopped nodes remain subject to the documented loss window.

## Seal/shutdown confirmation failures

Use [lifecycle evidence](lifecycle-audit.md). The feature covers explicit seal
and shutdown when their shared audit append is unconfirmed; other automatic
fault/cancellation and peer transport paths remain separate. Exercise both
ciphers, the ordinary-record reserve, exact-space exhaustion, signed aggregate
degradation, an old unresolved retry batch, local corruption after counter
drainage, wrong recorder identity/cipher, and failure of both audit stores.
Key removal must complete before local evidence attempts. Do not interpret an
unavailable seal response as proof that keys remain loaded.

The hardened `sdk/tests/run_lifecycle_audit_smoke.py` provisions a one-event
shared queue, stops the receiver, fills that queue, then requests seal and
shutdown. It requires exact local records for both, decrypts/verifies them using
fixture-only recipient custody, restarts the same receiver/service, and checks
external acceptance of those exact envelopes. Run both storage modes with the
normal hardened flags and ML-DSA-87 fixture identity. The six-SDK matrix separately
reports shared seal-audit failures and local exact/aggregate/buffered extents;
healthy configured fixtures reject buffered lifecycle fallback evidence.


## Standby audit sequencing

Read [peer audit sequencing](peer-audit.md) before provisioning machine-key
purpose bounds or interpreting standby audit envelopes. Verify the concurrent
leader/follower and outbox-decline service tests, protocol tampering tests and
both hardened storage-cipher matrices. The matrices must recover standbys after
rekey and storage rotation while audit delivery stays active. A passing SDK
phase alone does not qualify a failed recovery or final delivery gate. Record
unknown confirmations separately; do not increase operator request limits or
ignore a failed standby to obtain a passed run.


## Automatic key clearing and peer observations

[Automatic observations](automatic-observations.md) defines covered incidents,
coalescing, the 250 ms terminal-status poll and the evidence limits. The peer
manifest at that checkpoint was version 16; use a fresh disposable cluster. Check concurrent panic
draining, a failed hierarchy COMMIT, prepared-key cancellation, corrupted local
evidence, stale keyrings, stopped workers, actual TLS/protocol/identity rejection,
handshake overload/timeouts and repeated outages. Verify new categories through
encrypted aggregation/restart, then repeat both hardened six-SDK gates.

The engineering Docker test target and SDK test Dockerfile install matching lint
tools and include `examples/`. A locally reused older image may lack Clippy or
its test issuer; rebuilding is required before treating it as the current
packaged image. A mounted-source run must identify that scope separately.


## Profile fingerprints

[Profile persistence](profile-persistence.md) defines the versioned encoding and
schema break. Exercise both storage ciphers, historical-key loading after active
revision changes, same-revision description substitution, signed/unsigned table
tampering, missing historical configuration and legacy-source conversion. The
three-node marker test must produce real snapshots and find no raw profile
description/context marker in database, log or retained journal artifacts.
The authorized profile catalog must still return descriptions and guidance.

## Opaque record routing qualification

The current worktree changes the key-row schema. Use fresh disposable storage.
See [record routing](record-routing.md) for the design and leakage boundary.
Check both ciphers, equal enabled/disabled ciphertext lengths, scoped locators,
rekey stability, all-row rotation, failed-commit preservation, restarts and
marker absence in database, journal, replicated SQL and real snapshots.
Replicas must rotate correctly despite different local SQLite rowids.
The current engineering checkpoint passed native/Linux suites and both hardened
six-SDK matrices. See `validation.md` for exact evidence and qualification limits;
QA must independently reproduce the required deployment checks.

## Machine trust preparation

[Machine rollover design](machine-rollover-design.md) documents the cold-rollover
requirements and the preparation-only CLI commands. The current stage passed
12 focused checks per platform and both strict lint checks; see `validation.md`.
These public artifacts are not accepted by deployment trust loaders. There is
no supported activation procedure yet. Do not replace the service trust file
with a prepared bundle or clear existing trust pins to force acceptance.

## Public artifact inspection

[Offline inspection](machine-inspection.md) documents the scan command, typed
plan fields, per-purpose observations, clean-stop requirements and file limits.
The scan passed 277 native and 280 Linux tests and both strict lints, with four
optional interoperability tests ignored per platform. Evidence and the exact
CI test budget are in `validation.md`. It is read-only and covers only declared
artifacts. It is not a
signed activation authorization or proof that an installation inventory is
complete. Preserve all ownership anchors and sidecars; recover and stop under
the current configuration if dirty evidence is rejected. Activation pins,
staging and coordinated restart remain unimplemented.


## Original-source return checkpoint

Follow [source abort design](source-abort-design.md). Check immutable retries,
malformed-plan preservation, wrong signer/fingerprint refusal, both ciphers and
unchanged guards/blockers during preparation. Planning must exclude payload
databases, ownership anchors and private material and leave the archive directory
absent. Delivery moves exact metadata only; completion archives the primary blocker
last. Do not remove pending records to force a restart.


Local metadata delivery and completion now have an implementation under validation.
Use the exact sequence and retry instructions in the source-abort guide. Verify
all four completion interruption boundaries, archive-custody refusals, startup
refusal before primary archival, cold sealed startup after completion, and completed
retries after legitimate mutations. Verify both ciphers and service/local-audit/
receiver roots. In a real three-voter test, resume two voters, advance their signed
state and policy, then deliver the last voter and verify authenticated catch-up.
Do not count an implementation or a running test as a passed acceptance result.


## Terminal retirement checks

Use [terminal retirement](source-retirement.md) with fresh disposable stopped roots.
The command sequence needs every declared source, capture and output available.
Verify separate complete approval rosters, canonical selection on every source
before any retired guard, and abort refusal after the first marker. Exercise all
selection/guard/receipt interruption points, changed payloads, unknown evidence,
conflicting certificates and exact CLI/API retries. Check both ciphers and all
three component kinds. Retired service, consensus, local-audit and receiver roots
must refuse startup; outputs remain quarantined. Check real three-voter retirement
with and without snapshots and preserve every original payload/anchor byte.

Reproduce with `cargo test --locked --offline --all-features --test installation_inventory retirement_selects_terminal_forward_path_and_preserves_all_payloads -- --test-threads=2 --nocapture`
and `cargo test --locked --offline --all-features --lib terminal_retirement_requires_all_real_voters_and_preserves_snapshots -- --test-threads=2 --nocapture`.
Native results, hardened Linux, process-kill, power-loss and deployment checks are
separate evidence scopes. A running test is not a passing result.


Retirement public verification must pass with the entire original fixture tree
unavailable and only separate public certificate/pin/recipient files accessible.
Exercise original and successor pins, wrong role, wrong scope/recipient, altered
selection and missing/reordered receipts. Verify the API and CLI report no actual
source inspection, custody or activation. Keep this evidence distinct from actual
retired-guard inspection and successor readiness.


### Successor cutover qualification: pending

Use the [dedicated completion procedure](successor-activation.md#complete-one-local-handoff).
The implementation is available; the current native integration run has not
yet produced a terminal result. Do not infer a cutover pass from earlier
preparation or authorization checkpoints.

For each component kind and storage cipher, interrupt after blocker publication,
quarantine rename/durability, candidate guard temporary publication/rename/
durability, completion file/directory synchronization and blocker retirement.
Before blocker retirement, startup must refuse. Exact retries must preserve
retained evidence and finish safely; wrong preparation pins, changed root
identity and held initial runtime locks must refuse without destructive cleanup.

After completion, verify cold sealed startup, explicit unseal and preservation
of the existing disabled customer key. Exercise ordinary audit mutations and
delivery before retrying completion while runtime locks are held and obsolete
private credential files are unavailable. Detached public checking must succeed
without opening original/prepared/configuration paths, while making no live
health assertion. Qualify actual Linux, three-voter lifecycle and hardened
deployment separately. Repeated rollover remains outside this implemented slice.

The dedicated real-voter gate is
`cargo test --locked --offline --all-features --lib activated_successors_preserve_customer_keys_across_delayed_voter_failover_and_restart -- --test-threads=2 --nocapture`.
It is implemented under validation and uses the default storage cipher. It
initializes a real customer key hierarchy before capture, inserts and disables
a signing key, and compares its exact metadata and decrypted private bytes
after successor activation. Both existing-snapshot and no-snapshot cases are
required. A two-node successor majority must advance before the third node
completes its own local handoff; that third node must catch up while sealed and
require explicit unsealing. Then failover and a full sealed restart must retain
the same disabled key. Completed handoff retries must work after legitimate
committed mutations and while runtime locks are held. This gate does not imply
alternate-cipher, multi-pod deployment, SDK or physical power-loss qualification.


## Internal standby preparation receiver

Use the [protocol boundary and limits](peer-key-preparation.md). Internal
quorum-gated sending, committed adoption, signed cancellation/status controls and
public mode selection are implemented. Current-source public workflow evidence
must be recorded separately from deployment gates. Focused commands are:

```sh
cargo test --locked --offline --all-features --lib key_preparation -- --test-threads=2
cargo test --locked --offline --all-features --lib hierarchy::tests -- --test-threads=2
cargo test --locked --offline --all-features --lib integrity::rollover::tests -- --test-threads=2
cargo test --locked --offline --all-features --lib audit_rpc -- --test-threads=2
```

Require real mutual-TLS preparation under both pinned ciphers, unchanged resident
key/version/advertised readiness after acknowledgement, exact retry expiry,
conflicting/expired intent rejection, bounded replay metadata and overload, and
rejection of modified purpose keys, stale/replayed frames, wrong source/purpose,
manual-only or compromise-recovery distribution. Exercise seal/manual reopen,
poisoned preparation state, owner close and voter shutdown with retained challenge
handles. Unconsumed ephemeral secrets must be cleared, and seal completion must
wait for an intentionally paused local plaintext worker. No test may treat a
`prepared` observation as committed or adopted.

After receiver/lifecycle changes also run the sealing integration target,
follower audit serialization, guarded startup, quorum/failover and stopped-worker
fault-observation checks. Repeat the focused sequence on an actual non-root Linux
runtime with source/executable manifests. Library tests, native bypass CLI tests,
hardened-daemon execution, containers and SDK matrices remain separate evidence
classes. Remote cancellation and complete commit/adoption failure injection still
need implementation before milestone 4 can close.

## Public distribution workflow checks

Run the current-source API and real CLI ceremonies separately:

```sh
cargo test --locked --offline --all-features --lib operator_distribution -- --test-threads=1
cargo test --locked --offline --all-features --test distribution_cli -- --test-threads=1
```

Run one cluster suite at a time on small colocated guests. Concurrent suites
exceeded deadlines on the two-CPU validation guest; serial workflow checks passed
without widening production deadlines. This is not load qualification.

Both tests use disposable real mutual-TLS Raft groups with three and five voters
and both pinned storage ciphers. The CLI test launches the actual CLI against
in-process private operator servers; it is not hardened daemon/container evidence.
Verify explicit recipient validation, distinct human current-share approvals,
failed required recipients without automatic set reduction, exact completion
exclusions, durable outcome reconciliation after leader loss, and manual quorum
recovery for excluded peers. The API matrix additionally covers completion-audit
rollback, disconnected replies and leadership loss after a prepared acknowledgement.
A receipt is not proof of adoption. Removed-node qualification depends on the
separate membership/trust work and must not be inferred from these tests.

## Customer HTTP metrics

Use the private health metrics route described in [monitoring](monitoring.md).
Run focused cancellation, saturation, privacy and scrape-boundary checks:

```sh
cargo test --locked --offline --all-features --lib telemetry -- --test-threads=2
cargo test --locked --offline --all-features --lib operator::health::tests -- --test-threads=2
cargo test --locked --offline --all-features --test privacy --test security --test sealing -- --test-threads=2
```

Verify that rejected customer requests contribute only aggregate status/latency,
with no path, key ID or bearer token in the sample. Abort a waiting handler and
require abandoned/in-flight accounting to complete without claiming a response.
Scraping while sealed or out of worker permits must remain available and must
not advance audit allocation. Check both counter saturation and restart reset
handling. Record source hashes and distinguish native from actual Linux results.
These checks do not establish client latency, worker completion, load capacity
or alert delivery. A longer test ceremony lifetime may be needed to exercise
expiry after a successful start; do not widen production deadlines to mask load.

## Cached logical-state observations

Run `cargo test --locked --offline --all-features --lib logical_ -- --test-threads=2`,
the full `state::tests` filter and `operator::health::tests`. Check empty versus
UTF-8-containing inventories, last successful sequence/counts, failure-counter
saturation and preservation of an older verified sample after corruption.
Hold the application's database mutex on a bounded test thread: scraping must
still complete without acquiring it. A failed verification must not publish
unverified row/byte counts. A later valid verification may refresh the cache but
must retain cumulative failure observations. These are diagnostic samples,
not readiness, committed-state receipts or independent rollback evidence.


## Complete configuration boundary

```sh
cargo test --locked --offline --all-features --lib cluster::membership -- --test-threads=1
cargo test --locked --offline --all-features --lib cluster::storage::artifact_tests -- --test-threads=1
cargo test --locked --offline --all-features --lib integrity::inspection::tests -- --test-threads=1
cargo test --locked --offline --all-features --lib operator_distribution_public_quorum -- --test-threads=1
```

Require complete joint-role round trips without flattening, while current runtime
and offline inspection reject learner/joint states and stray automatic-exit flags.
Authenticated payloads with an unsupported configuration must still be rejected.
Check both ciphers and three/five voters in the existing workflow. Parsing a
valid configuration must not enable join, removal or promotion. Authenticated applied membership has a scoped persistence checkpoint; rooted
authorization and online operations remain unfinished requirements. See
[the full membership contract](cluster-membership-design.md).


## PQC dependency profiles

The root service package uses optimization level 3 for `fips203` and `fips204`
in development and test profiles, matching their release optimization level.
Application code remains debuggable. This does not remove validation, change
production deadlines or make a development run a release throughput benchmark.
Record profile overrides when comparing timings. After changing these profiles,
run the public known-answer checks and affected signing, encryption and operator
workflows; a successful compile alone is not cryptographic interoperability
validation. The existing deterministic test seeds remain test-only.


## Applied-membership persistence checkpoint

Read `target/validation/applied-membership/STATUS.md` and the accompanying counts
before selecting a source/build for reproduction. The pre-profile Linux matrix
passed 40 scoped checks; the subsequent optimized Linux matrix also passed 40 checks and is recorded
separately. They exercise the same cases, not 80 distinct tests.
The optimized native cold-handoff passed for the applied-membership snapshot;
The corresponding Linux cold-handoff passed both variants with matching hashes.
Later purpose-restriction work is separate. Avoid combining
those checkpoints into one final-source full-suite claim.

For focused reproduction, use serial execution with the following nonempty
selections: `cluster::membership`, `cluster::storage::artifact_tests`,
`state::tests`, `schema::tests`, `integrity::inspection::tests`, and
`operator_distribution`. Also run the identity `rekey_retires` selection, manual
share CLI `real_operator_cli` selection and persisted marker
`persisted_cluster_marker` selection using their respective integration binaries.
CLI integration needs the matching real service/control binaries at its embedded
paths. Preserve the immutable source directory for fixture paths; verify source
and executable hashes before and after execution. Record build profiles, feature
flags, platform and test counts, and reject a zero-match selection as evidence.

Expected refusal cases include missing membership despite an otherwise newly
signed head, field/deletion tampering, ordinary replicated SQL attempting a
configuration change, snapshot configuration mismatch and invalid snapshot
application version. Restart must use authenticated applied state despite changed
seed configuration. Passing these cases does not enable online membership or
authorize a new machine key. Follow the operational refusal procedure rather
than editing the database to bypass an error.


## Purpose-restricted machine keys

See [the machine identity contract](identity.md#machine-key-purpose-restrictions).
The snapshot `/tmp/keyloom-purpose-restrictions-source-20261230-042858` passed
46 scoped native checks, strict lint and formatting. Its Linux cross-build passed;
actual Linux execution is pending behind the preceding cold-handoff check.
Do not run those consensus workflows concurrently on the two-CPU guest or count
a successful cross-build as execution. Counts and logs are in
`target/validation/purpose-restrictions`.

Check restricted signing and public verification, capsules, active-key fallback,
finite historical ranges, null/empty/duplicate/unknown permissions, purpose bounds
outside the allowed set, preserved restrictions through machine rollover and
refusal to change successor permissions implicitly. Confirm omitted restrictions
retain founding-key encoding and that a changed explicit restriction changes the
pinned trust digest. Run the existing state/snapshot/inspection and fixed-roster
workflows too. These checks do not authorize online member admission.


## Founding-document preparation

Follow [the offline operator procedure](founding-authority.md). Test that the
domain-separated content digest is deterministic across equivalent node-local
paths/listeners, input ordering and certificate-pin ordering, and changes with
every bound transport/key/policy/quorum field. Reject invalid key sets, missing
permissions, wrong scope, malformed endpoints, unknown/duplicate fields and wrong
expected digests. Use the real CLI to check private exclusive output, preserved
artifacts after rejection, symlink refusal and success with all referenced
private/TLS/state files absent. Verify `runtime_installation` remains `"not_checked"`; offline verification
does not establish the state of a running deployment.

The source `/tmp/keyloom-founding-authority-source-20261230-044423` has 51 scoped
native passes, strict lint/formatting and a successful Linux cross-build. Linux
execution is still pending. Its full staged matrix supersedes the older planned
purpose-only matrix and covers those same groups plus founding authority and
CLI; it does not retroactively qualify the older source. Do not overlap it with
the active cold-handoff on the same two-CPU guest or overwrite that active
workflow's absolute binary dependencies.


The founding-authority 044423 snapshot now has matching scoped native and Linux
51-check passes. Linux included normal-memory-protected operator CLI and both
cipher/three-five-voter TLS coverage. Pre/post source/artifact hashes matched;
logs and exact nonzero counts are under `target/validation/founding-authority`.
Rooted startup, revision-chain and online-membership tests are still required
when those currently unavailable features are implemented.


## Runtime root binding

Use [rooted setup](founding-authority.md#rooted-fixed-roster-startup) and fresh
manifest-12 test directories. Test root export, explicit permissions, first
identity policy, committed policy reload/restart, changed seeds, wrong/missing
pin, root row deletion with a newly signed head, signed SQL replacement, snapshot
binding and stopped public inspection without the external root file. Include
both ciphers and three/five voters. Never repair a refusal by removing the pin,
manually creating a root row or reinitializing a surviving voter.

The 052631 source has 59 scoped native passes, strict lint/formatting and a Linux
cross-build. Linux is running separately with asserted nonzero group counts and
pre/post manifests; consult `target/validation/runtime-root` for its actual status.
Only helpers that omit the development switch under the hardening flag qualify
normal subprocess protections; library tests and older development helpers do
not qualify hardened containers or daemon operation. Online membership and rooted
machine-authority revision workflows remain unavailable.


The runtime-root 052631 source now has matching scoped native/Linux 59-check
passes, with matching pre/post source/artifact manifests. No matrix is still
running at this checkpoint. Use `target/validation/runtime-root/STATUS.md` and
its source/harness capsule for reproduction. Older source checkpoints and their
protection/format boundaries remain distinct. Rooted revision/online-membership
implementation and the wider roadmap still require their own acceptance tests.

## Manifest 16 current membership view

Use fresh disposable rooted and unrooted clusters. On the private operator
socket, exercise `pqc-control membership CONFIG` with a human status credential.
Standalone output must contain explicit membership null. Cluster output must
report the applied configuration and majority-synchronized local snapshot; rooted
output must contain revision zero and the approved root digest. Workload
credentials and customer-socket requests must not expose membership data.

Check missing-view and attempted nonzero-revision refusals against signed state,
preserving the previous committed state. Check that isolated nodes cannot
complete the majority barrier. No online mutation interface is available.
Native and Linux validation evidence must be matched to the manifest-13 source;
manifest-12 results alone do not qualify this format.

## Offline membership planning and approval collector

Read [the operator procedure](membership-planning.md). These tools do not enable
join/remove APIs or change the fixed runtime roster. Start with the provided
configuration example, create a new plan, independently review its digest and
verify it. Existing outputs and symlinks must be refused. Editing the output or
using another digest must fail. No operator token or signing key is required.

For code-level regression, run these selections with the locked dependencies
and all features: library filter `cluster::membership` (eleven checks), library
filter `cluster::authority` (21 checks), integration test `identity` (25 checks),
and integration test `membership_plan_cli` (one check). These selections are
part of the larger scoped checkpoint, not a full release qualification.

Check three/five-voter learner replacement, expansion, joint restart with deferred
learner demotion, retired-ID reuse, member/tombstone capacity, unknown fields,
noncanonical documents and output preservation. Voter removal must not retire
an outgoing identity before joint exit. A plan does not prove learner catch-up.

For the collector, check explicit membership-admin roles and configured slots,
distinct operator/subject/slot counting, wrong intent, expiry, changed live-state
coordinates, policy reload and credential revocation. Changing a public
authorization object's role or slot must not widen its configured authority.
No bearer token may appear in assertions. The pinned membership approval
threshold is independent of the Shamir threshold.

Remaining integration includes verified rooted successor authority/trust,
server-bound pending operations, commit fencing, durable receipts/completion
audit, configuration-entry replay/snapshots and transport publication. Do not
remove existing genesis-only or normal-entry guards to make a planned operation
appear available.

## Rooted public successor verification

Use [the successor procedure](membership-successors.md) with a new manifest-16
root and independently reviewed pin. Check chain initialization/verification and
candidate preparation/verification without any referenced machine/TLS private
file or application state existing. Summaries must report no runtime authority.
Existing outputs, wrong pins, symlinks, noncanonical documents and unrelated
permission grants must be refused without replacing evidence.

Library authority tests include six successor cases: three/five-voter replacement,
root and joint-state preservation, start/end permission frontiers, retirement of
a promoted key, self-authorized admission, transplanted predecessors/epochs,
duplicate assertions, altered commit boundaries, retired ID/key/pin/endpoint
reuse, chain gaps/reordering and failed-append preservation. These successor/root/intent cases comprise twelve checks; the durable-inventory
checks add three, with six application cases bringing the current authority selection to 21. The real root CLI test now exercises the
public successor commands as well as root export and negative daemon startup.

The public verifier does not establish a durable commit or artifact inventory
consistency. Online routes, durable configuration-entry application and effective
transport publication remain unavailable. Preserve this distinction during QA.

## Durable membership chain inventory, manifest 16

Read [the inventory contract](membership-chain-storage.md). Check a fresh rooted
bootstrap creates the root, revision-zero canonical chain and exact genesis view
together. Unrooted clusters must have no authority rows. A missing chain must
refuse restart without reconstruction even after a new valid logical-state head
is signed. Check wrong root, revision/hash mismatch, noncanonical bytes, duplicate
singletons and view disagreement. Public-only inspection must work with the
external founding document absent.

Ordinary signed SQL deletion and replacement with another valid public chain
must roll back without advancing the application index, version or signed head.
Replicated statements must not control the owner's transaction or connection
policy; verify guard cleanup allows the owner to roll back and later commit
normal work. The current library authority selection has 21 tests, and
storage artifact selection has fifteen. Full scoped counts are recorded in
validation evidence after collection.

A valid successor chain with a matching view is not a live installation permit.
Runtime must still reject non-genesis authority and non-normal entries until
the complete apply/replay/snapshot/receipt/audit/transport path is available.

## Atomic membership application engine, manifest 16

Read [the engine contract](membership-application.md). The library authority
selection now contains 21 tests, including six application cases. The storage
artifact selection contains fifteen, including refusal of an ordinary signed
SQL attempt to manufacture a valid receipt. No live commit route is available.

Application cases stage real `ConfChangeV2` entries into independently cloned
SQLite replicas for three/five voters and both storage ciphers, compare complete
configuration, chain, view, signed head and receipts, decrypt completion audits,
and check retry idempotency. Fault tests deny receipt/head writes or the outer
commit and require every staged mutation to remain rolled back/unpublished.
Check term/index/type/configuration binding, stale state, overflow refusal,
retirement of retained audit signers and missing receipts despite a new valid
head. Source scopes must still fail runtime genesis admission.

The caller must establish Raft commitment, own the outer transaction and publish
only after commit. Live coordinator/fencing, worker dispatch, restart/replay,
snapshot admission, immutable transport publication, drain/wipe and learner
readiness remain integration work. Do not mistake engine tests for live cluster
reconfiguration or production qualification.

## Pending membership approvals and capture fencing

Read [the approval runbook](membership-approvals.md). Use fresh rooted three/five
voter development groups with the exact loaded identity-policy digest in the
founding root. The start/approve cases keep the roster unchanged; commit without
the required target proof now returns 422. Manifest 30 separately tests live
submission and reconciliation below. Customer contracts remain unchanged.

Run the focused private-plane and worker checks from the repository root:

```sh
cargo test --all-features --lib membership_ -- --test-threads=1
cargo test --all-features --test membership_pending_cli -- --test-threads=1
cargo clippy --all-features --all-targets -- -D warnings
cargo fmt --all -- --check
```

The real-voter cases cover both storage ciphers and three/five voters; reject
wrong roles, follower mutations, duplicate or mismatched approvals, stale
operation IDs, observed expiry/revocation/account re-enablement, sealing and
leader changes. Start does not auto-approve. Writes between approvals must work.
A collected quorum must leave the rooted revision at zero and commit unavailable.
Audit failure must preserve the previous pending collection/count. Sealing a
leader may report an audit failure after keys are cleared and leadership moves;
check the sealed state independently rather than interpreting a 503 as rollback.

Worker cases reject local barriers, ordinary local audit writes, peer audit
writes and follower-forwarded proposals while capturing state. Check release on
errors, a second owner, unrelated release tokens, bounded expiry and leadership
loss while the majority continues. The local mock CLI case exercises real client
requests and rejects altered intent bindings and misleading commit availability;
it does not replace real-voter authorization tests.

Pending status must identify node-local, non-consensus diagnostics. It must never
be interpreted as a retained committed receipt. Restart loses pending collections;
no committed transition can be hidden because proposal/commit remains disabled.
Final proposal fencing with the protected authorization generation, live apply,
replay/snapshots, effective transport, draining and learner readiness remain open.


## Authorization generation, manifest 17

Use fresh development stores with logical-head format 2 and membership intent
version 2. Read [the identity contract](identity.md#durable-authorization-generation).
The signed singleton is mandatory and is not reconstructed if deleted. Old
manifests and intents are rejected; no migration or implicit repair is provided.

Focused command: `cargo test --all-features --lib authorization_generation -- --test-threads=1`.
The current selection includes planner/apply ownership, audited round trips,
exhaustion, missing state, audit rollback, cache ordering, stale-intent preparation
and a real three-voter case whose cache deliberately misses a disable/enable
interval. That case also checks an ordinary write/barrier, snapshot generation,
same-policy reload and leader failover. The existing identity suite covers
credential lifecycle and recovery. Workload access and unsealed state must remain
independent of human approval lifetime.

Run affected schema/state/metrics and identity/client checks alongside this subset;
reserve the full regression/SDK/container gate for the completed milestone or
release boundary. Do not infer live membership readiness from these checks:
proposal dispatch, replay/effective authority, transport updates, removed-member
draining and learner admission remain unfinished.


## Durable configuration-owner boundary

Read [the owner contract](membership-owner.md). Verify refusal of an entry missing
from the owned durable log, an uncommitted entry, and a different valid packet at
the same index. SQL and outer-commit failures must preserve application state,
receipts and memory membership. Reapplying an exact retained entry must not append
a second audit. Reconcile complete canonical membership with the consensus
library before publishing; wrong-owner and stale tokens must fail. Unknown
protocol discriminants must return an error before generated enum access.

The focused native/Linux checkpoint passed 23 checks on each platform, including
separate real-voter fixed-roster restart regression. Owner tests stage the log
and commit coordinates and do not prove live membership or a human quorum.
Final proposal fencing, effective startup/replay/snapshot authority, dynamic
transport, removed-member draining and learner admission remain open. Do not
remove fixed-runtime guards or offer online commit as a workaround.

For uncertain results, preserve the original operation ID. The local owner
outcome reader is independent of retained log bytes; absence is not evidence of
rollback or of cluster-wide absence. A future operator route must establish and
report its consistency level.

## Live-authorized preparation scope

Read [the preparation contract](membership-preparation.md). The library callback
must be reached only with a live quorum derived from the actual server-owned
collection, synchronized identity state and the original leadership term.
Incomplete quorum, a missed disable/enable interval, absent joining-machine
possession and configured audit-capacity exhaustion must refuse preparation.
Check that ordinary local and peer writes remain blocked throughout the callback.
Successful preparation and callback failure must both leave live membership,
receipts and completion audit unchanged. A packet retained after the scope is
not a submission permit. No operator commit endpoint is available yet.

The focused native real-voter test uses three voters and default storage cipher.
It is not a new Linux, both-cipher, SDK, container or complete regression gate.
Existing fence expiry/leadership-loss coverage and engine both-cipher coverage
remain separate evidence. Final submit integration must still be tested against
those conditions when enabled.


## Guarded worker submission boundary

Read [the submission contract](membership-submission.md). Check that a different
reservation identifier cannot consume the current owner's lease; matching stale
term/index, missing leadership, expiry and repeated consumption must refuse.
Canonical parsing, runtime validation and live authorization must precede proposal
acceptance. Identity observations used by the worker must share current policy,
denials and fault state rather than copying an earlier authorization cache.
Ordinary writes remain fenced until any accepted configuration entry is applied.

The real-voter preparation test now also attempts guarded library submission and
checks the current fixed-runtime refusal, continued normal operation and absence
of live receipt/audit changes. Model acceptance uses an injected proposal callback
and does not prove that a configuration change reached a real quorum. Preserve
the operation ID after any timeout; proposal acceptance or local receipt absence
is insufficient to declare the operation committed or rolled back. The future
operator route must perform majority synchronization and receipt reconciliation.

No operator commit route is enabled by this checkpoint. Startup/replay/snapshot
effective authority, transport publication, learner admission/catch-up and local
removed-member draining remain open. No new persistent format is introduced by
this increment; the existing development format requirements still apply.


## Rooted owner restart and snapshot preservation

Read [the rooted storage procedure](rooted-storage-replay.md). Check a prepared
configuration retained in the owned log is verified during reopen but is not
applied or published merely by opening storage. After synthetic durable owner
application/publication, preserve configuration, receipt and logical head across
a normal barrier, compaction, close and reopen. The owner case exercises three/
five founding voters and both ciphers. Restoring an older snapshot must refuse
without changing the newer signed membership or receipt state. Daemon transport
admission must still refuse the synthetic post-genesis configuration.

A substituted completion-audit value must fail retained retry even when another
valid revision/signature remains present. Ordinary SQL must retain its existing
authority/configuration/receipt guards. Check actual fixed-roster snapshot
catch-up and retained-log tampering separately; synthetic owner staging does not
prove a configuration quorum or an online learner workflow.

Snapshots are authenticated using local verified historical keys before SQLite
payload use. Unknown newer snapshot signers remain unavailable until rooted
authority/state-transfer bootstrap is implemented. Do not add a fallback that
trusts keys discovered in an unauthenticated database payload. No operator commit
route is enabled, and this checkpoint changes no schema or capsule wire format.

Record the intermittent native snapshot-workload availability observation: one
selection failed during the 270-audit preparation loop with `audit commit
unavailable`, while an isolated diagnostic rerun passed. Deadlines and workload
were unchanged. Further qualification must distinguish leader/acknowledgement
timing under load from actual state/application failure. Preserve operation IDs
when diagnosing uncertain outcomes; do not add blind retries or longer deadlines
merely to hide a failing check.


## Effective authority in attached planning

Read [the planning contract](effective-planning.md). Check a root-authorized new
member's permitted state-manifest proof can be verified through the attached
authority view even when founding trust alone cannot verify it. Old authority
views must refuse changed membership; speculative transitions and encrypted
audits must use their captured view. Learners cannot sign ordinary mutations,
and inactive keys cannot sign fresh audits even though their bounded historical
events remain verifiable. A concurrent membership change must yield a conflict or
authorization refusal without faulting consensus.

Check replacement-worker attachment uses the replacement owner, not the stopped
previous one, while retaining scope, identity, recipient and cipher checks.
Verify standby control observations can read through the database while holding
the application fence without reacquiring that mutex. The public verification
context must not retain voting ownership; closed owners refuse new observations.

The focused native selection passed 21 checks, including real-voter restart and
quorum failover, stale signed-state conflicts, replicated audit privacy, worker
lifetime, attachment denial and standby control/fence behavior. The derived-
authority learner/retirement case stages owner commitment synthetically and does
not prove actual online membership consensus. No new Linux, SDK, container or
complete regression gate is claimed. Initial opening, ceremony/status admission
and dynamic transport/control-channel publication remain incomplete; keep
existing runtime refusal guards and the operator commit route disabled.


## Peer RPC grants and compatibility

Read [the contract](peer-rpc-authority.md). Verify learners cannot use peer RPC
purposes, promotion grants only the explicit nine purposes at sequence zero,
and unrelated delivery/receiver/transition powers remain denied. Rooted
compatibility must remain stable across committed membership changes while
policy/scope mismatches fail; unrooted configuration remains fixed.

The focused native selection passed 18 checks: six successor, one manifest,
eight application, one rooted workflow, one standby-control and one peer-audit
check. Strict all-target lint passed. Source and harness/artifact hashes matched
after execution. This is not a Linux/container/SDK or full regression gate, nor
proof of enabled online membership. Use fresh disposable development stores
for manifest 18; preserve valuable directories.

## Live peer publication and queued admission

Read [the live publication contract](live-peer-authority-design.md). There is no
new operator setting or enabled membership commit command. Keep deployed peer
rosters fixed; editing configuration is not an admission procedure.

Check that startup refuses an applied/consensus configuration mismatch. Applying
a committed transition may update the storage verification cache, but peer
admission must retain the old view until the owned token's canonical result and
current index are verified. A token from another owner or a wrong result must
leave the previous live view intact. A separately copied view with an identical
public digest is not a current admission capture. Retrying an already published
operation must preserve the existing capture rather than creating a new epoch.

Check suspended snapshot admission cannot be used until verified installed state
is reconciled. Watch notifications must wake idle exchanges, newly accepted
exchanges must mark earlier notifications as seen, and retained public data must
not keep the publication sender or voting owner alive. Learners cannot originate
voter-only control traffic or forwarded mutation proposals. Queued messages must
be rechecked at the consensus worker, not only when the socket accepted them.

The publication/lifetime cases use synthetically staged durable membership;
they do not prove actual online membership consensus or real publication-driven
socket teardown. Real fixed-roster regressions exercise restart, failover,
snapshot catch-up, peer audit, standby controls and bounded handshakes. See
[validation](validation.md) for the source-specific run scope.

Dynamic sender creation, current control signing/verification and blocking-work
side-effect fencing, initial effective opening, learner state transfer and local
removed-member service/key teardown remain incomplete. Do not remove runtime
refusal guards based on these tests.

## Peer-audit effective authority and dispatched work

Read [committed audit authority](peer-audit.md#committed-authority-binding).
Audit binding was introduced in manifest 19; the current manifest 27 requires
fresh disposable development cluster stores. Preserve
valuable older directories; editing a stored manifest or deleting voting state is
not an upgrade procedure. No customer API or SDK contract changes in this step.

Check both peers derive the same shared authority context despite different local
node IDs. A promoted member's audit signature must verify against effective
trust while founding trust alone refuses it. Learners, superseded captures and
closed owners must refuse fresh RPCs. Historical signature verification remains
separate from current admission.

The dispatched-work test pauses an already running blocking audit worker before
planning. Test-only authority suspension/reconciliation then invalidates its
capture. Releasing the worker must produce no append from that request; fresh
local and forwarded appends must still succeed. This is an internal test hook
compiled only for tests, with no service endpoint or configuration flag.

Real fixed-roster checks cover concurrent forwarded appends, full-outbox refusal,
lost confirmation without automatic replay, ciphertext-only persistence and
rooted forwarding/restart for three/five voters and both storage ciphers. The
membership/promotion case stages durable application synthetically; it does not
prove an enabled online membership workflow. Historical preparation/control
adoption across membership changes remains unfinished. Keep the runtime membership
guards and operator commit route disabled.


## Captured maintenance and custody update fencing

Read [the custody boundary](peer-key-preparation.md#current-authority-custody-fence).
The original custody-fence increment kept manifest 19; manifest 20 added bound transcripts; current manifest 27 also separates
historical commitment from current participant authorization. Customer API fields are unchanged. Maintenance selects current stable voters, excludes learners,
and refuses a joint configuration. Standalone maintenance retains its existing
single-node authority checks.

Invalidate authority after local key decode starts but before it can stage a
candidate. The old exchange must leave no pending keyring and provide no positive
confirmation. Existing resident admission/version must remain unchanged, and a
fresh exchange must still succeed. Reconcile a replacement authority at the
source while it has an unfinished proposal; the old proposal and transfer
capability must refuse further distribution/commit.

Check the durable-application/publication interval explicitly: an older live
capture may remain observable while storage verification accepts a newer
committed membership. It must refuse a pinned read or mutation model from that
newer authority. The same pinned application must become acceptable once its
canonical membership has been reconciled and published. Ordinary application
writes within one membership must not invalidate captures.

Regression coverage must retain sealing/drain behavior, cancellation and late
staging, replay/expiry/capacity, exact-key adoption, historical outcomes, source
quorum/complete-target acknowledgement requirements, standalone rekey/rotation,
receipt retention and audit append fencing. Synthetic owner transitions do not
prove online membership. Historical adoption/control across membership changes,
dynamic sender creation and removed-member service/key teardown remain open. Keep
runtime membership refusal guards enabled.


## Preparation/control transcript and source captures

Read [the authority-bound transcript](peer-key-preparation.md#authority-bound-transcript).
Transcript binding was introduced in manifest 20; current manifest 27 includes
historical-maintenance authorization. Preserve older
valuable stores and provision fresh disposable test clusters. No customer/SDK
fields or operator mode flags change.

With otherwise matching keys, roles and intent, use a different committed
authority context. Begin/control requests, challenge verification and
acknowledgements must refuse it. Response verification must also reject a bound
context belonging to a different capture, even if its signature is otherwise
valid under equal public trust. Test-only synthetic views must never publish to
a live service.

Exercise real rooted preparation/control, committed exact-key adoption and
receipt observation with both storage ciphers. The public operator quorum flow
must still adopt, fail over and keep compromise recovery manual for three/five
voters and both ciphers. Preserve existing seal/drain, late-cancellation,
lease/expiry/replay, complete-target and lost-response rules. Cancellation of
outgoing I/O is not proof of remote rollback.

Source batches must not silently switch authority between targets. Incoming
blocking work must use the exact view that admitted the TLS connection. Synthetic
promotion/trust and mismatch cases do not establish online membership. Historical
pending-key adoption/control after membership changes, dynamic consensus senders,
learner state transfer and removed-member teardown remain incomplete.


## Historical commitment with current membership

Read [the historical contract](peer-key-preparation.md#historical-commit-and-current-membership).
Use fresh disposable development stores for manifest 21. Customer/SDK fields and
message domains are unchanged; the compatibility policy marker prevents mixed
authorization behavior with earlier development binaries.

Check current voter authentication and a fresh bound control context remain
required even when the intent names older machine trust/voters. An exact receipt
in the verified pinned current application establishes historical commitment.
Without that receipt, an older-authority request must return unknown and must not
retire, stage or activate a candidate. Test wrong database/scope refusal. Current
members not listed in the old intent may observe a retained receipt; removed
members and learners must not gain current control/adoption authority.

For adoption, hold resident/database locks, acquire the owner fence, and only
then pin/verify the read. Require the exact latest policy receipt and retained
history, original target/predecessor, complete key/cipher/database commitments,
current local eligibility and unexpired lease/custody. Keep later-generation,
seal/drain, fault, shutdown and restart restrictions. Status or cancellation must
never reopen a sealed node or erase a known committed candidate.

The new membership case begins with a real rooted fixed-roster rotation and
staged keys, then applies verified signed membership transitions in a separate
model. It checks newly promoted observer proof, old-capture refusal, removed
recipient denial, unknown receipt and candidate authorization/consumption in that
model. It explicitly verifies no keys were installed in the live service. This
is not online membership consensus or removed-node teardown validation. Live
fixed-roster cases cover actual adoption, failover and manual recovery. Dynamic
senders, learner bootstrap and removed-member service/key clearing remain open.


## Consensus sender lifecycle checks

The focused native check
`cluster::transport::senders::tests::publication_adds_tls_sender_and_retires_previous_queues`
uses synthetic owner publication and real local pinned TLS. It covers peer
addition, old-queue closure, successful snapshot notification, queued snapshot
cancellation and byte-budget return, temporary authority suspension/recovery,
and owner closure. It does not exercise online membership authorization or
learner bootstrap. The targeted regression capsule is
`target/validation/dynamic-senders/`; its `run-checks.py` requires exact test
counts and records individual outcomes. Inspect `results.json` before claiming
completion. Run restart, failover/minority, snapshot catch-up, outage coalescing
and handshake-bound regressions when modifying this transport path. SDK and
container matrices are separate gates and need not be repeated solely for this
internal lifecycle change.


## Current membership observation and approval context

Use fresh disposable stores for manifest 22, preserving valuable older directories.
Run `local_membership_observation_requires_current_owned_application_and_preserves_learner_roles`
for both-cipher model coverage of committed learner admission/removal, a stale
publication versus committed state, superseded observations, complete receipt
verification, read-only learner status and denied learner voter RPC authority.
The learner-local watch publication is synthetic; it does not initialize a live
learner. The backend fixture applies verified signed configuration entries to
its owned storage model, without enabling the live operator commit route.

Run the membership operator and writer-fence modules for approval collection,
distinct operators, live revocation/generation changes, expiry/sealing, leadership
loss and proposal exclusion. Rooted restart remains a separate three/five-voter,
both-cipher regression. Evidence for this increment is kept under
`target/validation/membership-observation/`; verify exact expected counts in
`results.json` and post-execution hashes before reporting a pass.

`mode=managed-rooted` reports verified committed successor configuration; it is
not an authorization result. Manifest 30 separately reports `online_actions`
and enables only `admit-learner` with final live checks. Customer-service
activation, removed-node teardown and the other actions remain guarded.


## Root-aware opening and effective descriptors

Root-aware opening was introduced in manifest 23; use current manifest-30 development stores. Preserve valuable older
application, voting, guard and anchor files; changing stored manifests or deleting
voting state is not an upgrade or join procedure. The server uses
`Store::sealed_for_cluster`; embedding code must attach the matching consensus
owner before attempting any initialization, unseal or write.

The `root_aware_` native cases exercise fresh founding-trust refusal before file
creation; verified read-only opening of successor state; re-signed authority-cache
tampering; wrong root/scope/cipher/profile input with unchanged checked files; and
removed-local refusal while the signed history itself remains valid. The source
stores cover both ciphers and three/five voters. A separate descriptor case
checks learners/joint membership, exact role inventory, duplicate endpoints/pins,
missing local membership and supported voter counts without relaxing ordinary
founding configuration validation.

The real TLS case opens and attaches an existing voter with backend-applied signed
successor state. A successor machine attests its logical state, so founding trust
alone cannot verify that head. The existing voter remains sealed, has no majority
readiness and cannot authorize learner voter RPCs. Closing its owner refuses
subsequent identity reads and unseal attempts. This does not initialize a learner,
commit membership through a live cluster or qualify multi-node reconfiguration.

The complete targeted evidence capsule is `target/validation/root-aware-opening/`.
Check `results.json`, the exact-count `run-checks.py`, copied test executable and
post-execution source/artifact hashes before claiming success. Storage-owner,
standalone lifecycle, schema, startup, operator, rooted restart, quorum, snapshot
catch-up and public key-lifecycle checks are separate groups. Linux, container,
SDK, capacity and full-release gates are separate from these native checks.

Do not remove live membership refusal guards or add the operator commit route
until fresh learner ownership/bootstrap/state transfer, full new-member startup,
removed-member runtime teardown and consistent operator outcomes also agree.

The additional full successor-activation regression has a separate
`run-activation-long.py` runner with a 3600-second work budget. Its historical
real-voter baseline took tens of minutes. Keep the interrupted 600-second attempt
separate from the longer run; a budget timeout is an incomplete check, not a
functional pass. Inspect `activation-long-result.json` and the frozen source
scope before using the result. Never restart a still-running check solely because
an observation call timed out.


## Application-owner binding

The [worker-held lock procedure](raft.md#worker-held-application-lock) adds three
`worker_application_lease_` cases. Require all three to pass: descriptor retention
and terminal release, replacement of an anchor by identical bytes, and actual
Node teardown held at a deterministic gate after Store drop. The competing open
must fail both while the retained worker runs and while teardown is held, then
succeed sealed after terminal status even with the old Node handle retained.

Keep the three existing attachment regressions (same-owner retry, independent
copied root and failed callback registration), retained-voter key-clear case and
quarantined TLS-replication case passing. The Linux process gate must still run
both storage ciphers under the configured non-root hardening controls. A file
lease is not an unseal credential or a distributed membership lease.

Use fresh disposable manifest-24 cluster stores and preserve valuable older
state. Run the file-identity case under `admission::application_root_tests`, the
three `cluster::tests::attachment_cases` workflows, and
`application_owner_root_view_refuses_closed_owner_without_retaining_voting_lock`.
The workflows cover both storage ciphers: identical generated signed contents in
an independently admitted file cannot attach another file's owner even with the
same machine identity and shared collector; exact-owner retry preserves keys,
epoch and majority progress; incomplete callbacks fault-seal and physically clear
the resident allocation. The file case also covers parent aliases, admission
instance substitution, copying, unsafe links/permissions and replacement.

Repeat existing root-aware opening, direct database fencing, startup, standalone
lifecycle, rooted restart, quorum, snapshot catch-up and public key-lifecycle
checks after changing this path. The capsule is
`target/validation/application-owner-binding/`; exact expected counts and scope
are in its runner/results and source/artifact hashes. Keep the earlier manifest-23
long activation result separate from these newer-source checks.

Library integration must supply the matching store database to `Node::start` and
call `attach_cluster` before exposing workers, or while holding the exclusive
operation gate after draining them. Do not bypass a mismatch by cloning voting
state or rewriting guards/anchors. A failure after the database switches owners
requires sealed recovery/restart; no partial registration is a usable service.
Fresh learner ownership and complete online membership remain separate work.


## Sealed learner ownership stage (historical checkpoint)

This checkpoint predates the persistent-storage integration described below.

Use the [owned opening contract](learner-enrollment.md#prepare-sealed-local-ownership)
with fresh disposable manifest-27 candidates. This library API retains quarantine
and exposes no Store, listener, voting worker or key activation method. It is not
a deployment command or a replacement for the remaining live membership work.

Run `role_certificate_checks_` with one exact expected test. The case exercises
both storage ciphers and the earlier certificate-floor/promotion/removal models,
plus locally loaded cluster and identity policy mismatch, unchanged application
bytes on those refusals, a competing node owner, actual application/node lock
contention and replacement, sealed pending custody refusal, marker removal,
unchanged consensus-log bytes and clean ownership reacquisition after drop.
The immutable source certificate must remain independently pinned; the candidate
cannot supply its own expected pin or loaded service-policy inputs.

Run `root_aware_` with four exact expected tests for ordinary startup compatibility.
Keep those results distinct from the prior eight-check reader checkpoint and the
removal-state increment. The owned-opening capsule is
`target/validation/role-owned-opening/`; inspect the outcomes, source copies,
artifact hash and post-check rather than inferring success from a log's existence.
This source capsule was captured while the scoped test was running, after that
same-build executable had compiled; source remained unchanged afterward.

Next integration gates remain consensus-log replay under certificate authority,
actual Store/Node application-root and collector matching, controlled quarantine
release with current authorization, catch-up, promotion, removal/key clearing and
operator submission/outcomes. A successful sealed ownership stage establishes
none of those later gates.


## Certificate-aware persistent learner storage

The sealed ownership stage now transfers the actual node-lock descriptor into
persistent Raft storage. It verifies the existing log schema/identity before
mutable log startup and uses only the independently admitted founding seed to
verify rooted authority, retained entries and snapshots. The Store and durable
owner must refer to the same physical application root. Quarantine, the absent
operator commit route and the live membership refusal guards remain in force.

Run `role_certificate_checks_` with one exact expected test for both ciphers.
The expanded case checks cached source floors (including unchanged-head/no-op
index progress and a valid same-sequence alternative), refuses a damaged log
schema without rebuilding tables, independently authenticates a genuine older
snapshot before testing minimum-prefix refusal, and drives an actual local
Raft learner through Ready/LightReady persistence and no-op application. It then
cold-reopens the learner-signed retained log, compacts a learner-signed snapshot
and cold-reopens again. This is a local storage/engine test without a network,
leader reservation, public operator route, live promotion or live removal.

Repeat `root_aware_` (four tests) and
`configuration_owner_reopens_committed_authority_and_compacted_snapshots_without_live_admission`
(one test) for ordinary startup and existing replay compatibility. Evidence for
this increment spans two chronological capsules. The preliminary expanded case
and five startup/replay regressions are in `target/validation/role-log-opening/`.
The final scoped case after removing a redundant identity conversion in the test
is in `target/validation/role-log-opening-checked/`; its 209-source capsule and
executable are frozen before execution. Production sources are identical between
those capsules; only the test-only lint cleanup differs. Check each capsule's
results and hash scope separately. Earlier owned-Store results are historical and
must not be treated as persistent-log evidence.

That manifest-27 checkpoint did not authenticate hard-state term/vote/commit.
Its replay results must not be used as evidence for the signed metadata format
introduced in the following section.


## Fresh service snapshot refresh

Run the exact library case
`service_activation_refreshes_owned_state_with_fresh_challenge_and_recovers_uncertain_copy`
with `--test-threads=1`; require exactly one passing test. It covers both storage
ciphers, a changed challenge, damaged snapshot, a newly introduced member,
denied durable metadata writes and recovery after a log commit before application
copy. This exercises owned local storage under quarantine, not a live joined
service. Preserve failure logs and distinguish deadline refusals from the
injected SQL failure: an expiry must not count as exercising the SQL branch.
Do not increase the authorization lifetime to make the test pass.

## Quarantined learner runtime

Run the library filter `quarantined_learner_` with `--test-threads=1`; require
exactly two passing tests. The role case refuses voters, outgoing voters,
pending demotions and absent members. The runtime case uses both storage ciphers
and real TLS with an authenticated voter sender. It checks held component locks,
replicated no-op application, sealed restart, wrong local certificate refusal,
immediate reopen after startup failure and shutdown on a missing quarantine
marker. Restoring the marker after that test fault does not authorize service
activation. The sender's membership is prepared through owned storage; this is
not a live majority-membership admission test.

Because the worker shares ordinary Ready/LightReady processing, repeat the four
`root_aware_` cases and the existing voter replication/failover, disconnected
snapshot-catch-up and guarded-startup cases when this processing changes. Keep
their separate results and exact counts. Follow the
[restricted runtime contract](learner-enrollment.md#quarantined-learner-replication)
for shutdown semantics and remaining deployment limits. Passing these cases
does not qualify online join, promotion, customer serving or release readiness.
Recorded evidence is in `target/validation/quarantined-learner/`: nine distinct
native cases and eight Linux arm64/musl cases, with the native-only guarded
startup result kept separate. The focused Dockerfile and image identity are
retained alongside the logs. This is not a full-suite or hardened-image run.

## Signed hard state (manifest 28)

Use fresh disposable stores and [the signed metadata contract](raft-hard-state.md).
Do not reuse valuable earlier stores or remove admission/log files to bypass a
format refusal. `signed_hard_state_` has two exact expected tests: envelope
binding/purpose/frontier/progress checks, and an actual durable owner covering
same-term vote rejection, a denied SQL update with unchanged memory/disk, and
raw/malformed/wrong-instance/wrong-manifest/missing metadata on restart without
repair. The owner case also covers the platform's allowed parent-directory alias.

The changed paths need the learner storage case, learner installation and
uncertain publication recovery; seven successor-authority tests; four root-aware
startup cases; configuration-owner replay; stopped-state inspection; and the
configured-inventory workflow, which exercises stopped machine transformation.
Each group has an exact expected count. These are targeted native checks; a
passing group is not a container/SDK/capacity or final production qualification.
The transformation must preserve canonical term/vote/commit while re-signing its
new local instance/manifest binding. The initial hard-state envelope must never
be copied from the source voter to a learner.

Watch the recorded process handle through observation timeouts. Preserve failed
bytes and artifacts. If a check exceeds its declared work budget, record it as
incomplete; do not replace it with an easier case or silently claim a pass.
Evidence is under `target/validation/signed-hard-state/`.

## Live learner admission (manifest 30)

Follow [the operator procedure](membership-submission.md). Use fresh rooted
development stores; do not reuse an older manifest's application or voting
directory. The only enabled online action is `admit-learner`. A true capability
flag or locally eligible pending collection is not commitment or a join permit.

With all features enabled and one test thread, require these exact groups:

| Selector / target | Expected passing cases | Scope |
| --- | --- | --- |
| Library `membership_operator_cases` | 6 | Approval identity/generation, invalidation, inert collection, audit refusal, live preparation and committed admission |
| Library `live_learner_transport_` | 1 | Learners acknowledge replication; authority messages require voters |
| Library `membership_fence_cases` | 3 | All-source exclusion, expiry and leadership-loss release |
| Library `membership_submission_consumes_only_its_live_exact_reservation` | 1 | One-shot matching reservation and exact append coordinates |
| Integration target `membership_pending_cli` | 3 | Pending/submission/outcome binding and private non-overwriting possession output |

The live case uses actual three-voter commitment for both storage ciphers. It
requires distinct human approvals and target possession, obtains a protected
receipt, installs a refreshed target through the enrollment Rust APIs and checks
real TLS catch-up while sealed and quarantined. It preserves a stored signing
key through admission, a founding-voter restart and leader failover. It also
keeps unsupported removal refused after approval. The pending-only collection
case separately covers three/five-voter groups for both ciphers and rejects a
commit body missing possession with 422, without changing membership.

HTTP 202 reports attempted submission, never confirmed commitment. Test lost or
uncertain outcomes using the original operation ID and intent digest; a missing
receipt cannot be treated as rollback. Cancellation after an attempt closes
tracking only. Complete CLI provisioning, customer-service activation,
promotion/removal, lost-voter replacement, five-voter target deployment and
capacity qualification remain separate gates.

This checkpoint's evidence is in `target/validation/live-learner-admission/`.
It records fourteen distinct native passes across chronological runs and Linux
groups 6/1/3/1/3, plus strict all-feature lint on both platforms. The native
original 404 assertion failure and corrected missing-proof 422 result are kept
separately. Do not count the earlier failure as a pass or describe this selection
as a final full-suite, hardened-image or SDK result.
## Managed enrolled startup: validation in progress

The manifest-32 `learner-service` path is implemented but not deployment-qualified.
Follow [the operator procedure](learner-enrollment.md) and retain all journal and
receipt files after interrupted startup. This command keeps learners sealed and
non-ready; it does not implement voting promotion or member removal.

The scoped native process check is:

```sh
cargo test --locked --all-features --test learner_provision_cli -- --nocapture
```

It exercises three real voters, learner installation, revoked ceremony-operator
refusal, restart under another authorized operator, managed listener publication,
authenticated status and valid-quorum unseal denial. It also exercises a late
socket-path conflict, preservation of the conflicting file and activation plan,
and successful restart using the exact saved plan, with both storage ciphers.
The terminal-state reconciliation regression is:

```sh
cargo test --locked --all-features --lib stale_key_reconciliation_preserves_terminal_and_draining_admission_states
```

Outstanding managed-runtime gates include more startup failure injection,
abrupt-crash/partition cases, five-voter deployment and broader qualification.
The learner authority and startup deadline cases below have scoped native/Linux
results. See the current platform results in `validation.md`
before relying on hardened Linux execution. The complete gates remain in
[the activation contract](learner-service-design.md#acceptance-gates).

### Audit-aware managed startup and reservation draining

Run the configured-audit workflow separately when investigating audit or source
availability:

```sh
cargo test --locked --all-features --test learner_provision_cli learner_cli_attaches_configured_audit -- --nocapture
cargo test --locked --all-features --lib cluster::membership_fence::tests -- --nocapture
```

The process case configures local recording and external publishing on all source
nodes and the target, initially with the receiver offline. It verifies both storage ciphers,
persisted pending local events, zero receiver acknowledgements, rejection of
missing pinned audit configuration, exact-plan recovery and learner restrictions.
It now starts an independent receiver and checks external local-stream delivery
and protected checkpoint recovery after restarting both ends. Existing broader
publisher/receiver checks remain separate evidence.

The reservation cases cover concurrent acquisition, accepted-work draining,
expiry, changed leadership, disconnected callers and one-shot submission. The
full process test also exercises background audit barriers during admission and
source refresh. Preserve failure logs: a later passing run does not erase an
earlier refusal or establish unrestricted load qualification. See `validation.md`
for the exact source and platform checkpoints.

### Startup authority, time boundaries and learner role

```sh
cargo test --locked --all-features --lib service_activation_cases::runtime_cases -- --nocapture --test-threads=1
```

The managed case uses real recorded enrollment ownership and source grants for
both ciphers. A controlled clock checks expiry before activation and between
initial validation and activation commit. It verifies one-time grant consumption
and continued checks after the former deadline. The controlled clock hooks are
test-only; production uses the current clock at each validation boundary.

Actual authenticated TLS connections from a voter are refused for the peer-audit,
storage-preparation and storage-control channels when the target is a learner.
Local voter captures and pending custody are also checked. The same target still
accepts normal replication, starts sealed after restart, rejects a wrong TLS
identity and faults when its quarantine fence disappears. The restricted-worker
case preserves the earlier runtime regression.

The configured-audit process case also revokes the human who authorized managed
activation. The learner must receive that committed change and remain running;
restart under the revoked identity must fail without changing the saved plan.
A different authorized operator must then resume it. This is a live revocation
check, not a long-duration soak or a claim that workload JWT expiry is ignored.

### Reproducible Linux runtime image

The repository-owned recipe includes the daemon, control CLI, receiver and
public test fixtures for disposable validation:

```sh
docker build -f tests/runtime.Dockerfile -t pqc-runtime-tests .
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --ulimit core=0:0 --ulimit memlock=-1:-1 \
  --tmpfs /tmp:rw,nosuid,noexec,size=512m pqc-runtime-tests
```

The default command selects the configured-audit learner workflow, which runs
both storage ciphers. The test's receiver starts after an outage, verifies sender
acknowledgement progress, then reopens its protected archive and repeats delivery
after both processes restart. A rejected credential request requires additional
queue progress after restart. The receiver grants the learner local-audit and
delivery purposes, excluding replicated-audit signing. Its TLS server certificate
and signing identity are separate from the source nodes.

The archive is checked only after stopping the receiver and verifying its signed
custody, schema and inventory. Retention is disabled in this case; retained local
sequence coverage is checked directly rather than interpreting the empty
retention-stream statistics as missing events. See the current results in
`validation.md` before relying on this image for a deployment checkpoint.

The configured-audit case also terminates the actual source leader with SIGTERM,
requires a different leader and higher term, and checks majority-backed learner
catch-up. The learner remains sealed without resident keys. Its next managed
startup uses that new leader's operator configuration and the same original
activation plan. This covers graceful election and issuer change among existing
voters; keep crash, partition, new membership and five-voter tests separate.

## Manifest 33 learner readiness checkpoint

The private `membership-readiness CONFIG NODE_ID` command observes a managed
sealed learner from the current leader. It does not promote the node. Reproduce
the protocol checks with
`cargo test --locked --all-features --lib cluster::readiness::tests` and the owner
lifetime check with
`cargo test --locked --all-features --lib worker_application_lease_blocks_reopen_after_store_drop_until_worker_teardown`.

The process check is
`cargo test --locked --all-features --test learner_provision_cli learner_cli_attaches_configured_audit -- --nocapture`.
It exercises both storage ciphers, restricted-worker rejection, managed learner
readiness, voter-target rejection and readiness from a newly elected leader.
Every successful diagnostic must retain `promotion_authorized: false`.
Use `tests/runtime.Dockerfile` to reproduce the process test under the hardened
Linux runtime; native success alone does not establish that result.

The manifest-33 native and hardened Linux process checks passed both ciphers
in 562.27 and 567.08 seconds respectively. Readiness unit checks passed on both
platforms; the additional owner-drop assertions passed natively. See the latest
validation entry for exact source and image scope.

## Manifest 34 promotion validation

Use the [promotion runbook](learner-promotion.md) for candidate preparation,
separate approvals and joint completion. The integrated process check is
`cargo test --locked --all-features --test learner_provision_cli learner_promotion_uses_joint_consensus_and_manual_unseal -- --nocapture`.
It runs both storage ciphers with five real processes and durable node-local
audit. It checks restricted-target refusal, fresh readiness, joint restart,
completion, manual unseal against a preexisting key, leader signing, follower
refusal, transfer to a promoted leader and a sealed restart authorized by that
locally known promoted source. A seal error requires sealed-state and durable
local-evidence reconciliation, not blind retry.

Run the same process filter through `/check/process-test` in the image built by
`tests/runtime.Dockerfile`, with the documented read-only, non-root hardening
options. Pure protocol checks include `cluster::authority::successor`,
`cluster::readiness::tests`, and
`promoted_source_requires_promotion_in_the_independent_local_history`.
The managed-runtime regression also exercises an enrolled node's local
membership read using owner-published authority without granting voter rights.

The runtime test image defaults to the development profile. Build it with
`docker build --build-arg CARGO_PROFILE=release -f tests/runtime.Dockerfile -t keyloom-runtime-release .`
to exercise optimized binaries, matching the shipped service's compilation
profile. Run the same process filter and hardening options against that image.
Record the selected profile with the image identity and results. A debug-profile
deadline failure remains a recorded failure; a release pass does not establish
capacity under arbitrary load. Neither profile increases the request deadline.

Run the optimized process check with:

```sh
docker run --rm --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --ulimit core=0:0 --ulimit memlock=-1:-1 \
  --tmpfs /tmp:rw,nosuid,noexec,size=512m \
  keyloom-runtime-release /check/process-test \
  learner_promotion_uses_joint_consensus_and_manual_unseal --nocapture
```

The same image also contains `/check/library` and `/check/control-unit`; use
`--test-threads=1` to run each complete unit harness sequentially. These harnesses
do not include every integration test or the SDK live matrix.

The five-node fixture spaces direct calls to each operator socket by at least
two seconds, leaving room for managed startup's internal requests under the
unchanged 60-request/minute service limit. This is fixture pacing, not a server
exemption. Do not increase the service limit to accelerate the ceremony test.
Readiness collection and its freshness checks still run inside the real commit
request; the fixture does not extend observation validity.

The hardened release-process checkpoint passed both storage ciphers, and the
same image passed the complete 366-test all-feature library and five-test CLI
unit harnesses. A clean current-source default and all-feature full-suite result
is separate from this process result and the library/CLI checks. Debug-profile deadline failures remain
recorded in validation; release success does not erase those observations.
Do not infer completed removal, replacement, forwarding or production capacity
qualification from promotion alone.


## Manifest 35 removal and replacement validation

The operator steps and acceptance boundaries are in [member removal](member-removal.md).
Preserve existing development state with its matching binary; use fresh private
fixture directories for these breaking development formats.

Use Rust 1.93.0 and a working `protoc` on `PATH`, or set `PROTOC` to its absolute
executable path. On native hosts the process tests explicitly use development
hardening bypasses unless `KEYLOOM_REQUIRE_HARDENING=1` is set. Do not interpret a
native pass as a hardened runtime result.

```sh
cargo test --locked --all-features --lib revocation_cases -- --nocapture
cargo test --locked --all-features --lib cluster::authority:: -- --nocapture
cargo test --locked --all-features --lib authenticated_removal_snapshot_stops_worker_and_drains_resident_keys -- --nocapture
cargo test --locked --release --all-features --test learner_provision_cli removal_ -- --nocapture
cargo test --locked --release --all-features --test learner_provision_cli lost_voter_replacement_preserves_keys_and_manual_unseal -- --nocapture
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo fmt --all -- --check
```

The owner tests include corrupted snapshots, index/head progress conflicts,
failed commits, interrupted copies and invalidated old captures. The worker test
uses a modeled authenticated history with a real worker and lifecycle drainer;
it is not an online quorum-approval test. The five-voter process scenario uses
actual daemon/CLI approvals and reconciles the same operation after removal of
the submitting leader and an offline follower, then checks signing/verification
on the surviving three voters. A process failure remains a failed acceptance
gate; do not relax request deadlines, approval policy or quorum requirements.

For hardened evidence, build `tests/runtime.Dockerfile` with
`--build-arg CARGO_PROFILE=release`, record the resulting immutable image ID, and
run `/check/process-test` with the exact scenario filter. Apply `--read-only`,
`--cap-drop ALL`, `--security-opt no-new-privileges`, `--ulimit core=0:0`,
`--ulimit memlock=-1:-1`, and a writable non-executable temporary filesystem
(`--tmpfs /tmp:rw,nosuid,noexec,size=512m`). The current manifest-35 image passed the three selected process scenarios
for both ciphers (353.60 s), 38 focused library cases (13.07 s) and five CLI
unit cases. See the current image ID in [validation](validation.md). Historical
manifest-34 evidence remains separate. Updated-roster rotation, shared audit
delivery across changed signer rosters and broader deployment/capacity gates
remain open.


## Rotation and shared delivery after membership replacement

Use the explicit human `rotate-storage` role in addition to the required
membership/unseal roles. The test fixture approves an independent receiver's
producer policy during archive creation; membership itself does not alter that
policy. Never edit the pinned producer trust file on a used archive as a shortcut
for its authorized transformation.

```sh
cargo test --locked --release --all-features --test learner_provision_cli shared_audit_survives_replacement_and_storage_rotation -- --nocapture
cargo test --locked --all-features --test audit_outbox -- --test-threads=1
cargo test --locked --all-features --lib -- --test-threads=1
```

The combined process scenario runs both storage ciphers. It creates a customer
signing key, loses one original voter, admits/provisions a fresh learner and
performs separately approved replacement and joint completion. The replacement
must remain sealed until its manual quorum unseal. Rotation first refuses the
removed recipient, then captures exactly the current three-voter roster and
distributes the new storage key to both explicitly selected current standbys.
Every current voter must advertise version two before handoff. The replacement
leader reconciles the saved maintenance intent and signs/verifies with the
original customer key.

The receiver stays offline through those operations. After the replacement
leader is serving, the test captures the shared allocator boundary, checks that
no delivery was manufactured, starts the independent receiver and waits for the
replicated delivery cursor to cross that boundary. After stopping the receiver,
it authenticates the complete archive and checks contiguous shared events,
older origins and replacement-origin events, all forwarded by the replacement.
The local audit stream retains its independent verification context.

The first combined run exposed a standalone-trust check in backlog status and
failed before receiver startup. It is retained as a failed run. The corrected
native process case passed both ciphers in 199.57 s. The current hardened
image passed the same scenario in 206.68 s, 21 selected library cases in 92.72 s
and five CLI unit cases. The full native library run remains active and is not
reported as passed. See [validation](validation.md) and the source fingerprints
in `target/validation/membership-rotation-audit/`; older member-removal image
evidence does not qualify the new read-context changes.
Build/run the current release image using the hardened flags from the previous
section and select only this exact process filter when reproducing this gate.


## Activated-successor historical capture

Follow [the capture operator procedure](activated-capture.md). Reproduce the
`installation_inventory` filter
`retirement_selects_terminal_forward_path_and_preserves_all_payloads` with
`--nocapture --test-threads=1`; it exercises both storage ciphers. Confirm all
original installation paths become unavailable during reconstruction, then
confirm a missing captured completion refuses even when originals are restored.
Historical results must report freshness, fencing and activation as false.
Runtime admission must continue to reject historical input.

For the dedicated hardened image build, select
`RUNTIME_TEST_TARGET=installation_inventory`, `RUNTIME_LIBRARY_TESTS=0` and
`CARGO_PROFILE=release` in `tests/runtime.Dockerfile`. Run
`/check/installation-test` with the exact filter above using a read-only root,
all capabilities dropped, no-new-privileges, core size zero, unlimited memlock
and a 512 MiB noexec/nosuid `/tmp` tmpfs. `/check/control-unit` is available;
`/check/library` is intentionally absent. Record the immutable image ID and
terminal result. This gate does not qualify a complete second rollover.

## Complete second standalone rollover

The current installation scenario also carries the activated three-component
installation through a genuine second trust epoch and all subsequent ceremony
phases. Follow [the second-ceremony contract](activated-capture.md#complete-second-ceremony-validation).
Require fresh previous-approval and successor-possession decisions for the
second capture, transformation, preservation, quiescence and retirement. Generate
new public settings, collect new configuration authorization and all readiness
receipts, and authorize and complete activation independently. Do not reuse a
first-epoch completion as startup permission for another output root.

Acceptance includes exact secret and metadata preservation for a disabled key,
enabled-key signing and verification, service restart remaining sealed, explicit
unseal, service and local-audit delivery to the new receiver, and refusal to
reopen the retired predecessor. Both storage ciphers are exercised by the same
filter. Build the dedicated image with `RUNTIME_LIBRARY_TESTS=1` when checking
admission invariants as well; select `admission::tests` in `/check/library`.
Native and frozen hardened-image both-cipher evidence is recorded. The image
predates the separate learner-assertion and returned-capture changes; do not treat
it as final-source qualification.
Returned-root rollover, repeated second-epoch interruptions and rooted cluster
authority integration remain separate gates. No SDK contract changes are part of
this increment.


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

## Capture and subsequent rollover after local return

Follow [the returned-root procedure](returned-capture.md). Use fresh development
state for local-return preparation format 2. Its signed logical-root mapping
must preserve legitimate directory aliases without resolving original paths in
historical mode. Do not delete retained completion or archive records to make a
new binary accept older state.

The integration filter
`abort_renewal_preserves_two_interrupted_preparations_and_newer_signed_state`
now also prepares a genuine fresh transition after return, captures all three
component kinds, makes original installation paths unavailable and reconstructs
only from capture. It requires all three completion blobs and refuses each
missing blob with originals restored. The scenario then attempts the complete
subsequent ceremony, sealed restart, explicit unseal, customer signing and audit
delivery. Check terminal output for that complete phase before attributing the
expanded scope to a result. The initial failures are retained; the complete corrected native scenario passed
both ciphers in **120.96 s**, and strict all-target lint passed. The fresh
immutable Linux image passed the same scenario in **135.65 s**, the activated
successor regression in **203.73 s**, and five CLI checks. It intentionally omits
the library harness. Use the image ID and source scope in [validation](validation.md);
the earlier second-rollover image does not qualify these return-format changes.
