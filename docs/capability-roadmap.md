# Security and operations implementation specification

## Centralized cluster custody update

Opt-in centralized seal/unseal is implemented with focused native both-cipher
validation. See [the operator runbook](centralized-unseal.md) and
[checkpoint evidence](validation.md#centralized-cluster-custody-checkpoint).
Admitted voters can recover automatically from a warm authorized holder; a
fully cold group needs one new quorum ceremony. This is separate from the
maintenance preparation modes described below.


## Application backup and recovery update

Quorum-authorized encrypted application backup and offline fresh-directory
restore are implemented for standalone and fixed-roster Raft deployments.
Both ciphers and founding-authority mode have focused native recovery checks.
See [backup and recovery](backup-recovery.md) for API/CLI procedures, required
independent recovery material and post-restore identity/audit reconciliation.
Scheduled retention, topology-changing recovery and independent external-component
backup remain separate scope. See validation.md for current evidence.

## Execution priority

Deliver fixed-roster Raft HA first, using the existing standalone service as
the baseline. Follow the [release plan](release-plan.md) for replication,
failover, quorum safety, routing, restart and cluster-wide key lifecycle gates.
Advanced membership and recovery ceremonies are deferred unless they affect
this supported scope. Historical milestone order is not the execution queue.
The broader backlog and evidence below remain intact; this priority change
does not mark any validation gate complete.

This specification tracks engineering work and its acceptance evidence. It is
not a production certification. QA owns final qualification. Existing working
changes must be preserved; development storage formats may change without a
migration promise. Hardware integration and backup implementation are outside
this workstream. Restore and revocation requirements remain documented inputs
to future backup work.

## Delivery rules

Implement one bounded milestone at a time. For each milestone: inspect existing
behavior, implement the change, exercise failure cases, update API contracts and
operator instructions, and record the evidence in `validation.md`. A failed
check returns the milestone to implementation. Do not mark a milestone complete
because code exists or an overnight run ended. Record incomplete items explicitly.
Never record credentials, shares, private keys, bearer tokens or document data in
examples, logs or evidence. Keep all project content vendor-neutral.

## Current checkpoint map

This map summarizes the scoped evidence below; it is not a single final-source
full-suite result. Completed substeps do not close an entire milestone.
The increment notes retain source chronology. Use this map, current operator
runbooks and the explicit `online_actions` list for present availability; an
earlier checkpoint's disabled-state description is historical.

| Milestone | Engineering status | Remaining work |
| --- | --- | --- |
| 1. Logical state and machine authority | Partial; frozen format-2 state and standalone ceremonies passed native/Linux checkpoints; format-3 retained-evidence groundwork is under development | Remaining confidentiality exceptions, deployment gates, repeated interruption qualification and attempt-bound recovery |
| 2. Protected audit delivery | Partial; encrypted persistence, receiver delivery/retention, local denials and lifecycle evidence have scoped checks | Remaining audit policy, failure/delivery and operational gates described below |
| 3. Cluster operations | Rooted authority, signed local ownership, live admission, managed learner startup and explicit three-to-five promotion/joint completion have scoped evidence, including hardened release-process checks | Broader removal/replacement failure qualification, machine-authority epoch integration, deployment gates, remote deployment, routing and capacity qualification |
| 4. Standby key readiness | Fixed-roster modes have native/Linux checkpoints; current-roster rotation after replacement has scoped native and hardened release evidence for both ciphers | Frozen full-library regression passed 377 cases; repeated lifecycle/failure and capacity/deployment gates remain |
| 5. Emergency authorization recovery | Implemented with recorded functional checkpoints | Protected expiry/cancellation delivery depends on audit work; no broader recovery-equivalence claim |
| 6. Monitoring and limits | Private probes, customer latency/cached-state metrics and audit backlog observations have scoped native/Linux checkpoints | Alert delivery, measured thresholds and capacity/recovery measurements |
| 7. User and QA handoff | Maintained alongside each change | Complete runbooks and reproducible gates for every remaining capability; final QA/release approval is separate |

The cluster-runtime increment under validation follows
[the enrolled-service activation design](learner-service-design.md). It requires
durable release evidence and coordinated service/audit/custody attachment;
quarantined provisioning does not satisfy those gates.
The [receipt preparation and recovery API](enrolled-service-receipts.md) retains
the original sealed owners and independent planned bytes. It is a stage toward
activation, not an enabled customer-service or custody path.

Manifest 32 implements explicit `learner-service` startup using the original
sealed owners and a fresh source grant, with shared daemon identity/audit/socket
attachment. Native and hardened Linux process checks cover both ciphers,
configured audit retention during receiver outage, omission refusal and exact-plan
restart. Reservation acquisition now drains accepted work under a writer fence
to avoid racing background audit barriers. Remaining validation gates are explicit
in the activation contract. Learners remain sealed and non-ready.
Startup-deadline, direct learner-channel denial and live ceremony-operator
revocation now also have scoped checks on native and hardened Linux. The permit's
pending-to-active transition is atomic under one lock. External local-audit
delivery and checkpoint recovery now have native and hardened Linux checks for
both ciphers, including receiver outage and restart. Additional
three-voter checks cover a graceful leader stop, higher-term election, continued
learner replication and fresh authorization from the new leader with the original
plan. Remaining
activation/deployment gates, promotion, removal and
replacement remain open.

Use [operations](operations.md) to run the system and [QA handoff](qa-handoff.md)
to reproduce checks. [Validation](validation.md) retains source chronology and
distinguishes native, hardened and SDK evidence.

Manifest 33 adds a separate managed-learner readiness diagnostic, with signed
five-second observations bound to current authority, machine instance, leader
term and an exact logical-state boundary. Unit and full process checks pass on
native and hardened Linux for both storage ciphers. This is a promotion
prerequisite only. Promotion must recollect evidence inside its own proposal
reservation and integrate approvals, joint configuration and custody authority.
Online promotion and removal remain disabled.

Manifest 25 adds the [learner enrollment contract](learner-enrollment.md):
committed target instance/key binding and independently pinned snapshot export
authentication. This is a foundation for unknown-signer bootstrap; fresh learner
installation, runtime opening and live membership remain incomplete.
The subsequent application-validation API checks the authenticated snapshot in
query-only memory, including schema, protected state, exact chain/receipts,
membership/boundary, target possession and configured policy. Quarantined
fresh-root preparation now writes the authenticated encrypted image, fresh
locally owned log and a target-signed preparation receipt, then publishes with
a no-overwrite rename. Complete quarantined preparations now support locked
reconciliation from independent enrollment pins and guarded retry/publication.
Persistent runtime admission and non-founding opening remain the next
installation gate; incomplete preparations are preserved and refused.
Manifest 26 adds receipt-bound local activation challenges and short-lived
authorization from a drained, majority-confirmed leader. Both independently known
and current voter authority must authenticate the issuer. This is evidence for
the next admission step; quarantine and live-membership refusal remain in place.
An authenticated current-snapshot handoff now binds exported state to that exact
grant chain and minimum boundary, using its independently authenticated current
source verifier before SQLite parsing. Consistent current-root candidates can now
be published with original/fresh authorization evidence and recovered on either
side of the no-overwrite rename. They remain quarantined; role-specific runtime
admission and non-founding startup remain open.
Manifest 27 adds a certificate reader for actual mutable application state and a
source-signed logical minimum in version-2 enrollment. It derives current roles
and peer configuration without relaxing generic startup, rejects rollback/forks
and removed identities, and grants no voting or custody ownership. Wiring this
reader into runtime startup and coordinated activation remains open. Internal
state verification is now separate from local-role authorization: authenticated
removal state can be checked while the removed node remains refused by the
public service-observation path. Live removal application and key clearing
remain runtime integration work. An explicit non-serving opening stage now
owns a sealed, cluster-required Store under both real component locks, validating
local cluster/identity policy and retaining quarantine. It exposes no Store,
consensus worker or activation route. Certificate-aware persistent replay now
transfers the held node lock, verifies
log identity/schema and authenticates retained entries/snapshots with an explicit
founding seed. Source minima propagate into staged snapshots and cached reads.
Runtime attachment and controlled release remain the next integration steps.

Manifest 29 adds fresh service authorization and a consistent snapshot refresh
for the already-owned sealed candidate. It retains quarantine, validates current
target membership and preserves locally signed voting state. A cold owned open
can reconcile a log commit followed by an interrupted application copy. This
does not close customer-service attachment, live learner admission or controlled release;
see the [refresh contract](learner-enrollment.md#fresh-service-snapshot-refresh-under-quarantine)
and its scoped validation evidence.

The next runtime step consumes that refreshed owner as a quarantined learner:
the sealed Store and original component locks remain inside its worker, which
can receive authenticated replication but exposes only status and shutdown.
It refuses voting roles, proposals, key readiness and missing quarantine. This
is restricted replication, not customer-service activation or a live membership
commit. See [its operator contract](learner-enrollment.md#quarantined-learner-replication)
and the focused evidence before treating the step as validated.

## Baseline at the start of this workstream

The service has manual quorum unsealing, independent unseal/root/storage keys,
verified unseal rekeying, storage-key rotation, separate human and workload JWT
authorization, persistent identity denials, and an initial fixed-membership
Raft mode. Storage rotation currently requires stale standbys to be manually
unsealed again. Logical metadata and audit protection are incomplete. Initial
Raft tests establish bounded functional behavior, not unrestricted deployment
support. See `sealing.md`, `identity.md`, `raft.md` and `validation.md`.

## Milestone 1: authenticated logical state

Current guard work: mandatory component admission has an engineering checkpoint
(`component-admission.md`). Guard, startup, inspection, standalone and three-voter
workflow checks passed. Native/Linux regression follow-ups exposed optional
conversion and restore-fixture issues; repairs passed affected suites. See
`validation.md` for exact counts, ignored checks and split-source chronology;
this is not a single final-byte full-suite result. Earlier checkpoint results
below describe their original formats. Authorized source quiescence is now
implemented with focused native/Linux engineering checks
(`source-quiescence.md`). Fresh abort inventory, exact-roster approval,
durable readiness, bounded renewal and complete return-decision publication are
implemented. Public-only decision verification checks the signed authority chain
against independent local pins without opening source/capture/output paths; it
establishes no custody or runtime admission by itself.

Local return preparation, exact signed archive planning, resumable delivery,
completion and proof-aware startup are implemented (`source-abort-design.md`).
The native both-cipher workflow and real three-voter delayed-delivery/catch-up
checks passed at recorded checkpoints. Later durability refinements have separate
reruns. The service restarts sealed; completed retries permit legitimate newer
state and a running local service. `Guard::admit` remains genesis-only.

Separately approved terminal retirement is implemented with native validation
(`source-retirement.md`). Format 2 adds a signed selection shared by all markers
and retirement receipts. The first durable selection closes abort; every source
marker must be durable before any terminal guard. Every actual retired guard and
receipt is required for a complete certificate. This does not activate successors.

Attempt-bound exhaustion/compaction and repeated rollover from returned roots
remain open. Successor configuration has scoped checkpoints; local readiness
selection has native/Linux standalone both-cipher checkpoints. Complete-set
authorization has matching scoped checkpoints.
Signed local handoff preparation is under validation; active cutover and runtime
admission remain open.
The [successor configuration contract](source-successor-configuration.md) details
the next stage. Structural root/roster preflight and authenticated staged public
configuration inspection are implemented. Exact full-successor-roster
configuration approval has native both-cipher API/CLI checkpoints. Public
configuration generation has standalone both-cipher and default-cipher
real-voter checkpoints. Local readiness selection/status has native/Linux
standalone both-cipher API/CLI checkpoints. Complete-set authorization has matching
scoped checkpoints.
Signed local handoff preparation has native/Linux standalone both-cipher
checkpoints. Active cutover and runtime admission are implemented under
validation. The [readiness publication protocol](successor-readiness-protocol.md)
defines durable selection, completion, blocker retirement and retry requirements.
Component-local signing/TLS preflight passed the native both-cipher API/CLI
integration. Its signed observation grants no data custody or readiness.
Public generation and authorization also have actual Linux checkpoints; Linux
credential validation is tracked separately in `validation.md`. Local cutover
and runtime successor admission still require deployment qualification.

The shared host-side output helper now preserves uncertain newly created files
when writing or synchronization fails. Three injected native failure/preservation
tests and strict lint passed; see `validation.md`. The lifecycle writers above
use separate evidence-preserving publication. These scoped tests do not close
the physical durability or deployment qualification gates.

Priority: first. Status: partially implemented. Hierarchy version 7 separates
record AEAD, inventory HMAC and index HMAC into independent random purpose keys.
Raft mutations, persisted log entries, snapshots and live logical state now
carry independently provisioned ML-DSA-87 machine signatures. Protected reads
and write planning verify pinned inventories; local and replicated commits bind
their exact resulting state. Snapshot producers/receivers verify the complete
inventory. Exact schema validation precedes head queries. Broader confidentiality
and machine trust rollover remain incomplete. The
[machine rollover design](machine-rollover-design.md) defines the next cold
activation workflow. Transition verification and preparation-only operator
commands passed focused native/Linux checks. Public-only artifact inspection is
implemented and engineering-validated for declared artifacts
(`machine-inspection.md`). Configuration-derived inventory for independently
pinned current components is engineering-validated on native/Linux builds,
including active-node coverage, shared policy framing and counterpart/archive
bindings within the declared pinned scopes. Stopped applied-checkpoint
consistency and signed transition-chain checks passed native/Linux engineering
checks (`stopped-cluster-checkpoint.md`). Fresh signed inspection witnesses
passed native/Linux engineering checks (`inspection-witnesses.md`); they do not fence sources or
claim final preparation. Approved, quarantined byte capture passed native/Linux
engineering qualification
(`quarantined-staging.md`), with original signatures retained and runtime path
admission blocked. Local-audit successor transformation and its component
receipt passed native/Linux engineering checks (`local-audit-transformation.md`).
Version-2 authorization and receiver archive transformation passed native/Linux
engineering checks (`receiver-archive-transformation.md`), preserving received rows,
first requests and retention continuity while rebinding approved authority.
Version-3 service/Raft transformation writers passed native/Linux engineering
checks (`service-state-transformation.md`).
Complete artifact-graph preparation passed native/Linux engineering checks
(`artifact-graph-preparation.md`). It adds exact-roster
approval of every component receipt and a common successor checkpoint, with all
output locks held together. A fresh exact-roster quiescence phase now checks the
complete stopped source/output graph and publishes durable guards and receipts;
focused engineering checks passed. Local abort return and terminal retirement now
have implementations and their own validation scope above. Public successor
configuration inspection, generation and approval now have implementations and
the separate validation checkpoints above. Local readiness selection and retry
have native/Linux standalone both-cipher checkpoints. Complete-set authorization has scoped native/Linux checkpoints. Signed local
handoff preparation is under validation. Active cutover/reconciliation, completion
and runtime successor admission remain unimplemented. The proposed
[source admission contract](source-admission-design.md) requires complete durable
quiescence guards before retirement and a complete readiness set before the
final activation commit; per-directory tombstones alone are insufficient.
The [successor transformation specification](successor-transformation-design.md)
sets the preservation rules, phase receipts, retirement/reconciliation boundary
and implementation order for those remaining steps. Typed reinspection using
only approved captured descriptors passed native/Linux engineering checks;
it does not transform state or grant fresh source custody. Separate transformation
authorization now binds the complete output graph and exact old/new machine
rosters. Its first writer preserves local delivery/queue state while rebinding
approved authority and advancing the signed revision. Outputs remain quarantined;
service/Raft transformation has engineering qualification. Retirement has native
checkpoints; local successor readiness selection has native/Linux standalone checks
and complete-set authorization has matching scoped checks. Signed local handoff
preparation is under validation; active cutover/admission remain unimplemented.
External audit delivery has its
own implementation and remaining-work status under Milestone 2.
The remaining implementation design is in `logical-state-design.md`;
`visible-state.md` inventories current plaintext fields, exception candidates and
confidentiality acceptance gates. Persisted profile JSON has been replaced with
immutable definition fingerprints with native/Linux and both hardened SDK
qualification (`profile-persistence.md`),
without changing catalog/history behavior. Protected record format 2 (engineering-qualified) uses opaque keyed tenant/key
locators and encrypted fixed-width lifecycle state. It encrypts
key metadata and private material together, authenticates disabled status and
verifies a keyed public-key uniqueness index. An authenticated full key inventory
detects row omission and commits with record mutations. Integrity now covers the
other logical tables; their remaining confidentiality requirements below remain
incomplete. Replay of a previously valid entire inventory is outside this
protection without independent monotonic state. Use fresh disposable development
state for incompatible formats; preserve existing directories containing keys.
No in-place migration is supplied. The full-inventory scan needs capacity
qualification.

Protect key metadata and lifecycle flags, profile definitions, identity denials,
authorization-policy state and audit payloads against unnoticed modification;
encrypt sensitive contents before SQLite or Raft persistence. Cover SQLite
journals, replicated commands, snapshots and compaction artifacts. Public
bootstrap identifiers, consensus indexes and routing indexes need an explicit,
minimal exception inventory. Indexed identifiers can leak access patterns;
document that boundary rather than claiming database-wide confidentiality.

Use established AEAD implementations and independent purpose keys in the
existing hierarchy. Bind each protected value to its database, record identity,
purpose, format and key version. Authentication must precede authorization or
use of a protected value. Include disabled/deleted state and detect omitted or
substituted state with authenticated manifests or an equivalent reviewed design.
Account for every encryption and rotate all protected classes atomically.

Sealed authentication and denial checks require a deliberate design: protect
early admission with trusted local policy and fail closed for operations needing
unavailable protected state. Do not weaken revocation to make unsealing easier.
Bound pre-unseal event buffering and explain its durability limits. Whole-store
rollback by an attacker controlling every persisted copy is outside the current
trust boundary without an independent checkpoint.

Acceptance: both storage ciphers; missing, changed and substituted records;
tenant/database swaps; disable/re-enable tampering; denial removal; rotation
and restart; malformed encrypted state; sealed admission; interrupted commits;
no sensitive markers in database, journal, Raft log or snapshot. Preserve the
six-SDK API behavior and explicitly document any storage reset requirement.

## Milestone 2: protected audit delivery

Priority: follows the logical-state format. Status: partially implemented. The
audit-envelope library, recipient provisioning, offline decryption and runtime
encrypted persistence with pinned recipient/cipher policy are available.
The durable encrypted receiver archive library is implemented and tested
independently, with a TLS receiver daemon and bounded
one-attempt client. The source has explicit checkpoint provisioning, contiguous
pending reads and atomic receipt/cursor commits through its signed transaction
path. An explicitly configured sequential publisher connects the transport with
bounded retry scheduling and shutdown drain. Pending event/byte quotas,
acknowledged-prefix pruning, retained-tail bounds, conservative readiness
headroom and private backlog/age status are implemented. Local HTTP-denial outbox integration passed native, Linux, hardened standalone
and both six-SDK storage-mode checks, with explicit per-node
provisioning and a memory-only fallback; see `local-denial-audit.md`. Explicit seal/shutdown shared-audit failures now have reserved local exact
evidence with durable aggregate degradation, validated by both hardened
storage-mode matrices and forced fallback smokes; see
`lifecycle-audit.md`. Peer observations and automatic fault, stale-keyring and
prepared-unseal clearing now use this collector and passed native/Linux and
both hardened six-SDK gates; see
`automatic-observations.md`. Abrupt kills and failures before observation retain
explicit evidence limits. Receiver
retention is implemented, with focused/native/Linux/hardened standalone checks
and both retention-enabled six-SDK storage-mode matrices passed. Its operator procedures are in
`audit-receiver-retention.md` and acceptance requirements in
`audit-receiver-retention-design.md`. See `audit-outbox.md`,
`audit-publisher.md`, `audit-delivery-design.md` and `audit-receiver.md`.
Customer key mutations now pair successful completion
events with their key/inventory transaction; transport timeouts still require
reconciliation and do not establish rollback. See `audit.md` and `audit-delivery-design.md`.

Define a versioned event schema with event ID, node/cluster identity, operation,
actor classification, outcome, timestamp and ordering information. Redact
credentials and secret inputs at the producer. Include rejected authentication,
authorization, rate-limit and overload events without allowing unauthenticated
traffic to exhaust storage. Distinguish local denials from committed mutations.

Provide a bounded durable outbox and authenticated external delivery with retry,
backoff and deduplication. Completion events for committed mutations must enter
the outbox in the same transaction. Expose backlog, delivery failures and last
acknowledgement. Specify fail-closed behavior when the configured durable audit
requirement cannot be satisfied. Never report delivery merely because an event
was queued. Protect event integrity and ordering; a hash chain alone does not
prevent a privileged attacker from truncating an entire suffix.

Acceptance: collector outage, duplicate acknowledgements, reconnect/restart,
queue-full behavior, malformed replies, identity failures, mutation/audit
atomicity and redaction checks. Document collector setup, retention ownership,
alert thresholds and how operators reconcile a delivery gap.

### Resolved audit sequencing regression

Concurrent leader audit delivery previously invalidated standby audit planning,
resetting unseal progress and exhausting the operator request budget. Bounded
replanning did not resolve it and was removed. The
[leader-planned peer audit protocol](peer-audit.md) now encrypts authenticated
standby intents over an ephemeral ML-KEM channel, serializes planning with leader
operations and confirms exact committed references. Unknown outcomes are never
automatically replayed. The concurrent-write, full-outbox and lost-confirmation
regressions pass, as do native/Linux suites and both hardened six-SDK matrices,
including the previously failing restarted-standby gate. Each matrix observed
one shared seal confirmation failure backed by exact durable local evidence,
with no buffered fallbacks. This closes that regression, not the remaining audit
or cluster operations milestones. See the final peer audit checkpoint in
`validation.md`.

## Milestone 3: cluster operations

Priority: after persistent-format decisions. Status: partial. Complete
configuration validation and authenticated applied configuration persistence have
scoped native/Linux checkpoints. Online administrative transitions remain
specified and unavailable.

The [online membership contract](cluster-membership-design.md) refines durable
membership authority, learner promotion, joint-state restart, lost-voter
replacement, machine-trust integration, receipts and routing. Runtime membership
is still fixed; this contract is not an available join/remove interface.
The [rooted authority specification](membership-authority-design.md) defines
bootstrap provisioning, membership/key-epoch composition and the effective views
that runtime, public inspection and cold transformation must share.
Public-only founding-document preparation and pinned verification now have
scoped native library/CLI checks. Their [operator procedure](founding-authority.md)
does not install runtime authority. Optional fixed-roster startup and inspection
now consume the root under focused validation. Manifest 13 adds the separately
persisted root-derived current view and a private human-status membership read
API; only revision zero is accepted. Online revision handling remains open.
Offline deterministic transition planning now computes learner, explicit joint
and exit configurations using the consensus library. The identity layer has an
explicit membership-admin role and an in-memory intent approval collector.
These do not enable online changes; public rooted successor verification is available, while its live installation
and transactional apply/replay/transport paths remain open. Manifest 15 persists
the canonical rooted chain under signed inventory, requires exact root/view
agreement and fences ordinary SQL authority changes. Manifest 16 adds the
atomic library application engine with term-bound entries, signed receipts and
completion audit, plus speculative model preparation and retry reconciliation.
Live worker, replay/snapshot, coordinator and transport integration remain open.
See [application contract](membership-application.md) and
[membership planning](membership-planning.md).

Add authenticated, audited online learner admission, catch-up, promotion and
voter removal using the consensus library's membership protocol. Serialize
membership changes and validate quorum safety. Preserve cluster identity,
certificate authorization and committed membership over restart; configuration
files must not silently redefine voters. Support replacement of a lost voter
without reusing its identity or deleting surviving voting state.

Manifest 28 implements [signed local voting metadata](raft-hard-state.md) under a
dedicated machine purpose, bound to application admission and manifest. Genesis,
Ready/LightReady writes, learner preparation/recovery, inspection and stopped
machine transformation use the signed format. Writers reject term/commit
regression and a second vote in the same term. Existing-state verification occurs
before mutable log startup and refuses missing/unsigned/altered values without
repair. Scoped validation is recorded separately; complete-checkpoint rollback
and the remaining live membership/operational gates are not closed by signatures.

Provide leader discovery and a documented gateway routing contract. If request
forwarding is added, preserve identity/audience checks, bound loops and timeouts,
and never retry an uncertain mutation as a fresh operation. Provide stable
operation receipts or idempotency semantics before automatic mutation retries.
Replace the small full-state planning limit with a documented capacity model
and measurements before claiming larger workloads.

Acceptance: three/five voters, partitioned old leader, learner restart, lagging
node, interrupted membership change, rolling restart, lost-voter replacement,
certificate overlap, stale policy, snapshot catch-up and uncertain response.
Document bootstrap, join, remove, replace, routing and loss-of-quorum procedures.

## Milestone 4: standby key readiness

Priority: cluster availability. Status: fixed-roster operator modes and their
ceremonies are implemented with scoped native/Linux functional checkpoints.
Removed-node integration depends on milestone 3. Capacity and deployment gates
remain separate. See [validation](validation.md) for exact source snapshots,
counts and the failed concurrent run retained alongside successful serial runs.

Storage rotation defaults to `manual-only`. Explicit `availability` binds an
ascending, unique set of trusted recipients before approvals, excluding the
initiating node. Every selected recipient must already be unsealed and prepare
successfully; failures never silently reduce the approved set. Explicit
`compromise-recovery` transfers no keys. Excluded or stale peers require a
current human quorum to reopen. Neither maintenance preparation mode itself authorizes automatic unlocking.
Opt-in centralized custody separately authorizes admitted voting members,
including restarted nodes, while a warm authorized holder remains.

The immutable intent binds the complete proposed purpose-key ring, current and
proposed hierarchy, database/cipher, authority, roster, leader context, approval
policy and expiry. Current-share approvals and live operator authorization are
checked before transfer and commitment. Rekey also requires replacement-share
quorum verification. Unseal/root keys are not distributed or retained as storage
keys. Committed receipt, hierarchy, protected inventory and completion audit
share one durable transaction.

Completion returns a receipt and exact excluded nodes; it does not prove target
adoption. Signed peer controls and the bounded saved-intent outcome API/CLI
separate preparation, commitment, adoption, retirement, supersession and unknown
observations. The latest 32 committed generations are retained. Lost replies,
missing history or unreachable targets never imply rollback. Historical lookup
can work while sealed with a human status credential.

Scoped checks cover both ciphers and three/five voters, obsolete-share rejection,
failed recipients, audit rollback, disconnected replies, leadership loss during
preparation and after commit, cancellation and manual recovery. Concurrent cluster
suites exceeded deadlines on the two-CPU colocated guest; serial checks passed
without changing production deadlines. This is functional evidence, not load
qualification or proof that an offline/compromised host erased keys.

Use [operator procedures](key-maintenance-outcomes.md), the
[distribution contract](standby-key-distribution-design.md),
[peer boundary](peer-key-preparation.md) and [QA handoff](qa-handoff.md).
Remaining acceptance work includes removed-node authorization under mutable
membership, deployment recovery and measured capacity limits.

## Milestone 5: emergency authorization recovery

Priority: recovery safety. Status: implemented and functionally validated. The
local opt-in ceremony binds policy and verification-key hashes, requires the
current share quorum, uses an expiring one-purpose grant, preserves seal state
and denials, and commits a bounded durable receipt with policy publication and
completion audit. See `authorization-recovery.md`. Expiry and audit-unavailable
cancellation use redacted process events pending protected external delivery.
Native, Linux, CLI, three-process lockout/replay and hardened service-process
checks passed; see `validation.md`. This milestone does not complete the
logical-state protection or external-audit milestones.

Provide a separate local-only, explicitly enabled quorum ceremony for loss of
identity-provider/admin access. Possessing one operator token must not bypass
normal authorization. Bind approvals to an expiring recovery intent and current
hierarchy generation. Issue only a narrow, short-lived, single-purpose recovery
authorization; never a permanent unrestricted credential. Record start, expiry,
cancel and completion, and invalidate active sessions after relevant rekeying.
Explain that share possession alone does not prove distinct people participated.

Acceptance: disabled provider, expired approvals, duplicate custodian/share,
rekey during recovery, restart, replay, rate limit, scope escalation, concurrent
ceremonies and recovery cancellation. Provide a custodian runbook and a drill
that can be performed without customer keys or plaintext.

## Milestone 6: health, monitoring and operational limits

Priority: can proceed alongside other milestones. Status: partially implemented.
Private bounded liveness/readiness, fixed health counters, customer HTTP outcomes
and latency buckets, cached verified-state row/byte counts, and audit backlog
observations have scoped native/Linux checkpoints. Scrapes do not acquire the
database mutex or make quorum/identity-provider calls. See `monitoring.md` for
cache age, failure, saturation and reset semantics. These are diagnostics, not
persistent security evidence. Alert delivery, deployment thresholds and measured
capacity/recovery qualification remain.

Separate process liveness from customer-serving readiness. A sealed node, stale
keyring, follower, faulted node or leader without a fresh majority confirmation
must not be reported customer-ready. Keep probes bounded and avoid consuming
ceremony rate limits. Expose only non-secret bounded diagnostic fields on the
private operator plane. Keep the customer socket free of operator information.

Document metric meaning, collector permissions, readiness routing, overload
behavior, clock requirements, rotation thresholds and incident actions. Avoid
unbounded labels containing tenant/key/subject/request identifiers. Define
latency, state-size, audit backlog and recovery-time measurement procedures;
report observed bounds rather than inventing service objectives.

Acceptance: sealed startup, successful unseal, explicit seal, stale keys,
minority partition, leader transition, slow storage, queue saturation and graceful
shutdown. Verify probes cannot turn an unhealthy service into a healthy one.

## Milestone 7: user and QA handoff

Priority: continuous; required for every completed milestone. Status: partially
implemented. `operations.md` provides navigation and normal operating guidance;
`qa-handoff.md` supplies reproducible checks and current boundaries. Each later
milestone must extend those instructions with its own procedures and evidence.

Provide a navigation page linking installation/configuration, human custodian
workflow, workload identity setup, API/profile selection, cluster operations,
monitoring and troubleshooting. Every command must identify where to run it,
the required role, expected result and recovery action. Keep development-only
shortcuts separate from normal operation. Synchronize both OpenAPI contracts,
CLI help, SDK guidance and configuration examples when affected.

QA receives a reproducible environment description, exact test commands,
expected failures, known limits and artifact locations. Exercise both storage
ciphers and all six SDKs when the data/API contracts change. Include restart,
partition, process-kill and corrupted-state scenarios where relevant. Independent
security review and final release approval are separate QA/release gates.

## Deferred product decisions

General-purpose secret engines, dynamic credential issuance and leases, PKI,
hardware integrations and extended backup orchestration require separate scope.
The scoped application backup/restore workflow is documented in backup-recovery.md. Privacy
work must first define which parties can see plaintext, keys, digests and
metadata. Client-local processing and customer-held keys do not by themselves
constitute formal zero-knowledge proofs. Do not claim these future capabilities
until they are implemented and validated.

## Pending membership approval increment

[Pending collections](membership-approvals.md) and a short all-source worker
fence have scoped native/Linux checkpoints (120 checks on each platform). Context capture requires
verified rooted state and a majority-confirmed drained leader. Node-local human
approvals bind that exact context, are revalidated, and are audited before
publication. No live configuration proposal or commit route is enabled. Final
writer fencing around proposal construction, runtime apply/replay/snapshot,
effective transport publication and learner admission remain required.
The [durable authorization generation](identity.md#durable-authorization-generation)
now has focused native/Linux checkpoints (50 checks each). It rejects old approvals
following remote administrative round trips even when the intermediate denial
was not observed. Final live proposal authorization must use this generation at
the commit fence; the remaining runtime integration is still required.

The [durable membership owner](membership-owner.md) now verifies the exact owned
committed log before applying chain, configuration, head, receipt and completion
audit in one transaction. Publication follows canonical reconciliation with the
consensus library, and rejects stale or cross-owner tokens. Focused native and
Linux selections each passed 23 checks. This closes the owner boundary only;
final proposal authorization, live effective authority through startup/replay/
snapshots, dynamic transport and learner admission remain required. Local outcome
lookup is separate from majority-consistent operator reconciliation.

The [live-authorized preparation scope](membership-preparation.md) now refreshes
identity state, derives assertions from the real collection and builds the
packet in an isolated model under the all-source fence. The packet must match
the exact reserved term/index, and custody/identity/expiry are rechecked before
and after the coordinator callback. Server audit limits cannot be overridden by
the request. A focused native real-voter check covers successful preparation,
blocked local/peer writes, model-only rollback, incomplete quorum, wrong term,
missing joining-machine possession, audit-capacity refusal and stale approvals
after an unobserved disable/enable interval. This is not submission: the worker
must still consume the reservation in its future proposal action, and all live
effective-authority, transport and learner requirements remain open.


## Guarded worker submission increment

The [worker submission boundary](membership-submission.md) now consumes the same
one-shot reservation used during preparation. It requires unchanged leadership
and exact canonical entry coordinates, validates without persisting speculative
application state, rechecks live shared identity/custody state immediately before
proposing and verifies an exact local append before reporting acceptance. Normal
proposal sources stay fenced while configuration application is pending.
That checkpoint preserved fixed-runtime refusal. Manifest 30 now permits only
`admit-learner`, using the server-owned collection, target possession and the
same one-shot reservation. The operator commit route reports attempted proposal
acceptance, while protected receipt lookup requires a fresh majority read.
Learner transport is restricted to replication acknowledgements, and leadership
transfer selects voters. Other membership actions and customer-service activation
remain guarded. See [submission and uncertainty](membership-submission.md).


## Rooted storage replay increment

The [storage restart/replay/snapshot path](rooted-storage-replay.md) verifies
committed effective authority and receipts, carries a private rooted verifier
through retained configuration entries, and preserves signed membership across
compaction and owner reopen. Older retained snapshots cannot replace newer
applied membership. Snapshot payloads are authenticated with already trusted
keys before staging; unknown newer signers still require a separate rooted
state-transfer protocol. The actual audit envelope and transition are checked
against retained receipts, including on idempotent application retry.

This advances storage integration, not daemon live authority. The runtime's fixed
transport guard remains, alongside missing effective service/database-planner
views, dynamic senders/connection closure, role enforcement, fresh learner
ownership/state transfer/catch-up, removed-member drain/key clearing and operator
commit/outcome reconciliation. No new persistent schema or capsule wire format
is introduced.

## Attached effective-authority planning increment

The [application planning path](effective-planning.md) now obtains an immutable
public verifier from the live storage owner, validates its pinned database
snapshot and retains the same view through speculative transition/audit signing.
Proposal signing and worker admission revalidate current permissions; committed
ordinary entries use historical authority. Invalid local proposal authorization
refuses the request without faulting consensus. Replacement attachment validates
against the new owner and pins recipient/cipher without requiring the stopped
previous owner. The verification pointer is separate from the application mutex
so standby observations can read under their existing application fence.

Focused native checks cover derived-authority reads, stale views, learner write
denial, signer retirement/history, callback reentrancy and closed-owner refusal,
plus ordinary real-voter restart/failover, worker lifetime and standby controls.
Initial service opening, ceremony/status admission, effective transport/control
channels, role enforcement, new senders/stale connection closure, learner
ownership/state transfer/catch-up and removed-member drain/key clearing remain
open. No operator commit route, runtime override, schema or wire-format change is
introduced. This advances milestone 3 without completing it.


## Peer RPC authority prerequisites

Promotion now grants the nine nonce-bound peer audit and key-preparation/control
purposes alongside versioned write/membership grants. Rooted manifest 18 binds
founding compatibility independently of current membership. See
[the contract](peer-rpc-authority.md). All 18 selected native checks and strict
all-target lint passed. Dynamic transport, current control-channel authority,
learner ownership/bootstrap and removed-member handling remain incomplete.
Runtime refusal guards and the operator commit route remain disabled.

The next transport increment follows [live peer authority publication](live-peer-authority-design.md):
separate storage and live-network publication, reconcile canonical consensus state,
and share one role/trust/descriptor view across all peer channels. This is an
implementation contract, not an enabled join workflow.


## Live peer publication and transport admission increment

The [live peer authority contract](live-peer-authority-design.md) now has an
owner-published immutable view distinct from the storage verification cache.
Startup and snapshot reconciliation require exact canonical configuration
agreement. Owned configuration publication updates live authority only after
its durable token and current index have been verified. Incoming sessions,
queued Raft messages and existing outbound queues revalidate the captured view;
public receivers cannot retain voting ownership.

That checkpoint was partial transport integration and did not enable operator
commit. Subsequent increments connected dynamic senders, effective control
signatures, quarantined learner ownership and manifest-30 admission. Initial
customer-service activation and removed-member key/service teardown remain open.


## Peer-audit effective authority increment

Peer audit now derives target descriptors and signing/verification trust from the
same owned live capture. A shared committed-authority digest binds challenge,
intent, KEM/AEAD context and response. Superseded captures and owner closure refuse
fresh exchanges. Blocking audit work revalidates after database-lock/model
capture and before commit; a membership transition also conflicts with the
model's signed version/head. Manifest 19 marks this internal protocol change.
See [peer audit](peer-audit.md#committed-authority-binding).

Key-preparation/control intent and custody authorization still require effective
view integration. Dynamic sender creation, learner ownership and transfer,
initial effective opening and removed-member service/key teardown remain open.
No operator membership commit route or runtime admission override is enabled.


## Captured maintenance authority and custody updates

Maintenance proposals retain owned authority and select current stable voters;
learners are excluded and joint configurations refuse maintenance. The receiving
preparation/control paths use effective-trust signatures. Challenge registration,
staging after decode and control retirement recheck the capture and predecessor
under the application fence, with database acquisition before that fence and
majority waits outside it. See [the custody contract](peer-key-preparation.md).

Outgoing control/preparation peer/trust selection and complete shared-authority
transcript binding remain open, as do historical pending-key adoption across
membership changes, dynamic sender creation, learner bootstrap and removed-member
service/key teardown. Manifest 19 is unchanged by this internal admission step;
no customer API fields change and no membership runtime guard is lifted.


## Preparation/control captured transport and transcript increment

Preparation/control source batches, target descriptors, signatures, confirmations
and I/O now use captured effective authority. Local control has the same boundary
as remote control. All preparation/control transcript phases bind the shared
committed authority digest, and preparation confirmations require a context
belonging to that capture. Incoming blocking work retains the exact TLS-admission
view. Manifest 20 marks the internal protocol change; customer/SDK fields are
unchanged. See [the transcript contract](peer-key-preparation.md#authority-bound-transcript).

Historical pending-key adoption/control across membership changes, dynamic
consensus sender creation, effective opening, learner bootstrap/state transfer
and removed-member service/key teardown remain incomplete. No runtime membership
guard or operator commit-route refusal is removed by this increment.


## Historical maintenance and fenced adoption increment

Current control participants and transcript authority are now separate from the
old intent's commitment. Exact authenticated retained receipts establish historical
outcomes after voter/trust changes. Old-authority intents without receipts yield
unknown without retirement or activation. Local adoption requires current local
voter eligibility plus the exact current policy/retained receipt, target,
predecessor, lease/custody and complete candidate checks. Resident reconciliation
pins its read only after taking the owner fence, preventing stale-view installation.
Manifest 21 marks this authorization policy; message domains remain v2 and
customer/SDK fields are unchanged. See [the historical contract](peer-key-preparation.md#historical-commit-and-current-membership).

Synthetic rooted changes exercise this authorization with a real committed rotation
and staged candidate; they do not change a live consensus roster or install keys
in a service. Dynamic consensus senders, effective opening, learner bootstrap and
removed-member service/key teardown remain open. All runtime membership guards
remain enforced; this does not complete milestones 3/4 or the full roadmap.


## Dynamic consensus sender checkpoint

Consensus sender queues now follow the exact owner-published authority instance.
Adding a permitted peer creates a bounded sender; replacing authority aborts old
workers and closes their sockets and queues. Suspension and owner closure clear
all senders. Outbound messages still require current peer roles, descriptors and
TLS pins. Each peer retains eight queued packets and all peers share the existing
frame-byte budget. Hostname resolution is separately bounded, including cancelled
blocking lookups. Cancelled packets attempt failure notification through the
bounded consensus event channel and return their byte permits.

A synthetic publication test uses real pinned TLS to exercise adding a peer,
retiring old queues, successful snapshot reporting, queued snapshot cancellation,
suspension recovery and owner closure. This does not authorize a live membership
change. Initial service opening, learner bootstrap/state transfer/promotion,
removed-member service/key teardown and operator outcome reconciliation remain
incomplete. Runtime membership refusal guards remain enforced.


## Current membership observation and ceremony checkpoint

Local membership status projects complete verified committed authority instead
of assuming the founding voter roster. It requires the exact current owner view
and a read pinned after the owner fence. A learner can obtain a read-only local
observation; it gains no voter RPC, signing, ceremony or resident-key rights.
Approval-context capture requires current local voter authority and a matching
application read. Manifest 22 pins this policy. Existing live membership refusal
guards and the absent operator commit route remain.

The focused model test commits signed learner admission/removal through the
storage-owner backend, checks the publication gap and superseded observations,
verifies learner status without voter RPC authority, and rejects corrupted receipt
inventories. Its learner-local publication is synthetic. It does not create a
learner service, exercise live reconfiguration or complete milestones 3/4. See
[operator status semantics](raft.md#current-local-membership-observation) and
[QA procedures](qa-handoff.md#current-membership-observation-and-approval-context).


## Root-aware opening checkpoint

Manifest 23 adds an independently rooted read-only opening path, pre-attachment
write/unseal refusal, current local-role/key-possession checks, and verified
effective transport descriptors for existing provisioned founding members.
Independent identity snapshots use the opening verifier before attachment and
the current owner verifier afterward, including state attested by an authorized
successor key that the founding verifier alone does not recognize. Owner closure
does not authorize fallback to an old opening cache.

The new cases exercise both ciphers and three/five-voter source stores, wrong
root/scope/cipher/profile configuration without rewriting the checked files,
partial/unrelated versus exact committed verification trust, active-key/role
checks, signed-authority cache tampering, and a removed local identity with
otherwise valid retained history. A real TLS startup case reopens an existing
voter from backend-applied signed successor state, attaches current authority,
and remains non-serving without a majority. This is not live reconfiguration.

Fresh learner ownership/rooted snapshot bootstrap/transfer/promotion, new-member
full startup, removed-member runtime service/key clearing, and consistent operator
submission/outcome reconciliation remain open. Runtime membership refusal guards
and the absent operator commit route remain. Other roadmap milestones are still
incomplete; this checkpoint is not a release qualification.


## Application-owner binding checkpoint

Manifest 24 binds store attachment to the exact opened application file and
verified service-admission instance. Equivalent credentials or copied signed
contents do not authorize a different root. Same-owner retry preserves custody;
new-owner attachment retires old custody before exposing peer callbacks. Failure
after the database switches owners stops the new owner, fault-seals and clears
resident keys. Public verification handles retain no voting owner.

This closes the explicit local attachment-identity gap. It does not enroll fresh
learners, authorize live membership entries, clear removed-member runtime keys or
complete milestones 3/4. Read [the attachment contract](raft.md#application-owner-binding)
and [QA procedures](qa-handoff.md#application-owner-binding). Other roadmap gates
and independent release qualification remain open.

## Manifest 34 promotion release-process checkpoint

The explicit `promote-learners` operation expands three voters to five using
joint consensus and requires separate `complete-promotion` approval. Both managed
learners must provide fresh signed observations under the exact submission
reservation. Observations are bound into version-2 membership revisions and
checked against the predecessor head during atomic application. Proposal
acceptance revalidates freshness. The planning, rooted revision and replica
application tests pass. The hardened release-process workflow passed for both
ciphers, covering joint restart, manual unseal, leader-only customer admission,
promoted-leader failover and restart through a locally known promoted source. The second variant
requires a source absent from the target's original enrollment. Debug-profile
deadline failures remain recorded; this checkpoint does not establish production
capacity or a whole-tree default/all-feature suite pass. Removal and replacement
remain disabled.

The [promotion runbook](learner-promotion.md) covers candidate preparation,
separate approval ceremonies, uncertainty, restart and manual unseal behavior.

Repeated immutable public-history verification now has an eight-entry exact-byte
and root-pin cache. It stores no live peer admission, operator credential or key
custody. Current owner, role, approval, nonce, deadline and submission checks
remain separate. Capacity and wider operational failure qualification remain open.


## Manifest 35 removal and replacement increment

The implementation now includes typed learner removal, five-to-three voter
removal and one-voter replacement with explicit joint completions. Revision
format 3 binds the actual shared audit sequence and derives exact cluster-owned
historical revocations. Independent machine retirement and local archive clocks
remain separate. Local self-removal closes the owner before persistence and
prevents republishing; a fully authenticated terminal snapshot closes a worker
and drains accepted private work before resident-key clearing.

Focused native owner tests pass, including corrupted-snapshot refusal and
logical-progress/fork checks. Native and hardened release daemon/CLI checks pass both ciphers for five-to-three removal,
offline learner removal and lost-voter replacement with manual unseal and
replacement-leader signing. The same hardened image passed 38 focused library
cases and five CLI unit cases. Updated-roster rotation, shared delivery across
changed signer rosters and broader deployment gates remain open. This increment does not close the cluster milestone. See
[the operator procedure and acceptance gates](member-removal.md).


## Membership-aware storage rotation and shared delivery increment

The native replacement workflow now rotates storage using exactly the current
committed roster, refuses a removed recipient before quorum collection, checks
adoption by all current voters, hands leadership to the replacement and reconciles
the original maintenance receipt there. Customer signing remains available with
the original key. Both storage ciphers passed.

Shared event-origin verification now comes from the exact authenticated source
read snapshot. Current delivery rights remain independently provisioned; the
local audit context is unchanged. A combined native outage case passed both
ciphers with an independently preapproved receiver producer policy, verified
backlog status, delivery/receipt persistence and an authenticated contiguous
archive containing old and new event origins forwarded by the replacement.
The current hardened image passed this combined scenario for both ciphers,
21 selected library cases and five CLI unit cases. Source fingerprints and exact
results are in [validation](validation.md). The full native all-feature library
run is still active; it is not recorded as a full-suite pass.

This is a scoped local publisher/rotation checkpoint, not completion of audit or
cluster operations. General producer-policy changes on existing receiver archives
still need the separately authorized transformation/activation workflow and its
qualification. Membership does not silently grant external permissions. Broader
remote deployment, routing, chain capacity/compaction, lost-majority recovery and
operational policy gates remain as specified above.


## Activated-successor capture increment

Completed successor admission now has a separate historical evidence verifier
for approved quarantined captures. Live runtime admission retains physical
custody checks and refuses historical input. Native both-cipher reconstruction
passes with all original paths unavailable, and missing captured completion
refuses without fallback to restored originals. See [validation](validation.md)
and [the operator contract](activated-capture.md) for the bounded evidence.

The standalone second-rollover gate now carries this genuine second-epoch
capture through transformation, preservation, source quiescence, retirement and
successor activation, then verifies customer operations, audit delivery and sealed
restart. Both ciphers passed natively and in the frozen hardened Linux image. Capture
alone does not satisfy that gate. Repeated abort/return, attempt bounds and rooted
membership/machine-authority integration also remain open.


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

## Returned-root capture and subsequent ceremony increment

The implementation now includes historical verification of completed local
return plans, execution/completion, exact archived metadata and signed logical
root bindings. Runtime admission retains physical custody checks. The subsequent
ceremony preserves authenticated return metadata as immutable baseline evidence;
it must reject new or changed records. The expanded native scenario includes a
complete subsequent rollover, customer signing, sealed restart and audit delivery.
The complete native scenario passed both ciphers in **120.96 s** after the
recorded path-binding, fixture-placement and retained-record corrections. Strict
all-target lint passed; the fresh hardened Linux image passed the same workflow
in **135.65 s**, the activated-successor regression in **203.73 s**, and five CLI
checks. The frozen optimized native library regression passed **377 cases** in
**749.06 s**; later repeated-return changes require their own validation. See [the operator contract](returned-capture.md) and
[validation](validation.md). Capture alone does not close this gate. Repeated
abort/return, bounded history, rooted cluster epochs and the broader roadmap
remain open.
