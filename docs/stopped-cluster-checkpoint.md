# Consistent stopped cluster checkpoints

Current guarded format: inspection/installation/witness/capture use version 2,
transformation uses version 4 and artifact preparation uses version 2. Earlier
checkpoint evidence describes its original formats. Guarded-format qualification
is in progress; see [mandatory admission](component-admission.md) and
[current validation](validation.md). Existing unguarded data is refused without
automatic migration or deletion.

Status: implemented and engineering-validated on native and Linux builds. This is a preparation
check within `machine-rollover-inventory`, not a live quorum certificate, a
cluster freeze operation or permission to activate a new machine trust epoch.
Runtime trust rollover remains unavailable. See [inspection](machine-inspection.md)
and [remaining activation requirements](machine-rollover-design.md).

## Required evidence

For every Raft scope, configuration-derived inventory requires every active
voter exactly once. While retaining their existing ownership locks, it checks:

- A positive applied index and term, with `applied_index == commit_index ==
  last_index` on each node. Unapplied committed entries and uncommitted suffixes
  both cause refusal; this check never truncates them.
- Identical applied index/term, startup manifest, current trust fingerprint,
  committed JWT policy, logical state version, sequence and digest across voters.
  Election hard terms may differ but cannot precede the applied entry's term.
  Nonzero recorded votes must identify a current voter.
- The current application head matches the accepted signed transitions through
  its claimed applied index. Existing row signatures and an in-range counter
  alone are insufficient.

Each node's `raft_observations` records its verified positions, terms and logical
binding. Successful configuration-derived inspection also emits one
`common_checkpoints` entry per Raft scope, with its exact voter roster and common
applied state. Standalone installations have empty arrays. The ordinary
`machine-rollover-scan` reports per-node observations, but does not require a
common checkpoint and leaves `common_checkpoints` empty. It can describe an
otherwise valid replica that is not ready for staging.

## Transition verification

The scan opens no signing key and never executes SQL retained in a proposal.
An authenticated snapshot provides a verified logical head and state version at
its signed snapshot index. Without a snapshot, the scan reconstructs only the
fixed public bootstrap model: code-owned schema, immutable profile fingerprints,
audit recipient/cipher, and empty initial logical tables. This supported format
starts at logical sequence 2 and state version 0.

From that base it follows retained, authenticated proposals through the applied
index. A SQL proposal advances the expected head only when its expected version
and predecessor stamp match, exactly as in the runtime state machine. A committed
conflicting proposal remains a no-op; barriers and empty leader entries also do
not change logical contents. The computed logical stamp (sequence and digest) and version must match the
current, independently verified application image. A counter moved behind a
state-changing entry cannot make that image describe an earlier applied state.

Historical snapshot contents are checked against their own authenticated state.
They need not carry the latest JWT policy digest: a later, valid committed reload
may follow the snapshot. Current configuration bindings apply to the live
application image, and the transition chain connects it to the snapshot. This
historical verification does not authorize old credentials for live requests.

## Operator sequence

1. Finish or cancel operator ceremonies and stop externally supplied customer
   work, scheduled writes and customer readiness probes through deployment
   controls. Pause separately managed publishers where the deployment supports
   it. Keep process-liveness monitoring separate: readiness and publisher polls
   may commit barriers and move the target checkpoint.
2. With the normal cluster healthy, allow outstanding replication and audit work
   to settle. Check private operator status on every voter for matching applied
   and commit positions. These observations are a diagnostic aid, not a durable
   freeze guarantee or signed activation receipt.
3. Stop every declared service, publisher and receiver cleanly. Preserve current
   configurations, files and ownership anchors. Restarting a stopped service
   requires the normal manual unseal ceremony before customer operations.
4. Run `machine-rollover-inventory` with independently pinned configurations and
   complete current scopes, writing its new report outside component storage
   directories. The tool acquires all declared ownership locks and rechecks
   captured files before releasing them. A concurrent owner, changed file,
   sidecar, missing component or checkpoint mismatch publishes no partial report.
5. Review each common checkpoint together with its captured input fingerprints.
   Do not activate a trust bundle or change live trust files from this report.
   Supported staging, local preparation receipts, retirement and publication
   still need implementation.

The service has no dedicated cluster-quiesce or independent embedded-publisher
pause endpoint yet. Embedded publishers and final lifecycle audit commits can
continue moving the log until shutdown. Matching status readings therefore do
not promise that a busy deployment will pass after stopping; a refusal is valid
and must not be bypassed. Coordinated quiescence and fresh preparation receipts
remain implementation work for supported rollover.

The tool currently needs all declared files and their real ownership locks
accessible to one inspection process on supported local storage. It does not
collect remote preparation receipts. Copied files do not prove that a remote
source stopped or retired, and copying another node's state is not a remedy for
a failed checkpoint.

## Refusal and recovery

If a node lags, has an unapplied committed entry or an uncommitted suffix, retain
the inputs, restart with its current configuration and use normal consensus
reconciliation. Then quiesce and stop the complete cluster again. Never edit
`applied`, commit/vote metadata, heads or signatures, remove entries/sidecars, or
rebootstrap an existing signed store to force a passing report. Unknown customer
mutation outcomes require reconciliation rather than blind resubmission.

A head/transition mismatch is an integrity failure. Preserve evidence and
investigate with current trusted configurations; this tool does not repair the
store or choose a preferred replica. Bring missing voters back through normal
startup and replication, or use a separately reviewed recovery procedure. This
tool provides neither lost-voter reconstruction nor membership changes; omitting
voters or shortening the trust roster is not permitted.

Matching stopped images establish consistency of captured state, not freshness
against a live authority or an independent recovery checkpoint. A privileged
rollback of the entire installation and its old trusted configuration remains
outside this guarantee. A fresh, authenticated preparation/approval workflow,
current epoch pins and completion/recovery receipts are still required before
runtime rollover can be enabled. No customer key is decrypted here; manual
unseal, customer-key recovery and both storage-mode SDK checks remain separate
activation gates.
