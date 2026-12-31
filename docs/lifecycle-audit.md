# Local evidence for seal and shutdown audit failures

Status: focused/native/Linux checks, both hardened six-SDK matrices and both
forced-fallback smokes passed. The reproduced standby audit-contention failure
was resolved by [leader-planned peer auditing](peer-audit.md); see
[validation evidence](validation.md) for counts and observed fallback extents.
Both matrices observed one shared seal confirmation failure with an exact durable
local fallback and no buffered fallbacks. The scope is explicit seal requests and
service shutdown when their normal shared audit append is unconfirmed. Peer
transport observations, automatic fault/stale-keyring sealing and cancellation
of prepared keys passed separate engineering qualification in
[automatic observations](automatic-observations.md).

## Safety and evidence order

The service closes admissions, drains the operation gate and clears resident
customer storage keys before attempting this fallback. No customer unseal key,
root key, storage key, or cluster majority is needed for local evidence. It uses
the independently provisioned machine signer and audit recipient described in
[local audit setup](local-denial-audit.md).

For each affected operation:

1. Record a fixed-category counter: operator/seal-audit-failure or
   system/shutdown-audit-failure. No request body, share, key, token or caller
   label enters a counter.
2. If local storage is configured, synchronously resolve the shared retry batch
   and flush the new counters. Periodic and emergency flushes use one retry
   owner, so a new batch cannot overtake an unresolved batch.
3. Verify current signed state/custody and sync it, including when another worker
   already drained the counter. Empty counters alone are not a durability proof.
4. Try to append an immutable encrypted local event containing the operation,
   observation timestamp, key-cleared state, operator/system classification,
   shared-audit-unconfirmed reason, and optional authorized caller ID. Actor
   information is encrypted before file persistence. The envelope supplies its
   own unique event ID, node/scope binding and local stream sequence.

The shared append may have committed before an uncertain failure. The fallback
therefore reports that shared confirmation failed, not that a shared record is
certainly absent. Exact local records and aggregate counters describe overlapping
evidence; do not add their counts to infer distinct operations.

## Evidence extents

The process emits a bounded structured diagnostic with `local_fallback` and
`local_fallback_durable`. This does not assert external receiver delivery.

| Extent | Meaning |
| --- | --- |
| `exact` | An encrypted operation record was committed and synced locally. Its local sequence and event ID are returned in the diagnostic. |
| `aggregate` | A signed, synced count summary is confirmed. Exact append capacity or another exact-record step was unavailable/uncertain. This is lower-detail evidence, without per-operation actor attribution. |
| `buffered` | The incident remains in bounded process memory/retry state, or local evidence cannot currently be verified/synced. Durability is not claimed. |
| `memory-only` | Local audit storage was not configured. Only bounded memory counters and the process diagnostic are available. |
| `keys-not-cleared` | The internal recording precondition failed. No key-cleared record or counter is issued by this call. |

Only `exact` and `aggregate` have `local_fallback_durable: true`. Counts saturate
and mark lower bounds; the total diagnostic count also flags overflow across
otherwise unsaturated categories. Aggregation windows overlap and do not provide
individual-request ordering or distinct-person approval evidence.

The legacy `audit_durable: false` diagnostic still denotes the unconfirmed shared
audit. `shared_audit_durable: false` now makes that scope explicit. A local exact
or aggregate fallback can be durable at the same time. These fields are process
observations; the independently signed local state and recipient-verifiable
envelope are the persistent evidence.

## Reserved capacity and pressure

Local file policy format 2 reserves up to four maximum envelopes for lifecycle
records. Ordinary aggregate freezing stops below both the event and byte
reserve. With default limits, the reserve is four events / 262144 envelope bytes.
Smaller custom limits derive the largest reserve that still leaves capacity for
one ordinary maximum event where limits permit it, up to four. Very small
queues can have zero reserve and no maximum-envelope admission guarantee.
The policy and private statistics expose the effective reserve.

Critical records can consume this space. If exact capacity is exhausted, the
fixed-cardinality summary continues to coalesce counts without creating another
event row. A failed/uncertain exact append claims only the aggregate evidence
that can be reverified and synced. A failed aggregate flush retains its exact
retry batch plus new counters in bounded memory. It does not silently initialize
or repair invalid state.

File format 2 and the cluster's shared local-audit policy differ from earlier
development files. Use fresh development local/source/cluster state and receiver
bindings where required; do not edit old cursors, anchors or signatures to force
an upgrade. No migration is supplied in this pre-release workstream.

## Operator behavior and recovery

Seal still returns an unavailable response when its shared completion audit is
unconfirmed, even if the keys were cleared and local evidence persisted. Verify
the private status and review the structured diagnostic. Do not infer that a
failed HTTP response left the service unsealed. Shutdown also clears keys before
attempting fallback recording. Local I/O can delay the response or final process
exit after keys are already cleared; a request deadline does not cancel an
in-progress filesystem operation.

A receiver outage does not prevent a configured local commit. Pending encrypted
records and count summaries resume delivery when the same receiver returns or
when the service restarts with the same verified local state. The final local
flush happens after HTTP drainage and the shutdown callback. There is no promise
that every shutdown record reaches the receiver before process exit.

Without local configuration, or during a persistent local I/O failure, evidence
can be lost on process failure. Preserve the directory and diagnostics and follow
[local interrupted-write recovery](local-denial-audit.md); do not reset sequence
or database identity. Whole valid-state rollback and physical storage erasure
remain outside these guarantees. Receiver retention can intentionally remove old
evidence; see [retention operations](audit-receiver-retention.md).

## Verification and QA

Focused tests cover both storage ciphers, exact records under ordinary queue
pressure, reserve exhaustion, durable aggregate degradation, old-batch retry
ordering, corrupted state after counter drainage, restart, encrypted actor data,
and key removal when both audit paths fail. The integration test starts with an
unsealed keyring and verifies seal/shutdown fallback records using recipient keys
held only by the test reader.

The reproducible hardened test is `sdk/tests/run_lifecycle_audit_smoke.py` using
the normal test image, service/control binary paths and hardening flags in
[QA handoff](qa-handoff.md). It provisions a one-event shared queue, stops the
receiver, fills that queue, requests seal, and shuts down. It requires exact local
evidence for both failures, independently verifies/decrypts the envelopes, then
restarts the same receiver and service and checks those exact envelopes were
externally accepted. Run it for both `KEYLOOM_STORAGE_CIPHER` values.

The six-SDK matrix separately reports shared seal-audit failures and local exact,
aggregate or buffered extents. Configured healthy-fixture runs reject buffered
lifecycle fallbacks. These checks do not establish a complete audit trail for
all automatic fault paths or production capacity. Record actual results in
[validation evidence](validation.md).
