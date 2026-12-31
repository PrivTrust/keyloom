# Receiver retention operations

Status: implemented with native/Linux, hardened standalone, and both six-SDK
storage-mode functional checks passed. See [validation evidence](validation.md)
for exact scope and remaining operational work. This feature deliberately removes older online audit
evidence; it does not export an archive or create a backup.

## Provisioning and policy

The receiver configuration accepts an optional `retention` object. `null` keeps
the existing fail-closed archive behavior: no rows are pruned automatically.
The `limits.records` and `limits.envelope_bytes` values bound retained envelope
occupancy in either mode. These are logical occupancy limits, not a filesystem
size, journal, snapshot, or secure-erasure guarantee.

An enabled policy has:

| Field | Meaning |
| --- | --- |
| `version` | Exactly `1` for this policy format. |
| `max_prune_records` | Maximum deletions per admission/maintenance transaction, from 1 through 256. |
| `streams` | Explicit admitted streams, sorted by stream name and then numeric node ID, with no duplicates. |
| `streams[].stream` | `local`, `replicated`, or `standalone`. |
| `streams[].node` | `0` for a replicated shared stream; the trusted machine node ID for other streams. |
| `streams[].first_sequence` | Explicit initial sequence, positive and within the signed SQLite integer range. It does not claim earlier evidence exists. |

[The standalone policy example](../config/audit-retention.example.json) can be
placed under `retention` in the normal receiver configuration after setting the
actual source machine node ID. It is a policy object, not a complete receiver
configuration.

A three-node cluster normally admits its three per-node local streams and one
replicated stream. A standalone deployment normally admits its local and
standalone streams. Enumerate only needed streams. At most 129 streams are
allowed, bound by the receiver's source trust set. Policy keys are not arbitrary
request labels, tenant identities, or operator identities.

Provision enough retained capacity for every stream's newest maximum-sized
envelope plus one additional maximum-sized envelope: at least `streams + 1`
records and `(streams + 1) * 65536` envelope bytes. Invalid reserve configurations
are rejected before archive creation. Reserve accounts for envelope admission;
signed continuity/head metadata has a separate fixed size bound.

Initialize a new receiver explicitly with its policy. Archive format 2 pins the
policy, limits, recipient, source trust digest and receiver trust digest in its
external anchor and signed head. Reopening with changed values fails. There is
no online policy/trust rollover or in-place migration. Development resets must
include the source/receiver receipt bindings; do not discard a live receiver's
state merely to regain space. See [receiver setup](audit-receiver.md) and
[source delivery](audit-publisher.md).

## Admission and evidence retention

The receiver accepts new sequences contiguously from each provisioned initial
floor. It retains the newest accepted envelope and original acceptance record
for each stream, even if that stream is idle. This preserves ordinary retries
of a lost receipt because the supported publishers send only one outstanding
event per stream. Replicated order is shared across leaders; local/standalone
order belongs to the configured node.

When a new event would exceed a retained limit, the same transaction removes
eligible oldest records, respecting per-stream prefix order and protected newest
events. It commits the event, pruning floors, exact inventory, lifetime
allocation, rolling pruning summary and signed head together before returning a
receipt. Global record indexes and receipt counters are never based on retained
row count and are never reused. A failed commit returns no receipt and leaves
the prior committed state intact. An uncertain sync can still require retry.

Only the latest pruning summary is retained. Its intervals, removed counts/bytes,
prior-head fingerprint, current policy and resulting inventory are authenticated
by the current signed head. This bounded summary is not a complete historical
log of every cut. Preserve/export checkpoints according to your organization's
evidence policy if a longer independent history is required.

An exact duplicate still retained gets a new request-bound signed receipt with
its original global record index. A pruned request is not acknowledged from its
sequence alone. The receiver sends an independently signed, nonce/request-bound
rejection for unavailable history, initial-floor mismatch, sequence gaps,
conflicts, disallowed streams, capacity, or required maintenance. The source
verifies receiver identity and database binding before reporting the reason.
Rejections cannot advance the source cursor. Sources retain retry/backoff
behavior; these reasons require operator attention rather than automatic reset.
Malformed/unverifiable state or unauthenticated requests get no signed acceptance
or semantic rejection.

## Bounded maintenance

If an admission would require more than `max_prune_records` deletions, its entire
transaction rolls back. Stop the receiver cleanly and run:

`pqc-audit-receiver /absolute/receiver.json --prune`

This performs at most one configured cut toward one maximum-envelope admission
reserve. Repeat explicitly until `statistics.admission_reserve_ready` is true,
then restart the receiver normally, without `--initialize`. Each successful cut
preserves stream tails and increments the signed counter; an already sufficient
reserve is a no-op. Do not delete rows or edit the signed state manually. The
exclusive anchor lock prevents maintenance against a running receiver.

For a verified stopped snapshot without pruning, run:

`pqc-audit-receiver /absolute/receiver.json --status`

Both commands return `statistics` and the exact verified signed `checkpoint`,
including its proof and most recent pruning summary. Protect exported operational
metadata and record its observation time. Neither command initializes missing
state. Initialization, status, and pruning are mutually exclusive modes. Use
`--insecure-development` only in the disposable development environments described
in the normal receiver instructions.

## Monitoring and reconciliation

Periodic receiver diagnostics contain transport statistics and a verified archive
snapshot when its mutex is available; a busy or one-second timed-out snapshot is
reported as null. Only one status worker may remain outstanding, including a
queued or timed-out blocking job; diagnostics cannot accumulate an unbounded
work queue. A timeout does not cancel an in-progress filesystem operation. Archive statistics include retained and
protected occupancy, lifetime allocation, cumulative pruning, per-stream initial
floor/accepted/pruned counts, last cut, and reserve readiness. Capacity and
reconciliation failure counters are process-local, saturating diagnostics and
reset on restart. They are not a durable request audit trail.

Alert on capacity/maintenance rejections, reconciliation errors, absent archive
snapshots, stopped receipt progress and near-limit protected occupancy. A
successfully written rejection response is not a durable acceptance receipt;
transport response counts must not be used as receipt counts.

For a source older than the receiver's retained prefix, stop the affected
publisher and preserve source/receiver state and signed checkpoints. Determine
which evidence and receipts were previously durable, and use a separately
reviewed recovery/reconciliation procedure. Automatic rewind, sequence reset,
receiver reinitialization or cursor edits are not supported repairs. Receiver
retention does not supply backup recovery or detect whole valid-state rollback
when every matching persisted/external checkpoint is controlled by an attacker.
