# Bounded receiver retention design

Status: implemented with bounded functional validation. The receiver now supports explicitly
provisioned retention, protected stream tails, bounded atomic prefix cuts and
request-bound signed rejection replies. See
[operator procedures](audit-receiver-retention.md) for the implemented interface
and [validation evidence](validation.md) for completed checks. The acceptance
gates below define the evidence scope; capacity and operational qualification
remain separate from the completed functional runs.

## Required behavior

Bound archive occupancy without inventing acceptance of an event whose original
content is no longer available for exact deduplication. An authorized retention
cut is an explicit loss of older online audit evidence; it must be distinguishable
from tampering. Receiver retention is independent of source pruning, customer
unsealing, and consensus. Export/backup services are outside this implementation
scope; do not imply that pruning creates an archival copy.

Only explicitly provisioned policy may authorize deletion. Pin a policy version,
count/byte limits, protected-tail requirements, and admitted stream identities
in the receiver's external anchor and signed head. Initial implementation should
use deterministic sequence/count/byte cuts. Wall-clock age alone must not cause
irreversible pruning: clock changes are not independently trusted evidence.

## Stream continuity and retries

Maintain a signed, inventory-covered checkpoint for each admitted stream:
source scope, stream kind, node identity for local streams, highest accepted
sequence, its exact envelope digest/event ID, and the authorized pruned prefix.
Replicated streams retain their shared identity across leader changes. The
admitted stream set must be bounded by provisioned source trust and supported
stream kinds, rather than arbitrary request labels.

Always retain the most recently accepted envelope and its original acceptance
record for every stream. The source publisher permits only one outstanding
event per stream; this protected tail therefore preserves ordinary retries when
a receipt was lost before the source committed it. Before relying on this rule,
verify every supported publisher follows it and include concurrency/rollback
cases in testing. Do not infer source receipt commitment merely because a
receiver sent a reply.

For retained duplicates, compare exact identity/digest and return a newly signed
receipt through the existing authenticated checkpoint protocol. Never allocate a
new logical event for an exact duplicate. For a request below the retained
prefix, return an explicit authenticated continuity/reconciliation failure.
Do not treat a high-water mark as proof that a supplied old envelope matches the
original. Such a failure must not silently reset source sequence, reinitialize a
receiver, or advance a source cursor. A mismatched newest envelope remains a
conflict, even when the sequence number is otherwise valid.

## Atomic pruning

Plan a deterministic oldest-prefix cut subject to the protected newest event for
each stream. Commit deleted rows, per-stream pruning floors, inventory changes,
policy binding, occupancy counters, and signed receiver head atomically. The
head must authenticate the exact retained set and continuity checkpoints after
the cut. A signed pruning record should identify policy version, prior/new
checkpoints, removed count/bytes and affected sequence intervals without event
plaintext. Its own bounded retention and checkpoint coverage need explicit
implementation treatment; a growing unbounded history of pruning records is
not an acceptable substitute for archive growth.

Keep the next global record index and receipt/head counter monotonic and
independent of the retained row count. Never derive a new record index from the
remaining row count after deletion, and never reuse a prior index. Verify
allocator/checkpoint exhaustion before mutation. Pin the initial accepted stream
floor explicitly; accepting the first presented sequence does not establish a
complete history before that sequence. The implementation must define and test
its treatment of gaps rather than silently upgrading a high-water mark into a
contiguous-history claim.

Define a canonical total order for cuts and a fixed work budget per transaction.
Do not perform an unbounded delete/verification task on an HTTP worker. Concurrent
acceptance and pruning must serialize against the same signed head. A failed
commit publishes neither a new receipt nor a partially advanced floor.

Reserve enough capacity for protected stream tails, checkpoint metadata, one
maximum envelope and receipt state. A configuration that cannot satisfy that
reserve must be rejected. If a requested admission still cannot fit without
removing a protected tail, fail closed with a bounded capacity response. Pruning
must not bypass file custody, schema validation, signature checks or inventory
verification. Logical pruning does not guarantee disk shrink or secure erasure
from journals, filesystem snapshots, storage media or older copies.

## Operations and observability

Provision policy before enabling retention. Initial policy changes may require
explicit stopped maintenance; online trust or policy rollover must not be
implied. Expose retained and protected occupancy, authorized pruning floors,
last successful cut, admission failures and reconciliation-required status.
Keep public transport errors coarse and detailed diagnostics bounded. Document
which evidence remains online and the retention owner's responsibilities.

A source presenting an older valid cursor after rollback needs an explicit
reconciliation procedure. The receiver must retain its independent continuity
state and refuse automatic rewind. Loss of the receiver's external checkpoint
or a complete valid-state rollback remains outside the current detection
boundary without independently protected monotonic state.

## Acceptance gates

- Both storage ciphers and all supported stream kinds; repeated leader handover
  preserves replicated-stream continuity and per-node local-stream isolation.
- Lost receipts, receiver/source restarts, duplicate delivery after a cut,
  changed envelope at the same sequence, older source cursor, and concurrent
  streams cannot advance the wrong source checkpoint.
- Protected newest events survive count/byte pressure. Impossible reserve
  configurations fail before serving. Small repeated cuts maintain fixed bounds.
- Missing retained rows or stream checkpoints, altered floors/policy, substituted
  inventory, and interrupted pruning fail validation rather than becoming an
  authorized cut. Inject commit failure and verify exact prior state remains.
- Pruning records and indexes themselves remain bounded; capacity accounting
  includes all retained evidence and continuity metadata.
- Hardened service outage/retry tests, restart after a cut, and both six-SDK
  matrices pass with pruning actually exercised. Marker checks inspect archive,
  journal, checkpoint and log files within a stated observation scope.
- Operator documentation covers policy provisioning, evidence availability,
  alerts, fail-closed capacity, and continuity reconciliation. Validation records
  separate functional correctness from performance/capacity qualification.
