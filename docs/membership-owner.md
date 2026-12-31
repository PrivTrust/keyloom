# Membership application under the durable storage owner

Status: the durable application/publication path has focused native and Linux
validation. The additional local outcome lookup is validated separately below.
The live runtime permits only `admit-learner` through
[operator submission and outcome lookup](membership-submission.md). Other role
changes remain refused. This component alone does not authorize admission. The
[rooted storage replay path](rooted-storage-replay.md) now preserves committed
authority through owner restart and snapshots; customer-service activation
remains separate from quarantined learner replication.

## Durable entry boundary

A prepared packet alone is insufficient for owner application. The owner parses
the canonical `ConfChangeV2`, verifies the independently pinned rooted state and
complete receipt inventory, and checks its persisted hard-state commit boundary.
The entry index must be committed and its term cannot exceed the stored term.

The exact entry bytes must exist in the owner's durable log. The log capsule is
verified against rooted effective historical trust, including its purpose/index,
cluster scope and local machine owner. A different valid packet at the same index
is refused. Application cannot use a caller's bare claim that an entry committed.
These checks rely on the existing crash-fault consensus and owned-storage trust
model; they are not an independent quorum certificate or Byzantine consensus.

The owner then runs the atomic application engine in its own SQLite transaction.
Chain, current view, complete configuration, signed head, receipt and completion
audit commit together. Failure inside application or at the outer commit returns
no publication token. Prior application state and in-memory membership remain
unchanged. A durably committed log entry may still need replay after application
fails; receipt absence must not be interpreted as consensus rollback.

## Publication ordering

Only successful outer commit creates a non-serializable, non-cloneable publication
token. The token contains the exact committed configuration and boundary, and a
weak reference to the owner. It cannot retain voting ownership after shutdown.

The coordinator must pass the committed change to the consensus library and
compare the resulting complete configuration with the signed result. Membership
sets are compared canonically: the library may return the same voter set in a
different order. Incoming/outgoing voters, learners, next learners and automatic
exit semantics remain part of that comparison.

Publication checks the owner identity, exact applied configuration and its change
index again. A token from another owner or an older configuration cannot replace
current state. Only then is the memory-storage configuration updated and snapshot
work marked necessary. The receipt is returned after successful publication.

The guarded worker dispatch follows this ordering, but existing fixed-runtime
admission remains a prerequisite both before log persistence and before dispatch.
Valid public/model signatures cannot bypass that guard. Unknown integer message
and entry kinds are rejected before generated getters or consensus dispatch.

## Retry and diagnosis

An exact retained-log retry reconciles the matching protected receipt without a
second audit event or application-version advance. A mismatched packet, owner,
term/index binding or Raft result is refused. The retained-outcome reader is the
separate diagnostic path for older outcomes, including when original log entries
have been compacted. `Node::local_membership_outcome` dispatches that read through
the active storage owner, using one pinned state transaction and complete rooted
authority/receipt verification. It does not need retained log bytes or modify
state. A missing or corrupt required receipt is an error, never an absent result.
The method rejects malformed IDs and stopped/faulted nodes; a saturated queue or
five-second reply timeout returns unavailable. Followers can answer, so this is
explicitly a local committed read, not majority synchronization. No network or
operator route is exposed by it. The live operator workflow must still establish
and report its consistency level before using an absent result to decide retry.

If durable application succeeds but publication/reconciliation fails, preserve
all state and the original operation ID. Do not rebuild the operation as a fresh
mutation or delete the receipt. Full live startup/replay integration is still required
before live configuration changes can be enabled. Do not edit peer files, force a
new founding root, copy another voter directory or remove runtime refusal guards.

## Focused acceptance coverage

The owner cases cover three/five voters and both storage ciphers, absent and
uncommitted durable entries, another valid packet at the same position, atomic
SQL and outer-commit failure, exact retry, canonical library reconciliation,
wrong-owner publication and stale tokens. The test fixture explicitly stages the
owned log/commit boundary; it does not establish a live quorum or real human
approval. Existing real-voter tests provide separate fixed-roster regression
coverage. See [validation evidence](validation.md) for exact source and scope.

Final proposal fencing and current operator approvals, rooted effective authority
through restart/replay/snapshots, immutable transport publication and connection
closure, removed-member draining and fresh learner ownership/catch-up remain
integration work. The [membership contract](cluster-membership-design.md) remains
the complete target behavior.
