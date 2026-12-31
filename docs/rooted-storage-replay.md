# Rooted storage restart, replay and snapshots

Status: storage-owner integration is implemented with focused validation recorded
in [validation](validation.md). Owned canonical reconciliation remains required
before publishing transport. Manifest 30 connects this storage path to
[supported live learner admission](membership-submission.md); promotion,
removal and customer-service activation remain guarded.

## Pinned application authority

Startup and owned authority transitions verify the independently pinned founding document, complete rooted
chain, current membership/configuration, protected receipts and signed logical
head together. Rooted storage uses the resulting historical verification trust;
unrooted storage retains its exact fixed-roster requirement. Startup also checks
the loaded identity-policy digest against committed state. Missing authority or
receipt rows are not reconstructed from configuration files.

An immutable storage-authority cache retains the verified trust and a bounded
SHA-384 binding of the complete authority/view/chain/receipt rows. Ordinary reads
and application check that binding plus the signed logical inventory and rooted
application counters. A fresh inventory signature cannot authorize different
authority rows. Repeated key-readiness checks therefore do not reconstruct and
reverify the full authority chain in the consensus loop.

The cache changes only after successful owner application commit or verified
snapshot installation. Failed commits preserve the prior cache. It is internal
storage verification, not live peer or voting authorization. The verified head
is reused within each pinned observation rather than scanning its inventory twice.
Normal SQL still cannot modify founding authority, the membership view/chain,
configuration or receipts. Application changes use the verified historical trust
for proposal-transition checks and preserve the existing version/order guards.

## Retained log verification

The owner authenticates each log capsule's purpose, index, cluster and local
machine owner before decoding it. Normal entries retain their signature checks.
A configuration entry must be canonical and match its signed term/index.

For an already applied configuration entry, its revision must agree with rooted
history and the entire prepared frame must match the protected outcome receipt.
The signed transition and encrypted completion-audit envelope are verified,
including the actual audit digest, sequence, origin and time binding. Replacing
an outer audit value while retaining another valid revision is refused on retry
as well as retained-log verification.

For an entry beyond the application boundary, a private replay cursor verifies
the rooted successor and prepared frame before using its historical trust to
check subsequent retained bytes. This cursor publishes nothing and writes no
application state. It does not establish that the configuration committed. The
consensus engine and durable application owner must still establish commitment
and verify the actual application predecessor, policy/generation and mutations
before applying an entry. An uncommitted log suffix cannot become live authority
merely because its signatures verify.

## Snapshot boundary

Compaction requires memory membership to equal signed application membership.
The snapshot preserves the complete configuration, rooted chain and receipts.
Signing checks the local key against the verified current purpose permissions;
the original founding key file alone cannot authorize new snapshots after that
key has been retired.

Snapshot capsules are authenticated using already verified local historical trust
before their SQLite payload is staged. Staging validates the complete rooted
state, schema, logical version and metadata/configuration agreement. A newer
authority in the payload must also authorize that exact outer snapshot signer
and index; prior local trust cannot bypass a newly verified retirement. A newer
snapshot must extend the locally observed membership history. Installation
rechecks that extension and refuses older applied state, lower logical sequence
or a different signed head at the same sequence.

An older retained snapshot can still be verified at restart without replacing
newer application state. The final memory configuration comes from verified
application state, never from an older snapshot or the founding peer list.

A snapshot signed by a machine not yet represented in local verified trust is
refused. Bootstrapping newer snapshot signers requires the future independently
rooted authority/state-transfer protocol; there is no unsigned-payload trust
discovery fallback in this component.

## Operational limits and remaining integration

This increment changes no persistent schema or capsule wire format. Existing
development-format requirements still apply. Preserve valuable directories and
do not delete state, edit peer lists or replace the root pin to force startup.
Storage-owner tests can reopen a synthetic committed learner configuration and
verify its snapshot while daemon transport admission deliberately refuses it.
That is not evidence of an available online membership operation or a live
configuration quorum.

The native snapshot-catch-up workload has shown an intermittent audit-commit
availability failure before transfer; an isolated rerun passed with unchanged
deadlines. Keep that observation in QA/capacity qualification. Passing the owner
models does not establish sustained-load availability or release readiness.

Complete effective live authority still needs initial service opening,
ceremony/status admission, transport/control-channel publication and fresh-message
role enforcement. New senders, stale connection
closure, role enforcement, removed-member admission drain/key clearing, fresh
learner ownership/state transfer/catch-up and majority-consistent operator
receipt reconciliation remain required. The [membership contract](cluster-membership-design.md)
remains the full target behavior.

The [attached planning path](effective-planning.md) now uses the owner-published
verification view for database reads, transition/audit/proposal signing and
ordinary proposal checks. Initial opening, ceremony/status admission and complete
effective transport publication remain separate integration work.
