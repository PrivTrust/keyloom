# Durable rooted authority inventory

Status: development manifest 16 persists the canonical public authority chain
alongside the founding root and format-2 current view. This document describes
that storage foundation, not authorization to mutate it. Current manifest 30
supports only [live learner admission](membership-submission.md); a stored chain
or manually prepared successor is never a proposal permit.

Fresh rooted initialization writes the immutable root, root-derived genesis
view and revision-zero chain in one application transaction. Every initial node
uses the same canonical public bytes. Unrooted state has the same schema but no
authority rows. Use fresh development stores; preserve valuable earlier stores
and their matching binaries. There is no migration or missing-state repair.

## Verification and failure behavior

The `cluster_membership_chain` singleton stores format, revision, independently
pinned root digest, domain-separated chain digest and bounded canonical chain
bytes. Every column participates in the signed logical-state inventory. Reads
require a pinned transaction and reject invalid singleton inventories, types,
lengths, versions, digests, canonical encoding, revision bindings and signatures.

Rooted verification requires the chain's exact founding document to match the
independent stored root and requires its effective view to match every current
view field. A valid chain from another root is not a replacement authority.
Unrooted state cannot silently acquire authority rows. Missing chain state is a
refusal even if the root, view and a newly signed logical head are otherwise
valid. Initialization is not retried to conceal that absence.

Every ordinary replicated SQL source is fenced by the same immutable-authority
comparison. This covers customer work, audit work and identity-policy work, not
just the customer request gate. Deleting or replacing the chain, including with
another cryptographically valid public chain, rolls back the attempted state
transition and leaves the prior application version, applied index and head.
While replicated statements execute, connection authorization denies transaction
controls, savepoints, database attachment/detachment and pragmas. Statements
cannot end the owner transaction before the authority comparisons run; the
owner restores its normal connection policy before committing or rolling back.

Snapshots and public stopped inspection include this inventory through signed
state/schema verification. Synthetic genesis reconstruction derives the empty
chain from the immutable root; it never copies an arbitrary later revision into
genesis. Existing retained runtime policy continues to reject non-genesis views
and non-normal entries.

## Current boundary and next integration

The storage verifier can check a valid successor chain against an exactly
matching view. That capability alone does not authorize runtime consumption.
Normal SQL cannot install either record, and runtime still refuses a non-genesis
view even if its offline signatures are valid.

The [node-local pending collector](membership-approvals.md) now exists. Before
enabling online changes, integrate its final authorization and a durable
authorization-change watermark with a serialized configuration-entry path.
Apply chain, current view,
complete configuration, operation receipt and completion audit at one signed
application boundary. Replay and snapshots must use the same candidate effective
trust, with root verification before accepting an unfamiliar signing key. Publish
the new live view only after durable commit and ownership checks. Joining nodes
need a rooted admission artifact, possession and local ownership before opening
application state; do not bypass the existing startup preflight to admit them.

This inventory is not an independent monotonic witness and does not prevent
restoring every copy of state to an older valid point. It does not establish
Byzantine consensus, secure erasure or production qualification. See
[public successor verification](membership-successors.md) and the
[online transition contract](cluster-membership-design.md).
