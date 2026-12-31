# Atomic membership application engine

Status: the SQLite preparation/application engine and signed outcome receipts
are implemented as library components, with a verified
[durable storage-owner application/publication boundary](membership-owner.md).
The separate [operator workflow](membership-submission.md) now authorizes only
`admit-learner`, with owned transport publication after commitment. This engine
alone never authorizes a proposal. Other role changes remain guarded.

Development manifest 16 adds membership receipts to signed inventory and binds
the Raft term in each successor boundary. Approval assertions also retain the
credential fingerprint, enabling later revocation checks without retaining a
bearer token. Use fresh development stores. Older successor-chain/receipt
formats are not migrated or silently adopted.

The current manifest 27 also requires the protected authorization generation
and membership intent version 2. Preparation and committed application compare
the intent generation with verified state. Older development stores and intents
are rejected; use fresh stores and preserve existing valuable state.

## Preparation contract

`Prepared::prepare_in_model` requires a pinned transaction on an isolated
speculative database copy. The caller must obtain assertions from the live
membership-admin collector and hold the final fence shared by every ordinary
SQL source. Discard or roll back the model after an error; never publish its
speculative mutations. The eventual live coordinator must establish current
leadership, fresh majority, log position, authorization, expiry and joining-node
readiness before proposing the packet.

Preparation verifies the independent root pin, stored canonical chain, exact
view/configuration, signed logical head and complete receipt inventory. It binds
the current identity-policy digest and hierarchy generation. The seal epoch is
a leader-local lifecycle coordinate checked by the live collector/coordinator,
not a requirement that followers have identical resident unseal sessions. Normal writes may
continue during human approval collection, but the final application predecessor
is selected only under the writer fence.

The engine constructs an encrypted, signed replicated completion audit naming
the original operation and intent. It applies the proposed chain, current view,
complete configuration, receipt and audit in the model and signs the resulting
logical-state transition. The state sequence remains application version plus
two. Preparation uses verified effective trust rather than assuming that startup
keys describe every later permission.

## Committed-entry contract

The prepared packet occupies the context of a canonical `ConfChangeV2`.
Verification rejects another entry type, altered term/index, noncanonical
encoding, unexpected outer context or a configuration change different from the
approved plan. The signed successor boundary names the exact term and applied
index. A packet cannot be copied into a different term as a fresh proposal.

`Prepared::apply_committed_in` requires the caller to establish Raft commitment
and own the surrounding SQLite transaction. It does not establish consensus,
commit the owner's transaction or publish a live authority view. A receipt
returned by this method is staged: publish it only after the owner commits.

Within an internal savepoint the engine updates:

- The complete applied configuration and its boundary.
- The canonical rooted chain and exact resulting current view.
- The application version/applied index and signed logical head.
- One retained operation receipt and one encrypted completion audit.

Any failure rolls back the savepoint, including failure after authority rows or
receipt insertion. Outer commit failure still leaves the operation unpublished.
The caller must preserve this error/commit distinction when replying to an
operator or updating the in-memory Raft configuration and transport view.

The completion envelope must match pinned cipher/recipient policy, its exact
audit allocator sequence and the signed audit digest. Admission honors the
existing outbox capacity policy. Verification also checks retained shared audit
events against the next effective trust, so a retirement cannot invalidate
retained audit history. This scan is bounded to the existing maximum queue and
retention budgets. Other local component/log/snapshot frontiers still require
their respective verified captures before live admission.

## Outcomes and retries

The receipt binds the original operation ID, intent, candidate and signed record
digests, root, revision, term, application boundary, audit sequence/digest,
predecessor stamp and semantic request digest. Receipt data participates in the
resulting signed inventory. The request digest omits the resulting head itself
to avoid a self-referential hash cycle.

Reapplying the same committed packet returns the retained matching receipt
without advancing state or appending another audit event. Another outcome under
the same operation ID is refused. Rooted chains also reject operation-ID reuse.
Ordinary replicated SQL cannot create or modify membership receipts.

`retained_outcome` reads verified locally committed state. A missing receipt for
an existing rooted record is corruption and is refused, even after a newly signed
head. Absence of an unknown operation is not proof that a mutation rolled back
or that another node has no outcome. The future operator route must perform a
majority synchronization and report its consistency level before an operator
decides whether to retry. Do not rebuild an uncertain request as a fresh mutation.

## Remaining live integration

The [attached application planner](effective-planning.md) now retains a consistent
owner-verified view for reads and speculative writes, with current-authority
proposal revalidation and historical committed-entry verification. It does not
enable live membership or transport publication.

The [rooted storage path](rooted-storage-replay.md) now verifies persisted
authority, configuration log history and snapshots without reconstructing a
founding roster. Daemon runtime admission and peer publication remain guarded.

The [live preparation scope](membership-preparation.md) now connects a current
server-owned collection, verified application capture and exact reserved log
position. Its callback does not yet submit a live configuration change.

The [guarded worker submission path](membership-submission.md) uses the same
preparation scope and consumes its reservation once. Fixed-runtime refusal
remains in place, and acceptance is distinct from a committed outcome receipt.

The [node-local pending collector](membership-approvals.md) and short context
capture fence now exist. Use the implemented durable authorization generation when wiring final
authorization to that writer fence and the current Raft leader before proposal. Dispatch verified committed configuration entries into
this engine, then reconcile Raft progress only after durable commit. Replay and
snapshot admission must use the same rooted effective trust and receipt checks.
Publish immutable live views and close stale connections after commitment;
removed local members must drain customer admission and clear resident keys.
Joining nodes require rooted possession/ownership and fresh catch-up checks.

Until all these paths agree, the service retains its genesis/fixed-roster and
normal-entry refusals. Library tests of the engine do not establish a functioning
online membership API, independent human signatures, Byzantine consensus,
rollback prevention, capacity limits or production readiness.
