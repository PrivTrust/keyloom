# Verify a rooted membership successor

Status: public-only candidate preparation and rooted revision-chain verification
are available. They do not install authority, admit a node, apply a configuration
entry or prove that a database transaction committed. Only the separate
[live admission workflow](membership-submission.md) can authorize and propose a
supported change; public verification never substitutes for its live checks.

Development manifest 16 uses a format-2 membership view. It binds the effective
machine-trust digest and the authorizing revision-record digest in addition to
the founding root, predecessor, configuration, member descriptors and retired
IDs. Genesis has no authorizing revision. Use fresh disposable development
state and newly prepared public roots; do not edit old stores or rewrite their
markers. Preserve valuable state and its matching older binaries.

## Public operator commands

Use the host-side `pqc-control` with `operator-cli`. Standard client memory
protections apply. No bearer token, running service, custodian share, machine
signing secret, database or TLS private-key file is opened by these commands.

1. Prepare and independently review the [founding document](founding-authority.md)
   and its root digest. All members must use the same approved anchor.
2. Run `pqc-control membership-chain-initialize ROOT ROOT_SHA384 NEW_CHAIN`.
   This creates a canonical public chain with no successors. It does not
   initialize application state.
3. Run `pqc-control membership-chain-verify CHAIN ROOT_SHA384`. Always obtain
   the expected root digest independently; a digest read from the same untrusted
   chain is not an independent pin.
4. Prepare a [transition plan](membership-planning.md) against the verified
   predecessor configuration and retirement inventory. Create a proposal JSON
   with `version: 1`, the complete `plan`, complete resulting `members`, and
   complete resulting `active_keys` public trust document.
5. Run `pqc-control membership-successor-prepare CHAIN ROOT_SHA384 PROPOSAL NEW_CANDIDATE`.
   Independently review the resulting candidate and `candidate_sha384`.
6. Run `pqc-control membership-successor-verify CHAIN ROOT_SHA384 CANDIDATE CANDIDATE_SHA384`.

Outputs must be new files and use mode 0600. Existing files and symlinks are
refused. Verification accepts only canonical generated output; edit proposal
input and prepare a new candidate rather than editing an output. Summaries say
`runtime_authorization: "none"`; they do not assert live installation or a
current operational quorum. There is no operator command to fabricate human
approvals or finalize a signed live revision.

## Descriptor and permission rules

Every descriptor contains `node_id`, `role` (`voter` or `learner`), `address`,
`server_name`, sorted `certificate_sha384` pins, and `machine_key_id`. Complete
configuration determines roles: an outgoing or deferred outgoing voter remains
a voter until joint exit. Active public keys must match the complete member set,
be canonical and active, preserve existing per-purpose start bounds, and carry
explicit purposes. New keys cannot supply their own historical bounds.

New learners require fresh node IDs, keys, endpoints and certificate pins. IDs,
keys, pins and endpoints retired by this rooted chain cannot be reintroduced.
Their descriptor also requires an immutable `admission_instance_id`: 32 lowercase
hexadecimal characters, unique among active instances. The enrollment
`prepare_instance` Rust API can generate the binding without creating storage.
Existing descriptors and key material cannot be changed as a side effect of
admission, promotion or removal. Separate transport/key policy transitions and voter demotion with historical
permission preservation remain future integration work.

Learner purposes are exactly `raft-entry`, `raft-hard-state`, `state-manifest`, `snapshot`,
`local-audit`, `local-audit-state`, `audit-event`, and `membership-possession`.
Promotion adds `replicated-mutation`, `membership-transition` and the explicit
[peer audit/key-preparation RPC purposes](peer-rpc-authority.md). It does not grant
unrelated external delivery, receiver or machine-transition authority.
The verifier derives grant starts from the applied boundary: Raft/snapshot index,
state-manifest sequence, membership revision or application version as appropriate.
Versioned grants cannot authorize coordinates before their start. Nonce-bound
peer RPC grants explicitly start at sequence zero and require fresh intent/
challenge binding and current authority; they do not use a Raft index as their
sequence. Retiring the key preserves start bounds and adds finite end bounds.
It does not grant receiver, delivery, installation or machine-trust rollover
powers. Existing voters preserve their explicit permissions. A new learner's
possession proof uses its dedicated membership-possession purpose and binds the
exact candidate. Possession cannot authorize admission.

## Rooted revision verification

A signed revision binds the candidate, its predecessor/root, membership revision,
machine-key epoch, exact human intent and assertions, decision time, complete
application boundary, possession proof and purpose-specific retirement frontiers.
Authorization must come from a current predecessor voter with explicit
membership-transition permission. A newly admitted key cannot authorize itself.
Membership revisions cannot silently change machine-key epochs.

The intent must bind the complete proposed active authority digest and current
state coordinates. Assertions count distinct operator IDs, subject digests and
custodian slots, meet the predecessor's approval threshold, name the exact
intent, and remain valid at the recorded decision time. These are trusted-server
observations protected by a machine signature, not independently signed human
proofs, identity-provider attestations or proof of distinct physical people.
Live authorization must still come from the collector under the final commit
fence; an arbitrary caller-provided assertion list is not an online approval.

Revision format 3 signs the applied configuration index, Raft term, application
version, state sequence, actual shared audit allocator sequence and
completion-audit digest. Verification preserves
`state_sequence == application_version + 2`. These fields bind a claimed
boundary; the public chain alone does not prove its durable commit, audit
delivery or agreement with an independently retained database/snapshot.

Removed keys become inactive in the derived cluster verification context and
retain finite bounds only for cluster-owned historical purposes.
Raft-entry, hard-state and snapshot bounds use the applied index;
state-manifest uses the state sequence; replicated-mutation uses the last
pre-change expected application version (boundary application version minus one);
membership-transition and membership-possession use the revision;
audit-event uses the signed shared audit allocator sequence. Nonce-bound peer
exchanges end at their protocol coordinate zero. Authorization derives this map
from the verified boundary; public verification recomputes it exactly rather
than accepting caller-supplied counters. The receipt and completion audit must
agree with the signed allocator sequence during application verification.

Independent local audit, external delivery and machine-trust contexts remain
separately pinned. Cluster removal does not infer their counters or replace
global machine-key retirement. See [member removal](member-removal.md) for
scope and compromise-recovery limits. Inactive cluster keys cannot
authorize fresh traffic even where historical verification remains possible.

## Limits and remaining work

Documents are bounded to 256 KiB, chains to sixteen revisions, active members
to sixteen, and underlying public trust to 64 keys. The byte bound may be reached
before the revision count. No chain compaction is implemented; preserve evidence
and refuse further changes at a bound. Never discard the root or historical
frontiers merely to fit another revision.

Whole-chain restoration to an older valid copy is not prevented by signatures
alone. Independent monotonic witnesses or external reconciliation remain a
separate recovery requirement. Rooted verification does not establish Byzantine
consensus, historical forward security or secure erasure on a removed machine.

Remaining online work includes verified-state-backed pending operations,
joining-node possession and local ownership, fresh learner catch-up, serialization
with every ordinary SQL source, durable configuration-entry application with
receipt and completion audit, replay/snapshot verification, effective transport
publication and connection-pool retirement. The runtime must not consume an
offline candidate as an installed view before that integrated path is complete.
