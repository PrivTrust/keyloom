# Pending membership approvals

Status: node-local collection is implemented. Validation evidence is recorded in
[validation](validation.md). These commands do not change a running cluster.
Manifest 30 introduced live admission through
[the commit and outcome workflow](membership-submission.md). Manifest 34 adds
[explicit three-to-five promotion and completion](learner-promotion.md), currently
validated by its scoped checkpoints. Manifest 35 implements
[removal and replacement](member-removal.md), with scoped native and hardened process checkpoints. Preserve the
independently pinned founding document and bootstrap artifacts; the current
roster comes from verified committed membership.

## Requirements and data boundaries

Use the separate private Unix operator socket on the current leader. The node
must be unsealed, have an independently pinned founding authority and have a
loaded identity policy matching protected cluster state. Static development
credentials and workload credentials cannot use these routes.

Every participant needs a configured human `membership-admin` role, a custodian
slot, a valid purpose-bound human JWT and the configured MFA evidence. The
founding authority sets the minimum number of distinct approvers; this is
independent of the unseal threshold. Starting a session does not count as an
approval. One operator, subject, credential or custodian slot cannot count twice.
These are authenticated server observations, not independent human signatures
or proof that separate accounts represent separate people.

Only public candidate descriptors, configuration, public machine verification
keys, hashes and approval metadata enter this API. Do not supply customer
plaintext, storage keys, unseal shares or private machine credentials. Bearer
tokens are authenticated but not retained in pending state or audit records;
the collector retains authorization metadata and credential fingerprints.

## Prepare and review

A deployment administrator prepares a public successor candidate using the
[successor procedure](membership-successors.md). Review its exact target,
root pin, predecessor and digest independently. A candidate file is a proposal,
not permission to contact a joining node or install a new roster.

Build the operator client with `--features operator-cli`. Run these commands on
the leader host using its normal operator configuration. Each approving operator
must use their own configuration and JWT file. Replace the uppercase arguments
with the reviewed file paths and the exact identifiers returned by the server:

```sh
pqc-control membership-start OPERATOR_CONFIG CANDIDATE_FILE
pqc-control membership-pending OPERATOR_CONFIG
pqc-control membership-approve OPERATOR_CONFIG OPERATION_ID INTENT_SHA384
pqc-control membership-cancel OPERATOR_CONFIG OPERATION_ID INTENT_SHA384
```

`membership-start` returns a random operation ID, the complete intent and its
digest. It binds the candidate, cluster/root, membership revision, predecessor
configuration, machine-key epoch, protected identity policy, hierarchy generation,
local seal epoch and expiry. The server captures these coordinates from verified
state; a client cannot supply its own coordinates or pre-counted assertions.

Before approving, each custodian reviews that exact intent and candidate. Repeat
`membership-approve` with the same ID and digest using each distinct custodian's
credentials. Success increments `approval_count`. A duplicate or mismatched
approval returns a conflict. Ordinary writes may continue between approvals.

`approval_quorum_met: true` means enough observations were collected.
`commit_available` also requires local validity and a supported action. It is
only an eligibility observation: final live authorization, the target possession
proof and a current leader reservation remain necessary. `online_actions` lists
`admit-learner` for rooted clusters; the availability flag is not a general
permission to change roles. Do not install candidate files, edit peer lists,
copy another node's state or bypass startup refusals.

## Expiry, failure and cancellation

Only one pending collection exists on a node. Its maximum lifetime is ten minutes,
bounded by both a monotonic local timer and the signed intent's wall-clock expiry.
Credential expiry, revocation, verification-key or policy changes, hierarchy or
seal-epoch changes, leadership-term changes and verified membership changes
invalidate approval reuse. Renewing a token does not refresh an existing approval;
start a new intent and collect fresh approvals after invalidation.
Observed invalidation is permanent for that local collection. The protected
[authorization generation](identity.md#durable-authorization-generation) also
invalidates old approvals after remote disable/enable intervals missed between
synchronizations. Membership intent version 2 includes `authorization_generation`;
a fresh collection is required after it advances. The current development cluster
format is manifest 30 and requires fresh stores; no migration is supplied.

Pending collections are in memory. They do not survive restart or transfer to a
new leader. An old node's collection cannot be approved on another node. Because
start and approval never propose a configuration change, they remain distinct
from a later commit attempt. Once submission is attempted, losing pending memory
does not erase its possible outcome. Keep the original operation ID and digest
and use the protected outcome lookup after restart or leadership change.

`membership-pending` reads local memory without making a fresh quorum call. Its
`snapshot` is `node_local_pending`; `locally_valid` reflects local checks only.
The stated authorization freshness is `not_revalidated_against_consensus`.
Use it for diagnosis, not as a final authorization or cluster-wide outcome.
A minority node may show stale diagnostic state. Collection mutations require
the current leader and protected audit persistence. Start and approval capture
a fresh verified context; cancellation can close an already invalid intent.

Start, approval, cancellation and replacement of an invalid collection first
persist a protected encrypted audit event. If persistence fails, the requested
collection change is not published. An error can still mean an audit was committed
but the response or subsequent validation failed; inspect local pending state
before retrying. A replacement first records invalidation of its predecessor.
If the later start fails, the invalid predecessor may already have been cleared.

An authorized membership administrator can cancel using the exact operation ID
and intent digest. Cancellation before submission clears an inert collection;
after submission it closes only local tracking. It cannot undo a proposal or
committed change. An invalid collection remains visible until explicitly
cancelled, replaced after audited invalidation, or lost on restart. Failure to
record cancellation or invalidation leaves it retained and unusable. Customer
operations do not depend on keeping the approving humans logged in.

## Short capture fence

Before capturing approval coordinates, the worker requires a majority-confirmed
barrier and a drained current leader in the same term. It reserves the next log
position for at most five seconds. Local normal proposals, follower-forwarded
proposals and peer audit writes all meet this worker gate. Existing in-flight
log work must finish before acquisition. A second fence cannot replace the owner.
The caller must complete capture and recheck the same reservation; expiry,
leadership loss or log-position change refuses the captured result. Errors and
unwinding release the reservation, with bounded expiry as a queue-failure fallback.

This fence currently protects context capture. It does not authorize a membership
proposal, commit the application engine, freeze an entire human ceremony, or
prove independent operator approval. Submission uses its own fresh reservation
for preparation and proposal acceptance; a human ceremony does not hold the
writer fence while people review and approve.

## API and recovery actions

| Method and private route | Input | Expected result | On failure |
| --- | --- | --- | --- |
| `GET /v1/system/cluster/membership/pending` | Human membership-admin JWT | Local pending diagnostics or `pending: null` | Check identity and private socket; do not infer cluster-wide absence |
| `POST /v1/system/cluster/membership/start` | `candidate` public document | New inert intent with zero approvals | Check leader, unseal state, root/policy binding and existing collection |
| `POST /v1/system/cluster/membership/approve` | `operation_id`, `intent_sha384` | One distinct observed approval | Check exact intent, expiry, roles, revocation and duplicate custodian |
| `POST /v1/system/cluster/membership/cancel` | `operation_id`, `intent_sha384` | `pending: null` after protected audit | Preserve identifiers, restore quorum/audit availability and inspect before retry |
| `POST /v1/system/cluster/membership/commit` | Original selection and target `possession` proof | HTTP 202 with accepted coordinates or `outcome_unknown`; never commitment | Look up the original operation; do not blindly resubmit |
| `POST /v1/system/cluster/membership/outcome` | Original selection | Majority-synchronized protected receipt or `not_observed` | Absence is not rollback; retain identifiers for diagnosis |

Start bodies are bounded to 266240 bytes; approval and cancellation bodies to
1024 bytes; commit bodies to 65536 bytes and outcome bodies to 1024 bytes.
Mutations and outcome lookup share one bounded membership worker, so overload is refused
instead of queuing more ceremonies. General private-plane rate and request limits
also apply. Status does not acquire the mutation worker or hold the pending mutex
while storage or consensus work runs. See the [operator contract](operator-openapi.json)
for the machine-readable schemas and error responses.
