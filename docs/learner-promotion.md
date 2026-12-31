# Promote managed learners

Status: manifest 34 has a scoped hardened-container release-process checkpoint
for both storage ciphers. Debug-profile deadline failures and broader deployment
and capacity qualification remain recorded in [validation](validation.md).
Manifest 35 adds typed removal and replacement; their current qualification
status is tracked in [the member-removal runbook](member-removal.md). Arbitrary
voter changes remain disabled.
Use the [QA reproduction steps](qa-handoff.md#manifest-34-promotion-validation)
to build and run the recorded workflow.

Promotion expands a stable three-voter cluster to five voters. It requires
exactly two admitted learners, both running the managed `learner-service`
workflow with their original application owners attached. They remain sealed
through promotion. Promotion never transfers an unseal key or unlocks storage.

The transition has two separately approved operations: `promote-learners` enters
explicit joint consensus with the original three outgoing voters and five
incoming voters; `complete-promotion` leaves that joint configuration. Joint
consensus requires a majority of both configurations. Completion must be
explicit; connecting a learner or waiting for a timer does not promote it.

## Prepare and approve

Use a currently authorized human membership-admin identity against the current
unsealed leader. Preserve each operation ID and intent digest outside process
memory. Every approval requires a distinct authorized operator and custodian
slot under the pinned policy.

1. Admit and provision the two learners using the
   [enrollment procedure](learner-enrollment.md), then start their managed
   services. The diagnostic `membership-readiness CONFIG NODE_ID` can help
   identify setup problems; its response does not authorize promotion.
2. Export a fresh rooted chain with
   `pqc-control membership-chain CONFIG ROOT_SHA384 NEW_CHAIN`.
3. Prepare the candidate with
   `pqc-control membership-promotion-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE NODE_ID NODE_ID`.
   This verifies the chain, preserves existing transport and machine identities,
   and adds only the voter purposes required by the transition. It does not
   submit a change. Independently review the resulting candidate digest.
4. Start the operation with `membership-start CONFIG CANDIDATE`. Submit each
   approval with `membership-approve CONFIG OPERATION_ID INTENT_SHA384`.
5. Submit with `membership-commit CONFIG OPERATION_ID INTENT_SHA384`, omitting
   the new-learner possession file. The server collects both fresh, signed
   readiness observations inside the same reservation used for proposal
   acceptance. Uploaded or previously serialized diagnostic evidence is not
   accepted in place of those observations.
6. Reconcile using `membership-outcome CONFIG OPERATION_ID INTENT_SHA384`.
   Proposal acceptance is not commitment. Keep the original identifiers on every
   timeout or error; `not_observed` does not prove rollback.

Readiness binds the exact intent, current rooted authority, leader term, target
machine and admitted instance, logical head and reserved application index.
Both observations must agree on the head and manifest and be within their
five-second windows at authorization and proposal acceptance. The observations
are included in the signed durable revision. Replay verifies them at the signed
authorization time rather than expiring already committed history.

## Complete the joint transition

Export a new chain after the joint operation is committed. Prepare the next
candidate with
`pqc-control membership-promotion-complete-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE`.
Repeat the separate start, approval, commit and outcome steps. Completion accepts
only the explicit three-to-five joint configuration; it cannot complete an
arbitrary replacement or removal under this operation name.

Confirm that committed membership reports five incoming voters and an empty
outgoing voter set. Each promoted node still requires its own manual quorum
unseal before it has storage-key custody. A learner remains unable to unseal;
promotion alone must leave `state: sealed` and `key_ready: false`.

After manual unsealing, allow the consensus worker to publish `key_ready` and
use the private readiness probe before routing customer traffic. The customer
API serves the current ready leader; an unsealed follower continues to return
unavailable. Request forwarding remains separate work.

## Leadership handoff and seal reconciliation

The existing leader handoff can select a current voter advertising the matching
storage-key version when the leader becomes sealed. An eligible promoted voter
therefore needs manual unsealing before it can take over customer operations.
Sealed members can continue voting and replication; sealing does not reconstruct
or transfer the unseal key to another member.

Sealing removes resident storage keys before completion auditing. During a
leadership change, the shared completion audit can be unavailable and the seal
request can return an error even though the node is sealed. Preserve the result,
inspect operator status, and reconcile the independently protected local
[lifecycle evidence](lifecycle-audit.md). A local durable fallback is reported
separately and does not turn an unsuccessful shared completion into success.
Provision durable local audit before operating this workflow. Do not infer that
keys remain resident from an error response or blindly repeat an operation.

## Restarts and limits

Retain each node's original enrollment journal, service activation plan and
independent pins. Restart through `learner-service` using that same journal;
never copy another voter's directory or identity. A promoted source must already be a voter in the locally owned, authenticated
history and remain a voter in the source's current extending chain before its
snapshot bytes are opened. A chain supplied only by the new source cannot
authorize its own issuer. If a node was offline before learning that promotion,
restart it through a still-authorized voter it already knows; independent
authority refresh for that offline case remains separate work.

An interrupted joint transition remains joint until an authorized completion
commits. Do not edit configuration files to simulate completion. If a majority
is unavailable, preserve the state and receipts; this workflow cannot fabricate
a quorum or recover from lost-majority failure.
