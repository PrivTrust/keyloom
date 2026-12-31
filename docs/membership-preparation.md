# Live-authorized membership preparation

Status: implemented preparation scope, with focused validation recorded in
[validation](validation.md). Preparation alone does not publish any proposal.
The separate [submission workflow](membership-submission.md) enables only
`admit-learner` after its live checks; other actions remain refused.

`Store::with_membership_preparation` consumes a server-owned approval collection
and candidate, the leadership term captured during collection, and any required
machine possession/retirement proofs. It does not accept serialized human
assertions as authorization. The callback receives an inert prepared packet while
the worker's existing all-source reservation is held.

## Ordering and authority

1. Establish a fresh majority barrier and reserve the drained leader's next log
   position. Normal local and forwarded proposal sources remain fenced.
2. Require the same leadership term and an available, unsealed store. Refresh
   replicated identity policy, denials and authorization generation locally.
3. Capture the rooted candidate context from one pinned application read. Check
   the actual collection's quorum and current distinct operator authorizations.
4. Copy the pinned application database into an isolated in-memory model. Use the
   server's configured audit limits, never caller-selected queue limits.
5. Revalidate the collection and construct the canonical packet in the model.
   Its term and index must exactly equal the reserved position.
6. Check custody epoch, hierarchy generation, identity-manager binding and current
   authorizations immediately before and after the coordinator callback. The
   worker then checks the reservation again before returning success.

The five-second reservation bound includes capture, preparation and the callback.
Expiry, leadership loss, a changed log position, a stale collection, missing
quorum, sealed custody or failed verification returns an error. The isolated
transaction is rolled back on success as well as failure. No application row,
receipt or completion audit is copied back into the live store.

## Coordinator contract and remaining integration

The callback must not publish speculative application state. A packet returned
from the scope is not an admission permit, proof of commitment or permission to
submit after the reservation ends. Serialization preserves the signed proposal
binding, not continued authorization. A later attempt requires another current
fence and revalidation; preserve the original operation ID when diagnosing an
uncertain outcome.

The [guarded submission boundary](membership-submission.md) now consumes the
current reservation in the worker, rechecks its exact position and current
authorization and distinguishes proposal acceptance from durable commitment.
Its supported-action guard permits learner admission with unchanged voters and
continues refusing promotion, removal and replacement. Customer-service
activation and removed-member draining are separate unfinished gates.
Retirement artifacts still require the complete component-frontier capture
protocol. Preparation alone does not prove joining-node ownership, state
transfer, catch-up, independent human signatures or Byzantine consensus.
