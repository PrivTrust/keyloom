# Historical capture of an activated successor

Status: implemented with scoped native and hardened both-cipher validation. This increment extends historical inventory
reconstruction. It does not authorize another runtime activation or complete a
second machine-key rollover. Use the current evidence in [validation](validation.md)
before relying on it operationally.

## Purpose

A completed successor is a legitimate source for a later planned ceremony. Its
active guard has a retained completion chain, rather than a genesis admission.
The stopped live inventory must verify that chain and its present directory
custody. Once the exact inventory is witnessed, approved and copied, historical
reconstruction must use only those captured bytes. Original roots, deployment
files and private credentials may be unavailable at that point.

A historical result is not a fresh source observation. It never grants startup,
voting ownership, customer unseal, retirement or transformation permission.
The capture remains quarantined. A complete subsequent rollover still requires
its own approvals, preservation, source fencing and activation steps.

## Verification boundaries

The live path retains current filesystem identity, private-owner and permission
checks, directory/parent binding, namespace checks, startup-blocker handling and
final descriptor checks. Historical input is explicitly refused by that runtime
path.

The capture-only path reads an already opened, approved capture. It verifies the
same intent, complete readiness/authorization chain, exact candidate guard,
canonical local completion, preserved manifest and receipt, ownership-anchor
bytes, archived quarantine and retained readiness files. Logical root and parent
paths must match the signed declaration. It does not reinterpret a captured blob's
inode as the original component's present inode.

The captured namespace must contain exactly the permitted lifecycle metadata.
An unfinished startup blocker, missing completion, changed immutable evidence,
unknown lifecycle artifact or wrong logical root is refused. The enclosing
capture inspector still checks complete object coverage, private capture custody,
file identity, permissions, lengths and hashes before publishing its result.
Original logical source names never become filesystem lookup paths in this mode.
Existing byte/file limits and trust-purpose checks are preserved.

## Operator workflow

1. Complete and reconcile the first activation using its independent decision
   and preparation fingerprints. Confirm runtime health through its own probes.
2. Stop every declared service, local audit writer and receiver cleanly. Preserve
   their completion and retained blocker/quarantine evidence; do not delete it to
   make the source look like genesis.
3. Prepare and independently approve an actual next machine-trust transition for
   each changing scope. Preserve every previously retired key and historical
   bound. Derive new retirement bounds from the current complete artifact graph;
   a previous epoch's genesis document is not the current trust set.
4. Use the existing [inventory and witness workflow](machine-inspection.md), then
   the approved [quarantined capture](quarantined-staging.md). No no-op trust
   proposal or automatic quorum substitution is introduced.
5. Reconstruct the captured inventory with the exact witnessed installation
   declaration and capture permit fingerprint. The result must continue to report
   no fresh source observation, no source fencing and no activation.
6. Preserve the original roots and the capture. Proceed with transformation and
   later phases only under their separately completed authorizations.

## Acceptance scope

The integration scenario uses a service, its local audit outbox and an independent
receiver, both storage ciphers and a genuine second trust epoch. After completing
the first activation and exercising mutable runtime state, it captures the stopped
graph, makes all original installation paths unavailable and reconstructs the same
three-component inventory from the approved capture alone.

Runtime interruption/reconciliation checks remain part of the existing workflow;
historical evidence must not relax them. Complete second transformation and
activation, repeated abort/return cycles, rooted membership/machine-epoch
integration and deployment/capacity qualification remain separate gates.

## Complete second ceremony validation

The subsequent increment has native optimized and hardened Linux both-cipher
checkpoints. It carries the approved second-epoch
capture through transformation of every component, preservation evidence,
quiescence, terminal retirement, public configuration generation, independent
configuration authorization, complete readiness collection, activation approval
and component-local completion. Neither the first activation decision nor its
completion receipts may substitute for the new ceremony's approvals.

Quiescence distinguishes an authenticated active predecessor from genesis-only
runtime admission. The captured inventory must already verify the complete
admission chain. A ceremony phase check grants no runtime permit and must reject
staged, ready, quiesced and retired guards. Public retirement and return decisions
continue to verify the exact signed predecessor, capture-object hash and bound
ceremony approvals; they do not attest current source custody.

The acceptance scenario must preserve the disabled customer's metadata and exact
secret bytes, keep an enabled signing key usable, start the second successor
sealed, allow only an explicit customer unseal, and successfully deliver service
and local denial events to the second successor receiver. The predecessor store
must refuse reopening after terminal retirement. Both storage ciphers and the
hardened Linux release image are required. Native terminal evidence is recorded
in [validation](validation.md), including the frozen hardened image and its
bounded source scope. Later returned-root changes own separate gates.
