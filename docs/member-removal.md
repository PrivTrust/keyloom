# Member removal and replacement

Status: manifest 35 implements these workflows, with scoped native release
and hardened-container checks passing for both ciphers. Current-roster rotation
after replacement also has a scoped native/hardened checkpoint; general receiver
producer-policy changes retain their separate qualification gates. Consult `online_actions` and the latest validation entry
before submitting a transition. A candidate file alone never authorizes a
change. This work covers the removal and replacement part of
the [cluster specification](cluster-membership-design.md).

## Authority scopes

Removing a member revokes its authority in this cluster. The cluster derives
finite historical verification bounds only for the purposes it owns: Raft
entries and voting state, snapshots, logical-state manifests, replicated
mutations and audit events, membership decisions/possession and nonce-bound
peer exchanges. The signed removal boundary includes the actual shared audit
allocator sequence. Each purpose uses its own coordinate; peer exchanges use
their protocol sequence zero, not a Raft index.

The removed key is inactive in the derived cluster trust and its remaining
verification permissions cover only that bounded cluster history. A node's
independent local audit counter, external delivery clock and machine-trust epoch
are not inferred from cluster state. Retained local archives continue to use
their independently pinned machine verification context. Their records and key
material are not deleted or rewritten by membership removal.

Global machine-key retirement remains a separately authorized operation with
verified captures for every affected component. Cluster removal does not claim
that an unreachable host erased keys, stopped signing local records or lost its
separate external credentials. Preserve old public verification material and
archives. A compromised machine needs credential and customer-key recovery as
well as membership removal; rotating a storage-wrapping key cannot erase copies
of keys or ciphertext it already obtained.

## Transition requirements

1. Removing a learner preserves the voter set and requires the existing live
   human quorum. The removed learner need not respond.
2. Removing two voters changes a stable five-voter group to three using explicit
   joint consensus. A separately approved completion leaves joint consensus.
   The remaining three voters must still form the old majority; lost-majority
   recovery is not an online removal operation.
3. Replacing one voter in a stable three- or five-voter group first admits a
   fresh learner. The replacement must provide fresh signed readiness inside
   the submission reservation. The operation enters joint consensus with the
   same final voter count, and a separate completion removes the outgoing voter.
   Node IDs, keys, endpoints and certificate pins are never reused.
4. Every proposal binds the exact predecessor, candidate, identity generation,
   hierarchy generation, term and reserved next application boundary. The server
   derives historical revocations from that verified state; callers cannot
   upload arbitrary counter maps. Generic joint-change operations remain disabled.
5. Proposal acceptance is not commitment. Retain the original operation ID and
   intent digest on any error. Cancellation only closes local tracking. Query
   the durable outcome on a surviving majority leader, especially if the
   submitting leader was removed.

New and restarted nodes require manual quorum unsealing. Membership changes do
not transfer an unseal/root key or automatically install resident storage keys.
An availability change and compromised-key recovery are separate ceremonies.

## Local removal fence

The owner suspends old live captures before committing a configuration that
removes any member. A surviving owner publishes the next view only after exact
owned Raft reconciliation. Its old captures cannot be reused.

If the local node is removed, that owner closes permanently before the commit or
snapshot copy. Application-view handles stop granting reads and verification for
serving, publication cannot reactivate the owner, and further signing/writes are
refused. A failed commit or snapshot copy leaves that owner closed and preserves
the error; it does not manufacture a successful removal receipt. Recovery must
inspect the actual durable state through a fresh owner.

A worker that applies its own removal exits before another Ready/LightReady
write or snapshot signature. Request admission closes, readiness becomes false,
and the existing lifecycle drainer waits for accepted private work before
clearing resident keys and recording local evidence. Historical public state
and retained outcome receipts remain inspectable. Ordinary startup rejects a
locally removed identity even when its retained signatures are valid.

## Acceptance gates

- Both storage ciphers; local and remote removal, failed SQLite commit,
  interrupted snapshot copy, old captures, late publication, retained history
  and refusal to restart the removed identity.
- Real worker shutdown and operation draining with resident keys, including
  authenticated removal learned through a snapshot.
- Live learner removal, five-to-three joint restart/completion and a lost-voter
  replacement with a fresh managed learner. Test unavailable targets and an
  isolated former leader; neither may acknowledge new customer operations.
- Private-key preservation and customer signing/decryption on surviving leaders,
  manual unseal of a replacement, and storage rotation using the updated roster.
- Exact API/CLI discovery, operator runbooks, uncertainty reconciliation and
  reproducible native and hardened-container evidence. These gates do not replace
  broader capacity, backup or independent release qualification.

## Operator procedure

Check the server's `online_actions` discovery before preparing a change. Keep
the founding root fingerprint independently pinned. Obtain the current chain
from a majority-confirmed leader using `membership-chain CONFIG ROOT_SHA384
NEW_CHAIN`. Output files must be new private files; retain each candidate and
the chain used to prepare it.

The offline preparation commands are:

| Change | Command arguments after `pqc-control` |
| --- | --- |
| Remove learner | `membership-learner-removal-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE NODE_ID` |
| Begin five-to-three removal | `membership-voter-removal-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE NODE_ID NODE_ID` |
| Complete removal | `membership-removal-complete-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE` |
| Begin replacement | `membership-replacement-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE OLD_NODE_ID LEARNER_NODE_ID` |
| Complete replacement | `membership-replacement-complete-prepare CHAIN ROOT_SHA384 NEW_CANDIDATE` |

For each candidate:

1. Run `membership-start CONFIG CANDIDATE` on the current leader. Record the
   returned operation ID and intent digest before proceeding.
2. Distinct authorized operators run `membership-approve CONFIG OPERATION_ID
   INTENT_SHA384` with their own credential configurations. A share file is not
   an operator credential. Existing identity and quorum policy remains enforced.
3. Run `membership-commit CONFIG OPERATION_ID INTENT_SHA384` without a possession
   file. Replacement readiness is collected by the server; the replacement must
   be running as a managed learner. Admission has its own possession ceremony.
4. Query `membership-outcome CONFIG OPERATION_ID INTENT_SHA384` until a durable
   committed receipt is returned. Proposal acceptance alone is insufficient.
5. For a joint change, fetch the newly committed chain and prepare its separate
   completion candidate. Repeat approval, commit and outcome reconciliation.
   Verify the resulting incoming voters and empty outgoing voter set.

If the connection fails or the submitting leader removes itself, retain the
same operation ID and intent digest. Query that operation on the submitting node when it can still serve a
majority-synchronized lookup, or on a surviving ready leader. A committed lookup
on the submitting node also clears its local submission tracker. A lookup on
another node cannot clear that tracker; reconcile locally before starting the
next operation on that same node. An absent outcome is not rollback evidence. Do not automatically create
a fresh proposal, reuse identity material or treat local tracking cancellation
as reversal of a consensus decision. Preserve diagnostics and inspect committed
membership before any retry.

For an unreachable member, preserve the surviving majority and complete the
same procedure without a response from the removed host. Seal and stop a
reachable retiring host, revoke its independent credentials and preserve public
verification records. An offline host cannot be remotely guaranteed to erase
its resident keys. Replacement startup remains manually unsealed; confirm key
readiness and customer operations before decommissioning healthy capacity.

The three removal/replacement process scenarios passed natively and in the
hardened Linux container for both storage ciphers. The subsequent combined
replacement/rotation/shared-outage scenario also passed in both environments.
The commands above describe the implemented contract, not a completed deployment
qualification.


## Rotation and shared audit after a change

After joint completion, storage rotation must capture the current committed
membership, not the original seed roster. Availability distribution names
explicit current voter IDs excluding its initiating leader. A removed ID must
be refused before collecting shares or preparing a recipient key. Obtain the
current human quorum, commit once, and reconcile the saved intent after any
leadership change. Confirm each selected current voter advertises the committed
storage-key version before handing off leadership. Manual-only and compromise
recovery distribution remain distinct policies; availability rotation is not
compromised-key recovery.

A shared event's historical origin and the machine forwarding it are separate
authorities. The publisher verifies event origins against the exact authenticated
application read snapshot, while delivery signatures remain authorized by its
independently provisioned machine context. Receipt persistence verifies both
contexts again under the current authenticated source read before advancing the
replicated cursor. No envelope or receipt wire format changes are required.
Local audit forwarding continues using its independent local verification context.

An external receiver must independently approve producer and delivery purposes.
It does not learn permissions from an uploaded membership chain, and its pinned
archive context is not silently rewritten on admission or replacement. The
current combined test approves required public producers during archive
provisioning. General changes to an existing receiver's pinned producer context
require the separate authorized transformation/activation workflow and retain
its own qualification gates; this membership increment does not complete that
operator workflow. An unreachable former member's independent external
credentials still require their own retirement ceremony.

The combined receiver-outage, replacement, rotation and shared-history delivery
scenario passed both storage ciphers natively and in the hardened release image.
Its receiver producer policy is independently preapproved at archive creation.
This is a scoped publisher/rotation checkpoint. General producer-policy changes
on used archives, repeated lifecycle/failure qualification and broader deployment
gates remain separate. Full native library regression is still running; consult
[validation](validation.md) for its actual status rather than inferring a full
suite result from the focused scenarios.
