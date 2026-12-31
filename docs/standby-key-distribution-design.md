# Standby storage-key distribution contract

Status: fixed-roster public operator distribution selection, ceremonies and CLI
have scoped native/Linux functional checkpoints. Internal preparation, adoption,
signed controls and bounded historical outcomes have their own scoped evidence.
Concurrent capacity, mutable-membership integration and deployment qualification
remain separate; use the exact source chronology in `validation.md`. This contract refines
milestone 4 of the [capability roadmap](capability-roadmap.md).

Start creates an immutable expiring proposal before collecting approvals. The
intent binds the database and pinned cipher, hierarchy generations, current and
proposed complete-purpose keyring commitments, fixed roster, machine authority,
leader context, approval policy, distribution policy and exact recipient set.
Share, commit and cancel require its digest. Version-2 receipts retain the full
public intent. Completion audit metadata retains the same digest.

The default is `manual-only`. Storage rotation can explicitly select
`availability` with nonempty ascending trusted recipients excluding the initiating
node, or `compromise-recovery` with no recipients. Rekey remains manual-only.
Every required availability recipient must prepare successfully before commit;
failed preparation never silently changes the approved set. See
[operator commands and recovery](key-maintenance-outcomes.md).

Preparation does not install keys, unseal a node or change resident readiness.
Only matching authenticated committed state may trigger adoption while local
custody remains open. Owner close stops admission, invalidates its epoch, clears
voter key readiness and wipes managed resident keys, even with retained bounded
worker handles. A retained voter may continue sealed metadata consensus. Each
opened store has an independent memory-only random custody identity; readiness
observations bind that identity and admission epoch. This is not permission to
transfer or install keys.

Hierarchy 7 and manifest 16 require fresh development state; do not mix peer
versions. No migration compatibility is promised.

## Modes and authorization

Distinguish availability-oriented rotation from compromise recovery in the
operator intent, approvals, durable receipt and audit event. Never infer one
mode from the other after collecting approvals. Both require the existing
current-share quorum and separately authenticated operator authorization.
Possession of a machine identity alone cannot initiate a rotation.

Availability-oriented rotation creates independent new record-encryption,
inventory-HMAC and routing-index keys. It may send that complete new storage
keyring to explicitly authorized, currently unsealed standbys. It never sends
shares, reconstructed unseal keys, plaintext root keys or private machine keys.
Do not derive the new keyring from the retired one or protect it only with
retired storage-key material.

The intent binds a random operation ID, mode, cluster/database identity, current
membership and machine-authority revisions, current and proposed hierarchy
versions, current and proposed storage-key versions, cipher, full keyring
commitment, exact target set, approval policy and expiry. Every approval covers
that same intent. Revalidate authority, policy, membership, hierarchy and expiry
before commitment. An ordinary data mutation need not invalidate the intent,
but its final storage transaction must verify that its captured assumptions
still hold.

The target policy is explicit. Required targets must prepare successfully
within a bounded deadline; otherwise abort before committing the rotation.
An administrator may approve an explicitly reduced target set according to
policy. Do not silently reinterpret a failed required target as an excluded
one. Sealed, unavailable and excluded nodes retain the manual-unseal path, and
the operator result must identify that availability consequence.

Compromise recovery does not use routine automatic distribution. Re-establish
which hosts and machine identities remain trusted, exclude or replace suspect
members, and require the corresponding fresh authorization. A storage-key
compromise, an unseal-key compromise and a machine compromise require different
responses. Verified rekeying may be needed in addition to storage rotation.
Neither membership removal nor a new key can erase material already copied by
a compromised host. Earlier snapshots/backups retain their separate recovery
and revocation requirements; this feature does not implement backup recovery.

## Three distinct boundaries

1. **Prepared:** a target has authenticated the exact intent and retained the
   new keyring in bounded protected memory. Its old keyring remains active.
   Preparation is not adoption, unsealing or a durable storage commit.
2. **Committed:** the authoritative hierarchy, re-encrypted records, keyring
   commitment, rotation receipt and completion audit have committed together
   through Raft. A lost response does not establish rollback.
3. **Adopted:** a target has applied that exact committed state and locally
   verified and installed its matching prepared keyring while retaining its
   already-unsealed admission. This is a separate per-target observation.

Do not report all standbys ready merely because they acknowledged preparation.
A target can crash or be explicitly sealed between preparation and adoption.
The global transaction cannot atomically guarantee remote resident memory.
Expose prepared, committed, adopted and unknown outcomes separately.

## Bounded authenticated preparation

Use a dedicated, domain-separated peer control operation, independent of the
peer-audit operation and its keys. Authenticate the current sender and recipient
against the active machine authority and committed membership. Initially this
must respect the existing fixed roster; later membership integration must use
its verified effective roster, not stale configuration-file entries.

The receiver supplies a fresh single-use ML-KEM challenge. Bind its signed
challenge and the protected request to both node IDs, cluster/manifest identity,
current leader term, membership/authority revision, database identity, operation
ID, hierarchy/storage-key versions, pinned cipher, intent digest, expiry and
challenge fingerprint. Use the established cryptographic library providers,
a transcript-bound KDF and authenticated encryption. The cipher is bound to
policy, not negotiated through an unauthenticated fallback. A stale or
cross-recipient frame must not become a keyring installation capability.

Transfer only the dedicated storage-key payload. Use a bounded typed encoding
and zeroizing buffers; do not deserialize secrets through a generic JSON value,
log them, implement `Debug` for them or include them in error text. Apply fixed
frame limits before allocation, bounded concurrent handlers, read/write
deadlines and single-use challenge consumption. Keep the signing, challenge,
staging and acknowledgement domains distinct. Socket/TLS authentication alone
is not a substitute for the signed operation binding.

The receiver may prepare only when it is currently unsealed with the expected
hierarchy/keyring, is an authorized target, and can freshly authenticate the
leader and quorum context. Bind preparation to the receiver's current local
custody-instance identity, admission epoch and resident keyring. A newly
opened owner must have a fresh custody-instance identity; a process-local
counter reset is not sufficient protection against cross-restart replay. A subsequent seal,
fault, shutdown, unseal ceremony or authority change invalidates that local
capability. Replayed preparation cannot extend its original expiry.

Keep at most one bounded pending keyring per target. An exact retry can report
its matching retained state without changing the intent or expiry. A conflicting
proposal cannot overwrite it silently. Expiry, cancellation, fault, shutdown,
restart and relevant policy/authority changes wipe pending material. No pending
plaintext keyring or private KEM material goes into SQLite, Raft, a snapshot,
audit storage or an ordinary diagnostic bundle.

## Locking and commit protocol

Prepare the immutable new keyring and intent under brief local locks, then
release application database and resident-key locks before waiting for network
responses. Do not perform remote RPC waits inside the Raft event loop, while
holding a SQLite transaction, or while holding a lock a peer-audit handler needs.
Use the application operation gate and generation checks to serialize the
maintenance ceremony without blocking consensus progress or creating lock cycles.

After required preparation acknowledgements, revalidate the exact intent and
operator authorization. The leader's normal storage transaction re-encrypts
records, authenticates their inventory, wraps the new keyring under the key
hierarchy, updates protected usage accounting, and publishes its commitment,
receipt and completion audit atomically. Existing nonce/use reservations remain
conservative across aborted attempts. No staging acknowledgement authorizes an
uncommitted database write or a private-key response.

The keyring commitment must bind all independent purpose keys and database/cipher
context. Checking only the record-encryption key is insufficient: a mismatched
inventory or index key must not be admitted. Adding this commitment or mode to
persisted policy/receipts requires an explicit development-format change and
updated schema, signed-state, snapshot and inspection validators. Do not silently
reinterpret earlier formats.

A failed or uncertain commit leaves the service's existing fault-sealing and
receipt-reconciliation rules in force. Do not keep serving with a possibly stale
leader keyring, announce remote adoption, or retry a failed mutation as a new
rotation. Staged peers may retain their exact expiring proposal while outcome
is reconciled; absence of a reply is not permission to activate it.

## Target adoption

On a verified committed hierarchy change, reconcile resident state under the
same local lifecycle synchronization used for sealing. Require all of:

- The exact committed operation ID, intent digest, mode, target authorization,
  generation, key version, database identity, cipher and complete key commitment.
- An unexpired matching pending keyring whose original local admission epoch
  is unchanged, with the service still in its unsealed state.
- Valid signed logical state, keyring check, record inventory and required
  routing/index consistency checks under that complete keyring.
- Current membership and machine authority permitting this node to remain
  active. Historical rotation authority alone cannot restore a removed node.

Install the matching keyring and update its resident version as one local
admission transition; then wipe pending and retired keys. Never change a sealed,
sealing, faulted, shutting-down or removed node back to unsealed. If any condition
fails, preserve the existing stale-keyring sealing behavior, wipe pending
material and require the documented manual recovery. A process restart loses
pending secrets and starts sealed even if its public rotation receipt exists.

Leadership may change after the rotation committed. A valid committed receipt
is historical authority and must not be rejected just because its sender is no
longer leader or its initiating human session has expired. Conversely, a fresh
stage request still needs current authorization. Maintain that distinction in
retry/status handling.

## Cancellation and outcome reconciliation gate

Internal signed controls, exact-intent retirement and bounded operator
outcome/cancellation/CLI lookup have scoped native/Linux evidence. Public
distribution selection is implemented. Current-source ceremony and CLI evidence
is tracked separately from deployment qualification and membership changes.

Control requests must bind the exact intent digest, source and target identities,
operation, fresh request nonce and bounded expiry under separate signature
purposes. Responses must bind that request and distinguish a fresh observation
from an unreachable or timed-out target. They carry no storage or parent keys.
Apply the same framing, concurrency and deadline limits as preparation.

Cancellation may retire only the exact uncommitted intent. Obtain a fresh
majority-applied view outside local key/database locks. After local database
lock acquisition, serialize the target receipt/retirement decision against local
Raft application and keep its verified read view pinned. A SQLite WAL snapshot
alone does not provide that serialization. Never wait for peers under the local
application fence. If that view contains the
matching committed receipt, report commitment instead of deleting its pending
candidate. A changed hierarchy, authority or custody cannot be treated as proof
that the original operation was rolled back. Report an unknown outcome when the
majority fence or signed-state verification fails.

Retirement must wipe matching pending keys and all matching in-flight challenge
secrets atomically with recording the public intent as retired for its remaining
validity. Challenge registration and final staging must consult that retirement
record under the same synchronization. A cancellation that races an exchange
must therefore prevent late staging, including when no candidate existed yet.
Repeated cancellation is idempotent and cannot extend retention or exhaust an
unbounded replay cache. Do not retire another intent or clear an adopted keyring.

Status must distinguish prepared, committed but not adopted, adopted/current,
sealed, retired/expired and unknown. A valid historical receipt survives leader
and initiating human-session changes. A sealed node may report public committed
state after authenticating it, but status must never reopen custody. Lack of a
pending candidate is not proof of cancellation or rollback. An unreachable target
remains unknown even if the source knows that the rotation committed.

Required failure tests include cancellation before challenge registration,
during decapsulation and after staging; concurrent commitment and cancellation;
lost replies and safe exact retries; leader change after commitment; expiry,
seal and restart; and a disconnected minority refusing to assert a current
outcome. Run the complete required-target workflow on three- and five-voter
clusters with both pinned storage ciphers before exposing the public mode.

## Observability and acceptance

Operator status must distinguish required targets, prepared acknowledgements,
committed receipt, local adoption, expired/declined targets and unknown delivery
outcomes. Never include key bytes or raw credentials. Fixed-cardinality metrics
may expose counts and age, without target IDs or operation IDs as metric labels.
An acknowledgement is an observation at a point in time, not an assurance of
future failover availability. Document safe action when a target needs manual
unsealing instead of restarting or weakening key checks automatically.

Acceptance requires ordinary rotation on three/five voters, continued readiness
of successfully adopting unsealed standbys, and preservation/decryption of real
customer records. Exercise sealed, excluded and offline targets, required-target
failure, replay/cross-node/cross-generation frames, wrong purpose keys, expired
challenges and intents, duplicate/conflicting preparation, and bounded overload.
Inject failure before/after preparation, storage commitment, target application
and adoption acknowledgement. Include leadership changes, lost replies,
explicit seal and restart during staging, policy/rekey changes, stale snapshots,
quorum loss and the distinct compromise-recovery path.

Run both pinned storage ciphers. Keep native, actual Linux, real-voter,
hardened-container, SDK and capacity evidence separate. Ship operator procedures,
receipt reconciliation, target status and compromise-response guidance before
calling this capability available. Unit serialization or channel tests alone
do not complete standby key readiness.
