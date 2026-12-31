# Internal standby key preparation

Status: internal preparation/adoption/control and public operator selection are
implemented. Earlier internal protocol and outcome checks have scoped native/Linux
evidence; current public ceremony/CLI validation is tracked separately. The sender
requires a store-issued capability after the current unseal quorum is verified.
There is no machine-only storage-key sender endpoint or automatic unsealing.
Follow the [distribution contract](standby-key-distribution-design.md) and
[operator workflow](key-maintenance-outcomes.md) for selection and recovery.

## Current-authority custody fence

Clustered maintenance proposals and store-issued transfer capabilities retain an
exact live authority capture. Preparation selects the current stable voter set
and effective trust digest. Learners are excluded from maintenance voters and
targets; a joint configuration or an unsupported voter count refuses maintenance
until the configuration is stable. The supported stable counts remain three and
five. A replaced/suspended/closed authority invalidates an unfinished proposal,
even if a later view has equal public contents.

On the receiving side, intent/request verification and challenge/acknowledgement
signing use effective current trust. The capture survives through the blocking
local decode. Challenge registration and key staging acquire the local database
mutex before the application fence, then recheck the captured authority and
signed hierarchy predecessor before changing pending memory. The verified pinned
read must also match the capture's committed membership metadata. This refuses
the interval where storage has applied a newer membership but live publication
has not reconciled it yet. Decoded candidates
that lose authority cannot be staged or positively confirmed. Majority waits
remain outside these locks. Control observations and exact-intent retirement
recheck the same capture inside their existing application fence.

Outgoing preparation/control now also select peers and signing/verification trust
from the same live capture. The complete transcript binding is described below.
Historical receipt/adoption authorization is described below. Real online
promotion/removal and removed-member service/key teardown remain open.
Learner admission and dynamic consensus senders are separately connected; the
restricted target still has no custody authority. See
[the live-authority contract](live-peer-authority-design.md).

## Authority-bound transcript

Preparation/control use `keyloom:peer-storage-preparation:v2` and
`keyloom:storage-preparation-control:v2`, introduced in manifest 20. Manifest 21 added historical-maintenance authorization;
current manifest 27 also pins root-aware opening, effective transport descriptors
and local application-owner binding. Source batches retain their initiating
authority and refuse to silently continue under a replacement view. Each target
comes from that published descriptor/pin set; configured/founding peer or trust
snapshots are not verification fallbacks. Both local and remote control paths
use the same capture rules. Outgoing I/O is cancelled when the authority changes.

Intent, challenge, request and acknowledgement signatures bind the shared
committed authority digest. The challenge's bound context also enters KEM/HKDF
and AEAD associated data. Response verification checks that this context belongs
to the current capture, rather than accepting an equal-trust signature over an
unrelated context. Control requests and responses independently bind the same
authority along with the exact intent/request hash and observations. Signature
sequence coordinates remain `intent.current_generation`; they are not Raft indices.

Incoming preparation and control work retain the exact view used to admit the
TLS handshake through their blocking signature checks and custody updates. A
lost or invalidated response remains an unknown outcome; it does not prove the
target rolled back or discarded a staged candidate. Existing lease bounds,
explicit cancellation and committed-receipt checks still apply.

Use fresh disposable development cluster stores for manifest 21. Preserve
valuable older directories; changing persisted manifests or deleting voting
metadata is not an upgrade procedure. Standalone storage and customer/SDK API
fields are unchanged. Historical commitment uses the authorization below; real online membership
integration remains separate, so this protocol does not enable online membership.

## Historical commit and current membership

A historical intent is not fresh authority to stage or cancel keys. Control RPCs
first authenticate their current voter participants, current transcript, cluster
scope and compatibility identity. The target then takes a fresh majority fence
outside local locks and reads verified state under its application fence. The
intent's cipher/database/target context must match that target.

An exact retained receipt establishes historical commitment even when the old
machine trust, voter list, leader or initiating human session has changed. A new
current voter may observe it; retired machine keys and removed members cannot
authorize the RPC. Committed observations win over cancellation. If an intent belongs to an
older authority and no exact receipt is retained, the response is `unknown` and
no candidate is staged, retired or activated. Absence does not establish rollback.
For an uncommitted intent that still matches current authority, existing leader,
term, predecessor, custody and expiry requirements continue to govern cancellation.

Local adoption separately requires current local voter eligibility. After the
resident/database locks are acquired, the owner fence is taken **before** the
verified read is pinned, so an earlier WAL snapshot cannot install a superseded
keyring. The current policy's exact receipt must also be present in authenticated
history and match in full. Its original availability mode and target, exact
predecessor, unexpired pending lease/custody stamp, complete candidate commitment,
keyring check and record inventory all remain mandatory. Membership changes alone
do not erase a committed rotation's authority; a later hierarchy generation still
supersedes the exact candidate. Removed, sealed, sealing, faulted or restarted
nodes cannot use history to become unsealed.

This authorization path has real fixed-roster and synthetic rooted-membership
coverage. The synthetic case verifies signed membership transitions in a model
and authorizes/consumes a real staged candidate there; it does not install keys
in a live service or demonstrate online membership consensus. Runtime membership
guards remain enforced until cluster integration and removed-member teardown are
complete. Authenticated history retains only the latest 32 maintenance generations.

## Receiver boundary

The cluster peer listener has a dedicated storage-preparation channel. It uses
mutual TLS with the published peer pins, stable compatibility identity and
current voter roles, then
separate ML-DSA-87 signature purposes for the intent, challenge, protected request
and acknowledgement, plus distinct control-request/control-response purposes.
Audit forwarding uses different purposes and KDF domains.
The current manifest includes this protocol; older cluster binaries/state are
not a compatible rolling-upgrade path. Preserve earlier development state and
provision a fresh development cluster rather than deleting voting files to make
a mismatched manifest start.

Only a current trusted leader may request preparation for an explicitly named
target in a valid availability intent. The target must already be unsealed,
have the expected predecessor keyring and hierarchy, and confirm current
majority progress. Both source and target node IDs, cluster/manifest, authority,
term, database identity, cipher, versions, purpose-key commitments and expiry are
bound through the immutable intent and signed exchange. Manual-only and
compromise-recovery intents cannot use this channel. Receiver machine/leader authentication alone is not proof of human quorum
approval. The internal source path separately verifies the current unseal
quorum, exact live proposal and operator approval policy before sending, and
revalidates authority during delivery and before commitment. Public mode
selection binds the exact policy and recipients before approvals. Its current
three-/five-voter workflow validation is separate from deployment qualification.

A fresh single-use ML-KEM-1024 challenge is bound to the target's random custody
instance and local epoch. A transcript-bound HKDF-SHA-384 key protects the
storage payload with the pinned storage cipher. There is no unauthenticated
cipher fallback. Replaying an encrypted request against a different challenge,
recipient or custody admission fails. A seal, fault, shutdown, owner close,
manual reopen, consensus reattachment or hierarchy change invalidates local
preparation. No request changes a sealed node back to unsealed.

Unconsumed challenge secrets are held in owner-managed cells, capped at four
and expiring within five seconds. Lifecycle invalidation wipes those cells even
when a disconnected exchange still retains a handle. Local decapsulation and
plaintext processing hold the resident lifecycle read guard; seal completion
drains them before reporting keys cleared. The guard is acquired after the fresh
consensus fence and is never held during a peer/network wait. Consensus shutdown
or worker exit also invalidates preparation admission and retained challenges.

## Secret handling and limits

The storage-only payload has a fixed, canonical 134-byte encoding: format marker,
cipher identifier, database identity, keyring version, one active key identifier,
and its three independent record-encryption, inventory and routing-index keys.
Only the current single-entry purpose-keyring format is accepted. The decoder
rejects truncated/extended frames, unknown formats/ciphers, multiple entries and
inconsistent versions. Unseal keys, root keys and private machine credentials
have no representation in this payload. Plaintext keys are handled through
zeroizing buffers and typed key structures, never generic JSON values or logs.
Ciphertext and public proofs use the bounded control framing.

The receiver permits four concurrent preparation exchanges, within the existing
32-handshake peer bound. Control frames are limited to 32 KiB before body
allocation. Network reads/writes have two-second deadlines; blocking challenge
and request workers have outer timeouts and retain capacity until they actually
finish. Individual filesystem or provider operations are not forcibly
interrupted by those timeouts. No network wait holds a resident-key, database or
pending-state lock; fresh consensus fences precede those locks.

Each target keeps at most one candidate keyring in memory, for at most 60 seconds
and never beyond the intent expiry. Exact retries return its original expiry.
Expired preparation cannot be renewed by replaying the same intent. A bounded
cache retains at most 16 public intent digests until their intents expire within
the current custody admission; live entries are not evicted to accept more.
Live intent expiry is bounded to the operator's one-hour maximum plus two seconds
of clock skew. Keep node clocks synchronized. Public replay entries remain until
wall-clock intent expiry; clock rollback cannot renew their secret lease but can
delay capacity recovery. Exhaustion declines preparation. A different conflicting proposal cannot silently
replace the current candidate. Poisoned preparation state drops pending secrets
and refuses further preparation until a lifecycle reset establishes fresh
custody. There is no persisted pending plaintext key in SQLite, Raft, snapshots
or audit artifacts.

Expiry cleanup runs independently of customer requests. Explicit sealing,
shutdown, fault handling and owner close also clear pending material. The
already resident keyring is unchanged during preparation, and the candidate
version is not advertised as ready. After authoritative commitment, hierarchy reconciliation can adopt only its
matching, unexpired candidate while the target remains in the same open custody
admission. It verifies signed logical state, the complete keyring/check, record
inventory and every decrypted record/routing binding before installation. It
then retires the old ring without changing a closed phase back to open. If any
condition fails, the existing stale-keyring sealing/manual recovery path remains
in force. A process restart loses pending secrets and starts sealed. Fresh peer
key-version advertisements are also gated by the current open custody state, so
a late local version update cannot advertise a closed node as usable.

## Meaning of an acknowledgement

A signed `prepared` observation identifies the exact intent and target and
reports the retained preparation expiry. It proves neither storage commitment
nor adoption nor future failover availability. A target can seal, expire or stop
after that observation. A signed `declined` observation applies only to that
request; another proposal might still be pending. A lost reply is an unknown
observation and is not permission to commit or assume rollback.

The internal source ceremony verifies the current share quorum before making a
storage-only transfer capability. It requires a fresh acknowledgement from every
exact approved target and never silently reduces the set. Preparation audit
metadata records the target and expiry without key bytes. No resident/database
lock is held during peer waits. Commitment rejects missing or expired required
acknowledgements and revalidates operator authority. A target may still expire,
seal or stop after acknowledgement; this cannot be made atomic with its resident
memory. Signed remote cancellation/status is implemented internally; operator
outcome/cancellation lookup is available on the private operator plane; public
distribution selection and full availability workflow gates remain unfinished. Do not treat internal flow tests as evidence
of a complete availability or compromise-recovery workflow.

## Internal cancellation and status controls

A dedicated mutual-TLS control channel uses separate ML-DSA request/response
purposes. A request binds its exact intent, target, action, random nonce and a
maximum ten-second validity. A response binds that complete request and its
observation. It cannot be transplanted to another action, request, target or
intent. Controls share the four-exchange admission limit, 32-KiB framing, bounded
network reads/writes and blocking-worker lifetime rules with preparation.

Before answering, the target obtains a fresh majority-confirmed barrier outside
all resident/database locks. After acquiring the resident and local database
locks, it takes a bounded observation fence shared with the target consensus
store, then holds a verified application read view through its receipt/retirement
decision. A SQLite WAL read snapshot by itself does not exclude local Raft
application. No peer wait occurs under this fence. Its idle handle is weak and
cannot retain voting ownership after the consensus worker exits. A matching committed receipt takes precedence:
cancellation reports commitment and preserves the matching pending candidate.
Status can report committed-but-not-adopted, adopted/current or sealed with a
committed flag even after the initiating leader or human session changes. A
historical request can observe, but cannot unseal a node. Later unrelated
hierarchy generations or an unreachable majority produce an unknown outcome,
not a rollback assertion. A global commit concurrent with an observation can
still advance on another majority; source reconciliation must prefer its durable
receipt over an earlier target observation. The authenticated history retains the latest 32 maintenance generations. A
retained older receipt reports `superseded` when a later hierarchy is current;
that phase makes no claim about current key readiness.

For an exact uncommitted predecessor, only the current initiating leader can
cancel. Retirement records a bounded tombstone until the original intent expiry
within the same custody admission, wipes matching pending keys and invalidates
matching challenge cells under one lock. Challenge registration and final staging
consult that state, preventing late staging. Repeated cancellation does not
extend expiry. Other intents are not removed. An already running local decoder
may finish its bounded work and zeroize its own buffers, but cannot stage after
retirement. Sealing still drains such local plaintext work before reporting keys
cleared. Lifecycle reset drops these memory-only observations; absence after a
restart is unknown, not proof of cancellation.

If source preparation fails, the authorized internal sender attempts exact-target
cancellation within its original fifteen-second total budget. It does not retry
a rotation, reduce the required target set or infer rollback from a lost reply.
Unreachable targets may retain their candidates until the original bounded lease
expires. The private operator outcome endpoint and cancellation response now expose
bounded observations; see `key-maintenance-outcomes.md`. Public availability-mode
selection requires explicit recipients before approvals. Current-source workflow
validation does not establish deployment readiness.
