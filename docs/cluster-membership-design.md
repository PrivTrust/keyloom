# Online cluster membership contract

Status: broader implementation design. Manifest 30 introduced
[live learner admission](membership-submission.md) for rooted clusters.
Manifest 34 adds the explicit [three-to-five promotion workflow](learner-promotion.md),
with scoped native and hardened evidence. Manifest 35 implements typed
[removal and replacement](member-removal.md), with scoped native and hardened process checkpoints. Updated-roster rotation
remains open. Arbitrary voter changes remain guarded.
The sections below also retain earlier foundation checkpoints; they must not be
read as overriding the current explicit `online_actions` capability list.
This document refines milestone 3 of the [capability roadmap](capability-roadmap.md).
It does not change customer profiles or add automatic unsealing.

## Complete configuration boundary checkpoint

The runtime and offline snapshot inspector now share one complete configuration
shape validator. It preserves incoming/outgoing voters, learners, next learners
and automatic joint-state exit, canonicalizes set ordering, and rejects duplicate,
zero, overlapping or inconsistent role assignments. Parsing is bounded to sixteen
distinct identities; this is a shape bound, not authorization or a new live size
policy. Current service configuration still permits only three or five voters.

The model can represent a valid joint state, but current snapshot admission
requires the exact fixed voter set with no learners, joint roles or automatic
exit. There is no join/remove API enabled by this change. Authenticated applied configuration now has scoped native/Linux checks below.
Rooted membership extension, operation approvals/receipts and transport
authorization remain required. This does not complete online operations.

## Applied configuration record

The development cluster format now includes `cluster_membership`, covered by the
signed logical-state inventory. Format 1 stores an immutable canonical bootstrap
configuration, the complete current configuration and its last applied change
index. The encoding preserves every ConfState field; unknown/noncanonical bytes,
missing rows and indices beyond the application boundary are rejected. Normal
replicated SQL cannot change this record. Only explicit fresh-cluster bootstrap
creates it; a missing record is never regenerated from peer configuration files.

Restart loads the current configuration from verified application state. An older
retained snapshot cannot replace a newer applied configuration at startup.
Snapshot metadata must agree with the signed payload's configuration before
installation, and snapshot generation checks memory against signed state. Offline
inspection checks the same binding. Genesis reconstruction uses the immutable
bootstrap field, not a potentially later configuration. Cold checkpoint
transformation copies the complete applied configuration rather than rebuilding a
voter-only list.

Manifest 11 introduced applied membership. Current manifest 27 also
binds optional founding authority and its protected singleton record. Older development
cluster stores are rejected; there is no migration fallback. Use fresh disposable
state for tests and preserve existing directories containing valuable keys.
Standalone storage is unchanged. Live configuration-change admission remains guarded. Existing-member startup
may project verified committed descriptors; that does not enable joining or voter
changes. This applied record alone is the configuration persistence foundation,
not a membership revision/descriptor chain, tombstone
catalog, human approval or operation receipt. Those remaining requirements below
must be implemented before any ConfChange or join/remove API is enabled. A signed
record is not an independent monotonic witness against whole-state restoration.

## Authority and durable state

Raft provides crash-fault consensus, not Byzantine consensus. Authenticated
peers and protected records do not make a compromised server an honest voter.
Membership changes must use the consensus library's configuration-change
protocol; application code must not implement voting by counting HTTP replies.

Separate the immutable cluster identifier and founding authority from the
current membership. Persist the complete applied `ConfState`, including voters,
learners, outgoing voters, next learners and automatic joint-state exit. Restore
that state from the verified committed log or snapshot. Never rebuild it from
current configuration-file peer lists after a restart. A configuration file
provides local paths, credentials, bootstrap information and seed addresses;
it cannot silently add a voter or restore a removed one.

The protected logical state must record a versioned membership revision, its
predecessor digest, complete member descriptors, retired node IDs and operation
receipts. A descriptor binds node ID, role, approved transport endpoints and
certificate pins, machine verification key and permitted purposes. Bind every
record to the immutable cluster identity. Include it in signed state, snapshots,
schema validation and restart checks. A snapshot's membership and signed logical
membership must agree with its applied configuration-change boundary. Preserve
joint states rather than flattening them into a convenient final voter list.

A node ID is never reused after removal. Replacement means admitting a new
identity and retiring the old one. Keep tombstones when compacting receipts so
an old directory, join permit or certificate cannot regain live membership.
No membership operation relocates a local ownership anchor or bypasses its
admission proof.

## Operator intent and approvals

Add an explicit membership-administration role to the identity policy. It is
not granted by workload access, possession of one bearer token, a machine
signing key or custody of an unseal share. Use the existing authenticated human
operator and MFA requirements for this infrequent administrative ceremony.
Make the required number of distinct approvers an explicit pinned policy; do
not infer authorization from the unseal threshold alone.

A proposal contains a random operation ID, cluster identity, prior membership
revision/digest, complete target member descriptors, the requested transition,
identity-policy generation, hierarchy generation, policy digest and expiry.
Bind each approval to that exact proposal. An observed log index is a freshness
watermark, not a requirement that all ordinary customer writes stop. Ordinary
writes may continue while approvals are collected.

Count only distinct authorized operator identities and custodian slots. Shares
and separate accounts do not prove distinct humans; identity governance remains
an operational responsibility. Revalidate authorization, generation, expiry and
proposal state at commitment. A relevant policy, hierarchy or membership change
invalidates the outstanding proposal. Do not retain bearer tokens in receipts,
logs or snapshots. Record redacted authorization assertions under the existing
trusted-server model; do not present those assertions as independent human
signatures or protection against a compromised approving server.

Serialize membership transitions. A pending joint transition must finish or be
reconciled before another proposal can change the roster. Cancellation cannot
undo a committed configuration change. An interrupted response must be checked
using its operation ID and proposal digest, not submitted again as a fresh
mutation.

## Learner admission and promotion

1. Authorize the new node's exact descriptor and a one-purpose, expiring join
   intent. Bootstrap trust must come from independently pinned current authority,
   not an unauthenticated discovery response or self-signed join document.
2. Prepare a fresh node directory and identity. Authenticate the joining machine
   and its approved transport credentials before sending state. Refuse existing
   unrelated state, conflicting cluster IDs and retired node IDs. Do not delete
   another installation to make admission succeed.
3. Add the node as a learner using an applied configuration-change entry. A
   learner replicates state but cannot vote, serve customer operations or count
   toward a quorum. Its local admission proof must distinguish that role.
4. Transfer the verified state/snapshot and retain its log and membership
   boundaries. The joining node remains sealed. It must authenticate the
   committed roster under its pinned authority before accepting further peers.
5. Promote only after a bounded, fresh catch-up check against the current leader
   and after transport, machine authority and local ownership checks succeed.
   Recheck the active intent and quorum immediately before proposal. Do not
   treat an old applied-index report as proof of present readiness.
6. Use `ConfChangeV2` and the library's joint-consensus/exit behavior for the
   requested voter transition. Apply the new `ConfState`, protected membership
   record, operation outcome and completion audit at the same durable boundary.

Policy must bound total voters, learners and concurrent state transfers. The
initial deployment targets remain three and five voters. If an intermediate
four-voter configuration is needed, document its quorum and fault tolerance;
do not advertise it as providing an extra tolerated failure. Promotion must
never be automatic merely because a learner connected once or a timer expired.

## Removal and lost-voter replacement

A healthy existing majority is required. Admit and catch up a replacement
learner before replacing a voter where possible. Use the library's joint
transition for a paired add/remove operation; do not edit local peer files,
rewrite logs or copy a surviving voter's identity to the replacement.

At the applied removal boundary, close the removed member's live authorization,
stop using its connection pool and reject fresh messages and customer-serving
admission from that identity. Historical records still need their bounded
verification keys. Keep historical verification separate from authorization for
fresh handshakes, proposals, audit requests and replication traffic. Record the
purpose-specific verification frontiers; unrelated purpose versions must not be
replaced with a Raft index merely because it is available.

A reachable honest member that applies its own removal must close customer
admission, drain in-flight work and wipe resident storage keys. No response from
an isolated node can promise that an offline or compromised host erased memory.
Majority fencing must still prevent that node from acknowledging customer
operations. Preserve its disk and receipts for investigation rather than deleting
them as part of removal.

Removing a node cannot erase keys it already possessed. Availability-oriented
membership changes and compromised-key recovery are distinct operations. Follow
milestone 4 for keyring distribution and compromise recovery. New or sealed nodes
require manual unsealing. Availability distribution refreshes only already
unsealed, authorized members; it does not bootstrap or unseal a joining node.
Never reconstruct or replicate resident unseal/root
keys as a shortcut to learner readiness.

If a majority is lost, online replacement is unavailable. Preserve surviving
state and diagnostic evidence. A separate, explicitly designed disaster-recovery
authority is required before changing that rule; one survivor must not fabricate
a new quorum or declare all absent voters removed.

## Machine trust and transport integration

The current immutable trust/context and fixed-roster manifest checks must be
refactored together with membership. Do not add a configuration-change endpoint
while leaving other components dependent on the original voter list. A newly
admitted machine key must be usable only through a verified committed membership
extension rooted in the pinned cluster authority. Store/log verification,
transport authorization, snapshots and local admission must agree on the same
active revision. Reject a new key before that extension is committed.

A member's public-key admission must not silently grant unrelated purposes or
replace the full machine-authority rollover ceremony. Preserve bounded old keys
for historical data, while requiring current membership and authority for live
traffic. Define bootstrap checks without circularly trusting a snapshot signed
only by the new, not-yet-authorized identity. A learner obtains committed state
through an independently authenticated current member and validates the rooted
membership extension before using newly admitted keys.

Certificate overlap is a versioned, authorized descriptor change for the same
node. Pin both approved certificates during the bounded overlap, verify the new
key pair before removing the old pin, and drain stale channels. A certificate
change cannot change node ID, machine key or cluster identity by implication.
Protect endpoints from redirection to unapproved peers; seed discovery remains
advisory until authenticated against the committed descriptor.

## Receipts, routing and failure handling

Every operation exposes a protected receipt keyed by operation ID and proposal
digest. Distinguish pending, applied learner change, joint transition, final
commit, cancellation and rejection. Only a committed outcome may be reported as
committed. The same ID and digest reconcile to the same retained outcome;
a conflicting digest is refused. Bound receipt retention and explain when an
old outcome is no longer queryable; unknown must never be returned as success.
Completion audit and durable membership outcome commit together.

Leader discovery returns authenticated node/cluster identity, term, committed
membership revision and advisory leader identity. It is not a readiness grant.
A gateway must independently require current ready-leader status, preserve
identity/audience checks, bound routing attempts and keep private control routes
separate. No automatic mutation retry is allowed until that operation has a
specific receipt/idempotency contract. A timeout or lost response does not prove
that membership, customer state or audit state rolled back.

## Acceptance and documentation gates

Implement and validate the following on three- and five-voter deployments:

- Fresh learner admission, paused/lagging catch-up, learner restart, snapshot
  transfer and refusal to vote or serve customers before promotion/unseal.
- Wrong cluster, machine key, certificate, endpoint, root owner, old proposal,
  retired node ID, duplicate approver and conflicting operation-ID rejection.
- Ordinary writes during approval collection, serialized transitions, policy or
  hierarchy changes, approval expiry and revocation before commitment.
- Joint-state crash/restart, automatic exit, response loss at every durable
  boundary, exact receipt retries, and audit-unavailable behavior.
- Minority old leader, lost voter, replacement learner, leader failure during
  promotion/removal, rolling restart and retained snapshot catch-up.
- Removed-node live rejection while historical records remain verifiable,
  certificate overlap/drain and unchanged local ownership bindings.
- Sealed/offline node behavior, no implicit unseal/root-key distribution,
  explicit quorum-loss refusal and bounded transfer/queue/disk pressure.

Ship bootstrap, join, status/reconcile, promote, remove, replace, certificate
rotation, routing and loss-of-quorum runbooks with the operator/API contracts.
Record source checkpoints and separate native, actual Linux, hardened-container,
SDK, failure/capacity and independent QA evidence. A model validation or a
successful library configuration-change call alone does not close this milestone.

## Implementation order and affected contracts

First separate immutable bootstrap identity from applied membership in
configuration, manifests and signed logical state. Add durable membership and
receipt state before exposing administrative mutations. Next integrate the
verified effective machine roster with store/log verification, transport and
local admission. Then apply and persist the library's complete configuration
states through learner, joint and final transitions, including snapshot/restart.
Only after those paths agree should operator proposals, approvals and CLI/API
commands be enabled.

Update stopped-state inspection and lifecycle preparation in the same change:
they must derive the committed voter/learner roster and joint state rather than
trusting a configuration file or assuming that all peers are voters. Bind the
actual roster into capture, readiness and authority checks; never omit a learner
or outgoing voter merely to make an existing fixed-roster validator pass. New
development-format versions may be required. Do not silently reinterpret old
formats or weaken source-preservation checks.

Keep the fixed-roster runtime available until this integrated path meets its
tests. A standalone membership model, an unused type or a disabled endpoint is
implementation preparation, not completed online cluster operations.

## Next implementation boundary: rooted member records

The [authority composition specification](membership-authority-design.md) defines
the independent membership/key-epoch coordinates, founding document, effective
verification views and bootstrap/inspection obligations for this boundary.

The following is a design contract, not an accepted runtime input format. Do not
issue join documents from it until encoding, signature domains and runtime
verification have matching tests. The existing applied record remains format 1.

The machine verifier now supports explicit nonempty purpose restrictions in
public key metadata, including signing, historical verification and capsules.
Fixed-roster machine rollover preserves those restrictions. Scoped validation
is recorded separately in `validation.md`. This supplies one required
verification boundary; there is still no rooted membership extension that
authorizes admission, transport or a live roster change.

| Protected field | Required binding and validation |
| --- | --- |
| Format and cluster identity | Explicit format, immutable cluster identifier and founding authority digest; reject another cluster even when node IDs match. |
| Revision and predecessor | Increasing revision with the exact predecessor digest; genesis has an explicit empty predecessor. A restored chain must reach the independently pinned founding authority. |
| Complete configuration | Every applied ConfState field and its applied change index, matching the existing authenticated applied record and snapshot boundary. |
| Active descriptors | Unique node IDs, complete role, approved endpoint/server name, bounded certificate pins, machine public key identifier/material and explicit permitted purposes. Canonical ordering must be independent of configuration-file ordering. |
| Retired identities | Permanent retired node-ID set, preserved through compaction and snapshots. No active descriptor may reuse an ID or conflict with a retired identity. |
| Authorization policy | Pinned policy generation/digest and explicit distinct membership-admin approval requirement. Workload roles and unseal threshold are not substitutes. |
| Operation outcome | Original operation ID, intent digest, predecessor, resulting revision and transition phase, committed together with completion audit. |

Use one canonical, bounded encoding and domain-separated digest for each record
and intent. Reject duplicate fields, unknown versions, noncanonical encodings,
overflow, excessive descriptors/pins and unsupported transitions before allocating
large payloads or modifying state. Do not accept an unbounded historical chain
from an unauthenticated peer. Define and enforce chain/receipt retention bounds
without dropping the founding anchor, retired IDs or historical verification
frontiers needed by retained artifacts.

The founding machine trust remains independent of mutable seed addresses. A
membership extension authorizes only the declared cluster purposes of its new
keys. It must not turn a learner's key into an unrestricted audit, receiver,
installation or authority-rollover signer. Existing historical purpose/version
bounds remain in force. The extension cannot be verified solely by the new key
it is trying to admit. Runtime verification, public-only inspection and cold
transformation must compute the same effective purpose-restricted trust view.

### Commit and restart reconciliation

Before enabling a configuration-change proposal, integrate its storage path with
the shared serialization boundary used by every normal replicated SQL source,
including audit and identity-policy updates. Holding only the customer operation
gate is insufficient. Collect approvals without that commit fence; acquire it
briefly to revalidate the predecessor, policy, expiry and hierarchy and to commit
one exact transition. Do not hold it while waiting for human input or catch-up.

| Interruption point | Required interpretation |
| --- | --- |
| Proposal/approvals saved, no configuration entry applied | Pending or canceled; no roster authority is gained. Normal writes may have advanced. |
| Learner entry applied | Learner-only authorization and an applied receipt; no voting/customer readiness or automatic unseal. |
| Joint entry applied, final exit not applied | Preserve incoming/outgoing roles and the exact joint state on restart; serialize further changes until reconciled. |
| Final entry and completion audit committed, response lost | Query the original operation ID/digest; return the retained committed outcome rather than creating a new mutation. |
| Snapshot/log boundary disagrees with protected configuration | Refuse admission and preserve evidence; do not regenerate state from seeds or flatten the configuration. |

The current signed-state sequence rule is application version plus two. A
configuration-change entry must have an explicitly designed application-version
and signed-transition update; it cannot bypass that rule merely because it is
not an ordinary SQL entry. Both proposal decoding and application currently
reject non-normal entries. Keep those refusals until the durable transition,
replay, snapshot, audit and receipt paths are integrated and validated together.


## Fixed-roster root consumption checkpoint

Optional `cluster.authority` binds an absolute public document path and approved
root digest. Startup requires the document's exact explicit public trust and
loaded identity policy. It derives transport descriptors from the verified root,
persists its canonical body/digest at fresh bootstrap, and rejects missing state,
pin removal/replacement and ordinary SQL changes. Snapshot admission and
public-only inspection verify the same record; inspection can use its stored
body without opening the external root file. Authorized committed identity-policy
reloads remain valid across restart. See [setup](founding-authority.md).

The cluster format is manifest 16, including an empty authority table for the
separate fixed unrooted mode. Fresh development state is required; there is no
implicit migration or mode conversion. Rooted cold machine-authority
transformation is refused until its revision path exists. This checkpoint is
under focused validation and does not implement the chain, approvals, transport
updates or configuration-change operations above.

## Transition planning and approval collection checkpoint

The offline [planner](membership-planning.md) computes bounded complete
configurations using the consensus library, preserving joint/deferred learner
state and retiring IDs only when they leave the active configuration. It does
not authorize or propose a change.

The human collector requires explicit membership-admin bindings and distinct
operator, subject and custodian identities. It binds a random intent and its
plan to current state coordinates, complete target-authority digest, policy,
hierarchy and expiry, then revalidates live role bindings and denials before
returning assertions. No online route, durable outcome or configuration-entry
application is enabled by this checkpoint. The runtime still rejects all
non-normal entries and all non-genesis authority revisions.

## Effective service opening contract

The existing-member read-only opening and verified effective-descriptor path is
implemented for scoped native validation. Fresh learner ownership/bootstrap and
full new-member startup remain required. Current local membership observation
and approval-context capture alone do not implement those join paths.

An existing clustered database must be opened using its independently configured
cluster scope and root pin before interpreting a stored successor key as trusted.
Read the signed chain, applied configuration, receipt inventory and logical state
in one pinned transaction. Accept configured trust only if it is the exact pinned
founding trust or exact verified effective trust; a partial key set or unrelated
superset is insufficient. Verify provisioned local ownership and active role
separately from historical signature validity. Retaining a founding identity for
an existing node does not permit a removed or retired node to serve again.

Fresh first-cluster bootstrap retains its exact founding authority requirement.
A valid successor document or database row must not turn an absent, truncated or
unrelated application/voting directory into a fresh learner or voter. Joining
requires its own bounded, current, independently rooted admission and ownership
flow. Preserve existing state and return explicit recovery requirements rather
than deleting files, reconstructing votes or changing node IDs.

Before consensus attachment, a root-aware opening may expose a verified read
cache solely to load the pinned identity policy, denials and encrypted metadata.
It must refuse local clustered writes, unsealing, key adoption and customer
serving. The cache is not transport authority and must not retain voting ownership.
The consensus owner must independently acquire its directory lock, verify its
anchor and complete signed log/snapshot state, restore the exact configuration,
and reconcile the canonical consensus result before publishing live peer authority.
Switch subsequent reads to the owner-published verification view on attachment.

An effective descriptor validator must retain all endpoint, identity, certificate
pin, uniqueness and size bounds while distinguishing voters, outgoing voters,
learners and deferred learners. Accepting up to the bounded member count is not
itself authorization: ordinary founding configuration input must not grant a new
role or bypass the verified applied configuration. Removed local membership must
refuse opening for service; offline diagnostic reads remain a separate capability.

Acceptance includes both storage ciphers and three/five founding voters; valid
successor reopening; wrong independent pin/scope; missing or forked chain/receipts;
corrupted state or anchor; exact versus partial/unrelated configured trust; a
historically valid but currently removed local identity; learner read-only policy
loading; refusal of preattachment writes/unseal/customer operations; pending versus
committed entries and compaction/restart; owner closure during attachment; and
failed startup preserving every original file. These cases must pass alongside
existing first-bootstrap, sealed-startup, lock and restart checks before this
opening path is described as implemented.


The manifest-23 implementation checks an existing provisioned local member under
the pinned committed chain before installing a public read cache. It blocks all
pre-attachment transactions and custody activation, verifies existing files
read-only before startup settings, retains exact first-bootstrap requirements,
and switches to owner-published verification on attachment. A verified effective
transport projection does not publish peer authority by itself. Reconciliation
with the canonical consensus configuration is still required, and fresh live
configuration entries remain subject to the existing runtime refusal guard.
See [opening behavior](raft.md#root-aware-opening-and-consensus-attachment).


Existing-member attachment now also requires the exact opened-file identity and
verified local admission instance. Copies with equivalent signatures/credentials
are insufficient. Public application views cannot retain voting ownership, and
incomplete callback publication fault-seals after any database-owner switch. This
manifest-24 local check does not replace fresh learner enrollment or the rooted
snapshot/bootstrap requirements. See [application-owner binding](raft.md#application-owner-binding).
