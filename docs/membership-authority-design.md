# Rooted membership authority

Status: broader implementation specification. Manifest 30 supports only live
learner admission while voter changes remain guarded.
Explicit machine-key purpose restrictions and public-only founding-document
preparation are implemented. Optional fixed-roster root consumption and public
inspection are implemented under focused validation. Public rooted successor verification is now implemented separately; live
revision verification remains distinct from [live submission](membership-submission.md).
Customer-service activation and other role changes remain open. This refines the
[online membership contract](cluster-membership-design.md), not a procedure for
adding a node to an existing deployment.

## Independent coordinates

Keep these values separate in every intent, proof, receipt and inspection result:

| Coordinate | Meaning |
| --- | --- |
| Cluster identity | Immutable deployment identifier; never supplied by unauthenticated discovery. |
| Authority root digest | Independently provisioned digest of the founding authority document. It is not an advisory seed address or the digest of whichever response arrived first. |
| Membership revision | Ordered change to admitted identities, roles, transport descriptors, purpose permissions or membership policy. |
| Machine-key epoch | Authorized replacement of signing material within its declared membership context. It cannot introduce a member or change that member's permissions by implication. |
| Applied configuration index | Raft boundary at which the complete ConfState became effective. It is not a universal version for unrelated signature purposes. |
| Application version | Signed logical-state transition coordinate; preserve the existing sequence-equals-version-plus-two rule. |

An unchanged voter list does not mean unchanged authority: certificate overlap,
endpoint changes, role changes and permission changes still need a revision.
Conversely, a signing-key replacement must not silently manufacture an unrelated
membership revision or reset retired identities.

## Founding document and bootstrap

Define one canonical, versioned founding document containing cluster identity,
founding public machine keys, initial complete configuration, initial member
descriptors and the membership-administration policy. Descriptors include node
ID, role, endpoints/server names, certificate pins and explicit signing purposes.
Bind the document to its independently configured digest before bootstrap.

Provision the identical public document and digest to every initial member using
an operator-controlled channel. The [offline preparation command](founding-authority.md)
validates a complete public input and writes a new private output file; review
the resulting document and digest before distribution. Optional fixed-roster
startup consumes the pin under focused validation. Do not create different genesis
signatures on each node and then expect
the resulting application inventories to be identical. The canonical founding
body is shared; each node retains its own signing secret and local ownership.

The mutable peer list becomes advisory seed information after bootstrap. It may
locate a member, but cannot replace its committed descriptor, certificate pins or
verification key. Persist the founding document and current revision under the
signed logical-state inventory. Missing state is an error, not permission to
regenerate a new root from the current configuration file.

This introduces a new development configuration/format boundary. It must include
bootstrap tooling, example configuration, startup checks, inspection and cold
transformation together. Do not reinterpret the existing manifest-11 applied
configuration record as if it already contained this authority root.

## Revision verification

Each revision binds its exact predecessor digest, operation ID/intent digest,
cluster/root identity, policy and machine-key context, complete resulting member
descriptors, complete ConfState, applied boundary, phase and cumulative retired
IDs. Use canonical bounded encoding, explicit signature domains and established
signature implementations. Reject unknown formats, duplicate IDs/pins, invalid
roles, unsupported purposes, excessive records and noncanonical inputs.

Verify the predecessor before considering a new member's key. The authorizing
proof must come from an already authorized key with the required transition
purpose under that predecessor. A possession proof from the proposed new key
only proves possession; it cannot authorize its own admission. Bind any recorded
human approval assertions to the exact intent and policy. They remain trusted
server assertions, not independent human signatures or proof of distinct people.

The committed revision, applied configuration, receipt and completion audit must
share a durable application boundary. Preserve intermediate learner/joint phases.
A final descriptor cannot be published before its configuration is applied.
Interrupted replies are reconciled by the original operation ID and digest.

The fixed-roster machine rollover bundle currently requires an unchanged active
node set. Do not remove that check to admit a member. The future combined format
must bind each machine transition to its exact membership context, retain its
independently rooted predecessor and preserve purpose restrictions. A transition
from another roster, phase or predecessor cannot be transplanted into this chain.
The ordinary fixed-roster rollover path continues to reject permission changes.

## Effective verification and live authorization

Compute an immutable effective view from a verified root and bounded chain at
each committed revision. Publish that view to runtime consumers only after the
application transaction commits. Do not mutate the founding Trust in place while
another worker is verifying a captured historical artifact. Verification of a
new snapshot uses a candidate view and publishes it only after the payload,
configuration, state inventory and ownership checks all succeed.

| Consumer | Required view |
| --- | --- |
| Fresh handshakes, peer controls and proposals | Current admitted identity, role, endpoint/pin, purpose and key epoch. |
| Historical logs, snapshots and audit artifacts | Rooted historical key with finite purpose-specific verification frontiers; historical validity does not grant live access. |
| Signing | Local key possession plus permission in the current committed view; possessing the secret alone is insufficient. |
| Public-only inspection | The same root/chain verification using supplied public material, without loading a signing key or contacting a live service. |
| Cold transformation | Verified predecessor view and explicitly authorized successor context, preserving the root, complete configuration, retired IDs and required historical frontiers. |

A newly admitted key starts with an explicit permitted-purpose set. Do not use
the unrestricted founding-key fallback for it. Learner admission cannot grant
unrelated receiver, installation or authority-rollover powers. Promotion and any
additional permission require their own authorized revision. A removed member
may remain historically verifiable, but loses fresh traffic authorization at
the applied boundary and cannot regain it by presenting an old certificate.

Transport, Store/log verification, local component admission and stopped-state
inspection must consume the same effective revision. Refreshing only the network
peer list or only signature verification is insufficient. Close stale connection
pools on removal/pin changes and recheck authorization on messages already in
flight. A local removed member stops customer admission and clears resident keys
through the existing drain/fault mechanism; this cannot prove erasure on an
offline or compromised machine.

## Retention and failure tests

Bound chain input, retained revisions, receipts, descriptors and concurrent state
transfers. Compaction must retain the founding anchor, cumulative retired IDs,
current complete configuration and every historical frontier required by retained
artifacts. Receipt expiry cannot make a retired node ID reusable. An unknown
historical operation outcome must not be reported as committed or rolled back.

Required tests include wrong root/cluster, a self-authorized new key, transplanted
machine epoch, permissions omitted/null/expanded, old pin/endpoint reuse, duplicate
approvers, stale policy/predecessor, retired-ID reuse, learner promotion, joint
restart, old snapshot/new applied state, failed transaction/publication, response
loss and public-only/cold inspection equivalence. Exercise all ordinary SQL
sources during approval collection and fence them at the short commit boundary.

An attacker who can restore every persisted copy to an earlier valid revision
can also restore its old tombstones and policy. The root chain alone is not an
independent monotonic witness. Document that rollback boundary; do not advertise
rollback prevention or Byzantine consensus from signatures and Raft alone.

## Runtime consumption checkpoint

Before adding revisions, integrate the founding document into the fixed-roster
runtime and stopped inspector. This checkpoint is implemented under focused
validation; the requirements below define its boundary, not online membership:

- A configured authority pin contains an absolute public document path and the
  independently approved root digest. Rooted startup verifies that pin before
  networking. A missing document or wrong digest is a refusal, not discovery.
- Provide verified public-trust export from the prepared document. Rooted
  deployment uses its explicit key permissions; an unrestricted founding-key
  fallback must not widen the permissions declared in the root. Keep private
  signing material and audit recipient custody separate.
- Persist the canonical public root body and digest in a singleton signed-state
  record at explicit fresh bootstrap. Every initial member writes the identical
  body. Missing, changed or omitted records fail on restart; ordinary replicated
  SQL cannot replace the root. Copy the immutable record into synthetic genesis
  reconstruction and bind it to snapshots and offline inspection.
- At fresh bootstrap, compare the root's identity-policy fingerprint with the
  actual loaded identity manager. On restart, honor legitimate durably committed
  policy reloads rather than requiring the original policy forever. A file that
  disagrees with the current committed identity policy must not gain admission.
- Derive transport descriptors from verified authority state, not editable seed
  values. Keep local listener, certificate/key paths and ownership independent.
  Removing the configured pin from a rooted store, or adding a new pin to an
  existing unrelated store, cannot silently convert its authority mode.
- Version the cluster schema/protocol for the new record. Fixed-roster operation
  without online administration may remain available separately; it must never
  admit configuration changes without rooted authority. Do not create an empty
  or synthesized authority as a fallback for a rooted deployment.
- Public-only inspection validates the same root binding using the stored body
  and independently pinned digest. Cold machine-authority transformation must
  either preserve a fully verified authority transition or reject rooted input
  before mutation. It cannot rewrite the root or pretend that an unrelated new
  machine trust set is an authorized membership successor.

Acceptance includes real TLS three/five-voter bootstrap/restart, edited advisory
seeds, wrong root/key permissions, identity-policy reload/restart, missing root
state with an otherwise newly signed head, ordinary signed SQL attempting root
changes, snapshots, public-only inspection and explicit unsupported-transform
refusal. Preserve existing state on every refusal. This checkpoint still does
not enable learner admission or any configuration-change entry.

## Durable current-view checkpoint

Manifest 13 persists a canonical current membership view separately from the
immutable founding root. It binds the root digest, revision, predecessor digest,
machine-key epoch, approval threshold, complete configuration, configuration
index, descriptors and retired node identities. Current runtime policy accepts
only the exact root-derived genesis view: revision zero, no predecessor and no
retired identities. Future revision fields are format coordinates, not enabled
transition support.

The view participates in signed-state inventory, snapshots and public inspection.
Initialization writes it with the founding record in the same transaction.
Missing state refuses restart; synthetic genesis uses root-derived genesis,
never an arbitrary later view. Ordinary replicated SQL cannot mutate either
authority record. Transport uses the verified durable view.

The private operator membership read API is documented in [API](api.md). Its
majority barrier and pinned-state verification provide an observation, not a
membership change or a promise that quorum remains available afterward.
Distinct membership-admin approvals and the connected submission path enable
only `admit-learner`. Other configuration actions remain disabled.

## Public successor verification checkpoint

[Rooted successor verification](membership-successors.md) prepares exact active
authority candidates and verifies bounded predecessor-signed revision chains.
Membership-possession and membership-transition signatures have distinct
purposes. Format-2 views bind effective trust and authorizing transition digests.
Historical removed keys retain complete finite per-purpose frontiers; candidate
verification preserves the immutable root and does not grant unrelated powers.
This does not publish a live effective view or permit configuration entries.

## Durable chain inventory checkpoint

Manifest 15 adds the canonical chain to signed inventory with the root and
current view. Fresh bootstrap and synthetic genesis derive revision zero from
the immutable root. Pinned reads validate canonical chain, revision and digest
bindings, then require exact independent root/view agreement. Ordinary replicated
SQL cannot change authority, including by supplying a different valid chain,
and cannot end the transaction before the comparisons run. Missing state is
not reconstructed. See [durable inventory](membership-chain-storage.md).
The runtime genesis and normal-entry guards remain in force.


## Durable authorization-change watermark before live commitment

The protected authorization generation and intent binding are now implemented;
see [identity requirements](identity.md#durable-authorization-generation). A current
denial set and policy hash alone cannot reveal a remote disable/enable interval
between synchronizations. The generation preserves that distinction. Live proposal
integration must still revalidate it at the final commit fence before any route
can enable configuration changes.

Advance that generation in the same transaction as relevant identity disable,
enable, credential revocation, policy reload and authorization recovery plus their
protected audit. Idempotent administrative requests must have explicit generation
semantics. Normal customer writes, majority barriers, audit acknowledgements and
expired-denial pruning must not silently create a new human authorization epoch.
Counter exhaustion refuses the administrative change without partial publication.

Verified reads, replicas, replay and snapshots must preserve the generation. A
cache update cannot replace a newer generation with an older snapshot. Refresh
policy, denials and generation under the final all-source writer fence, revalidate
every approver, and compare the exact intent generation before packet signing or
proposal. Restoring a complete older valid state still requires the separately
documented rollback/recovery controls; the counter is not an external witness.

Acceptance must include back-to-back remote disable/enable while a collector
misses the intermediate denial, revocation followed by cleanup, same-policy
reload, delayed replica snapshots, leader changes, administrative commit/audit
failure, generation exhaustion and ordinary writes between approvals. Old
approvals must remain invalid after access is restored; workload operation and
the unsealed state must not depend on an approving human remaining logged in.
