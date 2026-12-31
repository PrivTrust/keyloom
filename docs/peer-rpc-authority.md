# Peer RPC authority and stable cluster compatibility

Status: promotion permissions and rooted compatibility identity are implemented.
These are prerequisites for effective transport publication, not an enabled
online membership or learner-join workflow. Existing runtime refusal guards and
the absence of an operator commit endpoint remain unchanged.

## Promotion grants

Learners retain their existing bounded storage/history/local-audit purposes.
They cannot originate ordinary replicated mutations, membership transitions,
peer audit exchanges or storage-key preparation/control exchanges.

Promotion adds only these service-voter purposes:

| Function | Signature purposes |
| --- | --- |
| Ordinary replicated writes | `replicated-mutation` |
| Membership authorization | `membership-transition` |
| Peer audit | `audit-intent-challenge`, `audit-intent`, `audit-intent-response` |
| Key preparation | `key-preparation-intent`, `key-preparation-challenge`, `key-preparation-request`, `key-preparation-acknowledgement` |
| Key preparation control | `key-preparation-control`, `key-preparation-control-response` |

Write and membership grants retain their application-version and revision start
boundaries. Peer audit uses sequence zero; key-preparation and its control RPCs
use the intent's current storage generation. All nine RPC grants have an explicit
lower bound of zero, with fresh challenge/intent binding, expiry and current-key
authorization. A Raft index is not a substitute for these protocol coordinates.
A valid historical signature alone never authorizes a fresh RPC. Retirement
still needs finite frontiers for every granted purpose, including the actual
observed storage-generation coordinates.

Promotion does not grant `audit-delivery`, `audit-acknowledgement`,
`audit-rejection`, `audit-receiver-state` or `trust-transition`. External delivery,
receiver authority and machine-authority transformation require their separate
provisioning/authorization rules. New-member external-publisher eligibility must
be reconciled before claiming complete failover behavior for that component.

## Rooted compatibility identity

In rooted mode, the compatibility manifest uses the independently pinned founding
document's voter set and public-trust digest. A newly admitted member can therefore
compute the same protocol identity as existing members despite a newer committed
roster or trust set. Cluster scope, immutable application policy, recipient and
schema/protocol bindings remain part of the identity. A mismatched founding scope
is refused. Unrooted deployments retain their fixed configured peers/trust binding.

This hash identifies compatibility, not authority. It does not admit a peer,
validate a current descriptor, establish a quorum or permit snapshot trust
discovery. TLS pins, current role/purpose checks and authenticated rooted state
remain mandatory. Changing a configured peer list cannot change committed
membership merely because the compatibility identity remains stable.

The development Raft manifest is now **21**. Manifest 18 introduced the explicit
`membership-peer-rpc-grants:v1` policy marker; manifest 19 adds
`keyloom:peer-audit:v2` for committed-authority-bound audit exchanges. Manifest 20
adds `keyloom:peer-storage-preparation:v2` and
`keyloom:storage-preparation-control:v2` for the same binding on storage channels.
Manifest 21 adds `keyloom:historical-maintenance:v1` to separate current RPC
eligibility from authenticated historical commitment. Earlier cluster manifests and old
successor artifacts with the narrower promotion set are not silently upgraded.
Use fresh disposable development stores for this version and preserve directories
containing valuable keys. Do not rebootstrap a lost voter or edit stored manifests
to force compatibility. Standalone storage schema/cipher formats are unchanged.

## Remaining transport work

The owner-published live view now gates incoming transport, queued Raft messages
and existing outbound queues. Sender creation still captures the startup roster.
Audit and preparation/control now select current peers and sign/verify through
captured effective authority, binding both peers to the committed authority
digest. Local custody updates recheck the exact capture and pinned application.
Historical receipt/adoption authorization now separates current participants
from prior intent authority under a pinned owner fence. Real online membership
integration, new consensus sender creation and complete service lifecycle
integration remain open. Fresh
learner ownership and independently rooted state-transfer bootstrap remain open,
as do removed-member draining and operator outcome reconciliation. These grants
and manifest rules do not replace that integration. See the
[live publication contract](live-peer-authority-design.md) and
[the roadmap](capability-roadmap.md).
