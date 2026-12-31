# Live peer authority publication

Status: partial implementation. The owner now publishes a separate immutable live
peer view after canonical configuration reconciliation. Incoming sessions,
queued Raft messages and existing outbound sender queues consult that view.
Peer-audit exchanges now use captured effective trust and a shared authority
binding. Key-preparation/control receiving signatures, source proposals and local
custody updates now use captures too. Their outgoing clients and full transcripts
use the same capture. Historical receipt/adoption authorization now uses current
eligibility plus verified historical commitment. Sender tasks now follow the
published effective roster. Manifest 30 connects live `admit-learner` with
operator outcome reconciliation; other role changes and customer-service
activation remain unfinished. This contract refines milestone 3 in
[the roadmap](capability-roadmap.md).

## Implemented publication and admission boundary

Storage verification cache publication remains independent. Startup constructs a
live view only after comparing the verified applied configuration with the
consensus engine's canonical configuration. Configuration publication uses the
existing owned durable-commit token and checks the exact current index and
canonical result before exposing a new peer view. Snapshot installation suspends
peer admission before replacing state; the runtime must reconcile the installed
configuration before republishing.

The view binds current descriptors, canonical roles, effective machine trust,
root pin, membership digest/index, scope and compatibility ID. Public watch
receivers do not retain the sender or the voting owner. Owner closure refuses new
admission even when a caller retains the previous public view. Current-capture
validation requires the exact published instance; a separately copied public
bundle with the same digest is insufficient. An idempotent publication retry
preserves the existing instance.

Incoming handshakes use the published pins and roles. Non-replication channels
require voters; learners may send only replication acknowledgements and heartbeat
acknowledgements. Leadership, voting, snapshots, reads and proposals require
voters. Queued Raft
messages carry their captured view and are rechecked in the consensus worker.
Published changes cancel incoming sessions, including idle waits. Existing
outbound queues reject superseded authority and close connections on authority
notifications; snapshot suspension keeps queues available for reconciliation.

This does not complete every online membership operation. Sender creation follows
the reconciled owner view. Audit and preparation/control select peers, sign/verify and
bind transcripts through captured effective authority. Their receiving custody
side effects revalidate the exact capture under the application fence. A pinned read/model must also match the captured membership
authority, including during the durable-commit-to-live-publication interval.
Historical receipt/adoption authorization now uses a fresh verified owner view;
live integration currently enables only learner admission. Peer audit revalidates after database-lock
acquisition and model capture, before proposing a version/head-checked append,
and before signing a confirmation. Initial service opening still has founding/genesis guards.
Removed-member service/key-custody teardown and customer-service activation
remain incomplete. Enrollment and quarantined state transfer now have a
[target CLI](learner-enrollment.md#target-cli).
The remaining sections define the full
contract rather than claiming those requirements are complete.

## Authority boundaries

Storage verification and live network authorization have different publication
points. The storage owner may publish its immutable verification cache after a
durable configuration commit so reads can verify the new database. That cache
must not authorize a peer connection or role change before the consensus engine
has reconciled the exact committed configuration.

The transport view must contain one immutable, consistently derived bundle:

- Cluster scope, independently pinned founding root and stable compatibility ID.
- Committed membership revision, view digest, configuration index and complete
  canonical Raft configuration, including joint roles.
- Current descriptors, TLS certificate pins and explicit learner/voter roles.
- Effective machine trust, with current-purpose authorization and historical
  ranges kept distinct.
- Local membership and serving eligibility. Local key material remains owned by
  its existing private-key/custody component, outside this public view.

A configuration file, compatibility hash, parsed descriptor, prepared operation,
local receipt, or storage cache alone cannot construct a live admission permit.
All peer channels must consume the same published bundle; separate mutable peer,
role and trust caches are forbidden.

## Commit and publication order

For a configuration entry, the consensus owner must:

1. Verify the authenticated owned log entry and its durable commit boundary.
2. Apply the signed transition, logical state, receipt and completion audit in
   the existing owned transaction. A failed transaction publishes nothing.
3. Reconcile `raw.apply_conf_change` and compare its canonical complete result
   with the configuration authenticated by the committed transition.
4. Recheck the committed revision/index under the same owner. Produce the live
   view from verified state, rather than from the proposal or caller arguments.
5. Atomically replace the shared public view and signal existing channel tasks
   to revalidate. A stale owner, stale commit token, mismatched result or poisoned
   publication primitive must refuse publication and stop affected serving.

There must be no asynchronous network wait while holding the application mutex.
Publication may wake tasks; sender construction, TLS handshakes and teardown run
outside that mutex. Shared public handles must not retain voting ownership after
the worker exits. Owner closure and terminal worker failure invalidate new work.

Snapshot installation needs an equivalent explicit publication boundary after
verified state installation and consensus reconciliation. Merely replacing the
storage verification cache during staging or replay is insufficient. Private
replay verification must never publish live authority. Restart must validate the
owned committed state and canonical configuration before opening listeners.

## Connections and fresh messages

TLS validation establishes a certificate identity; the current published view
must additionally bind that certificate to the claimed node and allowed role.
A connection captures its peer descriptor and authority generation. Every
fresh-message admission rechecks the current generation and purpose. Idle
connections must also observe publication notifications and close when their
pin, descriptor, membership or role eligibility becomes stale. Queued work must
carry its captured generation and revalidate before it can cause a side effect.

Learners may exchange only explicitly permitted replication/catch-up traffic.
They cannot originate ordinary mutation proposals, peer audit intents or
key-preparation/control operations. Joint configurations use their complete
canonical role semantics; outgoing voters are not discarded early. Signature
permission is necessary in addition to role permission. A permitted historical
signature cannot authorize a fresh request.

Fresh audit and key-preparation exchanges must use current trust for challenge,
request and response verification and for local signing authorization. Context
binding must prevent an exchange captured under one authority view from silently
completing under a different one. Existing nonce, intent, expiry, capacity and
majority checks remain mandatory. Sequence-zero RPC grants do not replace those
checks. See [peer RPC authority](peer-rpc-authority.md).

## Sender and service lifecycle

The network sender set must follow committed descriptors. Add bounded sender
queues for newly admitted peers; retire obsolete senders and connections on
publication. Reject queued packets from superseded generations rather than
sending them under a new descriptor. Report delivery failure to Raft through its
existing bounded transport-status mechanism. Network congestion must not block
consensus publication or grow queues without a bound.

Local removal must immediately fence customer and operator mutation admission,
close incompatible control sessions, stop new key preparation, and drain existing
work under a bounded procedure. Resident storage keys and staged custody material
must be cleared once safe teardown completes. A removed node must not keep
serving from a prior leader status or cached readiness result.

External audit publisher/receiver permissions require separate provisioning and
eligibility reconciliation. Promotion must not grant unrelated delivery powers
to make failover appear complete.

## Focused acceptance cases

Use bounded tests at the affected boundary; broaden regression when the integrated
milestone closes. Required evidence includes:

| Boundary | Expected result |
| --- | --- |
| Commit succeeds, canonical reconciliation has not occurred | Storage reads may verify; new peer remains unauthorized |
| Reconciliation differs from committed configuration | No live publication; serving fails closed |
| Publication token is stale or belongs to another owner | Refused without replacing the current view |
| Peer is removed while connection is idle | Notification closes the session without waiting for another frame |
| Descriptor/pin or role changes during queued/in-flight work | Revalidation refuses stale work before a side effect |
| Learner submits a voter-only RPC or forwarded proposal | Role and purpose checks refuse it |
| Valid historical signature from a retired signer is replayed | Historical evidence remains verifiable; fresh action is refused |
| Publication occurs during challenge/request/response exchange | No mixed-generation authorization or silent retry as success |
| Worker exits with public handles retained | Handles cannot keep the owner alive or admit new work |
| Snapshot catch-up and restart after a configuration transition | Only reconciled committed authority becomes live |
| Local serving node is removed | Customer access is fenced and resident key custody is cleared |

Live learner admission and protected operator outcome reconciliation now have
their own integration path. Promotion, lost-voter recovery, removed-member
custody teardown and complete service provisioning remain open. Passing the
admission cases does not enable those other actions. Keep their refusal guards
until their complete paths and operator procedures agree.
