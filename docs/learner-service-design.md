# Enrolled service activation design

This document specifies the cluster-runtime milestone and its acceptance gates.
The `learner-service` command is implemented and under validation; it is not yet
a qualified deployment path. The
[durable receipt stage](enrolled-service-receipts.md) now has a Rust API that
retains quarantine and returns no service or custody permit. The current
target CLI also supports a sealed, quarantined replication worker. See
[the enrollment procedure](learner-enrollment.md) for available behavior.

## Required outcome

An independently enrolled target must be able to become a fully managed service
process without reopening its application or Raft files under weaker admission
rules. The process starts sealed, attaches current identity and audit policy,
and gains only the rights of its committed local role. Human authorization is
required for the activation ceremony, not for each replication heartbeat or for
keeping the running process alive. Workloads retain separate scoped JWT access.

Service activation and voting promotion are different operations. A learner
must not become a voter, accept resident storage keys, sign replicated writes,
or report customer readiness as a side effect of starting service listeners.
Promotion requires a separate approved, committed membership transition and its
own readiness evidence. Removal must revoke service and custody rights as part
of applying the committed authority, before success is published externally.

## State and ownership

The supported progression is:

1. A committed learner descriptor binds the target machine key, logical service
   instance and pinned transport descriptors.
2. Enrollment authenticates a consistent protected snapshot; installation owns
   both real component locks and retains quarantine.
3. A fresh current-source grant refreshes sealed application/log state under
   those locks. The current CLI can consume this state for restricted replication.
4. The new activation operation must consume the refreshed owner, attach the
   actual service subsystems, and durably publish an exact local activation
   receipt and independent pin before releasing quarantine.
5. Runtime rights follow current owner-published authority. A promotion or
   removal must be reconciled across consensus, transport, identity/audit reads,
   local service admission and key custody.

No public constructor may turn a deserialized receipt, certificate observation,
copied database or caller-supplied role into a live Store/Node permit. Transfer
the existing Store and persistent log owners; do not release and reacquire their
locks between authorization, publication, attachment and worker startup.
The worker must retain the actual application-lock lease until it has stopped,
including when the App or Store is dropped before an external Node handle.
A captured application inode or an asynchronous stop request alone does not
retain that lease. Exercise competing opens while shutdown is still draining.
The existing Store-attachment path now provides this
[worker-held lease](raft.md#worker-held-application-lock). The enrolled runtime
must transfer the same ownership rather than reopen its component files.

Generic genesis startup must continue refusing enrolled anchor formats. An
explicit enrolled startup path must verify the independent enrollment/current
pins, active-instance binding and durable activation receipt. It must preserve
historical verification trust while authorizing the local machine only under
the current committed view. Deleting a quarantine marker alone never grants
service admission.

## Activation receipt and recovery

The durable receipt must bind at least the protocol version, immutable root and
manifest pins, enrollment/current receipt digests, target instance and machine
key, exact activation challenge/grant, current rooted chain and authenticated
logical minimum. It must be signed for its own protocol purpose/domain and
verified under independently rooted authority. An unrelated snapshot or a
matching node ID on a different physical application file cannot substitute.

Save the independent activation pin before any durable release step. Publish
with private ownership, no-follow/non-overwrite file handling and explicit
directory durability. A timeout or failed directory sync is an unknown outcome:
preserve files and reconcile the exact operation rather than assume rollback.
Reconciliation must distinguish a complete receipt with quarantine still
present, a completed release, and incomplete or conflicting evidence. No case
may infer missing evidence from a directory name or silently recreate genesis.

Initial activation and later process startup must obtain current-source
authorization before exposing service rights. Saved historical receipts support
verification and recovery; they do not satisfy freshness themselves. A service
that has started successfully does not depend on the ceremony JWT staying valid.
Normal workload authentication, live credential revocation, replicated authority
changes and manual sealing continue to apply.

The in-memory permit has one locked pending/active state. Before activation,
grant freshness is checked both before and after owner validation. A successful
transition consumes the grant under that lock; concurrent workers cannot observe
a consumed grant with an inactive permit. Once active, the service continues
checking its receipt, ownership and committed local role without retaining a
human session dependency. A later process must obtain new authorization.

## Runtime attachment

Before listener publication, validate and attach all of the following against
the same application owner and configured policy:

- Current canonical consensus configuration, independently rooted chain,
  effective machine trust, local descriptor and admission instance.
- Protected logical state, retained profiles, storage cipher, identity policy,
  denial state and administrative authorization generation.
- Local denial/lifecycle recorder and external audit publisher policy, including
  exact audit recipient and configured failure behavior.
- The Store's database fence, consensus callbacks and resident-key custody
  hooks, initially with no resident keys and no pending key preparations.
- Customer and operator policy, private socket directory separation, request
  limits, health reporting and graceful/fault shutdown.

The startup path must install Linux memory protections and execution confinement
before creating runtime threads. Store attachment must verify the original
application root identity and exact current admission, just as founding startup
does. Refactoring common daemon startup is preferable to duplicating a second
policy/parser/server stack in the control CLI.

A learner's operator endpoint may expose verified status and permitted
management diagnostics. Its customer readiness remains false and its key
version remains zero. All voter-only RPCs, preparation/control intents, unseal
adoption and write proposals remain denied. Listener existence does not prove
customer readiness. Request forwarding and follower customer behavior remain
separate, explicitly documented deployment capabilities.

## Live role changes

All subsystems must capture the same committed authority instance. Replacing or
closing the owner invalidates earlier captures, transport queues, pending
maintenance and resident-custody rights. Quarantine release does not authorize
using a cached founding roster or an earlier descriptor after authority changes.

Before enabling removal, demonstrate that applying removal disables network and
service authority and clears resident/prepared keys before an observed success
can lead to another customer operation. A monitor that eventually notices
removal is insufficient as the sole authorization fence. Startup under a
removed key/instance must fail even if its old receipt remains valid history.

Promotion must retain the admitted instance, establish catch-up against a fresh
majority-confirmed boundary, and use the approved joint/stable configuration
workflow. It must not copy another node's voting hard state, custody identity,
locks or local denial outbox. The service activation increment must not enable
promotion/removal before these requirements have their own evidence.

## Acceptance gates

1. With both storage ciphers, complete a real three-voter plus learner workflow:
   approved admission, CLI installation, activation, status, restart, quorum
   operation and leader change. Verify the learner stays sealed/non-ready and
   cannot propose or adopt keys. Qualify five-voter deployment separately.
2. Check malformed, substituted and expired grants; wrong root/manifest, policy,
   machine key, logical instance and application inode; stale/forked snapshots;
   revoked operators; and lost source quorum. Each must preserve useful recovery
   evidence and refuse the corresponding service rights.
3. Inject failure before/after receipt creation, independent-pin persistence,
   quarantine release, each directory sync, callback attachment and worker
   startup. Retry must reconcile the exact operation, retain both locks and
   avoid duplicate lifecycle/audit effects.
4. Exercise configured protected local audit and external delivery as well as
   the explicitly supported absence of those subsystems. Policy mismatch or
   attachment failure must prevent listener publication and clear keys.
5. Verify role-bound transport, absence of voter-only authority, stale-capture
   invalidation, owner replacement and fault shutdown. Promotion/removal gates
   remain unavailable until their coordinated service/custody tests pass.
6. Run the actual binaries on non-root Linux with memory locking, the target's
   execution filter, no capabilities, no-new-privileges and a read-only root.
   Record exact source/image identity and gate counts. Update private OpenAPI,
   setup/restart/recovery procedures and QA instructions for enabled commands.

Completion of this milestone requires the implementation and these checks.
This design alone closes none of the activation or release-qualification gates.
