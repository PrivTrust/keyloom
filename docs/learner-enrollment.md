# Learner snapshot enrollment

Manifest 30 introduced live `admit-learner` through the
[operator approval, commit and outcome workflow](membership-submission.md).
The target provisioning CLI now connects enrollment export, target installation
and quarantined replication. This workflow does not activate customer service.
Manifest 27 introduced role-specific service-certificate reading and version-2
snapshot enrollment with a source-attested logical head minimum.
Manifest 26 introduced fresh learner-activation authorization.
Manifest 25 introduced an enrollment artifact for a single snapshot and required
a logical admission instance on each newly proposed learner descriptor.
This includes export, authentication, application validation and quarantined
fresh-root preparation. A refreshed owner can start restricted learner replication.
Customer-service activation, promotion and removal are not enabled by these APIs.
The role-specific membership and quarantine guards remain required.

## Provisioning contract

### Target CLI

After the learner descriptor has committed, run the following on the target:

```sh
pqc-control learner-join TARGET_CONFIG SOURCE_OPERATOR_CONFIG JOURNAL_DIRECTORY
```

`TARGET_CONFIG` is the target service configuration, including its machine
identity, TLS credentials, identity policy, independently pinned founding root
and matching cluster configuration. Use absolute storage paths in the form
`ROOT/application.sqlite` and `ROOT/raft`. `SOURCE_OPERATOR_CONFIG` selects the
current leader's private operator socket and a JWT file for an authorized
membership administrator. This exchange uses a local Unix socket; arrange
operator access on the source host through your deployment's trusted transport.
The command does not provide a public network provisioning endpoint.

The journal must be a new directory under a private, owned parent. The command
creates it with mode 0700 and retains an exclusive lock. It saves the target
context and verified pins before opening mutable runtime state. Keep this
journal together with the target installation; preserve partial files on failure
rather than deleting them or copying another machine's journal.

When successful, the command prints `quarantined_learner_running` and remains
running as the restricted replication worker. `serving` and `key_ready` are both
false: this is neither a voter nor a customer-serving process. SIGTERM or Ctrl-C
requests shutdown. After a stop or interrupted attempt, use:

```sh
pqc-control learner-resume TARGET_CONFIG SOURCE_OPERATOR_CONFIG JOURNAL_DIRECTORY
```

Resume verifies saved pins and obtains fresh authorization from the source.
Use a current leader and a currently authorized operator credential. Disabling
the ceremony operator does not stop an already running learner; that worker
does not retain the JWT or operator connection. A later restart requires fresh
authorization, which may come from a different authorized operator. An invalid
or incomplete journal fails closed and should be retained for investigation.
`learner-run` is an alias for `learner-resume`.

These commands require the `operator-cli` build feature. Standard Linux memory
hardening requirements apply; `--insecure-development` is for local development
only. Managed startup is implemented and under validation:

```sh
pqc-control learner-service TARGET_CONFIG SOURCE_OPERATOR_CONFIG JOURNAL_DIRECTORY
```

Stop the restricted worker first. Use the same target configuration and journal,
and a currently authorized source operator. Managed startup obtains fresh source
authorization, saves or reconciles the private `service-plan.json`, and transfers
the existing application and log locks into the shared daemon. It attaches the
configured identity and audit policies before exposing API and operator sockets.
Its startup observation is `managed_service_running`; the learner remains sealed,
non-ready and without storage-key custody. Human credential expiry does not
terminate successful ongoing operation. Every restart requires fresh source
authorization. Preserve the journal, plan, receipts and quarantine marker after
an error; ordinary daemon startup cannot substitute for this command.

Promotion, removal and replacement remain separate capabilities. See
[the enrolled-service design](learner-service-design.md) for remaining acceptance
gates before qualifying managed startup for deployment.

#### Managed startup with protected audit

Provision the target's local audit outbox explicitly before enrollment and retain
its descriptor alongside the target configuration. The source cluster and target
must agree on the pinned local-recording and publisher policy. A target must not
omit `local_audit_file` or `audit_delivery_file` to bypass a startup refusal.
The local recorder is specific to its machine; do not copy another node's outbox.

Provision the receiver's producer trust and TLS client mapping for the intended
learner before accepting its deliveries. Its local audit stream needs
`local-audit` and `audit-delivery` signing purposes at the receiver; this does not
require granting `audit-event` authority for the shared replicated stream. The
sender's local identity must also permit its recorder and delivery operations.
Existing archive trust is pinned, so changing producer keys or permissions is a
guarded trust-transition task, not an ordinary configuration reload.

An unavailable receiver does not itself invalidate matching startup policy.
Local events remain encrypted in the target outbox until delivery can succeed.
An offline receiver cannot acknowledge those events, and the configured finite
queue limits still apply. Monitor local and replicated backlog headroom; an
outage is not a guarantee of unlimited operation or external audit durability.

The control CLI reports the fixed provisioning route and HTTP status on a source
refusal, without printing the credential or snapshot. For 401/403, check the
ceremony operator's current authentication and role. For 409, confirm the source
is the current majority-connected leader and inspect its refresh-refusal
diagnostic. For 503, check quorum, audit headroom and source availability. Preserve
all files and reconcile the original journal and plan before retrying the same
managed command with a currently authorized source. A refused or timed-out call
does not prove rollback. Never reset the installation or delete its quarantine
marker, receipt or plan to work around the refusal.

#### Changing the source leader

For a learner restart after an election, select the current majority-connected
source leader and pass that node's operator configuration to `learner-service`.
Keep the target configuration, journal and activation plan unchanged. A stored
receipt from an earlier leader remains historical evidence; the new process
still needs a fresh grant from an eligible current source. Leadership does not
override the independently pinned issuer and machine-authority constraints.

A running learner uses the committed peer configuration for replication and
does not require another human ceremony merely because the source leader changes.
It remains sealed and non-ready. Source selection for the control command is
explicit; automatic customer request forwarding is a separate capability. The
three-voter group requires two available voters to make progress, so one stopped
voter does not create spare failure capacity. Recover or replace that voter
through the documented procedures before assuming another failure is tolerable.

### Enrollment internals

The private operator transport uses these routes under
`/v1/system/cluster/membership/`. All require a currently authorized human
`membership-admin`; they do not admit an uncommitted target.

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `chain` | Fetch the rooted chain for independent pin verification. |
| POST | `enrollment` | Export a bounded snapshot for a signed target enrollment request. |
| POST | `activation` | Authorize the verified target's prepared installation. |
| POST | `refresh` | Obtain fresh source authorization for restricted runtime startup. |

Snapshot responses use a versioned JSON envelope containing authorization and
base64-encoded snapshot bytes. Treat the entire response as sensitive. Export
and authorization routes record a protected audit event before returning the
artifact. Only one provisioning response per process may retain its response
budget at a time, including while the transport retains the bytes; concurrent
attempts receive HTTP 429. There is a 64 MiB response bound and bounded request
bodies. Refusal or timeout does not authorize bypassing the saved pins.

Prepare the target's logical instance with `enrollment::prepare_instance`, using
its machine identity. Include that instance ID and machine key in the proposed
learner descriptor. The ID must be 32 lowercase hexadecimal characters and unique
among active instances. Promotion must retain it. Preparing an instance creates
no files, voting state or service admission guard.

After that descriptor is committed, use `Request::prepare` with the independently
trusted root pin, current rooted chain, manifest and target identity. Requests
prove possession of the exact committed target key. Their requested lifetime is
60–900 seconds; verification permits at most 30 seconds of future clock skew.
Keep clocks synchronized. Requests are limited to 32 KiB.

`Node::export_enrollment` is a Rust API on the current leader. It requires a fresh
majority-confirmed leader reservation and reconciled committed application
authority. A follower, uncommitted learner proposal, unpublished authority or
expired reservation cannot produce an export. The operation reads the owned
application database without compacting logs or changing application/audit state.
The existing five-second reservation bound applies to the whole export. Large
database performance remains unqualified; expiration produces no artifact.
The private operator enrollment route exposes this export to the target CLI.
Operator `admit-learner` submission does not itself install or activate the
target. Manifest 34 adds the separate [promotion workflow](learner-promotion.md)
for already admitted managed learners.

Provision the enrollment digest through an independently authenticated channel,
along with the immutable root pin, expected target and manifest. A digest taken
from the same untrusted bundle provides no independent authorization. Enrollment
artifacts are limited to 1 MiB and contain public authority and signatures; treat
snapshot bytes as sensitive protected database material.

`Enrollment::parse_verified` requires those independent expectations and the
current time. `Verified::snapshot_payload` checks the exact snapshot metadata,
data digest, producer and current capsule signature before returning bytes for
SQLite parsing. It rejects expired artifacts and mismatched snapshots. The
artifact binds the source voter, current chain, target machine key and logical
instance, request nonce, snapshot index/term and bounded validity.

`Verified::validate_application` then creates a bounded, query-only in-memory
SQLite image. It requires the exact cluster schema, protected logical state,
membership receipt inventory, enrolled chain, snapshot membership/index,
application version, SQLite integrity and page bounds, configured cipher, audit
recipient and exact retained profile definitions. It checks local machine-key
equality and fresh possession under the enrollment's rooted current verifier.
A freshly provisioned learner need not carry the founding verification roster.
The returned non-deserializable `Application` can recheck its pinned state and
expiry; it contains no local persistent root or consensus owner. Authentication
and application validation both precede destination publication.

## Quarantined root preparation

Call `Application::prepare_installation` with the target machine identity and a
destination that does not exist. The parent must already be an owned, private
directory (mode 0700). The operation creates a random private staging directory,
immediately marks it quarantined, and writes protected mode-0600 files:

- `application.sqlite`: the authenticated encrypted application image;
- `application.sqlite.lock`: a version-3 anchor for the exact enrolled instance;
- `application.admission.json`: a target-signed preparation receipt;
- `raft/node.lock`: fresh local consensus ownership bound to that instance;
- `raft/raft.sqlite`: a fresh log with no entries, the enrolled snapshot, and
  initial hard state with the snapshot term/index and no recorded vote.

The receipt binds the independently pinned enrollment, local instance, anchor,
application and initial log hashes, and preparation time. It uses the learner's
existing `MembershipPossession` purpose; no generic admission or
`TrustTransition` privilege is added. After file/directory sync, validation and a
final expiry check, a no-overwrite rename publishes the destination. The
quarantine marker stays present. This prepares files; it never opens a network
listener, starts Raft, unseals keys or serves customers.

Retain the returned `Prepared.pin` independently. `installation::verify` checks
the unchanged prepared bundle against it, including canonical receipt/signature,
enrollment validity at preparation time, exact file inventory, file custody and
hashes. It rejects unexpected files, including SQLite sidecars. This is an
initial-bundle inspection, not a current-membership check or ongoing runtime
admission. The receipt is bounded to 2 MiB and initial log inspection to 33 MiB.

Existing destinations, including symlinks, are never replaced. Interrupted work
remains quarantined. Preserve staging and destination paths after an uncertain
result and use the reconciliation procedure below. Retrying fresh preparation
with an existing destination is refused. Do not remove the staging marker manually:
ordinary service opening rejects these roots, and their version-3 anchor also
prevents implicit standalone initialization if that marker is removed.

## Reconcile uncertain preparation

Before preparation, retain `Application::enrollment_pin` independently of the
destination. It contains the provisioned enrollment digest, immutable root pin,
manifest and exact target instance. It is sufficient to reconcile a complete
preparation when no local receipt pin was returned, including a failure between
the final rename and its directory sync. Never obtain these expected values
from the bundle being inspected.

Use `installation::recovery::reconcile` on the actual hidden staging path or the
visible destination, supplying that enrollment pin, local identity, retained
registry and configured cipher. It acquires both existing component locks and
refuses a competing owner. It validates receipt provenance and every initial
file, then authenticates the snapshot from the log against the independent
enrollment and validates the complete application again. The log must have the
exact known schema, three initial metadata values, the target instance identity,
zero entries and no recorded vote. A locally signed receipt cannot authorize a
different snapshot or application. Recovery syncs the existing files and
directories; it does not reconstruct, truncate, replace or delete them.

The non-deserializable `Recovered` result holds both actual component locks.
Its `prepared()` view exposes the recovered receipt pin for independent retention.
`publish(destination)` rechecks the files and held lock identities. For a complete
hidden stage, it requires the same private parent, an absent destination and an
unexpired enrollment, then uses a no-overwrite rename. If the inspected directory
already is that exact final destination, the call only reconciles durability and
returns the unchanged pin; it does not renew enrollment or publish again. Another
existing path, even a copy of the same bytes, is not an idempotent success.

Completed preparations can be inspected after enrollment expiry using validity
at the signed preparation time. Expired enrollment cannot authorize publication
of an unpublished stage. Neither recovery case removes quarantine or establishes
current cluster membership. Missing, changed or incomplete files are preserved
and refused. Obtain a new authorized enrollment for a new preparation when
necessary; do not bootstrap or overwrite an uncertain existing root.

## Fresh activation authorization

After complete preparation reconciliation, `Recovered::activation_request`
keeps both real component locks and creates a fresh 60-second challenge. The
request binds the exact preparation receipt, independently pinned enrollment,
target machine/instance and a random nonce, signed by that target. It cannot be
reconstructed as local ownership from serialized request data.

`Node::authorize_learner` requires a freshly majority-confirmed, drained leader
reservation. The owned producer checks committed storage, current published
authority, durable commit/configuration and the exact active learner instance/key.
The current chain must extend the enrolled chain without rollback or a fork.
The issuer must be a voter trusted by the original independent enrollment and
remain a voter (including an outgoing joint voter) in current authority. A newly
supplied or promoted signer cannot establish trust in itself; refresh independent
enrollment when the required signer/key is not already trusted as a voter.

`Pending::accept` consumes the local challenge and checks canonical grant bytes,
exact request/receipt/nonce equality, both old and current signer authorization,
committed boundaries and expiration. The returned non-deserializable `Authorized`
keeps local ownership; `recheck` checks evidence and unchanged files again. A
different challenge or process restart cannot reuse the serialized grant to
manufacture this local ownership. Issuance itself does not maintain a global
one-use nonce registry.

Requests are bounded to 2 MiB, grants to 3 MiB, and both have at most 60 seconds
of validity with at most 30 seconds of future clock skew. The existing five-second
leader reservation still applies. Issuance reads application state without
changing it. No HTTP operator activation route is added. Capacity is unqualified.

This is trusted-server authorization evidence after a fresh majority barrier,
not a threshold cryptographic proof or continuous membership observation. It
does not release quarantine, start Raft, admit a peer, unseal keys or provide
customer access. Runtime activation must consume/recheck it, establish current
admission and integrate catch-up/removal before live membership is enabled.

## Snapshot boundary under fresh authorization

`Authorized::snapshot_request` retains the original component locks and creates a
fresh enrollment request for the exact chain authenticated by the activation
grant. Submit its public request through the existing enrollment-export path.
If membership changes before export, obtain fresh authorization; an export cannot
silently replace the authorized chain.

`Refresh::accept` consumes that local context. It requires exact request equality,
the same authorized chain, a current voter source and snapshot index/term at least
the grant's committed boundary. It authenticates the source's statement with the
grant's current verifier before parsing SQLite. A voter absent from the original
enrollment can supply this snapshot only if its key and voter role were already
introduced through that independently authenticated current authority. The new
export cannot introduce its own verification keys or provide its own digest as
an independent pin.

After source authentication, the full existing enrollment, capsule and application
checks still apply, including schema, state, receipts, configuration, profiles and
cipher. Snapshot metadata is bounded to 4 KiB. The non-deserializable `Current`
result holds the authenticated current image and the original prepared-root
ownership. Its boundary is inspectable, and `recheck` remains subject to both the
original grant deadline and the snapshot's validity. A fresh export does not
renew activation authorization.

The handoff itself is memory-only and does not replace prepared files or start
the node. Its publication method creates the consistent candidate described
below, preserving the original receipt and recovery evidence.

## Publish and recover a current-root candidate

`Current::publish` requires a new destination under an owned private parent. It
retains original component ownership, writes the authenticated current application
and a fresh local log at the same snapshot boundary, and publishes by no-overwrite
rename after sync and verification. The old prepared root is never replaced.

The new root has a version-4 service anchor and a target-signed receipt containing
the original receipt/pin, fresh activation authorization, current enrollment and
initial file hashes. Signing uses the learner's existing membership-possession
purpose; no `TrustTransition` permission is added. The receipt is bounded to
8 MiB. The quarantine marker remains present, with a distinct current-root marker
value. The candidate still cannot start a service.

Retain `Published.root.pin` independently. `publication::verify` checks the
unchanged candidate against that pin, local identity, retained registry and
configured cipher. It verifies both receipt generations, their exact request
link, current source authority, the local receipt signature, all initial files,
the fresh log's empty entries/no-vote boundary, and full application validation.
The application bytes must equal the authenticated snapshot payload in that log.
This is initial publication inspection, not an ongoing mutable-store verifier.

After an uncertain result, `publication::reconcile` can inspect a complete hidden
stage or visible destination using the independently retained **original**
enrollment pin. It authenticates the entire chain and source payload before
recovering the new local receipt pin. It holds both actual new-root component
locks, refuses a competing owner, and preserves missing or changed evidence.
`Reconciled::publish` can publish a complete sibling hidden stage only while the
grant and current image remain valid. Repeating it for that exact visible
destination only reconciles durability, including after grant expiry; it does not
renew authority. Another existing destination is refused. File or lock replacement
after reconciliation is detected before publication.

All these operations retain quarantine. Version 4 is also rejected by ordinary
standalone opening if someone removes the marker manually. Runtime admission,
non-founding startup, catch-up, promotion and removal still need integration
before public live membership is enabled.

## Read a service certificate against mutable application state

`publication::service::Certificate::load` checks the independently retained
publication pin, configured founding document, local machine/key/instance,
version-4 anchor, adjacent log binding and protected application-file identity.
It validates the immutable receipt generations and their signatures. It can
inspect a quarantined candidate; it never releases quarantine or creates a
Store, network listener, voting owner or key-custody permit.

Owned snapshot exports now sign the logical-state head as part of version-2
enrollment. The application must contain that exact signed head at import time.
Current snapshots and role certificates require this source-attested minimum;
an applied index alone cannot protect against an older logical state with later
no-op progress. Low-level opaque byte-authentication transcripts remain distinct
from service admission.

`Certificate::verify_application` requires a pinned transaction on the actual
bound application file. It validates the exact schema before application queries,
then verifies current rooted state, complete membership history, extension of the
certificate minimum, local key possession and unchanged admission instance. The
actual applied index and logical sequence must meet the source-attested floor;
equal logical sequences must have the exact attested digest. Removed members,
stale/forked state, another application file and changed context are refused.

The internal state-verification path retains the same certificate, actual-file,
pinned-transaction, schema, history and logical-floor checks, but does not grant
local membership or key possession. This allows an authenticated committed
removal to be validated before the removed node is drained. The public
`verify_application` path additionally requires current local possession and an
active role, so the removed node cannot obtain a service observation. This split
is a prerequisite for runtime integration; it does not implement live removal,
drain, resident-key clearing or quarantine release.

Initial snapshot byte hashes and empty-log checks are not permanent mutable-store
checks. Legitimate no-op progress and protected membership transitions may advance
the state. The observation reports the actual learner/voter role and derives peer
configuration from that verified current state rather than founding descriptors.
Its trusted public-key seed derives only from this independently pinned admission
path; generic startup's configured-trust checks are unchanged.

The observation is data authority only. Full profile/cipher configuration checks,
consensus-log ownership, TLS setup, catch-up, runtime readiness and key access
still belong to the startup path. The explicit non-serving ownership stage below
consumes this reader; all published candidates remain quarantined.

## Prepare sealed local ownership

`Certificate::prepare_opening` consumes the independently loaded certificate,
local machine identity, configured cluster, retained profile registry, storage
cipher and locally loaded policy inputs. `opening::Policies` supplies the full
cluster policy framing and identity-policy SHA-384 digest. These inputs must
come from the service configuration, not from the imported image. The cluster
policy must produce the exact enrolled manifest; the identity policy must match
the actual protected current application policy.

The method acquires the actual application-anchor lock and adjacent node lock
before opening a mutable SQLite connection. The application lock descriptor is
transferred into the Store rather than reopened. Profile, cipher, audit-recipient,
schema, current-role and source-minimum checks precede startup PRAGMAs. The
application lock stays with the sealed, cluster-required Store; the actual node
lock transfers into persistent Raft storage. Both objects are private inside
`opening::Opening`. Neither can be obtained through this API. There is no
consensus worker, listener, unseal or activation method on this owner.

`Opening::observe` rechecks the current-root quarantine marker, actual lock-file
identities and protected application state. Replacing a lock path, deleting the
marker or changing the bound certificate/application causes refusal. Dropping
the owner closes its Store and persistent log and releases both locks. Preparing
again requires the independently pinned certificate and current valid state.

Before mutable log startup, the admitted path requires the exact existing log
schema, protected file custody and an identity bound to this application instance
and enrolled manifest. Missing tables are refused rather than recreated. It then
uses the certificate-derived founding public trust to verify current authority,
retained entry capsules and snapshots; the local learner's provisioned verifier
need not include other machines. Ordinary startup still uses its original
configured-trust rules.

The attested chain prefix, applied index and signed logical-state minimum are
checked for actual state and verified staged snapshots. Cached reads retain the
index/sequence floor and exact digest at equal sequence. This prevents a valid
same-sequence alternative or older applied boundary from bypassing the source
minimum through a cache. It does not provide an external monotonic witness or
reject every replay of a later complete valid checkpoint.

A successful persistent open may change SQLite journal headers and sidecars.
Initial whole-file hashes are therefore not live-store checks. Protected logical
state and log identity remain checked, and retained local log/snapshot signatures
must verify after restart. Durable replay has a 120-second work budget after
policy prechecks; exhaustion refuses the opening and does not reset voting state.

Manifest 28 uses [signed hard state](raft-hard-state.md) for local term, vote and
commit metadata. Fresh learner logs use the target's own current signature at the
source snapshot index, and recovery requires that exact initial boundary and a
zero vote. Runtime reads verify the signature and its local admission/manifest
binding; missing or unsigned values are refused. This stage establishes local
persistent storage ownership, not live learner catch-up, network admission,
readiness or removed-node cleanup.

This is a library-level ownership stage, not a service command or deployment
procedure. Do not delete the quarantine marker to activate a candidate. Controlled
release under current authorization, actual consensus attachment and live
membership submission remain incomplete. Ordinary Store and Node startup remain
strict and cannot open this version-4 candidate.

## Fresh service snapshot refresh under quarantine

Manifest 29 adds this refresh protocol. An owned `Opening::activation_request`
creates a fresh challenge bound to its
local receipt, instance, chain, applied index and logical head. The source
`authorize_service` path returns a grant and consistent snapshot. Acceptance
authenticates the issuer using independently known authority before trusting an
extending chain or parsing SQLite bytes. Both old and current voter authority,
the exact challenge, snapshot digest and current target membership must agree.

The grant remains short-lived. Acceptance rechecks its deadline before the
durable log update; slow validation may refuse an otherwise authentic export.
Obtain a new challenge and grant after expiry rather than extending the deadline
or retrying an old grant. Snapshot installation preserves the local voting
boundary, signs new hard state locally and refuses committed-tail rollback.
The log commit precedes the application copy. After an uncertain result,
preserve the actual root and cold-open it through its certificate so authenticated
durable replay can reconcile the copy. Do not restore only one of those files or
delete the log to force a retry.

The returned `Authorized` owner still retains quarantine and sealed storage.
It exposes neither a customer service nor a running consensus node. Its
`start_learner` method can consume the owned storage as described below.
Controlled release and online membership remain separate acceptance gates.

## Quarantined learner replication

After a successful fresh snapshot refresh, `Authorized::start_learner` consumes
the authorized owner and starts a restricted consensus worker and mutually
authenticated peer listener. It transfers the existing application and log
owners; it does not reopen either component or acquire substitute lock files.
The original sealed Store stays inside the worker for its entire lifetime.

The returned `cluster::quarantined::Learner` exposes only `status` and `shutdown`.
There is no Store, Node, write, unseal, key-custody or quarantine-release handle.
The local member must be an ordinary learner, never a current/outgoing voter or
a pending demotion. Startup rechecks the grant deadline through caller acceptance.
Once accepted, replication does not require a human session or periodic grant
renewal. Restart needs a fresh opening, challenge, grant and current snapshot.

The worker rechecks local ownership, the quarantine marker and its non-voting
role while processing replication. A missing marker, invalid ownership or a
snapshot that would promote or remove the local learner stops the worker.
Incoming proposal messages are refused, and this owner cannot originate writes.
Its key-ready status stays false. The existing live configuration-change guards
also remain enabled: this path does not authorize learner promotion or removal.

Use `shutdown` to stop the worker, wait for storage locks to be released and
receive any prior worker error. Dropping the handle requests shutdown but does
not wait; the worker keeps the locks until it actually exits. After a fault,
preserve the application, log, receipt, pins and quarantine marker. Diagnose the
refusal through the certificate-aware opening workflow rather than deleting
state or removing quarantine. Ordinary service startup remains refused.

This is a library-level restricted replication stage. There is no service CLI
activation workflow or public online-join API yet. Customer serving, key-custody
attachment, promotion, controlled quarantine release and their deployment gates
remain unfinished. Its local peer-denial collector has no newly qualified
durable audit-publishing integration.

## Authority boundary

The artifact is a trusted-server assertion authenticated by a current source
voter, with an independently pinned provisioning digest. It is not a threshold
cryptographic proof of consensus. A snapshot cannot establish trust in an
unknown signer merely by carrying its own verification keys.

Successful verification and root preparation grant no runtime admission, voting,
unsealing or customer access. Runtime activation must verify current authority,
protected state, receipts and local ownership before enabling network or request
authority. Learners retain
eight local signing purposes, including `raft-hard-state`; this adds no `TrustTransition`
permission or generic admission privilege. Never copy another node's voting
state or reuse founding bootstrap to create a learner or replace a lost voter.

## Focused evidence

The enrollment tests cover an unknown-to-founding signer with an independently
pinned artifact, authentication before SQLite parsing, altered snapshots and
artifacts, wrong pins/targets/manifests, expiry, role restrictions, committed and
reconciled storage authority, no export mutations, and release of a failed live
leader reservation. Separate descriptor checks cover missing, malformed,
duplicate and changed admission instances. These checks do not qualify live
learner installation, deployment capacity or complete cluster operations.

## Remaining customer-service installation gate

The sealed ownership stage now supplies a cluster-required Store and persistent
log, bound to the independently trusted root, committed descriptor, local key and
logical instance. It cannot initialize, unseal or serve customers. It does not
borrow a voter's generic admission permission.

Restricted quarantined learner startup now consumes the existing owners as
described above. Customer-service Node startup must also consume already-owned storage without reopening
or duplicating voting ownership, preserve the matching physical application root
and denial collector, and derive current peers from protected state. Ordinary
founding-node configuration validation is not sufficient.

The quarantined Store may have an older opening-verification cache after its
replication worker advances application state. Service attachment must reconcile
that cache and the identity policy with the live durable owner before exposing
unseal, customer reads or writes. Audit and key-custody callbacks must share that
same owner and denial collector. An owned sealed Store alone does not establish
that those callbacks or their revocation behavior are ready.

Preparation now publishes only authenticated, validated state and fresh local
log ownership under quarantine. Customer-service activation must re-establish current
membership and ownership, consume the reconciled preparation, and retain fail-closed
restart/retry behavior. It must not treat a past enrollment or local receipt as
proof that the node is still authorized by the current cluster.

Activation authority can be newer than the prepared snapshot. Startup must not
replace only the configured peer list while retaining an older application and
voting configuration as if they were current. Before releasing quarantine,
establish a consistent authenticated application/snapshot/log boundary under the
fresh authorization, or implement an explicitly restricted catch-up mode pinned
to its minimum current authority. Normal peer RPCs, custody and customer readiness
must not be published from the older snapshot. New source signers must already
be authenticated by independent authorization before parsing their SQLite bytes.

Acceptance checks must cover wrong local identity and instance, substituted or
expired enrollment, corrupted state, partial publication, competing installers,
restart before attachment, stale membership, catch-up and later promotion.
Customer readiness must remain false until normal current-authority and
majority checks pass. Removed-node shutdown and key clearing must agree with the
same membership lifecycle before the operator commit route is enabled.

## Observe managed learner readiness

Run `pqc-control membership-readiness OPERATOR_CONFIG NODE_ID` against the
current leader after starting the admitted learner with `learner-service`.
The caller needs a currently authorized human membership-admin identity.
The equivalent private endpoint is
`POST /v1/system/cluster/membership/learner-readiness` with `{"node_id":4}`.

A successful response has `state: learner_ready`, the requested `target_node`,
and `promotion_authorized: false`. Its signed observation binds the current
authority, leader term, target machine and admitted instance, applied boundary,
logical head and a five-second deadline. Restricted enrollment workers and
voters cannot answer as managed learners. The learner must remain sealed with
no resident or prepared storage keys and retain its attached application owner.

This diagnostic does not grant voting rights or key custody. The separate
[promotion workflow](learner-promotion.md) must collect its own fresh observations
inside the proposal reservation. Refusal can indicate an unavailable quorum, catch-up delay,
stopped learner, changed authority or expired observation. Check those conditions
before requesting a fresh observation; serialized evidence is not authorization.
Manifest 33 adds the separate readiness peer channel.
