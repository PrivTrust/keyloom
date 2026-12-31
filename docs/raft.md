# Integrated Raft storage and leader mode

## Current release scope

The immediate release target is an explicitly provisioned fixed roster of
three voters. Five-voter support has historical test coverage but is not
required to close this bounded three-voter candidate. Use the
[HA completion checklist](ha-release-checklist.md) for current-source status
and the [release plan](release-plan.md) for acceptance gates.
Advanced membership and machine-authority ceremonies below describe development
work; they are outside this release's supported operating procedure.
Do not edit a live roster to replace a failed node.

Customer HTTP requests are not forwarded by the service. The deployment must
route to the ready leader as described under leadership and routing below.
The standalone Compose file is not a multi-node HA deployment recipe.

Current development format: **manifest 34**, including protected
[authorization generation](identity.md#durable-authorization-generation), explicit
peer RPC promotion grants, [stable rooted compatibility](peer-rpc-authority.md),
[peer-audit authority binding](peer-audit.md#committed-authority-binding),
[storage preparation/control binding](peer-key-preparation.md#authority-bound-transcript),
[historical maintenance authorization](peer-key-preparation.md#historical-commit-and-current-membership),
current local membership observation, and root-aware read-only opening with verified
effective transport descriptors. Manifest 25 adds exact learner admission
instances and the [independently pinned enrollment export](learner-enrollment.md).
Manifest 30 enables online learner admission through server-collected human
approvals, target possession and protected outcome lookup. The enrollment Rust
APIs can prepare a refreshed root and start quarantined replication. Customer
service activation has scoped checkpoints. Manifest 34 adds
[explicit three-to-five promotion](learner-promotion.md), signed learner
readiness in durable membership revisions and separately approved joint
completion. Its hardened release-process workflow has passed for both storage
ciphers; debug-profile latency and wider operational qualification remain open.
Removal and replacement remain unfinished. The contract
explains the required pins; never remove quarantine markers to activate a node.
Fresh leader grants, source-attested logical minima and role-specific certificates
authenticate the managed runtime's opening and catch-up workflow. Runtime
admission requires the explicit `learner-service` startup described below;
enrollment artifacts or a certificate alone do not activate a service.
Use fresh development stores; existing older formats are rejected without repair
or migration. Keep directories containing valuable keys intact.

Manifest 31 pins the private provisioning protocol. Manifest 32 adds the
managed enrolled runtime policy. `pqc-control learner-service TARGET_CONFIG
SOURCE_OPERATOR_CONFIG JOURNAL_DIRECTORY` consumes the original sealed owners
and a fresh source authorization, records or reconciles `service-plan.json`,
and attaches the common daemon identity, audit and socket stack. The learner
remains sealed and non-ready. The quarantine marker remains an ordinary-startup
rejection fence; never delete it. See the
[activation gates](learner-service-design.md#acceptance-gates) for pending validation.

Raft mode uses each pod's persistent disk for an encrypted private-key store and
a durable consensus log. It does not need PostgreSQL or MySQL. Standalone mode
remains the default when `cluster` is absent. This first implementation supports
an explicitly provisioned group of **three or five voters**; the documented production qualification and operational limits still apply.

Membership planning and enrollment exports reserve an exact next log position
after a fresh majority barrier. Acquisition first closes new proposal admission
for a bounded drain of already accepted work. Heartbeats and replication continue
during that drain. Once the leader has applied its committed tail, the worker
grants the reservation to the original caller. The drain and granted reservation
each have a five-second limit; expiry, leadership change or a disconnected caller
cannot grant a usable reservation. A competing caller cannot replace the owner.
This prevents background audit barriers from repeatedly racing the initial
drained-position check. It does not retry membership submissions or turn an
uncertain outcome into proof of rollback.

Online membership changes and lost-voter replacement are outside the current
fixed-roster release scope. Development evidence for individual actions is
recorded separately; it does not qualify them for this release.
The [membership implementation contract](cluster-membership-design.md)
defines their required authority, persistence and failure behavior. It is a
design document, not permission to edit a live voter list or restart a minority
as a replacement quorum.

## What Raft coordinates

The implementation uses TiKV's Rust Raft library for elections, voting and log
commitment. The service supplies durable SQLite log storage, a deterministic
state machine, snapshots and mutually authenticated TLS peer transport.

| State or action | Cluster behavior |
|---|---|
| Client cryptographic operations | The active leader serves mutations and cryptographic operations. Explicit profiles, public-key and identity reads can execute on synchronized members. A majority-committed barrier before and after requests fences isolated or replaced leaders. |
| Private-key records | Ciphertext, metadata and lifecycle changes replicate through Raft. The leader never acknowledges a speculative local SQLite commit. |
| Key hierarchy and storage cipher | The encrypted hierarchy and its pinned cipher replicate. Shamir shares, reconstructed unseal keys, plaintext root keys and plaintext storage keys are not replicated. |
| Encryption usage accounting | Reservations commit before encryption, including attempts that later fail. A failed reservation cannot authorize a private-key write. |
| Rekey and storage rotation | The transaction, encrypted records, old-share retirement and completion audit/receipt commit together. Partial, uncommitted transactions do not become authoritative. |
| Identity revocation | Denials replicate and are refreshed from committed state before request authentication. |
| Identity role-policy reload | The leader commits the new policy digest and completion audit atomically. Each node loads its local policy file only when its digest matches that committed value. A mismatched or missing file fails authentication admission closed. |
| Human ceremony progress | Local to each pod. Partial shares and approvals are never replicated; restart a pending ceremony after leadership loss. |
| Sealing | Local emergency seal remains per pod. Opt-in [centralized custody](centralized-unseal.md) adds leader-authorized cluster open/closed epochs and automatic key delivery to admitted voters. |
| Audit | Replicated. Standby unseal/seal metadata uses the authenticated, encrypted [peer audit protocol](peer-audit.md); the leader plans and commits its persistent envelope. |

Private-key material, key metadata and hierarchy envelopes are encrypted at rest.
Record disabled status and the key inventory are authenticated. Tenant/key
routing indexes remain visible. Profiles,
audit records and identity denials retain their existing
confidentiality boundary. Signed logical state authenticates their contents and
complete inventory, while Raft peer TLS protects them in transit;
Raft does not add authenticated encryption to every logical storage field. It
handles crash/network faults, not malicious voting members; keep hosts and peer
credentials within the trusted deployment boundary.

## Provisioning

Start from [the Raft service example](../config/raft.example.json) and
[identity requirements](identity.md). Its IDs, names, CA paths and certificate
fingerprints are placeholders, not production credentials.

Each pod needs:

- A stable, unique `node_id` and a unique cluster ID shared by this group only.
- The same complete three- or five-voter list. Each peer declares `id`, TCP
  `address`, certificate `server_name` and lowercase DER-certificate SHA-384
  fingerprint in `certificate_sha384`.
- A dedicated persistent volume containing its application database and Raft
  directory. Do not share one SQLite file or volume between pods.
- An existing private mode-0700 Raft directory. The service owns it exclusively
  through a filesystem lock and binds its persisted voting identity to the
  cluster ID, voter IDs, protocol version and application policy.
- A CA bundle and its own unique TLS certificate/private key. Certificate SANs
  must match `server_name`; peer certificates need server and client TLS usage.
  Private key files must be regular, non-symlink files, mode 0400 or 0600,
  readable by the service UID. Public certificate/CA files cannot be group/world
  writable. TLS material is bounded to 64 KiB per file.
- Identical registry revisions, client/tenant grants, storage cipher and Shamir
  settings. Disagreement rejects peer communication or restart rather than
  silently selecting a different storage/security policy.
- The same identity policy and provisioned public JWKS. Policy files are mounted
  locally; no IdP or JWKS HTTP request is added to normal verification.

The Raft listener is a **private peer TCP port**, separate from the customer and
operator Unix sockets. Limit network access to cluster pods. It speaks a bounded
binary protocol over TLS 1.3 with certificate validation, per-member certificate
pins, cluster identity and manifest checks. It is not an HTTP customer gateway.
The Rustls AWS-LC provider supplies TLS cryptography; this is not a claim that
certificate authentication or the complete deployment is post-quantum qualified.

Like identity policy files, Kubernetes projected Secret/ConfigMap symlinks must
be copied into an approved regular-file directory with the service UID and
required permissions, or supplied through an appropriate regular-file CSI setup.

For Kubernetes, peer discovery must include sealed and non-serving voters. Use
stable StatefulSet DNS and a separate headless peer Service with
`publishNotReadyAddresses: true`. Do not use leader-only customer readiness as
the peer-discovery or StatefulSet rollout progress gate: healthy followers must
remain reachable. Initial formation must start enough voters concurrently, for
example with `podManagementPolicy: Parallel`. Gateway backend selection is a
separate concern from pod/peer liveness.

Keep each pod's voting state on durable storage across rescheduling. Do not clone
one node's Raft directory into another node or assign two processes one node ID.

## First cluster bootstrap

1. Provision the complete voter group, certificates, identity policy, directories
   and empty per-pod databases. Existing standalone encrypted databases are
   rejected; this version does not migrate or overwrite them.
2. Start each voter once with `pqc-service CONFIG --bootstrap-raft`. This flag is
   for forming a **new** cluster, not for recovery of a lost voter.
3. After the voting identities are durable, remove the bootstrap flag from the
   normal deployment command. Restart one node at a time if needed to change
   the command. Subsequent starts use `pqc-service CONFIG` with the same PVC.
4. Inspect authenticated operator status on each node. `cluster.is_leader` names
   the local Raft role and `cluster.leader_id` identifies the current leader.
   Initial leader election can happen while all storage keyrings are sealed.
5. Submit the authenticated Shamir quorum to the leader with initialization
   enabled, exactly once. This creates and replicates one encrypted hierarchy.
6. Unseal every standby separately with the same cluster shares and custodian
   identities, without initialization. A node becomes a failover-ready standby
   only after its local storage keyring has been unlocked.

A normal restart with missing voting state fails closed. **Never add the bootstrap
flag to get a missing-PVC error to disappear.** A voter that forgot its term/vote
cannot safely be recreated under the old ID in a live group. Online membership
replacement and disaster-recovery tooling remain outside this initial fixed
membership implementation.

## Leadership, routing and availability

Three voters tolerate one unavailable voter; five tolerate two. The remaining
nodes must communicate and retain a voting majority. No majority means no new
committed barriers, writes, customer crypto responses, or successful unseal audit
completion. Operator status and local sealing remain available independently of
majority admission, subject to their existing authentication and rate limits.
Local status and sealing use locally applied authorization during a partition;
they do not prove global revocation freshness. Key-changing operations and
customer crypto require majority synchronization. Local key removal can succeed
while a seal returns HTTP 503 because its replicated audit could not commit;
inspect local status rather than assuming that error means keys remain active.

The status response includes `cluster` (null in standalone mode), with:

- `node_id`, `leader_id`, `term`, `commit_index` and `applied_index`.
- `is_leader`, `faulted` and `key_ready`. Key readiness means the resident storage
  key version matches the replicated active version; it does not itself grant
  permission to serve requests without a fresh majority barrier.

A sealed or stale-key leader requests leadership transfer to a reachable standby
advertising the current unlocked key version. Standbys can vote and replicate
ciphertext while sealed; they cannot perform private-key operations. There is no
insecure key-distribution shortcut to turn them into unsealed nodes.

Customer requests can reach any current, unsealed, ready voter. The explicit
[read endpoints](api.md#replicated-reads) execute locally after synchronization.
Other customer requests are forwarded internally to the leader over pinned
peer mTLS; the leader reauthenticates the original caller and executes the
normal operation. Shared mutations still commit through Raft. See
[customer forwarding](customer-forwarding.md) for bounds and uncertain outcomes.

Use private `ready` for the general customer backend pool. It now includes
eligible followers. Use `leader-ready` when management needs the active node,
and `read-ready` only for a pool limited to local read endpoints. Successful
profile discovery is not proof of leadership. Operator APIs are not forwarded;
local seal/unseal remain separate; centralized custody and shared ceremonies require the leader.
Do not use expiring human sessions as unattended readiness credentials.

A timeout can have an unknown outcome: a proposal may commit after its caller
stops waiting. Check durable maintenance receipts before retrying rekey/rotation.
This implementation does not promise exactly-once application requests.

## Bounded worker startup and shutdown

Raft worker preparation has a 60-second budget for storage authentication,
consensus construction, TLS loading and listener preparation. This is not a
whole-process startup objective or customer-readiness guarantee. The worker
cannot enter its consensus loop until its caller accepts the prepared result.
A timed-out or abandoned caller cancels that activation; slow verification must
not leave an independently running voter behind. Cancellation is checked between
storage-validation phases and retained log entries. An individual filesystem or
cryptographic operation may still need to finish before its resources close.

On timeout or startup failure, preserve the complete state directory and
diagnostics. Wait for the failed process and ownership locks to finish draining
before retrying. Failure does not prove that initial provisioning wrote nothing;
never delete voting state or rebootstrap a live cluster to clear this error.
Slow/failed startup emits bounded redacted `raft_startup` diagnostics with stage,
elapsed time and storage-validation duration when available. They are process
observations, not durable audit receipts or proof that the node can serve keys.

Explicit shutdown and dropping the final local node handle set a dedicated stop
signal as well as waking the event loop. A full ordinary event queue cannot
discard that stop request. Graceful draining still depends on current storage
work completing; do not infer physical power-loss resilience from this signal.

## Unsealing, rotation and offboarding

Restarting a process clears its resident application keyring. In local mode,
manually unseal that pod again. With [centralized custody](centralized-unseal.md),
an admitted voter can retrieve current storage keys from a warm authorized member.
A fully cold group still needs one new cluster quorum ceremony.

Rekeying changes the unseal hierarchy but can retain the current storage keyring;
current standbys can remain unsealed after reconciliation. Old shares no longer
unlock the active hierarchy. Storage-key rotation creates a new storage keyring.
Standbys cannot derive it from the previous keyring. Use the separately approved
standby distribution workflow, centralized custody, or manual unseal, and check
each intended member is ready before relying on it for failover.

The [standby key-distribution contract](standby-key-distribution-design.md)
describes the separately approved transfer to already-unsealed nodes. Centralized
custody also supports authorized sealed voters under a committed open epoch.

Perform identity disable/enable, token revocation, policy reload and key-maintenance
commits on the leader. To change role bindings, first provision the new identity
policy file on every pod, then run the authenticated leader reload. Replicas adopt
only the quorum-committed digest. Token getters and workload renewal continue to
operate without human sessions. An uncertain revocation persistence failure makes
that process fail closed; repair/reconcile and restart it before relying on access.

A local seal does not stop other unsealed nodes. Use centralized cluster seal
for persistent cluster lockdown and confirm local clearing on each member. In
local mode, seal every node and restrict gateway routing. Partial quorum
ceremonies remain local and must be repeated if their owning process is lost.

Raft logs and snapshots are also historical custody material. Lifecycle changes
request a fresh snapshot and log compaction; secure deletion and WAL truncation
reduce retained live history, but do not guarantee erasure from SSDs, disconnected
replicas, old snapshots, backups or copied logs. Old quorums may still unlock old
captured hierarchies. Reconcile backup and retired-disk custody after offboarding. If a prior quorum or
storage keyring may have been exposed, also perform storage-key rotation in a
controlled maintenance window with backend access restricted. Rekeying the unseal
hierarchy alone does not replace a previously copied storage keyring, and neither
operation can revoke private keys already disclosed outside the service.

## TLS certificate renewal

Each peer can provision up to two additional fingerprints in
`additional_certificate_sha384`. Pins and routing addresses are deployment trust
settings, not new Raft voter identities. Renew without resetting voting state:

1. Add the new certificate pin alongside the existing pin on every node. Include
   overlapping CA roots when needed; roll nodes one at a time and unseal them.
2. Install the new certificate/key on its owning pod and restart/unseal that pod.
   Other members must already accept its new certificate.
3. Remove the expired/retired pin after every member accepts the replacement.

Never copy public test keys from `tests/fixtures` into a real deployment. There is
no automatic certificate issuer or certificate-file watcher in this version.

## Current bounds and qualification

- Keep the provisioned three-voter release roster fixed. Learner admission,
  promotion/removal and replacement have separate development workflows and
  scoped evidence; they are not supported operations for this candidate.
  Automatic lost-PVC replacement and whole-cluster restore are not promised.
  See [membership submission](membership-submission.md) for development scope.
- Existing profile/catalog/client-policy changes are not a supported online
  cluster configuration transition. Plan that management workflow before using
  this mode for deployments requiring live policy/catalog expansion.
- SQLite state images are capped at 8186 pages of 4096 bytes (just under 32 MiB,
  reserving space for authenticated artifact headers).
  Staging enforces the same bound before proposing writes. Peer frames are at
  most 32 MiB and transactions at most half that limit. These are deliberate
  initial limits; tenant key quotas do not override the cluster capacity bound.
- Write planning copies the current encrypted SQLite image. Majority barriers
  currently use committed log entries rather than lease reads. Benchmark latency,
  memory, disk I/O and retained log growth before setting a production capacity.
- Peer admission, handshake count, queues, frame allocations, proposal count and
  commit waits are bounded. Persistent I/O or state-machine failures stop that
  node's storage admission instead of acknowledging unverifiable writes.
- Node fault/partition tests and SDK interoperability checks are evidence for their
  exercised cases, not independent review, full crash-consistency qualification,
  exhaustive fault injection or production HA acceptance.

Development tests may combine `--insecure-development` with `--bootstrap-raft` for
new disposable groups. Production retains memory hardening, process confinement,
JWT identities and private filesystem permissions. Building requires CMake, a C
compiler and `protoc`; the Docker build installs these in the build stage only.

## Explicit machine signing credentials

Raft nodes require independent ML-DSA-87 machine signing credentials. These
credentials authenticate replication commands, persisted log entries and snapshot
artifacts. They cannot unseal the service or decrypt customer key material.
Provision them separately from operator shares and keep private files local to
their assigned nodes.

Before starting a new development cluster, generate one identity per node:

```sh
pqc-control generate-machine-identity /secure/node-1 CLUSTER_SCOPE 1
pqc-control generate-machine-identity /secure/node-2 CLUSTER_SCOPE 2
pqc-control generate-machine-identity /secure/node-3 CLUSTER_SCOPE 3
pqc-control merge-machine-trust /secure/cluster-trust.json /secure/node-1/machine-trust.json /secure/node-2/machine-trust.json /secure/node-3/machine-trust.json
```

Use a unique cluster scope matching `cluster.cluster_id`. Set `integrity.scope`
to that value and `integrity.node_id` to the local `cluster.node_id`. Configure
absolute paths for `integrity.secret_key_file`, `integrity.trusted_keys_file` and
`integrity.audit_recipient_file`. Provision the shared public audit recipient as
described in [audit.md](audit.md); its private key stays outside every service
node. All voters must pin the same public recipient.
Distribute only the merged public trust document to all nodes. Never distribute
one node's private file to another node. The example configuration shows these
fields; replace its placeholders before use. Generation creates a new private
directory and refuses to overwrite files.

Private files must be regular files without group or world access. Public trust
files must not permit group or world writes. Final symlinks are refused for both.
The active public identity roster must exactly match the configured voter roster.
No embedded default signing identity or database-discovered trust is accepted.

The trust document supports purpose-specific sequence ranges for historical
verification. Retired keys require finite bounds and cannot authorize new
mutations. In unrooted mode, changed configured trust changes the durable cluster manifest;
this release does not provide an in-place machine-key/trust rollover workflow
or online membership changes. Rooted compatibility binds founding trust rather
than the current roster; it does not authorize configuration edits or new peers.
Editing trust in an unrooted deployment causes a manifest mismatch; do not delete durable voting state to bypass it. Historical
verification ranges are a format capability, not a completed rollover procedure.
Retain needed historical public keys. Cluster status exposes the local key fingerprint
and trust digest for operator diagnosis, never the private key.

This is a breaking development application/Raft format. Use fresh disposable
development storage and voting state. Older layouts without signed heads or
transitions are rejected. Bootstrap requires profile-and-audit-policy-only, previously unused
signed customer storage on every voter; a used standalone store cannot silently
become a new member. Existing clustered state with missing voting metadata is
refused even with the bootstrap flag. Follow the explicit recovery procedure;
never rebootstrap a lost voter into a live cluster.

The cluster manifest binds the application schema digest, signed-state format,
registry/policy, and voter IDs/public machine trust digest (founding values in
rooted mode; configured values otherwise). Each snapshot producer
verifies its complete pinned live-state inventory before signing. A receiver
verifies the capsule before SQLite staging, then verifies schema, signed logical
state and applied position before replacing durable log/application state.
Cached snapshots are checked at restart. This provides integrity, not complete
metadata/audit confidentiality or an independent valid-rollback checkpoint.

Standalone service operation also requires explicit machine credentials. The
development initializer creates disposable files, but production provisioning
remains deliberate. For the scratch container, set machine directory ownership
to the service UID (65532), use mode 0700 directories and mode 0600/0400 private
files, and mount the directory read-only at `/config/integrity`. The supplied
Compose file includes that mount. Public-only recovery uses a separate scoped
verification configuration and does not need the machine private key.

A persisted cluster marker cannot be bypassed by removing `cluster` from server
configuration. Startup refuses standalone serving, and the database wrapper
rejects local writes until its Raft node is attached. Use the supported cluster
configuration/recovery workflow; do not run an independently writable standalone
copy of replicated state.


The peer protocol manifest is version 21 and includes `keyloom:peer-audit:v2`,
`keyloom:local-observations:v2`, `keyloom:applied-membership:v1` and
`keyloom:founding-authority:v1`, `keyloom:membership-view:v2` and
`keyloom:membership-chain:v1`, `keyloom:membership-application:v1` and
`membership-peer-rpc-grants:v1`.
Mixed peer protocol versions are unsupported. Use fresh development state for
this pre-release format change; do not copy a manifest from an older cluster or
remove an existing cluster marker to force startup. See [peer audit sequencing](peer-audit.md)
for machine-key purpose permissions and timeout/reconciliation behavior.

Terminal consensus-worker status is now monitored independently of applied-index
notifications. Automatic fault sealing and coarse peer observations are described
in [automatic observations](automatic-observations.md), including their engineering
qualification evidence and limitations. Node startup must receive the Store's exact denial
collector before networking starts; attaching a different collector is refused.


## Applied membership development format

Manifest 11 introduced a signed `cluster_membership` record for immutable bootstrap and
complete applied configuration. Restart uses that authenticated record, not a
reconstructed peer list. Missing or inconsistent membership fails closed even
with `--bootstrap-raft`; never delete voting state or valuable keys to clear it.
Snapshot metadata and its signed SQLite payload must agree on configuration.
Use fresh disposable development state for this format; no migration is supplied.
Manifest 30 separately enables only learner admission. See
[the online membership contract](cluster-membership-design.md) for that workflow
and the remaining customer-service and role-change gates.


## Optional founding authority

Manifest 12 adds `cluster_authority` to the signed inventory. Rooted mode pins
a canonical founding document, requires its explicit public trust and a loaded
identity policy, and uses verified descriptors instead of advisory seeds. Initial
policy must match at fresh bootstrap; subsequent restart checks current committed
policy. An existing rooted store cannot lose/change its pin or regenerate a
missing root. Normal SQL, snapshots and stopped inspection share this boundary.
See [the host preparation and startup procedure](founding-authority.md).

Both rooted and unrooted fixed modes require fresh development cluster state
for this schema/protocol version. Preserve older directories and their matching
builds. Rooted machine-authority transformation, online revisions, learner
admission and roster changes remain unavailable. These modes do not themselves authorize automatic unlocking; centralized custody
is a separate explicit ceremony.


## Current local membership observation

Membership status verifies the signed logical state, complete committed authority
chain, applied configuration and receipt inventory against the independently
configured root pin. The local owner view must match that same pinned application
read before and after projection. The database read starts after taking the owner
fence; an older WAL snapshot cannot report authority superseded by an already
committed change. The existing majority barrier still precedes operator status.

`mode` is `fixed-unrooted` for the initial unrooted configuration,
`fixed-rooted` for rooted revision zero, and `managed-rooted` after verified
membership receipts. `configuration` reports actual applied voter/learner and
joint-consensus fields. `online_actions` lists `admit-learner` for rooted clusters
and is empty for unrooted clusters. `online_changes_available` means that list is
nonempty, not that every membership operation is enabled. These observations do
not themselves authorize a proposal. Other action guards remain enforced.

A local learner may obtain a read-only membership observation, but cannot obtain
voter RPC authority, approve a membership ceremony or adopt resident keys through
this observation. Removed local members, suspended authority, a closed owner and
superseded observations are refused. Membership approval-context capture requires
current local voter authority and the matching verified application; a historical
signature or old founding roster alone does not grant approval rights.

Initial service opening, fresh learner ownership and rooted snapshot bootstrap,
state transfer/promotion and removed-member service/key teardown remain separate
incomplete work. This status checkpoint does not implement those paths. Manifest
22 separates this observation/ceremony policy from older development binaries.
Use new disposable development stores and preserve valuable older directories.


## Root-aware opening and consensus attachment

The server opens cluster storage with `Store::sealed_for_cluster`. It validates
its independently configured scope and root document before interpreting stored
successor keys. Existing clustered state must pass complete signed logical-state,
rooted-chain, applied-configuration and receipt checks. The provisioned local
machine must remain a current member and prove possession of an active key for
its next state/log signing coordinates. Historically valid signatures do not
allow a removed local identity to restart service.

Existing state is checked through a read-only connection before SQLite startup
settings can change it. The configured storage cipher, audit recipient and exact
retained profile definitions must match. A fresh first-cluster store still needs
exact founding trust; unrelated trust is refused before creating its files.
Previously initialized standalone customer storage is not converted implicitly.

Until consensus attaches, the store permits verified metadata/policy/denial reads
but refuses writes, initialization, unsealing and resident-key activation. Its
opening cache contains public verification material, retains no voting owner and
is not peer admission authority. Consensus independently verifies its directory
ownership, signed voting log and snapshots, then reconciles the canonical
configuration before publishing live peer authority. Attached reads use the
owner's current verification view. They do not fall back to the opening cache
when that owner closes.

For an existing provisioned founding member, verified successor state can supply
voter, outgoing-voter and learner descriptors at restart. All existing endpoint,
certificate-pin, uniqueness and size limits remain; complete descriptors must
match the applied roles and supported voter counts. Ordinary configuration input
still requires a founding-sized roster. Editing it cannot admit a node, replace
a lost voter or authorize a role. Keep the independently pinned root unchanged;
do not copy another node's application or voting directory to make startup work.

The scoped restart check uses real local TLS and backend-applied signed successor
state for an existing voter. It keeps that node sealed and non-serving without a
majority. It does not perform a live learner join. New-member ownership, fresh
learner customer-service activation, promotion and removed-member runtime
service/key teardown remain incomplete. Online admission and majority-consistent
operator outcome lookup are now separately connected to this storage path.
Manifest 23 originally pinned this startup policy; use
fresh disposable development stores and preserve valuable older directories.


## Application-owner binding

Before attaching consensus, the store and owner must identify the same opened
application file and the same verified service-admission instance. Matching
machine credentials, cluster scope, audit recipient or application contents alone
is insufficient. This file/admission identity is separate from the cryptographic
root key. It is process-local public metadata and is not replicated or accepted
as a network ownership claim.

The binding checks the file's device/inode identity, private ownership/permissions,
regular-file status and single-link requirement. Parent-directory aliases can
refer to the same file. A separate copy, substituted admission instance, replaced
file, final-file symlink or hard-linked file is refused. Signed logical-state,
log, snapshot and membership verification still apply independently.

Call `Store::attach_cluster` before serving, or after draining workers through the
application's exclusive operation gate. Retrying the exact same live owner is
idempotent: it preserves the custody epoch, pending work and resident keys. A
rejected mismatched owner is refused before association/custody changes. A new
owner retires the previous custody epoch before peer callbacks are exposed. If
callback registration or final publication fails after the database switches,
the new owner is stopped and the store fault-seals and clears resident keys;
restart and investigate the preserved error rather than continuing partially
attached operation.

A retained verification or observation view cannot keep voting ownership alive
and refuses attachment after owner closure. Retaining the Node controller itself
is different, as described below. This binding assumes the documented private
filesystem and trusted-host boundary; it is not an anti-rollback counter or a
new-member enrollment mechanism. Manifest 24 pins the attachment policy.

### Worker-held application lock

Successful Store attachment gives the consensus worker a duplicate of the actual
flock-bearing application-anchor descriptor. This is a process-local file lease,
not a replicated ownership claim. Same-owner retries retain the existing lease.
The worker checks the anchor's physical identity as well as the captured
application root; replacing an anchor with identical bytes does not preserve
its ownership.

Dropping the Store clears its resident keys and readiness signal. An explicitly
retained Node can continue sealed replication, and its worker keeps the
application lock. A second Store cannot reopen that root while the worker is
alive or draining. To transfer the local runtime, request Node shutdown and wait
for its terminal `faulted` status before opening a replacement Store. That
terminal observation is published after runtime teardown and release of the
worker's application-lock lease. Keeping a terminal status handle does not keep
the files locked. A live Store still retains its own original descriptor until
it is dropped.
For the daemon, use normal SIGTERM shutdown and wait for process exit before
reopening its root. Sealing alone keeps consensus and its file leases running.

The service opens the Store before starting consensus and installs this lease
through attachment. A separately started low-level Node is not a substitute for
that managed startup. Quarantined learner workers already retain their original
sealed Store internally. None of these local ownership checks grants a learner
voting, customer-service or key-custody rights.


## Admitted learner storage preparation

The [certificate-aware opening stage](learner-enrollment.md#prepare-sealed-local-ownership)
can now own a sealed Store and persistent learner log under both actual component
locks. It authenticates retained entry capsules and snapshots using independently
admitted founding public trust, enforces source-attested state minima on actual
state, staged snapshots and caches, and derives descriptors from protected current
membership. This is a development library stage; it starts no consensus worker or
listener and offers no activation or unseal method. Quarantine and the current
live membership refusal guards remain in place.

Manifest 28 adds [signed hard-state metadata](raft-hard-state.md) bound to the
application admission and manifest. New writes need current machine authority;
reads retain historical applied-index authorization for membership retirement.
Existing logs refuse missing or unsigned values before mutable startup. Controlled
activation, live learner join/promotion/removal, request routing and operational
qualification remain unfinished. A signature is not a monotonic external witness
against complete valid checkpoint replay.
