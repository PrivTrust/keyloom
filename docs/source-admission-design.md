# Durable source quiescence, retirement and activation

Status: the [mandatory guard foundation](component-admission.md) has a bounded
engineering checkpoint. [Authorized source quiescence](source-quiescence.md) is
implemented with focused engineering checks. Abort inventory and full-roster
authorization, durable abort readiness, all-source commit publication and public
decision verification are
implemented, without restoring admission by themselves. Local return preparation,
archive delivery, completion and proof-aware admission have native integration
checkpoints. Separately approved [terminal retirement](source-retirement.md)
has native standalone and real-voter checkpoints. Authenticated public successor
configuration inspection is implemented; its standalone both-cipher API/CLI
workflow passed and its extended real-voter validation is recorded separately.
Exact configuration approval has native both-cipher checkpoints. Public settings
generation has native standalone both-cipher and default-cipher real-voter checkpoints.
Local successor readiness selection, status and public receipts have native/Linux
standalone both-cipher API/CLI checkpoints. Complete-set authorization has matching scoped checkpoints
([operator guide](successor-activation.md)). Signed local handoff preparation/status
is under validation; active cutover and runtime successor admission remain open.
The existing
[artifact-graph preparation](artifact-graph-preparation.md) approves immutable
outputs only. Hardware integration and backup implementation remain excluded.

## Required ordering

Changing source directories one at a time cannot atomically fence an installation.
If a coordinator stops after fencing one of three nodes, the other two could
restart the old graph. Output quarantine prevents dual admission at that point,
but it does not establish complete source quiescence. Do not describe a partial
set of tombstones as complete retirement.

Introduce a durable quiescence stage before retirement. Every source must have a
verified startup guard that refuses admission before the first source is retired.
Only a complete, independently checked guard-receipt set permits retirement to
begin. Once that set is complete, interruption at any later pre-activation stage
must leave both graphs unable to admit work until reconciliation. No atomic
multi-directory rename or external hardware service is assumed.

The stages are:

1. Prepare and approve the complete transformed artifact graph.
2. Approve a fresh quiescence plan; install each source guard under custody.
3. Verify every source guard and publish a complete quiescence certificate.
4. Retire source guards and verify the complete retirement receipt set.
5. Generate and approve exact successor runtime configuration; install local
   readiness pins and collect every successor readiness receipt.
6. Publish the final activation commit only after all earlier receipts are
   durable. Runtime admission requires that commit and the exact local pin.

During incomplete stage 2, some unguarded original components could still restart
after a coordinator crash. No source is yet retired and every output stays
quarantined. Never issue the stage-3 certificate for a partial guard set. If the
unguarded graph changes, the old preparation is stale: reconcile or authorize an
abort, restore normal old-graph catch-up, then take a new capture. Do not reconstruct
missing state or silently update an approved baseline.

## Mandatory startup guard

Every component needs a mandatory, versioned admission-guard binding in its
startup anchor. A service binding covers its logical store and any associated
Raft state/transport; local-audit and receiver roots have their own bindings.
A missing guard beside existing state, an invalid signature, an unknown phase or
a conflicting operation must refuse startup before listeners, private-key work,
application mutations or audit publishing. Public read-only ceremony inspection
remains available under ownership locks.

The guard identifies the component, root instance, machine scope/node, machine
trust tip, base/target epoch, phase, revision, preceding guard fingerprint and
operation fingerprint. Bind these identities to the immutable startup anchor;
a standalone JSON sidecar that old startup paths simply ignore is insufficient.
A new component format must make older binaries reject the guarded state rather
than ignore its policy. There is no optional legacy-admission fallback.

Initialization may create an active genesis guard only for a genuinely new root.
An existing database or anchor with a missing guard is not initialization. Never
repair it by resetting the database, inventing a genesis guard or assuming an
active phase. Development format breaks require explicit fresh state; do not
delete existing state automatically.

A transformed output has a separate staged guard, bound to its transformation
permit, predecessor root instance, successor identity and target epoch. It cannot
become active merely because its quarantine marker is removed. A ready pin and
final activation commit remain mandatory. Keep signed framing acyclic: staged
guards refer to the already approved transformation permit; component receipts
bind those guards; preparation binds those receipts; later certificates bind the
completed preparation. Do not place a preparation hash inside data that the
preparation hash itself includes.

Use the established machine-signature implementation and separate versioned
purpose domains for guard transitions and each certificate. Do not introduce
custom cryptography. Set explicit parser, roster, history and aggregate byte
bounds and require canonical framing. Mandatory guard payloads require new
component/capture/transformation/preparation authorization versions together;
existing approvals must not acquire authority over added fields or transitions.

## Quiescence and abort

A quiescence plan binds the prepared graph, exact original fingerprints, observed
active guards, all source/output component identities, epochs and a fresh custody
intent. Obtain the complete current and successor machine rosters. Expired
preparation evidence may be checked historically, but cannot itself authorize a
new guard write. New authorization must establish current custody of the same
operation and unchanged data.

Install a durable local intent before changing a guard. Startup must refuse when
an incomplete local transition intent exists, even if an older active guard is
still present. Write a new private guard file, sync it, atomically replace the
current guard while retaining the component ownership lock, and sync the parent.
Then publish a receipt binding the exact before/after guard hashes and the
quiescence plan. A crash may leave an active guard plus an intent, or a quiesced
guard; either case refuses admission for that component. Never remove an intent
merely because it appears incomplete.

Quiescence must not re-encrypt customer records, alter customer wrapping keys,
change a Raft position, replay retained SQL or rewrite audit history. Source
reinspection needs an explicit permitted-change validator: only the newly
approved guard/intent fields may differ from the preparation baseline. Ordinary
integrity verification must not bless arbitrary changed source files.

Before publishing the complete quiescence certificate, reacquire every source
ownership lock, verify every guard and receipt, verify unchanged source contents
apart from authorized guard transitions, and recheck every output. A missing,
invalid or offline component is a refusal. Retrying a completed operation returns
its existing durable receipt; a conflicting operation never overwrites it.
Reconciliation reports actual evidence separately from claimed intent.

An abort is a separately approved transition, not deletion of a guard. It is
allowed only before any source is retired, after checking all roots and proving
there are no missing/uncertain retirement transitions. Bind the exact observed
guard states and unchanged machine epoch, and collect the full current/successor
rosters. An abort may return only to the original graph; outputs remain staged.
If unguarded old replicas advanced during interrupted quiescence, verify their
individual signed states and allow ordinary old-graph catch-up after the approved
abort. Do not require a forged common checkpoint or copy old records over newer
committed state. Subsequent preparation needs a new consistent capture.

The [abort design](source-abort-design.md) refines current-state validation,
the complete return decision and delayed local reconciliation. Its implementation
is undergoing expanded integration checks; it is not a manual file-repair procedure.

## Retirement and readiness

The [successor configuration contract](source-successor-configuration.md) records
the exact path, policy-preservation, approval and local-readiness requirements,
and distinguishes its implemented structural preflight from remaining stages.

A source may move from quiesced to retired only for the operation named by the
complete quiescence certificate. Retired is terminal for the original root;
ordinary unlock/unseal, initialization, configuration reload and startup cannot
clear it. Missing files or an uncertain write are not evidence of retirement.
Use the same intent/write/sync/receipt discipline and verify every source's
durable retired guard before producing the complete retirement certificate.
After the first retirement, abort-to-old-admission is forbidden; reconciliation
must continue the authorized operation forward or remain closed.

Generate runtime configuration only after identifying all exact successor roots,
public trust tips, private credential references and operator/customer/peer
endpoints. Private material stays with local custodians. A coordinator may check
public fingerprints and custody/possession evidence; it must not gather private
keys centrally. Bind the actual configuration bytes and their approved locations
to a readiness plan. Preserve the private/non-root deployment contract and keep
new configuration outside immutable component payload sets unless the new format
explicitly authorizes those files.

Each successor must validate its local guard, prepared component receipt,
complete retirement certificate, configured identity and exact runtime
configuration before installing a durable readiness pin. A pin identifies the
component/root instance, target epoch, preparation, readiness plan and
configuration hash. It does not grant admission by itself. Collect a readiness
receipt from every successor; missing members do not reduce the roster.

## Final activation decision

The final activation commit binds the complete preparation, quiescence,
retirement and readiness certificates, exact successor graph and configuration
map. It is verifiable from the complete signed successor readiness set; there
must be no unreviewed coordinator secret that can bypass missing participants.
Publish it only after all local pins and receipts are durable.

Before that commit exists, all original guards are quiesced/retired and outputs
remain non-admitting: both graphs deny admission. After the commit is durable, logical
activation is decided. Delivering the same immutable commit to remaining ready
nodes is reconciliation, not a new activation decision. New nodes may admit only
with the exact local pin and commit. Old nodes remain retired. Lost replies must
not create a second operation or mixed epochs.

Runtime must check component identity, instance, epoch, machine trust, prepared
receipt, configuration hash and final commit before any listener or customer
mutation. Marker removal alone never authorizes anything. A stale configuration,
missing pin, wrong receipt, retired key or conflicting commit must refuse without
rewriting evidence. Preserve cold sealed startup and manual quorum unsealing;
activation is not customer-key unsealing.

## Required acceptance evidence

- New initialization, all existing-state refusal cases, and every startup path
  must enforce the mandatory guard before admission. Cover service, receiver,
  local-audit, Raft transport and operator/private-key paths. Verify that older
  formats/binaries cannot silently bypass the guard contract.
- Inject failures at each intent write, file sync, replacement, directory sync,
  receipt publication and final-certificate boundary. Record actual process exit
  and durable state. Every pre-commit interrupted state must reconcile without
  dual admission or unauthorized old admission after complete quiescence.
- Exercise partial quiescence, an old majority advancing before full quiescence,
  approved abort/catch-up, complete quiescence, partial retirement, lost replies,
  missing participants, expired witnesses and conflicting operation IDs.
- Verify exact customer ciphertext/wrappers, disabled state, denials, profiles,
  queued/pending audit content and acknowledgements throughout. Preserve Raft
  hard state, retained entry bytes, applied position and coherent snapshots.
- Run complete standalone and three-voter ceremonies with both storage ciphers.
  Perform cold sealed startup, manual unseal, customer mutations, audit drain,
  historical verification, restart and retired-signer rejection. Qualify both
  hardened six-SDK matrices against the activated source tree.
- Distinguish fault-injection/forced-process-exit evidence from actual power-loss
  and filesystem qualification. QA owns final production deployment qualification;
  do not imply one type of evidence proves another.

Persistent guards protect cooperating startup and operation. A privileged host
owner can restore an entire earlier graph, guard, configuration and trust history.
Preventing that complete rollback requires an independently maintained authority
or monotonic anchor. Do not claim that local signed files alone establish such
protection. Recovery from older backups requires a separate revocation/recovery
policy and is not implemented by this workstream.
