# Complete successor activation authorization

Status: complete-set authorization has native/Linux standalone both-cipher
API/CLI checkpoints. Signed local handoff preparation/status has native/Linux
standalone both-cipher checkpoints. It publishes a proposal inside the assigned component root without
changing its current guard or quarantine. Active cutover and proof-aware runtime
admission are implemented under validation. Do not treat this status as a
completed activation qualification; retain quarantine until the dedicated
completion procedure succeeds.

First complete [local readiness](source-successor-configuration.md#preparing-one-local-successor)
for every prepared component. This authorization step uses public ceremony
artifacts and separately provisioned successor signing identities. The coordinator
does not gather node-private TLS credentials, customer shares or component data.
The [protocol](successor-readiness-protocol.md) specifies the full lifecycle and
its delivery requirements and qualification gates.

This is a planned stopped-graph authority workflow. Every successor signing
identity must be available to approve it; there is no automatic quorum substitute
for a missing machine signer. Lost-voter replacement and emergency machine-authority
recovery remain separate roadmap work.

## Collect the complete public readiness set

Copy each completed `successor-selection.ready.json` to the coordinator's public
ceremony directory, preferably mode 0700 and owned by the operator. New authority
files are mode 0600. Keep its returned `ready_sha384` independently of the copied
file. An intent or pin is not a ready receipt and contains no usable readiness
completion signature. Do not substitute credential-only observations.

Start with the [readiness-set example](../config/successor-readiness-set.example.json).
Replace every example path and fingerprint. Fingerprints must be the returned
96-character lowercase hexadecimal values; the example placeholders are deliberately
invalid. Include exactly one receipt for every component in the preparation,
including local-audit roots and receivers. No component may be omitted or repeated.
The prepared graph must also cover the complete successor machine-trust roster;
extra trusted machine identities cannot be ignored.
The same service and its local-audit component must select the same approved main
configuration. Every approved main service/receiver configuration must be used.

All input paths must be absolute. The coordinator reads only these explicitly
listed receipt files. It checks their recorded fingerprints, signed bindings,
complete component roster, root instances, configuration choices, preparation and
retirement chain. Public verification proves the machines' signed observations;
it does not freshly inspect remote filesystems or establish distinct human
participation. Node-local preparation/readiness and the eventual daemon must use
the pinned prepared-directory owner; do not change data ownership to make a
coordinator account serve a node.

## Propose and approve one exact decision

Run `pqc-control machine-rollover-successor-activation-plan` with these arguments:

1. Configuration permit file and its independently recorded permit SHA-384.
2. Readiness-set input file.
3. Independent successor verification configuration and recipient public file.
4. Local component kind (`service`, `local-audit` or `receiver`), scope and node ID.
5. Collection-window duration in seconds, from 60 through 3600.
6. New draft output file.

The draft includes the exact complete readiness set, configuration permit,
nonce and collection window. Record its returned `draft_sha384` independently.
The independent verification configuration pins the selected machine-trust scope;
it is not taken from an embedded file path in a receipt. Keep clocks synchronized
across custodians. A collection window does not extend a credential's lifetime or
prove future availability of its private key files.

Every successor machine in the approved trust roster must authorize this same
draft. A machine with both service and local-audit receipts contributes one
approval for its scope/node identity. Run
`machine-rollover-successor-activation-approve` with draft file, independently
recorded draft SHA-384, that custodian's signer configuration and a new approval
file. The custodian loads only its own configured signing identity. Approval
checks the exact draft, complete readiness set, successor authority and fresh
collection window before signing in a separate activation domain.

A readiness signature cannot be reused as an activation approval. Missing,
duplicate, former-authority and cross-proposal approvals are refused. These are
machine signatures, not a count of distinct people. Operator authentication and
separation-of-duties procedures apply independently.

## Publish or reconcile the completed decision

Run `machine-rollover-successor-activation-finish` with draft file, independently
recorded draft SHA-384, commit file and all approval files. The first publication
requires a new commit location and a still-open collection window. It verifies
one approval per exact successor identity, writes a private bounded artifact,
synchronizes its file and parent directory, and returns `commit_sha384`.

Record that fingerprint independently before distribution. A completed decision
reports `activation_authorized: true` and `activated: false`. No component root or
guard is modified by publication.

If the response is interrupted, preserve the output and repeat the exact finish
arguments. A valid retained completed decision is authenticated and synchronized
again; it does not require fresh approvals, even after the original collection
window has closed. A different draft, approval set or retained file is a conflict.
Truncated, aliased, weak-permission and unknown artifacts are refused and
preserved. Do not delete uncertain outputs or choose another decision as a retry.
Physical power-loss behavior remains a separate qualification gate.

Draft and approval outputs also use exclusive publication and preserve uncertain
writes. If one is incomplete, retain it for investigation rather than overwriting
it. Complete valid approvals can be supplied to finish; an existing proposal or
approval file is not silently replaced by a new signing attempt.

## Independently verify the public decision

Run `machine-rollover-successor-activation-public-check` with commit file,
independently recorded commit SHA-384, independent successor verification
configuration, recipient public file, component kind, scope and node ID.

The verifier checks the full configuration authorization, exact complete readiness
set and successor approval roster without opening any embedded configuration,
component, capture or private-key paths. Its result includes verified receipt and
approval counts, `activation_authorized: true`, current custody/private-file
opening false, and `activated: false`. Verification works with those embedded
paths unavailable when the explicitly supplied public verification artifacts
remain available.

The decision authorizes the dedicated local delivery workflow below. Public
verification does not perform delivery. First delivery must reacquire local custody,
freshly load runtime credentials, check the exact selected configuration and
unchanged prepared payloads, then publish proof-aware local admission in the
specified durable order. Cold service startup still requires manual quorum
unsealing. Normal operation must not depend on a human keeping an identity-provider
session open.

## Prepare one local handoff

These local preparation commands are implemented under validation; they do not
activate a component. Run
`machine-rollover-successor-activation-local-status` with commit file, independently
recorded commit SHA-384, independent successor verification configuration,
recipient public file, component kind, scope, node ID and the exact main
configuration selected by readiness. The corresponding
`machine-rollover-successor-activation-local-prepare` command takes the same
arguments and publishes the proposal.

Both operations verify the complete public decision before opening local data.
They freshly check the assigned signing/TLS credentials, public bytes and
unoccupied local endpoints. Only the assigned prepared root's staging/runtime
locks and immutable payloads are acquired; no capture or other component data
is gathered. The root's path/device/inode/owner must still match preparation.
The local ready receipt must be the exact one included in the global decision.

Preparation writes `successor-activation.intent.json` as a private, exclusive,
version-1 artifact. It binds the full decision, component, ready receipt,
proposed active guard and proposal time to the assigned machine's signature.
That active guard is only a proposal: preparation does not write it to the live
guard path, remove quarantine, start a listener or reconstruct customer keys.
The result reports `prepared: true`, `startup_blocked: true` and `activated: false`.

An interrupted response must be retried with the same decision, pins, component
and configuration. The retained signed proposal is authenticated and reused
byte-for-byte; it is not resigned with a new timestamp. File and directory
synchronization complete before preparation reports success. A different global
decision, unknown file or conflicting proposal is refused without replacement.
Preserve uncertain or truncated files for investigation. Status reports the
valid retained proposal's presence and current local checks; it does not promise
physical power-loss durability or future private-file availability.

Once this sidecar exists, use the dedicated local delivery status/retry commands.
Ordinary staged-image/current inspection remains strict and must not be made to
ignore extra files. No generic unknown-file or staged-admission switch is added.

For independent public checking, use
`machine-rollover-successor-activation-local-public-check` with preparation file,
independently recorded preparation SHA-384, independently recorded commit
SHA-384, successor verification configuration, recipient public file, component
kind, scope and node ID. It verifies the candidate authorization without opening
embedded paths. It reports candidate authorization true, current custody and
private-file opening false, and startup permission/activation false. The intent
contains no local completion signature and cannot be used as one.

## Complete one local handoff

Active cutover and runtime admission are implemented under validation. Use the
same independently recorded decision and preparation fingerprints throughout.
Run `machine-rollover-successor-activation-local-active-status` before attempting
completion. Both status and `machine-rollover-successor-activation-local-complete`
take these positional arguments, in order:

1. Commit file.
2. Independently recorded commit SHA-384.
3. Independently recorded local preparation SHA-384.
4. Successor verification configuration.
5. Recipient public file.
6. Component kind: `service`, `local-audit` or `receiver`.
7. Scope.
8. Node ID.
9. Exact main configuration selected by readiness.

Initial completion requires stopped local components and available assigned
private credentials. It reacquires local custody and checks the frozen payloads,
physical directory identity, public dependencies and local endpoints. It first
publishes and synchronizes a startup blocker, archives quarantine as
`successor-activation.staging.retired`, then installs and synchronizes the
candidate guard. Only after these durable transitions does it sign and publish
`successor-activation.complete.json`. It retires the startup blocker last as
`successor-activation.blocker.retired.json`, preserving its bytes. A candidate
guard or completion file alone does not authorize startup while the primary
blocker remains.

After an interruption, preserve every artifact and repeat the same command with
the same pins. Never manually copy a candidate guard, remove a blocker, or delete
quarantine to force startup. Conflicting, malformed or unknown lifecycle evidence
requires investigation. Status distinguishes candidate installation, retained
completion and startup blocking; it does not prove that a daemon is running.

Completed retries validate retained immutable authority and ownership anchors.
They permit legitimate database and audit changes, can run while the daemon
holds runtime locks, and do not require obsolete private credential files.
Runtime admission verifies the completion chain and directory binding rather
than comparing a running database against its historical frozen snapshot.
Service startup remains sealed; activation does not reconstruct customer keys.

For detached public verification, run
`machine-rollover-successor-activation-completion-public-check` with completion
file, completion SHA-384, preparation file, preparation SHA-384, commit SHA-384,
verification configuration, recipient public file, component kind, scope and
node ID, in that order. This validates signed historical evidence without
opening embedded paths. It does not establish current custody or live health.
Repeated rollover and historical capture of an activated root remain open work.

## Validation scope

Keep structural/window tests, standalone both-cipher workflows, actual Linux
execution, real-voter lifecycle tests, hardened-container checks and the six-SDK
matrix separate. Compilation and valid public signatures alone do not prove
local activation, remote network reachability, power-loss resilience or completion
of the broader roadmap. See [validation](validation.md) and [QA handoff](qa-handoff.md)
for the current evidence and remaining gates.
