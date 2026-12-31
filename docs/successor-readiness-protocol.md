# Successor readiness and activation protocol

Status: implementation contract. Component-local readiness selection, status and
public receipt checking have native/Linux standalone both-cipher checkpoints.
Complete-set authorization has native/Linux standalone both-cipher checkpoints.
Signed local handoff preparation has native/Linux standalone both-cipher
checkpoints. Active cutover and runtime successor admission are implemented
under validation; see [completion procedure](successor-activation.md#complete-one-local-handoff). Use the
[local command guide](source-successor-configuration.md#preparing-one-local-successor)
for the currently implemented operations.

The existing [configuration workflow](source-successor-configuration.md) produces
an authorized public configuration and optional signed credential observations.
Neither artifact allows a prepared component to start. Keep original components
retired and successors non-admitting until the complete activation decision has
been verified locally. Hardware integration and backup implementation are outside
this protocol.

## Authority and exact coverage

A readiness operation accepts a configuration permit and its independently
recorded fingerprint, independent successor trust and recipient pins, a component
identity, and one approved main configuration. Verify the complete public permit
before opening component data. Embedded paths are declarations, not permission
to read other components' roots or private credentials.

Use the prepared evidence as the exact component roster. Each component must
have exactly one readiness receipt. Every approved main service and receiver
configuration must be selected; no additional configuration is allowed. Service
and local-audit receipts for the same scope/node select the same main service
configuration and byte hash. Reject duplicate, omitted, redirected or conflicting
assignments before a complete activation decision can be issued.

Receipts must bind all of the following:

- Protocol version and a domain reserved for successor readiness.
- Configuration-permit, preparation and terminal-retirement fingerprints.
- Component kind, scope, node ID, successor epoch and root instance ID.
- Prepared directory path, device, inode and owner, without rebinding them.
- Exact main configuration path/hash and approved public dependency hashes.
- Original staged guard, immutable prepared manifest and receipt hashes.
- Selected non-admitting guard, signed selection and pin fingerprints.
- The operation nonce and observation time.

Sign using the configured successor machine identity for the assigned component.
An approval or receipt proves that machine's authorization; it does not prove
participation by distinct humans. A public verifier opens no embedded paths and
must report that it has not checked current local custody or runtime readiness.

## Local checks before publication

Acquire the local staging ownership lock and the appropriate runtime ownership
locks in a fixed order. Do not acquire another node's locks. Retain directory and
file descriptors through validation and durable publication; recheck path/device/
inode correspondence before reporting success. Reject symlinks, unexpected files,
weak permissions and owner changes using the existing filesystem custody rules.

Freshly load the assigned machine signer and all configured local TLS credentials
through the runtime credential loaders. Revalidate exact public bytes, trust,
recipient, role assignment, configured data paths and local endpoint constraints.
An earlier five-minute credential observation is not a substitute for these
checks, even if its signature and freshness remain valid. No network handshake
or remote availability guarantee follows from loading a TLS key pair.

For a first readiness operation, authenticate the exact local prepared manifest,
receipt, immutable payload hashes, initial staged guard, directory identity and
quarantine marker against the approved preparation. No capture, original-source
or other successor root may be opened to perform this local check. A missing
local payload is an error; do not reconstruct it from a predecessor automatically.
No listener or customer mutation is permitted during this operation.

## Durable local state machine

The local writer implements `successor-ready` as a non-admitting guard phase.
`selection-pending` describes retained intent with a staged guard, not a separate
guard enum value. `staged`, `selection-pending` and `successor-ready` all deny
runtime admission. Only delivery of a complete activation decision may advance
into the specialized successor admission path.

The local writer uses version-1 records bounded to 262144 bytes and exact
`successor-selection.intent.json`, `successor-selection.pin.json` and
`successor-selection.ready.json` sidecars. Its guard temporary is
`successor-selection.guard.tmp`. Reserve these names only in the specialized
proof-aware inspector; do not make the general
prepared inspector accept arbitrary extra files. Use an acyclic framing order: sign a selection core first, binding the permit,
component, configuration, initial guard, prepared evidence and nonce. The selected
guard binds that signed selection fingerprint. The pin binds the selection and
selected guard fingerprints. The final receipt binds the selection, selected guard and
pin fingerprints, plus its own completion observation time. The intent envelope
retains only the signed selection and exact guard/pin bytes. It contains no
readiness-domain completion signature. Sign the final receipt only after the
selected guard and pin are durable and local custody has been rechecked. Neither
an intent nor a pin can serve as a readiness receipt. Do not make a receipt
include the hash of an envelope that itself contains that receipt. Authenticate
every nested record and its consistency when opening the envelope; a signature
over a selection alone does not authenticate arbitrary nested bytes.

Retries preserve the exact signed selection, guard and pin. If a completed receipt
already exists, authenticate and reuse its original bytes and completion time.
If no receipt was published, a retry may sign one after re-establishing the durable
ready state. Receipt time records that later observation; successful publication
reports durability only after its own synchronization steps finish.

Publish while holding both staging and runtime ownership locks:

1. Finish the public, credential and initial prepared-custody checks. Build and
   sign the immutable selection and its selected guard/pin bytes. Do not sign a
   completion receipt at this stage.
   Recheck all retained inputs before the first durable write.
2. Exclusively create the local selection intent, write all bytes, synchronize
   the file, then synchronize the parent directory. An existing intent must be
   fully authenticated and match this operation; never replace it to select a
   different permit, configuration or root.
3. Reconcile the guard from the exact initial staged bytes to the exact selected
   non-admitting guard. Use a private temporary file in the same directory, file
   synchronization, atomic replacement under retained custody and directory
   synchronization. A different guard is a conflict, not a reason to overwrite.
4. Exclusively publish the selection pin from the retained intent bytes; file
   synchronization and directory synchronization must complete before proceeding.
5. Recheck public inputs, endpoints and local custody. Only now sign a ready
   receipt, or authenticate and reuse the existing completed receipt. Exclusively
   publish it, synchronize it and its directory, then verify the complete retained
   local evidence before reporting readiness.

The intent is permanent selection evidence, not a disposable temporary file.
If publication fails after a write, report an uncertain outcome and retain all
artifacts. Retry/status must authenticate the intent and observed guard/pin/
receipt combination, then finish only the same operation. Reject unknown,
conflicting, truncated or substituted evidence without removing it. Preserve
unrecognized temporary files for operator investigation rather than guessing
that they are safe to delete. Do not report readiness before the final directory
synchronization succeeds.

A replayed staged guard must not bypass a retained selection intent or pin. Both
startup and local status must check the selection evidence before considering the
guard. Replaying a complete previously valid filesystem graph remains outside
this protection without an independent monotonic authority.

## Complete activation decision

The [authorization workflow](successor-activation.md) implements this public
complete-set approval and publication stage under validation. It does not
implement the subsequent local delivery/admission stage.

The activation coordinator consumes the complete exact readiness set and verifies
all signatures, authority epochs, configuration choices and root bindings against
the same configuration permit. It does not gather private credentials or claim
current remote filesystem custody. Fail closed on inconsistent service/local-audit
configuration choices, unknown components, duplicate receipts or unused approved
main configurations.

The decision contains the complete readiness set and its immutable bindings.
Require the full successor machine roster's authorization for this exact decision;
readiness signatures must not be reused as signatures on a different decision.
Use a separate domain for activation approval. Publish the completed decision to
a new bounded artifact using exclusive creation, file synchronization and parent
directory synchronization. Record its fingerprint independently for delivery.
A retry returns the same completed decision; it does not collect fresh approvals
or change its member set. There is no timeout-driven automatic activation.

Short-lived credential observations expire independently. A completed activation
decision is historical authority, not a promise that credentials or peers remain
available. Do not invalidate an already admitted service merely because the
preflight observation used during planning has expired. Runtime authentication
and credential policies continue to apply independently.

## Local delivery and runtime admission

Delivery verifies the independent decision fingerprint, complete authority chain,
local ready intent/pin/receipt and exact configured public bytes. On first
activation, reacquire local staging/runtime custody and verify unchanged prepared
payloads before installing any admission evidence. Fresh runtime credential
loading remains necessary. Publish an immutable local activation intent containing
the exact decision and selected active guard bytes; synchronize it before guard
replacement. Publish and synchronize the primary startup blocker before
archiving quarantine. Synchronize the archived marker and candidate guard before
signing and publishing the completion receipt. Retire the blocker last, keeping
its exact archived bytes. Each uncertain boundary must reconcile only that same
intent. Neither a replaced guard nor a completion file overrides a primary
blocker.

Ordinary genesis admission and `Guard::admit` stay strict. A separate successor
verifier must authenticate these sidecars and the complete decision before
opening a listener or allowing customer mutations. A locally active-looking
guard without its valid complete decision is insufficient. Cold service startup
remains sealed; activation never reconstructs the customer's unseal/root/storage
keys or bypasses a manual unseal ceremony.

After successful activation, customer writes, audit drain and Raft application
legitimately change runtime data. Completed delivery retries verify the retained
historical activation and current admissible identity; they must not demand that
mutable databases still match their initial prepared snapshot. A first delivery
must not use this reconciliation exception. Maintain an explicit distinction
between never-activated and durably completed activation states.

## Required failure and acceptance tests

Exercise all three component kinds, both storage ciphers, standalone mode and a
real three-voter cluster. Cover missing/wrong credentials, invalid public pins,
changed directory identity, altered payloads/guards, unavailable other roots,
concurrent local commands and running runtime ownership locks. Verify that local
operations never read another component's private files or data.

Inject interruption before and after every file write, file synchronization,
rename and directory synchronization. Check exact retry, conflicting retry,
retained evidence, staged-guard replay, missing pin, missing receipt and truncated
intent. Verify strict prepared inspection remains strict and only the specialized
inspector accepts authenticated readiness sidecars.

For decision/delivery, test missing/extra/duplicate receipts and signers, mixed
configuration permits, differing service/local-audit configurations, partial
commit delivery and delayed nodes. Verify cold sealed startup, manual unseal,
customer operations, audit drain, storage rotation, restart and completed retry
after legitimate mutations. Record native, actual Linux, hardened-container and
six-SDK evidence separately. Filesystem synchronization calls and injected process
failures alone do not establish resilience to physical power loss.

Root relocation/copy, repeated rollover from returned roots, attempt exhaustion/
compaction, full-graph rollback resistance and independent monotonic authority
remain separate work. This protocol does not extend the current fixed filesystem
bindings into cross-host migration support.
