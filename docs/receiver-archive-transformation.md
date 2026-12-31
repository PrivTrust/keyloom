# Authorized receiver archive transformation

Status: the preceding unguarded checkpoint passed native/Linux engineering checks.
The mandatory-guard version is implemented with qualification in progress; see
[guarded formats](component-admission.md) and [evidence](validation.md). Outputs
remain quarantined and staged. The subsequent [source-quiescence phase](source-quiescence.md)
has focused engineering checks. This page covers the staged writer only; use
[the current machine-authority workflow](machine-rollover-design.md) and its
validation entries for later retirement, abort, configuration and activation
availability. A writer receipt alone never authorizes runtime use.

## Authorization version and prerequisites

Use a freshly witnessed, approved capture of the complete stopped installation.
The declaration, public trust history, original files and predecessor capture
must match. Planning, approval, authorization and writing retain real source
ownership locks. Historical checking cannot authorize a new write. Private
machine keys stay with their local custodians. Existing single-inspector path
and locking limitations still apply.

Transformation plans, approvals, permits, receipts, manifests and status use
version **4** and distinct version-4 signing domains. This contract authorizes
local-audit, receiver and service/Raft writers. The version-2 checkpoint remains
recorded in validation evidence; version-4 guarded qualification is in progress. The output-location specification remains version 1 and guarded copy permits use
version 2; those format domains are independent.

Version-1, version-2 and version-3 transformation artifacts cannot authorize this contract.
Keep old roots quarantined. There is no in-place upgrade, automatic deletion or
compatibility conversion. Obtain version-4 approvals and new output roots.
Reuse a predecessor capture only while its witness is fresh and originals
still match; otherwise obtain a fresh witnessed capture. Original databases
are never migrated or overwritten by these commands.

Use `machine-rollover-transform-plan` to bind every service, local-audit and
receiver root to the exact captured component IDs. Obtain the complete old and
successor rosters and collect them with `machine-rollover-transform-authorize`,
as described in the linked workflow. Include unchanged counterpart keys too.
Missing, duplicated, wrong-domain and downgraded approvals are refused. Record
the transformation permit fingerprint independently.

## Write and check

```sh
pqc-control machine-rollover-transform-receiver /ceremony/installation.json /ceremony/transformation-permit.json /local/successor-receiver-signer.json
pqc-control machine-rollover-transform-check /ceremony/installation.json /migration/components/receiver-1 TRANSFORMATION_PERMIT_SHA384
```

The signer selects the receiver by scope and node and must match its active
successor authority and unchanged audit recipient. A retired key, producer key
or unlisted node cannot write the component. The destination comes only from
the approved plan. The mode-0700 root has five mode-0600 files:

- `.keyloom-staging`: transformed-component/not-activated phase and permit/receipt
  fingerprints.
- `manifest.json`: public authorization and receiver-signed component receipt
  with tagged receiver preservation evidence.
- `archive.audit.lock`: successor-bound archive policy and identity anchor.
- `archive.sqlite`: the transformed archive image.
- `archive.admission.json`: the mandatory staged guard, bound to its predecessor
  and the transformation permit.

The writer validates schema and retained signatures before making a writable
in-memory copy. It executes no retained request or mutation SQL; only its fixed
head update is allowed. It creates a new private directory, syncs the marker,
directory and parent before payloads, syncs payloads and manifest, rechecks
sources and witness freshness, then publishes with no-replace rename and parent
sync. Original files and the predecessor capture remain unchanged.

Existing roots, including empty directories, are preserved. Use the repeatable
read-only check to reconcile an uncertain response with the recorded permit.
Preserve private temporary directories and published roots after failure.
There is no cleanup, partial-directory adoption or source-retirement recovery
command. The predecessor capture is required for full preservation checking;
a receipt signature alone does not reconstruct that baseline.

## Exact permitted changes

Only the anchor's producer and receiver trust fingerprints move to the approved
successor contexts. The head embeds that anchor, advances its control counter
exactly once and receives a current successor receiver proof. Schema version,
database ID, scopes/node, recipient, limits and retention policy stay unchanged.

The independent validator preserves every event row, allocation index, event
identity, encrypted envelope and original first-request string. The inventory
digest covers complete logical row values, including historical signatures.
Record/byte totals, lifetime allocation, pruned totals, stream floors, protected
latest tails and the complete last-prune record remain unchanged. Events and
requests are not decrypted, reissued or relabeled as successor-signed history.
SQLite page layout may change; preservation does not mean byte-identical images.

The receipt binds the graph plan, component, epoch, output hashes, exact
before/after counter, preserved row inventory and domain-separated predecessor
head fingerprint. The check verifies schema, permitted changes, retained producer
signatures and active successor proofs. Valid new signatures cannot authorize
a different counter advance or modified pruning history.

## Counter domains

| Value | Transformation behavior |
| --- | --- |
| Archive head counter | Advances once for the authority attestation. Retries and maintenance can also advance it without allocating an event. |
| Lifetime event allocator and record indexes | Stay unchanged; transformation accepts no new event. |
| Source/local cursor receiver counter | Remains the last durable acknowledgement's counter. Never replace it with the new archive head counter. |
| Retention floors, stream tails and last-prune counter | Remain historical values; do not reset or fabricate them. |
| Machine trust epoch and authorization format | Retain their independent meanings; neither is an event allocation index. |

Retained first requests need a minimum receiver counter below the verified
archive head counter. Comparing that value with a record allocation index is
incorrect after retries, maintenance or transformation. The inspector now uses
the head counter for this check.

Counter exhaustion is a refusal. The writer never resets allocation, prunes
events, changes retention or invents acknowledgements to fit an output. Existing
file/head bounds remain. Bounded in-memory images and copies require additional
RAM beyond the archive's file size; large-archive capacity is unqualified.

## Runtime boundary

Creation reports source freshness only for its completed locked inspection.
Historical checking needs the exact declaration and immutable capture, but no
original files or private keys; its freshness flag is false. Both always report
source fencing and activation false. Runtime constructors reject quarantine
roots, including aliases and development mode.

Do not remove markers or configure this output as live state. Service-state
transformation, complete preparation, verified epoch pins, durable source
retirement, coordinated restart and six-SDK acceptance remain required. This
does not provide backup/restore, secure erasure, compromise recovery or a privacy
proof. Full fault/power-loss injection at every publication boundary remains open.

## Complete the artifact graph

After every component output is present, follow
[complete artifact-graph preparation](artifact-graph-preparation.md) to validate
and approve the outputs together. That guarded stage is in qualification. It leaves retirement, runtime configuration and activation for
separate gates; keep every output quarantined.
