# Authorized service and Raft transformation

Status: the preceding unguarded checkpoint passed native/Linux engineering checks.
The mandatory-guard version is implemented with qualification in progress; see
[guarded formats](component-admission.md) and [evidence](validation.md). Outputs
remain quarantined and staged. The subsequent [source-quiescence phase](source-quiescence.md)
has focused engineering checks. Retirement, authorized abort,
runtime configuration, readiness pins and activation remain unimplemented.

## Prerequisites and authorization

Follow [component planning and approvals](local-audit-transformation.md) with a
fresh witnessed capture of the complete stopped installation. Keep original
components stopped and accessible under their ownership locks. Record the copy
and transformation permit fingerprints independently. Private machine credentials
remain with their custodians; customer shares and storage keys are not required.
The single-inspector path and locking limitations still apply.

Transformation plans, approvals, permits, receipts and status use version 4 and
version-4 signing domains. Versions 1, 2 and 3 cannot authorize the service writer.
Obtain fresh approvals and new output roots; keep previous roots quarantined.
Output-location specifications remain version 1; guarded copy permits use version 2.
No existing database is migrated, deleted or overwritten.

## Write and verify

```sh
pqc-control machine-rollover-transform-service /ceremony/installation.json /ceremony/transformation-permit.json /local/successor-service-signer.json
pqc-control machine-rollover-transform-check /ceremony/installation.json /migration/components/service-1 TRANSFORMATION_PERMIT_SHA384
```

The signer selects exactly one approved service component by scope and node.
It must be an active successor key for that node with the unchanged audit
recipient. A retired signer or a different component cannot authorize the write.
The destination comes from the approved complete-graph plan.

The private output root contains the quarantine marker, `manifest.json`,
`store.sqlite.lock`, `store.sqlite` and `store.admission.json`. A clustered component additionally contains
`node.lock`, `raft.sqlite` and `predecessor.snapshot`. The last file preserves the
previous raw snapshot; an empty file represents absence, distinguished from an
existing snapshot by the signed preservation evidence. Payload names, lengths
and hashes are bound into the successor-signed receipt.

Publication uses the shared private temporary-root, file/directory synchronization
and no-replace rename procedure. Existing destinations are refused. Preserve
partial roots after an interruption; no partial-root adoption or cleanup workflow
is provided. Use the read-only check to reconcile an uncertain response. Full
preservation checking requires the predecessor capture and pinned declaration;
a receipt signature alone is insufficient.

## Preserved data

The writer assigns a new admission instance and a successor-signed staged guard.
Its service-image changes remain limited to the audit-delivery cursor's approved receiver trust
fingerprint and the machine proof on the logical head. It preserves the head's
sequence and previous digest, application version, applied index, customer
ciphertext, hierarchy wrappers, disabled state, usage counters, profile definitions,
identity denials, audit queue and exact acknowledgement bytes. An independent
validator derives the permitted resulting content and rejects other changes.
The receipt binds the predecessor head and both content fingerprints.

Raft transformation requires a positive fully applied checkpoint with no
uncommitted tail. It preserves every retained entry byte and exact term, vote
and commit values. Manifest 28 re-signs the [hard-state envelope](raft-hard-state.md)
with the successor key for its new admission instance and manifest; the old
capsule cannot be copied across that binding. The preservation digest identifies
canonical protobuf values rather than replacement signature bytes. It rebinds
`node.lock` and the log identity to the successor admission instance,
changes the startup manifest to the
approved successor authority and writes an active-successor-signed snapshot at
the existing applied index and term, embedding the exact transformed service
image. The validator checks snapshot ownership, membership, application bytes,
consensus position and preserved history. It does not replay retained SQL or
reset voting state.

## Limits and next steps

A successful result always reports source fencing and activation as false.
Read-only verification can use the capture with original component directories
unavailable; that does not establish current source freshness. Keep outputs
quarantined and never copy them into live runtime paths. Coordinated source
retirement, complete preparation receipts, authenticated epoch pins,
reconciliation, generated runtime configuration and supported activation remain
separate acceptance gates. This workflow does not distribute storage keys to
standbys or implement online membership changes.

## Complete the artifact graph

After every component output is present, follow
[complete artifact-graph preparation](artifact-graph-preparation.md) to validate
and approve the outputs together. That guarded stage is in qualification. It leaves retirement, runtime configuration and activation for
separate gates; keep every output quarantined.
