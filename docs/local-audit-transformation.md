# Authorized local-audit transformation

Status: the preceding unguarded checkpoint passed native/Linux engineering checks.
The mandatory-guard version is implemented with qualification in progress; see
[guarded formats](component-admission.md) and [evidence](validation.md). Outputs
remain quarantined and staged. The subsequent [source-quiescence phase](source-quiescence.md)
has focused engineering checks. Retirement, authorized abort,
runtime configuration, readiness pins and activation remain unimplemented.

## Inputs and supported scope

Start with a verified [quarantined capture](quarantined-staging.md), its
independently recorded permit fingerprint, the exact installation declaration
and a still-fresh inspection witness. Keep all original components stopped.
Planning, approval, authorization and writing re-inspect the real originals
under their ownership locks and verify the immutable capture separately. A
historical copy check alone cannot authorize a write. Unseal shares and customer
storage keys are not used.

This retains the single-inspector path/custody model. Each signing command needs
access to the declared original public/persistent artifacts and capture at their
approved paths, plus that signer's own local private credential. The tool does
not collect private files or implement distributed host preparation. Do not move
private keys centrally to work around missing access. Multi-host deployment and
network-filesystem locking are not qualified by this workflow.

## Plan every component output

Create a public output specification using
`config/machine-transformation-outputs.example.json` as a shape. Replace every
scope and node with the actual values from the captured inventory's derived
artifacts. Include exactly one root for every service, local-audit and receiver
artifact; a service entry includes its retained Raft state when configured.
Do not add absent components or omit optional components that actually exist.

Every output root must be new. Its existing parent must be owned by the operator
and have no group/world write permission. Parents are bound by canonical path,
device, inode and owner. Output roots must not overlap each other, the capture,
or any original component directory. Directory aliases resolve to canonical
bindings. A replaced parent is a refusal.

```sh
pqc-control machine-rollover-transform-plan /ceremony/installation.json /migration/epoch-1-copy CAPTURE_PERMIT_SHA384 /ceremony/outputs.json /ceremony/transformation-plan.json
```

The plan embeds the exact copy permit, complete graph and output bindings.
Version 4 authorizes local-audit, receiver and service/Raft writers. The earlier
version-2 local/receiver checkpoint remains recorded in validation evidence;
version-4 guarded qualification is in progress. Version-1, version-2 and version-3 transformation
artifacts are rejected. Keep their roots quarantined and obtain version-4
approvals and fresh roots. The output-location specification remains version 1.
The example is a
single-service shape, not a topology discovery or initialization command.

## Obtain separate machine approvals

Every current node approves the exact transformation plan, and every successor
node separately proves possession. Include both roles for unchanged scopes or
keys. The signed domain is distinct from copy approvals, inspection witnesses
and trust-transition endorsements. Those signatures cannot be substituted.

```sh
pqc-control machine-rollover-transform-approve /ceremony/installation.json /ceremony/transformation-plan.json /local/current-signer.json previous-approval /ceremony/current-transform-approval.json
pqc-control machine-rollover-transform-approve /ceremony/installation.json /ceremony/transformation-plan.json /local/successor-signer.json successor-possession /ceremony/successor-transform-approval.json
pqc-control machine-rollover-transform-authorize /ceremony/installation.json /ceremony/transformation-plan.json /ceremony/transformation-permit.json /ceremony/current-transform-approval.json /ceremony/successor-transform-approval.json
```

These commands show the argument shape. Supply the full old/new rosters for all
pinned scopes, including the receiver when present. Missing, duplicated,
wrong-domain or altered approvals are rejected. Record the returned
`permit_sha384` independently. Plans, approvals and permits are new mode-0600
files and never overwrite existing files. These are machine approvals, not
evidence that distinct humans participated. Retired-key bounds must cover actual
inspected artifacts; audit delivery versions include request timestamps, not
just queue counters.

## Transform the local component

```sh
pqc-control machine-rollover-transform-local /ceremony/installation.json /ceremony/transformation-permit.json /local/successor-signer.json
```

The signer configuration selects the local-audit component by its scope and
node. It must match that component's active successor authority and unchanged
audit recipient. The tool cannot initialize a new outbox, use an old retired
signer or choose an unapproved destination. This command leaves other component
slots unchanged; the receiver writer can fill its slot separately. Service
transformation uses its [separate command](service-state-transformation.md). No live configuration or complete graph is
produced.

The writer creates a private temporary directory, syncs its quarantine marker,
directory entry and parent before writing payloads, writes and syncs each file
and the directory, rechecks both
input graphs and witness freshness, then publishes using no-replace rename and
syncs the parent. Existing roots, including empty directories, are preserved.
Original files and the predecessor capture are never overwritten.

Published contents are mode 0600 inside a mode-0700 root:

- `.keyloom-staging`: the explicit `transformed-component-not-activated` phase
  and permit/receipt fingerprints.
- `manifest.json`: public transformation authorization and successor-signed
  component receipt.
- `denials.lock`, `denials.json` and `denials.admission.json`: transformed policy,
  signed state and mandatory staged guard.

The receipt binds the plan, exact component/epoch, payload sizes/hashes and
preservation evidence. Creation reports source freshness true only for the
completed locked inspection. It always reports source fencing and activation
false. Sources are not retired and must not be assumed to remain stopped merely
because this command returned successfully.

## Exact permitted changes

The policy's source trust fingerprint and its delivery cursor's receiver trust
fingerprint move to the approved successor contexts. The state embeds that
updated policy, rebinds the actual delivery cursor's receiver fingerprint,
advances the local state revision exactly once and receives a current successor
machine proof. No other logical value may change.

The validator constructs the exact expected post-state from the authenticated
predecessor and compares all typed values. In particular it preserves database,
scope/node, recipient, cipher, limits and reserves; allocated/acknowledged/pruned
positions; receiver counter and archive identity; queued encrypted envelopes;
pending denial batches; and last-batch retry checkpoints. Queued envelopes retain
their canonical encrypted bytes and original historical signatures. They are
not decrypted or relabeled as newly signed events. Existing visible counts
remain visible; this does not add confidentiality or a privacy proof.

`predecessor_content_sha384` is a domain-separated digest of the authenticated
predecessor content, including its original authority fields and revision. It
binds that input; it is not a claim that every field in the hash remains
unchanged. Preservation also requires the independent exact permitted-change
comparison and active successor signature checks. A valid new signature alone
cannot authorize modified counts, queue positions or payloads.

An exhausted revision or an output exceeding existing state bounds is a
refusal. The writer never resets counters, prunes events or drops pending data
to fit. Resolve original operational capacity first, then obtain a new witnessed
capture and approvals if its contents changed.

## Check and reconcile

```sh
pqc-control machine-rollover-transform-check /ceremony/installation.json /migration/components/local-audit-1 TRANSFORMATION_PERMIT_SHA384
```

Checking is read-only and repeatable. It requires the exact installation
declaration and intact predecessor capture at its approved location. It needs
no original service files, original locks or private signing files, and can
verify historical evidence after the witness expires. It checks the complete
captured graph, approval domains/rosters, successor receipt, allowed changes,
payload hashes, exact directory entries, private permissions and descriptor
custody. Its success result explicitly keeps source freshness, fencing and
activation false. Keep the predecessor capture; a receipt signature alone is
insufficient to reconstruct its permitted-change baseline.

After any uncertain write outcome, preserve all files. An I/O failure can leave
a private `.keyloom-transform-PERMIT_PREFIX-RANDOM` directory under the approved
parent. Failure after publication can leave the requested root present. Use
the check command with the independently recorded transformation permit hash
to recognize a complete matching published result. Repeating the write command
refuses an existing root rather than adopting it or overwriting it. No cleanup,
partial-directory reuse or source-retirement recovery command exists yet.

Runtime store, receiver, local-audit and Raft constructors reject these quarantine
paths, including directory aliases; development mode does not bypass that guard.
Do not remove markers, edit manifests, synthesize anchors or manually configure
this component as live state. Epoch-pinned activation, coordinated source
retirement and a complete restart/SDK ceremony remain separate required work.
Crash/power-loss injection at every durability boundary is also an open gate;
ordinary success and refusal tests do not establish it.

## Complete the artifact graph

After every component output is present, follow
[complete artifact-graph preparation](artifact-graph-preparation.md) to validate
and approve the outputs together. That guarded stage is in qualification. It leaves retirement, runtime configuration and activation for
separate gates; keep every output quarantined.
