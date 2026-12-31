# Complete artifact-graph preparation

Status: the preceding unguarded checkpoint passed native/Linux engineering checks.
The current mandatory-guard format is implemented with qualification in progress;
see [format changes](component-admission.md) and [evidence](validation.md). All
outputs remain quarantined; retirement, runtime configuration and activation
remain unimplemented.

## Prerequisites

Finish every approved [local-audit](local-audit-transformation.md),
[receiver](receiver-archive-transformation.md) and
[service/Raft](service-state-transformation.md) transformation first. Use the exact
installation declaration, transformation permit and predecessor capture. Keep
original components stopped and accessible for a new preparation ceremony. The
original inspection witness must still be fresh. Missing or busy components are
refused; an offline voter does not reduce the required roster.

The tool holds every output marker lock while validating the whole graph. It
checks each component against its captured predecessor, retains open file handles
and hashes until the operation finishes, and verifies the shared successor Raft
checkpoint. Output-directory identity, manifest/marker hashes, receipt hashes, successor admission instances,
authority tips and unchanged audit recipients are bound into the draft. The
existing single-inspector filesystem/locking model still applies. Multi-host
coordination and network-filesystem locking are not qualified.

Preparation artifacts use version 2 in a separate signing domain. Transformation
authorization remains version 4; capture uses version 2 and output-location
specifications independently remain version 1. Approvals from those other phases cannot be substituted.
Output custody is bounded to 256 files and 2 GiB across the complete graph;
individual component, manifest and snapshot limits still apply. This is a parser
bound, not a qualified workload-capacity claim.

## Plan and approve the graph

Place ceremony records outside the original component directories, capture and
transformed roots. Use an existing operator-owned parent without group/world
write access and absolute paths. Directory aliases normalize to the canonical
parent before publication.

```sh
pqc-control machine-rollover-prepare-plan /ceremony/installation.json /ceremony/transformation-permit.json /ceremony/preparation-draft.json
pqc-control machine-rollover-prepare-approve /ceremony/installation.json /ceremony/preparation-draft.json /local/current-signer.json previous-approval /ceremony/preparation-current-approval.json
pqc-control machine-rollover-prepare-approve /ceremony/installation.json /ceremony/preparation-draft.json /local/successor-signer.json successor-possession /ceremony/preparation-successor-approval.json
```

Obtain one approval for every active current node and one possession proof for
every active successor node in every pinned scope, including unchanged keys and
receiver counterparts. The commands show argument shapes; provide the full
rosters, not just the two example files. Each approval signs the exact draft,
role, scope, epoch and observation time. Signing rechecks originals, capture and
all transformed components together. Private credentials stay with their local
custodians. These are machine approvals, not proof of distinct human operators.

## Finish and record the fingerprint

```sh
pqc-control machine-rollover-prepare-finish /ceremony/installation.json /ceremony/preparation-draft.json /ceremony/prepared-graph.json /ceremony/preparation-current-approval.json /ceremony/preparation-successor-approval.json
pqc-control machine-rollover-prepare-check /ceremony/installation.json /ceremony/prepared-graph.json PREPARED_SHA384
```

Finishing a new record verifies the exact approval roster and reinspects both
input graphs and every output under ownership locks. It writes a new mode-0600
record, syncs it and its parent, and rechecks custody before returning. Record
`prepared_sha384` independently. A newly completed finish reports source
freshness true only for that locked inspection. Source fencing, activation and
runtime configuration generation always remain false.

The prepared record embeds its draft, transformation permit and sorted complete
approval set. It binds every output root by path, device, inode and owner. An
omitted component, substituted receipt, changed authority, altered payload,
replaced directory or inconsistent cohort is a refusal. Do not relocate roots
or add files inside them after approval.

The read-only check needs the exact predecessor capture, pinned declaration,
complete transformed graph and independently recorded fingerprint. It does not
need original service directories or private signing keys. It always reports
source freshness false and remains usable after the witness expires. Historical
verification does not authorize retirement or establish current source custody.

## Interrupted publication and retries

An identical finish against an already completed private record verifies that
record and the entire output graph, returns the same fingerprint and reports
source freshness false. It does not overwrite the file or renew authorization;
originals may be unavailable for this historical retry. Changed inputs,
conflicting records, invalid partial records and changed graph contents refuse.

Preserve an incomplete record after a write or synchronization error. A valid
completed record can be reconciled with the same finish inputs or read-only
check. If the file is partial and no valid completed copy exists, keep it as
evidence. While the witness is fresh and all sources still match, the same draft
and approvals may publish to a different new record filename outside the graph.
This preserves the operation identity and performs a new locked inspection; it
does not adopt or overwrite the partial file. After witness expiry, this tool
cannot create a new prepared record. Do not delete graph markers, regenerate
identities or change operation identifiers to bypass an interrupted ceremony.

## Remaining gates

A prepared artifact graph is not an executable deployment. Durable source
retirement, reconciliation of retirement/activation evidence, authenticated epoch
pins, generated runtime configuration and supported runtime activation remain
unimplemented. A future retirement phase must establish fresh custody again;
it cannot rely on historical prepared-record verification. Hardware integration
and backup implementation remain outside this workstream. See the
[implementation specification](capability-roadmap.md) and
[validation evidence](validation.md).
