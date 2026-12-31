# Approved quarantined graph copies

Current guarded format: inspection/installation/witness/capture use version 2,
transformation uses version 4 and artifact preparation uses version 2. Earlier
checkpoint evidence describes its original formats. Guarded-format qualification
is in progress; see [mandatory admission](component-admission.md) and
[current validation](validation.md). Existing unguarded data is refused without
automatic migration or deletion.

Status: implemented and engineering-qualified on native/Linux builds; see
[validation evidence and limits](validation.md). This step binds output
paths to witnessed inputs and creates a private, byte-preserving capture of the
inspected files. Its phase is `quarantined-copy-not-transformed`. It does not
rewrite machine signatures, generate a live configuration, install epoch pins,
fence sources or activate a new graph. It is not a backup/restore facility.

## Preconditions and approval

Complete [inspection witnesses](inspection-witnesses.md) first. Every source
component must remain stopped and accessible to the inspector with its real
ownership locks. The witness intent must still be fresh. The current
single-inspector limitation remains; this is not distributed host preparation.

Choose a new output root outside every source service, receiver, local-audit
and Raft storage directory. Its existing parent must be owned by the operator
running the command and must not permit group/world writes. The tool records the
canonical parent path, device, inode and owner. Directory aliases are resolved;
the resulting canonical output path is what gets approved. A replaced parent,
source overlap, existing root or changed source graph causes refusal.

Create a plan:

```sh
pqc-control machine-rollover-stage-plan /ceremony/installation.json /ceremony/witnesses.json /migration/epoch-1-copy /ceremony/copy-plan.json
```

The plan contains the complete captured file map, exact hashes/sizes, fixed
relative object names, public current/successor bundles, witness set and output
binding. It cannot shorten the inspected map or add an arbitrary file. Private
signing and TLS credential contents are excluded; encrypted customer-key records
and hierarchy wrappers are copied as opaque existing bytes, without unsealing.

Every current and successor node signs this exact plan with a separate
copy-specific message domain:

```sh
pqc-control machine-rollover-stage-approve /ceremony/installation.json /ceremony/copy-plan.json /local/current-signer.json previous-approval /ceremony/current-copy-approval.json
```

Use `successor-possession` and the isolated candidate signer configuration for
the successor role. Include both roles for unchanged counterpart scopes too.
These are machine-key approvals, not independent human approvals. Keep private
keys local. An inspection witness or topology endorsement cannot substitute for
a copy-plan approval; changing an output path requires new approvals.

Collect every approval:

```sh
pqc-control machine-rollover-stage-authorize /ceremony/installation.json /ceremony/copy-plan.json /ceremony/copy-permit.json /ceremony/current-copy-approval.json /ceremony/successor-copy-approval.json
```

The displayed paths are a command shape; supply the exact old/new rosters for
all declared scopes. Record `permit_sha384` from successful creation through the
operator's trusted ceremony record. Outputs are new mode-0600 files and cannot
overwrite an existing plan, approval or permit.

## Copy and verify

```sh
pqc-control machine-rollover-stage-copy /ceremony/installation.json /ceremony/copy-permit.json
pqc-control machine-rollover-stage-check /migration/epoch-1-copy RECORDED_PERMIT_SHA384
```

Copying reinspects the actual sources under custody and verifies the fresh
witnesses, copy approvals, complete map and pinned parent. A private temporary
directory is created under that parent, marked quarantined before payloads are
written, and populated using directory-relative exclusive file creation.
The marker, temporary directory and parent are synced before payload writing.
Files are streamed from already captured descriptors and checked against approved
byte hashes; they are not reopened as arbitrary source paths. Every payload,
metadata file and directory is synced. Publication uses an exclusive no-replace
rename, then syncs the parent. An existing empty directory is not overwritten.
No original file or ownership anchor is rewritten.

The output contains:

- `.keyloom-staging`: quarantine marker and recorded permit/plan fingerprints.
- `manifest.json`: the approved copy permit, public trust contexts and signatures.
- `object-NNNN.blob`: each captured file's exact bytes, privately stored with the
  original path and hash mapped in the plan. This includes persistent state and
  public metadata; it is not a runnable directory layout.

The root is mode 0700; its files are mode 0600. Marker ownership is locked while
the completed copy is being checked. Checks reject changed, missing or unexpected
entries, altered hashes, writable/readable-by-others payloads, hard links,
symlinks, a changed destination parent and a wrong recorded permit fingerprint.
The normal service store, Raft persistence, receiver and local-audit constructors
refuse data paths beneath a quarantine marker, including directory aliases and
incomplete/invalid markers, before creating live-state files.

The marker is not an activation switch. Do not remove it or manually restore
owner anchors to try to run the copy. Copied configurations still reference
original locations; no active deployment configuration is produced. Success
reports `activated: false` and `source_fenced: false`. A successful creation
verified current sources during that operation. A later historical check reports
`source_freshness_verified: false`: it verifies the approved capture, not the
current source graph, even if originals have moved or the witness has expired.
It cannot authorize a fresh write, transformation or activation.

## Rebuild the captured component inventory

The captured-inventory command passed native/Linux engineering qualification;
see [evidence and scope](validation.md). It rebuilds the typed component map and checks retained state
from the capture, rather than trusting an imported inspection report:

```sh
pqc-control machine-rollover-stage-inventory /ceremony/installation.json /migration/epoch-1-copy RECORDED_PERMIT_SHA384 /ceremony/captured-inventory.json
```

Supply the exact installation declaration used for the witnessed inspection;
its canonical digest must match the signed intent. Only that declaration is
read from the supplied ceremony path. Its referenced original paths are logical
names resolved exclusively to already approved captured payloads. The command
does not follow those names to the original installation, read private keys,
acquire original component locks or claim original sidecar absence today.
Original sources may be unavailable and the witness may have expired.

While retaining the capture's ownership lock, the tool reruns configuration
coverage, public policy/trust parsing, schema and machine-signature checks,
audit counterpart bindings, retained consensus verification and the common
applied-checkpoint checks. Every captured input must be consumed by the
reconstructed graph; missing dependencies, private references and unclassified
payloads are refused. The rebuilt full report must reproduce the witnessed
report digest exactly. Payload descriptors, private permissions, hashes,
manifest and directory custody are checked before returning.

The new report is mode 0600, never overwrites an existing file and reports
`verified_captured_inventory_not_transformed`. It contains the typed derived
plan, original logical paths, signature boundaries and checkpoint observations.
Its outer phase stays `quarantined-copy-not-transformed`, with source freshness,
source fencing and activation all false. Nested inspection results describe the
captured historical state only. They do not grant a fresh ceremony or authorize
a transformed output.

Fresh cluster inspection now includes each Raft `node.lock` file in its exact
capture map, with a 1024-byte bound. It is an ownership file, not a machine
identity credential. Earlier captures that omit it cannot pass complete captured
inventory checking. Create a new witnessed capture from the intact stopped
originals; do not synthesize a missing ownership file or amend an approved
manifest. Ordinary historical `stage-check` still checks its original approved
map without claiming this expanded component coverage.

## Failure and outcome reconciliation

Source changes, expired witnesses, missing/duplicate approvals, parent changes,
overlap and existing destinations are rejected before copying. I/O or custody
failure after building begins can retain a private directory named
`.keyloom-stage-PLAN_PREFIX-RANDOM` under the approved parent. It remains
quarantined. No cleanup command or automatic reuse of partial directories is
provided. Preserve them until the operation's outcome is understood.

An error after publication or during its durability confirmation can leave the
requested root present. Do not blindly retry with a new intent or another output
path. Use `stage-check` with the independently recorded permit fingerprint. A
complete matching quarantined capture can be recognized without reopening or
modifying originals. An incomplete or mismatched result is not an active graph;
preserve it and investigate. Repeating `stage-copy` never overwrites or silently
adopts an existing root. Directory publication does not imply a distributed
filesystem transaction or source retirement.

## Remaining workflow

The separately authorized [local-audit writer](local-audit-transformation.md)
implements the first component transformation and passed native/Linux engineering checks.
Its new outputs remain quarantined, with no activation or source retirement.

The capture preserves database/stream identities, records, disabled flags,
wrapped hierarchy keys, usage counters, audit receipts and retention bytes. It
still carries original machine signatures. Completing transformation must
produce successor-bound service heads, receiver anchors and configuration while
preserving customer cryptographic contents and continuity. Final preparation
receipts, persistent retirement of original roots, current epoch pins, final
activation approvals, durable recovery receipts and cold-start/SDK validation
remain required. No API or flag here bypasses those gates.
