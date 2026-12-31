# Offline machine-trust artifact inspection

Current guarded format: inspection/installation/witness/capture use version 2,
transformation uses version 4 and artifact preparation uses version 2. Earlier
checkpoint evidence describes its original formats. Guarded-format qualification
is in progress; see [mandatory admission](component-admission.md) and
[current validation](validation.md). Existing unguarded data is refused without
automatic migration or deletion.

Status: implemented and engineering-validated for declared artifacts. This is a read-only preparation
step. It does not activate trust changes or make the complete rollover workflow
available. See [rollover design](machine-rollover-design.md) and
[validation](validation.md).

## Derive inventory from pinned deployment configuration

`pqc-control machine-rollover-inventory INSTALLATION_DECLARATION NEW_REPORT_FILE`
adds a configuration-derived preparation path, engineering-validated on native
and Linux builds; see [validation](validation.md) for the exact checkpoint.
The declaration is version 2, with `scopes`, `services` and `receivers`. Scopes
have the same independently pinned bundle and recipient fields described below.
Each service or receiver entry has an absolute `file` and an independently
recorded canonical SHA-384 `sha384` of that component configuration's exact
bytes. Use configuration fingerprints from the approved deployment record;
computing a new fingerprint for an unexplained edit does not authorize it.
`config/machine-installation.example.json` contains placeholder fingerprints.
The current bounds are 16 pinned scopes, 16 service configurations, 16 receiver
configurations, 32 derived artifacts and 128 captured files. Artifact inputs are
limited to 256 MiB each and 512 MiB in aggregate, including control inputs.
Public configuration capture is limited to 256 KiB per file; certificate material
is limited to 64 KiB. A larger deployment or retained artifact requires explicit
capacity work; the tool does not silently omit excess files.

For a standalone service without a publisher, use its single source scope and
`receivers: []`. For a cluster, list every voter configuration. List every active
service and receiver in every declared scope. Stop them all cleanly before inspection. The tool acquires existing ownership locks; it never
starts a service, performs recovery or deletes a sidecar.

The tool follows each service configuration's database, Raft configuration,
local-audit descriptor, publisher, identity policy, JWKS files, machine public
trust and audit recipient. It also follows each receiver's archive, producer
trust, public certificates and CA files. Every active node in each independently
pinned scope must be represented exactly once. A configured publisher requires
exactly one matching declared receiver at its configured direct address/port,
with its server certificate pin, producer scope, and source client certificate
pin. The receiver's authenticated archive identity must match the publisher's
pinned database ID. Missing components or files cause failure.

Service and preparation tooling share startup-policy framing and public
publisher/transport validation. For Raft, the tool derives the startup manifest
using that framing, current trust and recipient, and separately validates the
committed JWT identity-policy digest. All configured voters must share the
manifest and pin the actual declared peer certificates. Inventory now also
requires a [consistent stopped applied checkpoint](stopped-cluster-checkpoint.md),
validated on native and Linux builds. Current service state
must match the configured storage cipher, exact immutable profile-definition
inventory and provisioned delivery destination/limits. Local audit state must
match its descriptor and publisher destination. Omitting a provisioned publisher
does not silently ignore its retained cursor. Standalone JWT policy content is
validated but has no committed cluster-policy digest to compare.

Public configuration, trust, JWKS and certificate files may be readable by
others but must be single-link regular files without group/world write access.
Artifact and bundle inputs retain their stricter private-file requirements.
Shared public dependencies are captured once and reused, with final identity,
permission and fingerprint checks while component locks remain held. A changed
configuration fails the scan rather than publishing evidence from mixed bytes.
Referenced machine-signing and TLS private paths are recorded, with metadata
used only to reject aliases; their contents are never read. They may be absent.
An inaccessible metadata path fails closed rather than bypassing alias checks.
No credential, customer key or audit decryption key is loaded. Static-token
development configurations are explicitly unsupported by this inventory path.

The report includes `derived_plan`, captured public/configuration and artifact
fingerprints, verified artifact observations, the declaration fingerprint and
`private_references_not_read`. It is a new mode-0600 file and never overwrites an
existing output. Choose a report location outside component storage directories
and reserved recovery/sidecar paths. Failure publishes no partial report. The outer result is
`verified_configured_inventory_not_activated`, with coverage explicitly limited
to `configured-components-in-pinned-scopes-only`. Its nested inspection retains
its own declared-artifact coverage description.

This report establishes coverage of the approved configurations and active
nodes in the supplied pinned scopes. It cannot discover undeclared deployments,
old abandoned directories, external backups, private-key custody or unrelated
archives. It does not test TLS handshakes, certificate lifetimes, customer-key
recovery or service capacity. Direct configured endpoints are required;
address translation or proxy routing needs a separately designed binding model.
A consistent stopped checkpoint is not a fresh live quorum certificate. The
report does not sign an activation grant or reserve files after releasing locks. Staging must
reacquire custody and reinspect the exact graph. Runtime bundle loading,
authenticated epoch pins, source-root retirement and coordinated activation
remain disabled/unimplemented; see [rollover requirements](machine-rollover-design.md).

## Fresh machine-key witnesses

[Inspection witnesses](inspection-witnesses.md) add a fresh, expiring intent and
exact current/successor roster signatures over the actual reinspected graph.
This path passed native/Linux engineering checks. Component ownership is retained
through signing and a final unchanged-input check. The phase is explicitly
`inspected-not-fenced`; it provides neither final preparation receipts nor
source retirement or activation authority.

## Approved quarantined captures

[Quarantined graph copies](quarantined-staging.md) bind a new output location and
complete byte map to fresh witnesses, with separate exact old/new copy-plan
approvals. This new phase is under qualification. Captures are explicitly not
transformed or fenced; runtime constructors reject their quarantine paths.
`machine-rollover-stage-inventory` rebuilds the typed configured graph using
approved captured descriptors only, including retained signatures and common
applied checkpoints. It requires the exact witnessed declaration and report
digest, and remains historical/not-transformed evidence. See the linked capture
procedures for command usage, ownership-file coverage and limitations.
They do not replace final preparation receipts or activation authority.

## What the scan verifies

`pqc-control machine-rollover-scan INSPECTION_PLAN NEW_REPORT_FILE` uses public
trust bundles and needs no machine private-key files, customer unseal shares
or audit decryption keys. Its verification paths never load a signing or
decryption identity. Declare only the expected public bundles and persisted
artifacts; a wrong input type is rejected rather than treated as a key. It checks each declared artifact against the
current public trust set and, when supplied, its approved successor. Success
means `verified_declared_artifacts_not_activated`, with coverage explicitly
limited to `declared-artifacts-only`.

The scan checks nested signed evidence, rather than relying only on a signed
outer container:

| Artifact | Checks |
| --- | --- |
| Service database | Exact known schema, logical head and complete logical inventory, node/scope and recipient policy, retained audit envelopes, stream continuity, delivery cursor and retained receiver acknowledgement |
| Raft files attached to a service | Expected node/manifest and schema, each retained entry capsule, proposal and state transition, snapshot capsule and membership, snapshot database and nested audit evidence, applied/commit/log index consistency |
| Local audit directory | Exact anchor policy, signed local head, counter/cursor continuity, retained encrypted envelopes and pending batch shape; interrupted-write files are rejected |
| Receiver archive | Exact schema, anchor and receiver-node ownership, signed inventory and retention continuity, every retained delivery request and its envelope, source/recipient/record binding |
| Public trust histories | Independently pinned original anchor, complete ordered approvals and successor possession, historical authorization under the proposed successor, exact one-epoch extension |

Live requests, acknowledgements and rejection replies continue to require active
signers. Separate offline historical verification accepts a retired key only
within its explicit purpose/version range; it is not an admission bypass.

The report includes file fingerprints and sizes, the canonical plan fingerprint,
current/successor trust fingerprints and observed minimum/maximum versions for
each verified scope/key/purpose. Purpose domains are independent: delivery proof
versions are timestamps, receipt versions are archive counters, and Raft entry
versions are log indexes. Do not substitute one domain's maximum for another.
Only successfully verified proofs contribute observations. Existing lower (`from`) bounds
must be preserved; observed minima are inventory facts, not new authorization
floors. A proposed retirement boundary for `trust-transition` must also include
the upcoming approval epoch, which is not present in an initial current-only
scan. Candidate inspection checks the complete resulting history.

Public inspection does not decrypt or validate customer private-key contents,
AEAD wrapping layers or the customer-keyed record inventory. It proves the
machine-authenticated bytes and retained public signatures described above.
Customer unseal and cryptographic-use checks remain required after the future
activation workflow; a scan alone is not a key-recovery test.

## Stop and preserve the inputs

Stop every declared service, local publisher and receiver cleanly. The scan
acquires their existing exclusive ownership locks without creating new ones.
An active owner causes failure. It neither recovers a database nor deletes a
journal, WAL, shared-memory file, local pending file or snapshot staging file.
If one remains, use the current trusted configuration to recover and stop the
component cleanly before retrying. Never delete a sidecar to force the scan.

Persistent images are loaded into read-only in-memory SQLite connections. A
clean WAL-mode image's header is normalized only in memory so inspection never
opens disk sidecars. Known-schema checks precede queries over application data.
No retained SQL command is executed, no schema is learned from the input as
trusted policy, and no listener or network client is started.

Artifact and bundle files must be private single-link regular files; symlinks,
hard links, duplicate paths and file aliases are rejected. The plan itself uses
the protected bounded configuration-file rules. File identity and fingerprints
are rechecked before completing the scan, while ownership locks remain held.
No input is rewritten. The output is a new mode-0600 file; an existing output is
never overwritten, and an inspection error does not publish a partial report.

## Prepare an inspection plan

The plan is version 2, with `scopes` and `artifacts` arrays. All paths are
absolute. `config/machine-inspection.example.json` is a minimal standalone
shape; replace its zero fingerprints with independently verified values. It is
not a complete inventory for deployments with local audit, delivery or Raft. Public current bundles can be produced by `machine-rollover-init`.
Each scope supplies:

- `bundle_file`: the currently approved public bundle.
- `original_anchor_sha384`: the independently recorded original fingerprint.
- `successor_bundle_file`: `null` for an inventory scan, or the approved candidate
  produced by the preparation commands. A candidate must extend the exact
  current history by one epoch.
- `recipient_id`: the currently pinned public audit-recipient fingerprint. This
  scan does not authorize changing the recipient.

For an initial bounds inventory, use `null` successors. For candidate checking,
include the approved successor bundle for each changing scope and retain the
current bundles for unchanged counterpart scopes. Both source and receiver trust
must be declared when retained delivery evidence references them.

Artifacts use these tagged forms:

- `service`: `database`, `scope`, `node_id`, and `raft`. Use `raft: null` for a
  standalone database. For a cluster node, `raft` contains the existing public
  Raft `config` object, `expected_manifest_sha384` and `identity_policy`.
  The expected manifest fingerprint binds startup cluster policy and machine
  trust. `identity_policy` is the separate committed JWT policy digest. They
  must not be substituted for one another. TLS file paths in that object are not opened by
  inspection. Treat the expected policy digest as trusted configuration input;
  copying an unsigned value from a database does not establish its authority.
  The configuration-derived tooling is being implemented so these values can
  come from the same startup framing as the running service.
- `local-audit`: `descriptor`, `scope`, `node_id`, `storage_cipher`. Copy the exact
  descriptor from the existing local-audit configuration, including directory,
  database ID and limits. The cipher is `chacha20-poly1305` or `aes-256-gcm`.
- `receiver`: `database`, `source_scope`, `receiver_scope`, `receiver_node`,
  `limits`, and `retention`. These must match the existing archive configuration;
  use `retention: null` only for an archive provisioned without retention.

The typed structures are defined in `src/integrity/inspection.rs`. A plan may
contain at most 16 trust scopes and 32 artifacts. The scanner permits at most
128 captured files, 256 MiB per file and 512 MiB total. Oversized installations
fail before publication and need separately qualified inspection capacity.
These are inspector bounds, not a new service storage-capacity promise.

## Read the result correctly

A report authenticates only the supplied inventory at the scan checkpoint.
It does not prove that the operator listed every node, receiver, local directory,
exported receipt or retained evidence copy. Deriving and validating a complete
installation manifest remains part of the activation workflow. Externally
exported checkpoints are not implicitly covered by scanning their source.

A saved report is not a signed activation authorization or a durable reservation.
A component can change after locks are released. A future staging command must
reacquire ownership, reverify the complete trusted manifest and fingerprints,
inspect retained artifacts against the candidate, and publish authenticated
current-epoch pins with the staged state. Those activation commands are not yet
implemented. Do not replace trust files, clear pins or reset state based on a
successful scan.

Whole-installation rollback with trusted configuration, privileged host access,
physical erasure, lost-signer recovery, online key reload, TLS-key rotation and
backup implementation remain separate boundaries. Ordinary machine-key rotation
does not establish compromised-host recovery.

## Reproduce checks

```sh
cargo test --all-features integrity::inspection --lib
cargo test --all-features stopped_cluster_rollover_inspection --lib
cargo test --all-features --test machine_rollover_cli
```

The checks use real service/local/receiver state for both ciphers, retained
requests and receipts, successor boundaries derived from observed proofs,
undersized-bound failure, active-owner refusal, dirty-sidecar rejection,
tamper rejection and before/after file fingerprints. The cluster check inspects
real stopped three-node logs and snapshots. The CLI check removes machine
private-key files during scanning and verifies non-overwriting output and no
partial report on failure. Native/Linux full-suite and lint evidence is recorded in `validation.md`.
The complete runtime activation workflow remains unimplemented.
