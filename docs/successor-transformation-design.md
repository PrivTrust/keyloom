# Successor transformation and cold activation

Current guarded format: inspection/installation/witness/capture use version 2,
transformation uses version 4 and artifact preparation uses version 2. Earlier
checkpoint evidence describes its original formats. Guarded-format qualification
is in progress; see [mandatory admission](component-admission.md) and
[current validation](validation.md). Existing unguarded data is refused without
automatic migration or deletion.

Status: typed captured-state reinspection passed native/Linux engineering checks.
Version-2 authorization adds the receiver writer alongside local-audit
transformation and passed native/Linux engineering checks; see
[component procedures](local-audit-transformation.md) and
[receiver preservation](receiver-archive-transformation.md).
Version-3 service/Raft writers passed native/Linux engineering checks; see [service procedures](service-state-transformation.md). Retirement
and activation remain requirements only. Complete artifact-graph preparation
passed native/Linux engineering checks; see
[preparation procedures](artifact-graph-preparation.md). The
implemented [quarantined capture](quarantined-staging.md)
remains byte-preserving and cannot serve live state. This design extends the
[machine rollover requirements](machine-rollover-design.md); it does not replace
their acceptance gates.

## Preserved state and permitted changes

Transformation consumes an independently pinned, verified capture and writes a
different new private root. It must never edit the capture or original graph.
The input permit, complete payload map and verified predecessor/successor chains
identify its authority. Historical checking alone is not fresh authorization to
retire sources or activate output.

Preserve customer record ciphertext, hierarchy wrappers, database and stream
identities, disabled state, usage counters, logical policy, retention floors,
acknowledgements and applied consensus position. Do not unseal customer storage,
reset a sequence, reconstruct missing state or execute retained mutation SQL to
make a transformation succeed. Any required change outside this set needs a
separate reviewed format specification.

Only explicitly enumerated machine-authority fields may change: successor-bound
state attestations, component anchors, authenticated current-epoch pins and
deployment path references. Retain old signatures and public verification
history wherever required to verify historical logs, snapshots, events and
receipts. A new attestation must bind both the exact predecessor artifact and
the transformed result; it must not relabel historical signatures as successor
signatures. Specify each component's format before implementing its writer.

## Sequence and receipts

1. Verify the complete capture under custody. Derive a typed map of service,
   consensus, local-audit, publisher and receiver artifacts from the approved
   installation declaration. Reject omissions, duplicates and unknown artifact
   classes. Do not infer component identity from opaque blob filenames.
2. Produce an output plan containing exact input hashes, component identities,
   preserved-state commitments, permitted field changes, output locations and
   successor authority. Require complete current/successor approval of that
   plan in a transformation-specific signature domain. Copy approvals cannot
   authorize transformation.
3. Build each component in quarantine. Validate its schema and retained history
   using public keys, then emit a component preparation receipt binding the
   plan, input/output hashes, scope, node, epoch and current trust tip. Generate
   private replacement credentials only at their authorized local custodian;
   never include them in a public manifest or gather them centrally.
4. Reinspect the stopped source graph while holding all required ownership
   locks. Verify it still matches the approved input. Require every component's
   preparation receipt before beginning source retirement. A missing or offline
   participant is a refusal, not permission to reduce the roster.
   Complete source quiescence is a separate prerequisite: install and verify a
   mandatory startup guard on every source before the first retirement. See
   [admission and crash ordering](source-admission-design.md). A partial guard
   set is not complete quiescence and cannot authorize retirement.
5. Durably retire source components and collect verifiable retirement receipts.
   Retirement must be enforced by startup before any listener or state mutation.
   Publish an activation authorization only after the complete receipt set is
   durable. There is no multi-directory atomic rename: interruption at any
   point must leave both graphs unable to admit work until reconciliation.
6. Verify the authorization and exact local preparation receipt before installing
   an authenticated activation pin. Startup must match component identity,
   epoch, current trust tip and authorized output graph. Missing, stale or
   conflicting pins fail closed without rewriting evidence. Marker removal
   alone can never activate state.

Receipt formats must have bounded parsing, explicit versions, canonical signed
framing and separate purpose domains. Every receipt refers to the exact prior
phase and operation identifier. Define retry behavior before exposing commands:
an identical completed operation returns its durable receipt; changed inputs or
an uncertain conflicting operation refuse. No phase silently adopts an existing
directory or regenerates identities.

## Recovery and operator boundary

Provide a read-only reconciliation command that reports each component's
prepared, retired and activated evidence separately. It must distinguish a
verified historical artifact from fresh source custody. Preserve incomplete
private outputs and journals after failure. Operators need exact instructions
for recovering an interrupted phase; deleting markers, resetting databases or
reusing a new operation identifier is not recovery.

Persistent retirement protects cooperating application startup. It does not
prevent a privileged host owner from restoring an entire old installation,
including its old configuration and authorization evidence. Detecting that
rollback requires an independently maintained authority or monotonic anchor;
neither this design nor the existing original trust fingerprint supplies one.
Document that boundary before claiming old-machine-key revocation.

## Implementation and acceptance order

Typed component mapping and public-only reinspection of the unchanged capture
are implemented through `machine-rollover-stage-inventory`; the rebuilt report
must exactly match the witnessed inspection. This validates the captured input,
not preservation across a transformation. Local-audit transformation now has
complete-graph output planning, separate exact-roster authorization, an exact
permitted-change validator and a successor-signed component receipt. Version 2
adds receiver archive transformation with an independent preservation validator
and tagged receiver receipt. Both use the complete graph authorization. Local-only
version-1 transformation artifacts cannot authorize the added writer. Version 3
adds service/Raft writers and independent validators that passed native/Linux
engineering checks. Version-2 artifacts cannot authorize the new contract.
Only then add retirement journals, reconciliation, activation pins and runtime
loaders. Keep quarantined runtime refusal throughout intermediate checkpoints.

For each component, test malformed inputs, missing records, incorrect historical
bounds, substituted scopes/nodes, wrong graph hashes and unauthorized field
changes. Compare preserved ciphertext and counters before and after conversion.
Inject interruption before and after each durable write and publication; verify
idempotent reconciliation without dual admission. Run standalone and stopped
three-voter ceremonies with both storage ciphers, including stale configuration,
missing participants and uncertain replies. Final acceptance requires cold
sealed startup, manual unseal, customer mutations, audit drain, historical
verification, restart, retired-signer rejection and both hardened six-SDK
matrices. Record evidence in [validation](validation.md); until those gates pass,
runtime rollover remains unavailable; completed offline stages are documented
separately.
