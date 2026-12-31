# Component admission guards

Admission determines whether a component may open its state and start serving.
Customer-key unsealing is a separate operation. A valid admission proof never
unlocks customer keys by itself.

The guard foundation and source quiescence have engineering validation recorded
in [validation](validation.md). The authorized original-source return implementation
is undergoing expanded integration checks; see [source abort](source-abort-design.md).
Separately approved [source retirement](source-retirement.md) is implemented and
under integration validation. Successor local completion and proof-aware runtime
admission are implemented under validation; see [successor activation](successor-activation.md).
Signed phase values alone do not authorize a transition.

## Development storage format

Use explicitly provisioned fresh development state for the guarded format.
Existing unguarded state is refused. The service does not silently reset,
upgrade or delete it. Preserve earlier data and ceremony artifacts separately.
Customer API versions and immutable cryptographic profiles are unchanged.

| Artifact | Format |
| --- | --- |
| Admission guard | Version 1 |
| Machine trust and bundles | Version 1 |
| Service ownership anchor | Version 2 |
| Local-audit anchor and signed state | Version 3 |
| Receiver anchor and signed head | Version 3 |
| Raft ownership anchor | Version 1 |
| Raft persistent identity | Version 2 |
| Raft peer manifest | Version 5 |
| Inspection, installation, witness and capture | Version 2 |
| Transformation authorization and receipts | Version 4 |
| Complete graph preparation | Version 2 |
| Output-location specification | Version 1 |
| Abort authorization, readiness and decision | Version 2 |
| Local return preparation, archive plan, execution and completion | Version 1 |
| Retirement authorization, signed selection, receipts and certificate | Version 2 |
| Successor local selection, pin and ready receipt | Version 1 |
| Complete-set activation authorization | Version 1 |
| Signed local delivery proposal | Version 1; not admission |
| Successor local completion | Version 1, under integration validation |

Each format is independently versioned. Older approvals do not authorize new
payload formats. Obtain fresh captures and approvals when a format changes.
Removing an output's quarantine marker does not activate or upgrade that output.

## Files and startup checks

A service database `state.sqlite` has ownership anchor `state.sqlite.lock` and
guard `state.admission.json`. A local-audit root has `denials.lock`, `denials.json`
and `denials.admission.json`. A receiver database `archive.sqlite` has
`archive.audit.lock` and `archive.admission.json`. Raft's `node.lock` and persistent
identity bind the same service instance.

Guards bind the component kind, scope, node, random root-instance identifier,
ownership anchor, machine trust, audit recipient, phase, revision and operation
lineage to a machine signature. They contain no customer shares, unseal keys,
root keys, storage keys or private signing material. Guard and lifecycle files
must be private, operator-owned, single-link regular files. Symlinks, hard-link
aliases and conflicting evidence cause refusal.

Startup admits either a verified active genesis or an exact original-source
return backed by its complete public decision, local preparation, signed archive
plan, execution record, completion proof and archived metadata. The generic
`Guard::admit` remains genesis-only; path-aware verification provides the narrow
return exception. Consensus checks admission before opening its log or binding
its listener, and checks again after acquiring node ownership.

A successor path separately verifies its full activation decision, exact local
preparation, archived quarantine, readiness intent/pin/receipt, completion and
retired blocker. The physical root and parent identity and immutable ownership
anchors must match. Historical snapshot hashes are not used to freeze mutable
data after completion. This path is implemented under validation and does not
make generic genesis admission accept transitioned roots.

A primary `.pending` blocker refuses startup even if an active guard is present.
During a return it remains until the candidate guard and completion proof are
durable and every other planned record has been archived. Deleting a blocker
is not reconciliation: a transitioned guard still requires all its return
proofs, and a genesis guard refuses retained lifecycle evidence.

Completed return verification pins immutable evidence and ownership, allowing
normal authenticated data, policy, profile and credential-key changes. It does
not require live data to equal the earlier recovery snapshot. Services still
start sealed; readiness requires the usual unseal, majority and keyring checks.

## Interrupted initialization

First initialization writes the guard and ownership anchor durably before
creating mutable state. A crash can leave these artifacts without a complete
database. A later start refuses that orphan instead of inventing another genesis.
There is no automatic orphan cleanup. Preserve the entire failed root and choose
a different explicit development root if starting again.

## Handling refusal

Stop restart automation for the affected component. Preserve its complete root,
public trust, configuration, permissions and diagnostic output. Do not include
private keys or customer shares in support material.

| Condition | Action |
| --- | --- |
| Existing data has no guard or an unsupported anchor | Preserve it. Use a separately configured fresh development root; do not initialize over it. |
| Guard, anchor or lifecycle evidence is malformed, substituted, aliased or has unexpected permissions | Treat this as a custody/integrity incident. Compare independently retained provisioning evidence before making changes. |
| A `.pending` blocker exists | Use the exact supported quiescence or abort-return retry procedure for that operation. Preserve uncertain and unknown files. |
| Guard is staged, successor-ready, quiesced or retired | Startup refusal is expected. Do not copy an old active guard back or remove quarantine to bypass it. Successor activation is not available yet. |
| A returned active guard has missing or conflicting proof | Preserve the full root and archive. Retry the same local completion command only with its original decision and fingerprint; do not manufacture a replacement proof. |
| Admission succeeds but customer operations report sealed | Follow [manual unsealing](sealing.md). Admission and unsealing are separate controls. |

Use [source quiescence](source-quiescence.md), [source abort](source-abort-design.md)
and the [QA handoff](qa-handoff.md) for commands, retry boundaries and outstanding
qualification work. Repeated machine-trust rollover from a returned root is not
yet supported by historical capture; a successful return does not qualify that
separate workflow.
