# Signed local voting metadata

The development storage protocol uses manifest 28 and the `raft-hard-state`
machine-signing purpose. Term, vote and commit are signed local metadata. They
remain readable on disk; this change supplies integrity, not confidentiality.
Customer encryption keys and manual unseal shares are not used for signing them.

Use fresh disposable development stores for this format. Unsigned protobuf hard
state is refused; there is no automatic migration, rebootstrap or voting-state
reset. Preserve valuable older databases with the software version that created
them. Do not delete a log or its admission files to clear a startup error.

## Binding and authorization

Each envelope contains a versioned binary marker, an applied-index authorization
boundary and a machine-signed capsule containing canonical term/vote/commit
protobuf bytes. The signature also binds the complete service-admission identity
(scope, node and application instance), cluster manifest, protocol domain and
authorization index. Another node, application instance or manifest cannot reuse
the envelope. Encoded size is limited to 32 KiB; unsigned, malformed, oversized
and noncanonical values are refused.

The authorization index is the local applied index when the value is written.
It is not the term or commit index: elections can advance without applying a
customer operation, and durable commit can lead application. New signatures
require the currently authorized local machine key. Reads verify historical
authority at the recorded applied boundary and refuse a boundary newer than the
actual local application. This permits verification of a final write made before
a membership retirement without allowing a retired key to authorize new writes.

Learners receive this purpose alongside their existing local-storage purposes.
It grants no operator privilege, voter peer exchange or `TrustTransition`
permission. Machine-key retirement requires its own finite applied-index frontier
for this purpose. Stopped-state inspection records the verified signature's
boundary when deriving transition requirements.

## Durable updates and startup

Genesis log identity and signed zero hard state are inserted in the same SQLite
transaction. An enrolled learner creates a fresh envelope with its own key for
the authenticated snapshot term/index and a zero vote. Its authorization index
equals that snapshot index. It never copies another node's voting identity.

The normal Ready path signs metadata before the log transaction and commits it
with the corresponding entries and snapshot metadata. The LightReady commit
path updates the existing signed row before updating in-memory durable state.
Writers refuse term or commit regression, changing an existing vote within the
same term, and clearing that vote without advancing the term. Signing or SQL
failure does not publish the attempted in-memory hard state.

Existing logs are opened read-only first. Startup requires protected custody,
the exact log schema and application/manifest identity, and valid signed voting
state under verified application authority before mutable log startup. Missing
or altered hard state is refused rather than repaired. The verified term and
commit must also agree with retained log and application boundaries.

## Machine handoff and recovery

Stopped machine transformation preserves the exact term, vote and commit values
and signs a new envelope with the successor key, instance and manifest. Retained
entry bytes keep their existing signatures. The transformation verifier checks
both original and successor hard-state bindings and compares canonical values.
`RaftPreservation.hard_state_sha384` identifies the canonical protobuf values,
independently of the replacement local signature. Original source-file evidence
remains separate from the transformed output.

Learner installation and uncertain-publication recovery require the target's
current signature, exact initial term/index, zero vote and exact authorization
index. Ordinary runtime replay uses historical verification under independently
configured or certificate-admitted trust. Neither path accepts verification keys
merely because an untrusted log supplies them.

## Limits and checks

A signature does not prove that several nodes agreed, make the protocol Byzantine
fault tolerant, or stop replay of an entire older valid checkpoint. Durable
filesystem assumptions, source-attested minima, separate operator controls and
the remaining recovery procedures still apply. Hardware monotonic counters and
backup implementation remain outside this workstream.

The focused checks cover envelope binding, purpose restrictions, historical
frontiers, malformed/unsigned values, writer progress rules, a failed durable
update and startup refusal without repair. Learner, enrollment, restart,
inspection and machine-transformation regressions establish their own scoped
evidence. See [validation](validation.md) and [QA handoff](qa-handoff.md); source
code alone is not a completed validation or release gate.
