# Peer audit sequencing

An audit event generated on a standby is planned by the current leader. This
prevents the standby from signing a database transition against a version that
concurrent leader operations have already replaced. The leader uses the same
database mutex as its own application mutations and audit publisher. Ordinary
customer mutations still require the active leader; this protocol forwards only
redacted audit metadata.

## Authentication and commit order

The existing pinned, mutually authenticated TLS peer listener has separate
`raft` and `audit` channels. Both check the cluster manifest, node roster and
exact member certificate pin. An audit connection accepts one request only.
The receiving node generates a fresh 32-byte OS-random challenge and an ephemeral
ML-KEM-1024 keypair. Its active machine key signs the challenge, public key,
cipher and connection membership context using `audit-intent-challenge`. The
source verifies that signature before encrypting any metadata. The sending
member signs its redacted event, bound to that challenge, cluster, manifest,
source and destination, using its active machine signing key and the
`audit-intent` purpose. The signed intent is itself encrypted with ML-KEM-1024,
HKDF-SHA384 and the selected storage AEAD before transmission through TLS. A
separate `keyloom:peer-audit-kem:v1` domain and the complete authenticated
challenge bind key derivation and AEAD associated data. The one-connection
ML-KEM secret, shared secret, derived AEAD key and decrypted frame are held in
zeroizing buffers and never written to disk. External audit-recipient private
keys are not loaded by the service. The receiver checks the signature's node against the
TLS-authenticated node. Fresh connection challenges prevent replay across
connections without a persistent nonce table.

The leader sets the encrypted event's `origin_node` from that authenticated
source, encrypts the event to the configured audit recipient, and proposes the
ordinary signed SQL transition with the existing version/head checks. Plaintext
intents are never inserted in the consensus log, database or snapshot. The
resulting envelope is signed by the planning leader; its encrypted provenance
identifies the originating member as attested by the leader; the original
transient intent signature is not retained for independent offline source
verification. Member authentication does not independently
prove the identity of a human represented in event metadata.

Only a successful consensus commit produces a positive response. Its active
machine signature uses `audit-intent-response` and binds the exact request hash,
challenge context, committed sequence and encrypted-envelope hash. The source
checks both the response signature and the expected leader identity. No audit
acknowledgement activates an unseal unless the existing quorum and operator
checks also succeed.

## Committed authority binding

Peer audit uses `keyloom:peer-audit:v2`, introduced in cluster manifest 19.
The current cluster manifest is 24; preparation/control also bind current
authority and authorize historical maintenance outcomes separately. The audit context includes a shared digest of the committed
membership view/index, canonical configuration, effective machine trust, founding
pin, cluster scope and compatibility ID. Both peers derive this digest from their
owned reconciled view; local node identity is bound separately. An equal
compatibility ID alone is insufficient. A peer at a different authority revision
cannot verify the challenge or request as if the revisions were interchangeable.

Each exchange retains an exact public-view capture and requires both participants
to be current voters. Challenges, intents and confirmations use the effective
trust for current-purpose verification/signing, including promoted members.
Founding/configured trust is not a fallback. Superseded captures, suspension and
owner closure refuse new work; historical signatures remain separately
verifiable as evidence. Outgoing RPCs also watch publication while awaiting I/O.

Cancellation of a socket does not cancel an already dispatched blocking worker.
The audit worker therefore rechecks its capture when it starts, after acquiring
the database mutex, after capturing the verified planning snapshot and before
commit. The pinned application/model must match the capture's membership
metadata; a newer committed model cannot be authorized by an older live view
during the publication interval. A later committed membership change also changes the planned version/head,
so consensus rejects that stale model. Response signing checks current authority
again. A lost or refused response can still mean an earlier commit succeeded;
there is no automatic resend or rollback inference.

Use fresh disposable development cluster stores for manifest 21. Preserve
valuable directories from older formats; do not delete voting metadata or copy
manifests to bypass compatibility refusal. Standalone storage formats are
unchanged. Preparation/control now also use [live peer authority](live-peer-authority-design.md)
for peer/trust selection and transcript binding. Historical maintenance authorization now uses authenticated receipts and current
membership. Online membership integration remains incomplete; these protocols
do not enable online membership.

## Bounds and failure handling

Each source admits at most eight concurrent outbound audit calls. The shared
peer listener admits at most 32 connections, including consensus connections;
challenge frames are capped at 32 KiB, audit frames are capped at 64 KiB and locally redacted event metadata at 16 KiB.
Handshake and body reads time out. Database lock acquisition and planning have
a five-second budget. Commit confirmation retains the existing consensus
bounds; the complete client call times out after nine seconds. Admitted server
work retains its connection permit while running, even if its client disconnects.

A leadership change, missing quorum, unavailable database, exhausted outbox,
expired planning budget or rejected signature fails closed. Network timeouts
and missing responses can mean a commit occurred without confirmation. Neither
the source nor the receiver automatically replays these requests. Operators may
need to reconcile duplicate semantic events after explicitly retrying an
operation. This protocol provides confirmed append references, not exactly-once
execution of the surrounding operator operation.

The database reference held by the endpoint is weak: shutting down a store
cannot leave a reference cycle retaining its connection. All configured member
machine identities need permission to sign and verify all three peer-audit purposes. Bound
key-purpose policies must include sequence zero for `audit-intent-challenge`,
`audit-intent` and `audit-intent-response`. These purposes authenticate transient
connections and do not use persisted audit sequences. Mixed peer protocol versions are not
supported; provision a fresh development cluster when upgrading this pre-release
format.

## Reproducible verification

The lost-confirmation test drops a response after a real consensus commit and
requires an unknown outcome at the source, exactly one committed event, and no
automatic replay. The outbox-decline test requires a rejected append to leave
the allocation unchanged. The concurrent leader/follower test in
`src/cluster/tests.rs` requires all 32
audit events to commit and replicate while both sources remain active. Protocol
unit tests reject changed challenges, manifests, source/destination identities,
event payloads and response references. Run the complete service suite and the
hardened six-SDK matrix for both storage ciphers, including standby recovery
after rekey and storage rotation. Current observed outcomes are recorded in
[validation evidence](validation.md); the protocol alone does not establish
production capacity or eliminate other cluster-operation milestones.
