# Logical-state protection design

This document records the implemented integrity design and the remaining audit
and confidentiality work. Hierarchy version 7 separates encryption, inventory
and index keys. Machine-signed replication artifacts and live logical-state
manifests are connected to Store access, local/replicated transactions, sealed
admission, public-only offline verification and snapshots. The current validation
checkpoint and unfinished work are recorded in `validation.md` and
`capability-roadmap.md`; this is not a production qualification.

The application schema is defined in code and checked before the signed head is
queried. A producer verifies its pinned live-state inventory before signing a
snapshot. Encrypted audit delivery, bounded source admission and receipt-bound
pruning are integrated; see `audit-outbox.md`. Local-denial custody and receiver
retention have their own scoped checkpoints. Broader confidentiality, lifecycle
deployment qualification, repeated rollover and an independent rollback
checkpoint remain unfinished. Version-6 purpose-key binding is under focused
validation; earlier version-5 workflow results do not qualify that new layout.

## Trust boundary

Protect logical state against modification, substitution or omission in the
application database, journals, replication commands and snapshots. Treat
deployment configuration, executable code, the operating system and authorized
voting members as trusted. Consensus addresses crash/network faults, not
malicious voting members. Replay of an entire previously valid installation is
outside this boundary without an independent monotonic checkpoint.

Keep three custody classes explicit:

1. Customer key material and its encryption/authentication keys remain under the
   manual-unseal hierarchy. Sealed startup must not retain those secrets.
2. Machine identity credentials authenticate state mutations and transport.
   Like existing peer TLS credentials, they are provisioned separately in trusted
   private deployment files. They must have no ability to decrypt or unseal
   customer key material. Possessing old shares must not grant a machine identity.
3. An audit recipient owns its decryption private key outside the service. The
   service holds only that recipient's configured public key and can encrypt
   events while sealed. Access to audit contents is a separate audited role.

These are software trust boundaries, not hardware-backed custody or protection
against host compromise. Document every credential's owner, location, rotation
procedure and failure behavior in the deployment guide when implemented.

## Existing hierarchy: separate purpose keys

Hierarchy version 7 uses keyring version 2. Each storage version contains three
independent OS-random 256-bit keys: record AEAD encryption, inventory HMAC and
public-key indexing HMAC. They are wrapped together by the independent root key.
Version 6 adds a domain-separated commitment over the database identity, cipher
and complete typed keyring. Resident-key verification checks it as well as the
AEAD key check. It binds the inventory and index keys even when the record key
is unchanged. The commitment is signed metadata, not a zero-knowledge proof.
Unseal rekeying preserves it; storage rotation replaces all three keys, rewrites
records/indexes/inventory atomically and removes the old active entry.

Only record encryption consumes that entry's AEAD nonce-use budget. HMAC keys
do not perform encryption. Root/unseal wrapping retains its independent usage
accounting. The existing AEAD envelope version remains 4; API versions, profile
revisions, hierarchy versions and record formats are independent contracts.
Earlier development hierarchies are rejected rather than silently upgraded.

## Machine-authenticated state

Provision a distinct ML-DSA-87 machine signing identity per node and an explicit
trusted public-key set shared by its deployment. Bind it to a unique deployment
scope and the configured node identity. Production must fail closed without a
valid identity/trust set; do not embed test keys, trust a public key supplied by
the database, or generate a replacement identity when voting state is lost.

Sign canonical, domain-separated state manifests covering protected tables,
relevant schema, logical mutation sequence, database/scope identity and format.
Authenticate the manifest before reading fields used for authorization or
planning writes. Bind encrypted values to their class, record identity and key
version as well. Protect usage counters, retirement flags, policy digests and
recovery receipts, not just private-key rows. Cover sequence allocators and
ordering fields wherever subsequent behavior depends on them.

Verify schema before executing code against a copied database. An untrusted
trigger must not be able to change a denial or lifecycle flag and have the
application bless that change with a new signature. Existing failure-injection
tests will need an explicit storage fault hook where a trigger would now be
correctly rejected as schema tampering; do not relax production verification to
preserve that testing technique.

Replication mutation envelopes must authenticate their complete statements,
scope, expected logical version and command identity before execution. A valid
but stale optimistic proposal returns a version conflict rather than changing
state. Snapshot installation verifies the scope, schema and state manifest
before publication. Consensus-only indexes/votes are a separate explicit
bootstrap exception; do not let that exception include authorization-policy
fields merely because they currently share a consensus metadata table.

Key rollover must distinguish retained verification of historical commands from
authority to sign new state. Define bounded validity/version ranges, snapshot
and compaction requirements and trusted configuration updates. Retaining an old
verification key indefinitely is not revocation of a compromised signing key.
The implemented trust format supports historical bounds, but the durable trust
digest currently prevents in-place configuration changes. A usable rollover
workflow must coordinate that digest and retained log/snapshot verification;
editing deployment files alone is not a supported rotation procedure. The
[coordinated cold-rollover design](machine-rollover-design.md) now specifies
ordered old-roster approvals, successor possession, finite historical bounds
and artifact-preserving activation. Its transition verifier and preparation-only
commands passed focused native/Linux checks. The public-only
[artifact inspector](machine-inspection.md) passed full native/Linux regressions
and lint for declared artifacts; complete manifest validation and runtime
activation remain unimplemented.
Do not claim rollback-proof recovery or compromised-host recovery from this
layer alone.

## Sealed admission and minimal visible state

Keep only an explicit, authenticated bootstrap/index set readable while sealed:
deployment/database identifiers, recognized cipher and hierarchy envelopes,
consensus metadata, immutable profile identifiers/revisions plus definition
digests, hashed identity/token-denial indexes and expirations, public operation
receipts, and bounded audit routing/order fields. Full profile definitions stay
in trusted configuration and encrypted key records; compare their immutable
digests before use instead of persisting descriptive text unnecessarily.

Hashed identifiers still permit correlation or dictionary guesses. Timestamps,
sizes and routing indexes reveal access patterns. List those disclosures in the
data-boundary document. They are not formal zero-knowledge properties.

Current source delivery checkpoints also retain authenticated plaintext limits,
acknowledgement/prune watermarks, receiver identity/roster fingerprints, archive
ID and the latest signed receiver receipt. These operational fields do not
decrypt events; they disclose routing, occupancy and ordering information.

Verify the deployment's trusted machine signatures before using a denial index,
including on sealed startup and standby admission. No plaintext default or
"ignore revocations while sealed" fallback is allowed. A damaged manifest must
deny admission and surface a bounded operator diagnostic.

## Encrypted audit records

The envelope library and offline recipient commands are now implemented; see
`audit.md`. Runtime events now use encrypted envelopes before SQL planning, with
recipient/cipher policy pinned in the signed inventory. This breaking schema
requires fresh development state; no plaintext conversion occurs. Configured
outbox delivery, exact collector acknowledgements, pending quotas and atomic
acknowledged-prefix retention are implemented. Separately provisioned local-denial outboxes and explicit receiver
retention are implemented; see `local-denial-audit.md` and
`audit-receiver-retention.md`. Explicit seal/shutdown confirmation failures have
local exact/aggregate fallback evidence. Automatic resident-key clearing and
peer observations passed engineering qualification in
`automatic-observations.md`. Standby audit metadata uses the transient encrypted
`peer-audit.md` protocol, with persistent planning serialized on the leader. Customer key mutations now commit
successful completion events with their record/inventory mutation; persisted
nonce-use reservations remain separate and survive failure. Ambiguous consensus
outcomes require reconciliation, not an assumption of rollback.

Use established ML-KEM-1024, HKDF-SHA-384 and the selected AEAD implementation to
seal each event to the configured audit recipient. Encapsulate a fresh shared
secret for each event and bind the recipient, scope, node, event identifier,
version and cipher to the envelope. This is an application audit-envelope
format, not a proprietary JWT or a claim of standardized JWE interoperability.

Machine signatures protect event origin and inventory membership: public-key
encryption alone does not establish who created a ciphertext. Keep only the
minimal event class, order/routing identifiers and timing information required
for delivery as visible indexes. Actor identifiers and detailed payloads are
encrypted, with credentials, shares, private keys and customer plaintext
redacted before encryption. An encrypted secret is still inappropriate audit
content when the audit does not need it.

Committed mutation completion events enter the replicated outbox and its
authenticated manifest in the same transaction. Local authentication/transport
denials need a separately authenticated bounded node outbox that does not depend
on a healthy majority. Aggregate unauthenticated floods using bounded counters;
do not create one durable row for every attacker-controlled input. Document
crash-loss bounds for aggregation. Keep key removal and shutdown possible when
audit storage is unavailable, with an explicit redacted fallback event.

## Delivery and acceptance

The external receiver authenticates the sender and verifies event envelopes,
deduplicates event IDs and acknowledges durable receipt. Retries use bounded
queues, timeouts and backoff. An acknowledgement advances a durable cursor;
disconnects and timeouts must not be reported as delivery. Retention/pruning must
not invalidate inventory verification or permit reuse of acknowledged sequence
numbers. Queue-full and collector-unavailable modes must be deliberate and
observable, including any fail-closed admission policy.

Acceptance must exercise both ciphers, sealed and unsealed producers, unknown
machine keys, key-set rollover, changed schema/data/commands, removed/reordered
events, failed commits, snapshot substitution, local/cluster restart, collector
outage, duplicate/malformed acknowledgements, queue limits, redaction, and all
six customer SDKs. Update provisioning, recovery, monitoring, contracts and QA
instructions with the implementation. Do not mark these planned protections
complete on the strength of the current record-only inventory tests.

## Implementation ordering

1. Add explicit machine-identity, trusted-key-set and audit-recipient configuration
   with private/public provisioning commands. Production constructors must require
   that context. Update tests to supply deliberate disposable identities; do not
   preserve convenience APIs by embedding a private test key or trusting a key
   discovered beside an untrusted database.
2. Centralize the application schema, including cluster-mode authorization-policy
   fields. Validate its known object names/types/definitions from `sqlite_schema`
   before querying an application head that could otherwise have been replaced
   with a view. Only then load and verify its signed manifest. Keep the expected
   schema independent of attacker-controlled database contents.
3. Place write planning, manifest verification and signing at the database
   transaction boundary, for both standalone and replicated operation. Authenticate
   replication envelopes before executing their SQL. Bind both optimistic database
   version and protected logical sequence; a stale signed proposal is a conflict,
   not a reason to bless unverified current rows or stop a healthy voting node.
4. Convert stored profile definitions to immutable digests, protect the minimal
   denial/receipt/bootstrap indexes, and seal detailed audit payloads before
   persistence. Update fault-injection tests to exercise genuine commit failures
   without installing untrusted triggers that production must reject.
5. Add the independently bounded local denial outbox and authenticated receiver,
   then integrate durable delivery acknowledgements, retention and monitoring.
   Every completion event must retain its existing mutation-atomicity guarantees.

Genesis and restart require separate treatment: create/sign a new empty logical
state only for an explicitly new database. An initialized database missing a head
must fail closed rather than be re-signed automatically. Cluster bootstrap must
agree on the deployment scope and immutable registry/trust configuration across
nodes; local signer IDs can differ while the initial logical contents agree.
Avoid tying application signatures to an applied index that the consensus engine
updates after planning. Protect the authorization-policy digest even if other
fields in its table are consensus-only exceptions.

## Runtime signed-state integration

The signed layout adds a singleton `logical_state` head. Its ML-DSA-87 machine
signature binds format, externally configured deployment scope, a public
installation ID computed from that scope, logical sequence, complete content
digest and predecessor digest. Use a unique scope for one deployment; cluster
members share that scope. The installation ID is public and is not an encryption
key. Complete valid-installation rollback remains outside this protection.

The digest covers recognized schema and typed, deterministically ordered values
from storage policy, record inventory, recovery receipts, unseal usage, identity
denials, audit, delivery cursor/receipt/policy/prune state, profiles, keys and the SQLite sequence allocator. Receipt row IDs
are included because they determine retention and latest-receipt selection.
Cluster application version and identity-policy digest are covered. Only the
applied-log index is excluded as consensus bookkeeping. Table/row boundaries,
column counts, value types and lengths are explicitly framed.

All Store constructors require an explicitly loaded machine identity, including
standalone and development operation. A new store receives genesis before
profile installation in its startup transaction. Existing state must verify
before policy/profile reads; a missing head is not automatically regenerated.
Unchanged startup retains the exact head and sequence. A trusted configuration
change adding standalone profile revisions updates the head atomically; clustered
profile changes still require the documented coordinated configuration workflow.
Older development layouts without signed heads are rejected. Use a fresh
disposable data directory for this pre-release format.

A small scope-bound anchor in the existing `.sqlite.lock` file detects a missing
or truncated initialized SQLite file while the anchor is retained. Keep this
file alongside the store. Do not remove it to force initialization. It is not
an independent monotonic checkpoint: replacement/loss of the complete valid
installation and trusted-host compromise remain outside the boundary. A valid
restored database can establish a new local anchor after its signature verifies;
that is not proof of freshness or backup revocation reconciliation.

Protected reads retain a verified SQLite read transaction through data access.
Local writes verify their predecessor before changing rows, sign the result,
and commit rows and head together. Explicit test-only fixture mutations use the
same path and cannot adopt already tampered state. Failure hooks remain absent
from ordinary shipped builds.

Replicated writes verify/copy the source snapshot, stage application SQL plus the
application-version increment, and attach the expected predecessor and signed
resulting head to the signed proposal. The source read lock is released before
waiting for consensus. Committed application verifies current state before SQL;
stale versions/predecessors return an optimistic conflict without faulting a
healthy worker. Only the exact signed resulting inventory is accepted in the
same transaction. Barriers can advance the excluded applied index without
changing the head. Initial cluster conversion validates the signed empty store
and produces identical content/sequence across members with independent signers.

Snapshot creation verifies the complete pinned source inventory before signing.
Received snapshots authenticate the capsule before SQLite staging, then verify
schema, signed state and applied position before durable log replacement or
application publication. Cached snapshots are also checked during restart.

`integrity::Trust` is a public-only verification context. Loading it never opens
a machine private-key file. The operator recovery CLI uses a scoped verification
configuration containing only `scope` and `trusted_keys_file`; it checks signed
state and the existing encryption hierarchy read-only before writing the recovered
unseal secret. Private signing context is required only for signing new state.
See `sealing.md` for the updated command and custody requirements.

The initial implementation bounds scanned logical payload at 32 MiB and one
million rows, plus bounded framing and a 16 KiB head. These are engineering
bounds, not capacity qualification. Readiness verifies signed state and fails
without waiting on SQLite's ordinary busy timeout. Full-state scans add work to
reads/writes and require capacity measurement. Audit retention/delivery must
prevent unbounded growth from silently exhausting this budget. Incremental
inventory optimization is not yet implemented.

Integrity does not hide data. Audit payloads now have separate recipient encryption;
profile definition text and other
minimal indexes still have the confidentiality limits described above. Machine
key/trust rollover, local-denial custody, receiver retention, broader metrics, larger cluster
operations and the other roadmap milestones remain separate unfinished work.


The [persistent visibility inventory](visible-state.md) maps every current
application table, signed consensus artifacts and local/receiver state to its
actual protections, visible metadata and remaining confidentiality gates.


Profile-table confidentiality now minimizes stored content to versioned immutable
fingerprints; see [profile persistence](profile-persistence.md) for the exact
encoding, trusted configuration/history requirements, schema break and current
qualification status. Other visible fields retain their inventory dispositions.
