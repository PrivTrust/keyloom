# Audit receiver archive

The durable archive and TLS receiver daemon are implemented. The daemon is
`pqc-audit-receiver`; the Rust `audit_transport::Client` provides one authenticated
delivery attempt. The source service can publish audit rows when explicitly
configured using [audit-publisher.md](audit-publisher.md). Starting a receiver
alone does **not** enable forwarding. Source checkpoint APIs and bounded retries
are implemented, together with bounded source queue admission, acknowledged-tail
retention and private queue status. Separately provisioned local denial queues
are implemented; see [local audit](local-denial-audit.md). Explicit receiver
retention is implemented and under validation; see
[retention procedures](audit-receiver-retention.md). See
[source queue policy](audit-outbox.md).
See [audit-delivery-design.md](audit-delivery-design.md).

## Start a receiver

Build `pqc-audit-receiver` with the release profile. Provision a separate receiver
machine identity using the existing `pqc-control generate-machine-identity`
command, with a unique receiver scope and node ID. Keep its private document in
receiver-only custody. Copy the source's approved public machine trust set and
public audit-recipient descriptor; never copy source signing private keys or the
audit recipient private key into the receiver.

Provision a server TLS certificate chain/key and a trusted client CA through your
PKI. Server and producer certificates must be suitable for their respective TLS
roles. Configure each producer node's exact client leaf-certificate SHA-384
fingerprint. The client-node list must exactly match currently active nodes in
the source machine trust set; a certificate cannot represent multiple node IDs.
For a cluster, include every current producer node, not just today's leader.

Use [the example configuration](../config/audit-receiver.example.json), replacing
all placeholders and paths. Fingerprints are lower-case hexadecimal SHA-384 of
the leaf certificate's DER bytes, without a prefix or colons. Each node may have
up to four explicitly approved pins for certificate transition. CA/chain files
must contain certificates only. They are not private-key bundles.

Create a private writable data directory, then initialize once:

```sh
pqc-audit-receiver /config/audit-receiver.json --initialize
```

After a successful initialization, restart without `--initialize`:

```sh
pqc-audit-receiver /config/audit-receiver.json
```

The dedicated scratch image is built with
`docker build --target audit-receiver -t keyloom-audit-receiver .`.
It runs as UID/GID 65532 and contains only the receiver executable and license.
The default Docker build target still produces the source service image.
Mount approved configuration/credentials read-only and a private writable data
volume, owned appropriately for UID 65532. Supply the memory-lock allowance and
IPC-lock capability described in `qa-handoff.md`, drop other capabilities, and
use no-new-privileges. Pass `--initialize` only on the first intentional creation.
The example binds loopback; choose the intended private interface/network and
restrict network admission deliberately. No source-forwarding setting is implied
by building or starting this image.

Existing files are never overwritten by initialization. Production requires Linux
memory locking, dump prevention and execution confinement. Supply the required
memory-lock allowance/capability and a writable private archive volume; failure
to install protections prevents startup. `--insecure-development` is an explicit
disposable-development bypass, including native macOS tests. It is not a
production recommendation. The daemon registers shutdown handlers before
announcing its listener. SIGTERM/SIGINT stop admission and drain active work
before reporting `stopped`.

## Transport and source-client contract

Only TLS 1.3 with mutual CA-validated certificates and the `keyloom-audit/1` ALPN
is accepted. Early data and session resumption are disabled. The producer client
also validates receiver name, CA chain and exact leaf pin before transmitting an
application frame. Application requests and receipts retain independent machine
signature verification. The receiver binds the peer certificate to the node
signing the fresh delivery request, which may differ from the event's original
node after a leader change. Missing certificates, wrong names/roots/pins and
certificate/application-node mismatch fail without accepting an event.

The wire format is one request and one signed receipt or decline per TLS connection, each prefixed
by the `KLA1` magic and a big-endian 32-bit length. Request/receipt sizes retain
the 96/16 KiB protocol bounds. No HTTP endpoint, redirect, plaintext fallback or
unbounded streaming mode is provided. Authenticated declines use fixed reason
codes bound to the request; no arbitrary internal error body is transmitted.
A closed connection or timeout is not a delivery acknowledgement.

The Rust client requires its source identity, separate receiver public trust,
client TLS certificate/key, receiver CA/name/pins and address. Source and receiver
signing trust sets must be disjoint, including retained keys. Pass the last
verified receiver database ID to receipt verification once known. Client success
means a verified receiver receipt, not that a durable source cursor was updated;
that integration remains pending. The client does not retry automatically.

Connection counts and a per-attempt deadline are explicit. A timed-out archive
job retains its connection budget until it really finishes, avoiding an unbounded
queue of detached blocking jobs. It may commit after its client has disconnected;
retry the same event with a fresh nonce rather than assuming rollback. Graceful
shutdown drains these jobs too. Limits are safety bounds, not latency promises.

Periodic structured stderr and final shutdown statistics distinguish accepted
and rejected connections, failed requests, timeouts, durable receipts, responses
written and active work. A response written does not establish source acceptance.
Counters exclude raw events, credentials and exception bodies. There is no HTTP
metrics/health endpoint or online configuration reload yet. Restart deliberately
for certificate/trust changes, retaining required historical public keys.

## Custody and initialization

Provision an independent receiver machine identity and trusted public producer
roster. The receiver scope must differ from the producer scope, and its
signing trust must not overlap the producer trust set. Do not copy a producer's
signing credential into the receiver. The configured audit recipient descriptor
contains only a public encryption key; the recipient private key stays outside
both services. Receiver signing authority does not grant audit decryption or
customer unsealing authority.

`Receiver::create` is explicit fresh initialization and refuses an existing
archive or anchor. `Receiver::open` requires both existing files and never
reinitializes missing, truncated or corrupt state. Opening a used archive with
different receiver identity, source scope or pinned trust digest fails. Editing
a producer trust file alone does not update an existing archive's authenticated
anchor. Plan approved producer permissions when provisioning an archive. The
independently authorized [archive transformation](receiver-archive-transformation.md)
preserves data into a staged successor root; consult its separate activation
and qualification gates before relying on it operationally. This membership
workflow provides no in-place producer-policy update or online receiver reload.
Preserve bounded historical keys needed to verify retained and pending events.
Cluster membership changes never grant receiver or external delivery permissions
automatically. If a fresh producer is not independently approved, shared delivery
remains backlogged at that event; do not skip it, recreate the archive or weaken
its pinned policy. Completing the separately authorized producer-context change
workflow remains an operational gate.

Use an absolute archive path beneath an existing directory that is not group or
world writable. Initialization creates the archive and its `.audit.lock` anchor
as mode-0600 regular files. Final symlinks and hard links are refused, and a file
lock prevents another normal writer. The immutable anchor binds source scope,
receiver scope/node and a random archive database ID. Preserve its exact bytes.
Path identity, permissions, anchor contents and physical size are checked again
before operations and before returning a receipt.

Do not edit the archive with another writer, reserialize or truncate its anchor,
or make independently writable copies under the same identity/database ID.
Receiver high availability requires coordinated state and is not supplied by a
private file lock. Backup and restore tooling is outside this implementation;
an absent or invalid anchor requires explicit recovery rather than automatic
adoption. An interrupted initial creation may leave files requiring operator
inspection; initialization does not overwrite them on retry.

## Storage and receipt guarantees

Each new event is stored exactly once for its source scope, stream, stream node
and source sequence. Replicated streams share a stream node of zero across
leaders; standalone/local streams preserve the original full unsigned node ID.
The archive stores the exact canonical encrypted envelope and the first admitted
delivery request, preserving original event and sender provenance. It does not
decrypt payloads or re-sign event origin.

A repeated event must match the archived envelope and event ID exactly. A retry
with a fresh nonce returns a new receipt for the same archive record index and
an advanced receiver counter. Conflicting contents for an existing event identity
fail without overwriting it. Record indexes, source sequences and receipt
counters are distinct ordering spaces.

Event insertion or duplicate recognition, receiver-counter advancement and a
machine-signed inventory commit together. Schema and signed inventory validation
precede archive queries or mutation planning. Integrity covers event contents,
first-request provenance, indexes and counter state; missing rows, altered
payloads, substituted heads and unexpected schema objects fail closed. SQLite
statement and value limits bound malformed stored data before materialization.

SQLite uses DELETE journaling and EXTRA synchronization. The library returns no
acknowledgement unless commit, file synchronization and final custody checks
succeed. A failed or uncertain commit is not evidence that nothing was stored;
retrying the same event deduplicates safely. A sender must verify the returned
receipt against its exact request and pinned receiver identity/database before
advancing a durable source cursor. The source `Store` checkpoint APIs perform
that verification and atomic persistence, and the optional source publisher
connects them to the transport client with bounded retry scheduling.

The archive rejects requests whose previously durable receiver-counter floor is
ahead of its own state. This supports detecting a receiver reset once the source
persists that checkpoint. It is not an independent monotonic witness or proof
against rollback of every persisted source and receiver copy. A receipt remains
the trusted receiver's durability assertion, not a hardware persistence proof.

## Limits and inspection

Limits are explicit at creation/open: 1–1,000,000 records and 1 byte–128 MiB of envelope
bytes. Envelope-byte accounting excludes the separately bounded first-request
provenance, indexes and SQLite overhead. Physical file size is separately capped
at eight times the envelope-byte limit plus 16 MiB. Lower limits cannot silently
discard existing contents. With retention disabled, a full archive rejects new
events but can still deduplicate a retained event while its receipt counter has
space. Explicit retention may prune eligible prefixes atomically during
admission; protected newest-event tails remain. Counter exhaustion returns no
receipt. Archive format 2 pins limits, retention and trust policy; previous
development archives require a deliberate fresh deployment rather than migration.

`statistics` verifies custody, schema and inventory before reporting archive ID,
receipt counter, record count and envelope-byte count. It does not expose event
plaintext. Full-inventory verification adds work proportional to archive size;
capacity and latency qualification remain pending. Numeric limits are safety
bounds, not supported-throughput claims.

The `streams` statistics describe explicitly configured retention streams. With
retention disabled that list is empty even when events have been archived. Use
verified archive totals, producer acknowledgement checkpoints and signed delivery
receipts to assess delivery; an empty retention-stream list is not an empty
archive.

Scope, node/stream identifiers, source sequence, event ID, fingerprints, delivery
timing and archive order remain visible metadata. Actor details remain encrypted
and secret inputs are redacted at the producer. An authorized reader can decrypt
an exported original envelope using the **source** machine-verification context
and separately held recipient private key, as described in [audit.md](audit.md).
The receiver signing context is not a substitute for source-origin verification.
No archive-export endpoint or reader service is provided yet.

## Engineering verification

Run `cargo test --locked --lib audit_receiver::tests` from the repository root.
The tests exercise both ciphers, restart and lost replies, duplicates and
conflicts, per-node/shared ordering, full-width node IDs, record/byte limits,
receiver checkpoint floors, expired requests, real SQLite commit failure,
private custody, file replacement, missing/changed data and schema, oversized
rows, live anchor changes, counter exhaustion, retention floors, protected tails,
rollback on failed pruning, and bounded maintenance. They do not establish
production capacity or whole-system readiness. Run
`cargo test --locked --lib audit_transport::tests` for TLS/framing/timeout checks
and `cargo test --locked --test audit_receiver_process` for daemon lifecycle,
drain and restart. An embedding application using the library directly remains
responsible for process hardening; the provided daemon installs its protections
before loading private credentials.

Explicit receiver retention has passed bounded functional checks; see [validation evidence](validation.md). See
[retention procedures](audit-receiver-retention.md) for provisioning, protected
retry tails, signed declines and stopped maintenance. The
[retention design](audit-receiver-retention-design.md) records its acceptance
requirements. With retention disabled, capacity remains a fail-closed limit.
Operators must never delete rows or reset receiver state to make room.
