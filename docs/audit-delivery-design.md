# Durable audit delivery design

This is the implementation contract for the unfinished delivery work in milestone
2. The delivery-request and acknowledgement types and their focused verification
checks are implemented in `src/audit_delivery.rs`. The independently signed,
bounded durable archive library is implemented in `src/audit_receiver.rs`; see
[audit-receiver.md](audit-receiver.md). The TLS receiver daemon and one-attempt client transport are now implemented;
the source checkpoint APIs are implemented in `Store`, with an explicitly
configured sequential publisher and bounded retry scheduling. Source queue quotas,
acknowledged-tail retention/pruning and private metrics are now integrated.
Local HTTP-denial integration is implemented. Explicit receiver retention has passed bounded functional checks; see [local audit](local-denial-audit.md) and
[receiver retention](audit-receiver-retention.md). Starting the receiver alone does not enable
forwarding; see [audit-publisher.md](audit-publisher.md).
Runtime encrypted audit persistence and customer-mutation atomicity are described
in [audit.md](audit.md).

## Credentials and authority

The producer retains its independently provisioned machine signing identity and
the audit recipient's public encryption descriptor. The recipient's private key
stays outside both the producer and receiver. The receiver needs an independent
machine signing identity for receipts and archive integrity, an independently
trusted public producer roster, and the expected public recipient fingerprint.
The producer needs an independently trusted receiver roster. Sender configuration
must reject overlap between producer and receiver signing keys, including retained
historical producer keys. Never discover
trusted receipt keys from incoming messages or the archive itself. Producer and
receiver signing custody must not be shared.

Event origin and permission to deliver now are different checks. A current node
may forward a committed event signed by an earlier leader. The event can verify
under a retained, explicitly bounded historical key, but the delivery request
must verify under a currently active authorized producer key. Retaining a public
key for historical verification must never authorize fresh delivery by a retired
key. Fresh receipt acceptance likewise requires current receiver authority.

## Implemented message contract

These are version-1 application messages using the existing domain-separated
ML-DSA-87 machine proof implementation and SHA-384 fingerprints. They are not
JWT, JWS, JWE or a standardized transport protocol. Neither message requires an
unseal key, customer storage key, recipient private key or customer plaintext.

| Item | Bound fields and verification |
|---|---|
| Event reference | Source scope, stream, stream node, event sequence, event ID and exact canonical envelope fingerprint |
| Delivery request | Version, fresh 32-byte nonce, issued-at time, previously durable receiver-counter floor and complete event reference; current producer proof uses the separate `audit-delivery` purpose |
| Acknowledgement | Receiver scope/node/database ID, monotonic receiver counter, archive record index, exact request fingerprint, nonce and event reference; current receiver proof uses `audit-acknowledgement` |

Replicated event order is shared by leaders, so its stream node is zero. Local
and standalone streams use the original event's node ID. A receiver's archive
record index is ingestion order, not the source event sequence. Its receipt
counter is a third, independent ordering space. Do not conflate these values or
reuse their signing purposes. Delivery proofs use issued-at time as their purpose
version; acknowledgement proofs use the receiver counter.

Requests are bounded to 96 KiB, acknowledgements to 16 KiB, and envelopes retain
their separate 64 KiB bound. Unknown document fields and noncanonical nonce or
database identifiers are rejected. Delivery verification allows at most 120
seconds of age and 30 seconds of future clock skew. Operations require monitored,
trustworthy clocks. Receivers must not relax freshness or key revocation during
an outage; senders retry with a fresh request and nonce.

A receipt must match the pending request exactly, advance its previously durable
receiver-counter floor and match the pinned receiver database ID once known.
Zero counters, impossible record indexes, stale nonces, changed references and
wrong identities or purposes are rejected. A signed receipt is the trusted
receiver's durability assertion; it is not a mathematical proof that storage
hardware persisted bytes. A standalone signed event is not proof of source
consensus commitment or membership in its current inventory.

## Durable receiver core and remaining integration

The library implements an independently stored, bounded encrypted-envelope
archive. The rules below remain the contract for its eventual network integration. Verify
the current delivery sender, expected recipient, scope and event origin before
admission. Preserve exact envelope bytes; do not decrypt or re-sign event origin.
Deduplicate by source scope, stream, stream node and event sequence. A repeated
event must match its event ID and exact canonical envelope. Reject conflicting
contents for the same identity; never overwrite them or acknowledge a conflict.

Commit archive insertion or validated duplicate recognition, receiver-counter
advancement and signed archive inventory together. Use an authoritative schema,
separately provisioned signing trust, protected file custody and explicit fresh
initialization. Missing heads, schema changes or row omission must fail closed.
Include record order, receipt counter, database ID, source scope and complete
encrypted records in the authenticated state. Retaining an external anchor can
detect missing files; it is not an independent monotonic rollback checkpoint.

Expose an acknowledgement only after the durable commit and required filesystem
syncs succeed. An uncertain or failed commit returns no success receipt. A retry
after a lost response deduplicates the event and issues a newly bound receipt;
it must not create another archived event. Compare the sender's durable counter
floor with archive state and reject a receiver reset behind that checkpoint.
Apply explicit record/byte limits and fail closed when full; do not silently
delete records to make an acknowledgement possible. Receiver retention is an
independent, explicitly provisioned operator policy; see
[audit-receiver-retention.md](audit-receiver-retention.md) for bounded cuts,
protected retry tails and signed history-unavailable declines.

## Required source outbox integration

### Implemented checkpoint core

`Store::provision_audit_delivery` explicitly pins the receiver scope, complete
verification-roster fingerprint and independently supplied receiver database ID.
Provisioning is idempotent only for the same policy. It rejects a retained stream
that has already lost its beginning; it does not treat missing signed state as a
fresh checkpoint. Receiver trust changes currently require a future controlled
rollover workflow rather than silently replacing the pinned roster.

`Store::pending_audit_delivery` reads the next contiguous event from a verified
committed snapshot. It releases its database guard before returning a fresh signed
request and expected cursor. Callers perform network work after that return.
`Store::acknowledge_audit_delivery` compares the expected cursor and exact retained
envelope, verifies the receipt against the pinned archive and current receiver
trust, then commits the receipt and advanced cursor atomically through the normal
signed transaction path. A stale attempt fails rather than overwriting another
publisher's checkpoint. Lost commits require reloading and redelivery; reading a
pending request does not establish delivery. Checkpoints require sequence one
initially and cannot skip missing events.

Replicated calls require a fresh majority-confirmed leader barrier. Cursor writes
also require a leader-only replicated commit. They use machine identity and need
no resident customer keys or human session. A leadership change after a barrier
can still leave a redundant network attempt in flight; only a successful source
commit advances durable delivery. Complete signed database rollback remains the
documented logical-state limitation.

The service connects these APIs through the optional `audit_delivery_file`
configuration. Its single publisher waits for eligible leadership, processes one
event/request at a time and uses capped exponential retry backoff. Checkpoint
provisioning reserves 4096 bytes for the cursor and 16384 for its latest receipt;
the JSON fields are whitespace-padded to constant byte lengths enforced by schema.
This prevents the first receipt or larger counters from growing that row's logical
inventory footprint at capacity. It does not reserve capacity for further events
or qualify the source's overall storage performance.

Pending count/byte quotas and acknowledged-tail retention are pinned into that
checkpoint and checked before audit insertion. Receipt commits delete only the
old acknowledged prefix while advancing the signed `pruned_through` watermark;
the allocator is never reset. Cursor comparison protects stale publishers, and
deletion/receipt/watermark rollback together. A verified private local snapshot
reports queue occupancy, oldest pending age and conservative admission headroom;
see [audit-outbox.md](audit-outbox.md). The separate bounded local-denial outbox
is still required. Deploying the receiver or calling
provisioning alone does not cause forwarding without the configured publisher.

### Remaining integration contract

Read pending events only from the verified, committed source store. Publish in
stream order with bounded batches, concurrency, deadlines and retry backoff.
Replicated publishing must use a current majority-confirmed leader. Keep a
separate durable local-denial outbox for events produced without a majority;
unauthenticated floods need bounded aggregation rather than one disk row per
packet. Record the crash-loss bound for any aggregation before durable flush.

Pin receiver identity and database continuity deliberately. Verify each receipt
against the exact outstanding request before advancing a signed source delivery
cursor. Cursor updates must use normal replicated transactions; losing a cursor
commit can cause redelivery but cannot justify skipping an event. Maintain a
contiguous acknowledged watermark and never advance over gaps. Prune only
acknowledged records in the same verified transaction as retention state, retaining
the event-sequence allocator. Enqueue, attempted delivery and acknowledged
delivery must remain different states in APIs, logs and metrics.

Keep customer mutation/completion audit atomicity. Outbox exhaustion must prevent
an operation whose durable audit requirement cannot be met. Emergency sealing
must still clear private keys and produce the documented redacted fallback when
durable auditing is unavailable. Expose backlog, oldest pending age, retry/failure
counts and last durable acknowledgement. A timeout must not count as delivery.

## Required transport and acceptance

Use established TLS implementations with explicit receiver name, CA and pinned
peer policy; no plaintext TCP fallback or disabled certificate validation.
Authenticate fresh producer authority inside the application message as well.
Bound frames, connection counts, handshake/read/write deadlines and response
sizes. Do not log credentials, encrypted-event plaintext, private keys or raw
error bodies. TLS and application-key rollover need explicit operator procedures.

Acceptance must cover receiver outage, queue full, restart before/after commit,
lost replies, duplicate delivery, conflicting event identity, changed or stale
acknowledgements, receiver reset, retired sender/receiver keys, malformed frames,
TLS identity failures, source leader handover and minority behavior, local denial
floods, pruning/allocator continuity and mutation/audit atomicity. Both storage
ciphers and the live SDK matrix remain gates. Passing the implemented message
tests alone does not satisfy these runtime and durability requirements.
