# Automatic audit publishing

The source service can forward its committed encrypted audit events to a separately
provisioned receiver. Publishing uses machine credentials and works with customer
keys sealed. No human session, unseal share, customer storage key or recipient
private key is used. The receiver does not decrypt events.

Delivery is asynchronous. A successful customer mutation guarantees its required
local or majority-committed completion audit, not immediate external delivery.
A verified receiver receipt becomes source delivery evidence only after the source
commits that receipt and its contiguous checkpoint. Lost or uncertain replies can
cause redelivery; receiver deduplication preserves one archived event.

## Enable delivery

1. Provision the receiver as described in [audit-receiver.md](audit-receiver.md).
   Give it public source machine trust and exact source TLS client certificate
   pins. Keep source and receiver signing custody independent.
2. From the receiver's authenticated administrative environment, record the
   `database_id` in its `listening` log. That ID is read from verified archive
   state. Obtain the receiver's public signing roster, TLS CA, server name and
   SHA-384 leaf certificate fingerprint through your trusted provisioning process.
   Do not discover trust keys or an archive ID from an unsolicited network reply.
3. Copy [the publisher template](../config/audit-publisher.example.json), replace
   every placeholder, and provision a separate TLS client credential for each
   source node. All paths must be absolute. Private credential files must have
   private ownership/permissions according to [identity.md](identity.md).
4. Add `"audit_delivery_file": "/config/audit-publisher.json"` to the source
   service configuration. Mount the public receiver trust, TLS material and
   publisher file read-only. Restart the service using its normal procedure.
   The option is absent by default; running a receiver alone does not enable it.

In standalone mode, startup explicitly provisions or validates the signed source
checkpoint before serving requests. In a cluster, configure delivery consistently
on every voter before bootstrap: receiver identity/roster, archive ID, endpoint,
server pins, scheduling values and queue/retention limits participate in the
cluster policy; see [audit-outbox.md](audit-outbox.md). Client certificate paths
and private keys are node-local. Only a majority-confirmed
leader provisions or advances the checkpoint; followers wait. An isolated former
leader cannot obtain another pending event through the publishing API. A
leadership change can still leave one prior network attempt in flight, so a
receiver receipt alone never substitutes for a committed source checkpoint.

The first checkpoint requires the complete retained stream from sequence one.
An installation that has already discarded its beginning cannot silently start
at a later event. Once provisioned, removing delivery configuration or changing
receiver scope, roster or archive ID is rejected. Controlled trust/receiver
rollover is not implemented; do not delete signed cursor rows, archives, voting
state or databases to bypass this protection. Test configuration on disposable
development state and retain existing data until an approved recovery procedure
is available.

## Scheduling and shutdown

One worker, one blocking source operation and one TLS request can be outstanding
per process. `batch_size` is 1–64 successful events before a polling pause.
`poll_ms` and `retry_min_ms` are 100–60000 milliseconds; `retry_max_ms` must be
between the minimum and 60000. Failed attempts use exponential backoff capped at
the maximum. Success resets the backoff. Every attempt reloads the next committed
event and makes a fresh signed request. TLS handshake/read/write deadlines are
set by `transport.timeout_ms` (1–60000); there is no plaintext fallback.

Shutdown interrupts polling/backoff waits and drains an in-flight bounded network
attempt and any blocking source work. Disk and consensus work is awaited, rather
than detached on a timer. Shutdown does not promise to deliver the entire backlog
during a receiver outage. Final shutdown audit events can remain queued for the
next start. Source publishing failure never unseals customer keys. A publisher
worker panic or unexpected exit causes the service to shut down and seal rather
than silently continuing with a dead worker.

## Observe and troubleshoot

Redacted process logs include `component: "audit_publisher"` statistics at most
every 30 seconds and at shutdown. Counts are since this worker started:

| Field | Meaning |
|---|---|
| `attempts` | Pending requests submitted to the transport |
| `verified_receipts` | Exact trusted receiver receipts returned by transport |
| `committed_receipts` | Successful source checkpoint commits |
| `failures` | Source-read, transport or checkpoint-commit failures |
| `leadership_waits` | Polls skipped because the node was not an eligible leader |
| `idle_polls` | Verified reads with no next pending event |
| `acknowledged_sequence`, `receiver_counter` | Last observed durable source checkpoint, loaded on worker initialization and updated after commits |

The `outbox` field contains the last observed queue counts, byte occupancy, prune
watermark and oldest-pending age. It can lag the most recent commit or another
voter; use the private [audit-status API](audit-outbox.md) for a fresh verified
local snapshot. Monitor the existing readiness and cluster
signals independently. A running or sealed process is not evidence of receiver
reachability. On delivery failure, check receiver availability/capacity, clock
health, TLS name/CA/pins, active machine rosters and archive ID. Never log token,
share, private-key or decrypted audit contents. Do not relax certificate checks,
revocation or receipt matching to restore availability.

## Current limits

Source acknowledgements now commit bounded tail retention and pruning together
with the receipt/cursor. Configurable pending quotas fail closed, and a private
queue-status API exposes occupancy and oldest pending age; see
[audit-outbox.md](audit-outbox.md). [Local HTTP-denial aggregation](local-denial-audit.md) is implemented, and
[receiver retention](audit-receiver-retention.md) has passed bounded functional checks; see [validation evidence](validation.md).
Broader denial coverage and alert delivery remain unfinished. An extended outage can exhaust
source queue capacity and prevent audited operations. This is not a
capacity-qualified deployment. Checkpoint provisioning reserves fixed cursor and
receipt space so first-receipt insertion or growing counters does not increase
the logical inventory footprint of that row at capacity.

This development schema uses fixed reserved checkpoint/receipt fields and is
incompatible with earlier development databases; use fresh disposable state.
No migration, backup tool or receiver HA is supplied. Complete rollback of all
previously valid source and receiver state is not prevented by these checkpoints.
See [delivery design](audit-delivery-design.md), [validation](validation.md) and
[QA handoff](qa-handoff.md) for the acceptance scope and remaining work.
