# Source audit queue and retention

The source keeps encrypted audit envelopes in its signed committed database.
Limits apply to the source stream across all tenants, not independently to each
customer or voter. Replicated sources share one committed stream and checkpoint.
The default bounds also apply when automatic publishing is disabled.

## Configure limits

The optional publisher configuration has an `outbox` object. See
[the example](../config/audit-publisher.example.json) and
[publisher setup](audit-publisher.md). Omitting the object uses these defaults:

| Setting | Default | Accepted range |
|---|---:|---:|
| `max_pending_events` | 4096 | 1–100000 |
| `max_pending_bytes` | 8388608 | 1–8388608 |
| `retain_acknowledged_events` | 64 | 0–10000 |
| `retain_acknowledged_bytes` | 524288 | 0–4194304 |

Byte counts cover serialized encrypted envelope JSON, including the event proof.
They do not include SQLite pages, indexes, journals, Raft files, receiver storage
or the separately reserved source checkpoint/receipt. These limits are not disk
quotas or a capacity qualification. Count and byte limits both apply. A pending
event has not been included in a durably committed source acknowledgement; a
retained event has been acknowledged and kept as part of the configured tail.

Limits participate in cluster configuration and are pinned in the signed source
checkpoint. Restart rejects changes after provisioning. There is no HTTP or CLI
operation to relax limits, alter the prune watermark or delete queued events.
Controlled policy changes remain future work. Do not edit signed rows, reset the
allocator or delete databases to bypass a full queue or policy mismatch.

Without delivery, events remain pending and cannot be pruned under this policy.
An installation running indefinitely must provision delivery and sufficient
receiver capacity; otherwise its default bounded queue will eventually fill.
This is a development format with no migration from earlier checkpoints.

## Admission and acknowledgement

Before preparing an audit insertion, the source checks the committed/staged
pending count and serialized byte budget. Multiple appends in one transaction
consume the same budget. Exceeding either limit poisons that transaction; it
cannot commit other changes after its required audit failed. Customer key
mutations and their completion audits remain atomic. Encryption usage reserved
before a failed operation remains consumed, as described in the key lifecycle
documentation. Failed appends do not allocate event sequence numbers.

After verifying an exact trusted receiver receipt, the source advances only the
next contiguous sequence. In that same signed transaction it keeps the newest
acknowledged suffix that fits **both** retention bounds and removes the older
prefix. Setting either retention bound to zero retains no acknowledged events.
Unacknowledged events are never included in the deletion. The cursor records
`pruned_through`, while SQLite's event allocator is retained unchanged. The next
append uses a new sequence even when every source audit row has been pruned.

If receipt/cursor commit fails, deletion and watermark advancement roll back
together. A lost reply or uncertain commit requires reloading committed state;
it does not authorize skipping events. Receiver deduplication supports retries.
The receiver archive retains its original event independently of source pruning.

These are logical row deletions. They do not promise physical erasure, shrinking
database files, immediate Raft log/snapshot removal, or removal from older copies
and backups. Receiver retention, encrypted backup tooling and coordinated trust
rollover are not implemented by this feature. Complete rollback of all previously
valid source and receiver copies remains a documented limitation.

## Inspect the queue

On the separate private operator socket, a human operator with the `status` role
can call `GET /v1/system/audit`, including while customer keys are sealed or a
cluster lacks a majority. The response labels its snapshot `local_committed`:
it is verified locally and may lag other voters. It contains no audit payload,
caller identity, token, share or customer document. It does not append an event.

Using the configured operator client:

```sh
pqc-control audit-status /approved/operator.json
```

Use the host-side operator client configuration from [identity.md](identity.md)
and [sealing.md](sealing.md), containing `operator_socket` and an
`operator_token_file` for the current human JWT. Keep it separate from the server
configuration and mounts; production server configuration does not contain that
human token file. Do not put bearer tokens in command-line arguments. Static operator credentials and the development
memory-protection bypass are development-only. General workload tokens do not
grant access to this operator route. Automated collectors can also consume the
publisher's periodic redacted queue statistics and the existing private probes
without keeping a human session active.

| Field | Meaning |
|---|---|
| `limits` | Effective pinned or default limits |
| `delivery_provisioned` | A verified signed delivery checkpoint exists |
| `pending_events`, `pending_bytes` | Unacknowledged backlog |
| `retained_events`, `retained_bytes` | Acknowledged tail still present locally |
| `allocated_sequence` | Retained event allocator; it does not reset after pruning |
| `acknowledged_sequence`, `receiver_counter` | Latest durable source receipt checkpoint |
| `pruned_through` | Largest sequence removed by acknowledged-prefix retention |
| `oldest_pending_timestamp` | Signed header timestamp of the oldest pending event, or null |
| `oldest_pending_age_seconds` | Age at observation, or null; future timestamps clamp to zero |
| `admission_headroom` | Conservative room for one maximum-size envelope, not a reservation |

The private route allows only one active blocking audit read. A timed-out HTTP
request retains that worker's permit until it actually exits. Additional reads
return HTTP 429; other private-plane rate/capacity limits also apply. Query at a
modest interval and keep liveness/readiness monitoring separate.

## Full queue and recovery

When the pending count/bytes cannot admit an event, audited operations fail
closed. Private liveness remains available. Readiness requires conservative room
for one 65536-byte maximum envelope; it can fail before every last byte is used.
A configured byte limit below that size therefore never passes readiness, even
though some smaller events could fit. A ready sample is not a reservation for a
multi-event operation and does not guarantee available filesystem capacity.

Publishing remains independent of customer readiness and key residency. Restore
receiver connectivity/capacity and verify exact receipts continue to commit.
Acknowledgement reduces pending occupancy and pruning bounds the retained tail;
readiness can recover without another human unseal if the service stayed unsealed.
Do not restart or weaken receipt/certificate checks to clear a backlog.

Emergency sealing still clears resident keys even when its completion audit
cannot be admitted. The operator can receive HTTP 503 after key removal; inspect
authenticated status and the documented redacted `audit_durable: false` fallback.
Do not interpret a seal-audit failure as permission to unseal automatically.

Choose warning/critical occupancy and oldest-age thresholds from deployment load
and receiver outage objectives. Compare both byte and event occupancy with their
limits, not just process liveness. Alert when pending occupancy/age rises while
durable receipt progress stops. Alert delivery, receiver retention and workload
capacity qualification remain separate work; this feature supplies observations,
not a monitoring backend.
