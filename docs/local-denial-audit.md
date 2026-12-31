# Node-local security audit

## Purpose and scope

Each service process counts unsuccessful customer/operator HTTP responses,
automatic key-clearing incidents and peer observations in fixed categories. These counters do not need customer storage keys, an unsealed
service, a leader, or a majority. They contain no token, subject, request path,
request body, document, key ID, or caller-supplied label. Private liveness and
readiness probes are excluded. This is aggregate operational evidence, not an
individual-request audit trail or proof of independent human approvals.

Explicit seal/shutdown audit-failure counters and encrypted local records are
also supported; see [lifecycle evidence](lifecycle-audit.md). New automatic
fault/cancellation and peer categories passed native/Linux and hardened matrix
qualification; see
[automatic observations](automatic-observations.md) for classification and limits. Shared committed mutation audit remains a
separate stream; see [audit-outbox.md](audit-outbox.md).

## Provisioning

1. Provision the service machine identity and audit recipient. If external
   delivery is required, first configure `audit_delivery_file` using
   [audit-publisher.md](audit-publisher.md). Receiver keys are verification keys;
   the service does not need the audit decryption private key.
2. Stop the node. Run `pqc-control initialize-local-audit SERVER_CONFIG
   NEW_DIRECTORY`, using an absolute directory that does not yet exist. Use
   `--insecure-development` only in a development environment that requires it.
3. Set `local_audit_file` in the server configuration to the returned
   `config_file`. Protect that descriptor with the node configuration; its
   database ID is an external binding. The generated descriptor pins limits.
4. Start the node. Repeat independently for every node, including standbys.
   Do not copy one node's state directory or descriptor to another node.

Provisioning is explicit and refuses existing directories. Normal startup never
initializes missing or invalid state. Scope, node, trust set, recipient, storage
cipher, limits, and receiver policy must match the provisioned state. These
settings are not an online rollover interface. Cluster members must agree on
whether the feature/delivery is configured and on its shared limits; paths and
node database IDs remain independent.

`local_audit_file: null` is supported for development and existing configurations.
In this mode counters exist only in memory, and periodic diagnostic summaries
explicitly report `audit_durable: false`. Configuring the shared publisher alone
does not make local denial counts durable.

## Persistence and delivery

The periodic flush worker snapshots counters approximately once per second.
Explicit lifecycle failures also request a synchronous counter flush and attempt
a reserved encrypted operation record after keys are cleared.
The periodic worker commits counters to a signed atomic file using the node's separate machine identity. A
separate worker encrypts a frozen aggregate with the configured audit recipient
and delivers it over the receiver's authenticated transport. No consensus write
or customer key is involved. Receiver receipts and removal of the acknowledged
local event commit together. Retries retain the original frozen event; uncertain
batch persistence retries retain the original batch ID and content.

The signed file contains **plaintext coarse counts and time windows** while they
are buffered, plus encrypted frozen events and authenticated cursor/policy state.
The counts are an explicit operational-metadata confidentiality exception. The
directory is mode 0700 and files are mode 0600; protect the volume and its
snapshots accordingly. Envelope encryption does not hide the buffered counts.

Defaults allow 128 frozen events and 2 MiB of envelope bytes, with no retained
acknowledged tail. Provisioned maxima are 256 events and 4 MiB. Both limits
apply. An additional 128 KiB bounds signed policy, cursor, and fixed-cardinality
pending-summary metadata. During atomic replacement, the current file and one
bounded temporary file can coexist; these are logical file limits, not a claim
about filesystem allocation or snapshot size.

Ordinary freezing preserves the policy's emergency event/byte reserve. When its
frozen capacity is exhausted, subsequent denials coalesce into one bounded
summary instead of creating new event rows. Delivery resumes freezing once space
returns. Counters saturate and mark the aggregate as a lower bound. Windows can
overlap because counter slots are drained independently; do not infer exact
per-request ordering from timestamps.

## Monitoring and failure behavior

Every 30 seconds and at graceful shutdown, the local worker emits a fixed-schema
diagnostic summary: persisted queue statistics when readable, memory-only
counts, unresolved batch, persistence failure count, and application randomness
acquisition counters. It emits no per-denial log line. These diagnostics are not
an external delivery receipt. `pqc-control audit-status` currently describes the
shared outbox, not this local queue.

An abrupt process loss can lose counts since the last successful flush. On an
I/O failure the worker retains an unresolved batch and new counters in bounded
memory and retries; the possible loss window lasts until persistence recovers.
An unreachable receiver does not block counter collection or persistence. Local
persistence failure currently does not change the shared-outbox readiness check.
Monitor worker failure counters and missing durable statistics explicitly.
Graceful shutdown drains HTTP handlers before the final local flush; it does not
promise that all local events have reached the receiver before exit.

## Interrupted writes and recovery

Only one temporary filename, `denials.pending`, is used. An interrupted write may
leave that file behind. Startup refuses it and writes never overwrite or adopt
it. There is no automatic state reset, sequence reset, or adoption of temporary
content.

Keep the node stopped, preserve the complete directory and descriptor for
investigation, and determine whether `denials.json` is still the intended
committed state. If an authorized operator chooses to resume from that committed
state, move the orphan temporary file outside the active directory for evidence
retention, then restart with the unchanged descriptor. Counts present only in the
orphan or process memory may be lost; record that evidence gap. Do not delete the
anchor, regenerate the descriptor, or replace signed state to bypass a validation
failure. Missing/corrupted committed state requires a separately designed recovery
procedure; this feature does not provide automatic repair.

Signatures and custody checks detect altered or missing state, but cannot detect
rollback of an entire previously valid state plus its matching external policy.
Protect descriptors, backups, machine identities, and receiver continuity outside
the process. Receiver retention and trust rollover are separate work.

## Validation boundary

Focused tests cover concurrent collection, drain conservation, saturation,
invalid batch rejection, both storage ciphers, restart, unchanged retries,
identity/database binding, tampering and deletion, interrupted-write refusal,
full-queue coalescing, immutable frozen events, receiver acceptance and receipt
pruning. Full runtime, hardened-container, Linux, and SDK regression results must
be recorded separately for this change; earlier shared-outbox runs do not qualify
this local feature.

The reproducible standalone smoke is `sdk/tests/run_local_audit_smoke.py`. Run it
with the same test image and hardened container flags described in
[QA handoff](qa-handoff.md), set `KEYLOOM_SERVICE` and `KEYLOOM_CONTROL` to the
built binaries, and use `KEYLOOM_REQUIRE_HARDENING=1`,
`KEYLOOM_JWT_ALGORITHM=ML-DSA-87`, and `PYTHONPATH=/work/sdk/python` inside the
container. Execute with `/venv/bin/python` for each `KEYLOOM_STORAGE_CIPHER`
value (`chacha20-poly1305` and `aes-256-gcm`). It provisions disposable identities,
receiver and local state, exercises unauthenticated requests while sealed,
observes both queues drain, checks the request marker is absent from selected
files, and verifies graceful shutdown. It deletes its disposable directories.
