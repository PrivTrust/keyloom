# Automatic key clearing and peer observations

Status: implemented and engineering-qualified by fresh native/Linux full suites,
strict lint on both platforms, both hardened six-SDK matrices and both forced
lifecycle-fallback smokes. This extends the previously
validated [explicit seal/shutdown fallback](lifecycle-audit.md); it does not
change customer or operator HTTP contracts.

## Automatic resident-key clearing

The following transitions create local evidence without attempting a shared
consensus audit write:

| Operation | Trigger | Result |
| --- | --- | --- |
| `fault_seal` | A private-worker panic or a terminal consensus-worker stop | Admissions close, active work drains where the operation gate applies, resident keys are removed, and restart is required. |
| `uncertain_commit_seal` | The final hierarchy transaction fails to confirm its commit | Resident and prepared replacement storage keys are removed. Verify the durable receipt after restart; the event does not prove commit or rollback. |
| `stale_keyring_seal` | Reconciliation finds the resident storage keyring incompatible with the committed hierarchy | The old resident keyring is removed. A separately authorized manual unseal is required. |
| `unseal_cancel` | An unseal prepared storage keys but could not complete its activation checks or confirmed audit | Prepared resident keys are removed. Cancelling again without prepared keys creates no duplicate clearing incident. |

Records describe **resident** key clearing. Quorum ceremony inputs owned by a
caller retain their normal scoped zeroization lifetime; the automatic record is
not a claim that every temporary value in the process has already disappeared.
Normal process destruction, an abrupt kill, power loss and failure before a
clearing observation can be recorded cannot guarantee a final durable event.

The first terminal fault owns one incident, including when concurrent workers
panic. Keys are removed before local persistence is attempted. Recording runs
after releasing resident/database locks, so it cannot recursively acquire those
locks. Stale-keyring observations also survive early error returns after clearing.
Reconciliation preserves faulted, shutdown and still-sealing admission states;
clearing a stale keyring cannot convert them to an ordinary sealed state that
permits unsealing. Their timestamp describes the actual earlier observation, even if a later,
separately authorized unseal happens before persistence completes.

The consensus monitor checks terminal status at a 250 ms polling interval when
scheduled, closes admissions before waiting for its clearing worker, and drains
the operation gate before removal. Worker admission and in-flight draining add
latency; this is not a 250 ms clearing SLA. Full database/identity reconciliation
still follows applied-index notifications, rather than rescanning the inventory
on every status poll. A stopped worker is detected even when no further applied
index is published.

The local writer first preserves a fixed-category aggregate, then attempts an
exact encrypted event using the existing emergency reserve. Exact events have
`kind: automatic_key_clear`, `state: key_cleared`, a fixed operation and the
observation timestamp. They never contain panic payloads, key material or raw
requests. Exact/aggregate evidence is durable only after its signed local state
has been verified and synced. Full exact capacity degrades to aggregate;
unavailable or corrupted state reports buffered evidence. An unconfigured writer
reports memory-only evidence. Neither means external delivery succeeded.

## Peer connection and request observations

Each peer listener shares the exact collector used by its Store, supplied before
network startup. Attachment rejects a different collector. This avoids losing
early connection failures in a separate, unpublished counter set.

The peer plane has six fixed categories:

- `peer-tls`: inbound TLS handshake rejection, or outbound audit TLS failure.
- `peer-identity`: certificate pins, claimed member/manifest, signed audit
  context/response or replicated-proposal admission rejected.
- `peer-protocol`: malformed frames, rejected audit ciphertext/metadata or
  invalid consensus message processing.
- `peer-overload`: connection, frame-memory, event-queue or send admission bound.
- `peer-timeout`: an explicitly observed handshake/read/audit-worker timeout.
- `peer-transport`: connection/write failures and other transport setup failure.

Outbound Raft setup failures are deliberately grouped under transport because
that setup combines connection, TLS and hello steps. Repeated outbound Raft
failures coalesce to one observation per configured peer outage, resetting after
a successful frame write; consensus still receives every delivery failure. An
inbound disconnect can produce a separate observation. Transport observations can
include ordinary disconnects and outages. Counts are not proof of an attack,
unique network attempts, distinct identities or malicious intent.

No remote address, claimed name, certificate content, request text or error
string becomes a counter label. Network workers perform only nonblocking atomic
increments; they never wait for audit file I/O or shared consensus. The combined
collector has 88 allocated atomic slots and 32 valid plane/category pairs. Peer
traffic can occupy at most six categories. Counts saturate explicitly. The
existing periodic local writer persists and coalesces these observations, with
the same bounded queue, reserve, retry ownership and retention rules as HTTP
denials. A crash before a flush can lose in-memory increments.

Batch format 1 and local file policy format 2 retain existing category names and
encodings; new readers recognize the additional fixed categories. Older readers
may reject unfamiliar categories and must not be used to silently reinterpret
these events. The current peer manifest is version 24 and pins
`keyloom:local-observations:v2` alongside `keyloom:peer-audit:v2`. Mixed peer
versions are unsupported; provision fresh disposable development cluster state.

## Reproducible checks

Focused service tests cover both storage ciphers, parallel panic drain with one
incident, cancellation followed by another valid unseal, a real SQLite COMMIT
rejection during storage rotation, and key removal despite corrupted local audit
state. Additional tests cover actual pinned mTLS with wrong membership, malformed
frames and unsigned proposals, raw invalid TLS, handshake admission exhaustion,
idle timeout, continued majority progress, stale-keyring clearing and terminal
worker detection without a new applied notification. Every new category is
verified through encrypted aggregation and restart using a separate recipient.

Repeat the full native/Linux suites and both hardened six-SDK matrices after
relevant code changes. Use [validation evidence](validation.md) for
actual results and [QA handoff](qa-handoff.md) for setup. Broader confidential
logical state, machine trust rollover, online membership and authorized standby
key distribution remain separate roadmap requirements.
