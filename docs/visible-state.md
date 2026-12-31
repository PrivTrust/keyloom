# Persistent visibility and remaining confidentiality work

This is the current storage inventory and the confidentiality acceptance plan.
It is not approval to leave every visible field unchanged. Machine signatures
and keyed inventories detect unauthorized changes; they do not make a value
confidential. Customer sealing removes resident storage keys, not the separate
machine-signing and peer-TLS credentials needed for sealed admission and audits.

## Application database

The authoritative definitions are `src/schema.rs`. The exact logical inventory
in `src/state.rs` covers every application table below, audit sequence allocation
and schema definitions. The logical head authenticates its own contents; the
cluster applied index has the separate consensus treatment described below.

| Table or artifact | Currently visible without customer storage keys | Protected contents and integrity | Required disposition |
| --- | --- | --- | --- |
| `storage_policy` | Format/cipher, database ID, active storage version, generation, usage counts, nonces, full-keyring commitment, public maintenance receipt | Root and storage keyring are separately wrapped; key-check ciphertext is authenticated. The complete row is in the signed inventory. | Retain minimal bootstrap/version/accounting fields needed for unseal and recovery; document their correlation leakage. Never persist unseal/root/plain storage keys. |
| `record_inventory` | Active key version and 48-byte tag | Keyed full-record inventory plus machine-signed logical state | Retain as integrity/bootstrap metadata; it is not an external monotonic checkpoint. |
| `keys` | 48-byte keyed tenant/key locators, record-format marker, storage version, nonce, keyed public-key index, ciphertext sizes and row count | Metadata/private material are encrypted together; record context authenticates row identity/state; record inventory detects omission and index changes; logical state authenticates the rows. | Implemented and engineering-qualified: opaque keyed routing and encrypted fixed-width lifecycle state. Equality, counts, sizes and update patterns remain visible. See [record routing](record-routing.md). |
| `profiles` | Identifier, revision and versioned definition fingerprint | Machine-signed inventory and immutable-revision checks against trusted configuration; full definitions stay in configuration and encrypted key metadata | Implemented and engineering-qualified: [profile fingerprints](profile-persistence.md). Keep historical definitions in trusted configuration. A digest is correlatable, not encryption. |
| `identity_denials` | Denial kind, hashed issuer/subject or credential identifier, expiration and count | Signed inventory; sealed admission verifies the state before using it | Required sealed-admission index candidate. Keep raw JWTs, issuer/subject strings and human-readable identity descriptions out of this table. Hashes and expirations still permit correlation and guesses. |
| `unseal_key_usage` | Unseal-key fingerprint, encryption count and retired status | Signed inventory and authenticated hierarchy accounting | Required usage/retirement index candidate. It must survive failed ceremonies and cannot be reset by a normal rekey or restore. |
| `authorization_recovery_receipts` | Session identifier, intent/policy digests, hierarchy generation, completion time and retained row order | Signed inventory, including row order; completion and authorization-policy state commit together | Public recovery-receipt candidate needed to reconcile an uncertain recovery while sealed. Do not add credentials, raw approvals or private verification material. |
| `audit_policy` | Recipient fingerprint, envelope version and cipher | Signed inventory and explicit provisioning | Retain minimal recipient/routing policy. The recipient private key is external. |
| `audit` | Sequence and envelope header: scope/node/stream, event ID/time, recipient/cipher, encapsulation, nonce, salt, signature and ciphertext length | Event payload encrypted to the audit recipient, machine-signed envelope, signed inventory and monotonic retained allocator | Retain bounded delivery/deduplication headers; do not move actor, tenant, request or document data into those headers. |
| `audit_delivery_cursor` | Source/receiver identity and trust fingerprints, receiver database, queue limits, acknowledged/pruned sequences, receiver counter and signed acknowledgement | Signed inventory; exact request-bound receiver acknowledgement; fixed reserved serialized footprint | Required sealed-publisher checkpoint candidate. No document or credential payload belongs here. |
| `sqlite_sequence` | Audit allocation counter | Signed inventory | Required to prevent sequence reuse after pruning. Deleting retained rows must not reset it. |
| `cluster_state` | Application version, applied index and identity-policy digest | Version and policy digest are in the logical inventory. Applied index is consensus bookkeeping, checked against durable commit and snapshot position. | Retain minimal consensus/CAS/policy fields. Do not treat application authorization state as an unsigned bookkeeping exception. |
| `logical_state` | Format, scope/database identity, sequence, current/previous digests and machine proof | Purpose-bound machine signature and pinned scope/schema | Required integrity head. Replaying a complete previously valid installation remains outside this guarantee without an independent checkpoint. |
| SQLite schema, indexes, page/journal metadata | Table/index definitions, routing/index structures, sizes and operation patterns | Exact known-schema validation; application values also have the protections above | No triggers, views, temporary tables or discovered schema may become trusted input. Encryption claims must account for journals and old pages, not just current query results. |

## Consensus, local audit and receiver files

Raft `entries.data` and cached snapshot payloads are **signed capsules, not
encrypted containers**. The capsule authenticates its payload, scope, purpose,
owner and position. SQL statements and snapshots therefore inherit the visible
application fields above. Audit payloads and private-key records remain encrypted
inside those artifacts, but a capsule signature does not hide routing identifiers
or other visible application metadata. In persisted storage, full profile JSON
is now confined to trusted configuration and encrypted key records. `meta` additionally holds node/manifest identity, hard state
and snapshot bookkeeping. All new confidentiality changes must prevent sensitive
markers from entering expanded SQL, log entries, snapshot staging or journals.

The node-local audit file intentionally exposes fixed category counts, collection
windows, node/trust/recipient identifiers, queue occupancy and receipt/cursor
metadata. Frozen records and exact lifecycle records are encrypted to the external
audit recipient. Peer inputs never become arbitrary labels. See
[automatic observations](automatic-observations.md) and
[local audit](local-denial-audit.md). Collector memory before a durable flush is
not protected evidence.

The external receiver archive holds encrypted event envelopes, source stream
identifiers, lifetime allocation/retention floors, pruning summaries, counters
and receiver proofs. It does not hold the recipient decryption key. Retention
is an operational deletion policy, not a claim of secure erasure from every old
page, disk copy or backup. See [receiver retention](audit-receiver-retention.md).

## Lifecycle authorization artifacts

Capture/preparation, quiescence/retirement, configuration authorization, readiness,
activation authorization, local handoff proposals and local completion proofs are signed metadata artifacts,
not encrypted containers. They expose declared component identities, filesystem
paths/device/inode/owner bindings, public trust and recipient identifiers, public
policy/configuration references, hashes, timing, topology and signatures. Complete
authority chains can repeat earlier metadata. Their integrity does not hide this
operational information or prevent correlation.

Keep these artifacts in operator-owned private directories and distribute them
only to authorized custodians. New authority files are mode 0600; sealing customer
storage does not encrypt them. Never add customer shares, plaintext unseal/root/
storage keys, private signing/TLS key bytes, raw bearer tokens or document payloads
to their records or diagnostic outputs. A local delivery candidate signature is
an authorization proposal, not proof of local completion or startup permission.
A signed completion attests the historical local transition; detached verification
does not establish present custody, current admission or running-process health.
See [activation authorization](successor-activation.md). Their confidentiality and
retention remain part of the explicit metadata-disposition review; they are not
formal zero-knowledge proofs.

## Provisioned files and process memory

Deployment configuration, public verification keys, machine trust, peer pins
and profile/identity definitions are separate trusted inputs with protected
ownership and permissions. Machine-signing and peer-TLS private credentials
are protected files and remain usable while customer storage is sealed. Customer
manual sealing is not a mechanism for encrypting those provisioned files. The
external audit-recipient private file must never be mounted into the service.

Ephemeral peer-audit KEM secrets and derived keys have connection-scoped,
zeroizing buffers. Resident storage keys have the hierarchy/lifecycle lifetime.
Operator ceremony inputs retain their own scoped lifetime; a resident-key
clearing event does not claim all credentials in memory have disappeared.
Filesystem/host compromise, privileged memory inspection, hardware isolation and
complete-installation rollback require their separately stated trust boundaries.

## Next confidentiality acceptance gates

1. Profile fingerprint persistence is implemented and qualified, including
   same-revision substitution rejection and historical configuration checks. See
   [profile persistence](profile-persistence.md).
2. Keyed tenant/key routing and encrypted lifecycle metadata are implemented and
   engineering-qualified. Preserve binding of rows to
   database, storage version and record identity without requiring plaintext IDs
   during a rotation scan. Recompute indexes and inventory in the same transaction
   that publishes new storage keys; do not expose retired index material.
3. Preserve sealed denial/retirement enforcement and public receipt reconciliation.
   Exception candidates above need a documented purpose; this inventory does not
   turn unrelated fields into exceptions automatically.
4. Exercise both ciphers, tenant/database swaps, disabled-state tampering, omitted
   rows, failed commits, rekey/rotation, restarts and all six SDKs. Scan database,
   journal, replicated SQL/log and snapshot artifacts for sensitive markers.
5. Keep machine trust rollover as a separate required workflow. Historical key
   bounds alone do not make editing the pinned trust file a supported rollover.


## Maintenance intent visibility

Hierarchy version 7 stores a version-2 maintenance receipt in `storage_policy`.
It retains the full public intent: operation and manual-only distribution mode,
database identity, cipher, current/proposed hierarchy and storage-key versions,
complete-keyring commitments, machine authority digest, fixed member IDs,
initiating node/leader term, cluster manifest, approval-policy digest and expiry.
These fields are authenticated by signed logical state but are not encrypted
under the customer storage key. They reveal topology, configuration correlation
and maintenance history. They contain no shares, unseal/root/storage keys,
credentials, customer private material or document data. Completion audit content
is encrypted separately and retains the matching digest plus scalar completion
metadata. This explicit visibility remains part of milestone 1's confidentiality
review; it is not a database-wide confidentiality or zero-knowledge claim.
