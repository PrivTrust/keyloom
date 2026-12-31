# Audit envelopes and recipient custody

Runtime audit events are encrypted before SQLite statements and replicated
proposals are prepared. The signed database policy pins the recipient fingerprint,
envelope version and storage cipher. Recipient provisioning and authenticated
offline decryption are available. Explicitly configured automatic delivery and
durable receipt checkpoints are available; see [publisher setup](audit-publisher.md).
Bounded source queue admission and acknowledged-prefix retention are available;
see [source queue limits](audit-outbox.md). [Receiver retention](audit-receiver-retention.md) and separately provisioned
[local denial outboxes](local-denial-audit.md) are available. Explicit seal and
shutdown fallback evidence is described in [lifecycle auditing](lifecycle-audit.md);
automatic key clearing and peer observations passed separate
[engineering qualification](automatic-observations.md).
An event committed locally or by a majority is not evidence of collector delivery.

This is a breaking development schema/configuration change. Start with fresh
development state and voting directories; no plaintext audit conversion is
performed. Existing snapshots and schemas are not silently adopted.

## Separate credentials

An audit recipient owns an ML-KEM-1024 decryption key outside the service. The
service-side envelope builder needs only its public key and the independently
provisioned ML-DSA-87 machine signing identity. Customer unseal shares and storage
keys are not used for audit encryption. The builder can therefore encrypt while
customer keys are sealed. Customer-key sealing does not remove the separately
provisioned machine signing credential or public audit recipient.

The recipient private key does not grant machine signing authority, and a machine
signing key does not decrypt audit contents. Protect recipient decryption custody
separately from service deployment and custodian shares. Compromise of a retained
recipient private key exposes records encrypted to it. Recipient rotation and
decryption-key history custody are not a completed operator workflow yet.
Archive row retention has its separate implemented
[operator procedure](audit-receiver-retention.md).

## Provision a recipient

On the recipient's protected machine, run:

```sh
pqc-control generate-audit-recipient /secure/audit-recipient
```

The command creates a new mode-0700 directory containing
`audit-recipient-private.json` and `audit-recipient-public.json`, both mode 0600.
It refuses existing output and prints only a public fingerprint and path metadata.
Keep the private file outside the service. Copy only the public descriptor into
the service's protected configuration directory, then set the required
`integrity.audit_recipient_file` to its absolute path. This field is required in
both development and production. Never mount the generated recipient directory
wholesale into the service.

All voters must use the same public recipient. Its fingerprint also enters the
cluster configuration manifest. `storage_cipher` selects the audit AEAD as well
as the customer-storage AEAD: ChaCha20-Poly1305 by default, AES-256-GCM only when
explicitly configured. Startup rejects a recipient or cipher that differs from
the signed policy, including an initialized audit policy before customer-key
initialization. Do not edit policy rows, delete voting state, or reset the
allocator to bypass this check. Recipient rotation remains future operator work.

The development initializer writes only the public descriptor under
`local/integrity`, which the example service mounts. It puts the recipient private
file separately under `local/audit-reader`; never add that directory to a service
mount. Production recipients must be provisioned independently.

Key-document loaders require absolute paths, bounded regular files and protected
permissions. Final symlinks are rejected. Private files must not permit group or
world access; public descriptors must not permit group or world writes. Public
key fingerprints, canonical encodings and private/public keypair correspondence
are validated. Development-only memory-protection bypass follows the existing
operator CLI flag; it is not a production deployment recommendation.

## Verify and decrypt an envelope file

Use the source deployment's independently pinned public machine-verification
configuration, the recipient private file, an envelope and a new output path:

```sh
pqc-control audit-decrypt /approved/machine-verification.json /secure/audit-recipient/audit-recipient-private.json /inbox/event-envelope.json /approved/event.json
```

This consumes stored `audit.event` envelope JSON copied through an approved
offline inspection workflow, or envelope files produced by the library. A service
export endpoint and collector integration remain pending. The command authenticates the bounded envelope's
origin before loading recipient private material, decrypts only for the matching
recipient and creates a new mode-0600 output. Existing output is never overwritten.
Plaintext is not printed. No source machine signing private key or customer
unseal material is needed. The decrypted file contains operational identities and
metadata and belongs under the audit reader's access/retention policy.

## Version-1 boundary

The application envelope uses established ML-KEM-1024, HKDF-SHA-384 and either
ChaCha20-Poly1305 or AES-256-GCM. Each event gets a fresh encapsulated shared
secret, salt, derived 256-bit key, event identifier and random 96-bit AEAD nonce.
Authenticated context binds format, externally configured scope, producer node,
stream, sequence, recipient, event ID, timestamp, cipher, encapsulation and salt.
A purpose-separated ML-DSA-87 machine proof authenticates the complete envelope.
Local-stream proofs use a separate purpose from replicated/standalone events so
historical verification bounds do not conflate independent sequence spaces.

This is a versioned application format, not JWT, JWS, JWE or a claim of HPKE wire
interoperability. Public-only origin verification accepts only the configured
scope and trusted keys, including explicitly bounded historical keys. Public-key
encryption alone is insufficient evidence of event origin. Current-sender transport admission and durable receiver acknowledgements are
implemented separately; see [delivery integration](#delivery-integration-status).

Producer metadata is allowlisted and typed. Unknown fields, credentials, shares,
private keys, raw bodies and customer plaintext are not accepted as payload
fields. Known public maintenance/recovery receipts are parsed and reserialized;
malformed or extra nested fields fail validation. Producers remain responsible
for assigning only the intended metadata to allowed fields: encryption and field
names cannot detect a secret deliberately placed in an identity string.

Actors and detailed operational metadata are encrypted. Routing metadata remains
visible: source scope/node, stream, sequence, recipient fingerprint, event ID,
timestamp, cipher, sizes, encapsulation and signature. This is not a formal
zero-knowledge capability. A standalone envelope does not prove completeness,
ordering, delivery, acknowledgement, retention or protection against replay of an
entire previously valid installation; the outbox/inventory integration must
establish its stated guarantees separately.

## Engineering checks

The runtime transaction writer encrypts an event before preparing its SQLite
statement or capturing a replicated proposal. It uses the transaction's
machine identity and stream, retains the audit sequence allocator through
pruning, and prevents commit after any audit append failure. Tests exercise
paired mutation rollback, sequence exhaustion, and identical encrypted delivery
to three replicas without the test plaintext appearing in state or log files.
Runtime audit callers now use this writer. The general mutation API rejects
explicit raw audit-table statements, preventing accidental plaintext insertion.
Missing optional metadata, including null key identifiers before key selection,
is omitted; populated values remain type checked. Producer redaction and
configuration/policy checks fail closed. Emergency sealing still clears customer
keys when auditing is unavailable, with the documented redacted process fallback.

Identity changes, authorization recovery and key-maintenance completion events
remain in their existing mutation transactions. Customer key creation, rotation,
public-key registration, disable and deletion now append their successful
completion in the same transaction as the key record and inventory change.
Successful API requests do not append a second completion afterward. Direct
Store mutation calls also produce a service completion, so bypassing HTTP does
not bypass the audit requirement. A failed completion append rolls the key change
back. Encryption-use reservations deliberately remain consumed across failures;
this accounting is a separate prior transaction, not a successful key mutation.

API completions bind the authenticated tenant, caller, operation and request ID.
Creation, rotation and replacement registration identify the newly stored key;
`replaces` identifies its predecessor when present. Disable and delete identify
the affected key. A context cannot be reused for another successful mutation or
a different tenant/operation. Optional absent metadata is omitted.

A failed mutation request uses `state: request_failed`, distinct from the
transactional `completed` event with status 200. A consensus timeout can leave
commit outcome uncertain, so `request_failed` is not proof of rollback. Retain
`x-request-id` when a response is received and reconcile against the verified
current store and its completion event before retrying creation or rotation.
A standalone signed envelope proves origin, not consensus commitment or current
inventory membership. There is no client-supplied idempotency key or request-
receipt lookup endpoint yet; loss of the response can require operator-assisted
reconciliation. External acknowledgements remain a separate requirement.

```sh
cargo test --locked --lib audit::tests
cargo test --locked --features operator-cli --test audit_cli
cargo test --locked --test audit_runtime
```

Checks cover both ciphers, producer redaction, altered headers/ciphertext/context,
wrong recipient, unknown machine keys/scopes/purposes, keypair mismatch, file
custody, no secret/plaintext stdout, public-only origin verification and output
overwrite refusal. Follow `validation.md` for completed platform runs. These
functional checks do not replace independent protocol/security review or the
broader failure, capacity and operational qualification described in the
[capability roadmap](capability-roadmap.md).

## Delivery integration status

The fresh-sender request and exact nonce-bound acknowledgement types now have
focused functional checks, including retired-key rejection and historical-event
forwarding by an active node. Their messages bind the exact event and request,
receiver identity/database and counter floor. The durable archive library is now implemented separately; see
[audit-receiver.md](audit-receiver.md). The TLS receiver, one-attempt client and
configured sequential source publisher are available, with durable cursor commits
and bounded retry scheduling. Source acknowledgements atomically prune the older
acknowledged prefix according to pinned count/byte limits. Pending limits and
private shared-queue metrics are available. Separately provisioned
[local HTTP denial aggregates](local-denial-audit.md) persist and deliver without
customer keys or consensus; unconfigured nodes retain memory-only counters.
Starting the receiver alone does not enable forwarding by the source; configure
it using [audit-publisher.md](audit-publisher.md). The full implementation and
acceptance contract is in [audit-delivery-design.md](audit-delivery-design.md).


## Standby-generated audit metadata

Standby events use the [peer audit protocol](peer-audit.md). The source signs and
encrypts a transient intent to the leader's authenticated ephemeral ML-KEM key.
The leader serializes planning with its own database operations, encrypts the
persistent event to the external audit recipient and confirms the committed
reference. The persistent envelope's producer node and signature identify that
leader; the encrypted `origin_node` identifies the source as attested by the
leader. The source's transient signature is not retained for independent offline
verification. This path handles audit metadata only and does not forward
customer requests or grant operator privileges. An unknown confirmation must
not be interpreted as a failed commit or automatically resent.
