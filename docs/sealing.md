# Sealed startup, explicit unseal, and memory cleanup

The production server now **starts sealed on every process start**, including after graceful restart or an abrupt kill. It opens encrypted storage and trusted audit/profile metadata but holds no resident storage keyring. Customer API requests are authenticated and then return `503` with `error: sealed`, before JSON/body extraction. No profile/key/crypto route becomes available until a trusted operator explicitly unseals the service.

Production loads trusted public verification keys and subject policy at startup, so identity can be verified while sealed. Human and workload bearer credentials are supplied per request and are distinct from unseal/root/storage keys.

## Key hierarchy and storage cipher

The hierarchy is **Shamir shares → unseal key → root key → storage keyring →
private-key records**. All keys are independent random 256-bit values, not
keys derived from each other. The unseal key encrypts the root key; the root key
encrypts the keyring. SQLite holds only the encrypted root and keyring, with
nonsecret nonces and a random database identity. Each record identifies its
storage-key version and authenticates that identifier, database identity and
tenant/key routing identity and disabled status. Complete key metadata and private
material and fixed-width lifecycle state are encrypted together in protected
record format 2. Tenant/key routing columns store 48-byte keyed opaque locators,
not the API identifiers. This format has passed engineering checks; see
[record routing](record-routing.md). A keyed public-key
fingerprint preserves duplicate-key detection without storing the public key in
plaintext; it is verified on read and replaced during rotation. The initial
keyring contains active key version 1. Each version contains independent random
record-encryption, inventory-authentication and public-key-indexing keys. Storage
rotation replaces all three; unseal rekeying preserves them. An HMAC-authenticated inventory covers all
key rows, including routing indexes, ciphertext and uniqueness
fingerprints. Reads verify it in the same SQLite snapshot used to fetch the row;
insert, disable, delete and rotation update it atomically. Unseal verifies it
even when the key table is empty. An unchanged inventory detects omitted rows;
this does not detect replay of an entire previously valid inventory and its rows.
An independent monotonic checkpoint is needed for that threat. Inventory
verification scans the current key table, so its cost grows with stored keys;
load/capacity qualification remains pending.

`storage_cipher` defaults to `"chacha20-poly1305"`. Set it explicitly to
`"aes-256-gcm"` before initializing an AES-backed database. Both wrapping layers
and all private-key rows use the selected cipher, with random 96-bit nonces
and 128-bit tags. The choice is persisted and must match configuration on every
restart; unknown choices are rejected. Offline recovery dispatches only from
the declared recognized storage format, without guessing or trying fallback
ciphers. This selection is independent of customer encryption profiles.

During unseal, the unseal and root keys are temporary zeroizing values. Only
the storage keyring is retained for serving operations, and controlled reseal
clears every managed key in that ring. These ownership controls do not prove
that every compiler, library or OS copy has been erased.

This is a breaking version-7 hierarchy with protected record format 2. It binds
the complete storage keyring, including independent inventory and index keys,
to the signed storage policy. Version 7 also introduces immutable maintenance
intents, version-2 receipts, and a new schema and cluster contract. Earlier
development formats, including versions 5 and 6, are incompatible. Provision and explicitly initialize a
fresh development database; preserve earlier state separately. Do not mix
hierarchy/schema versions in a cluster. Older direct-key layouts are rejected and are
never automatically rewritten or discarded. Quorum-authorized rekey and full storage rotation use these separate key roles;
see the maintenance workflow below. Other logical state, including audit and profile metadata, is not covered
by an encrypted database-wide barrier.

## Compose provisioning and permissions

Before starting [the supplied Compose deployment](../deploy/compose.yaml), provision the following host paths relative to the repository root. The container runs as UID/GID **65532:65532**; configuration and token files must be readable by that identity, and data/socket directories must be writable by it.

| Host path | Container path | Ownership and mode |
| --- | --- | --- |
| `local/config.json` | `/config/service.json` (read-only) | UID/GID 65532:65532, file mode 0600 |
| `local/identity/` | `/config/identity` (read-only) | UID/GID 65532:65532, directory mode 0700; trusted policy and public JWKS only |
| `local/data/` | `/data` (read/write) | UID/GID 65532:65532, directory mode 0700 |
| `local/run/` | `/run/pqc` (read/write) | UID/GID 65532:65532, directory mode 0700 |
| `local/operator-run/` | `/run/pqc-admin` (read/write) | UID/GID 65532:65532, directory mode 0700 |

Use the equivalent mapped host ownership when Docker user namespaces or rootless mode remap container IDs. Configure the service with container-visible paths, and ensure parent directories permit the required access. Existing database and lock files must also be writable by UID 65532; use mode 0600 for stored files. Both sockets are created with mode 0600. Keep the operator directory private and disjoint from the customer socket directory, and do not expose it to a customer gateway.

Custodian share files stay **outside all service mounts**. They belong to the trusted operator/custody identity, with mode 0600 or 0400, rather than needing service ownership. The host-side operator configuration and credential files must likewise be accessible only to the trusted operator. See [unseal-key custody and first initialization](#unseal-key-custody-and-first-initialization) for share custody and recovery requirements, and [operator CLI](#operator-cli) for host-visible socket paths.

The development initializer is not production provisioning: use independently generated production credentials and an approved unseal-share custody/recovery procedure.

## Separate local control plane

The service binds two local Unix sockets, neither a TCP port:

| Listener | Configuration | Who uses it |
|---|---|---|
| Customer API | `socket` | Customer SDKs or a separately configured trusted TLS gateway |
| Operator control | `operator_socket` | Trusted host operator only |

Both sockets are mode 0600. The operator socket's directory must be mode 0700 and must be disjoint from the API socket directory (neither an ancestor nor a descendant). The supplied Compose template mounts `/run/pqc` and `/run/pqc-admin` separately. **Never mount the operator directory or proxy its routes into the customer gateway.** Network access remains disabled on the crypto container.

Production operator requests require a purpose-bound human JWT, MFA, explicit roles and custodian identity binding. Server-side `operator_token_file` is development-only. Host-side CLI configs use that field for the current human access JWT. Operator controls have separate capacity limits from the customer API, and a bounded 60-request/minute rate limit including failed authentication attempts. Customer saturation therefore does not exhaust operator admission capacity, although both planes still share the process, storage, and bounded worker runtime.

Operator routes exist **only on the operator router**:

| Method/path | Action |
|---|---|
| `GET /v1/system/status` | Lifecycle state, seal mode, threshold, share count, process-local progress, expiry and initialization intent |
| `POST /v1/system/unseal` | Accept one share only; optional explicit `initialize`; whole unseal keys are rejected |
| `POST /v1/system/unseal/reset` | Clear partial shares while sealed; does not initialize or open the store |
| `POST /v1/system/seal` | Stop new data admission, drain private operations, wipe/remove the resident storage keyring |

Bodies are limited to 512 bytes and unknown fields are rejected without reflecting their values. Operator credentials, unseal material, and request bodies are never logged or placed in audit events. The separate [operator OpenAPI contract](operator-openapi.json) is intentionally absent from the [customer contract](openapi.json).

States are `sealed`, `unsealing`, `unsealed`, `sealing`, `shutdown`, and `faulted`. Only `unsealed` permits customer operations. The `sealed` boolean means data admission is closed, not that a memory scan has proved erasure. Transitional `sealing`/`unsealing`/`shutdown` states may still hold key material until their controlled work drains; a successful reseal response is sent after managed key removal. `generation` changes on closure/fault requests and fences older admitted unseal requests; it is process-local and is not a durable audit sequence or a global fencing token across restarts.

## Unseal-key custody and first initialization

The server never reads an unseal-key file or custodian share files automatically.
All material is submitted through the private operator socket. The Compose
template mounts individual client/operator token files, never the custodian share
directory. Keep the shares outside the image, database volume and server mounts.

On an empty store, every submission in the initial quorum must explicitly set
`initialize: true`. The threshold reconstruction is confirmed before installing
the authenticated database key check. Existing initialized storage rejects that
flag. After an interrupted completion, inspect status before retrying; an audit
failure can leave an initialized store sealed, requiring an ordinary quorum.
A database backup alone cannot recover keys without the corresponding quorum.
Generate a fresh unseal-share set for each independent database; usage accounting
is database-local and must not be reset or forked across writable copies.

The host CLI generates the unseal key and distributes its shares offline.
Initialization generates independent root and storage keys on the server and
stores them only through the authenticated wrapping hierarchy. There is no raw-key unseal API,
password-derived unseal key, auto-unseal or KMS/HSM backend. The share format is
application-specific and versioned. The Shamir threshold counts distinct shares;
production identity policy additionally requires distinct authenticated custodians
with signed MFA claims. These controls do not prove distinct physical humans.

## Operator CLI

The Rust host client is feature-gated and excluded from the production image.
It applies Linux memory protection in normal use, reads protected regular files,
and never accepts key/share values in command-line arguments or environment
variables. Its named `--insecure-development` bypass is for local testing only.
Build the appropriate host binary:

```sh
cargo build --locked --release --features operator-cli --bin pqc-control
```

The operator configuration contains host-visible `operator_socket` and
`operator_token_file` paths. The token/share files must be private regular files
(mode 0600/0400), and the socket must remain in its separate private directory.
Use `unseal CONFIG SHARE_FILE`: the file is a Keyloom share, never a complete raw
unseal key. See the quorum workflow below for initialization, reset and recovery.

## Admission, draining, and races

An authorized seal request closes new customer admissions before waiting for the operation gate. Active key operations and authorization preflights share that gate, so reseal completes only after their owned private-key buffers have been released. Queued customer jobs recheck the lifecycle state and fail sealed. Every key in the resident storage keyring is explicitly zeroized **in place**, then the keyring is removed and freed. Key material is not cached across sealing.

Unseal authenticates both wrapping layers, the storage-key check and an existing record before activation. Its attempt/verification audit must persist before data admission opens; failures clear any prepared key and stay sealed. Reseal clears the key even if its completion audit subsequently fails. A `503` seal response can therefore mean the service sealed successfully but
could not confirm its shared audit. A separately provisioned local recorder
then attempts reserved encrypted evidence, with durable aggregate degradation.
Inspect authenticated status and the structured local extent; see
[lifecycle fallback evidence](lifecycle-audit.md). Repair storage/quorum issues
before resuming normal operation.

A generation captured before unseal body extraction prevents an older request from reopening the service after an intervening seal/shutdown, even when it waited for an active worker. Unsealing during a close, unsealing an already open store, and reinitializing an existing store are rejected. A controlled worker panic under the operation/preflight guard fault-seals the store and requires restart; the operator cannot bypass that fault by simply unsealing again.

Control requests have a 30-second HTTP deadline. An already accepted blocking transition can finish after a client timeout or disconnection. Check status before retrying; do not assume timeout means no initialization/unseal/seal occurred. A stuck private worker/storage operation can delay draining; no claim of bounded shutdown or safe forced cancellation is made.

## Shutdown, crash, and the zeroization limit

`SIGTERM`/`SIGINT` and handled listener failures close admission, stop both listeners, drain private operations, and wipe/remove the managed storage keyring before completing shutdown. Secret buffers and library key types use zeroizing drop behavior. The shutdown audit records `key_cleared` after removal. If shared confirmation
fails, the same independent local fallback is attempted after key removal. SQLite continues to contain encrypted private-key records; resealing does not delete them. Restarts require the same operator-held unseal-key quorum.

The server holds an exclusive database sidecar lock even while sealed. After a crash, it can remove a stale Unix socket only when the path is a real socket and a connection is explicitly refused; it refuses files, symlinks, live listeners, and inaccessible endpoints. This allows a killed instance to restart sealed without blindly deleting another process's listener.

**There is no guaranteed crash-time erasure.** Fatal faults, process abort, `SIGKILL`, some OOM kills, kernel failure, or power loss may prevent Rust cleanup entirely. The controlled panic guard applies to unwinding within guarded workers, not every possible crash. Core-dump prevention, dumpability restrictions, and process-wide memory locking remain required and reduce exposure; they do not make a compromised host/kernel unable to inspect memory.

Even graceful reseal cannot promise wiping every compiler/register/stack temporary, library internal copy, HTTP/parser/socket buffer, or shared secret already returned to a caller. The operator CLI also uses HTTP transport buffers whose complete erasure is not established. The supported claim is explicit removal/in-place zeroization of **managed resident storage-key memory** and ordinary zeroizing cleanup of owned secret buffers after draining controlled work. It cannot retract responses, previously captured memory, private keys held by customers, or privileged snapshots. No crash handler attempts unreliable memory scrubbing.

## Deployment and qualification

Use the hardened Compose configuration with non-root UID 65532, read-only root, dropped capabilities, no-new-privileges, seccomp, resource limits, core limit 0, and the required memlock limit. Its grace period is now 60 seconds; forced termination still has the limitations above. Provision/verify host LSM, crash-collector, swap/hibernation, backup, operator privilege, audit forwarding, and incident-response policies. Never publish the operator socket through a network gateway or give the global unseal shares/operator credential to customer SDKs.

This lifecycle adds operational key isolation; it does not establish CMVP validation, NIAP/CSfC approval, host-compromise protection, an HSM boundary, or CNSA 2.0 qualification. Existing requirements in cnsa2.md and security.md remain open.

## Parallel operations and draining

Normal operations share lifecycle admission; key use and key lifecycle mutations coordinate through bounded tenant/key lock stripes. Seal/shutdown close admission immediately and take exclusive lifecycle access after active workers drain. A queued operation rechecks availability after acquiring its key lock. Guarded data-worker panics mark the service faulted before releasing admission, then drain other workers before clearing the storage keyring. A hung worker can delay this drain. See [async and concurrency guidance](../sdk/async.md).


## Shamir manual quorum mode

Manual unsealing always uses Shamir shares. The default is 3-of-5 with a
600-second session timeout, including when `manual_unseal` is omitted. Both the
production example and development initializer use this workflow. Explicit
configuration can select another valid quorum:

```json
"manual_unseal": {
  "mode": "shamir",
  "threshold": 3,
  "shares": 5,
  "session_timeout_seconds": 600
}
```

The service enforces `2 <= threshold <= shares <= 16`, and a session timeout of
1–3600 seconds. The service rejects complete unseal-key submissions, including at
initialization. Mode and threshold
are trusted deployment configuration: protect that file and its change process.
Both authenticated wrapping layers and the storage-key check verify the reconstructed unseal key.
Do not change counts without generating and distributing matching shares.

### New store: generate and distribute shares

Build the host-side `pqc-control` binary with `operator-cli` enabled. On a trusted
operator machine, generate a new set into a directory that does not yet exist:

```sh
pqc-control generate-shares /approved/bootstrap/new-shares 3 5
```

The CLI obtains a fresh 32-byte OS-random unseal key, splits it using the
`vsss-rs` Shamir implementation, and writes `share-01.txt` through `share-05.txt`.
It does not write or print the complete unseal key. Share values are never
printed; stdout contains only nonsecret completion/policy metadata. The new
directory is mode 0700 and files are mode 0600; existing outputs are refused.
Distribute the files to independently controlled custodian storage through an
approved protected channel. All files initially coexist on the bootstrap host;
retire those bootstrap copies according to the approved custody procedure.
Neither shares nor the complete unseal key belong in the service image,
container mounts, configuration, environment variables or command-line values.

Each custodian needs authorized access to the private operator control plane.
Submit distinct shares to the **same service process**, one at a time:

```sh
pqc-control unseal /approved/operator.json /custodian-a/share-01.txt --initialize
pqc-control unseal /approved/operator.json /custodian-b/share-03.txt --initialize
pqc-control unseal /approved/operator.json /custodian-c/share-05.txt --initialize
```

Each accepted share returns HTTP 200 even below the threshold; inspect `sealed`
and `unseal_progress`, not just the exit status. Customer operations remain
sealed until threshold reconstruction, key verification and completion auditing
succeed. All first-initialization submissions need `--initialize`; subsequent
unseal attempts must omit it. Shares can be submitted in any order. Duplicate
identifiers, mixed sets, mismatched policy counts, malformed artifacts and
inconsistent initialization intent do not advance progress. A failed complete
attempt clears progress. Initialization never overwrites an initialized store.

The versioned Keyloom share envelope groups the underlying shares, carries
HMAC-SHA-384 key confirmation and includes an unkeyed typo-detection checksum.
Key confirmation is checked before first initialization, so corrupted shares
cannot initialize a store under an unrecoverable candidate key. The checksum is
not authentication. Artifacts are secret, are not encrypted files, and use the application-specific
versioned share envelope. The integration remains subject to the
project's independent security/protocol review and validation gates.

### Local development bootstrap

For a fresh development checkout, `cargo run --example init --locked` creates
five private files under `local/operator-shares/` and host operator configuration
in `local/operator.json`. It does not write a complete unseal-key file. Start
the development service, then submit three distinct share files using
`pqc-control unseal ... --initialize --insecure-development`. On subsequent
restarts, omit `--initialize`. These are test/development credentials; production
custodians must use the separate approved provisioning workflow above.

### Reset, expiry, reseal and restart

```sh
pqc-control status /approved/operator.json
pqc-control reset-unseal /approved/operator.json
pqc-control seal /approved/operator.json
```

Status includes `unseal_mode`, `unseal_threshold`, `unseal_shares`,
`unseal_progress`, `unseal_session_expires_in_seconds` and `unseal_initializing`.
It never returns shares, accepted-share values or reconstructed keys. Progress
is process-local and never written into the database. A session's timeout starts
with the first accepted share; additional shares/duplicates do not extend it.
A periodic task drops expired or lifecycle-invalid collections without requiring
status polling. Reset fences out requests admitted before the reset, and reseal
also invalidates pending admissions. Clearing progress is attempted even when
reset auditing fails; inspect status after an error. Reset is allowed only while
sealed; use `seal` to close an unsealed service.

The managed collection uses zeroizing allocations. Cleanup is scheduled work,
not a real-time erasure guarantee, and does not cover every compiler, library,
HTTP or kernel copy. Graceful lifecycle closure discards collections; a restart
always starts sealed with zero progress. Abrupt process/host failure retains the
existing crash-erasure limitations. Every restarted instance needs its own full
quorum; shares submitted to separate processes are not pooled. This does not add
multi-pod storage synchronization on their own. Optional [Raft mode](raft.md)
replicates the encrypted hierarchy and requires separate per-pod manual unsealing.

### Offline recovery

Use an initialized, consistent database/backup and at least the configured
threshold of distinct shares from one set:

```sh
pqc-control recover-key /backup/keys.sqlite /approved/machine-verification.json /approved/recovered-unseal-key /custodian-a/share-01.txt /custodian-b/share-03.txt /custodian-c/share-05.txt
```

The verification configuration pins the deployment `scope` and absolute public
`trusted_keys_file` path; see `config/machine-verification.example.json`. Provision
it separately from the backup. No machine signing private key is needed or read.

The CLI reconstructs the candidate, opens the existing database read-only,
verifies its signed logical inventory using that public trust, then verifies the
authenticated root/keyring chain and storage-key check. Only then
does it create a new mode-0600 raw key file. Wrong/mixed/insufficient shares,
uninitialized or missing databases, and existing output files are rejected.
It does not initialize missing storage, alter the backup, or print the key.
The database check proves compatibility with that backup, not a full restore of
all records; perform the approved full isolated restore exercise as well.

The output is the complete unseal secret and must receive full-key custody
protection. It cannot be submitted to the unseal API. Use the offline `split-key
KEY_FILE NEW_DIRECTORY THRESHOLD SHARES` command to create a replacement share
set, then submit the new shares with `unseal`.
Resharing does **not** replace the unseal key or revoke old threshold sets;
anyone retaining an old quorum can still reconstruct the same unseal key. Use the verified rekey and storage-rotation workflows below to replace these keys. Do not claim
quorum-only custody while retaining an independently usable complete-key copy.
Shamir recovery shares in this implementation are the actual key shares; there
is no external auto-unseal dependency or separate recovery-key class.

Share possession alone does not prove distinct human participation. Production
ceremonies require enrolled custodian identities and MFA as described in
[identity requirements](identity.md). Static development credentials do not
provide those independent identity controls.

## Verified rekey and storage rotation

These are separate authenticated operator workflows. Both require the service to
be unsealed and a quorum of current shares. **Rekey** additionally requires a
quorum of a fresh replacement set, proving that the replacement can be recovered
before it is installed. Counts remain the configured threshold/share count;
this API does not change deployment quorum policy. The server never returns a
complete key or generated share values.

The private operator API provides `POST /v1/system/key-maintenance/start`,
`share`, `commit`, and `cancel`. Start accepts `operation: "rekey"` or
`"rotate-storage"`. Start returns `maintenance.intent` and its nonsecret
`intent_sha384`. Review the intent before approving: it identifies the database,
cipher, current/proposed hierarchy and key versions, complete purpose-key
commitments, authority, roster, leader context, approval policy and expiry.
Distribution defaults to `manual-only` with no recipients. Storage rotation also
accepts explicit `availability` with a nonempty ascending list of current trusted
member IDs (excluding the initiating node), or `compromise-recovery` with no
recipients. Rekey remains manual-only. Every availability recipient must already
be unsealed and acknowledge preparation; none is silently dropped. See
[distribution commands and outcome recovery](key-maintenance-outcomes.md).

Share accepts `session_id`, that exact `intent_sha384`, `kind: "current"` or
`"replacement"`, and one share. Commit/cancel require both `session_id` and
`intent_sha384`. A different digest cannot modify or discard the session, and
missing required JSON fields are rejected with HTTP 422. Old clients must be
updated; there is no compatibility fallback that omits the digest.
The same 512-byte body limit, operator bearer authentication and rate limits
apply. These routes are absent from the customer router and SDKs.

A rekey ceremony using the CLI is:

```sh
pqc-control generate-shares /approved/replacement-shares 3 5
pqc-control rekey-start /approved/operator.json
# Review maintenance.intent, then use maintenance.session_id and
# maintenance.intent_sha384 as SESSION_ID and INTENT_SHA384 below.
pqc-control maintenance-share /approved/operator.json SESSION_ID INTENT_SHA384 current /custodian-a/current.txt
pqc-control maintenance-share /approved/operator.json SESSION_ID INTENT_SHA384 current /custodian-b/current.txt
pqc-control maintenance-share /approved/operator.json SESSION_ID INTENT_SHA384 current /custodian-c/current.txt
pqc-control maintenance-share /approved/operator.json SESSION_ID INTENT_SHA384 replacement /custodian-a/replacement.txt
pqc-control maintenance-share /approved/operator.json SESSION_ID INTENT_SHA384 replacement /custodian-b/replacement.txt
pqc-control maintenance-share /approved/operator.json SESSION_ID INTENT_SHA384 replacement /custodian-c/replacement.txt
pqc-control maintenance-commit /approved/operator.json SESSION_ID INTENT_SHA384
```

Distribute the generated files securely before collecting replacement proof.
`rekey-start` performs no key change. Only explicit commit installs the new
unseal key and a newly generated root key. Storage keys, ciphertext rows,
metadata, disabled state and storage-key usage accounting remain unchanged.
Old shares subsequently fail to unseal or verify recovery against the current
database. Offline `split-key` remains resharing of the same secret and is not
this revocation workflow. The replacement must reconstruct a different key.

For full storage rotation, run `rotate-storage-start CONFIG`, review the returned
intent, submit the current quorum using `maintenance-share`, then
`maintenance-commit` with the same intent digest. Start prepares one fresh
storage keyring in protected process memory. Commit uses that exact proposed
keyring, re-encrypts every private-key row, and generates a
fresh root key. It drops all previous storage keys from the new keyring; logical
customer key identities and private-key contents remain the same. The unseal
shares and storage cipher stay unchanged. Empty stores can also be rotated.

Only one process-local session is allowed. It uses the configured collection
timeout; idle cleanup clears collected secret material without status polling.
Cancellation, seal, shutdown, restart, fault and generation changes invalidate
old sessions. Machine authority, leader term, identity policy/key revision and
approval-policy changes also invalidate the captured proposal. Expiry uses both
a monotonic local deadline and a wall-clock limit. Duplicate/mixed shares and
stale session IDs are rejected. Ready
sessions retain secret shares until commit, cancellation or expiry; during that
window, process compromise can expose that quorum. Share counting does not
establish independently authenticated human approvals.

Commit holds exclusive lifecycle admission. Storage rotation scans and rewrites
all records in one SQLite transaction, so schedule a maintenance window for
large databases. This is not a zero-downtime or bounded-duration operation.
The completion audit, new hierarchy and version-2 nonsecret receipt commit in the same
transaction. Failed validation or a failed completion audit rolls back the key
change. An unseal-key encryption use reserved before rotation remains consumed
even when rotation rolls back. A fingerprint/counter ledger preserves uses
across failed initialization and replacement-key retries, and prevents a retired
unseal key from being selected again. Rekey uses the replacement key's own
budget and never resets the existing storage key's budget. Fresh root keys are used for each
committed update. Both storage and unseal keys have conservative usage caps. Fingerprints,
usage counters, retirement flags and receipts are trusted local metadata, not
rollback-proof state against a privileged database administrator.

Keep the original start response in a private file. The authenticated application
history retains the latest 32 committed maintenance generations, atomically with
the key change and completion audit. Use `maintenance-outcome CONFIG SESSION_FILE`
for the exact intent after restart, timeout or later key operations. A missing
receipt is unknown, never proof of rollback. See
[key-maintenance-outcomes.md](key-maintenance-outcomes.md) for response semantics,
sealed-state reads, target observations and cancellation.

A commit already running cannot be cancelled and may finish after a client
or HTTP timeout. Inspect `status CONFIG`: `maintenance.committing` indicates
in-flight work. Compare `last_key_operation.session_id` with the submitted ID;
the durable receipt also retains the complete approved intent and its digest,
operation, hierarchy generation and storage-key version, and survives restart.
Compare `intent_sha384` as well as the session ID. Its original expiry limits
live commitment; an already committed receipt remains historical after expiry.
The audit receipt contains the same digest and scalar completion metadata,
without the full proposal. The digest identifies the proposal; it is not a bearer
credential or a signature. Receipt authenticity comes from the authenticated
operator response and the surrounding signed database/audit state. A copied JSON
receipt alone cannot authorize a maintenance operation or key installation.
Repeating an old commit never
performs another rotation. An uncertain SQLite commit error fault-seals the
process; restart and inspect the receipt before deciding what happened.

Rekeying does not revoke old backups or erase previously exposed key material.
Backups from before a rekey still require the old quorum; a person with that
backup and quorum can recover the keys it contains. After suspected exposure,
rekey and rotate storage, reconcile backups, and use customer key rotation if
logical private keys may already have been disclosed. Take and test a new
consistent, separately encrypted backup with the replacement quorum before
retiring recovery material for older backups. The software does not delete
custodian files, historical backups or captured memory.

## Identity-bound ceremonies

Production now requires MFA-backed human JWTs and explicit operator roles.
Each custodian has one share index, and a stable issuer/subject contributes at
most once per quorum. Status/audit records name the approving operator IDs.
Workload credentials cannot use this control plane. Expired credentials,
revocation and policy changes clear pending approvals without sealing an open
store. Accounts do not cryptographically own copied shares: disable departed
operators and rekey using remaining custodians. See [identity.md](identity.md)
for provisioning, offboarding, renewable machine credentials and local denial.
Static operator/client tokens described in older development examples apply
only to `--insecure-development`, never the production service.

## Audit credentials during sealing

Runtime audit events are encrypted to `integrity.audit_recipient_file`, a required
public recipient descriptor provisioned separately from unseal shares. The
recipient private key stays outside the service. The signed audit policy pins
the recipient and configured `storage_cipher` at first store creation, even before
customer-key initialization. Changing either later is rejected; use fresh
disposable state for this development schema. See [audit.md](audit.md) for custody,
configuration and remaining delivery limitations. Sealing clears customer keys;
it does not remove the separately provisioned machine signing identity or public
audit encryption descriptor.
