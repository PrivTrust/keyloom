# Sealed startup, explicit unseal, and memory cleanup

The production server now **starts sealed on every process start**, including after graceful restart or an abrupt kill. It opens encrypted storage and trusted audit/profile metadata but holds no resident storage wrapping key. Customer API requests are authenticated and then return `503` with `error: sealed`, before JSON/body extraction. No profile/key/crypto route becomes available until a trusted operator explicitly unseals the service.

Authentication tokens are still loaded at startup so the server can authenticate customers and operators. These are distinct from the storage wrapping key and customer private keys.

## Compose provisioning and permissions

Before starting [the supplied Compose deployment](../deploy/compose.yaml), provision the following host paths relative to the repository root. The container runs as UID/GID **65532:65532**; configuration and token files must be readable by that identity, and data/socket directories must be writable by it.

| Host path | Container path | Ownership and mode |
| --- | --- | --- |
| `local/config.json` | `/config/service.json` (read-only) | UID/GID 65532:65532, file mode 0600 |
| `local/secrets/` | Not mounted as a directory | UID/GID 65532:65532, directory mode 0700 |
| `local/secrets/client-token` | `/secrets/client-token` (read-only) | UID/GID 65532:65532, file mode 0600 |
| `local/secrets/operator-token` | `/secrets/operator-token` (read-only) | UID/GID 65532:65532, file mode 0600 |
| `local/data/` | `/data` (read/write) | UID/GID 65532:65532, directory mode 0700 |
| `local/run/` | `/run/pqc` (read/write) | UID/GID 65532:65532, directory mode 0700 |
| `local/operator-run/` | `/run/pqc-admin` (read/write) | UID/GID 65532:65532, directory mode 0700 |

Use the equivalent mapped host ownership when Docker user namespaces or rootless mode remap container IDs. Configure the service with container-visible paths, and ensure parent directories permit the required access. Existing database and lock files must also be writable by UID 65532; use mode 0600 for stored files. Both sockets are created with mode 0600. Keep the operator directory private and disjoint from the customer socket directory, and do not expose it to a customer gateway.

The wrapping-key file stays **outside all service mounts**. It belongs to the trusted operator/custody identity, with mode 0600 or 0400, rather than needing service ownership. The host-side operator configuration and credential files must likewise be accessible only to the trusted operator. See [wrapping-key custody and first initialization](#wrapping-key-custody-and-first-initialization) for key format and recovery requirements, and [operator CLI](#operator-cli) for host-visible socket paths.

The development initializer is not production provisioning: use independently generated production credentials and an approved wrapping-key custody/recovery procedure.

## Separate local control plane

The service binds two local Unix sockets, neither a TCP port:

| Listener | Configuration | Who uses it |
|---|---|---|
| Customer API | `socket` | Customer SDKs or a separately configured trusted TLS gateway |
| Operator control | `operator_socket` | Trusted host operator only |

Both sockets are mode 0600. The operator socket's directory must be mode 0700 and must be disjoint from the API socket directory (neither an ancestor nor a descendant). The supplied Compose template mounts `/run/pqc` and `/run/pqc-admin` separately. **Never mount the operator directory or proxy its routes into the customer gateway.** Network access remains disabled on the crypto container.

`operator_token_file` supplies a distinct high-entropy operator bearer token. Main startup rejects reuse of any customer token as the operator token. Operator controls have separate capacity limits from the customer API, and a bounded 60-request/minute rate limit including failed authentication attempts. Customer saturation therefore does not exhaust operator admission capacity, although both planes still share the process, storage, and bounded worker runtime.

Operator routes exist **only on the operator router**:

| Method/path | Action |
|---|---|
| `GET /v1/system/status` | Authenticated status: `state`, `sealed`, `initialized`, and process-local `generation` |
| `POST /v1/system/unseal` | Accept exactly a base64 32-byte `wrapping_key`, plus optional `initialize` |
| `POST /v1/system/seal` | Stop new data admission, drain private operations, wipe/remove the resident wrapping key |

Bodies are limited to 512 bytes and unknown fields are rejected without reflecting their values. Operator credentials, unseal material, and request bodies are never logged or placed in audit events. The separate [operator OpenAPI contract](operator-openapi.json) is intentionally absent from the [customer contract](openapi.json).

States are `sealed`, `unsealing`, `unsealed`, `sealing`, `shutdown`, and `faulted`. Only `unsealed` permits customer operations. The `sealed` boolean means data admission is closed, not that a memory scan has proved erasure. Transitional `sealing`/`unsealing`/`shutdown` states may still hold key material until their controlled work drains; a successful reseal response is sent after managed key removal. `generation` changes on closure/fault requests and fences older admitted unseal requests; it is process-local and is not a durable audit sequence or a global fencing token across restarts.

## Wrapping-key custody and first initialization

The server no longer reads a wrapping-key file automatically. Its optional legacy `wrapping_key_file` setting is ignored with a warning. That field remains usable in separate offline-conversion configurations; it does not enable auto-unseal in the running service.

The supplied Compose template mounts individual **client/operator token files**, not the entire `local/secrets` directory. It intentionally does **not** mount `local/secrets/wrapping-key`. The key stays with the operator's protected key custody/recovery mechanism, outside the service's image and mounted storage. For production, use the approved independently protected provisioning/escrow procedure; the initializer's local file layout is development material, not an approved key-custody system. Do not leave a plaintext wrapping-key file accessible inside a sealed container.

On a new empty database, status reports `initialized: false`. The first unseal must explicitly pass `initialize: true`. This installs the authenticated wrapping-key check under the supplied fresh, securely generated 32-byte key. Ordinary unseal does not initialize an empty store implicitly. An initialized store rejects `initialize: true`; it never overwrites the existing key check. A wrong key fails authentication and leaves private access sealed. A failed completion audit can leave a newly initialized store sealed; retain that wrapping key, inspect status, and retry normal unseal after repairing the audit failure.

The file supplied to `pqc-control unseal` must contain **exactly 32 raw bytes**, not a hexadecimal or base64 string and not a password; do not append a newline. The CLI base64-encodes those bytes for the operator API. Keep the wrapping key and its recovery copies separately protected from database storage and backups. **Losing the wrapping key and every recovery copy permanently loses access to the stored encrypted key material; a database backup alone cannot recover it.** Test the approved recovery procedure before relying on a deployment. See [backup and recovery](security.md#backup-recovery-and-deletion).

Initialization is not key generation by the server: the operator must supply appropriately generated wrapping material. No password-based wrapping-key derivation, threshold shares, Shamir reconstruction, quorum, automatic remote KMS, HSM backend, or auto-unseal provider is implemented. This is a single operator credential plus separately held wrapping key, not a claim of multi-person control or a Vault-compatible protocol.

## Operator CLI

The host-side Rust `pqc-control` client is feature-gated and **not copied into the production image**. It connects only through the configured local Unix socket, reads credentials/key material from protected regular files, and sends the unseal body in memory. Key values are never command-line arguments, environment variables, or printed responses. Its normal mode applies Linux memory hardening; the explicitly named development bypass is for local testing only. The operator process must have the required locked-memory limit and filesystem access.

Build it on the appropriate trusted host:

```sh
cargo build --locked --release --features operator-cli --bin pqc-control
```

Use an operator-only configuration containing `operator_socket` and `operator_token_file` paths as seen by the **host**, not the paths seen inside Docker. The initializer creates `local/operator.json` with host paths. Operator credentials/key files must be regular files with mode 0600 or 0400. Run under a trusted host identity with access to the protected socket and files.

```sh
target/release/pqc-control status local/operator.json
target/release/pqc-control unseal local/operator.json /approved/operator/wrapping-key --initialize
target/release/pqc-control seal local/operator.json
```

For every subsequent unseal, omit `--initialize`:

```sh
target/release/pqc-control unseal local/operator.json /approved/operator/wrapping-key
```

For fresh local development only, the existing initializer creates the directory/credentials and the following workflow works from separate terminals:

```sh
cargo run --example init --locked
cargo run --locked -- local/config.dev.json --insecure-development
cargo build --locked --features operator-cli --bin pqc-control
target/debug/pqc-control status local/operator.json --insecure-development
target/debug/pqc-control unseal local/operator.json local/secrets/wrapping-key --initialize --insecure-development
```

The development flag bypasses required Linux memory protection; it **never bypasses sealed startup, operator authentication, or key verification**. The initializer refuses to overwrite an existing `local/`. Existing installations must add the separate private directory/token/configuration explicitly and preserve their original wrapping key and historical profiles. Do not regenerate/replace the wrapping key for an existing database.

## Admission, draining, and races

An authorized seal request closes new customer admissions before waiting for the operation gate. Active key operations and authorization preflights share that gate, so reseal completes only after their owned private-key buffers have been released. Queued customer jobs recheck the lifecycle state and fail sealed. The wrapping key is held in a stable heap allocation, explicitly zeroized **in place**, then removed and freed. Key material is not cached across sealing.

Unseal verifies the authenticated wrapping-key check and an existing record before activation. Its attempt/verification audit must persist before data admission opens; failures clear any prepared key and stay sealed. Reseal clears the key even if its completion audit subsequently fails. A `503` seal response can therefore mean the service sealed successfully but could not persist the audit; inspect authenticated status and repair storage before resuming.

A generation captured before unseal body extraction prevents an older request from reopening the service after an intervening seal/shutdown, even when it waited for an active worker. Unsealing during a close, unsealing an already open store, and reinitializing an existing store are rejected. A controlled worker panic under the operation/preflight guard fault-seals the store and requires restart; the operator cannot bypass that fault by simply unsealing again.

Control requests have a 30-second HTTP deadline. An already accepted blocking transition can finish after a client timeout or disconnection. Check status before retrying; do not assume timeout means no initialization/unseal/seal occurred. A stuck private worker/storage operation can delay draining; no claim of bounded shutdown or safe forced cancellation is made.

## Shutdown, crash, and the zeroization limit

`SIGTERM`/`SIGINT` and handled listener failures close admission, stop both listeners, drain private operations, and wipe/remove the managed wrapping-key allocation before completing shutdown. Secret buffers and library key types use zeroizing drop behavior. The shutdown audit records `key_cleared` after removal. SQLite continues to contain encrypted private-key records; resealing does not delete them. Restarts require the same operator-held wrapping key.

The server holds an exclusive database sidecar lock even while sealed. After a crash, it can remove a stale Unix socket only when the path is a real socket and a connection is explicitly refused; it refuses files, symlinks, live listeners, and inaccessible endpoints. This allows a killed instance to restart sealed without blindly deleting another process's listener.

**There is no guaranteed crash-time erasure.** Fatal faults, process abort, `SIGKILL`, some OOM kills, kernel failure, or power loss may prevent Rust cleanup entirely. The controlled panic guard applies to unwinding within guarded workers, not every possible crash. Core-dump prevention, dumpability restrictions, and process-wide memory locking remain required and reduce exposure; they do not make a compromised host/kernel unable to inspect memory.

Even graceful reseal cannot promise wiping every compiler/register/stack temporary, library internal copy, HTTP/parser/socket buffer, or shared secret already returned to a caller. The operator CLI also uses HTTP transport buffers whose complete erasure is not established. The supported claim is explicit removal/in-place zeroization of **managed resident wrapping-key memory** and ordinary zeroizing cleanup of owned secret buffers after draining controlled work. It cannot retract responses, previously captured memory, private keys held by customers, or privileged snapshots. No crash handler attempts unreliable memory scrubbing.

## Deployment and qualification

Use the hardened Compose configuration with non-root UID 65532, read-only root, dropped capabilities, no-new-privileges, seccomp, resource limits, core limit 0, and the required memlock limit. Its grace period is now 60 seconds; forced termination still has the limitations above. Provision/verify host LSM, crash-collector, swap/hibernation, backup, operator privilege, audit forwarding, and incident-response policies. Never publish the operator socket through a network gateway or give the global wrapping key/operator credential to customer SDKs.

This lifecycle adds operational key isolation; it does not establish CMVP validation, NIAP/CSfC approval, host-compromise protection, an HSM boundary, or CNSA 2.0 qualification. Existing requirements in cnsa2.md and security.md remain open.

## Parallel operations and draining

Normal operations share lifecycle admission; key use and key lifecycle mutations coordinate through bounded tenant/key lock stripes. Seal/shutdown close admission immediately and take exclusive lifecycle access after active workers drain. A queued operation rechecks availability after acquiring its key lock. Guarded data-worker panics mark the service faulted before releasing admission, then drain other workers before clearing the wrapping key. A hung worker can delay this drain. See [async and concurrency guidance](../sdk/async.md).
