# Keyloom: Rust post-quantum cryptographic API

Initial implementation of a CNSA 2.0 algorithm-aligned software key service using ML-KEM-1024 (FIPS 203), pure ML-DSA-87 (FIPS 204), AES-256-GCM storage, and SHA-384 token hashing. All application code is Rust. Private keys are generated inside the service and have no export endpoint. This is an implementation baseline; formal CNSA 2.0 compliance is **not established**. The software modules are not claimed CMVP validated. See the [CNSA 2.0 requirements and blockers](docs/cnsa2.md).

## Client SDKs

[Python, TypeScript/Node.js, Go, Rust and Java SDKs](sdk/README.md) live under `sdk/`. They support the customer API, local document hashing and local AES encryption helpers. The Rust SDK also has [WebAssembly bindings and a browser Fetch adapter](sdk/rust/wasm/README.md). SDK 0.1.0 packages are not yet published to external registries; the application encryption format remains provisional pending independent protocol review.

## API versions and profiles

The HTTP contract is versioned at `/v1`. Profiles are configuration data, separate from API versions. A client can request `document-signing` without naming a revision; the service resolves the active revision at key creation. Each key permanently records its complete profile revision. Changing the default affects newly created keys only.

Add a profile or revision in configuration and restart the service; no API version bump or Rust rebuild is required for supported algorithms and policies. Existing revision definitions cannot be changed or removed after the database has recorded them. CNSA defaults use revision 2; revision 1 definitions are archived unchanged. Only ML-KEM-1024 and ML-DSA-87 can be active or selected for new keys. Archived keys can be inspected, disabled, deleted, or rotated, but cannot perform cryptographic operations. Configuration is validated before the listener starts. There is no public profile administration endpoint.

See [profile semantics](docs/profiles.md), [HTTP API](docs/api.md), [customer data boundaries and SDK contract](docs/customer-data-boundaries.md), and [security and release gates](docs/security.md). The [OpenAPI contract](docs/openapi.json) covers every route.

## Local development

Rust and a C compiler are required for bundled SQLite. Cargo.lock pins dependencies. If your environment restricts the default Cargo cache, set CARGO_HOME to a writable directory.

```sh
cargo test --locked
cargo run --example init --locked
cargo run --locked -- local/config.dev.json --insecure-development
```

The initializer creates random development credentials, never prints them, and refuses to overwrite `local/`. The server starts sealed and needs an explicit operator unseal before the API example below can succeed. The development flag explicitly bypasses Linux memory hardening and must not appear in a production command. Run the server in a separate terminal. It has a Unix socket and no TCP listener.

In another trusted local development terminal, initialize/unseal using the host-side client:

```sh
cargo build --locked --features operator-cli --bin pqc-control
target/debug/pqc-control status local/operator.json --insecure-development
target/debug/pqc-control unseal local/operator.json local/secrets/wrapping-key --initialize --insecure-development
```

On later starts omit `--initialize`; use `seal local/operator.json` with the same development flag to reseal. The client is absent from the production image. Production operators must use required memory protections and approved key custody, not the development bypass. See [sealed lifecycle](docs/sealing.md).

To avoid placing a bearer token in command-line arguments, make a curl header file with mode 0600 containing `Authorization: Bearer ` followed by the contents of `local/secrets/client-token` (no newline in the token itself), then:

```sh
curl --unix-socket local/run/api.sock --header @local/auth.header \
  --header 'Content-Type: application/json' \
  --data '{"profile_id":"document-signing"}' http://localhost/v1/keys
```

The `localhost` URL is curl syntax; the request uses the Unix socket. Treat the header file as a credential and delete it after use.

## Docker

```sh
docker build -t pqc-service:local .
```

The multi-stage build ends in `scratch` with only `/pqc-service`. It uses a fixed non-root UID/GID (65532), contains no shell, and declares no ports. The executable is statically linked against musl. The builder image is pinned to an immutable digest.

[deploy/compose.yaml](deploy/compose.yaml) is a single-instance Linux deployment template. Provision `local/config.json`, `local/secrets`, `local/data`, `local/run`, and `local/operator-run` before starting it. The initializer creates a development layout; use independently provisioned credentials for production. On Linux, provision the configuration and mounted directories for UID/GID 65532:65532; use mode 0700 for directories, 0600 for configuration and credentials, and a raw 32-byte wrapping key. The database and both socket directories must be writable by that UID. The operator directory must be private mode 0700 and disjoint from the API socket directory. The template mounts individual client/operator token files only; the wrapping-key file stays outside the container and is supplied explicitly through the operator socket. Do not expose these directories to unrelated containers. Protect the wrapping key separately from database backups and storage. Losing it loses access to keys.

```sh
docker compose -f deploy/compose.yaml up -d
```

The service fails startup if mandatory Linux dump prevention or process memory locking cannot be applied. The template drops all capabilities, disables networking, sets resource limits, grants no-new-privileges, and provides an unlimited memlock *limit* while retaining a 256 MiB container memory limit. It relies on Docker's enforced default seccomp profile. Provision and verify AppArmor/SELinux policy on the target host before production.

A separately configured TLS gateway needs access only to the API socket at UID 65532. Never give it the operator socket, operator credential, or wrapping key. The socket is mode 0600; directories must restrict access. Keep TLS termination and the socket boundary on a trusted machine, enforce body/connection limits at the gateway, and publish only its intended API port. TLS gateway deployment and certificate provisioning are deliberately outside this image. The crypto service cannot be reached through TCP even if a port is accidentally published.

## Validation

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Tests exercise real cryptographic operations, NIST known-answer key-generation examples, AES-256-GCM, authorization, profile updates, restart persistence, offline legacy storage conversion, key-usage budgets, backup recovery, RNG failure injection, lifecycle operations, and ML-KEM implicit rejection. They do not constitute independent cryptographic review or certification. Observed results are recorded in [docs/validation.md](docs/validation.md); remaining release gates are in [docs/security.md](docs/security.md).

## Existing installations

Do not overwrite historical revision 1 definitions or reuse a legacy encrypted database as an empty store. Update active profiles to the new revision 2 definitions and follow the [explicit offline conversion procedure](docs/cnsa2.md#existing-data-and-profile-migration). The production image excludes the legacy cipher and migration executable.

Run migration tests with `cargo test --all-features --locked`; the normal build excludes the legacy conversion dependency.

## Customer privacy modes

Use `document-signing-private` for locally computed SHA-384 digests and the dedicated `sign-digest` / `verify-digest` APIs. Use `local-encryption` for customer-side AES with service-held KEM keys, or register a customer-owned public key under `customer-held-kem` with `/v1/keys/register-public`. Key metadata reports the pinned data policy and custody. The original `document-signing` message API remains available for customers that permit message transfer.

A restricted tenant should use the allowlist in `config/privacy-client.example.json`; never rely only on an SDK toggle. For older development configurations, add the new profile definitions and grant only the intended new profile IDs/operations explicitly. Existing caller permissions are not broadened automatically. The [SDK contract](docs/customer-data-boundaries.md) explains the exact requests, digest-statement byte format, golden vectors, and what the customer assurance can cover. Packaged multi-language SDKs are not part of this change.

## Profiles name complete configurations

`document-signing-private` and `document-signing-private-sha512` are independent named configurations for SHA-384 + ML-DSA-87 and SHA-512 + ML-DSA-87. Names may be arbitrary business names; algorithms come from the configuration fields. SDKs receive the entire pinned definition in `profile_configuration` and must follow it. See [named algorithm combinations](docs/profiles.md#named-algorithm-combinations). Adding another supported named configuration does not change `/v1` or existing keys.

## Named encryption suites

Choose `encryption-standard` for ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM, `encryption-sha512` for HKDF-SHA-512, or `customer-encryption-sha512` for the latter combination with customer-held KEM keys. SDKs receive the pinned configuration and encryption parameter requirements; AES and KDF execution remain local. Existing KEM-only profiles are unchanged. [Encryption profile contract](docs/encryption-profiles.md).

## Sealed startup and cleanup

Every start/restart begins sealed, with customer endpoints returning `503 sealed` until a separately authenticated operator unseals through a private Unix socket. Reseal and graceful shutdown drain private workers and zeroize/remove the managed wrapping-key allocation. Controlled worker panics fault-seal and require restart. Abrupt crashes, aborts, SIGKILL/OOM, and power loss cannot guarantee cleanup; dump prevention and memory locking remain required. [Operator API and full lifecycle contract](docs/sealing.md) · [Private operator OpenAPI](docs/operator-openapi.json).

Linux production startup also installs an inherited seccomp execution filter: no new programs or child processes, with ordinary worker threads retained. Installation failure stops startup. See [execution confinement](docs/security.md#single-service-execution-confinement) for supported architectures, testing and Docker-administrator boundaries.

## License

This project is licensed under the [Elastic License 2.0 (ELv2)](LICENSE), a source-available license. It permits internal use and modification, subject to its terms, and prohibits providing the software to third parties as a hosted or managed service that exposes a substantial set of its features or functionality. Third-party dependencies remain subject to their respective licenses.
