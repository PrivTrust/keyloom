# Keyloom

**Crypto agility for a changing world.**

Keyloom is a Privtrust project that helps organizations adopt, operate and migrate cryptography through a consistent API and customer SDKs. Its goal is to make secure cryptographic choices easier to introduce and easier to change as algorithms, standards and application needs evolve.

In the AI era, organizations are creating and exchanging more sensitive information while planning for evolving threats, including quantum computing. Cryptography needs a lifecycle: selecting appropriate algorithms, protecting keys, updating policies and migrating applications without repeatedly rebuilding integrations. Keyloom brings these concerns together through named cryptographic profiles, explicit key lifecycle controls and a hardened service runtime.

## What you can do with Keyloom

- Sign and verify using post-quantum signatures, with a choice of local document hashing or explicitly permitted message submission.
- Keep document encryption and decryption on customer systems while using the service for key encapsulation workflows.
- Define multiple cryptographic profiles for different customers, applications and data-handling requirements.
- Introduce supported algorithm combinations and policies without changing the API version.
- Roll out new profiles and rotate keys deliberately while preserving the meaning of existing keys and records.
- Integrate through Python, TypeScript, Go, Rust or Java SDKs, including WebAssembly bindings for Rust local cryptography.

Keyloom is source-available under the [Elastic License 2.0](LICENSE). The current algorithms align with selected CNSA 2.0 algorithm choices; this does **not** establish CNSA qualification, FIPS module validation or other product certification. See [CNSA 2.0 scope](docs/cnsa2.md).

## Architecture

Keyloom separates application integration, cryptographic policy and key operations. The Rust service exposes a versioned HTTP/JSON API over a Unix-domain socket. A separate private operator socket controls sealing and unsealing.

```mermaid
flowchart LR
    App[Customer application] --> SDK[Customer SDK]
    SDK --> Local[Local hashing and authenticated encryption]
    SDK --> API[Versioned API over Unix socket]
    API --> Profiles[Profile and authorization checks]
    Profiles --> Crypto[Cryptographic operations]
    Crypto --> Keys[Encrypted key storage]
    Operator[Operator on private socket] --> Seal[Seal and unseal controls]
    Seal --> Crypto
```

Normal cryptographic operations can run concurrently. Shared lifecycle admission and bounded key locks coordinate key use with rotation, disable and deletion; sealing and unsealing take exclusive access after active work drains. Storage and audit writes remain serialized.

The service has no native TCP listener. A deployment that needs remote access supplies a separately secured gateway. Browser use requires an HTTPS gateway with appropriate authentication and CORS controls; the WebAssembly package does not expose the Unix socket directly to browsers.

### Profiles: algorithm choices and policy together

A profile is a named configuration describing how a cryptographic operation should work. It can specify the primary algorithm, digest, KDF and cipher where applicable, along with purpose/context, permitted operations, data-handling policy, key custody and limits. Profile names are identifiers; the service uses their configured definitions rather than inferring algorithms from their names.

For example, the supplied profiles include:

| Profile | Composition or purpose |
| --- | --- |
| `document-signing-private` | Local SHA-384 digest with ML-DSA-87 signing |
| `document-signing-private-sha512` | Local SHA-512 digest with ML-DSA-87 signing |
| `document-signing` | Explicit original-message signing workflow |
| `encryption-aes-sha384` | ML-KEM-1024, HKDF-SHA-384 and local AES-256-GCM |
| `encryption-chacha20-poly1305-sha384` | ML-KEM-1024, HKDF-SHA-384 and local ChaCha20-Poly1305 |
| `encryption-aes-sha512` | ML-KEM-1024, HKDF-SHA-512 and local AES-256-GCM |
| `customer-encryption-aes-sha512` | AES-256-GCM with HKDF-SHA-512 and customer-held KEM private keys |
| `encryption-chacha20-poly1305-sha512` | ML-KEM-1024, HKDF-SHA-512 and local ChaCha20-Poly1305 |
| `customer-encryption-chacha20-poly1305-sha512` | ChaCha20-Poly1305 with HKDF-SHA-512 and customer-held KEM private keys |

`GET /v1/profiles` exposes descriptions and per-revision usage guidance for caller-allowed profiles. See the [selection guide](docs/encryption-profiles.md) for general encryption, financial policy and long-term retention considerations.

The explicit encryption names replace earlier pre-release names without aliases; update application configuration and caller grants together.

Digest signing uses a purpose-bound statement signed with pure ML-DSA; it is not the standardized HashML-DSA construction. See [profiles](docs/profiles.md) and [encryption profiles](docs/encryption-profiles.md) for exact definitions and restrictions.

### API versions and cryptographic migration

The API major version, profile identity and immutable profile revision are independent. A key is pinned to its selected profile revision when created. Changing the active default affects new keys; it does not silently change existing keys.

New profiles or revisions that combine already supported algorithms and policies can be introduced through configuration and a restart, without rebuilding Rust or incrementing the API version. Recorded profile definitions cannot be edited or removed. Key rotation creates a new key identifier with an explicit replacement relationship.

This supports a staged migration: introduce a new profile, create replacement keys, update applications and migrate affected data, then retire old usage according to policy. Re-encrypting or re-signing existing application data remains an application migration task; changing a default does not perform that migration automatically.

Adding a genuinely new algorithm requires implementation and validation, with API, storage and SDK changes where needed. Configuration is a way to compose supported capabilities, not to load arbitrary cryptography. See [profile evolution](docs/profiles.md) and [migration guidance](docs/cnsa2.md).

## Customer data stays under customer control

Different customers need different data boundaries. Profiles and authorization rules let deployments select the workflows they permit.

**Private signing:** SDK helpers hash documents locally and submit a digest for signing or verification. Original-message signing is a separate, explicitly enabled workflow subject to server policy and authorization.

**Local encryption:** SDK helpers perform profile-selected AES-256-GCM or ChaCha20-Poly1305 encryption and decryption on customer systems. The service handles KEM operations; there is no bulk document encryption endpoint requiring document plaintext or derived encryption keys to be uploaded.

**Key custody:** Managed keys support service-side operations. Customer-held KEM profiles register public keys without importing private keys, and service-side decapsulation is forbidden for those keys. Fully local KEM key generation and decapsulation require a customer-selected cryptographic provider; the SDKs do not bundle that provider.

Keeping plaintext local does not mean the service has no access to keying material. Server-side encapsulation produces a shared secret known to the service; with the corresponding encrypted packet, that secret can enable decryption. Choose the custody and execution model according to the required trust boundary.

Local decryption requires trusted expected additional authenticated data (AAD), supplied independently of the packet. Application authorization must also address replay and version handling. The custom `keyloom-local-aes-v1` and `keyloom-local-chacha20poly1305-v1` envelopes remain provisional pending independent cryptographic and protocol review.

Read [customer data boundaries](docs/customer-data-boundaries.md) and the [SDK protocol](sdk/protocol.md) before selecting a workflow.

## Hardened deployment and key protection

The production Docker image uses a static Rust binary in a minimal `scratch` image containing the service and license. It has no shell, package manager, SDKs or operator CLI, and runs as a non-root user.

The supplied Compose configuration adds a read-only root filesystem, no container network or published ports, dropped Linux capabilities, no-new-privileges, resource limits and Docker's default seccomp policy. Customer and operator sockets use restrictive permissions, separate directories and independent credentials.

On supported Linux systems, the service also installs an inherited execution filter that denies executing new programs and creating processes while permitting required worker threads. This reduces what a compromised service process can launch. It cannot prevent the host or Docker owner from inspecting the container or starting independent processes.

### Sealed startup and memory protection

Every restart begins sealed. The wrapping-key file is not mounted into the service container. An operator must explicitly initialize or unseal it through the private operator socket before protected operations become available.

Production startup requires Linux memory protections: core dumps are disabled, the process is marked non-dumpable, and current and future memory are locked. If mandatory protection setup fails, startup fails.

Resealing and graceful shutdown stop admission of private operations, drain active operations and zeroize the managed wrapping-key allocation in place. A guarded worker panic triggers fault sealing and requires a restart. These controls cannot guarantee erasure after abrupt termination, an OOM kill, kernel failure or power loss, nor erase every temporary copy made by libraries, compilers or registers.

Container hardening complements host security and access control. See [security architecture](docs/security.md), [sealing and operator procedures](docs/sealing.md) and the [deployment configuration](deploy/compose.yaml) for requirements and limitations.

## SDKs and API documentation

The SDKs provide service clients and local cryptographic helpers. Packages are currently available as source in this repository.

| Language | Documentation |
| --- | --- |
| Python | [Python SDK](sdk/python/README.md) |
| TypeScript / Node.js | [TypeScript SDK](sdk/typescript/README.md) |
| Go | [Go SDK](sdk/go/README.md) |
| Rust | [Rust SDK](sdk/rust/README.md) |
| Java | [Java SDK](sdk/java/README.md) |
| WebAssembly | [Rust WebAssembly build and browser integration](sdk/rust/wasm/README.md) |

Start with the [SDK overview](sdk/README.md) and [async/concurrency integration guide](sdk/async.md). The service contract is documented in the [API guide](docs/api.md), [customer OpenAPI specification](docs/openapi.json) and [operator OpenAPI specification](docs/operator-openapi.json).

## Build and run locally

Use Rust 1.93 or later and a C compiler for bundled SQLite. CI validates Rust 1.93.1. Linux is required for production runtime protections; the explicit development mode supports local development without mandatory memory protection.

From the repository root:

```sh
cargo test --locked
cargo run --example init --locked
cargo run --locked -- local/config.dev.json --insecure-development
```

The initializer creates random local credentials and a development layout under `local/`; it refuses to overwrite existing files. The customer socket is `local/run/api.sock`. The service starts sealed.

In another terminal, build the operator CLI and initialize/unseal the local service:

```sh
cargo build --locked --features operator-cli --bin pqc-control
target/debug/pqc-control status local/operator.json --insecure-development
target/debug/pqc-control unseal local/operator.json local/secrets/wrapping-key --initialize --insecure-development
```

For subsequent unseals, omit `--initialize`. To seal again:

```sh
target/debug/pqc-control seal local/operator.json --insecure-development
```

Use the [SDK quickstarts](sdk/README.md) to connect. Development mode is for local development only; it is not a production deployment configuration.

### Build the production container

```sh
docker build -t pqc-service:local .
```

Before starting the supplied Compose deployment, provision its configuration, credentials and socket/storage directories with the required ownership and permissions. The development initializer's layout is not a production provisioning procedure. Follow the [Compose provisioning and permissions](docs/sealing.md#compose-provisioning-and-permissions) instructions and [security guide](docs/security.md), then start:

```sh
docker compose -f deploy/compose.yaml up -d
```

The container remains sealed until explicitly unsealed by an operator. Remote access, when required, needs a separately deployed secure gateway.

## Contribute and extend Keyloom

Contributions should help make cryptographic changes predictable, compatible and reviewable. Start with an issue or proposal describing the customer use case, trust boundary and migration implications. External contributors can fork the repository and submit a pull request from a feature branch.

The main areas are:

- `src/`: service implementation, including cryptographic operations, profile validation, authorization, storage and runtime protection.
- `sdk/`: the five language SDKs, shared protocol documentation and integration tests. Rust local cryptography also supplies the WebAssembly bindings.
- `docs/`: API contracts, deployment guidance and security design.
- `deploy/`: container runtime configuration.

For a new composition of supported algorithms, add a new immutable profile or revision and appropriate grants, test the permitted and forbidden operations, and document deployment and migration. Preserve existing recorded definitions.

For a new primitive, extend the cryptographic implementation and typed profile validation, then assess key storage, metadata, wire formats and compatibility. Update affected API contracts, all relevant SDKs and shared test vectors. Include interoperability, invalid-input and boundary tests, and obtain cryptographic review before making it an active default. Never silently fall back to a weaker algorithm.

Run the service checks before submitting a pull request, using CI's Rust toolchain for matching lint results:

```sh
cargo fmt --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked -- --test-threads=2
```

For changes spanning SDKs, the integration-test image runs all five language clients against the service:

```sh
docker build -f sdk/tests/Dockerfile -t keyloom-sdk-tests:local .
docker run --rm --network none keyloom-sdk-tests:local
```

This test image contains development tools and is separate from the hardened production image. See [SDK validation](sdk/validation.md), [service validation](docs/validation.md) and the [WebAssembly instructions](sdk/rust/wasm/README.md) for further checks. Use generated development credentials and public test fixtures; do not include real keys, credentials or customer data in contributions.

## License

Keyloom is licensed under the [Elastic License 2.0](LICENSE), a source-available license with restrictions, including on providing the software as a hosted or managed service. Review the license before distributing or offering a service based on Keyloom. Dependencies retain their respective licenses.
