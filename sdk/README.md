# Keyloom SDKs — 0.1.0

Customer clients for API `/v1`, under ELv2. SDK versions are independent of API versions and immutable profile revisions. These packages are in this repository; they have **not** been published to PyPI, npm, Maven Central, or crates.io.

| Language | Folder | Runtime | Transport |
|---|---|---|---|
| Python | [python](python/) | Python 3.10+ | HTTPS or Unix socket |
| TypeScript / JavaScript | [typescript](typescript/) | Node.js 22+ | HTTPS or Unix socket; no browser build |
| Go | [go](go/) | Go 1.26+ | HTTPS or Unix socket |
| Rust | [rust](rust/) | Rust 1.93+ | Blocking HTTPS or Unix socket |
| Java | [java](java/) | JDK 17+ | HTTPS or Unix socket |
| Rust / WebAssembly | [rust/wasm](rust/wasm/) | Browser with WebAssembly and Web Crypto | HTTPS gateway through Fetch |

Each client provides profile discovery; create/get/rotate/disable/delete; customer public-key registration; digest signing/verification; explicitly opted-in message signing/verification; and encapsulation/decapsulation. Document helpers hash using the key's pinned SHA-384 or SHA-512 configuration. They never send the original document. Document encryption/decryption uses local HKDF and the profile-selected AES-256-GCM or ChaCha20-Poly1305; only KEM ciphertexts/exchanges and operational metadata cross the customer API.

## Choosing an encryption profile

Use the existing profile-discovery method (`profiles()` / `Profiles()`) and inspect
`catalog`. Each entry includes a description, pinned composition and custody,
capabilities, active/available flags, `document_plaintext_received` and optional `usage_guidance` containing
suggested uses, considerations and operational requirements. The plaintext flag
describes original document/message submission; false does not hide metadata,
digests or service-known KEM secrets. Missing advice is
reported as null. Advice is not permission to use a profile and does not change
its pinned cryptographic parameters. The service filters discovery by caller grants.
See [the selection guide](../docs/encryption-profiles.md) for general encryption,
financial-policy and long-term retention decisions.

## Quick start

Follow the linked language README to install from this checkout. Start and explicitly unseal the service with the **separate host operator tool**, then give applications only their customer credential and the customer socket. SDKs have no unseal method and never accept the storage wrapping key or operator credential.

Python example (equivalent examples are in each language folder):

```python
from pathlib import Path
from keyloom import Client

client = Client("http://localhost", token=Path("local/secrets/client-token").read_text(),
                unix_socket=str(Path("local/run/api.sock").resolve()))
# Use your configured socket path. Example deployment uses /run/pqc/api.sock.
key = client.create_key("document-signing-private-sha512", profile_revision=1)
# Pin and retain this returned key metadata; do not substitute a newer default.
signature = client.sign_document(key, Path("document.pdf").read_bytes())
assert client.verify_document(key, Path("document.pdf").read_bytes(), signature)

encryption_key = client.create_key("encryption-aes-sha512", profile_revision=1)
packet = client.encrypt_document(encryption_key, b"customer plaintext", aad=b"invoice:123")
# Persist packet and pinned encryption_key locally. Neither is uploaded by this helper.
assert client.decrypt_document(encryption_key, packet, expected_aad=b"invoice:123") == b"customer plaintext"
```

The last two calls use the provisional application encryption format described in [protocol.md](protocol.md). It is implemented for interoperability testing and integration development; **independent cryptographic/protocol review remains required before production use**. It is not HPKE, CMS, or a certification claim. No streaming/chunked or crash-safe file-writing API is included. One object is bounded to 16 MiB plaintext; application AAD is bounded to 65,535 bytes and stored in clear in the local packet.

Decryption requires trusted expected AAD, even when empty. For example, pass the requested record ID/version rather than reading expected context from the packet. This pre-release function-signature change leaves packet bytes and API `/v1` unchanged.

## Privacy, policy and errors

- Choose a named profile and, when required, an explicit revision approved by your application. Persist/pin trusted key metadata, including the key ID, complete configuration and public-key fingerprint. High-level helpers check the key/operation identities and selected algorithms; they never re-resolve an active profile for an existing key. They do not independently establish that the initial key metadata is trustworthy.
- Digest signatures use pure ML-DSA-87 over `pqc-digest-envelope-v1`, not HashML-DSA or a standard PDF signature. SDKs reconstruct and compare returned signing-input bytes. **`verify_document` asks the service to verify the signature** and sends only digest/signature. There is no bundled offline ML-DSA verifier.
- `sign_message` / `verify_message` (camelCase / PascalCase in other languages) transmit original purpose-bound message bytes. They are disabled unless `allow_message_signing` / `allowMessageSigning` / `AllowMessageSigning` is explicitly enabled. They are separate from the default document helpers. Raw digest methods accept a precomputed digest, leaving policy/size enforcement to the service.
- Managed-key encryption uses server encapsulation; the service knows the shared secret and can recover derived encryption keys if it has the packet. Keeping plaintext local is **not** cryptographic secrecy from the key service. Customer-held public-key registration is supported, but SDKs do not bundle local ML-KEM key generation/decapsulation. A customer-selected provider can supply KEM secrets to local primitives with matching metadata; provider assurance is outside these packages.
- HTTPS validates certificates using the runtime trust store. Unix sockets rely on local filesystem/access controls; use only the customer socket. HTTP over TCP requires an explicit development-only opt-in. Clients do not follow redirects, have request timeouts and bounded JSON responses (1 MiB), and implement no application retry loop. Timeout does not prove an operation failed; creation/rotation/signing may have completed. Transport libraries' internal connection recovery is not an application idempotency guarantee.
- API errors expose a status and sanitized code (`sealed` remains distinguishable); service codes follow the shared error contract. Native transports distinguish timeout/cancellation/connect/TLS failures where available. They do not reflect response bodies, bearer credentials or provider exceptions. No SDK logging/telemetry is installed. Applications must also avoid logging returned shared secrets or confidential digests. Managed runtimes and JSON/base64 strings cannot promise complete memory erasure; Rust/Node/Go/Java cleanup covers only selected owned buffers.
- Unknown crypto choices, inconsistent pinned metadata and legacy KEM-only profiles without explicit encryption parameters fail closed in document helpers. Ordinary unrelated response metadata may be added in API v1. Applications must bound untrusted packet JSON before parsing; the object bound is not a streaming JSON parser limit.

## Build and validation

```sh
python3 -m pip install -e sdk/python
python3 -m unittest discover -s sdk/python/tests -v
npm ci --prefix sdk/typescript
npm test --prefix sdk/typescript
(cd sdk/go && go test ./...)
cargo test --manifest-path sdk/rust/Cargo.toml --locked
mvn -B -f sdk/java/pom.xml test
```

A disposable Linux development image supplies all five runtimes and a real service:

```sh
docker build -f sdk/tests/Dockerfile -t keyloom-sdk-tests:local .
docker run --rm --network none keyloom-sdk-tests:local
```

This image contains development tools; it is **not** the production service image. Its live test starts a temporary sealed service in explicit development mode, unseals with fixture-only operator material, and inspects customer requests through a local Unix proxy. Every language produces both digest choices and both encryption choices; every language verifies/decrypts every producer's output. No real credentials or customer data are used. The fixture and processes are removed afterward. On a machine with all five runtimes installed, build the root service and TypeScript package first, then run `python3 sdk/tests/run_live.py`.

The shared [fixtures](fixtures/) are public deterministic test material. SDK tests match the Rust service's frozen digest vectors, independent HKDF vectors and independently generated local AES and ChaCha20-Poly1305 vectors; they reject altered ciphertext, salt, nonce, context/AAD and profile metadata. See [protocol.md](protocol.md) and [validation.md](validation.md) for scope and remaining gates.

## Concurrency and async applications

See [concurrency and async integration](async.md) for execution models, bounded worker patterns, cancellation semantics and event-loop-safe usage in all five languages and WebAssembly.
