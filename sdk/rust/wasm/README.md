# Rust SDK → WebAssembly

The Rust SDK builds for `wasm32-unknown-unknown`, with generated JavaScript/TypeScript bindings. The same Rust code implements local SHA-384/SHA-512 hashing, digest-statement construction/checking, HKDF and profile-selected AES-256-GCM or ChaCha20-Poly1305 on native and WASM targets. Its native blocking HTTP/Unix client is target-gated out of WASM. The [Fetch adapter](client.mjs) provides the 13 customer API operations and document helpers in a browser.

The cryptographic service remains a native server: Unix sockets, SQLite, process confinement, memory locking and operator unseal are OS-dependent. No operator API or storage wrapping key is added to browser code. Local ML-KEM key generation and offline ML-DSA verification remain outside SDK 0.1.0; the browser adapter uses the same server KEM and digest-verification workflows as the native clients.

## Build

Use Rust 1.93+ through rustup and the matching pinned wasm-bindgen CLI:

```sh
cargo install wasm-bindgen-cli --version 0.2.130 --locked
sh sdk/rust/wasm/build.sh
```

The script installs the WASM target, builds the locked Rust crate in release mode, generates web-target bindings, and copies ELv2 into `sdk/rust/wasm/pkg/`. Outputs include `keyloom_sdk_bg.wasm`, `keyloom_sdk.js` and TypeScript declarations. Generated artifacts are ignored by Git; they are reproducible build outputs, not externally published packages. A Rust installation without rustup/target standard libraries needs the equivalent target installed separately.

To compile only the WASM binary without generating JavaScript:

```sh
rustup target add wasm32-unknown-unknown
cargo build --manifest-path sdk/rust/Cargo.toml --target wasm32-unknown-unknown --release --locked
```

## Browser use

Serve `client.mjs` and `pkg/` together from your trusted application, retaining the license. Serve `.wasm` as `application/wasm`. Await initialization before calling local Rust crypto functions:

```javascript
import { init, BrowserClient, wasm } from './client.mjs';

// These values come from your application, not a public embedded credential.
export async function signFile(apiURL, customerToken, pinnedKey, file) {
  await init();
  const client = new BrowserClient(apiURL, { token: customerToken });
  const bytes = new Uint8Array(await file.arrayBuffer());
  // Only the selected SHA-384/SHA-512 digest is submitted to the service.
  return client.signDocument(pinnedKey, bytes);
}

export async function encryptFile(apiURL, customerToken, pinnedEncryptionKey, file) {
  if (file.size > 16 * 1024 * 1024) throw new Error('Object exceeds SDK limit');
  await init();
  const client = new BrowserClient(apiURL, { token: customerToken });
  return client.encryptDocument(pinnedEncryptionKey,
    new Uint8Array(await file.arrayBuffer()), new TextEncoder().encode('invoice:123'));
}
```

The local encryption packet retains the existing [provisional protocol/review gate](../../protocol.md); WebAssembly does not change its custody or qualification limits. Server encapsulation knows the shared secret. The generated module also exposes `validateKey`, `hashDocument`, `signingInput`, `checkSignature`, `checkOperation`, `deriveKey`, `encryptionHeader`, `encryptLocal` `checkExpectedAAD` and `decryptLocal` directly. Metadata/envelopes are JSON strings; document/digest/secret inputs and binary outputs are `Uint8Array`. Signature checking reconstructs the statement; cryptographic verification is performed by the service when using `verifyDocument`.

Browser requests require a customer-controlled **HTTPS gateway** in front of the service's Unix socket. Configure explicit allowed origins, `Authorization`/`Content-Type`, and GET/POST/DELETE/OPTIONS handling. No gateway/CORS server is implemented by this SDK. Fetch uses bearer authorization with cookies omitted, refuses redirects, bounds JSON responses, and enforces an abort deadline. HTTP-over-TCP is available only through an explicit development opt-in. A timeout does not prove that a mutation failed; do not automatically retry it. Raw message signing/verification requires `allowMessageSigning: true`; document helpers keep plaintext local.

Use runtime customer credentials; do not place operator credentials, wrapping keys or static bearer tokens in publicly distributed bundles. Pin/authenticate initial key metadata in your application. Page scripts/extensions can access customer data and credentials; deploy vetted scripts and an appropriate CSP. This implementation uses browser `crypto.getRandomValues` for fresh salt/nonce material and fails on randomness errors. Browser/WASM memory has no native mlock/seccomp guarantees and cannot promise complete erasure of JavaScript/WASM copies. File helpers buffer data in memory; no streaming interface is implied.

## Local demo and tests

After building:

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory sdk/rust/wasm
# Open http://127.0.0.1:8080/example.html
```

The demo hashes a selected file locally and makes no API request. Its key metadata is a public example, not a real registered signing key.

```sh
npm ci --prefix sdk/rust/wasm --ignore-scripts
npm test --prefix sdk/rust/wasm
(cd sdk/rust/wasm && npx playwright install chromium)
npm run test:browser --prefix sdk/rust/wasm
```

The Node tests execute the generated WASM and golden vectors, check tamper rejection, and exercise the Fetch adapter against an HTTP test fixture. The Playwright test runs the actual module in Chromium, checks both digest/KDF/encryption choices and browser randomness, and hashes a selected file without an upload. `KEYLOOM_CHROMIUM_EXECUTABLE` may point to an existing test Chromium executable. A separate CI job builds WASM and runs both suites. Native SDK tests continue independently.

## Checked input and error boundary

All binary WASM inputs must be `Uint8Array`; Node `Buffer` also satisfies this type. `ArrayBuffer`, strings, other typed arrays and missing inputs are rejected with a JavaScript `Error`, rather than coerced into empty or zero bytes. Use `new Uint8Array(await file.arrayBuffer())` or `TextEncoder`. Browser-client document helpers normalize WASM failures to `ProtocolError`. Decryption requires an explicit expected AAD byte array before any decapsulation request.

The library dependency permits compatible wasm-bindgen updates. This repository’s lockfile and CLI guard pin its reproducible build to 0.2.130; downstream WASM applications must match their CLI to their own resolved lockfile.

For responsive large-document processing, initialize the module and browser client in a Web Worker. See [concurrency and async integration](../../async.md) for ownership, backpressure and cancellation limits.

The shared [live interoperability matrix](../../tests/run_live.py) also includes
WASM as a sixth participant. It loads the generated module under Node and uses
the public Fetch adapter through an inspected loopback HTTP bridge to the real
service. It produces and consumes both signature digest choices and all four
AES/ChaCha encryption profiles, exercises customer API operations, and checks
sealed-state errors. This complements the Chromium tests; it does not qualify
a production browser TLS/CORS gateway.
