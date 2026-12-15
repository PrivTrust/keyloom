# SDK 0.1.0 validation — 2026-12-14

Scope: Python, TypeScript/Node.js, Go, Rust and Java clients on `feature/clientv1`. This records local source validation, not a registry publication, production deployment, independent protocol review or CNSA/module certification.

## Verified locally

- All five implementations match the existing Rust service's frozen SHA-384/SHA-512 digest-statement vectors, including UTF-8 context byte lengths.
- All five match independently computed RFC 5869 HKDF-SHA-384/SHA-512 vectors and independently generated provisional local AES-GCM packet/header vectors.
- Tests reject altered ciphertext, salt, nonce, AAD, KEM ciphertext, format, key/profile revision and unsupported KDFs; strict base64 and raw-message opt-in guards are exercised. Local encryption round trips use fresh randomness.
- Python, TypeScript, Go and Java transport tests reject default HTTP-over-TCP, do not follow redirects and sanitize error responses; Rust exercises default transport/message/policy guards and real Unix-socket service requests. HTTPS certificate acceptance/rotation, proxies and a real remote gateway were not end-to-end tested.
- A disposable actual Rust service starts sealed, is explicitly initialized/unsealed using fixture-only operator material, and serves SDK requests through an inspecting Unix-socket proxy. No real credentials/customer data are used.
- Every SDK exercised all 13 customer API operations: discovery; key create/get/rotate/disable/delete; public registration; digest sign/verify; explicit opt-in message sign/verify; encapsulate/decapsulate. Customer-held server decapsulation was rejected with 403 in each SDK.
- Each SDK produced signatures and encryption packets for both digest/KDF choices. Every SDK then verified/decrypted all five producers: **50 signature checks + 50 decryption checks**. These signature checks call the real service; they do not establish bundled offline ML-DSA verification.
- The proxy inspected **185 customer requests**, checked allowed request field names and rejected the original document marker/base64 document if submitted. High-level document operations transmitted digests or KEM material only. Separate raw-message tests intentionally sent a public purpose-bound test message after explicit opt-in.
- All five SDKs surfaced the actual service's authenticated `503 sealed` response after manual reseal. The fixture service, Unix proxy, keys and temporary outputs were cleaned up.
- Rust SDK formatting and all-target Clippy passed. Go formatting, tests and vet passed. Python syntax/undefined-name checks passed; TypeScript compiled with strict checking. Java compiled/tests ran targeting JDK 17 on JDK 21. Package/runtime metadata includes ELv2; production service code and dependencies were unchanged.
- Rust SDK dependency audit reported zero known vulnerabilities and no warnings using advisory commit `65a1036c9f9dd0462391d097dc7c0933d33e7e65` (database updated `2026-12-14T16:56:49+01:00`). npm reported no known dependency vulnerabilities during installation. This is point-in-time advisory evidence, not proof of absence of defects.

Linux ARM64 validation used the SDK development image with the current SDK source snapshot copied in and rebuilt before tests, retaining cached toolchain dependencies. The development image is deliberately separate from the hardened production image. The inspection proxy closes responses and supports concurrent SDK connections; its test-only behavior is not a production gateway implementation. Hosted GitHub Actions checks were configured but had not run at the time of this local validation.

Evidence logs from this run:

- `/tmp/keyloom-sdk-current-live2.log`: all five producer/consumer and sealed-state phases plus matrix summary.
- `/tmp/keyloom-all-sdk-build-final.log`: Linux development build and language tests.
- `/tmp/keyloom-rust-clippy-final.log`, `/tmp/keyloom-rust-audit.json`: Rust lint/advisories.
- `/tmp/keyloom-go-tests.log`: Go tests/vet.

## Remaining release gates

The application-specific `keyloom-local-aes-v1` format remains **provisional pending independent cryptographic/protocol review**. No standardized encryption-protocol, replay protection, offline ML-DSA verifier, bundled local ML-KEM provider, production browser-gateway qualification, streaming file API, HSM assurance or complete memory-erasure guarantee is claimed. Minimum runtime versions and non-ARM64 operating environments still need a release matrix beyond the local runtimes tested here. External package registries and Go module tags have not been published. See [README.md](README.md) and [protocol.md](protocol.md) for the exact supported interfaces and custody boundaries.

## WebAssembly extension (2026-12-14)

The Rust SDK now builds a release `wasm32-unknown-unknown` module with wasm-bindgen 0.2.130. Native HTTP/Unix transport is isolated into a native-only module; the existing public native SDK API and shared local cryptography are retained. Native Rust tests and Clippy pass. WASM-target Clippy also passes.

Four Node tests execute the generated web-target module and cover digest/HKDF/AES golden vectors, local fresh-random encryption, tampered packets and sanitized errors. A separate Fetch adapter test fixture checks digest/KEM-only document requests, raw-message opt-in, sealed errors, redirects, deadlines and response-size limits. Real headless Chromium executes the module for both digest/KDF/encryption choices and hashes a selected local file with no upload observed by the local fixture server. These tests do not establish browser-to-production TLS/CORS gateway interoperability; that deployment integration remains open. The prior five-language actual-service matrix above was not repeated for the browser adapter.

Evidence: `/tmp/keyloom-wasm-build-final.log` (release build; the subsequent Clippy command initially lacked its tool component), `/tmp/keyloom-wasm-clippy.log` (successful WASM lint after installing the component), `/tmp/keyloom-wasm-native-tests.log`, `/tmp/keyloom-wasm-native-clippy.log`, `/tmp/keyloom-wasm-node-tests.log`, `/tmp/keyloom-wasm-browser-tests.log`. Chromium required running the isolated local test outside the desktop sandbox because sandboxed browser launch was denied. The separate WASM GitHub Actions job was configured but had not run at the time of this local validation. Generated WASM/JS artifacts are ignored, not committed or published. The service remains native, and the existing provisional encryption-format review gate remains unchanged.
