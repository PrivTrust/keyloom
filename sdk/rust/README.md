# Rust SDK

Rust 1.93+. Add a local dependency to your application:

```toml
[dependencies]
keyloom-sdk = { path = "/absolute/path/to/keyloom/sdk/rust" }
```

```rust,no_run
use keyloom_sdk::{Client, Options};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new("http://localhost",
        std::fs::read_to_string("local/secrets/client-token")?,
        Options { unix_socket: Some("/absolute/path/to/keyloom/local/run/api.sock".into()),
                  ..Options::default() })?;
    let key = client.create_key("document-signing-private-sha512", Some(1))?;
    let signature = client.sign_document(&key, b"document remains local")?;
    assert!(client.verify_document(&key, b"document remains local", &signature)?);
    Ok(())
}
```

This client is blocking: use outside an async runtime or in a blocking worker. Responses use `serde_json::Value` for additive API metadata; document helpers validate the cryptographic configuration at runtime. `Error::Api` carries a status and sanitized code; `Error::Protocol` rejects malformed/unsupported data. Omit `unix_socket` and use HTTPS for a gateway. See the [shared guide](../README.md) for local encryption, custody and provisional-format limits. Selected owned key/plaintext buffers use `Zeroizing`; JSON/provider copies are not guaranteed erased.

## WebAssembly and browsers

The same Rust local crypto helpers now compile to WebAssembly, with JavaScript/TypeScript bindings and a browser Fetch adapter. See [build instructions, browser example and tests](wasm/README.md). The native blocking client remains available, with the same explicit expected-AAD contract as the other SDKs.

`decrypt_document` and `decrypt_local` require `expected_aad: &[u8]` from trusted application context. An explicit `b""` acknowledges no application record binding. Transport errors retain sanitized timeout/connect/TLS categories; interrupted response bodies are not classified as malformed cryptographic data.

See [concurrency and async integration](../async.md) for bounded execution and cancellation guidance.
