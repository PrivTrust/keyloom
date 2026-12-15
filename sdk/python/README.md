# Python SDK

From the repository root: `python3 -m pip install -e sdk/python` (Python 3.10+).

```python
from pathlib import Path
from keyloom import Client

client = Client(
    "http://localhost",
    token=Path("local/secrets/client-token").read_text(),
    unix_socket=str(Path("local/run/api.sock").resolve()),
)
key = client.create_key("document-signing-private-sha512", profile_revision=1)
signature = client.sign_document(key, b"document remains local")
assert client.verify_document(key, b"document remains local", signature)
```

Use the configured customer socket path. For a TLS gateway, omit `unix_socket` and use its HTTPS URL. `APIError` has `status` and sanitized `code`; `ProtocolError` means unsupported or inconsistent protocol data. Responses/key metadata are Python dictionaries. See the [shared guide](../README.md) for encryption examples, explicit message-signing opt-in, custody, provisional-format limits and testing. API clients are stateless per request; caller-owned metadata must not be mutated while shared between threads.

Use `with Client(...) as client:` or call `client.close()` to release pooled sockets. A shared client supports up to eight in-flight requests; additional callers wait within their request deadline. Idle connections are checked before reuse. `timeout` is an overall request deadline covering queueing, headers and body. Decryption requires `expected_aad` from trusted application context. Python cryptography 51.0.1+ is required; CI audits dependencies.

See [concurrency and async integration](../async.md) for bounded execution and cancellation guidance.
