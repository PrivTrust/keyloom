# Public NIST known-answer examples

`nist-keygen.json` contains the 25 ML-KEM-1024 and 25 ML-DSA-87 key-generation example cases selected from NIST's public `usnistgov/ACVP-Server` example-vector corpus on 10 December 2026. Source URLs, original-file SHA-384 digests, parameter sets, and NIST test-case identifiers are retained in the fixture. The original corpus's `deferred` marker is omitted; seed and expected public/private bytes are unchanged.

These are deliberately public test seeds and keys, not production credentials. The deterministic RNG consuming them exists only in `tests/nist_vectors.rs`. They are available to development/test targets and are not copied into the production image. Passing them is not ACVP/CAVP certification or CMVP module validation and does not cover every cryptographic operation or error path.

`encryption-kdf.json` supplies public fixed-input HKDF-SHA-384/SHA-512 examples independently computed using Python standard-library HMAC Extract/Expand. Rust and OpenSSL check the derived keys. The info bytes are test-only and do not define a production encryption protocol.
