# Public NIST known-answer examples

`nist-keygen.json` contains the 25 ML-KEM-1024 and 25 ML-DSA-87 key-generation example cases selected from NIST's public `usnistgov/ACVP-Server` example-vector corpus on 10 December 2026. Source URLs, original-file SHA-384 digests, parameter sets, and NIST test-case identifiers are retained in the fixture. The original corpus's `deferred` marker is omitted; seed and expected public/private bytes are unchanged.

These are deliberately public test seeds and keys, not production credentials. The deterministic RNG consuming them exists only in `tests/nist_vectors.rs`. They are available to development/test targets and are not copied into the production image. Passing them is not ACVP/CAVP certification or CMVP module validation and does not cover every cryptographic operation or error path.

`encryption-kdf.json` supplies public fixed-input HKDF-SHA-384/SHA-512 examples independently computed using Python standard-library HMAC Extract/Expand. Rust and OpenSSL check the derived keys. The info bytes are test-only and do not define a production encryption protocol.

The `identity-public-test-key*.pem` files are deliberately public RSA signing
fixtures for the disposable JWT issuer, with corresponding `*.jwks.json` public
keys. They are not deployment credentials and must never be configured in a
production identity policy. Production services receive only trusted public
verification keys, never an issuer signing key.

The identity-public-test-es256/es384 PEM and JWKS files are public disposable
EC issuer fixtures. Never use their private keys as production credentials.

`rfc9964-ml-dsa-87.json` contains the published public ML-DSA-87 JOSE
interoperability example from RFC 9964 Appendix A.1, retrieved from
https://www.rfc-editor.org/rfc/rfc9964.txt. Line wrapping is removed and the
private seed is omitted. Its signature is checked independently of local signing.

The raft-test-node-* certificate/private-key pairs and raft-test-ca.pem are
PUBLIC test identities for disposable Raft groups, valid only as test material.
Never use them for production peer admission or issuer trust. The CA signing
key is not included.

The `raft-five-test-node-1..5` certificate/private-key pairs and
`raft-five-test-ca.pem` provide PUBLIC disposable identities for five-voter
workflow tests. They use P-384 certificates with localhost SANs and client/server
authentication. The CA signing key is not included. Never use these keys or trust
anchors in a deployment; test success is not deployment-certificate validation.
