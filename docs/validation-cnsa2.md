# CNSA algorithm-alignment baseline validation — 10 December 2026

Historical evidence before customer data-boundary API support. Current results are in validation.md.

This records local implementation evidence. **Formal CNSA 2.0 compliance and cryptographic module validation are not established.** See [cnsa2.md](cnsa2.md) for the owning NSA guidance, requirements matrix, and outstanding qualification evidence. No customer or production credentials were used.

| Check | Observed result |
|---|---|
| Formatting and lint | `cargo fmt --check` and `cargo clippy --all-targets --all-features --locked -- -D warnings` passed |
| Default feature set | Minimal server suite passed, with no legacy cipher in its normal dependency graph |
| Full feature set | Includes offline converter: 2 AES/envelope unit tests, 17 security/lifecycle tests, 2 NIST-vector tests, and 2 migration tests passed |
| NIST key generation | Byte-for-byte public and private output matches 25 ML-KEM-1024 and 25 ML-DSA-87 examples from NIST ACVP-Server; fixture provenance is retained |
| AES-GCM | NIST all-zero AES-256-GCM example, AAD/cipher/key/nonce tampering, lifetime usage limit, empty-store key verification, and authenticated storage readback passed |
| Independent interop | Both opt-in tests passed with OpenSSL 3.6.2: ML-DSA-87 with non-empty context verified by OpenSSL; OpenSSL ML-KEM-1024 encapsulation decapsulated by Rust |
| Algorithm policy | Legacy active/default and explicit revision selection rejected; archived keys cannot perform crypto operations and can be explicitly rotated without rewriting identity |
| Offline conversion | Original database bytes, historical profile definition, key ID, disabled state, and prior audit events preserved; wrong/reused wrapping keys and existing destination rejected; destination authenticated readback passed |
| Dependency audit | cargo-audit 0.23.0 reports no known vulnerabilities and no warnings with the current lockfile |

The RustSec scan used database commit `94bf588e60c2b4779286058de56a44d65725d6ec` (updated 9 December 2026). This includes optional conversion dependencies. A clean advisory scan is not proof of absence of vulnerabilities.

Container build, image inspection, and runtime smoke checks passed for the final source: This platform is Docker Desktop's Linux ARM64 VM; x86-64 and actual production-host LSM/crash-collector behavior are not established. The supplied deployment remains a single-process software key service with a trusted local socket and no network listener. No FIPS/NIAP/CSfC certificate is asserted.

The earlier non-CNSA implementation's evidence is preserved in [validation-initial.md](validation-initial.md) and must not be used as proof for the updated source/image.

## Final container evidence

- Tags: `pqc-service:cnsa2` and `pqc-service:local`.
- Image ID: `sha256:482295e5816a7d00320fc6ef19b14bc1ce8478b3b01054e23d95b08ec434d9a3`.
- Linux architecture: `arm64`; the daemon reports 2,153,178 bytes of image content and the extracted static executable is 3,886,944 bytes.
- Final filesystem layer contains only `pqc-service`; the ELF has no interpreter requirement. Neither the offline conversion binary nor its legacy cipher dependency is in the normal server build.
- Actual socket API tests passed for ML-DSA-87 signing/verification, ML-KEM-1024 encapsulation/decapsulation, authentication, suite discovery, and revision-2 key persistence through restart.
- Runtime inspection confirmed UID/GID 65532, read-only root, no networking or published ports, zero effective capabilities, no-new-privileges, seccomp filter mode 2, and nonzero locked memory.
- Starting the final image with a zero memory-lock limit exited with failure before loading configuration.
- `docker compose -f deploy/compose.yaml config --quiet` passed.
- The smoke test removed its uniquely named containers and volume. The local image tags now select the CNSA-aligned build; no service is left running by this validation.

The generated development configurations were updated only in their registry definitions/active mappings. Existing development credentials and filesystem paths were preserved. No populated local database was migrated automatically. The separate offline converter was tested against synthetic authenticated legacy records; no real customer store was converted.
