# Initial implementation validation — 10 December 2026

Historical record predating CNSA 2.0 alignment. The current source and image are documented in validation.md.

This is implementation evidence, not production acceptance. No customer deployment or production credentials were used.

| Check | Result |
|---|---|
| Formatting | `cargo fmt --check` passed |
| Static lint | `cargo clippy --all-targets --locked -- -D warnings` passed |
| Integration/security suite | 12 tests passed; 2 optional interop tests are ignored by the default command |
| Independent interop | Both optional tests passed explicitly with OpenSSL 3.6.2: Rust ML-DSA signature/context verified by OpenSSL, and OpenSSL ML-KEM encapsulation decapsulated by Rust |
| Dependency audit | `cargo-audit` 0.23.0: zero known vulnerabilities and no warnings after upgrading rusqlite to 0.41.1 / libsqlite3-sys to 0.39.1 |
| Container build | ARM64 Linux release build passed with the pinned Rust 1.93 Alpine builder |
| Image contents | Final layer contains only `pqc-service`; ELF has no interpreter/dynamic-loader requirement |
| Runtime smoke | Real authenticated HTTP over Unix socket; ML-DSA sign/verify, ML-KEM roundtrip, restart/key persistence passed |
| Runtime isolation | Non-root 65532, read-only root, no network/ports, zero effective capabilities, no-new-privileges and seccomp mode 2 verified |
| Memory policy | Positive locked-memory report after startup; starting with memlock limit 0 fails before configuration is read |

Validated local image ID: `sha256:d6a3f7ea05112108edf1048cb022eec79198bd67ed43d97c27b0e4d0281a4360`. The Docker daemon reports 2,125,724 bytes of image content; the extracted static executable is 3,821,408 bytes. Tests ran through Docker Desktop's Linux ARM64 VM, not a production host. x86-64 builds and target-host LSM/crash-collector behavior remain unverified.

The smoke script cleans up its uniquely named test containers and volume. The built image and generated `local/` development layout remain available. Generated credentials are ignored by the workspace's .gitignore, are absent from the image build context, and must not be reused for production.

The dependency scan used RustSec database commit `94bf588e60c2b4779286058de56a44d65725d6ec` (updated 9 December 2026). The initial scan found RUSTSEC-2026-0459 in libsqlite3-sys 0.35.0; that dependency was upgraded before final validation. A clean advisory scan is not proof that dependencies contain no vulnerabilities.

Remaining acceptance work is listed in [security.md](security.md).
