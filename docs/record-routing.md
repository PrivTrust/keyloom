# Protected record routing

Status: implemented and engineering-qualified; see [validation](validation.md). This is
a breaking development schema. Initialize fresh disposable storage explicitly;
the service does not migrate or discard existing databases automatically.

Customer APIs keep their existing tenant and key identifiers. SQLite stores
48-byte HMAC-SHA384 locators in the `tenant` and `id` columns instead of those
strings. A separate hierarchy index key authenticates length-prefixed inputs,
with distinct tenant, tenant-scoped key and public-key domains. Database identity
and storage version are bound into each purpose context.

Protected-record-v2 encrypts the real identifiers, full key metadata, private
material and lifecycle state together. Enabled and disabled states use validated
single-digit values inside the encrypted payload, avoiding the direct one-byte
size difference of JSON booleans. Opening verifies the AEAD context, recomputed
locators and public-key index before returning a record. The keyed inventory and
signed logical state detect deletion and unauthorized mutation.

Storage rotation changes every locator and public-key tag with the new index
key. Local traversal uses stable SQLite rowids so changed tag ordering cannot
skip or revisit rows. Replicated mutations select by authenticated old locators
and storage version, never by local rowid. New records, inventory and keyring
commit together. Rekeying the unseal key preserves the storage/index keys and
therefore preserves locators.

This does not conceal tenant grouping, row counts, ciphertext lengths, lookup
and update patterns or correlations within a storage version. Profile identifiers
and other bootstrap fields have separate visibility rules. A complete replay of
an old valid installation needs an independent checkpoint to detect. Host memory,
trusted configuration, old backups and privileged host access remain separate
boundaries. See [visible state](visible-state.md) and [validation](validation.md).

## Reproducing focused checks

Run from the repository root with the supported Rust toolchain and `protoc`:

```sh
cargo test --all-features scoped_routing_rotates_every_row_preserves_rekey_and_survives_restart
cargo test --all-features --test storage_hierarchy
cargo test --all-features profile_definition_markers_are_absent_from_replicated_sql_logs_and_real_snapshots
cargo test --all-features snapshots_catch_up_a_disconnected_replica_and_retire_old_key_material
```

The first test covers both ciphers, 24 records across three tenants, scoped
lookup domains, fixed-size routing tags, rekey stability, rotation failure
rollback, all-row rotation, restart and deletion. The hierarchy suite checks
equal enabled/disabled ciphertext lengths and substituted or corrupted state.
The marker test scans actual three-node state/log/journal/snapshot artifacts,
including tenant/key and profile markers. The recovery test deliberately gives
replicas different local rowids before rekey and storage rotation. Full native,
Linux and both hardened six-SDK runs are required for the checkpoint in
`validation.md`; these focused tests alone do not establish release readiness.
