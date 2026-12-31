# Immutable profile fingerprints

Status: implemented and engineering-qualified. Focused persistence/history,
tampering, migration and real three-node snapshot checks passed, followed by
fresh native/Linux full suites, strict lint on both platforms and both hardened
six-SDK matrices.

## Stored representation

The `profiles` table stores only `id`, `revision` and `definition_sha384`. The
fingerprint is lowercase SHA-384 over the UTF-8 JSON encoding of:

```text
["keyloom:profile-definition:v1", <typed Profile>]
```

The typed profile includes every immutable field, including an explicit
description, protocol context, operations, limits, algorithm and configured
optional policies. Operation sets have stable ordering; absent optional fields
are omitted. Input object order and insignificant input whitespace do not affect
the typed representation. A fixed digest vector guards persistence encoding
against accidental changes. Future profile extensions must preserve historical
encoding; changing an existing definition requires a new profile revision.

Operator-authored usage guidance and active-revision selection remain separate
from the immutable definition. They are not silently folded into a different
profile revision by this representation.

## Startup and history

Startup verifies the signed logical state, then compares each stored fingerprint
with its exact configured profile. Same-revision substitution is rejected,
including a changed description. All historical definitions must remain in
trusted configuration, even when a newer revision becomes active. Existing keys
continue to carry their original full profile inside encrypted key metadata and
retain their original private material and cryptographic behavior. Treat the
complete historical configuration as required recovery material; the fingerprint
table cannot reconstruct lost definitions.

The HTTP profile catalog and SDK contracts are unchanged. Authorized callers
still receive descriptions and selection guidance from trusted runtime
configuration. This change removes a redundant persisted copy; it does not remove
that information from the configuration or from authorized API responses.

## Confidentiality boundary

Full definition JSON is no longer inserted into SQLite, expanded replicated SQL,
Raft log entries or database snapshots through the profile table. Key records
continue to encrypt their complete metadata, including their historical profile.
Marker checks exercise an actual key insertion, replication and real snapshot
production on all three nodes. Journals and retained artifacts are checked where
present.

Profile identifiers, revisions and fingerprints remain visible. Fingerprints
are correlatable and can be compared with known candidate definitions. They are
not encrypted definitions or a formal zero-knowledge mechanism. Tenant/key routing
identifiers, lifecycle flags and other disclosed state have their own remaining
requirements in [the visibility inventory](visible-state.md).

## Development storage change

This is a breaking application schema change. Earlier tables containing a
plaintext `definition` column are rejected without reinterpretation or automatic
rewriting. Provision fresh disposable development database and Raft directories;
never discard a real key store as an automatic troubleshooting step. The peer
manifest already binds the exact schema digest, so mixed application schemas
cannot form a silently compatible cluster.

The explicitly invoked legacy converter still reads the legacy source's full
profile JSON to validate historical definitions. Its destination uses the new
fingerprint table. It is not a converter for modern hierarchical databases.

## Reproducible verification

Run the `profile_persistence` integration tests for both storage ciphers,
`profile::definition_digest_tests`, the replicated profile-marker snapshot test,
existing live-state/history/migration tests, and the full service/SDK gates in
[QA handoff](qa-handoff.md). Signed table tampering must still fail comparison
against trusted configuration; unsigned tampering must fail state verification.
Missing historical configuration and failed startup must not rewrite the store.
Current platform outcomes are recorded in [validation evidence](validation.md).
