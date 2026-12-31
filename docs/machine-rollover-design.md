# Machine trust rollover

Current guarded format: inspection/installation/witness/capture use version 2,
transformation uses version 4 and artifact preparation uses version 2. Earlier
checkpoint evidence describes its original formats. Guarded-format qualification
is in progress; see [mandatory admission](component-admission.md) and
[current validation](validation.md). Existing unguarded data is refused without
automatic migration or deletion.

Status: transition verification and preparation-only commands passed focused
native/Linux checks. Read-only declared-artifact inspection passed full
native/Linux regressions and lint; see [inspection](machine-inspection.md). There is no
supported deployment rollover command yet. Do not replace pinned trust files to
try to rotate an existing installation. Audit-recipient rotation is a separate
workflow and is not authorized by a machine-key rollover.

## Required workflow

The first supported workflow will be a coordinated cold rollover. Stop customer
admission, drain external and local audit delivery, stop every service and
receiver, and preserve the existing files. Keep membership, scope, TLS pins,
storage keys, audit recipient and identity policy unchanged. Generate replacement
machine keys locally; private keys must not be gathered into a central bundle.
Every active signer in the old roster approves the exact replacement trust set.
Every active signer in the new roster separately proves possession. This is an
administrative machine-key ceremony, not a customer unseal ceremony or proof of
distinct human approval. Availability when an old signer is lost requires a
separate recovery design; no single operator credential bypass is introduced.

The public bundle carries the original trust document and an ordered chain of
versioned transitions. Each transition binds its epoch, original anchor,
predecessor fingerprint, complete successor trust document and approval role.
Approvals and new-key possession proofs have different messages and use the
existing ML-DSA-87 implementation and machine-signature framing. Require the
exact old and new active-key sets, reject duplicates, and preserve scope and
node roster. A rollover must change at least one active key. This is not a
membership-change mechanism.

Retain old public keys without changing their identities. Retired keys must
have explicit finite version bounds for every machine-signature purpose, may
verify only historical artifacts within those bounds, and cannot authorize new
state or live requests. Previously retired keys cannot be resurrected, omitted
or have their bounds widened. Existing finite ranges cannot be widened while
retiring a key. Bounds must be derived from all retained artifacts, including
replication entries, snapshots, logical heads, local audit files, receiver heads
and receipts. Validate every retained artifact against the successor context
before publishing it. An undersized bound must fail without rewriting the
installation. Do not use a guessed maximum or one stream's counter for all
purposes. Rejection replies and other fresh protocol messages must use current
authorization, even when retained evidence has a historical verifier.

Existing persistent anchors will continue to identify the original trust
document. A separate current-trust fingerprint identifies the verified chain
tip. A bundle is accepted only against the installation's existing original
anchor, never merely because it contains self-consistent signatures. Cold
activation must verify the chain, all retained artifacts and new private-key
possession before opening listeners or changing durable state. Mixed old/new
components are not a supported rolling-upgrade state. Report both anchor and
current fingerprints in private status and provisioning output.

Preserving the original anchor alone is insufficient. Every persistent component
also needs an authenticated activation pin for the current epoch and trust tip,
published with its staged state. Startup must compare that pin with configuration
before admitting work. Otherwise an old trust file could revive old authority
while the original anchor still matches. The activation design must distinguish
retained historical signatures from this current configuration pin, and must
reject missing, stale or mismatched pins without rewriting evidence. The present
runtime retains its existing exact trust pins; this work has not relaxed them.

Quarantined byte capture with approved output-path bindings passed native/Linux
engineering qualification; see `quarantined-staging.md`. It preserves original signatures
and is not a completed successor transformation or a runnable graph.
The [successor transformation specification](successor-transformation-design.md)
defines the next implementation sequence, preservation requirements and
interrupted-operation acceptance gates. A separately approved
[local-audit component writer](local-audit-transformation.md) passed native/Linux
engineering checks. Version-2 authorization and the added
[receiver writer](receiver-archive-transformation.md) passed native/Linux engineering checks.
Version-3 [service/Raft writers](service-state-transformation.md) passed
native/Linux engineering checks. Complete preparation and activation
remain unavailable; a component receipt is not deployment rollover.
Stage files without overwriting the originals; check protected ownership and
permissions. Produce a manifest of exact input/output fingerprints and operator
steps. Restart receiver/publishers/services against the same approved chain,
verify cold sealed startup, unseal manually, exercise a signed customer mutation,
drain audit delivery and verify retained historical evidence. Restart with stale
or altered configuration must fail closed. Never reset databases, audit queues,
usage counters, source identities or archive continuity to get past a mismatch.

## Bounds and limitations

Bound transition count, public file size and signature vectors. Preserve the
existing limits of 64 trusted public keys and three versions per node. Exceeding
those limits requires a separately designed checkpoint/compaction ceremony;
silently dropping old keys is forbidden. The transition chain is public metadata.
It does not encrypt provisioned private-key files, replace hardware custody,
provide online key reload, perform backup recovery or detect rollback of the
entire installation together with its trusted configuration. Ordinary rotation
does not establish recovery from a compromised host or all old signers.

## Acceptance gates

1. Transition verifier: exact old/new signer sets, possession, role separation,
   scope/roster binding, ordered history, limits, immutable retired keys and
   historical versus current authorization. Reject malformed, duplicate,
   reordered, missing, transplanted, replayed and altered approvals.
2. Public-only bundle loading and private identity loading: no embedded private
   material, original-anchor continuity, explicit current tip and bounded reads.
3. Offline inspection/staging and non-overwriting operator commands, with failure
   preservation for every persistent artifact class and undersized bounds.
4. Coordinated restart: standalone and three-node services, publisher/local
   outboxes and receiver archive; old artifacts remain verifiable, new requests
   from retired signers fail, and new events/receipts use the active keys.
5. Native/Linux suites, strict lint, both storage ciphers, both hardened six-SDK
   matrices, clear operator/QA documentation and exact completion evidence.

These gates remain open until each implementation and its evidence are recorded
in [validation](validation.md). See [logical state](logical-state-design.md) and
[capability roadmap](capability-roadmap.md).

## Preparation-only operator commands

The commands listed in this subsection create public artifacts only. The linked
capture and component-writing procedures also store protected payloads in new
quarantined roots. None of these commands updates original service,
receiver, local-outbox or publisher state. Their results explicitly identify
preparation or historical verification, never activation; individual procedures
define the exact result and phase fields. Deployment loaders still
reject the bundle format. Do not configure a service to use these outputs.
Declared-artifact inspection and configuration-derived current inventory passed
native/Linux engineering checks; see `machine-inspection.md` for exact scoped
coverage. Common applied-checkpoint inspection is implemented. Complete
activation-manifest validation and the remaining activation gates above must be
implemented before a supported
deployment rollover exists. For now, exercise this flow only with
disposable test identities and data.

- `machine-rollover-intent`, `machine-rollover-witness`,
  `machine-rollover-witnesses` and `machine-rollover-witnesses-check` bind a fresh
  expiring inspection intent and exact old/new machine-key rosters. See
  `inspection-witnesses.md`. They retain real custody through signing and a
  final unchanged-input check, but explicitly produce inspected/not-fenced
  evidence. They do not bind a staged output graph or replace final preparation
  receipts, source retirement or activation approvals.
- `machine-rollover-inventory INSTALLATION_DECLARATION NEW_REPORT_FILE` derives
  stopped artifacts from pinned current component configurations and checks
  active-node coverage within pinned scopes. It records public evidence only;
  see `machine-inspection.md` for required inputs and coverage limits. It does
  not grant activation or establish a fresh common applied checkpoint.
- `machine-rollover-init GENESIS_TRUST NEW_BUNDLE_FILE` wraps the current original
  public trust document without changing its fingerprint. Record the returned
  `original_anchor_sha384` and independently compare it with the trusted original
  configuration; a bundle must not establish its own authority.
- `machine-rollover-plan CURRENT_BUNDLE ORIGINAL_ANCHOR_SHA384 NEXT_TRUST NEW_DRAFT_FILE`
  verifies the existing history and validates the proposed successor policy.
  `NEXT_TRUST` must include unchanged historical keys and finite per-purpose
  retirement bounds. The future artifact-inspection workflow must calculate
  these bounds; a hand-written guess is not an activation procedure.
- `machine-rollover-endorse CURRENT_BUNDLE ORIGINAL_ANCHOR_SHA384 DRAFT_FILE SIGNER_CONFIG previous|successor NEW_ENDORSEMENT_FILE`
  runs locally where that signer's protected private-key file resides. The
  signer configuration uses the existing machine identity fields (`scope`,
  `node_id`, `secret_key_file`, `trusted_keys_file`, `audit_recipient_file`), with
  absolute file paths. The old signer loads the old public policy; a replacement
  signer loads the proposed policy in its isolated preparation configuration.
  Distribute only public drafts and endorsement files. An unchanged active key
  must endorse both roles, because their signed messages are different.
- `machine-rollover-finish CURRENT_BUNDLE ORIGINAL_ANCHOR_SHA384 DRAFT_FILE NEW_BUNDLE_FILE ENDORSEMENT_FILE...`
  requires all old approvals and all successor possession proofs. Missing,
  duplicate or invalid approvals leave the requested output absent. It prints
  both original and current trust fingerprints and the new epoch.
- `machine-rollover-scan INSPECTION_PLAN NEW_REPORT_FILE` verifies declared stopped
  artifacts and records per-purpose boundaries using public keys only. See
  [offline inspection](machine-inspection.md) for plan fields, limits and the
  distinction between a scan and activation authorization.
- `machine-rollover-inspect BUNDLE ORIGINAL_ANCHOR_SHA384` checks the complete
  public chain without opening a machine private-key file. It reports the epoch,
  active node IDs and both fingerprints; it does not inspect persisted service
  artifacts or approve activation.

Input files must be bounded regular files with protected permissions, and
symlink inputs are rejected. New outputs are mode 0600 and existing paths are
never overwritten. The input bundle is preserved after both successful and
failed operations. Configuration and endorsement errors are redacted; neither
command output nor public files contain private-key contents.

Focused checks can be reproduced from the repository root:

```sh
cargo test --all-features integrity:: --lib
cargo test --all-features --test machine_rollover_cli --test machine_identity_cli
cargo clippy --all-targets --all-features -- -D warnings
```

The CLI test performs the complete preparation flow, wrong-role and missing or
duplicate approval rejection, symlink rejection, wrong-anchor inspection,
non-overwriting publication and an explicit check that deployment trust loading
still refuses the prepared bundle. These are preparation checks, not rollover
activation or production-readiness evidence.

## Staging and activation requirements still to implement

Inspection is an input to staging, not the complete workflow. Implement these
requirements before accepting bundles in deployment loaders:

1. Derive an explicit installation manifest from trusted deployment
   configuration. Bind component identity, scope, node, current epoch, complete
   artifact paths and expected policy/recipient fingerprints. A manually supplied
   scan plan must not establish that inventory completeness by itself.
2. Prepare each component locally under its existing ownership locks. Reinspect
   the exact current files and approved successor. Reject changed fingerprints,
   missing components, insufficient historical bounds and unexpected sidecars.
   Cluster inventory now enforces a consistent stopped applied checkpoint
   (native/Linux validated; see `stopped-cluster-checkpoint.md`). It rejects lagging
   positions, unapplied committed tails and uncommitted suffixes. It does not
   replace fresh signed local preparation receipts and exact old/new roster
   approvals; those authority/freshness gates remain open. No live quorum
   certificate is produced by the stopped-state scan.
   Keep machine private keys local; only signed public preparation receipts may
   be combined across hosts.
3. Create staged state without overwriting the input graph. Preserve database
   and stream identities, record contents, hierarchy keys, storage cipher,
   allocation/usage counters, denials, receipts and retention continuity. A
   signing-key change must not reinitialize logical state or discard queues.
4. Give every durable component an authenticated current-epoch/trust-tip pin.
   Keep historical verification anchored to the original trust document, but
   require the current pin before any listener, publisher or customer admission.
   Removing a pin must fail closed. Current live heads, fresh commands and live
   snapshot installation must require current authority; a retired key's valid
   historical range must not authorize replacement live state. Re-signing current
   heads must not erase the retained evidence needed for historical inspection.
5. Before enabling staged components, durably retire their original serving
   roots and record exact preparation receipts. An accidental restart with an
   old configuration must not resume old authority. A retired source must not
   serve under the successor configuration either, since that would create a
   second writable branch under the same customer storage keys. No ordinary
   unretire switch may bypass the recovery workflow. Preserve recovery evidence;
   do not silently roll back a partially completed activation or delete the
   original customer records to resolve a mismatch.
6. Bind the complete activation intent, input/output fingerprints and all
   component receipts to approvals from the exact old active roster and
   possession proofs from the exact successor roster. Require every declared
   component to be prepared before activation. A filesystem switch on one host
   is not proof that remote components completed their preparation.
7. Publish durable, queryable completion receipts. Repeating a confirmed step
   must reconcile the same intent; a timeout with an unknown result requires
   inspection of its receipt. It must not trigger a new activation under a new
   intent automatically. Cross-file and cross-host crash recovery must be
   explicit; no atomic distributed-filesystem promise is implied.
8. Exercise failure around every durable publication step, interrupted
   preparation, changed input after scan, missing/removed pins, stale
   configuration, mixed epochs, node restart, missing approvals and a failed
   component. Prove that no original or staged component can accidentally serve
   under obsolete authority after activation, within the documented whole-store
   rollback boundary.
9. Complete standalone and three-node service, local outbox, publisher and
   receiver restart checks. Customer startup remains sealed and requires the
   existing manual quorum; machine-key rollover does not change customer
   unseal/root/storage keys, identity policy, membership or TLS pins. Retained
   artifacts remain verifiable, fresh protocol messages reject retired signers,
   and all six SDKs retain their contracts with both storage ciphers.

A restore of a complete previously valid installation together with its old
trusted configuration still needs a separate independent checkpoint/recovery
policy. Ordinary retirement pins and a signed transition history do not remove
that rollback boundary. These staging and activation requirements are open;
the preparation and inspection commands do not implement them implicitly.
