# Fresh inspection witnesses

Current guarded format: inspection/installation/witness/capture use version 2,
transformation uses version 4 and artifact preparation uses version 2. Earlier
checkpoint evidence describes its original formats. Guarded-format qualification
is in progress; see [mandatory admission](component-admission.md) and
[current validation](validation.md). Existing unguarded data is refused without
automatic migration or deletion.

Status: implemented and engineering-validated on native and Linux builds. These are signed,
short-lived observations of stopped state. They are **not** final preparation
receipts, source fencing, staged files, human quorum approvals or activation
permission. Runtime trust rollover remains unavailable. See
[inspection](machine-inspection.md), [stopped checkpoints](stopped-cluster-checkpoint.md)
and the [remaining activation requirements](machine-rollover-design.md).

## What is bound

An inspection intent binds a new random 256-bit nonce, creation/expiry times,
the complete configuration-derived installation fingerprint, the canonical
inspection-report fingerprint, original trust anchors, current/successor trust
fingerprints and current epochs. At least one scope must have an approved
successor bundle; unchanged counterpart scopes remain part of the intent.
Creating an intent performs a new inspection rather than trusting an imported
report. Its lifetime is 60–3600 seconds, with 30 seconds of clock skew allowed.
Keep participating hosts' clocks synchronized.

Each witness binds that exact intent, scope, epoch, role, observation time and
`inspected-not-fenced` phase. It uses the existing machine-signature library and
trust-transition epoch domain with a distinct inspection-witness message frame.
Topology transition endorsements and inspection witnesses cannot substitute for
one another. The signer must use the exact intended current or successor public
trust and the pinned public audit recipient. A retiring signer's witness must
also fit the successor's historical epoch bounds.

Every issuing and collecting operation derives and verifies the actual graph
again, acquires its existing component ownership locks, checks its input hashes,
and retains those locks through signing or verification. It rechecks file
custody and hashes after the callback before returning any artifact. A changed
configuration or file prevents publication. Locks are released when that command
finishes; neither the intent nor a witness reserves the graph afterward.

Collection requires exactly one current-role witness and one successor-role
witness from every active node in every declared scope. Missing, duplicate,
unknown, stale, wrong-role and cross-intent witnesses are rejected. An unchanged
scope uses its current epoch and the same active keys for both roles; it still
needs separate role-bound signatures. This records machine-key possession,
not distinct people, independent human approval or additional unseal shares.
These offline tools use explicit host machine credentials, not service JWTs.

## Operator sequence

First complete topology-transition endorsement and candidate inspection using
the existing preparation commands. Stop every declared component cleanly and
satisfy the complete inventory and stopped checkpoint requirements. No customer
unseal key or audit decryption key is needed for these commands.

1. Generate a new inventory report and review its files, scopes and checkpoint.
2. Create an inspection intent with a bounded lifetime:

   ```sh
   pqc-control machine-rollover-intent /ceremony/installation.json 600 /ceremony/intent.json
   ```

   Compare its `inspection_sha384` with the SHA-384 of the unchanged,
   compact JSON report emitted by `machine-rollover-inventory`. Formatting or
   editing that report changes its raw hash. If the graph changed between
   commands, review a fresh inventory and create a fresh intent; do not accept an
   unexplained fingerprint change. Keep the source installation declaration and
   approved configuration pins unchanged.
3. Each current signer issues its current-role witness locally:

   ```sh
   pqc-control machine-rollover-witness /ceremony/installation.json /ceremony/intent.json /local/current-signer.json previous-approval /ceremony/current-node-1.json
   ```

   Each successor signer uses its isolated candidate signer configuration and
   `successor-possession`. Repeat for every node, including unchanged counterpart
   scopes. Signer configurations reference local private keys and approved public
   trust/recipient files. Never use an isolated candidate signer configuration
   as a live service configuration. Never move a private key to a coordinator to collect a
   signature. Public witness files can be transferred for collection.
4. Collect the complete set into a new file:

   ```sh
   pqc-control machine-rollover-witnesses /ceremony/installation.json /ceremony/intent.json /ceremony/witnesses.json /ceremony/current-node-1.json /ceremony/successor-node-1.json
   ```

   The receipt paths shown are only a command shape; supply both roles for all
   source and receiver nodes. A partial set fails without publishing an output.
5. Recheck a collected set against current stopped inputs:

   ```sh
   pqc-control machine-rollover-witnesses-check /ceremony/installation.json /ceremony/witnesses.json
   ```

   Success is explicitly `verified_inspection_witnesses_not_prepared`. No
   deployed configuration, key, database, outbox, receiver or ownership anchor
   is rewritten. Outputs are mode 0600 and existing files are never overwritten.
   Keep them outside component storage and reserved sidecar paths.

Intents and individual receipts are bounded to 32 KiB when loaded. Sets are
bounded to 128 receipts and 1 MiB. Inputs use protected single-link regular-file
rules and reject symlinks. Unknown JSON fields and unknown phases are rejected.
Only an issuing command loads the explicitly supplied signing credential; public
inspection, intent creation, collection and checking need no private key.

## Current limits and next steps

Each command still needs the complete declared graph and its real ownership
locks accessible to its inspection process on supported local storage. This is
not yet per-host distributed preparation. Copying artifacts does not prove that
remote sources are stopped or retired. Do not copy private keys or substitute
copied lock files to work around this limitation. Namespace-aware local
preparation and signed component receipts remain separate implementation work.

An expired intent or witness set cannot authorize a current operation. It does
not automatically resume services, cancel a ceremony, delete files or trigger
new signatures. These artifacts describe observations only, so a fresh
inspection intent can be created after reviewing the current graph. This rule
must not be generalized to retrying future fencing or activation: those steps
need durable outcome/recovery receipts and exact intent reconciliation.

Supported preparation must next bind the intended output graph, stage it without
overwriting inputs, retire original serving roots, and issue durable component
receipts under retained custody. Final old/new roster approvals must bind that
complete activation intent and those receipts. None of those authority or
publication gates is replaced by an inspection witness. Formal zero-knowledge
proofs are not provided by these signatures or file fingerprints.
