# Encrypted backup and disaster recovery

## Supported workflow

An authenticated human quorum authorizes a consistent backup of the service's
logical application state. Raft backups capture one verified committed index on
the current leader, including its signed snapshot metadata. Standalone capture
uses one verified SQLite read view. Customer mutations are drained locally while
capture runs; customer processing can continue after capture.

Recovery is an **offline administrative command** into a new directory. It
supports standalone and fixed-roster Raft deployments, including independently
pinned founding authority. It preserves the approved cluster identity and member
IDs. It does not change membership, migrate machine identities, overwrite a live
cluster, or restore a learner/transitional roster. Those operations use separate
admission and lifecycle workflows. Ordinary-owner restore does not convert
enrolled or machine-identity-transition component owners into new roles.

The first version uses explicit ceremonies. It does not schedule automatic
backups or implement a live HTTP restore endpoint.

## Contents and recovery kit

The artifact contains the encrypted key hierarchy and records, profiles, signed
logical inventory, stored identity denials and authorization generation,
key-lifecycle receipts, cluster seal control, committed membership metadata, and
the application audit queue/cursor. A Raft artifact also contains its authenticated
snapshot position and configuration. It contains no resident plaintext storage
keyring or reconstructed unseal key.

Keep these materials separately in your approved recovery kit:

- The share set that corresponds to that backup's unseal hierarchy.
- Each member's approved machine signing credentials, public trust configuration,
  audit recipient public document, and founding-authority document/pin if used.
- The matching service/operator binary version and a compatible server
  configuration, profile registry, human/workload identity
  policy and verification keys, peer certificates and their private keys.
- Current identity/custodian ownership, credential revocations and incident
  records needed to reconcile changes made after the backup.
- Independent backups or a supported fresh-provisioning procedure for local
  denial ledgers and external audit receivers. Their files and signing/decryption
  credentials are not included in this application artifact.

A quorum of backup-era shares derives a purpose-separated HKDF-SHA384 encryption
key with a fresh random salt for each artifact. The outer AEAD uses the configured
storage cipher: ChaCha20-Poly1305 by default or explicitly configured AES-GCM.
The header is authenticated as associated data. Restore also verifies the inner
signed database state, schema, record inventory, wrapping hierarchy and, for
Raft, snapshot position, membership and independently configured authority.

The artifact is encrypted independently from the application wrapping layers.
Custodian files and machine private credentials are never added to it. Possession
of the encrypted file alone cannot reconstruct the required quorum secret.

**Rekeying the live service does not revoke old backups.** Older artifacts still
need their corresponding older share sets. Protect and retain those sets
according to retention policy, or deliberately retire the associated backups.
Do not delete the last usable recovery material before a replacement restore
has been verified.

## Create a backup

Grant `backup` to at least the configured threshold of distinct human operators.
Each needs an assigned custodian slot and an appropriate operator JWT. Shared
static development tokens and workload tokens cannot authorize the ceremony.
Use the private operator socket on the current leader in Raft mode.

1. One authorized operator starts the ceremony:

   `pqc-control backup-start /approved/custodian-a.json`

   Save the returned `session_id` and `intent_sha384`.

2. Each distinct custodian submits the matching share from the same share set:

   `pqc-control backup-share /approved/custodian-a.json SESSION_ID INTENT_SHA384 /custodian-a/share.txt`

   Repeat with the other custodians' own JWT configurations and share files.
   A duplicate identity or share cannot increase progress.

3. Inspect progress with:

   `pqc-control backup-status /approved/custodian-a.json`

4. After the threshold is reached, explicitly export:

   `pqc-control backup-export /approved/custodian-a.json SESSION_ID INTENT_SHA384 /approved/new-backup.klbk`

   The output must not already exist. The client writes mode 0600, synchronizes
   it, and reports its identifier, byte count and SHA384 checksum. Retain that
   receipt separately and copy the encrypted artifact to your backup storage.

5. Cancel an unused ceremony with:

   `pqc-control backup-cancel /approved/custodian-a.json SESSION_ID INTENT_SHA384`

Approvals expire using the configured ceremony timeout. Sealing, rekeying,
storage rotation, leadership/authority changes, operator revocation and relevant
policy changes invalidate pending approval. Every approver is revalidated before
export. The reconstructed secret is temporary and is dropped after capture and
encryption; the backup key is not persisted as another server unseal mechanism.

Export consumes its approval session, including when capture or delivery fails.
It does not automatically replay the operation or retain a server-side download.
After a lost reply, check the output file and status before starting a new
ceremony. A failed file write preserves partial output for inspection and never
overwrites it on retry. Completion means a captured encrypted artifact, not proof
that an external backup destination received or retained it.

## Restore a standalone service

Use a controlled recovery host and keep customer traffic isolated throughout
verification and identity reconciliation. The operator client requires its normal
memory-protection setup; `--insecure-development` is only for disposable tests.

1. Stop and fence the original deployment. In HA, stop **every old member** or
   enforce equivalent external fencing so none can participate in the restored
   group. The command's acknowledgment is an operator assertion, not a mechanism
   that powers off old machines or proves network isolation.
2. Provision the compatible machine/trust and identity configuration from the
   recovery kit. Preserve the required public policy and cipher settings.
3. Inspect optional metadata:

   `pqc-control backup-inspect /approved/backup.klbk`

   This explicitly reports `authenticated: false`. Inspection alone does not
   verify the artifact or establish a successful recovery.
4. Restore with the matching quorum of share files:

   `pqc-control backup-restore /approved/server.json /approved/backup.klbk /approved/new-recovery --old-cluster-fenced /custodian-a/share.txt /custodian-b/share.txt /custodian-c/share.txt`

   The destination must be an absolute, nonexistent path under an approved
   parent. Invalid ciphertext, shares, signed state or configuration are rejected.
   Existing destinations are never overwritten. Failure after creation preserves
   the partial directory; inspect it and use another new destination for retry.
5. The command creates `state.sqlite`, fresh component admission files,
   `restore-receipt.json` and a generated `server.json`. The generated config
   points local database and sockets at the new directory and retains the
   independently provisioned identity, trust and integration configuration.
6. Start the service with that generated configuration while isolated. It starts
   sealed. Use the corresponding backup-era quorum for the normal manual unseal.
7. If the original identity provider or old operator login is unavailable, use
   the explicitly enabled [emergency authorization recovery](authorization-recovery.md)
   workflow with the recovery quorum while the service remains isolated.
8. Reconcile current identity/custodian bindings and credential denials, then
   verify customer key material and disabled/revoked state. Before routing
   customer traffic, perform verified rekeying with replacement shares and full
   storage-key rotation, then create a new backup. This establishes fresh key
   and nonce-usage domains after restoring older counters. Retain backup-era
   shares until the corresponding older artifacts are deliberately retired.

The offline command proves possession of the share quorum; it does not prove
that distinct humans supplied files to that recovery host. Normal online
operator authentication and distinct-human approval apply when the service is
started again. Keep recovery-host access and physical custody under your normal
separation-of-duties procedure.

## Restore a fixed-roster Raft group

Use the same artifact for each original member, with that member's own compatible
server configuration and machine credentials, and a separate fresh directory.
Each recovery configuration must retain the backed-up cluster identity, approved
member IDs, framing and founding authority. Do not mix restored members with
members of the old deployment or with a different backup checkpoint.

Perform all offline restores before starting the recovered group. Restore builds
fresh local voting metadata bound to each new physical application owner and
seeds it from the verified committed snapshot. It does not copy a different
member's vote files or service-lock identity. Start with the generated config
and normal restart behavior; do not enable first-cluster bootstrap or invent a
new membership roster after recovery.

Bring up the required majority, inspect cluster status and verify the committed
membership. All application keyrings remain sealed. For centralized custody,
perform one new cluster unseal ceremony on the elected leader; admitted members
then retrieve keys through the normal authorized protocol. In local mode,
unseal the intended members with the backup-era quorum. Follow the same identity,
revocation, key-material and audit reconciliation steps before opening traffic.

Audit receiver state may be newer than the restored application cursor. Never
silently reset receiver counters or discard signed acknowledgments to make
recovery pass. Restore/reconcile those independent components deliberately;
inconsistent acknowledgments must remain a failure, not an audit bypass. Fresh
local audit provisioning must preserve approved public limits and delivery policy.

## Administrative API

All paths are on the private operator socket. Mutations require the human
`backup` role; status requires `status`.

| Method | Path | Body/result |
|---|---|---|
| POST | `/v1/system/backup/start` | Empty object; returns session ID and immutable intent digest |
| POST | `/v1/system/backup/share` | `session_id`, `intent_sha384`, `share`; returns progress |
| GET | `/v1/system/backup/status` | Active local ceremony progress |
| POST | `/v1/system/backup/export` | `session_id`, `intent_sha384`; bounded encrypted octet-stream |
| POST | `/v1/system/backup/cancel` | `session_id`, `intent_sha384`; drops pending shares |

The artifact cap is 34 MiB and the payload must fit the existing 32 MiB snapshot
limit. Restore verification uses protected temporary SQLite files; it does not
promise forensic erasure of deleted temporary blocks. This workflow covers
application recovery, not whole-host images, external provider configuration,
hardware recovery or automatic retention scheduling.

See [validation.md](validation.md) for the evidence scope and outstanding QA work.
