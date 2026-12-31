# Authorized source quiescence

Status: source quiescence has scoped native/Linux engineering checkpoints; see
[evidence and source chronology](validation.md). It fences stopped original
components after complete artifact preparation. Abort/return, retirement and
successor readiness/activation have separate implementation and validation
boundaries; consult their linked procedures and the [roadmap](capability-roadmap.md)
for current limits. A checkpoint is not final deployment qualification.

This procedure does not retire sources, activate successors, generate runtime
configuration or unlock customer keys. Optional rooted-authority deployments
currently refuse cold machine-authority transformation until its verified
revision path exists. Preserve valuable source state and use disposable stopped
installations while validating lifecycle changes.

## What is approved

A new, short-lived draft binds the exact prepared graph, a random operation nonce,
all original guards and their exact byte fingerprints, every captured source
file and its local filesystem identity, and the ownership directories. A complete
current-machine roster and a complete successor-machine roster approve this new
draft in a separate signing domain. Earlier preparation approvals cannot be used
as quiescence approvals. Each approval has a purpose, scope, role and timestamp.
The permit orders approvals canonically and rejects duplicates or missing nodes.

All source ownership locks and all prepared-output ownership locks are held for
each check or change. Non-guard files must retain the approved bytes, device,
inode, owner and protection. SQLite journals, local-audit pending writes and
incoming Raft snapshots are excluded. Configuration, public trust and staged
output changes are refusals too. The validator opens no customer unseal key and
never replays SQL, changes a Raft position or rewrites customer ciphertext.

Ordinary inspection still requires active genesis. A separate, narrowly scoped
validator permits only guards and transition evidence belonging to this exact
approved quiescence operation. It does not make ordinary inspection accept
changed or quiesced source state.

## Before starting

This is an offline filesystem workflow. Every declared stopped source and prepared
output must be accessible under its declared path during each command. No remote
agent protocol, live cluster reconfiguration or remote-filesystem lock
qualification is supplied by this phase.

1. Complete [artifact-graph preparation](artifact-graph-preparation.md). Independently
   retain its fingerprint and use the exact installation declaration and artifacts.
2. Run with the filesystem identity owning the component roots and guards.
   Stop every declared service, local-audit worker and receiver cleanly. Keep the
   prepared outputs quarantined. These commands refuse busy ownership locks;
   they do not stop processes for you.
3. Retain the current machine keys with their existing local custodians. Each
   signer loads its own configuration; do not collect machine private keys at a
   coordinator. Customer unseal shares are not needed for this phase.
4. Create a private ceremony directory outside all source, capture and output
   roots. Keep approval artifacts private: they contain operational identities,
   paths and authorization evidence even though they contain no customer keys.
5. Plan enough time to gather both complete rosters. A fresh draft lasts between
   1 and 900 seconds. An expired earlier preparation can be checked historically;
   it cannot supply fresh authorization for a guard change.

## Commands

The commands below use `pqc-control` built with `operator-cli`. Replace the paths
and source selector with the exact declared values. Retain every reported draft,
permit and certificate fingerprint independently.

```sh
pqc-control machine-rollover-quiesce-plan \
  /ceremony/installation.json /ceremony/prepared.json 900 \
  /ceremony/quiescence-draft.json

pqc-control machine-rollover-quiesce-approve \
  /ceremony/installation.json /ceremony/quiescence-draft.json \
  /local/current-machine.json previous-approval /ceremony/current-approval.json

pqc-control machine-rollover-quiesce-approve \
  /ceremony/installation.json /ceremony/quiescence-draft.json \
  /local/successor-machine.json successor-possession /ceremony/successor-approval.json

pqc-control machine-rollover-quiesce-authorize \
  /ceremony/installation.json /ceremony/quiescence-draft.json \
  /ceremony/quiescence-permit.json \
  /ceremony/current-approval.json /ceremony/successor-approval.json
```

Repeat approval for every active node in every declared current and successor
scope, passing all resulting approval files to authorization. The two example
approval files are sufficient only for an installation whose complete rosters
actually consist of those two participants. Review the draft's prepared graph,
source set, filesystem pins, nonce and expiry before signing.

Apply once per declared source component, using that source's **current** machine
signer. The source kind is `service`, `local-audit` or `receiver`; the scope and
node ID must match the approved component exactly.

```sh
pqc-control machine-rollover-quiesce-apply \
  /ceremony/installation.json /ceremony/quiescence-permit.json \
  service declared-scope 1 /local/current-machine.json

pqc-control machine-rollover-quiesce-status \
  /ceremony/installation.json /ceremony/quiescence-permit.json

pqc-control machine-rollover-quiesce-finish \
  /ceremony/installation.json /ceremony/quiescence-permit.json \
  /ceremony/quiescence-certificate.json

pqc-control machine-rollover-quiesce-check \
  /ceremony/installation.json /ceremony/quiescence-certificate.json \
  RECORDED_CERTIFICATE_SHA384
```

Finish refuses until every actual guard is quiesced and every component has its
verified durable receipt. It rechecks the complete source and output sets before
publishing a private certificate outside those roots. `retired` and `activated`
remain false. Status reports actual observed local phases and receipt presence;
`complete_quiescence` alone does not mean a certificate file has been published.

The current limits are 32 source components, 128 approvals, 900 seconds per fresh
authorization and 64 MiB per aggregate artifact. Guard and local sidecar readers
have smaller independent bounds. Existing capture, file-count and total-byte
limits remain enforced for the original graph. The live reader separately
reserves three bounded transition-sidecar slots per approved source and one
certificate slot, with corresponding byte headroom; this prevents bookkeeping
exhaustion only after a guard has changed. An oversized operation is refused,
not silently reduced.

## Durable files and interrupted operations

For a guard named `store.admission.json`, the phase uses:

| File | Meaning |
| --- | --- |
| `store.admission.pending` | Durable intent containing the exact authorized target guard. Its presence blocks ordinary startup. |
| `store.admission.quiescence-new` | A private, synchronized replacement awaiting the authorized rename. |
| `store.admission.json` | The original or quiesced guard. The quiesced guard itself blocks startup. |
| `store.admission.quiescence-receipt.json` | A separately framed, source-signed receipt binding the permit and exact predecessor/target guards. |

The writer synchronizes the intent and parent before changing the guard, then
synchronizes the replacement, renames it through a held directory handle,
synchronizes the directory and publishes the signed receipt. It never deletes
an intent as a way to restore admission. All files remain private, single-link
regular files. Symlinks, occupied publication paths and changed parent identities
are refusals. Failed or uncertain writes are preserved.

| Observed state | Meaning and allowed next step |
| --- | --- |
| Active guard, no intent | This source is not yet fenced. A still-valid permit can apply its authorized change. |
| Active guard and valid intent | Startup is blocked. Retry the identical permit with the same source signer while its fresh authority remains valid. |
| Quiesced guard and valid intent, no receipt | Startup is blocked; the identical valid operation can finish the receipt after rechecking unchanged sources and outputs. |
| Quiesced guard, valid intent and receipt | Local quiescence is durable. Identical completed retries return the existing receipt, including historical retries after expiry, without granting new authority. |
| Every guard and receipt verified | A fresh operation can publish the complete certificate. An identical completed certificate retry rechecks actual evidence and preserves its bytes. |
| Missing, malformed or conflicting evidence | Stop and preserve it. No automatic repair, overwrite or abort is provided. |

A process may stop after only some components are quiesced. Unfenced old
components could restart and advance before the next step. Such a change makes
the approved baseline stale: later apply, status and finish refuse rather than
copy old captured bytes over newer state. Staged outputs remain non-runnable.
Do not claim complete fencing from a partial receipt set. If authority expires
mid-operation or source data advances, preserve the operation for the separately
authorized [abort/reconciliation workflow](source-abort-design.md) still to be
implemented; do not remove
intents or reinstall old active guards manually.

## Boundaries and validation

Quiescence does not prove distinct human approvals. It verifies both machine
rosters; one machine may legitimately own multiple component kinds. Human
identity governance and customer-key unsealing remain separate controls.

Run the focused checks in [QA handoff](qa-handoff.md). Interruption tests exercise
software-visible boundaries and resume behavior. They do not establish actual
power-loss behavior, every filesystem's durability, backup recovery or complete
successor activation. The [source admission design](source-admission-design.md)
retains those acceptance requirements. Local signed files also cannot prevent
an administrator controlling every persisted copy from restoring an entire older
graph and trust history; an independent monotonic authority remains necessary
for that stronger rollback boundary.
