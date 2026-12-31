# Terminal source retirement

Status: authorization, durable selection, terminal guards, signed receipts,
complete certificates and CLI commands are implemented. Native both-cipher
standalone and real three-voter/snapshot checks have passing checkpoints; expanded
public-proof checks are in progress. This is not a qualified production procedure. Source quiescence and local abort return have separate instructions.
Do not manufacture a retired guard or remove pending records to force progress.

## Authorization and decision boundary

Retirement requires a complete quiescence certificate and a fresh, separately
signed authorization from every original and successor machine in every declared
scope. The authorization binds the exact certificate, current source file and
directory identities, prepared outputs, operation nonce and a 1–900 second window.
A quiescence approval alone does not authorize retirement.

Before selecting retirement, every source and prepared output must be accessible,
stopped, unchanged and under its ownership lock. Any abort, uncertain retirement
or conflicting lifecycle evidence causes refusal. The source guard must still be
the exact quiesced guard named by its complete quiescence receipt.

The first durable, canonical `retirement.pending` marker selects the irrevocable
forward path. It contains a signed selection decision from an authorized original
machine, bound to this permit, selector and a selection time within its window.
Every marker carries the identical decision; every retirement receipt signs its
fingerprint, and the complete certificate retains it. A plain filesystem marker
is not historical authorization. Retirement uses format/domain version 2;
preliminary version-1 artifacts are not accepted. Selection requires the fresh authorization window. Once selected,
identical reconciliation may continue after that window because no new operation
is being authorized. Before retiring any guard, install the same authorized
operation's markers on every source. Partial selection leaves every source
quiesced and every successor quarantined. Abort must refuse if any retirement
marker exists, including an interrupted selection before the first retired guard.

## Local transitions and complete certificate

A local custodian signs its own retired guard. The guard retains the original
instance and epoch, increments the quiesced revision, and binds the exact
predecessor and retirement authorization. Publish it through a synced temporary
file and atomic replacement while preserving both the quiescence intent and the
retirement marker. Publish a separate signed retirement receipt only after
checking the actual guard. Keep payload databases, wrappers, customer keys, audit
queues, acknowledgements and Raft state unchanged.

Retries accept only the exact authorized quiesced/retired guard and canonical
markers/receipts. Missing, altered, ambiguous or undeclared evidence causes refusal
and is preserved. A partial guard publication may be completed only by the same
operation and original local signer. Retired is terminal: startup, manual unseal,
configuration reload and old abort/quiescence commands cannot clear it.

Publish a complete retirement certificate only after independently checking every
source's actual retired guard and signed receipt under all ownership locks. A
partial set is not complete retirement. The certificate grants no successor
admission: exact runtime configuration, successor readiness and final activation
remain separate steps.

## Required engineering evidence

- Fresh complete current/successor rosters; wrong role, duplicate, missing,
  substituted certificate, expired first selection and changed data refusals.
- Interruption during marker selection, guard staging/replacement and receipt/
  certificate publication; canonical exact retries and unknown-file preservation.
- No retired guard before all source markers; no abort after first marker;
  conflicting retirement authorization refused after selection.
- Every payload and ownership anchor remains byte-identical; only authorized
  lifecycle records change. Both storage ciphers and all three component kinds.
- Actual retired service, consensus, local-audit and receiver startup refusal.
- Complete certificate requires every source, with real three-voter and snapshot
  coverage kept separate from process/power-loss and deployment qualification.


## Operator sequence

Run in a controlled offline ceremony environment where every declared original,
capture and prepared-output root is accessible under its existing ownership and
identity. Stop all components and restart automation first. This is not an online
cluster RPC workflow. Do not relocate or copy roots during the ceremony: directory
and file identities are part of the authorization. Each custodian supplies only
its own machine signer; exchange public approvals, not private keys.

1. `machine-rollover-retire-plan INSTALLATION QUIESCENCE_CERTIFICATE SECONDS NEW_DRAFT`
   independently checks the actual complete quiescence state and produces a fresh
   proposal. `SECONDS` must be 1–900. Retain the draft fingerprint.
2. Every original and successor machine runs
   `machine-rollover-retire-approve INSTALLATION DRAFT SIGNER_CONFIG previous-approval|successor-possession NEW_APPROVAL`
   in the appropriate role. No source changes during approval.
3. `machine-rollover-retire-authorize INSTALLATION DRAFT NEW_PERMIT APPROVAL...`
   requires every roster member and writes the public authorization. Retain its
   fingerprint and preserve the permit, original installation and quiescence
   certificate throughout recovery.
4. For each original component, run
   `machine-rollover-retire-apply INSTALLATION PERMIT service|local-audit|receiver SCOPE NODE_ID SIGNER_CONFIG`.
   The first application selects the forward operation on all sources before
   changing its own guard. Each invocation requires that source's original current
   machine signer. It returns `source_retired_not_activated`; that describes one
   component, not completion of the entire graph.
5. `machine-rollover-retire-status INSTALLATION PERMIT` reports selection and
   retirement for every component. `complete_retirement` is false until every
   actual retired guard has its signed receipt.
6. `machine-rollover-retire-finish INSTALLATION PERMIT NEW_CERTIFICATE` publishes
   the complete certificate outside all original, capture and successor roots.
   Retain the returned certificate fingerprint.
7. `machine-rollover-retire-check INSTALLATION CERTIFICATE CERTIFICATE_SHA384`
   rechecks actual guards and receipts against the independently retained value.
   `successor_activated` remains false. Do not start successor components yet.

After an interrupted or uncertain result, preserve every artifact and retry the
identical operation with its original inputs. Canonical records are never
replaced with a different decision. Unpublished stage files have no authority and
are preserved. A completed retry returns the existing receipt/certificate and
resynchronizes evidence. If no marker was published before expiry, obtain a fresh
proposal and full approval set; the old permit cannot select retirement late.
If any marker was published, continue that selected operation forward rather than
attempting abort or issuing a competing retirement proposal.

A missing, malformed or conflicting canonical marker, guard or receipt is an
integrity/recovery condition. Do not repair it by deleting records, copying old
guards back or declaring retirement complete manually. Customer data and wrapping
keys are not rewritten by this procedure. Existing `.pending` records remain, and
all retired components continue refusing startup and unseal access.


## Public certificate verification

Use `machine-rollover-retire-public-check CERTIFICATE CERTIFICATE_SHA384 VERIFICATION_CONFIG RECIPIENT_PUBLIC original|successor service|local-audit|receiver SCOPE NODE_ID`
when checking a retained certificate independently of the old filesystems.
`VERIFICATION_CONFIG` uses the existing public verification format (`scope` and
`trusted_keys_file`). Supply an independently provisioned original or successor
trust tip, selecting the corresponding role explicitly, and the approved public
audit-recipient document. Do not obtain the supposed independent pin from the
certificate being checked.

The verifier checks historical witness/capture/transformation/preparation authority,
complete retirement approval rosters, the common signed selection, exact component
coverage and every terminal receipt. It opens no original source, capture or output
path. The result reports `actual_sources_inspected: false`,
`root_custody_established: false` and `successor_activated: false`. It proves signed
authority and receipts, not current filesystem custody or successor readiness.
Local successor configuration validation, readiness and activation remain separate
unfinished steps.
