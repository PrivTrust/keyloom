# Historical capture after a completed local return

Status: implemented with complete native and hardened Linux both-cipher
checkpoints. The broader lifecycle and deployment gates remain separate.
These results belong to the frozen format-2 source. Working-tree format-3
retention changes require separate validation and do not yet enable repeated
abort/return. Use matching frozen executables with preserved format-2 state. This extends historical inventory
verification after an abort return. A historical result alone does not authorize
a subsequent ceremony or startup, or replace current source custody checks.

## Proof boundary

A returned component retains its signed return plan, archive execution,
completion, active guard and exact archived lifecycle metadata. Historical
verification reads those records only from the independently approved capture.
It verifies the complete decision and preparation chain, canonical records,
logical component and archive paths, exact candidate guard, every metadata byte
pin and archive membership. An unfinished primary blocker, missing completion,
unexpected abort metadata or retirement marker must refuse.

Original device and inode bindings remain signed historical facts. They do not
become the current bindings of capture blobs. The enclosing capture inspector
separately verifies approved object coverage and actual capture ownership,
permissions, file identity, length and hashes. No logical original path may be
opened to repair or supplement an incomplete capture.

A subsequent retirement may retain these records only when the authenticated
capture and approved live inventory contain exactly the same bytes and custody.
Unexpected or changed return metadata still refuses; deleting it is not a valid
way to reconcile the ceremony.

Runtime admission retains its existing physical directory, archive and guard
custody checks. Historical verification cannot construct its runtime state.
A successful historical inventory reports no freshness, source fencing or
activation; customer unseal remains a separate operation.

Local-return preparation format 2 signs an explicit mapping from every logical
ownership root to its canonical directory binding. This preserves aliases
without resolving an original filesystem path during historical verification.
Use fresh development ceremony artifacts; older preparation formats are refused.

## Operator procedure

1. Complete and reconcile the local return for every component using
   [the return procedure](source-abort-design.md). Preserve all return evidence
   and archive records. Resume customer work only through normal cold admission
   and explicit unseal.
2. Stop the service, local audit writer and receiver cleanly before preparing a
   fresh inventory. Use the currently committed bundles, independently pinned
   original anchors and matching credentials. An aborted proposed trust bundle
   is not the committed bundle.
3. Prepare a genuine next trust transition using current artifact boundaries.
   Obtain fresh previous-approval and successor-possession receipts; retained
   approvals from the aborted attempt do not authorize the new capture.
4. Follow the [inventory](machine-inspection.md) and
   [quarantined capture](quarantined-staging.md) procedures. Preserve return
   completion records and every planned archive entry in that capture.
5. Reconstruct the captured inventory using the exact declaration and recorded
   permit fingerprint. A missing blob must refuse even if the original file is
   available. Preserve partial or conflicting evidence rather than editing it.
6. A subsequent transformation, quiescence, retirement and activation still
   require their own completed approvals and validation. Capture success alone
   is not permission to proceed through an incomplete phase.

## Validation gate

The expanded local-return integration scenario exercises both storage ciphers,
real renewed/interrupted preparations, completed return and newer signed runtime
state. It then approves a fresh transition and capture, makes the entire original
installation unavailable, reconstructs all three component kinds exclusively
from capture and checks refusal for each missing completion blob after originals
are restored. The scenario also carries that fresh capture through a complete
subsequent rollover, sealed restart, explicit unseal, signing and audit delivery.
The scenario passed both ciphers natively in 120.96 s and in the hardened Linux
image in 135.65 s. The same Linux image passed the activated-successor regression
in 203.73 s and five CLI checks. See [validation](validation.md) for the immutable
image, source fingerprints and current full-library boundary. Repeated abort/return attempts, bounded history compaction and
rooted cluster authority integration remain separate gates.
