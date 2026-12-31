# Returning to the original graph after interrupted quiescence

The frozen validated checkpoint uses format 2. The working tree now contains
format-3 retention groundwork for repeated returns; that feature is not enabled
or qualified yet. Preserve format-2 state with its matching frozen executables.
See the validation source boundaries before running a newer binary on retained
ceremony data.

Status: current-state inventory, fresh approval, durable source readiness,
all-source commit publication and bounded renewal are implemented. Local archive
delivery, completion and proof-aware runtime admission are implemented but still
under integration validation. This refines the abort requirements in
[source admission](source-admission-design.md). It is not a completed operator
recovery procedure. Neither quiescence nor abort-planning commands restore
admission.

## Available planning commands

Use `pqc-control machine-rollover-abort-plan ORIGINAL_INSTALLATION
CURRENT_INSTALLATION QUIESCENCE_PERMIT SECONDS NEW_DRAFT` to inspect the actual
original sources under their ownership locks. The lifetime must be 1–900 seconds.
The original installation supplies lineage and authority; the current declaration
identifies the current original-epoch sources. Planning preserves source files.

Each required machine signs using `machine-rollover-abort-approve
ORIGINAL_INSTALLATION DRAFT SIGNER_CONFIG previous-approval|successor-possession
NEW_APPROVAL`. Collect the complete original current and successor rosters using
`machine-rollover-abort-authorize ORIGINAL_INSTALLATION DRAFT NEW_PERMIT
APPROVAL...`. These are machine approvals, not customer unseal shares.

Verify using `machine-rollover-abort-check ORIGINAL_INSTALLATION PERMIT
PERMIT_SHA384`, with the exact permit fingerprint. Successful verification reports
`abort_authorized_not_restored`; both `source_admission_restored` and
`successor_activated` remain false. An expired or changed baseline requires fresh
planning and approvals. Do not remove guards or intent files to bypass a refusal.

The planning check applies before preparation. Once preparation starts, use the
status and prepared-commit checks below. The planning check remains strict and
does not ignore preparation files.

## Preparing and committing the return decision

The installation must remain stopped and the approved source data must remain
unchanged. Run:

1. `machine-rollover-abort-prepare ORIGINAL_INSTALLATION PERMIT SIGNER_CONFIG
   service|local-audit|receiver SCOPE NODE_ID` for each original source, using that
   source's current machine signer.
2. `machine-rollover-abort-status ORIGINAL_INSTALLATION PERMIT` to inspect exact
   durable readiness. It reports each source's startup blocker and receipt.
3. Only when every source is ready, run `machine-rollover-abort-commit
   ORIGINAL_INSTALLATION PERMIT NEW_COMMIT`. The destination must be outside
   all source, capture and staged-output roots. Independently retain the returned
   commit fingerprint.
4. Use `machine-rollover-abort-commit-check ORIGINAL_INSTALLATION COMMIT
   COMMIT_SHA384` to recheck the decision against all still-prepared sources.

Preparation installs the primary startup blocker before other evidence for a
previously unfenced source. An existing quiescence blocker remains unchanged.
The first preparation retains an immutable `abort.pending` anchor. Each attempt
has separate `abort-NONCE.pending` and `abort-NONCE.ready.json` sidecars binding
the exact permit, approved inventory, original guard and source machine. The
nonce is the one in the approved draft; `NONCE` is not a literal filename.
Guard and payload bytes
remain unchanged. A complete ready set is required for commit; a partial set
cannot publish a decision. All source and staged-output ownership locks remain
held during inspection and publication. No coordinator-only signing key exists.

Retry the identical prepare or commit command after an uncertain result. Existing
valid receipts are returned without minting new signatures, and completed retries
resynchronize evidence without requiring a new deadline. New preparation writes
require the unexpired permit. A complete, durable ready set closes the decision
and may be packaged or delivered after that deadline; it cannot be renewed into
another attempt. This prevents renewal from racing independent local delivery.
A conflicting or partial
file is refused and preserved. Older quiescence operations refuse abort sidecars.

Neither readiness nor commit publication restores admission. Every source stays
blocked, successor outputs remain staged and customer keys remain sealed.
The separate local return, archive delivery and completion steps below implement
the return path; their expanded integration validation is still pending.
If unfenced sources advance or authorization expires before preparation completes,
use a fresh renewal ceremony below. Do not delete or rewrite evidence to force
a retry.

## Renewing interrupted preparation

Stop all original components again. Retain the exact original installation and
previous permit, and independently retain its fingerprint. Run
`machine-rollover-abort-renew-plan ORIGINAL_INSTALLATION CURRENT_INSTALLATION
PREVIOUS_PERMIT PREVIOUS_SHA384 SECONDS NEW_DRAFT`. Then obtain a new complete
current/successor approval set with the ordinary abort approve/authorize commands.
An earlier approval does not count toward this new quorum.

Renewal verifies the latest original-epoch signed state and the complete earlier
authorization chain. Every previously approved logical and Raft position is a
minimum; returning to a valid older image is refused. Existing preparation files
retain their exact signatures, bytes and file identities. A missing, corrupt or
undeclared preparation file is refused and preserved. Current data is never
replaced with capture bytes. Fresh approval binds all observed predecessor
evidence and the new attempt's random nonce.

Prepare each source with the new permit. Old primary startup blockers and the
first anchor remain intact. New attempt records use distinct nonce filenames;
old receipts do not satisfy new readiness. Once every new receipt is durable,
publish a new complete commit. Older permits refuse undeclared later-attempt
records and cannot silently resume across them.

The current format bounds a chain to **eight attempts total**, including the
initial attempt, and scans at most **4096 directory entries per source root**.
Exceeding either bound refuses without cleanup. Automatic chain compaction and
recovery after exhausting the attempt bound are not implemented; preserve the
complete stopped graph rather than resetting it. These limits and the remaining repeated-return and exhaustion recovery gates
must be included in deployment qualification.

Abort authorization and sidecar format 2 are a development format break. Earlier
format-1 abort artifacts are not converted automatically. Validate with fresh
disposable ceremony roots; do not remove an existing database or fencing evidence
to force compatibility. The earlier preparation/quiescence formats retain their
own versions.

## Verifying a decision without source access

Use `machine-rollover-abort-public-check COMMIT COMMIT_SHA384
VERIFICATION_CONFIG RECIPIENT_PUBLIC service|local-audit|receiver SCOPE NODE_ID`.
The verification configuration and public audit recipient must come from the
independently provisioned local deployment. Do not derive these trust pins from
the decision being checked. Retain the commit fingerprint through the operator's
independent approval channel.

This command verifies the public trust history, historical witness roster,
capture/transformation/preparation/quiescence approvals, every abort renewal
approval and the complete current ready set. It binds the requested local
component, original instance and locally pinned trust/recipient. It does not
open declared sources, staged outputs or their configurations, or contact peers.

Historical witness signatures remain checkable after their original inspection
window. This does not make an expired witness fresh, issue another authorization
or extend any preparation deadline. Ordinary current-state inspection retains
its existing freshness and custody requirements.

Success reports `verified_public_abort_decision_not_restored`, with
`source_state_inspected`, `root_custody_established`,
`source_admission_restored` and `successor_activated` all false. Public proof is
one input to the unfinished local finalizer, not permission to remove blockers
or skip inspection of the local root.

## Preparing one local return

After the complete decision is retained, stop the selected local component.
Run `machine-rollover-abort-local-prepare COMMIT COMMIT_SHA384 LOCAL_ARTIFACT
SIGNER_CONFIG`. The artifact file is the single original component object from
the accepted machine-inspection plan's `artifacts` list, including its original
database/descriptor and any Raft directory. Use this component's original current
machine signer. The command checks its local trust and audit-recipient pins
against the public decision.

This step holds only the selected component's ownership locks. It verifies its
approved directory identities, exact guard, data and fencing files, and reuses
the ordinary schema/signature/retained-state checks. Reads are restricted to an
exact local file allowlist. A Raft directory must have the node-anchor hash for
the same original instance. Other source, capture and successor roots need not
be accessible. Customer material remains encrypted and is not unsealed.

The signed `abort-return.pending` record contains the public decision, local
artifact, verified local pins and proposed transitioned-active guard. Publication
uses a private synchronized temporary file and a non-overwriting atomic rename.
A crash before publication leaves a non-authoritative `.local-return-*.new`
file; it is preserved and grants no admission. An identical retry can publish a
new complete proposal. After publication, retries return the same preparation
and candidate-guard fingerprints. Unknown or malformed published records are
refused and preserved.

Success reports `local_abort_return_prepared_not_admitted`, with
`startup_blocked=true` and both admission/activation flags false. The existing
guard and primary startup blocker stay unchanged. The active candidate is not
published as the live guard, and no intent is archived or removed. Retain the
same artifact and signer inputs for retries. Do not start the component or remove
blockers: the final guard/archive/runtime-proof phase is still unfinished.

Once local return preparation begins, use public decision verification and the
local preparation command for reconciliation. Earlier whole-graph preparation
checks remain strict and refuse the new local-return phase.

## Required outcome

An authorized abort returns only the original component instances and machine
epoch to service. Successor outputs stay staged. Customer keys, ciphertext,
Raft logs, snapshots, acknowledgements and current logical state are preserved;
no historical capture is copied over them. Startup remains cold and customer
keys remain sealed until the ordinary manual unseal ceremony.

Abort must refuse after retirement begins, including an incomplete or uncertain
retirement intent. It must not turn a missing file into evidence that retirement
never happened. Hold all original ownership locks while establishing this fact,
verify every source guard and recognized intent, and refuse unknown/conflicting
phases. An old prepared graph or quiescence permit alone cannot authorize abort.

## Fresh authorization and current source inspection

Create a fresh, bounded abort draft binding the original preparation and
quiescence operation, every actual source guard and intent, source instance IDs,
current/successor public authority rosters and the intended original-graph
configuration. Obtain the full current and successor approval rosters in a new
purpose domain. Customer unseal shares are not substitute machine approvals.

Reinspect the latest source state using public machine verification under custody.
The original capture remains lineage evidence, not a mandatory current-data
checkpoint. A still-active old majority may legitimately have committed newer
state after partial quiescence. Verify each node's signed state, schema, database
identity, storage policy, retained log and snapshot individually. Keep existing
anti-tamper and policy checks; do not make a generic 'ignore changed files' mode.
A common applied checkpoint is not required merely to authorize old-graph
catch-up. Never forge one by moving counters or rewriting newer records.

Machine trust, component placement and original root identities must remain
within the original-epoch contract. Authentication and profile-policy changes
must follow their existing authenticated update rules. The runtime admission
contract must distinguish immutable placement/trust pins from authorized mutable
policy; introducing abort must not accidentally make legitimate profile evolution
or credential-key refresh impossible after a restart.

## Prepare a return decision before admitting any source

Every source first receives durable abort intent and a signed ready state while
remaining unable to start. Reuse the mandatory startup-blocking contract: an
original active guard must have the primary admission intent installed before
any change; an already-quiesced source retains its original quiescence evidence.
Do not overwrite that evidence with a different kind of intent. New intent and
ready records bind exact predecessor hashes, original root/epoch and the fresh
abort authority. Use private files, held directory handles, file/directory sync,
non-overwriting receipts and exact-operation retry rules.

A partial prepare does not yet permit startup. Some unfenced old components could
still advance after an interruption. If that happens, obtain fresh approval of
the newly observed states. Explicitly authorize any superseded abort-preparation
records and preserve their chain; never silently refresh a signed baseline or
adopt unrelated changes. Recheck every source and staged output before deciding
the complete return operation.

Publish an immutable **abort commit** only with the complete ready receipt set,
current custody and proof that no source retirement has begun. All declared
sources must still deny admission at this decision boundary. No coordinator-only
secret may replace missing machine approvals.

## Delivering the committed decision

After the commit is durable, returning to the old graph is decided. Delivering
that same decision to a remaining node is reconciliation; do not require a new
wall-clock authorization window or availability of already-running peers just
to deliver an established decision.

For each local root, verify its ownership, instance, machine epoch, approved ready
state and public commit before publishing a transitioned-active guard. Archive
only the exact intent files authorized by that commit, synchronizing every move.
A crash between guard publication and intent archival must still refuse startup
until the same operation completes. Unknown, partial and conflicting files stay
untouched. An existing retired guard always refuses.

A transitioned-active phase is insufficient by itself. Runtime and ordinary
inspection must verify the complete public decision, its exact local binding and
configuration/update contract before listeners or customer-key work. The current
path-aware implementation verifies this proof without relaxing `Guard::admit`.
Older binaries continue refusing the transitioned state. Avoid hash cycles: the commit binds ready
receipts, and the final active guard binds the already-published commit.

### Local return artifact requirements

The return decision must be independently verifiable from its public authority
chain and complete ready set, anchored to the local pinned original machine
trust. Embedded public keys alone are insufficient. A local finalizer must bind
the approved component, instance, epoch, root-directory identities and exact
predecessor guard before changing admission. Any newer or undeclared local
preparation evidence must refuse; an older complete decision is not authority to
erase a newer attempt.

Publish a private, immutable local decision/proof artifact before publishing the
new guard. The guard retains the original instance and trust, increments its
revision, names the predecessor and binds the complete commit fingerprint.
Keep the primary startup blocker until all authorized intent evidence has been
archived durably and the local completion receipt exists. Every archive move
must use an exact, signed allowlist and a non-overwriting destination; customer
data, credentials and unknown files are never archive candidates. A crash at any
boundary must remain blocked or be an identical completed retry.

First delivery holds only the local component's ownership locks plus its public
decision. It must not reopen running peers, require their old file bytes, renew
an already committed deadline or wait for their availability. A completed retry
must verify static local admission proof without demanding that live logical
state still match the earlier checkpoint. First delivery must preserve the local
prepared data; ordinary authenticated catch-up begins only after admission.

Use one proof-verifying admission path across service storage, consensus, local
audit, receiver startup and ordinary public inspection. Keep `Guard::admit`
strict; no generic non-genesis acceptance flag is permitted. Runtime verification
must bind immutable placement and machine trust while allowing the existing
authenticated profile, policy and credential-key update rules. Returned startup
remains sealed. Public proof and inventory sizes must be preflighted against
their supported budgets before publishing a decision that depends on them.

Once a node resumes, normal authenticated consensus may advance its data. A later
node's finalization must not demand that running nodes still match the earlier
raw checkpoint. Permit ordinary original-epoch catch-up without changing the
local data to an older snapshot. Readiness remains subject to the usual majority,
keyring-freshness and manual-unseal checks.

## Acceptance evidence

- Full current/successor approvals; missing, duplicate, wrong-role, wrong-root,
  wrong-epoch and expired new authorization refusals.
- Partial quiescence, a real old majority making newer signed commits, partial
  abort preparation, renewed approval of actual state and original-graph catch-up.
- Interruption at intent, guard, ready-pin, receipt, commit and archival boundaries;
  identical retries and delayed delivery after the original deadline.
- Any retired source or uncertain retirement intent forbids abort. Staged outputs
  never become runnable. Stale quiescence/retirement approvals cannot operate on
  the returned graph without a new witnessed operation.
- Exact preservation of current customer ciphertext, disabled state, key wrappers,
  audit queues, acknowledgements, term/vote/commit and retained entry bytes.
- Cold sealed startup and ordinary manual unseal, later authenticated policy/profile
  changes, normal mutations and restart after a completed return decision.
- Both ciphers and real three-voter cases, including snapshots and uneven applied
  positions. Keep process-interruption evidence separate from power-loss and
  deployment qualification.

## Preparing the local metadata archive plan

After local return preparation, run
`machine-rollover-abort-local-archive-plan COMMIT COMMIT_SHA384 LOCAL_ARTIFACT SIGNER_CONFIG`.
Use the same exact decision fingerprint, local artifact declaration and original
machine signer. The command locks only this component and validates its original
prepared state. It writes a signed, immutable `return-plan.json` beside the guard.
It requires no access to other components' original directories.

The plan embeds the local preparation and pins the exact lifecycle metadata to
retain, assigning fixed archive names in a deterministic directory. It excludes
the live guard, payload databases, ownership anchors and private key files.
Repeated calls verify the existing plan and source inventory; changed or malformed
records are refused and preserved. Do not edit or delete these records to retry.

This planning command does not create the archive directory, move files, publish
the candidate guard or remove startup blockers. Its result explicitly reports
`files_moved: false` and `source_admission_restored: false`. The both-cipher archive
planning integration passed; execution and completion are separate commands below.
Their integration results remain pending until terminal results are recorded.
A successful build alone does not validate recovery behavior.


## Delivering and completing a local return

Run these commands on the original component's machine, with that component
stopped. Keep the committed public decision, its independently retained fingerprint,
the local artifact declaration and the original local machine signer available.
No peer needs to be online, and these commands do not open peers' source roots.

1. `machine-rollover-abort-local-archive COMMIT COMMIT_SHA384 LOCAL_ARTIFACT SIGNER_CONFIG`
   creates a private archive directory and an immutable signed execution record.
   It moves only the exact planned lifecycle records using non-overwriting
   renames, preserving file identities. Each move synchronizes both directories.
   The primary startup blocker and original guard stay in place. Success reports
   `local_abort_return_metadata_archived_startup_blocked`.
2. `machine-rollover-abort-local-complete COMMIT COMMIT_SHA384 LOCAL_ARTIFACT SIGNER_CONFIG`
   verifies that every nonprimary record is archived, checks unchanged local
   prepared data, and publishes the exact signed candidate guard. It then publishes
   a signed durable completion proof and archives the primary blocker last.
   Success reports `local_abort_return_completed`, with
   `source_admission_restored: true` and `successor_activated: false`.
3. Restart this component using its original machine trust and storage settings.
   The service starts sealed. Use the normal manual-unseal procedure. Consensus
   catch-up and readiness follow the usual majority and keyring checks; a return
   proof does not by itself make a node ready for customer traffic.

If an invocation fails or its reply is lost, preserve every file and retry the
same command with the same inputs. An archive entry must be in exactly one of its
signed original/archive locations with its original bytes, inode, owner and
permissions. No destination is overwritten. Unknown, altered or missing evidence
causes refusal. A staged temporary file is preserved as non-authoritative evidence;
its existence is not permission to remove a blocker or change the live guard.

Before completion, retries continue to require unchanged prepared local data.
After completion, the final command performs a read-only verification of immutable
proofs and ownership anchors, allowing legitimate newer data and a running local
service. It does not require an old snapshot or a new approval window. Do not rerun
preparation or archiving as a replacement for this completed-result check.

Service storage, consensus startup, local audit, receiver startup and ordinary
live public inspection use proof-aware admission. The generic guard verifier
remains genesis-only. Deleting a primary blocker cannot make a partial return
valid: a non-genesis active guard needs the full public decision, local signed
plan/execution/completion, the original pinned directories, and every archived
record. Genesis startup also refuses retained lifecycle evidence.

Current validation limits: individual return interruption and real-voter
checkpoints are recorded in [validation](validation.md). The format-2 preparation
now signs logical-to-canonical root bindings. Historical capture after return and
a complete subsequent standalone rollover passed natively and in the fresh
hardened Linux image for both storage ciphers. See [the returned-root
procedure](returned-capture.md) for the exact scope. Repeated abort/return cycles,
attempt-bound recovery, power-loss, production filesystem and deployment
qualification remain open. Earlier container unavailability is historical; it is
not the present validation blocker.

## Repeated-return requirements (implementation in progress)

A completed return followed by a successful forward rollover is a separate gate
from aborting and returning the same root again. Current return proof filenames
select a single local return. A later return must not overwrite those records or
mistake an earlier completion for authority to clear a newer blocker.

The next format must bind each plan, execution and completion to the complete
return decision fingerprint. Normal runtime admission must select exactly the
proof set named by its active guard; completion of an in-progress operation must
use its independently supplied decision pin. No scan for any valid old completion
may grant admission. A stale request must neither change the newer ceremony nor
report its current admission restored.

Preserve all previous records and archives, including their signed logical-root
bindings. Every new inventory and phase must account for retained baseline files
and detect their replacement or mutation. Immutable historical capture must
remain independent of original paths. A new filename or directory alone does not
prove that the prior return was complete or independently authorized.

Bound renewal attempts and completed-return history explicitly. Exhaustion must
refuse before a new durable quiescence when completion cannot be guaranteed.
Increasing an integer limit or deleting older evidence is not a recovery design.
A future compaction/recovery certificate must bind the exact prior history,
current guard, authority epoch and independently approved replacement checkpoint,
retain replay rejection and publish durably before any evidence is retired.
Until implemented, preserve the complete stopped graph at the bound.

Acceptance must exercise two genuine abort/return cycles with customer operations
between them, both storage ciphers, and native and hardened Linux runs. Check
stale first-cycle completion after second-cycle quiescence, changed older archive
metadata, missing or mixed decision pins, competing selectors, interrupted local
publication and capture with original paths unavailable. Failure must preserve
all prior evidence and keep current startup blocked. Returning successfully once
or completing only a forward rollover does not satisfy this requirement.


Format-3 groundwork now records the immutable inputs consumed by successful
admission verification. Fresh abort inventory rechecks their approved byte and
custody pins even while current guard interpretation is overlaid. The signed
abort evidence and local return preparation retain that exact inventory. Ownership
anchors remain independently inspected component inputs. The pin-check unit
passed for mutation, identical-byte replacement and undeclared reads; the existing
single-return/forward-rollover regression is running separately.

Decision-bound proof filenames, deterministic current-operation selection,
verification of every older archive directory's custody and exact membership,
completed-history bounds and two complete abort/return cycles remain unfinished.
Preserving a file hash alone must not permit redirecting an older archive through
a symlink or substituting its directory. Old guard bytes are historical facts,
not the current guard inode after a later authorized transition. These requirements
must be implemented together before repeated return is advertised.


Decision-bound proof paths and current-guard selection are now implemented under
validation. A return uses `<guard-stem>.return-<decision>.<phase>.json`, where the
decision is the exact SHA-384 fingerprint and phase is plan, execution or complete.
No current proof replaces an older decision's file. The runtime and captured
verifiers select the active guard's operation; invalid selected proofs do not
fall back to older returns. Genesis rejects the reserved return namespace.

Retained history verifies older plan, execution and completion signatures,
exact predecessor closure, metadata pins and archive membership. Live checks
retain each older archive's original private directory custody; captured checks
use signed root mappings and approved bytes only. Unexpected proof decisions or
archives refuse. A root is bounded to eight completed returns, independently of
the eight renewal attempts per abort. A new quiescence refuses at the completed
history bound. Recovery/compaction at that bound is not implemented.

The expanded integration scenario keeps the original return/forward path and
adds two genuine abort/return cycles followed by capture and forward rollover,
for both storage ciphers. It checks stale earlier completion after new quiescence,
older archive-directory redirection and replacement of the current completion by
an older valid proof. Native execution and strict lint are running; repeated
return remains unqualified until their terminal results and Linux gates pass.
