# Maintenance outcomes and cancellation

Use this procedure after a lost commit reply, a client timeout, restart or a later
key operation. The private operator API retains the latest **32 committed
maintenance generations**, including both unseal rekeying and storage rotation.
Each receipt commits atomically with its hierarchy change, protected inventory
and completion audit. Receipt metadata contains no shares, parent keys, storage
keys or customer document data.

This lookup does not submit shares, retry a mutation, renew credentials or unseal
the service. Normal workloads do not require a human to stay logged in. A human
operator with the `status` role can query outcomes while the service is sealed.
Use a current human credential in the existing operator configuration; workload
credentials cannot use the private operator API.

## Save the immutable proposal

Keep the output from the original start request before collecting approvals:

```sh
umask 077
pqc-control rotate-storage-start operator.json > maintenance-session.json
```

The saved response contains `maintenance.intent` and
`maintenance.intent_sha384`. Keep that original file even after the collection
session ends. It is metadata, not an approval or an unseal credential. The CLI
requires a bounded regular file, at most 16 KiB, with mode 0600 or 0400 and no
symlink. Do not put share files or bearer tokens in it.

The default is `manual-only`. Choose the distribution policy **before** collecting
approvals; it becomes part of the immutable intent and cannot change at commit:

Run these commands on the current leader's host, or from an approved local
environment with access to its private operator socket. The initiating human
needs `rotate-storage`; each current-share approver needs that role and its
assigned custodian slot. Use separate authenticated human identities for the
quorum. Workload credentials cannot start or approve this ceremony. Protect the
operator configuration, token file and share files as described in
[manual sealing and key maintenance](sealing.md).

```sh
pqc-control rotate-storage-start operator.json manual-only > maintenance-session.json
pqc-control rotate-storage-start operator.json availability 2 3 > maintenance-session.json
pqc-control rotate-storage-start operator.json compromise-recovery > maintenance-session.json
```

Run only the command for the intended policy. Availability recipients must be
current trusted members, listed once in ascending order, excluding the initiating
node. Every selected recipient must already be unsealed and acknowledge
preparation; the service never silently drops a failed recipient. To choose a
different set, close/reconcile the original attempt, then create a new proposal
and obtain a new quorum. Rekey proposals remain manual-only.

Manual-only and compromise-recovery transfer no new storage keys. Storage
rotation completion returns `maintenance_result`, containing the durable
`receipt` and `excluded_nodes`. Excluded peers may seal when they encounter the
new hierarchy; they need a current human quorum to reopen it. An availability
receipt proves commitment, **not adoption**: query target observations below.
Neither mode auto-unseals a node or makes a restarted node ready.

Compromise recovery deliberately excludes every other member. Review trusted
hosts and credentials before choosing recipients for a later availability
rotation. If unseal shares or customer private keys were exposed, storage
rotation alone does not revoke those secrets: use verified unseal rekeying or
customer-key replacement as appropriate. Old backups remain a separate recovery
and revocation concern.

## Query after uncertainty

```sh
pqc-control maintenance-outcome operator.json maintenance-session.json
```

The command also accepts a private JSON file containing only `intent` and
`intent_sha384`. It verifies their binding before sending, then checks the
response against that exact session, digest and target set. It does not print
credentials or key material.

The equivalent endpoint is `POST /v1/system/key-maintenance/outcome` on the
private operator listener. Its JSON body contains the complete immutable
`intent` and its `intent_sha384`; both must agree. This read route has an 8-KiB
body limit and one dedicated lookup worker. Other ordinary operator routes retain
their smaller limits and separate lifecycle-worker budgets; lookup overload does
not consume those workers. See the
[operator OpenAPI contract](operator-openapi.json) for exact fields and errors.

| Outcome | Meaning | Operator action |
| --- | --- | --- |
| `committed` with a matching receipt | The exact operation exists in authenticated retained history | Inspect its generation and the target observations; do not repeat the rotation |
| `unknown` with no receipt | No matching retained receipt was obtained | Reconcile the original operation; do not infer rollback or start another operation blindly |
| HTTP/CLI error | The read could not be completed or authenticated | Restore the required access or node connectivity and query the same saved intent |

A successful query or zero CLI exit code is not itself proof of commitment.
Inspect `outcome`. Retention expiry, an older restored signed store and an
unobserved commit can all leave a receipt absent. This history is not an external
monotonic witness or a backup implementation. Keep the original completion
response and protected audit evidence when longer retention is required.

Known authenticated historical receipts can be reported from local storage
without a live majority. A missing local receipt in clustered mode requires a
majority-confirmed refresh; failure returns unavailable. Peer observations always
require a fresh majority-confirmed view. As with private status, human identity
checks use locally committed identity policy during a partition; token expiry
and locally known denials still apply. This permits historical metadata reads,
not key changes or customer-key use without their normal authorization.

## Interpret targets separately from commitment

Every exact required target stays in `targets`, including unreachable targets.
`observation: null` means no authenticated reply was obtained. A non-null
observation is a point-in-time peer statement verified by the service, not a
promise of future availability or a separately exported signature proof.

| Phase | Meaning |
| --- | --- |
| `prepared` | The exact candidate was retained until its reported expiry |
| `committed` | The target observed the matching receipt but has not reported adoption |
| `adopted` | The target observed that committed keyring as current in open custody |
| `superseded` | The receipt remains in history, and a later hierarchy is current |
| `sealed` | The target is closed; the separate `committed` flag reports whether the matching receipt was found |
| `retired` | The exact uncommitted intent was retired in that custody admission |
| `expired` | The retained preparation or intent expired |
| `unknown` | An authenticated observation could not establish the requested outcome |

An unreachable peer is not equivalent to an authenticated `unknown` reply.
Neither proves rollback. A global commit can also advance after a target
observation. Prefer the durable matching receipt when reconciling commitment.
Use private readiness checks and the documented manual recovery procedure to
assess whether a node can actually serve customers.

## Cancel a collection session

Use the original session ID and intent digest with
`pqc-control maintenance-cancel operator.json SESSION_ID INTENT_SHA384`.
Cancellation requires the corresponding rekey or rotation role and cannot
cancel a running commit. Its `cancellation.local_session_closed` field confirms
that the local collection session ended. Its target observations do not assert
global rollback. The protected cancellation audit records the exact digest and
bounded target observations together.

For an internal availability intent, cancellation attempts exact target
retirement within a bounded total budget. A matching committed receipt takes
precedence, and its candidate is not discarded. For an uncommitted predecessor,
the target retires the intent, clears its pending candidate and invalidates
matching in-flight challenges. An already running local decoder can finish its
bounded work but cannot stage afterward. No control reopens closed custody.

An unreachable target may retain its candidate until the original lease expires.
Retirement observations are memory-only and tied to that custody instance;
restart loses them and starts sealed. If cancellation returns an error after
acting, query the same original intent. Never treat a failed response as a
rollback assertion or weaken quorum, identity or key checks to make progress.

## Development format and QA

The receipt table uses format 1 in the authenticated application schema. The
cluster manifest is version 16; hierarchy/keyring/receipt formats remain 7/2/2.
Provision fresh homogeneous development stores. Earlier stores are rejected
without implicit schema repair; preserve existing files rather than deleting
keys to bypass that check.

QA should exercise timeout reconciliation after later operations, sealed restart,
32-generation retention, tampering and failed completion-audit rollback;
status-only human access versus workload rejection; cancellation races and
unreachable targets; and the real operator CLI. See
[QA instructions](qa-handoff.md) and [validation evidence](validation.md).

## Cancellation before and after transfer

Before any distribution is attempted, cancellation closes the local collection
and returns unobserved target entries; it sends no unnecessary retirement
requests. After a distribution attempt, failed commit cleanup requests retirement
for the exact intended targets. These best-effort observations never assert
rollback. A receiver that has authenticated the exact committed receipt reports
commitment and does not erase an adopted keyring. Unreachable candidates retain
their original bounded leases; cleanup cannot extend those leases.


## Authority changes during an unfinished proposal

A clustered proposal retains the exact live authority used at preparation.
Replacing or suspending that authority invalidates the unfinished proposal;
restoring equal public contents does not restore its authorization. Maintenance
requires a stable three- or five-voter configuration. Learners are excluded from
its voter/target selection, and joint membership transitions refuse maintenance.

If a request timed out or lost its response, reconcile the saved intent against
committed outcomes before deciding what happened. An invalidated local proposal
is not proof that a previously submitted operation rolled back. Start a fresh
session and collect fresh approvals when the old proposal is no longer current.
Do not reuse an old transfer capability or treat a fresh transport connection as
renewed human authorization. Historical receipt/adoption authorization separates current membership from the
old intent; its model coverage does not enable online membership.


## Historical outcomes after membership changes

Use a current authorized credential and the original saved immutable intent.
Current machine participants authenticate the request; the old intent's machine
trust or voter list does not authorize a new transfer. An exact authenticated
retained receipt may still establish commitment after those values change.
Cancellation reports that commitment and preserves an eligible candidate.

An older-authority intent with no retained matching receipt yields `unknown` and
cannot retire a live candidate. A removed/unreachable target yields no current
authenticated observation. Neither result is proof of rollback. A current voter
can observe historical results even if it was not in the old voter list, but only
an originally named, still eligible target with an unexpired exact candidate can
adopt the current committed keyring. Later hierarchy generations, lease expiry,
sealing or restart retain their existing manual-recovery rules. Real online
role-removal and new-voter custody integration remains unfinished. Learner
admission is a separate supported action, not proof of those custody workflows.
