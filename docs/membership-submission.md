# Worker-owned membership submission boundary

Status: manifest 35 implements admission, learner removal, explicit promotion,
five-to-three voter removal and one-voter replacement, with separately approved
joint completions. Removal/replacement have scoped native and hardened process checkpoints;
consult `online_actions`, [the removal runbook](member-removal.md) and current
[validation evidence](validation.md). The operator commit route uses the actual
human approval collection. Admission requires the joining machine's possession
proof; promotion and replacement collect fresh managed-learner readiness inside
the submission reservation. Other actions forbid possession input. Managed
learner startup and manual unseal remain separate procedures.

## One reservation from preparation to proposal

`Store::submit_membership` uses the same preparation routine as
`with_membership_preparation`. It establishes a fresh majority barrier, reserves
the drained leader's next position, refreshes replicated authorization state and
derives assertions from the actual collection. The isolated model must produce
the exact reserved term/index. The prepared packet is sent to the worker with
that reservation's opaque identifier and a bounded live revalidation callback.
A packet retained from a prior preparation scope cannot substitute for this
reservation.

The worker requires the matching current reservation, unchanged leadership/log
position, a canonical packet and the exact bound entry coordinates. A matching
attempt consumes the reservation once, including on refusal; an unrelated caller
cannot consume another owner's reservation. Full proposal validation uses an
outer transaction that is always rolled back. Supported-action admission is a
prerequisite, not a flag callers can override. `online_actions` explicitly lists
the enabled actions; a true availability flag does not enable other operations.

Immediately before proposing, the worker checks the reservation deadline again
and revalidates the current identity-manager binding, collection authorization,
credential expiry, custody phase/epoch and hierarchy generation. Identity-manager
clones share policy, denials, revision and fault state; they are live observation
handles rather than stale copies. The worker callback performs only local checks;
it must not request another worker action or database synchronization.

The consensus library receives the canonical `ConfChangeV2`. Acceptance requires
the exact entry to be present at the reserved position in its local log and the
pending configuration index to agree. A library return without that exact append
is not reported as accepted. Ordinary proposal sources remain fenced while a
configuration entry is pending application, preventing them from planning against
its application predecessor.

## Outcomes and uncertainty

`MembershipAccepted` contains the term/index of local proposal acceptance. It is
not a durable commit receipt, quorum commitment or proof of completion. The
current guard permits `admit-learner` and the explicit three-to-five promotion
and completion actions. Arbitrary joint transitions, removal and replacement
remain unavailable even with enough approvals.
Authenticated learner transport can acknowledge replication but cannot originate
leadership, vote, snapshot, read or proposal messages. Leadership transfer selects
only current or outgoing voters, never a learner's reported key readiness.

If the response channel is lost or the five-second wait expires, the caller must
preserve the original operation ID and diagnose the outcome. A timeout cannot
undo a proposal already accepted by the worker. The worker's durable application
path produces the protected outcome receipt after commitment; the operator
outcome workflow synchronizes with a majority and reconciles that receipt.
Local receipt absence alone is not proof of rollback. Do not create a replacement
operation ID to conceal an uncertain outcome.

## Operator submission and lookup

Complete [the approval ceremony](membership-approvals.md) on the current unsealed
leader. Every approver needs their own human identity, configured MFA, custodian
slot and membership-admin role. The target signs the independently reviewed
candidate using `membership-possession CANDIDATE EXPECTED_SHA384 IDENTITY_CONFIG
NEW_PROOF`. This command creates a private, non-overwriting proof file, never
copies the private machine key and does not admit the node.
`IDENTITY_CONFIG` is the target's standalone machine-integrity configuration
(`scope`, `node_id`, `secret_key_file`, `trusted_keys_file` and
`audit_recipient_file`), not its JWT policy or operator socket configuration.
Use the cluster's public audit recipient for later enrollment. Copy only the
public proof to the submitting administrator; keep the private machine key at
the target. Possession does not prove that the target is online or ready.

Use `membership-commit OPERATOR_CONFIG OPERATION_ID INTENT_SHA384 POSSESSION_FILE`
with the original selection. The server performs final live authorization under
the same reservation as preparation. HTTP 202 reports an attempted submission:
`proposal_accepted` includes its term/index; `outcome_unknown` means acceptance
could not be confirmed. Both have `commit_confirmed: false`. Preserve the exact
operation ID and intent digest on every error, timeout or disconnected response.

Use `membership-outcome OPERATOR_CONFIG OPERATION_ID INTENT_SHA384` to look up
the protected receipt after a fresh majority synchronization. `committed` includes
the verified receipt. `not_observed` has no receipt and explicitly does not prove
rollback. Do not automatically submit a replacement operation after absence or
an uncertain response. A matching committed lookup clears this node's submitted
pending tracker; the durable receipt survives a new leader or restart.

A submitted tracker cannot be approved or submitted again. Explicit cancellation
after an attempt only closes local tracking and records that fact; it never
undoes a proposal or commitment. Pending memory can disappear on restart, so keep
the original identifiers independently of the process.

## Remaining live integration

The [storage-owner restart/replay/snapshot path](rooted-storage-replay.md) now
preserves rooted committed state. Owned committed configuration publication
updates peer admission and sender pools; enrollment authenticates unknown target
snapshot signers through independently pinned rooted authority.

The restricted [learner runtime](learner-enrollment.md#quarantined-learner-replication)
can receive replication while sealed and quarantined. Provisioning transport and
service CLI integration and promotion now have dedicated workflows; the latest
validation entries define their evidence. Removed-member draining/key clearing
and lost-voter replacement remain open. Retirement proofs
need the complete component-frontier capture protocol. Do not enable additional
actions by removing the supported-action, custody or quarantine guards.
