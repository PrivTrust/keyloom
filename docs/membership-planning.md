# Plan a membership transition

Status: offline deterministic planning and pinned plan verification are available.
This tool does not contact a service, open a database, authenticate a joining
node, collect operator approvals or change membership. Only the separate
[live submission workflow](membership-submission.md) can propose `admit-learner`;
other role changes remain guarded.
The separate [pending collector](membership-approvals.md) can observe inert human
approvals without changing that roster.

Build the host-side `pqc-control` with `operator-cli`. Copy the
[example input](../config/membership-plan.example.json) into a protected operator
directory and replace its configuration and retired IDs with independently
verified current state. A manually supplied input is not evidence of live state.

Run `pqc-control membership-plan INPUT NEW_PLAN`, then independently review the
new file and returned `plan_sha384`. The output is a new mode-0600 file; an
existing file or symlink is not overwritten. Run
`pqc-control membership-plan-verify PLAN EXPECTED_SHA384` using the reviewed digest.
The summary explicitly says `runtime_authorization: "none"`. Standard operator
client memory protections apply. Neither command needs a bearer token or a
machine signing secret.

## Inputs and results

`version` is 1. `configuration` contains every complete configuration field:
`voters`, `learners`, `voters_outgoing`, `learners_next`, and `auto_leave`.
Use ascending unique nonzero IDs. `retired_node_ids` is the complete sorted
retirement inventory, disjoint from all current members. The tool bounds active
members to sixteen and retired IDs to 4096; exceeding either bound is a refusal.
Input and output documents are bounded to 256 KiB.

| Action | Input | Planned result |
| --- | --- | --- |
| `admit-learner` | `node_id` for a fresh, never-retired identity | Adds one nonvoting learner. |
| `remove-learner` | `node_id` for an existing learner | Removes the learner and adds its ID to the retirement inventory. |
| `enter-joint` | Sorted `voters` containing the complete target voter set | Computes explicit joint consensus. New voters must already be admitted learners. Removed outgoing voters remain members until exit. |
| `leave-joint` | No extra fields | Preserves the complete restored joint configuration, then computes its final exit and retires IDs that actually disappear. |

Voter targets must retain at least three voters. The planner can represent
intermediate even-sized configurations; four voters still tolerate only one
failed voter, as three do. Initial deployment targets remain three and five.
No other action may start while a joint configuration is pending. Automatic
joint exit is not requested by a new plan. Existing restored joint state retains
all outgoing and deferred learner fields until explicit exit.

The plan contains its complete input, complete result, cumulative retired IDs
and the exact context-free encoded `ConfChangeV2`. The future signed entry
envelope must bind its authorization context separately. Verification recomputes the result with
the consensus library and compares every field. The plan digest uses a separate
domain. Plans use canonical JSON: editing, reordering or adding whitespace to an
output is rejected. Edit the input and create a new reviewed plan instead.

## Authorization and operational limits

Planning promotion does not establish catch-up, transport authorization, machine
key possession, storage-key readiness or local ownership. Planning replacement
does not establish a healthy live majority. These must be checked by the eventual
online commit path under a current rooted authority view.

The human approval collector binds a plan to a fresh random operation ID, the
verified live-state coordinates and complete target-authority digest, a ten-minute maximum validity period and a
pinned distinct-approver threshold. It requires explicit human
`membership-admin` bindings and distinct custodian slots, and revalidates policy,
credentials and live denials before returning redacted assertions. Assertions
are server observations, not independent human signatures. The collector does
not persist an outcome or apply a configuration entry.

Before online changes can be enabled, integrate [rooted successor verification](membership-successors.md) with
peer admission and readiness, final commit serialization, signed
state/receipt/audit application, replay, snapshot and transport publication.
Neither these tools nor the collector bypass the current refusal of non-normal
Raft entries. See [the transition contract](cluster-membership-design.md).
