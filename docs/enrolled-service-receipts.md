# Enrolled-service activation receipts

This is the durable-evidence stage of
[service activation](learner-service-design.md), available through the Rust API.
It does not start customer/operator listeners, release quarantine, create a
voting owner or load resident storage keys. The supported operational CLI remains
[quarantined learner provisioning](learner-enrollment.md#target-cli).

## Preparation and independent custody

Begin with a freshly refreshed `cluster::service_activation::Authorized` owner from the
enrollment pipeline. Its actual sealed Store and Raft log retain both original
component locks. `prepare_service_activation` consumes that owner and produces a
`cluster::service_activation::receipt::Prepared` handle without writing any files.

The prepared receipt binds the current-root pin, canonical application path,
exact source challenge/grant and preparation time. The target signs it under a
separate receipt domain. Source grant verification authenticates the issuer
through independently known authority before considering its extending chain.
It checks the target instance, machine key, source voter role, logical head,
index/term bounds and grant freshness. A local receipt signature alone cannot
replace that source authorization.

Call `Prepared::plan` and durably retain those exact bytes in a new private file
outside the current application root. The plan includes both the independently
retained receipt pin and the complete prepared receipt. Keep the plan file and
its parent private and owned by the service account. Use non-overwrite creation,
file synchronization and parent-directory synchronization. Do not take an
expected pin from an inspected application root or overwrite an earlier plan
after an uncertain outcome. `Prepared::pin` exposes the public receipt identifier
for independent recording.

The plan contains public signed authority material, application paths and
operational metadata. It contains no storage keys or snapshot payload. Treat it
as private operational state; its metadata is not a formal privacy proof.

## Recording and interruption

`Prepared::record(plan_file)` rechecks the saved plan against the prepared
operation and the still-owned, freshly authorized application. It writes
`service-activation.<receipt-sha384>.json` beside `application.sqlite`, then synchronizes the file
and containing directory. The record stays bound to the exact admitted service
instance and canonical application root. Quarantine remains in place. The filename binds the operation even if a crash
leaves an empty record. Another operation retaining receipt evidence prevents
publication of a new one. The current-root inventory is bounded to 128 entries;
keep unrelated files outside this managed root.

Preserve both the plan and target files on an error, timeout or uncertain sync.
Obtain a new source grant through the existing opening/refresh pipeline, then
call `Authorized::resume_service_activation(plan_file)`. Resume validates the
old signed receipt at its preparation time and independently checks the new
owner's current grant. Historical receipt verification is not present startup
authorization.

Resume can create a missing record or complete an exact prefix of the retained
receipt, including an empty file left after creation. It appends only the missing
suffix and synchronizes the result; it never truncates, replaces or silently
regenerates receipt evidence. An already complete exact record is reconciled
without a second operation. Different bytes, trailing data, symlinks, hard links,
public permissions or an unexpected owner are refused. A new activation plan
cannot overwrite another operation's incomplete or completed record.

If the independent plan is missing or corrupt, preserve the target files for
investigation. A hash alone cannot reconstruct the original randomized signed
receipt. This API does not invent replacement evidence or treat a missing plan
as an instruction to reset the installation.

## Continuing ownership

Successful recording returns `receipt::Recorded`, which still contains the
sealed owners and a fresh source authorization. `Recorded::observe` checks the
actual owned application, current grant, pinned receipt bytes and recorded
logical minimum. Legitimate newer committed state is allowed only when its
rooted chain extends the recorded chain and its state neither rolls back nor
forks the recorded minimum. The same node ID or credentials cannot substitute a
different opened application inode for the retained owner.

`Recorded::into_authorized` returns to the restricted sealed preparation stage.
It grants no customer-service or key-custody rights. The `learner-service` command
consumes recorded ownership through the common daemon startup, verifies a fresh
source grant and attaches configured service policy and audit subsystems. It
retains the quarantine marker as a generic-startup rejection fence; an explicit
process-local permit authorizes the managed path. Learners remain sealed and
non-ready. This runtime implementation is under validation and must pass the remaining
[activation acceptance gates](learner-service-design.md#acceptance-gates).
Do not remove the quarantine marker manually.

## Scoped checks

The two `service_activation_receipt_` library cases exercise both storage ciphers,
independent-plan requirements, actual component locks, tampering, committed
progress, removal refusal and interruptions after creation, writing, file sync
and directory sync. They also exercise exact-prefix completion and conflicting
operation refusal. Run them with:

```sh
cargo test --locked --all-features --lib service_activation_receipt_ -- --nocapture
```

Require exactly two passing cases. The existing
`service_activation_refreshes_owned_state_with_fresh_challenge_and_recovers_uncertain_copy`
case checks the shared grant-validation path and snapshot-copy recovery. The
actual `learner_provision_cli` process case covers the common daemon entry point.
See [validation](validation.md) for current results and scope; these checks alone
do not establish complete service activation or release qualification.
