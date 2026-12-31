# Operator and user guide

For the fixed-roster HA candidate, begin with the
[three-voter deployment handoff](ha-deployment.md), then use the lifecycle
procedures in this guide. The [completion checklist](ha-release-checklist.md)
records current candidate evidence separately from advanced development work.

Start with the [project setup](../README.md#build-and-run-locally). Use this page
to find the procedure for your role. The service is not automatically unsealed
at startup; plan custodian availability before a restart.

| Task | Who | Instructions |
| --- | --- | --- |
| Install, build and configure | Deployment administrator | [Setup and container instructions](../README.md#build-and-run-locally) |
| Configure human identities, roles and workload JWTs | Identity administrator | [Identity requirements](identity.md) |
| Prepare and pin a public founding-authority candidate | Deployment administrator | [Offline founding preparation](founding-authority.md); online admission requires the separate approved workflow |
| Expand three voters to five using two managed learners | Human membership administrators | [Promotion and explicit joint completion](learner-promotion.md); consult its current validation status |
| Remove a member or replace a lost voter | Human membership administrators and target custodian | [Removal, replacement and outcome reconciliation](member-removal.md); consult current qualification status |
| Run the independent TLS audit receiver | Audit receiver operator | [Audit receiver](audit-receiver.md) |
| Configure receiver retention or export a stopped checkpoint | Audit receiver operator | [Receiver retention](audit-receiver-retention.md) |
| Configure encrypted audit persistence or decrypt a captured envelope | Audit custodian/reader | [Audit envelopes](audit.md) |
| Inspect seal/shutdown audit failures | Authorized operator and audit reader | [Lifecycle fallback evidence](lifecycle-audit.md) |
| Provision node-local HTTP denial audit | Deployment administrator | [Local denial audit](local-denial-audit.md) |
| Understand guarded development state and startup refusals | Deployment administrator | [Mandatory component admission](component-admission.md); fresh guarded state required; quiescence, return and successor activation use dedicated proof-aware workflows |
| Investigate a voting-metadata startup refusal | Deployment administrator | [Signed hard-state storage](raft-hard-state.md); preserve the application/log directories and independent pins; do not reset term/vote or delete state to bypass verification |
| Quiesce stopped original components after preparation | Machine-key custodians | [Source quiescence](source-quiescence.md); successor activation remains unfinished |
| Inspect, authorize, prepare and commit a return decision | Machine-key custodians | [Abort workflow](source-abort-design.md); a committed decision alone leaves sources blocked |
| Verify a public return decision against local trust pins | Deployment administrator | [Public decision verification](source-abort-design.md#verifying-a-decision-without-source-access); establishes authorization, not source custody or admission |
| Prepare one local return while other roots are unavailable | Local machine-key custodian | [Local return preparation](source-abort-design.md#preparing-one-local-return); guard and startup blocker remain unchanged |
| Plan and deliver exact local recovery metadata | Local machine-key custodian | [Archive delivery](source-abort-design.md#delivering-and-completing-a-local-return); component stopped, primary blocker retained |
| Complete or verify an original-source return | Local machine-key custodian | [Local completion](source-abort-design.md#delivering-and-completing-a-local-return); implementation under expanded validation, restarted service remains sealed |
| Select and complete terminal source retirement | Current and successor machine custodians | [Retirement](source-retirement.md); offline whole-graph custody, separate full approvals, integration validation running; does not activate successors |
| Verify retained retirement authority without old filesystems | Deployment administrator | [Public retirement verification](source-retirement.md#public-certificate-verification); independent original/successor pin required, no custody or activation granted |
| Check proposed successor public settings | Deployment administrator | [Successor configuration](source-successor-configuration.md#checking-proposed-configuration); exact prepared roots and policies, no private credential loading, readiness or activation |
| Generate proposed successor settings | Deployment administrator | [Generation](source-successor-configuration.md#generating-proposed-settings); captured public material, explicit local credential references, external JWKS provisioning; no readiness or activation |
| Approve exact successor configuration | Successor machine custodians | [Configuration decision](source-successor-configuration.md#configuration-decision); full signer roster, independently recorded hashes, native both-cipher checkpoints; does not install readiness or activation |
| Preflight one component's local credentials | Assigned successor custodian | [Credential checks](source-successor-configuration.md#checking-local-credentials); signing identity and TLS pairs, signed short-lived observation, native/Linux both-cipher checkpoints; no data custody, network check or readiness |
| Select one prepared successor locally | Assigned successor custodian | [Local readiness](source-successor-configuration.md#preparing-one-local-successor); exact local custody, durable selection and retry/status with native/Linux standalone checkpoints; no activation |
| Authorize the complete successor decision | Coordinator and all successor machine custodians | [Activation authorization](successor-activation.md); exact readiness/configuration coverage, fresh full-roster approvals and durable public commit with native/Linux standalone checkpoints; local completion and runtime admission implemented under validation; follow dedicated completion/status commands |
| Prepare a local successor handoff proposal | Assigned successor custodian | [Local handoff](successor-activation.md#prepare-one-local-handoff); exact local custody, signed candidate and exclusive retry/status under validation; guard/quarantine unchanged, no admission |
| Initialize, unseal, seal, rekey or rotate storage keys | Authorized custodians | [Sealing and key lifecycle](sealing.md) |
| Recover lost identity administration | Deployment administrator and current custodians | [Authorization recovery](authorization-recovery.md), explicitly enabled before use |
| Select encryption/signature profiles and data visibility | Application developer | [Profiles](profiles.md), [encryption configurations](encryption-profiles.md), [data boundaries](customer-data-boundaries.md) |
| Integrate an application | Application developer | [SDK overview](../sdk/README.md), [API guide](api.md), [customer contract](openapi.json) |
| Bootstrap and operate a cluster | Cluster administrator | [Raft guide](raft.md) |
| Register an approved learner and reconcile its outcome | Human membership administrators and target custodian | [Submission workflow](membership-submission.md); `admit-learner` uses distinct approvals and target possession; promotion has its own runbook |
| Provision and restart quarantined learner replication | Cluster administrator and target custodian | [Target CLI](learner-enrollment.md#target-cli); private source operator access, without promotion or customer-service activation |
| Inspect stopped machine-trust artifacts and derive configured inventory | Deployment administrator | [Offline preparation](machine-inspection.md), [stopped cluster checks](stopped-cluster-checkpoint.md), [fresh witnesses](inspection-witnesses.md); these checks do not activate outputs |
| Prepare and verify quarantined component copies | Deployment administrator and machine-key custodians | [Capture](quarantined-staging.md), [local-audit transformation](local-audit-transformation.md), [receiver transformation](receiver-archive-transformation.md), [service/Raft transformation](service-state-transformation.md), [complete artifact graph](artifact-graph-preparation.md); these checks do not activate outputs |
| Check process health and customer readiness | Monitoring administrator | [Monitoring guide](monitoring.md) |
| Use the private operator API | Authorized operator | [Operator contract](operator-openapi.json) |
| Reproduce checks and assess current limits | QA | [QA handoff](qa-handoff.md), [validation evidence](validation.md), [implementation specification](capability-roadmap.md) |

## Normal operating sequence

1. Provision separate customer and operator Unix sockets with restricted access,
   persistent storage, configured identity keys and the intended storage cipher.
   Use the example configuration as a template, replacing its placeholders.
2. For clustered operation, complete the explicit bootstrap procedure for each
   configured voter. Never delete voting state to repair an election problem.
3. Provision the explicit machine identity and public trust described in
   `identity.md` and `raft.md`; this is required in standalone mode too. Keep its
   files separate from custodian shares. Then have custodians initialize/unseal as described in the lifecycle guide. In a
   cluster, unseal each node intended to be an eligible standby.
4. Verify liveness and readiness using the monitoring guide. Route customer
   traffic only to a ready node. Readiness is a point-in-time check, so clients
   must still handle errors and uncertain mutation responses safely.
5. Let applications authenticate with scoped workload JWTs. Human custodians
   do not need to remain logged in. Credential expiry does not seal the service.
6. Schedule rekeying, rotation and planned restarts with custodian availability.
   Review the immutable maintenance intent and keep its session ID and digest
   for every share/commit/cancel request. Compare both with the durable receipt
   after an uncertain response; never treat a timeout as rollback. The available
   default workflow is manual-only. Explicit availability rotation can prepare
   already-unsealed selected standbys; excluded, offline, sealed or restarted
   peers still need manual unsealing. Verify adoption separately from commitment.
   See [the ceremony and recovery procedure](key-maintenance-outcomes.md).
7. For continuous audit operation, provision the independent receiver and
enable [automatic publishing](audit-publisher.md) explicitly. Watch delivery
statistics independently of customer readiness. Receiver outage does not erase
queued events. Source [queue limits and acknowledged retention](audit-outbox.md)
bound occupancy; without delivery the default queue eventually fills and audited
operations fail closed. Receiver retention, broader local-denial coverage and capacity
qualification remain unfinished.

## Troubleshooting order

Check socket permissions and process liveness first, then authenticated operator
status, seal state, identity configuration and cluster quorum/leader state. A
healthy process may be sealed; restarting it repeatedly does not supply shares.
If a mutation times out, inspect its status/receipt before retrying. Do not weaken
token validation or switch ciphers to work around an initialized database error.
Do not upload credentials, share files or database contents into support logs.

Hardware integration, backup implementation and formal privacy proof mechanisms
are separate workstreams. The [specification](capability-roadmap.md) distinguishes
implemented behavior from planned capabilities.

## Cluster configuration refusals

The current development cluster format is manifest 35. Its authenticated applied
configuration is mandatory: editing seed addresses or voter lists cannot repair
a missing record or authorize a new member. Use the explicit `online_actions`
list to discover supported typed operations. Rooted clusters implement admission,
managed learner startup, explicit promotion, learner removal, five-to-three
removal and one-voter replacement, with separate joint completions. Consult the
[removal runbook](member-removal.md) and [validation](validation.md) for current
qualification. Keep the original pinned founding document; do not edit seed
peers to simulate an authority change.

If startup rejects membership, preserve the complete state directories and the
redacted error, node identity, configured cluster identity and build version.
Check that the deployed build and development format match. Do not create a
missing membership row, edit its index, flatten a joint configuration, replace
voting state with a peer's files or disable signed-state checks. A refusal is
not permission to bootstrap the same directory again.

For disposable development tests, explicitly choose a new empty directory and
bootstrap a fresh cluster. Preserve any existing directory containing valuable
keys; this format change has no migration procedure. See the
[membership contract](cluster-membership-design.md) for the distinction between
persisted configuration and the remaining online administration workflow.

The [atomic application engine](membership-application.md) is a library component,
not an operator command. Its signed receipt is staged until the caller commits
the surrounding transaction. Do not use a prepared packet or public successor
verification as permission to change a running cluster. The live operator route
performs its own authorization, reservation, proposal and outcome checks. The
enrollment and quarantined learner APIs alone do not activate customer service.
Managed startup, promotion and manual unseal are separate operator procedures.


For standby audit forwarding, machine identity purposes, confirmation semantics
and failure limits, see [peer audit sequencing](peer-audit.md).

## Uncertain operator output

Operator commands create private output files exclusively. A failed write,
file synchronization or parent-directory synchronization preserves the new
file, which may be partial or complete. Share-set and generated-identity commands
also preserve the entire uncertain output directory, including earlier successful
files. An error does not establish that nothing was written. A later invocation
refuses to overwrite the retained path or reuse that directory.

Preserve the file, its containing directory and the command's diagnostic output.
Use the workflow's dedicated status or public verification command when one is
available. Do not reuse an uncertain artifact as authority merely because it is
present, and do not delete it to make a retry appear fresh. If the workflow does
not support reconciliation, retain the failed output for investigation and use
an explicitly new output location only after determining whether the operation
already changed durable service state. Keep private key and share files out of
support logs and ordinary diagnostic bundles.

## Reconcile maintenance after a lost reply

Keep the original start response and use the private
[maintenance outcome and cancellation procedure](key-maintenance-outcomes.md).
It checks an exact retained receipt rather than assuming the latest operation is
still the requested one. Unknown, expired or unreachable target observations do
not establish rollback. Querying while sealed never opens custody.

## Pending membership approval collection

Use [the pending approval runbook](membership-approvals.md) for the private
start, approve, local status and cancellation commands. A collected quorum does
not change membership by itself. Continue with [supported submission and protected
outcome lookup](membership-submission.md). Use the
[target CLI](learner-enrollment.md#target-cli) for provisioning and quarantined
replication; customer-service activation is unfinished.
