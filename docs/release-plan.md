# Incremental release plan

## Current goal: deliver fixed-roster HA

Finish and validate the existing fixed-roster Raft implementation as a
production-deployment candidate. Standalone SQLite operation is an existing
baseline, not the next delivery milestone. Preserve existing work and evidence.
Do not expand advanced ceremonies before closing this HA milestone.

## Immediate release scope

Support one explicitly documented fixed roster of at least three voting nodes,
with persistent per-node storage, authenticated cluster communication, leader
selection, replication, safe failover and customer request routing. Document
manual unseal requirements for each node and their effect on availability.
Retain supported profiles, identity, all six SDKs including WASM, key hierarchy,
verified rekeying, storage-key rotation, audit handling and health diagnostics.

## Acceptance gates

1. Identify and freeze the candidate source and matching build artifacts.
   Inventory actual failures and missing evidence; historical passing builds
   do not qualify newer source. Keep one concrete blocker list.
2. Demonstrate committed-state replication across the documented roster,
   leader election and failover after graceful stop and forced loss, safe
   minority behavior during partition, and convergence after rejoining.
   An isolated former leader must not acknowledge uncommitted customer writes
   or report customer readiness. Document read consistency and test the
   supported read path against stale or isolated nodes.
3. Verify durable restart and follower catch-up, customer request routing to
   the current leader, client retry/timeout semantics, and no silent loss of
   acknowledged state. Reconcile uncertain mutation outcomes as documented.
4. Exercise manual sealing/unsealing, verified rekey and storage-key rotation
   across nodes, including a temporarily unavailable follower and its later
   restart. Verify standby readiness before customer traffic resumes and
   rejection of obsolete shares against the active store. Test both storage
   ciphers. Document old-backup limitations separately.
5. Verify identity claims, algorithm allowlists, expiry, authorization and
   configured revocation behavior; deny operator privileges to workloads.
   Exercise storage integrity, audit outage policy, health and resource limits.
   Fix any remaining confidentiality issue affecting supported operation or
   explicitly remove that operation from scope.
6. Run relevant regressions and the live six-SDK matrix on the candidate.
   Validate the supported multi-node container/network deployment, private
   operator interfaces, TLS boundaries, persistent volumes, graceful shutdown
   and node restart. Record measured operating limits rather than guessing.
7. Deliver reproducible setup and operator procedures, failover and quorum-loss
   troubleshooting, known limits, exact evidence and a QA checklist. Establish
   recovery responsibilities, monitoring and incident ownership with deployment
   owners. Passing engineering gates prepares a candidate; production approval
   depends on QA and the intended environment's operating requirements.

## Deferred scope

Online membership changes, learner promotion/removal and node replacement,
advanced machine-authority epoch changes, repeated abort/return expansion and
history-exhaustion compaction are later increments. Lost-majority recovery is
not promised in this release; document safe refusal and escalation procedures.
Verify that deferred actions are inaccessible in the supported configuration;
use existing enforcement controls where possible. Documentation alone does not
restrict runtime access. Preserve unfinished implementations and failure logs.

Hardware integration and backup implementation remain separate workstreams.
Raft replication is not a backup. Record the intended deployment's accepted
recoverability arrangements and missing restore capabilities explicitly; do not
present the candidate as universally production-ready without them.

## Execution order and stopping point

First assess current fixed-roster HA evidence and reproduce concrete gaps.
Fix only supported-path security, correctness, availability and deployment
blockers. Use focused checks during edits, then relevant final regression on
the frozen candidate. Repeat checks for changed behavior, unexplained failures
or uncovered supported environments, not merely to accumulate passing runs.

Stop this implementation milestone when fixed-roster HA gates pass and the
QA handoff is complete. Resume advanced capabilities in bounded later releases.
This plan sets requirements; it does not claim that the current source has
passed them or authorize a production deployment.

For this pass, use existing focused checks for ordinary leader loss, restart,
catch-up and basic majority/minority safety. Do not expand into VM power-loss,
exhaustive partition combinations or repeated crash/interruption campaigns.
Record unexercised scenarios honestly and keep them in later qualification.

The any-voter customer-forwarding increment uses normal `ready` for eligible
forwarders and adds `leader-ready` for explicit leader selection. Operator
ceremonies remain local/leader-scoped as documented; they are not forwarded.
See [customer forwarding](customer-forwarding.md) for the supported path.
