# Fixed-roster HA completion checklist

This is the bounded delivery queue. Status refers to the current candidate,
not historical checkpoints. Advanced membership and recovery are deferred.
The selected engineering checks passed. Target gateway/network/storage
integration and QA approval remain; this is not blanket production approval.

| Item | Current status | Evidence needed to close |
| --- | --- | --- |
| Candidate identity | Recorded | Source inputs, native harness digest, immutable service/receiver/SDK image IDs and Linux binary digests in `target/validation/ha-candidate/` |
| Replication, leader election and ordinary failover | Passed: native and Linux live | Current-source core cluster regression; local evidence in `target/validation/ha-candidate/native-results.json` |
| Restart and durable catch-up | Passed: native and Linux live | Rooted restart and snapshot catch-up regressions |
| Quorum safety | Native passed | Existing majority/minority regression; no new elaborate fault campaign |
| Cluster key lifecycle | Passed: native and both Linux live modes | Snapshot/rekey retirement and both-cipher standby adoption/failover regression |
| Customer routing | Deployment integration pending | Ready-leader selection is exercised by the SDK fixture; external gateway must be qualified separately |
| Six SDKs including WASM | Passed: both storage ciphers | Three-process live matrix using extracted production binaries; see `sdk-results.json` and `sdk-summaries.json` |
| Supported deployment | Images and live production-binary checks passed; target integration pending | Minimal non-root image configuration recorded; use the three-voter procedure and qualify the actual gateway/network/volumes |
| Operator/QA handoff | Engineering handoff complete; QA approval pending | Deployment guide, source archive, artifact hashes, exact results and known limits recorded |

Run focused existing checks first and fix only demonstrated supported-path
blockers. Do not add rare VM crash, repeated ceremony interruption or extended
network fault scenarios. Basic majority safety remains required. No checked
item is implied by the existence of code or older passing test runs.

Use the [three-voter deployment handoff](ha-deployment.md) for provisioning,
routing, ordinary maintenance and deferred-action access restrictions.

The Linux runs use production service/receiver binaries inside the SDK fixture.
They do not start a complete target deployment from its production manifests.
The production images declare non-root UID 65532; that configuration check is
recorded separately from fixture execution. Extended live network partitions,
VM crashes and advanced recovery workflows were not qualified in this pass.

## Replica-read increment

A subsequent source change enables only the three explicit GET endpoints on
synchronized replicas and adds private `read-ready`. Its validation is recorded
separately under `target/validation/replica-reads/`; earlier image/SDK results
above do not qualify this newer source. Writes and cryptographic endpoints
remain leader-only. The existing leader-only readiness route is unchanged.
`GET /v1/profiles` is now a read-availability check, not a leader detector.

The replica-read native and Linux checks passed for both ciphers, along with
standalone probe and quorum regressions, lint and formatting. The matching
production image is `keyloom-service:replica-reads`; its immutable identity is
in the increment evidence. A full SDK matrix was not repeated for this change.

## Any-voter customer forwarding

The subsequent forwarding increment adds leader execution for customer writes
and cryptographic requests accepted by eligible voters. Normal `ready` now
includes forwarding voters; `leader-ready` identifies the active node. The
accepting pod preserves authentication/input-mode checks before reading a body,
and the leader independently reauthenticates the original caller. Operator
APIs remain excluded. Current validation is recorded under
`target/validation/customer-forward/`; earlier frozen images above retain their
own source boundary. See [customer forwarding](customer-forwarding.md).

The customer-forwarding increment passed the two-cipher native/Linux regression,
replica-read and standalone-probe checks, strict lint, and the six-SDK live run
with follower ingress and default ChaCha storage. Image/source identities and
the preserved fixture corrections are in the increment evidence and validation
notes. Use normal ready for the any-voter customer pool and leader-ready for
explicit management leader selection. Production deployment approval remains
with the target environment and QA.
