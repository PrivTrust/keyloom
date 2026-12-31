# Health and readiness

Private process diagnostics emit `measurement: "slow_stage"` when a measured
cluster write, customer authorization/operation, or preflight stage takes at
least one second. Each event contains only a fixed stage label and elapsed
milliseconds. Stages can overlap or nest; do not add their durations together
or treat them as durable completion evidence. They help distinguish majority
barrier, local storage synchronization and identity synchronization delays.
The customer request deadline remains 15 seconds, including its final majority
check. A timeout does not prove that an accepted mutation rolled back; use the
operation-specific reconciliation procedure.

The private operator Unix socket exposes four minimal probes. They deliberately
use filesystem access to that socket instead of bearer authentication, so
monitoring does not require a human login or spend the ceremony request budget.
They disclose only the API version and one boolean. The fixed metrics route
described below uses the same socket boundary. Ceremony and detailed status
routes retain their authentication and role requirements. Do not publish the operator
socket through an unauthenticated gateway. Customer-socket access does not grant
access to these probes.

| Method and path | Successful result | Unavailable result |
| --- | --- | --- |
| `GET /v1/system/health/live` | HTTP 200, `{"api_version":"v1","live":true}` | HTTP 503, `live:false`, after shutdown begins |
| `GET /v1/system/health/ready` | HTTP 200, `{"api_version":"v1","ready":true}` | HTTP 503, `ready:false` |
| `GET /v1/system/health/leader-ready` | HTTP 200, `{"api_version":"v1","ready":true}`, on the active eligible leader | HTTP 503, `ready:false` |
| `GET /v1/system/health/read-ready` | HTTP 200, `{"api_version":"v1","ready":true}`, for approved read endpoints | HTTP 503, `ready:false` |

Liveness means the HTTP process can respond and shutdown has not begun. Sealed
and storage-faulted processes remain live: a restart cannot fix missing shares
or persistent storage. Readiness requires unsealed resident keys, an available
private-operation worker, a verified pinned signed-state inventory and no
lifecycle change during the check. It also requires pending-queue capacity for
one maximum-size audit envelope; a full queue can fail readiness without sealing
customer keys. Busy locks fail the local sample immediately;
its SQLite read uses a zero busy timeout. Full-state verification still has
bounded scan/signature cost and is not a constant-time performance guarantee. Clustered
readiness requires current resident keys, a fresh majority-committed barrier,
key-state and identity-policy synchronization. The normal `ready` route now
accepts an eligible leader or a current voter with attached customer forwarding.
Use it for the general customer backend pool. `leader-ready` retains the
leader-only condition for management and diagnostics. `read-ready` can select
replicas for only the explicit local read endpoints. All three readiness
routes share one probe permit and readiness counters. See
[customer forwarding](customer-forwarding.md) for execution and timeout rules.

Readiness has a six-second response bound and permits at most one outstanding
blocking probe per operator router. A timed-out worker retains its permit until
it exits; subsequent readiness requests return unavailable. The probe takes a
normal worker permit without waiting, so overload returns unavailable. Configure
the monitor HTTP deadline above six seconds and avoid concurrent or subsecond
readiness polling. Responses have `Cache-Control: no-store`. A successful sample
does not guarantee the next operation, free disk capacity or future quorum.
It is not a complete storage/capacity qualification or an independent scheduler watchdog.

Allow startup supervision enough time for storage authentication and the
[bounded Raft worker preparation](raft.md#bounded-worker-startup-and-shutdown)
budget, plus other measured process initialization. The worker budget is not a
whole-process startup objective. Probes may not yet be bound during preparation;
do not use repeated customer-readiness failures as an automatic restart trigger.

## Check a local process

Run these on the service host as a user permitted to access its operator socket.
Replace the example path with the configured `operator_socket`; no bearer token
is required for these four routes.

```sh
curl --max-time 8 --unix-socket /run/pqc-admin/operator.sock \
  http://localhost/v1/system/health/live
curl --max-time 8 --unix-socket /run/pqc-admin/operator.sock \
  http://localhost/v1/system/health/ready
```

Expected after sealed startup: live succeeds, ready returns 503. After a valid
unseal on a standalone service or current cluster leader, both succeed. Inspect
the HTTP status as well as the JSON. For scripts, use `curl --fail-with-body` to
turn an HTTP failure into a nonzero exit code.

Use liveness for process supervision and readiness for customer routing.
Kubernetes HTTP probes cannot connect directly to a Unix socket; use an approved
local probe client/sidecar that has narrowly scoped socket access. The hardened
service image does not promise to include a shell or curl. A gateway must keep
these private routes separate from customer APIs.

## Operator actions

| Observation | Action |
| --- | --- |
| Connection refused or live times out | Check process, socket path/permissions and host resource pressure. |
| Live succeeds; ready fails after restart | Obtain authenticated status; perform the required manual unseal. |
| Follower fails leader-ready | Expected; it can still pass ready when current, unsealed and configured for forwarding. |
| No node ready during a partition | Check majority connectivity and peer certificate configuration. Never delete surviving voting state. |
| Ready fails after storage rotation | Inspect key version and follow the documented standby unseal procedure. |
| Intermittent ready failures under load | Inspect capacity and latency; reduce load before increasing concurrency limits. |
| Queue admission headroom is false | Inspect private audit status, receiver connectivity/capacity and durable receipt progress; do not delete unacknowledged rows. |
| Shutdown returns live unavailable | Expected; remove routing and let shutdown drain operations. |

## Fixed health metrics for automated collectors

`GET /v1/system/health/metrics` runs on the private operator Unix socket, with
the same filesystem authorization boundary as the two probes. No bearer token
or human login is needed. Grant the collector only the socket access it needs;
do not forward this route through a customer-facing gateway. The hardened
service image does not promise to include a collector or shell.

The JSON response has `api_version: "v1"`,
`snapshot: "process_local_nonatomic"`, a `counter_saturated` flag and a fixed
`metrics` object. Reading it performs no database operation, consensus probe,
identity-provider call, unseal or audit mutation. It remains readable when the
service is sealed or readiness/worker capacity is exhausted, provided the HTTP
runtime itself can respond. Responses use `Cache-Control: no-store` and contain
no tenant, key, subject, token or request identifiers. The
[operator API contract](operator-openapi.json) defines the exact fields.

| Metric | Meaning |
| --- | --- |
| `live_requests_total` | Liveness handlers entered. |
| `live_unavailable_total` | Liveness handlers that generated an unavailable response. |
| `readiness_requests_total` | Readiness handlers entered, including subsequently canceled requests. |
| `readiness_completed_total` | Readiness handlers that generated a response, including unavailable results. |
| `readiness_unavailable_total` | Completed readiness handlers that generated an unavailable response. |
| `readiness_busy_total` | Unavailable readiness checks refused for lack of probe or worker capacity. |
| `readiness_timeouts_total` | Readiness handlers that reached their six-second timeout. |
| `readiness_worker_errors_total` | Readiness handlers whose blocking worker failed. |
| `readiness_duration_microseconds_total` | Cumulative elapsed handler time for completed readiness checks, including unavailable results. |
| `monitor_uptime_seconds` | Monotonic elapsed time since this health router was created. |
| `readiness_outstanding` | Zero or one: whether the probe permit is occupied, including by a timed-out worker that has not exited. |
| `worker_permits_available` | Current immediately available application worker permits; not reserved capacity. |

These are process-local observations, not durable audit evidence or proof that a
response reached its client. A canceled handler may increment the started
counter without incrementing completed/duration counters. A non-atomic sample
may observe related counters at different instants; do not require exact
arithmetic consistency within one sample. Busy, timeout and worker-error counts
are subsets of unavailable results, not additional failed requests.

Counters saturate at the maximum unsigned 64-bit integer. Use a collector that
preserves integer values; a numeric conversion with less precision can lose
exact counts. On `counter_saturated: true`, stop deriving rates from saturated
counters and investigate. Counters and monitor uptime reset on restart or
router recreation; discard the old rate baseline when a counter or uptime
decreases. Rates over an interval describe local probe behavior. Dividing the
duration increase by the completed-count increase gives an observed readiness
handler average, not customer-operation latency or an availability objective.

Leader-ready is unavailable on followers. Ready can succeed on eligible
forwarding voters; read-ready can succeed on synchronized read replicas. All
readiness probes are unavailable when sealed.
Combine samples with routing role, authenticated status and audit backlog
observations before raising incidents. Alert on repeated timeouts, persistently
occupied probe capacity or sustained worker exhaustion according to measured
deployment limits. Do not restart or unseal a service automatically to clear a
metric. Client round-trip latency, disk capacity, alert delivery and load qualification
remain separate work.

## Customer HTTP observations

The same private metrics response includes `customer_http`. It uses fixed fields
and atomic counters only; collecting it does not scan storage, acquire database
locks, contact the identity provider or check quorum. Customer routers sharing
one store owner contribute to the same sample. Recreating that owner resets the
customer counters. These counters contain no paths, tenant/key identifiers,
credentials, payloads or dynamic labels.

| Field | Meaning |
| --- | --- |
| `requests_started_total` | Customer HTTP handlers entered, including denials and unknown routes. |
| `responses_completed_total` | Handlers constructed a response; this does not prove client delivery. |
| `handlers_abandoned_total` | Handler future was dropped before constructing a response, including cancellation or panic. |
| `in_flight` | Handler observations that have not finished or been dropped. |
| `responses_by_status_class` | Five counts in 1xx, 2xx, 3xx, 4xx, 5xx order. |
| `completed_duration_microseconds_total` | Monotonic elapsed time for completed handlers, including authentication, admission and error responses. |
| `completed_duration_cumulative_buckets` | Eight cumulative latency buckets; bounds below define the first seven and the eighth includes all completed handlers. |
| `duration_upper_bounds_microseconds` | Fixed bounds: 1,000; 5,000; 10,000; 50,000; 100,000; 500,000; 1,000,000 microseconds. |
| `counter_saturated` | A customer counter reached its maximum; the response-level flag also includes this condition. |

For example, the fourth bucket counts completed handlers taking at most 50 ms.
Do not sum cumulative buckets. Derive interval counts by subtracting an earlier
sample, discarding the baseline after a reset or saturation. Non-atomic samples
can temporarily disagree; use intervals rather than asserting equality within
one scrape. Average completed-handler duration is the change in total duration
divided by the change in completed responses. Abandoned handlers contribute no
completed latency or status. Track their rate separately to avoid hiding
cancellation under load.

These are server handler observations, not client round-trip latency, blocking
worker completion, durable audit evidence, cryptographic benchmarks or an
availability objective. A timed-out or canceled request may leave bounded work
running under its existing worker permit. The counters do not release permits,
change authorization or retry mutations. There is no per-profile or per-tenant
breakdown. Correlate aggregate trends with private capacity, readiness and audit
backlog samples; choose alert thresholds from deployment measurements.

## Cached signed-state size

The private metrics response also includes `logical_state`. Its row count and
encoded-value byte count come from the scan already required to verify signed
logical state on the application's storage connection. The hash input, signature
format and storage limits are unchanged. Scraping the metrics reads only cached
atomic observations; it does not start a scan or acquire a database lock.

| Field | Meaning |
| --- | --- |
| `latest_verification` | `unknown`, `succeeded` or `failed` for the most recent signed-state verification on that connection. |
| `last_verified_sequence` | Sequence of the last successfully verified state, or null before any success. |
| `last_verified_rows` | Total rows covered by that successful logical-state inventory. |
| `last_verified_encoded_value_bytes` | Total typed cell encoding bytes covered by that inventory. |
| `last_verified_age_milliseconds` | Monotonic time since the last successful sample; null before any success. |
| `verification_failures_total` | Failed signed-state verification attempts; this is not a count of attacks or all storage errors. |
| `counter_saturated` | Failure counter saturation. |
| `row_limit`, `encoded_value_byte_limit` | Existing verification bounds: 1,000,000 rows and 33,554,432 encoded cell bytes. |

A failed verification preserves the older successful sample and marks the latest
verification failed. Do not interpret that cached sequence or size as the current
store. A fresh-looking sample does not prove current integrity, leader authority,
quorum, customer readiness or resistance to restoring older signed state. A
storage error before verification begins need not increment this counter. Use
authenticated status, readiness and protected audit evidence for their respective
decisions. Metrics do not change admission or repair state.

These counts exclude physical SQLite pages, WAL, filesystem overhead, snapshots,
the signed head and logical tables outside the signed inventory. They do not
measure customer plaintext size or free disk capacity. Other planning/frame limits
may reject operations before these verification bounds are reached. Samples can
lag committed mutations until another normal verification occurs and are
non-atomic. They reset with the store owner. Use trends and age to plan capacity;
capacity qualification and alert delivery remain separate work.

## Remaining monitoring work

The health metrics above have focused native and actual Linux functional
checkpoints. They do not complete monitoring or capacity qualification.

Numeric source queue counts, byte occupancy, prune watermark and oldest pending
age are available through the private `GET /v1/system/audit` route and
`pqc-control audit-status`; see [audit-outbox.md](audit-outbox.md). It requires the
operator status role and reports a verified local committed snapshot, which may
lag another voter. Publisher logs also include their last observed queue snapshot.
These are separate from the four minimal probes.

Alert delivery, disk-capacity checks, rotation policy alerts and measured service
objectives remain in the [capability roadmap](capability-roadmap.md). Alert
thresholds depend on the deployment and QA load measurements.

## Nondurable seal fallback

An authenticated seal request clears private-key admission before attempting its
completion audit. If storage or quorum is unavailable, the request can return
HTTP 503 even though key removal completed. Check authenticated operator status;
do not infer that the service remains unsealed from the error response alone.
Do not automatically unseal it to retry an audit operation.

The process emits a redacted JSON event with `operation: "seal"` and
`audit_durable: false` when that completion audit fails. Its `state` reports the
resulting lifecycle state, normally `"sealed"`; existing fault/shutdown states
remain explicit.
It omits caller identity, credentials, shares and customer data. Treat this event
as an operational alert requiring audit/storage/quorum investigation. Process
output is a best-effort fallback, not a protected external audit acknowledgement
or proof of durable retention. Durable independent forwarding of this fallback
when the normal audit queue is unavailable remains unfinished; configured source
publishing does not turn a nondurable process message into a committed audit.

## Explicit lifecycle fallback evidence

A shared seal/shutdown audit failure now reports `shared_audit_durable: false`
and a separate `local_fallback` extent. The legacy `audit_durable: false` field
still refers to shared confirmation. See [lifecycle evidence](lifecycle-audit.md)
for the precise guarantees and reserved capacity.

Alert when `local_fallback_durable` is false, when an exact record degrades to
`aggregate`, or when local persisted statistics disappear or report repeated
flush failures. Keys may already be cleared even though the HTTP seal response
was unavailable. Inspect private status before repeating an operation. A local
exact record/aggregate is not proof of independent receiver delivery; separately
monitor source/local cursor progress and receiver retention floors.


Automatic key-clearing records and fixed peer observation counters are described
in [automatic observations](automatic-observations.md). A terminal consensus
worker closes admission and triggers drained fault sealing even without another
applied-index notification. Peer transport counts include ordinary disconnects
and outage transitions; they are not counts of attacks or unique requests.
