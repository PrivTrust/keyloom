# Customer requests through any ready voter

An unsealed, current voter can accept the customer API through its existing
customer Unix socket. Applications can use one load-balanced endpoint without
discovering the leader themselves. The service does not add a public TCP API;
the deployment still supplies its customer gateway or service mesh.

## Execution and synchronization

The explicit profile, public-key metadata and identity GET routes execute on
the local replica after majority synchronization. Other customer routes,
including key creation, disabling, deletion, key rotation and cryptographic
operations, execute on the leader. A follower forwards the original request
over the private peer channel and returns the leader's status and body.

The leader applies the same authentication, tenant/profile permissions, key
state checks, usage reservations, operation locks and audits as a direct
request. Shared changes still commit through a Raft majority before success.
Forwarding does not authorize speculative local writes or introduce a new
key-replication mechanism. Raft catch-up continues independently of requests.

Operator APIs are excluded. Seal and unseal remain local to the addressed node;
operator rekeying, storage rotation and shared policy changes retain their
leader/ceremony requirements. Sealing one pod does not seal the cluster. Seal
every member to close customer access cluster-wide.

For storage maintenance, use the prepared standby-adoption workflow to retain
serving capacity, or unseal affected members with the current shares before
putting them back in the backend pool. Raft synchronization of encrypted state
does not bypass unsealing or make stale resident keys usable.

## Authentication and transport

Forwarding uses the existing private peer listener with node mTLS, configured
certificate pins and current voter/cluster authority. Only current voters can
use the channel. The listener dispatches only the customer router, never the
private operator router. No additional shared application bearer credential is
introduced.

The accepting voter performs normal authentication and applicable pre-body
key/input-mode checks before buffering a forwarded body. The leader then
independently reauthenticates the original caller's bearer token. Caller-supplied
forwarding headers do not establish identity, tenant or operator privileges.
Only authorization and content type are copied from request headers. Response
headers are limited to content type, cache control, content-type protection and
the generated request ID. Redirects are not followed.

The accepting pod and executing leader both handle the request/response data.
Forwarding frames are not persisted, and their credentials and bodies are not
logged. Temporary serialized credential/body buffers are cleared on ordinary
drop. This is the existing peer TLS transport boundary; it is not a claim of
post-quantum TLS or formal zero knowledge.

## Bounds and uncertain outcomes

Forwarding allows one hop and one attempt. An internal-only marker prevents a
former leader from forwarding the same request again after a leadership change.
A new request selects the leader from current Raft state; no caller-provided
destination is trusted.

Each node allows at most eight incoming and eight outgoing forwarded requests.
Customer bodies are capped at 100,000 bytes and responses at 1 MiB. Serialized
frames are capped at 160,000 request bytes and 1,500,000 response bytes. URIs
are limited to 4,096 bytes, content type to 256 bytes and bearer tokens to the
existing 16,384-byte token limit. The caller's request deadline remains bounded
by 15 seconds; peer exchanges have bounded handshake/frame waits.

A timeout, lost reply, leadership change or sealing of the ingress pod can
leave a mutation committed even when its caller receives an error. There is
no automatic replay and no new exactly-once guarantee. Do not blindly retry
mutations after an uncertain outcome. Lifecycle receipts remain available for
the operator workflows that already support reconciliation.

## Routing and health

| Private probe | Use |
| --- | --- |
| `health/live` | Process supervision, including sealed nodes |
| `health/ready` | Customer backend pool: current unsealed leader or forwarding-ready voter |
| `health/leader-ready` | Explicit leader selection for management and diagnostics |
| `health/read-ready` | Optional pool restricted to the explicit local read routes |

These paths are under `/v1/system/` on the private operator socket. Keep that
socket private; expose only a trusted monitor's readiness result to the load
balancer. `ready` now includes eligible followers. Use `leader-ready`, not
`ready` or successful profile discovery, when identifying the active node.
All readiness samples require fresh majority synchronization and are only
point-in-time observations. Request counters are per node; forwarded traffic
can be observed at both ingress and leader and must not be summed as unique
customer operations.

Use homogeneous service binaries across the fixed roster. Earlier binaries
without this peer channel cannot execute forwarded requests. The
[deployment handoff](ha-deployment.md) covers storage, private networking and
ordinary maintenance. Hardware, backup and advanced membership workflows retain
their separately documented scope.
