# HTTP API v1

All routes require `Authorization: Bearer <token>`. Tokens are provisioned through mode-0600/0400 files, not environment variables. The configured identity determines tenant; requests cannot supply a tenant override. Both caller operation/profile permissions and the key's pinned profile policy must permit an operation. Binary fields use standard padded base64. JSON schemas reject unknown fields.

| Method | Path | Body | Required caller operation | Original plaintext received? |
|---|---|---|---|---|
| GET | `/v1/profiles` | None | `profiles` | No |
| POST | `/v1/keys` | `profile_id`, optional `profile_revision` | `create` | No |
| POST | `/v1/keys/register-public` | `profile_id`, optional `profile_revision`, `public_key`, optional `replaces` | `register-public` (+ `rotate` for replacement) | No |
| GET | `/v1/keys/{id}` | None | `public-key` | No |
| POST | `/v1/keys/{id}/rotate` | `profile_id`, optional `profile_revision` | `rotate` | No |
| POST | `/v1/keys/{id}/disable` | None | `disable` | No |
| DELETE | `/v1/keys/{id}` | None; key must already be disabled | `delete` | No |
| POST | `/v1/keys/{id}/sign-digest` | `digest` (base64 only) | `sign-digest` | No |
| POST | `/v1/keys/{id}/verify-digest` | `digest`, `signature` (base64) | `verify-digest` | No |
| POST | `/v1/keys/{id}/sign` | `message` (base64) | `sign` | Yes |
| POST | `/v1/keys/{id}/verify` | `message`, `signature` (base64) | `verify` | Yes |
| POST | `/v1/keys/{id}/encapsulate` | None | `encapsulate` | No |
| POST | `/v1/keys/{id}/decapsulate` | `ciphertext` (base64) | `decapsulate` | No |

**Visibility definition:** the last column answers whether the original
customer document/message plaintext is received in supported, authorized
requests. The Body column states the actual submitted fields. `message` is
base64-encoded for transport; the service decodes and sees its plaintext for
both signing and verification. Digest routes receive the document hash (and a
signature on verification), not the original document. KEM `ciphertext` is the
key-encapsulation ciphertext, not the encrypted customer document.

A **No** value does not mean the service receives no customer data: credentials,
key/profile IDs, public keys, digests, signatures and other operational metadata
may be visible and sensitive. The service knows shared secrets from server
encapsulation, including customer-custody profiles; managed-custody decapsulation
also recovers the secret. With a matching encrypted packet and required secret,
it can recover the document. No bulk document-encryption/upload endpoint is
provided. These labels describe valid workflows, not a promise that arbitrary
malformed requests cannot send sensitive bytes to an HTTP listener.

Profile discovery exposes the same distinction as the boolean
`catalog[].document_plaintext_received`. It describes the profile's declared
operations; check `available`, caller grants, custody and key state separately.
This is informational metadata and does not weaken request validation or policy.

Successful operations return HTTP 200 JSON with `api_version: "v1"`. Creation, rotation, and public-key retrieval return `key_id`, `key_version`, `profile_id`, `profile_revision`, `algorithm`, base64 `public_key`, `context`, `created_at` (Unix seconds), `disabled`, and nullable `replaces`. No private key is returned.

Profiles discovery returns caller-allowed CNSA definitions and active defaults, plus archived non-suite definitions in a separate `archived_profiles` array. It reports `security_policy: "cnsa-2.0-algorithms"` and `module_validation: "not-established"`; these are not a compliance certificate. The example defaults use profile revision 2. Requests without a profile revision resolve the active default once at creation. Responses and subsequent operations retain the pinned revision.

## Signing format: purpose-json-v1

The decoded `message` must be a JSON object with exactly two fields: `purpose` (matching the profile context exactly) and `payload` (any non-null JSON value). The entire original byte sequence is signed. JSON is not normalized or canonicalized: whitespace or field-order changes change the signature. Applications that need structured business authorization must enforce their business schema in addition to this purpose boundary.

For the example profile, a decoded message is `{"purpose":"example.documents.v1","payload":{"document":"123"}}`. Its standard ML-DSA context is the UTF-8 string `example.documents.v1`. The service uses randomized pure ML-DSA-87 signing with fresh OS randomness. HashML-DSA/prehash signing is unavailable; an additional `prehash` or `mode` field is rejected. Signing returns base64 `signature`; verification returns `valid: true` or `false`. Malformed signatures of the wrong length are invalid requests. A well-formed but incorrect signature returns `valid: false`.

## KEM semantics

Encapsulation uses a server-generated public key and returns base64 `ciphertext` and base64 32-byte `shared_secret`. Decapsulation returns base64 `shared_secret`. Both require explicit permissions; callers receiving secrets must protect them and the transport. The initial API does not accept arbitrary external public keys. Archived ML-KEM-768 / ML-DSA-65 keys are restricted to public-key retrieval and lifecycle operations; all cryptographic operations on them are rejected. It supports standard ML-KEM-1024 ciphertexts of exactly 1568 bytes.

A wrong-length ciphertext is rejected as malformed. For an exact-length but invalid ciphertext, the library's implicit rejection returns a replacement secret through the same response shape. No `valid` flag is returned. Clients must not create downstream validity oracles. This is a cryptographic primitive interface, not an authenticated encrypted messaging protocol, data-encryption endpoint, or completed TLS migration.

## Discovering profiles and usage guidance

`GET /v1/profiles` returns a caller-filtered `catalog` of profile revisions with
short descriptions, complete suite/custody metadata, capabilities, active and
available flags, and nullable `usage_guidance`. Guidance contains `summary`,
`recommended_uses`, `considerations` and `operational_requirements`, bound to the
exact `profile_id`/`profile_revision`. It is advisory; it does not select a profile
or grant an operation. No guidance is inherited from another revision.

See [encryption-profiles.md](encryption-profiles.md) for the expanded six-profile
table, financial/general/retention selection guidance and a request example.
The endpoint requires a customer token with the `profiles` operation and remains
subject to the service's sealed-state boundary.

## Failure and resource semantics

Errors are JSON with `api_version` and a generic `error` code. No parser details, paths, or submitted values are reflected. Typical statuses: 400 invalid operation input, 401 unauthenticated, 403 policy rejection, 404 missing key/route, 409 disabled key or invalid lifecycle transition, 413 body too large, 415 unsupported media type, 422 invalid JSON schema, 429 rate limit/capacity, 503 crypto/storage failure. Unknown major routes do not fall back to `/v1`.

The global body limit is 100000 bytes, including base64/JSON overhead; the profile additionally bounds decoded messages. Header parsing and connection limits must also be enforced at the trusted gateway. Requests time out after 15 seconds. Accepted blocking crypto work cannot be cancelled safely and retains a capacity permit until it finishes; a timed-out creation may have completed. There is no idempotency-key or reconciliation/list API in this initial release, so automated retries of mutating operations require care. Do not assume timeout means no operation occurred.

There are separate bounded HTTP and worker capacities, a fixed runtime blocking-thread limit, and serialized key operations. Per-caller fixed-window limits reset on restart. Each tenant may hold at most 10000 keys. Standalone mode uses one instance. Optional [Raft mode](raft.md) elects one serving leader and replicates committed storage; benchmark throughput and observe its initial capacity limits before deployment.

Completed authenticated responses use `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and a generated request ID. Gateways must not log tokens, bodies, signatures' sensitive message content, or KEM shared-secret responses. There are no health, debug, profiling, metrics, or public administration routes.

## Profile-controlled customer data boundary

`/sign` and `/verify` apply only to `server-message` profiles. Dedicated digest routes apply only to `digest-only` profiles with a pinned SHA-384/SHA-512 choice. They sign/verify the `pqc-digest-envelope-v1` application statement, not the original document or HashML-DSA. Policy/caller/key checks execute before body extraction and repeat at execution. Digest signing accepts only a digest and is limited to 512 bytes; digest verification and public-key registration are limited to 8192 bytes. `/encapsulate` accepts no body or an empty object, with a 64-byte limit.

Public-key registration is for valid ML-KEM-1024 public encodings under customer-custody profiles. It never generates or imports private material. Customer-held registrations cannot use server decapsulation. Service-side encapsulation still exposes the resulting shared secret to the service. New metadata fields describe effective data policy, key custody, signature format, digest choice, and data handling. Refer to [customer-data-boundaries.md](customer-data-boundaries.md) for request examples, local/client workflows, assurance limits, and frozen cross-language byte encoding, and [openapi.json](openapi.json) for the machine-readable schemas. No original document needs to be supplied for digest verification.

## Named configurations

A profile ID is an opaque name for the complete supported algorithm/policy combination. For example, `document-signing-private-sha512` selects client SHA-512 hashing and pure ML-DSA-87 digest-statement signing, while `document-signing-private` uses SHA-384. Key creation/retrieval and digest-operation responses include `profile_configuration`, the full immutable definition captured for that key. SDKs must use it rather than infer algorithms from a name or fetch a newer default when operating an older key. Wrong digest sizes are rejected; request-level algorithm overrides remain prohibited. No API version changes are needed to add another named configuration.

## Named encryption suites

The optional profile `encryption_suite` selects typed `kdf` (`hkdf-sha384` or `hkdf-sha512`) and `cipher` (`aes-256-gcm` or `chacha20-poly1305`) roles alongside primary `algorithm: ml-kem-1024`. Key metadata and KEM responses return `profile_configuration` and `encryption_parameters` (32-byte derived key/salt, 12-byte nonce, 16-byte tag, customer-side execution and context/key-lifecycle requirements). Encapsulation/decapsulation now also identify the key and pinned profile/revision. Legacy profiles without this field return null parameters; no new defaults are inferred. Per-request cipher/KDF overrides remain prohibited. No plaintext/file encryption endpoint is introduced. See encryption-profiles.md and the updated OpenAPI schemas.

## Sealed service state

All customer routes are unavailable on startup/restart and return `503` / `error: sealed` after authentication, before body extraction. This also applies to public-key retrieval, verification, and profile discovery. Only an operator can unseal through the separate local control socket; those routes are intentionally not mounted on this API router or included in the customer OpenAPI. Queued operations recheck state, reseal drains private work, and controlled worker faults require restart. See sealing.md and operator-openapi.json. Customer SDKs must report the sealed condition; they must never receive or automatically submit the global storage wrapping key/operator credential.

The error-code enum in `openapi.json` is checked against the shared SDK fixture. HTTP 408 retains `request_timeout`. Encryption descriptor fields used by the current protocol are mandatory and validated; additive informational descriptor fields do not change a pinned key’s algorithms or packet encoding.

## Mutation audit and uncertain outcomes

Key creation, rotation, public-key registration, disable and deletion commit their
successful encrypted audit completion with the key/inventory change. Audit
failure prevents that change from committing; reserved encryption uses remain
consumed. The operation returns success only after this transaction succeeds.
Rotation and replacement registration audit the new key ID and its `replaces`
predecessor. API response schemas are unchanged.

A timeout or unavailable response can leave a consensus commit outcome unknown.
Keep the response's `x-request-id` when available and seek reconciliation against
the verified active store before retrying creation or rotation. The audit label
`request_failed` describes a request outcome and does not prove rollback. A signed
envelope by itself is not proof of commitment. No client-supplied idempotency key
or request-receipt lookup endpoint is provided yet; loss of the response may
require operator assistance. See [audit.md](audit.md) for custody and limits.

## Current cluster membership

On the private operator socket, `GET /v1/system/cluster/membership` requires an
authenticated human with the `status` role. Workload credentials cannot use this
route. Run `pqc-control membership CONFIG` to print the response. A standalone
service returns `{"api_version":"v1","membership":null}`.

Cluster responses contain `cluster_id`, `local_node`, `applied_index`, the complete
`configuration`, and `snapshot: "majority_synchronized_local"`. The read requires
a majority barrier and verified pinned local state; unavailable quorum can prevent
a response. `mode` is `fixed-rooted`, `fixed-unrooted` or `managed-rooted`. Rooted responses include
the authenticated `authority` view and its `view_sha384`; unrooted responses use
null. This endpoint does not change membership.

Manifest 16 separates the immutable founding document from a durable current
membership view. Manifest 35 implements typed admission, promotion, removal
and replacement with explicit joint completions in independently rooted clusters. `online_actions` names the enabled actions and
`online_changes_available` is true exactly when that list is nonempty. Ordinary
SQL changes to authority are rejected. Missing membership state is not
reconstructed on restart. Use fresh development cluster state; no migration or
fallback is provided. See [member removal](member-removal.md) for current
qualification and supported transition sizes.

The format-2 authority view also binds the effective machine trust digest and
the authorizing transition digest (null at genesis). Offline successor
verification is separate from live authorization and never admits a node alone.

Manifest 15 also includes the canonical rooted chain in signed storage inventory.
This does not change the membership read response or enable online changes. See
[durable chain storage](membership-chain-storage.md).

The [atomic membership engine](membership-application.md) applies the committed
configuration, protected completion audit and retained outcome in one transaction.

The [pending membership approval API](membership-approvals.md) adds private
start/approve/pending/cancel routes requiring an explicit human membership-admin
role and custodian slot. Collections remain inert until the separate
`POST /v1/system/cluster/membership/commit` attempt. Admission requires target
possession; other operations forbid possession input. Promotion and replacement
collect fresh managed-learner readiness on the server.
HTTP 202 never confirms commitment. Use
`POST /v1/system/cluster/membership/outcome` with the original operation ID and
intent digest to obtain a majority-synchronized protected receipt. Absence does
not prove rollback. See [submission and uncertainty](membership-submission.md).
The customer API and immutable profiles are unchanged.

## Replicated reads

In Raft mode, `GET /v1/profiles`, `GET /v1/keys/{id}` and
`GET /v1/auth/whoami` can execute on member replicas. Before authentication,
the node commits a majority barrier, applies committed state locally and
synchronizes identity policy/revocations. A final majority barrier is required
before returning the response. Customer key/profile reads still require an
unsealed local keyring; identity inspection retains its sealed-state behavior.

Read execution uses the local replica. Audit writes continue through the
authenticated leader audit path and Raft; reads are not audit-free or available
without a majority. These checks do not introduce a revocation grace period. Request-rate
windows remain per node; this does not introduce a cluster-wide rate limiter.
A read overlapping a state change can reflect its earlier committed point;
a subsequent read synchronizes rather than relying on an indefinitely stale
cache. Replication continues independently of customer requests.

Other supported customer routes execute on the leader. A ready follower
forwards mutations and cryptographic requests over authenticated peer transport,
without automatically retrying a write. The private `ready` probe now includes
forwarding-capable voters; `leader-ready` remains specific to the active node.
See [customer forwarding](customer-forwarding.md) for bounds, authentication,
local operator behavior and uncertain outcomes.
