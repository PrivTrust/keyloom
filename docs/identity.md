# Identity requirements and JWT authentication

Production uses locally verified, short-lived JWT access credentials. Human
operators and applications use different provider purposes and API audiences.
Human login expiry, identity revocation and verification-key refresh do not seal
an already unsealed store. Local mode requires a manual ceremony after restart
or sealing. Opt-in [centralized cluster custody](centralized-unseal.md) permits
admitted voters to recover automatically while an authorized holder stays warm;
a fully cold cluster still needs one new quorum ceremony.

Managed enrolled startup separately consumes a fresh source grant once. Pending
activation must reject an expired grant, including expiry during owner validation.
After activation, the running machine does not retain that grant as a renewable
human session. Revoking its ceremony operator does not stop replication. The
operator's subsequent requests are denied, and a restart requires fresh source
authorization from a currently permitted operator. Workload authentication,
current machine-role checks, explicit sealing and fault handling still apply.
See [managed startup](learner-enrollment.md#managed-startup-with-protected-audit).

The service is a JWT resource server, not an OAuth authorization server or an
interactive login application. Obtain credentials through the organization's
IdP tooling or workload federation. Supported signing algorithms are **ML-DSA-87,
RS256, ES256 and ES384**. Opaque tokens, SAML and vendor browser login flows need
an external adapter. PQC identity requires an issuer that can issue standardized
ML-DSA-87 JWTs; enabling verification cannot upgrade a classical issuer.

## Provisioning

Start from [`config/example.json`](../config/example.json) and
[`config/identity.example.json`](../config/identity.example.json). Replace the
issuer URLs, API audiences and immutable subjects. Do not bind people by email
address or a display name that may be reassigned. Each configured workload ID
maps to the existing tenant, operation and profile policy in the service config.
Token-supplied roles, tenants and profile names do not grant permissions.

Set `identity_file` to the absolute path of the identity policy. Each provider
has `id`, `kind` (`human` or `workload`), `issuer`, `audience`, `jwks_file`, and
`max_token_lifetime_seconds` (60–3600; default 900). A given issuer/audience pair
cannot serve both purposes. Operator bindings declare `id`, `provider`,
`subject`, `roles`, and a custodian `share_index` for share-ceremony roles.
Workload bindings declare only `id`, `provider` and `subject`.

## JWT header and signing requirements

Credentials must be a signed, three-segment compact JWS, not an encrypted JWT or
an unsigned token. The protected header contains exactly `alg`, `kid` and `typ`:

| Header | Required value |
|---|---|
| `alg` | `ML-DSA-87`, `RS256`, `ES256` or `ES384`, permitted by both the provider allowlist and the global classical-algorithm policy. |
| `kid` | Nonempty string of at most 128 bytes identifying a locally provisioned public key for that provider. |
| `typ` | Exact string `JWT`, `at+jwt` or `application/at+jwt`. `require_access_token_profile: true` permits only the latter two. |

The key type and curve must match the selected algorithm. `none`, HMAC and other
algorithms are not accepted. The token cannot supply its own key or key URL.

Public JWKS support RSA (2048–8192 bits, exponent 65537), EC P-256/ES256,
EC P-384/ES384, and RFC 9964 AKP/ML-DSA-87. AKP keys require `alg` and a base64url
`pub` (2592 raw bytes). Private fields including `priv` are rejected. ML-DSA uses
the standard JWS signing input, pure ML-DSA, and an empty context. ML-DSA-44 and
ML-DSA-65 are not currently supported. Key type, curve, algorithm and provider
allowlist must agree; token headers cannot select another algorithm for a key.
Duplicate key IDs, embedded keys, key URLs, critical extensions, and unknown
header parameters are rejected. Compact segments use canonical unpadded base64url.
Bearer credentials are limited to 16384 printable ASCII bytes, including in all
six SDKs and the operator CLI. Configure ingress header budgets accordingly.

## Policy files and verification-key refresh

Publish policy and public JWKS as bounded regular files with absolute paths and
no group/world write permission, in trusted directories mounted read-only in the
service. Final-component symlinks are rejected. Copy projected ConfigMaps into
an approved regular-file directory rather than relying on their symlink layout.
The Compose deployment mounts `local/identity` at `/config/identity`; provision
`policy.json` and its public JWKS, readable by UID/GID 65532, before startup.
Never mount the issuer's signing key, operator bearer tokens or custodian shares.

Verification makes no IdP, discovery, introspection or JWKS HTTP requests.
A deployment controller must securely provision public keys. The service checks
the known JWKS files every 30 seconds; publish overlapping keys before issuing
tokens with a new `kid`. Invalid updates retain the last validated keys and emit
an operational error. This watcher updates keys only, never role/subject policy.
Explicit authenticated `identity-reload` is required for policy changes.

Static credentials remain available only with the explicit
`--insecure-development` server mode. Production requires `identity_file` and
rejects server-side operator/client token-file settings in identity mode. The
initializer creates a development config and a production identity-policy
template; it does not enroll a real IdP or provision production credentials.

## Algorithm migration

Each provider has `allowed_algorithms` (default `["ML-DSA-87"]`). The top-level
`allow_classical_algorithms` defaults to `false`. Set it to `true` to permit
explicitly allowlisted RS256/ES256/ES384 during interoperability migration. The
example policy opts into RS256 for existing IdPs; it does not claim PQC identity.

Provision overlapping public keys and configure providers to allow both old and
new algorithms. After the issuer and clients migrate, set
`allow_classical_algorithms` to `false` and perform an authenticated
`identity-reload`. Classical tokens then fail immediately, pending approvals are
invalidated, and the store stays unsealed. Every provider must retain at least
one usable key; a reload or key refresh that would leave a provider without usable
keys is rejected atomically. Check the reload result; editing the file alone does
not activate the new policy. Keep a working PQC-capable administrator credential
before switching.

## JWT claim requirements

The same claim rules apply to every supported signing algorithm. Claims are
read only after signature verification. All names and string comparisons are
case-sensitive. Known claims must have the types below; an optional claim may
be omitted, but an explicit JSON `null` is rejected. Duplicate known claims are
rejected. Extra claims such as `roles`, `groups`, `tenant` or `azp` do not grant
permissions or replace any required claim. Token payloads are signed, not
confidential; do not put secrets in them.

| Claim | Required for | Type and validation |
|---|---|---|
| `iss` | Every credential | String exactly equal to the configured HTTPS issuer, including any path or trailing slash. No normalization or discovery. |
| `sub` | Every credential | Nonempty string exactly matching a configured immutable subject under that issuer and provider purpose. Email/display names are not safe identity bindings. |
| `aud` | Every credential | String equal to the configured API audience, or a nonempty array of strings containing that audience. Human and workload audiences are separate. |
| `iat` | Every credential | Nonnegative integer Unix timestamp in seconds. Must not exceed the current server time by more than 5 seconds. |
| `exp` | Every credential | Nonnegative integer Unix timestamp in seconds, strictly later than both `iat` and the current server time. `exp - iat` must be within the provider lifetime limit. Expiry gets no grace period. |
| `nbf` | Optional | Nonnegative integer Unix timestamp in seconds. Must be strictly earlier than `exp` and no more than 5 seconds ahead of server time. |
| `amr` | Human operators | Array of strings containing the exact value `mfa`. Other values can also be present. Workloads do not require MFA. |
| `auth_time` | Human operators | Nonnegative integer Unix timestamp in seconds from the issuer's real authentication event. No more than 5 seconds after either `iat` or server time. Human credential validity is capped at `auth_time + 900` as well as `exp`. |
| `client_id` | Every access-token credential (`at+jwt` or `application/at+jwt`) | Nonempty string identifying the OAuth client. Informational here: it is not matched to the local workload ID; local identity is bound by issuer and subject. |
| `jti` | Every access-token credential (`at+jwt` or `application/at+jwt`) | Nonempty string identifying the token. Issuers should generate a unique value per token. This is not one-time-use enforcement; local revocation uses the complete credential's fingerprint, not `jti`. |
| `scope` | When `required_scopes` is nonempty | String of OAuth scope tokens separated by single ASCII spaces. No empty tokens, leading/trailing/doubled spaces, tabs, quotes, backslashes or non-ASCII characters. Every configured required scope must be present, with exact case. Additional scopes do not grant privileges. Syntax is checked whenever this claim is present. |
| `acr` | When `required_acr` is configured | String exactly equal to the configured authentication-context value. The issuer must assert the real assurance level. |
| `cnf` | Unsupported in this bearer interface | Any presence is rejected, including JSON `null`, because this interface cannot enforce sender binding. |

Numeric dates are seconds, not milliseconds. Fractional, negative, string and
boolean dates are rejected. Keep issuer and service clocks synchronized. The
five-second tolerance for future `iat`, `nbf` and `auth_time` never extends `exp`.
Even an otherwise valid signed JWT is rejected if its subject is unbound, its
purpose is wrong, or its local identity/credential has been revoked.

Generic `JWT` credentials may omit `client_id` and `jti`; if supplied, they must
still be strings. Both `at+jwt` and its full media type `application/at+jwt` require both to be nonempty, independently of
provider settings. `amr` and `auth_time` do not confer operator privileges on a
workload. Authentication claims only constrain the roles and access configured
locally; they cannot broaden that policy.

### Provider claim settings

| Setting | Default | Requirement |
|---|---|---|
| `issuer` | Required | Exact expected `iss`, beginning with `https://`. |
| `audience` | Required | Intended API audience; the same issuer/audience pair cannot serve both human and workload purposes. |
| `kind` | Required | `human` or `workload`; only the corresponding listener accepts that identity. |
| `max_token_lifetime_seconds` | `900` | Integer from 60 through 3600, limiting the signed `exp - iat` interval. |
| `require_access_token_profile` | `false` | Require `typ: at+jwt` (or `application/at+jwt`) and its RFC 9068 claim contract instead of also allowing generic `JWT` credentials. |
| `required_scopes` | `[]` | Set of individual, nonempty OAuth scope tokens. Each must appear in `scope`; do not put a space-separated list inside a single setting value. |
| `required_acr` | Unset | Exact required authentication-context string; an empty configured string is invalid. |

Use `require_access_token_profile: true` when an OAuth issuer supplies RFC 9068
access tokens. Generic `JWT` mode also supports Kubernetes projected service
account tokens and other signed JWT issuers with the mandatory base claims.
Request tokens with the intended API audience and accepted lifetime. Do not use
OIDC ID tokens as API credentials: a generic `JWT` type alone cannot distinguish
an ID token, so the issuer must provide purpose-specific audiences and claim
contracts. The service does not run an interactive OIDC login flow.

### Illustrative payloads

These examples show decoded payloads only, not usable credentials. Replace the
issuer, subjects and audiences with enrolled values, generate a unique `jti`,
set `iat`/`auth_time` to the actual issue/authentication times and `exp` to a valid
future time, and sign with the issuer's enrolled key. The timestamps below are
illustrative. Use an `at+jwt` protected header for both examples.

Human operator after MFA:

```json
{
  "iss": "https://id.example.com/realms/operators",
  "sub": "immutable-operator-subject-1",
  "aud": "keyloom-operator",
  "iat": 1900000000,
  "exp": 1900000900,
  "auth_time": 1900000000,
  "amr": ["pwd", "mfa"],
  "client_id": "operator-cli",
  "jti": "unique-human-token-id"
}
```

OAuth workload, for a provider configured to require scope `encrypt`:

```json
{
  "iss": "https://workload-issuer.example.com",
  "sub": "immutable-application-subject",
  "aud": ["keyloom-workload"],
  "iat": 1900000000,
  "exp": 1900000900,
  "client_id": "application-client",
  "jti": "unique-workload-token-id",
  "scope": "encrypt"
}
```

Neither example supplies roles: operator roles, tenant access, operations and
profiles are assigned by the local identity and service policies. If a provider
requires `acr`, its tokens must also contain the exact configured value. A
Kubernetes projected workload token normally uses generic `JWT` mode and need
not add the OAuth-only `client_id` or `jti` claims.

## Deferred FAPI 2.0 work

This document defines the current JWT identity contract. Full FAPI 2.0 work is
deferred. Its additional client, authorization-server, transport and
mTLS/DPoP sender-constraint requirements are outside this change; the current
bearer interface does not claim FAPI compliance.

References: [JWT (RFC 7519)](https://www.rfc-editor.org/rfc/rfc7519),
[JWT BCP (RFC 8725)](https://www.rfc-editor.org/rfc/rfc8725),
[JWT access tokens (RFC 9068)](https://www.rfc-editor.org/rfc/rfc9068),
[ML-DSA JOSE (RFC 9964)](https://www.rfc-editor.org/rfc/rfc9964), and
[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html).


## Human ceremonies and offboarding

Centralized custody adds `cluster-unseal` (distinct assigned custodians) and
`cluster-seal` (cluster lockdown); neither is granted to workload credentials.
Local and lifecycle roles are `status`, `unseal`, `seal`, `rekey`, `rotate-storage`, and
`identity-admin`, and `membership-admin`. Grant only the needed roles. Maintain multiple administrators
and enough active custodians to meet the configured quorum.

The private `POST /v1/system/key-maintenance/outcome` route requires the human
`status` role, independently of rekey/rotation permissions. It can report retained
historical receipts while sealed. Workload tokens cannot use it. During a
partition it uses locally committed identity policy, as private status does;
expiry and locally known denials still apply. It does not grant key changes or
customer-key use. See [outcome procedures](key-maintenance-outcomes.md).

Each share submission must come from the human identity assigned its share
index. A stable issuer/subject can contribute at most once to a quorum, even
with a refreshed token or another display name. Rekey verifies distinct current
and replacement approvers separately; a custodian may submit their own share
to each group. Progress lists operator IDs and audit events identify the caller.
Expired/revoked approvals and policy changes invalidate pending ceremonies.
An already admitted key transition can finish after credential expiry or an
HTTP timeout; inspect the durable operation receipt before retrying.

This is policy binding, not encryption of a share to a person's account. A
copied share remains secret material. Multiple accounts controlled by one person
or a compromised IdP are not proof of independent humans; identity governance
and independent share custody remain necessary.

When a custodian leaves:

1. Disable their IdP account and local identity using an authorized administrator:
   `pqc-control identity-disable OPERATOR_CONFIG CUSTODIAN_ID`.
2. The local denial persists across restart and clears pending approvals without
   sealing the running service. A different display name does not bypass it.
3. Use remaining authorized custodians to perform verified rekeying and distribute
   replacement shares. Disable alone cannot revoke copied share material. If a
   prior quorum or storage keyring may have been exposed, also rotate storage keys
   under controlled backend access; rekey alone does not replace copied storage
   keys or revoke already disclosed application private keys.
4. Replace the departed binding with the new immutable subject and custodian slot
   in the identity policy, then run `pqc-control identity-reload OPERATOR_CONFIG`.
   Keep another active administrator available during this process.
5. Reconcile old backup custody. Old backups still need their corresponding old
   quorum; rekey does not erase previously exposed private-key material.

If fewer than the threshold of usable shares remain, disabling accounts does
not create a recovery bypass. Maintain the approved recovery/custody procedure.

For normal authenticated commands, each host-side operator CLI config names `operator_socket` and
`operator_token_file`; that file now contains the specific human's current
access JWT, without a trailing newline. Keep it private and outside service
mounts. `identity-enable`, `identity-disable`, `identity-reload`, and
`revoke-token CONFIG CREDENTIAL_ID EXPIRES_AT` require `identity-admin` and MFA.

## Unattended application access

Use a workload provider and exact subject binding, such as a Kubernetes service
account. The workload has no operator roles or share slot and cannot use the
operator listener. Human credentials cannot substitute for workload credentials.

All six SDKs accept a per-request credential source:

| SDK | Credential source |
|---|---|
| Python | Callable supplied as `token` |
| TypeScript | Synchronous getter supplied as `token` |
| Go | `Options.TokenProvider(context.Context)` |
| Rust | `Client::with_token_provider` |
| Java | `Client.withTokenProvider` |
| WASM Fetch | Synchronous getter supplied as `token` |

Use a bounded local getter that reads the current projected token file or an
already refreshed credential cache. The Kubernetes kubelet or external IdP
agent performs renewal; the SDK does not mint tokens, run interactive login or
silently extend validity. Publish file updates atomically. Provider errors or
invalid values fail closed without falling back to an old credential. Arbitrary
provider code must remain bounded; HTTP timeouts do not forcibly cancel it.

For example, Python can read a Kubernetes projected token on every request:

```python
def current_token():
    with open("/var/run/secrets/keyloom/token", encoding="ascii") as file:
        return file.read(16385)

client = Client("http://localhost", token=current_token,
                unix_socket="/run/keyloom/api.sock")
```

Store the token without a trailing newline. Reading one byte beyond the 16384-byte
credential limit lets the SDK reject oversized files rather than silently accepting
a truncated token. Configure projection for the workload API audience and an accepted lifetime.
Existing valid tokens continue to work during an IdP outage using cached keys.
Once they expire, renewal must succeed or requests fail closed; there is no
indefinite outage bypass. This does not seal the store or require human login.
Locally verified JWTs do not automatically observe remote account deletion or
Kubernetes TokenReview state: use local revocation for immediate cutoff, or the
bounded expiry for changes not pushed to this service.

Authenticated `GET /v1/auth/whoami` returns the workload ID, expiry and a
nonsecret credential fingerprint, including while sealed. An identity
administrator can revoke that fingerprint through the private operator API.
Denials are retained for at least the maximum accepted token lifetime, persisted
with an audit record, and rechecked before queued operations execute. In-flight
operations admitted before a denial may finish; disabling drains prior crypto
work before returning. Failed denial persistence returns an error and keeps a
conservative denial in the current process; repair storage and reconcile before
assuming it will survive restart.

The identity policy, revocations and audit metadata remain trusted local state,
not a rollback-proof encrypted barrier. Standalone SQLite or optional [integrated Raft storage](raft.md), external audit,
backup reconciliation, vendor-specific IdP interoperability, production browser
TLS/CORS and independent security qualification retain their existing boundaries.

## Identity in Raft mode

Raft replicates durable identity denials and the accepted role-policy digest.
Provision the identity policy file on every pod before an authenticated leader
reload. Each pod adopts only a file matching the committed digest; mismatches
fail request admission closed. Custodian shares and incomplete approvals stay
local to their pod. Unseal each standby individually. Renewing workloads does
not require human login. See [Raft operations](raft.md) for routing, rotation,
quorum-loss behavior and the current fixed-membership limits.
## Emergency authorization recovery

The optional [authorization recovery ceremony](authorization-recovery.md) can
reload an exact reviewed policy/key set using the current share quorum when
normal identity administration is unavailable. It defaults off, is local-only,
preserves seal state and denials, and does not issue a general administrator
credential. Its emergency share quorum does not prove distinct human identities.


## Machine signing identity for persistent state

Every service process now requires the `integrity` configuration, including
standalone and development mode. This is separate from human/workload JWT
providers and from the manual-unseal hierarchy. Provision a distinct machine
private key per node and a scoped public trust set; the Raft guide documents the
commands and file permissions. For standalone mode, use one node identity and a
unique deployment scope. The development initializer generates disposable machine
credentials and rewrites the local configuration explicitly.

Machine credentials authenticate state and replication while sealed. They do not
reconstruct the unseal key or decrypt customer records. Custodian shares do not
grant machine signing authority. Protect the private identity as integrity
authority and retain the externally pinned scope/trust configuration. The
recovery verifier needs only the public trust document and its separate scoped
verification configuration; never distribute a machine signing key to a custodian
solely to verify recovery.

### Machine key purpose restrictions

A public machine key may specify a nonempty `purposes` array using the existing
machine-proof purpose names. Only those purposes are allowed for signing and
verification, including historical verification and signed capsules. An active
key does not gain an omitted purpose through its active status; version bounds
cannot grant a purpose outside the array. Duplicate, unknown, null and empty
lists are rejected. Purpose restrictions are included in the pinned trust digest.

Omitting the field preserves the existing unrestricted founding-key behavior.
Do not omit it when preparing a deliberately restricted key. The fixed-roster
machine rollover preserves restrictions for retained and replacement keys; it
cannot widen or narrow them as an implicit side effect of replacing key material.
A restricted key without `trust-transition` cannot sign a rollover endorsement.
Historical bounds still require finite ends when retiring a key.

This is a verification boundary, not a node admission mechanism. Do not edit a
running deployment's pinned trust document to add a member or bypass its stored
trust digest. Supported live learner admission separately binds the new key to
explicit learner permissions. Promotion and service activation remain guarded.
Readers predating this field reject documents containing it; do not silently
drop restrictions to use an older reader.

In-place machine trust/key rollover is not a completed operator workflow;
historical verification bounds are not a replacement for coordinated rollover.
See `logical-state-design.md`, `raft.md` and `sealing.md` for the signed-state
boundary, deployment procedures and public-only offline recovery command.

## Offline machine inspection witnesses

Offline inspection witnesses use explicitly supplied local machine signing
credentials and exact current/successor public rosters; they do not authenticate
through a service JWT session. Their signatures prove machine-key possession,
not distinct human operators, MFA or a Shamir quorum. Keep private keys local
and apply host credential-access policy. These expiring observations cannot
unseal, log in to or activate the service. See [witness procedures](inspection-witnesses.md)
for their bounds and the remaining preparation/fencing requirements.

## Membership administration role

`membership-admin` is an explicit human operator role with a configured custodian
`share_index`. It is not implied by status access, identity administration,
unseal custody, workload access or a machine signing key. Development credentials
do not receive this role automatically. The membership approval collector checks
the current configured binding as well as credential expiry and live denials.

The membership intent uses its own pinned distinct-approval threshold, independent
of the Shamir reconstruction threshold. Approvals count distinct operator IDs,
issuer/subject identities and custodian slots, and bind the exact transition plan,
cluster/root, membership revision/digest, key epoch, configuration boundary,
identity policy, hierarchy generation, seal epoch and expiry. Policy reload,
revocation or changed coordinates prevent use of stale approvals.

The [pending approval workflow](membership-approvals.md) exposes start, approval,
local status and cancellation on the private operator socket. These collections
remain inert until the separate supported-action commit attempt. Only
`admit-learner` is enabled, with target possession and final live authorization;
see [submission and outcome lookup](membership-submission.md). Assertions are
trusted-server observations, not independent human signatures or proof of distinct
physical people. [Membership planning](membership-planning.md) remains public-only.

Membership assertions retain a credential fingerprint and expiry, never a bearer
token. The collector and rooted record verifier reject duplicate credential
fingerprints as well as duplicate operator, subject and custodian identities.
Final submission refreshes protected denials and authorization generation and
rechecks these fingerprints before proposal acceptance. A cached collection is
not a substitute for that final authorization.


## Durable authorization generation

Authorization generation introduced logical-head format 2 and cluster manifest 17.
The current cluster manifest is 24; see [peer RPC authority](peer-rpc-authority.md).
The protected `authorization_state` singleton begins at generation zero. Missing
or malformed generation state is corruption and is never silently recreated on
restart. Use fresh development stores; no migration is provided for this change.
Preserve existing directories containing valuable keys.

Every successfully committed identity disable, enable, credential revocation,
policy reload (including an unchanged policy) and authorization recovery advances
the generation once in the same transaction as its protected audit. Idempotent
administrative requests also advance it when accepted. Failed storage transactions
persist none of the denial, counter or audit partially; authentication caches
retain their existing fail-closed behavior on uncertain persistence. Exhaustion refuses the whole
administrative operation. Expired-denial cleanup performed within an administrative
request does not cause an additional advance. Ordinary customer writes, barriers,
audit acknowledgements and in-memory expiry handling leave it unchanged.

Human authorization observations and membership intent version 2 bind this
generation. Under the capture fence the service refreshes committed policy and
denials, then compares the exact generation. A disable/enable interval therefore
invalidates earlier approvals even if a node never observed the intermediate
denial and the final policy and denial set are identical. Re-enabling an account
allows fresh approvals; it cannot restore old observations. Delayed replica
observations cannot replace a newer cached generation. A newer application
boundary claiming a lower generation is refused.

The generation is service authorization metadata, not a new JWT claim. Issuers do
not need a proprietary token field or new login flow. A valid human JWT may be
authenticated again for a new operation, subject to current roles, denials, MFA
and expiry. Workload access is not invalidated merely because this generation
changes, and generation changes never reseal an unsealed service. Explicit token
revocation and policy changes retain their normal effects on workloads.

The transaction planner and replicated apply owner both reject authorization-state
changes without the required generation advance, counter jumps or an unaudited
advance. Signed logical inventory, database images and snapshots include the
singleton. This remains internal state, not an independent monotonic witness
against restoring an entire older valid installation. Live submission refreshes
this generation before final authorization; only `admit-learner` is enabled.

## Backup operators

The `backup` role authorizes the private backup ceremony. Configure at least the
manual-unseal threshold of distinct human identities, each with its own custodian
slot. Workload and shared development credentials cannot authorize export.
See [backup and recovery](backup-recovery.md) for recovery-host custody and
post-restore identity/revocation reconciliation requirements.
