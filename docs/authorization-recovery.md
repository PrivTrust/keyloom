# Recovering identity authorization

Use this procedure when the running service cannot authenticate an authorized
identity administrator, for example after an operator-binding or issuer change.
It authorizes **one exact identity-policy reload** using the current manual
unseal share quorum. It does not unseal the service, export keys, issue a general
administrator token, clear revocations or change encryption profiles.

## Enable deliberately before an incident

Set `authorization_recovery: true` in the service configuration and restart using
the normal lifecycle procedure. The default is `false`; enabling it requires
identity mode. Keep the operator Unix socket private. In a cluster, configure
each node intended to support recovery; sessions and their authorization are
local to the addressed node and do not survive leadership loss or restart.

The initialized hierarchy and authenticated key inventory must be intact. A
sealed initialized service supports recovery without retaining its unseal/root
keys. An uninitialized service or invalid startup configuration cannot use this
route as an alternative bootstrap path. Normal operation still uses human MFA,
distinct configured custodians and scoped workload credentials.

**Emergency authorization is different:** the identity provider may be
unavailable, so this ceremony counts distinct shares, not authenticated people.
It cannot prove that different humans supplied them. Protect shares separately,
require your organization's independent custodian approvals, and rekey when a
custodian leaves or a share may have been copied. Enabling this feature grants a
current-share quorum the ability to approve a replacement identity policy.

## Prepare the exact proposal

The deployment administrator installs a valid proposed identity file at the
already configured `identity_file` path, and the referenced local JWKS files.
The API does not upload policy files or accept alternate file paths. The
proposal must pass all ordinary identity-policy checks, including required
workloads, administrators and custodian slots. See [identity requirements](identity.md).

Ask the recovery plan API/CLI to inspect those files. It returns:

- `policy_sha384`: SHA-384 of the exact identity-file bytes.
- `verification_keys`: provider IDs paired with SHA-384 of each exact JWKS file.
- `intent_sha384`: a domain-separated digest binding the policy hash and the
  sorted provider/key-file hashes to this recovery operation.

Custodians independently review the proposed issuer, audiences, algorithms,
subjects, roles and custodian assignments. Compare file hashes on the trusted
deployment host with the plan, then agree on its intent digest. Formatting-only
file changes also change the digest. Every share submission must name that same
intent and session. Commit re-reads and validates the proposal; changed files
cannot be substituted after approval. Ordinary configured JWKS refresh remains
independent and may already resolve a key-only update.

## Run the ceremony

Run the host-side operator CLI as a user permitted to access the private operator
socket. Build it from the repository root with `cargo build --locked --features
operator-cli`. Its normal host memory-protection requirements still apply; see
the [sealing guide](sealing.md). Do not use the development bypass for normal
operator work.

Create a mode-0700 working directory (`mkdir -m 700 recovery-work`). Its operator-client configuration needs
only the socket path for recovery; no JWT or `operator_token_file` is required:

```json
{"operator_socket":"/run/pqc-admin/operator.sock"}
```

Replace the example socket path with the deployment's configured operator
socket (or its host-visible bind-mount path for a container), and save this configuration as `recovery-work/operator.json`. Run:

```sh
target/debug/pqc-control recovery-plan recovery-work/operator.json
```

After reviewing and agreeing on the returned proposal, set the approved digest
and start the session. The output file must not already exist:

```sh
RECOVERY_INTENT='replace-with-approved-intent-sha384'
target/debug/pqc-control recovery-start recovery-work/operator.json \
  "$RECOVERY_INTENT" recovery-work/grant
```

The CLI writes the opaque authorization to a new mode-0600 file and prints only
public progress. Do not print, copy into command-line arguments, share or log
the grant's contents. Before quorum it can only cancel the session; after quorum
it can additionally commit this one approved reload. It is not a JWT and cannot
access customer APIs or ordinary operator routes.

Record the public `session_id` from the response. Each custodian submits their
own current share file, independently checking the session and agreed intent:

```sh
RECOVERY_SESSION='replace-with-session-id'
target/debug/pqc-control recovery-share recovery-work/operator.json \
  "$RECOVERY_SESSION" "$RECOVERY_INTENT" /secure/custodian/share.txt
```

Repeat with the distinct required shares. Duplicate share indexes, mixed share
sets and wrong current keys are rejected. At threshold, the service verifies
the current hierarchy and key inventory, discards the collected shares, and
marks the grant ready. The collection deadline is the configured manual-unseal
timeout; ready authorization expires after **60 seconds or the original
deadline, whichever comes first**. Seal/lifecycle changes, identity-admin
changes and process restart invalidate the session. No partial shares or grants
are replicated or restored from disk.

Commit promptly from the session controller using the private grant file:

```sh
target/debug/pqc-control recovery-commit recovery-work/operator.json \
  "$RECOVERY_SESSION" recovery-work/grant
```

Expected: a public receipt identifying the session, approved intent, policy hash,
hierarchy generation and completion time. The grant is consumed before commit,
including when the outcome becomes uncertain. In cluster mode, the policy digest, completion audit and receipt commit
together. In standalone mode, completion audit and receipt commit together.
In-memory authorization then loads the validated policy. The previous sealed/unsealed state is preserved. Obtain fresh
normal credentials under the recovered policy; if sealed, perform the ordinary
authenticated unseal ceremony next. Existing identity/token denials persist;
recovery does not resurrect a disabled subject automatically.

## Check, cancel and handle failures

```sh
target/debug/pqc-control recovery-status recovery-work/operator.json \
  "$RECOVERY_SESSION"
target/debug/pqc-control recovery-cancel recovery-work/operator.json \
  "$RECOVERY_SESSION" recovery-work/grant
```

Status never returns the grant or shares. The service retains the last **32
completion receipts**. With a cluster, status, start, share and commit require
the addressed leader to confirm a fresh majority operation. An unavailable
majority returns an error, not an authoritative claim that no receipt exists.
After a timeout, check the receipt on the current leader before deciding whether
a new ceremony is needed. A follower's lagging state must not decide the outcome.

Cancellation erases local shares and authorization even when consensus/audit is
unavailable. The response reports `audit_durable:false` if its durable audit
write failed; a redacted process event records that condition. Expiry also emits
a redacted process event and erases local session state. Protected external
delivery of those process events remains part of the audit-delivery workstream.
Start, accepted shares, quorum verification and successful completion require
their durable audit writes; audit failure cannot grant recovery authorization.

| Failure | Action |
| --- | --- |
| Feature disabled / not found | Use normal authorized administration; enabling recovery requires an explicit deployment configuration change. |
| Grant file could not be saved | No secret is printed. Inspect public status and let the session expire before starting again if the grant was lost. |
| Wrong, duplicate or mixed shares | Stop and verify current custodian artifacts. Do not combine retired share sets. |
| Proposal changed after approval | Inspect status for a receipt. If none committed, review a fresh plan and collect a new quorum. The old grant is consumed on a commit attempt. |
| Session expired or restarted | Begin a new local ceremony with the approved current plan. |
| Leader changed | Use the current leader. A completed receipt replicates; an incomplete local ceremony must be restarted there. |
| Completion timed out | Inspect the retained receipt before retrying or beginning another ceremony. |
| Receipt exists but normal login fails | Check configured policy/JWKS files on every node, credential issuer/audience and persistent denials. A receipt proves that reload committed, not that a later policy cannot supersede it. |

The handler limits request bodies to 512 bytes, rate-limits the recovery plane
to 60 requests/minute and permits one blocking recovery worker per operator
router. Its response timeout is ten seconds; a timed-out worker retains its
permit until it exits. Keep this plane local. Audit/receipt storage retains the
current documented trusted-state boundary; the receipt is not an independent
tamper-proof or rollback-proof checkpoint.
