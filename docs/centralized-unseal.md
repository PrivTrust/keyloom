# Centralized cluster seal and unseal

## Operating model

Centralized custody is explicitly enabled by the first committed cluster seal
or completed cluster unseal ceremony. It requires a running Raft group, configured human JWT authentication,
and distinct authorized custodians. Standalone operation and clusters that have
never enabled centralized custody retain their existing local ceremonies.

One quorum on the leader authorizes current admitted **voting members** to obtain
the current storage keyring from an unlocked member. A pod does not gain custody
just by starting or possessing a network address. Learners must complete the
separate membership admission and promotion workflow before receiving keys.
Replica state must catch up and pass a fresh majority fence before activation.

The replicated control row records a monotonic epoch, whether custody is open,
and a digest of approvals. It commits atomically with its encrypted audit event.
Only the canonical storage keyring is delivered, protected with ephemeral
ML-KEM-1024, HKDF-SHA384 and the database's configured AEAD, in addition to pinned
peer mTLS and purpose-specific machine signatures. Requests bind the current
membership authority, donor and recipient, fresh challenge and opening epoch.
The recipient verifies the current database, cipher, keyring commitment and record
inventory before activation. Shamir shares, reconstructed unseal keys and root
keys are never distributed to members.

## Identity configuration

Grant `cluster-unseal` to at least the configured threshold of distinct human
operators, each with its own custodian slot. Grant `cluster-seal` to the humans
allowed to close the entire cluster. These are separate from local `unseal` and
`seal` roles. Workloads and shared development credentials cannot authorize the
central ceremony. Each approver submits the share matching their assigned slot;
all approvals are revalidated at quorum completion. Continue configuring the
normal local recovery custodians and identity administrator.

Use the existing JWT requirements in [identity.md](identity.md), including
purpose-specific audiences, expiry and the configured MFA policy. Human login
expiry does not close an already authorized cluster. Applications continue to
use their independent workload credentials.

## Operator procedure

Use the private operator socket on the current leader. Each custodian uses their
own JWT in their local operator client configuration; share files remain private.
Use `pqc-control status CONFIG` to inspect `cluster.leader_id`, `node_id` and
`is_leader`, then point the operator configuration at that member. The
`leader-ready` health probe intentionally fails while sealed and cannot locate
the leader for a cold unseal.
The client never retries mutations automatically.

1. Submit `pqc-control cluster-unseal CONFIG SHARE_FILE`. For a fresh, empty
   development database, add `--initialize` consistently to all submissions.
2. Collect the configured number of distinct approvals. Mixing local and cluster
   ceremony scopes clears the previous partial session; they cannot combine.
   Changes to authority, hierarchy generation or control epoch also invalidate it.
3. Query `pqc-control cluster-seal-status CONFIG` and the private health probes.
   Wait for each intended member's readiness before adding it to customer traffic.
4. Restart or replace members one at a time. A restarted admitted voter catches
   up and retrieves keys automatically while an authorized holder remains warm.
   An additional pod still needs the existing membership workflow.
5. Run `pqc-control cluster-seal CONFIG` on the leader for persistent cluster
   lockdown. It commits a closed epoch before clearing the leader's local keys.
6. Verify readiness is false and local state is sealed on every reachable member.
   Repeat the cluster quorum ceremony to reopen. Once centralized custody is
   enabled, the local unseal endpoint cannot bypass the cluster policy.

Equivalent operator APIs:

| Method | Path | Required role | Result |
|---|---|---|---|
| POST | `/v1/system/cluster/unseal` | `cluster-unseal` | Existing share-progress/status shape; body `share` and optional `initialize` |
| POST | `/v1/system/cluster/seal` | `cluster-seal` | Committed closed epoch; `all_members_confirmed` remains false |
| GET | `/v1/system/cluster/seal-status` | `status` | Majority-synchronized control and addressed member's local state |

A committed seal acknowledges the replicated policy, **not proof that every
member has physically erased keys**. The status API reports local confirmation
only. Inspect each member for completion; unreachable members cannot be declared
cleared. After a timeout inspect control status before starting another ceremony.
Do not interpret a missing reply as a rollback. If initialization committed but
opening did not, inspect `/v1/system/status` for `initialized`; start a fresh
ceremony without `--initialize` once the hierarchy exists.

## Local emergency seal and availability

`pqc-control seal CONFIG` still seals only the addressed member. It inhibits
automatic unlocking for that opening epoch in that process. A new central opening
epoch authorizes it again. Restarting that process removes the local inhibit, so
use **cluster seal** when lockdown must survive restarts.

Members renew a majority-backed freshness lease during reconciliation, normally
every two seconds. Customer admission requires an unexpired ten-second lease and
the accepted current open epoch. Fresh request fences also observe committed
closure. A member losing quorum cannot successfully complete customer operations;
the monitor clears its resident keys after noticing closure or lease expiration
and draining operations. Scheduling, an in-flight fence and operation draining
can delay physical key removal beyond lease expiry. This is bounded admission,
not instantaneous remote memory erasure.

If every holder loses its in-memory keys, automatic recovery stops. Perform one
new cluster quorum ceremony on the elected leader. No external recovery secret is
persisted to avoid that ceremony. Hardware or an external unseal provider is a
separate design. Maintain quorum and at least one warm authorized holder during
rolling deployments.

Storage rotation and rekeying retain their existing separately approved operator
workflows. The open grant authorizes every admitted voter; selecting a smaller
set of maintenance preparation targets does not revoke other voters' ongoing
custody authorization. Close the grant or remove a member through membership
control to withdraw that authorization. Central custody delivers only keys that match the current replicated
hierarchy; superseded storage bundles cannot activate a member. A copied old
backup remains historical custody material and needs separate recovery controls.

## Development format and validation

The signed application inventory now includes cluster control. Use fresh disposable
development databases for this breaking format; preserve existing state and
validation artifacts rather than silently replacing them. Validation of earlier
builds does not qualify these changes. See [validation.md](validation.md) for the
current checkpoint and its explicitly recorded scope.
