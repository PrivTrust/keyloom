# Three-voter HA deployment handoff

Use this procedure for the fixed-roster candidate. Current validation status is
in the [completion checklist](ha-release-checklist.md). This is not a statement
that a particular production environment has been qualified.

## Provision once

1. Pin one service image digest and the same configuration/profile revision on
   all three nodes. Use [the Raft configuration](../config/raft.example.json)
   and the [provisioning requirements](raft.md#provisioning). Replace all
   placeholders; public test fixtures are not production credentials.
2. Assign stable node IDs and addresses. Provision one independent persistent
   application database and Raft directory per node. Provision per-node TLS and
   machine credentials, common public trust, the public audit recipient and
   configured identity verification keys. Follow
   [machine signing credentials](raft.md#explicit-machine-signing-credentials)
   and [identity requirements](identity.md).
3. Keep customer and operator Unix sockets private and separate. Expose only
   mutually authenticated peer traffic between voters. Run the service as its
   non-root UID with the documented memory-lock and confinement requirements.
   The standalone Compose file uses no network and cannot provision this group.
4. Keep advanced actions outside release access: do not assign
   `membership-admin` to any release operator. The supplied
   [identity example](../config/identity.example.json) omits that role.
   Membership/provisioning handlers enforce this role independently of ordinary
   unseal and rotation roles. Keep offline machine-authority tools and private
   credential files accessible only to deployment administrators.
5. Follow [first cluster bootstrap](raft.md#first-cluster-bootstrap) exactly:
   bootstrap fresh nodes once, initialize the hierarchy once on the leader,
   then unseal both standbys separately. Remove bootstrap from normal startup.
   Keep the fixed roster unchanged throughout this release.

Use fresh genesis roots with the mandatory
[component admission guards](component-admission.md), matching ownership
anchors and configured machine trust. Preserve those files with their original
state. Do not deploy roots from unfinished transformation/abort/return
ceremonies, remove guards to bypass refusal, or reuse old unguarded stores.
Provision the local audit roots as required by the
[operator guide](operations.md); an empty database alone is not the complete
startup configuration.

## Customer routing contract

The service exposes customer HTTP over each node's Unix socket. It does not
provide a remote TLS gateway. It forwards supported customer writes and
cryptographic requests internally when the accepting voter is not the leader.
Supply a trusted gateway at each node and an external selector/load balancer.
The gateway must expose only approved customer routes, terminate the intended
TLS policy, and enforce header/body/connection limits. It must never publish
the operator socket or operator API.

A separate trusted local monitor can read private readiness; expose only its
boolean result to backend selection. Keep that boundary private and do not
grant the public gateway general access to operator routes. Select the normal
customer pool using `/v1/system/health/ready`; eligible followers now pass
because they can forward customer operations. Use `leader-ready` for explicit
management leader selection. A separate read-only pool can use `read-ready`.
Profile discovery is a read-availability check, not a leader detector.

See [customer forwarding](customer-forwarding.md) for execution, caller
reauthentication and bounds. Configure probe deadlines above the documented
six-second bound and avoid concurrent/subsecond polling. Keep sealed and
non-serving voters reachable for peer discovery and replication. A readiness
sample does not eliminate transient errors during leadership changes.

Do not automatically replay mutations after an ambiguous timeout or connection
loss. An accepted operation may have committed. Use lifecycle receipts where
available; customer operations have no general exactly-once guarantee.

The disposable SDK fixture selects a ready leader locally. That is end-to-end
service evidence, not validation of a deployment's external gateway. Record
the actual gateway configuration and demonstrate customer traffic before and
after an ordinary leader stop in the target environment before approval.

## Ordinary operation

- Respect the [current storage and resource bounds](raft.md#current-bounds-and-qualification),
  including the SQLite image cap just below 32 MiB. SDK functional runs do not
  establish a production throughput target; size the intended workload within
  these limits before deployment approval.
- Monitor process liveness separately from customer readiness, audit backlog,
  disk space and resource use. A sealed node needs shares, not restart loops.
- Before maintenance, confirm the other two voters are live, caught up and
  unsealed with current keys. Stop/restart only one node at a time and wait for
  it to rejoin before the next change. A restarted node requires manual unseal.
- Use the existing [operator sequence](operations.md#normal-operating-sequence)
  for rekeying and storage rotation. Check durable receipts after a lost reply.
  Verify standby key readiness again before relying on failover.
- Without a majority, stop customer mutation attempts and restore the existing
  voters with their original persistent state. Do not rebootstrap or clone a
  surviving database into a voter that lost its voting state. Lost-majority
  reconstruction and online replacement are deferred.
- Raft replication is not a backup. Agree recoverability, monitoring and
  incident ownership with deployment owners; record missing restore support.

## QA handoff

Record the image digest, source manifest, configuration revision, node roster,
TLS boundary, routing procedure, measured operating limits, exact test results
and outstanding deployment requirements. Keep credentials, shares, private
keys and bearer tokens out of logs and the evidence manifest.
