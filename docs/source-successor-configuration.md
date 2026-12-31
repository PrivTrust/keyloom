# Successor configuration and readiness contract

This document specifies the stages after [source retirement](source-retirement.md).
It is an implementation contract, not a procedure for starting staged outputs.
Structural preflight and authenticated staged public-configuration inspection
are implemented. Exact configuration approval has native both-cipher API/CLI
checkpoints. Public configuration generation has native standalone both-cipher
and default-cipher real-voter checkpoints with snapshots false/true. Component-local
readiness selection/status now have native and actual Linux standalone
both-cipher API/CLI checkpoints. Complete-set authorization has matching scoped
checks. Signed local handoff preparation/status has native/Linux standalone
both-cipher checkpoints. Active cutover and runtime successor admission are
implemented under validation; follow the [dedicated completion procedure](successor-activation.md#complete-one-local-handoff).
A successful configuration check is not startup permission.

Credential-only preflight has native and actual Linux both-cipher API/CLI
checkpoints. It checks local signing/TLS inputs, not prepared data or readiness.

## Generating proposed settings

Use `pqc-control machine-rollover-successor-config-generate` with the original
installation file, prepared file, independently recorded prepared SHA-384,
credential-reference request, and a new settings directory, in that order.
The parent directory must already exist and meet the usual ownership and
permission requirements. Generation authenticates the capture and prepared
graph; it copies public settings from that capture, rather than loading private
keys or modifying component payloads.

Choose short local socket paths. Generation checks the platform's Unix-socket
path limit for both the declared path and its resolved parent location before
publishing settings. A short symlink alias does not make an oversized resolved
location acceptable. Parent directories may still be planned rather than
present; later readiness must establish their actual custody and endpoint
availability. Rejected generation leaves a new settings directory unpublished.

Start with the [credential-reference example](../config/successor-configuration-generation.example.json).
Supply one entry for every service and receiver in the prepared graph, using
their exact kind, scope and node ID. Local audit uses its service's machine
identity and needs no separate credential entry. Set the signing-key reference
for every entry. A service needs distinct customer/operator socket locations,
a Raft TLS key reference when clustered, and a publisher TLS key reference when
audit delivery is configured. A receiver needs its TLS key reference and no
service socket or publisher/Raft fields. Null fields represent absent roles.
Inline key material and unknown request fields are refused.

Credential files may be absent during generation. The generator neither creates
nor reads those files. Keep their paths and runtime sockets outside source,
capture, prepared-output and generated-settings roots. Each custodian must later
provision the actual matching credentials. On shared hosts, allocate separate
runtime socket locations for different services. Generating path references
does not prove endpoint permissions or private credential possession.

The result contains a version-2 `installation.json`, pinned service/receiver
configurations, local-audit/publisher descriptors, approved successor trust
documents and complete bundles, recipient public material, and captured public
TLS/identity dependencies. Files are private to the generation account (0600)
inside an owned 0700 directory. Provision them for the intended service account
before a later local readiness check. Profiles, storage cipher, logical policy,
peer transport settings and raw identity-policy bytes are preserved.

Raw identity policy still names its original logical JWKS locations. Generation
includes exact public copies and an `external_public_files` map containing each
logical path, content-file path, size and SHA-384. Provision those exact bytes at
the logical paths on each target node; refuse an existing different file and
resolve that difference through an authorized policy change. Generation never
installs files at those external paths. Keep the identity-policy bytes unchanged.

Record the returned manifest fingerprint. Generation reports
`configuration_generated: true` while public-configuration checking, private
credential verification, readiness and activation remain false. Continue with
the check below after public dependencies are provisioned. The unsigned
generation manifest is a file inventory, not configuration authorization.

Repeating the exact request and prepared fingerprint against a completed output
checks every file and the directory binding, synchronizes retained evidence,
and returns the same manifest fingerprint with `reconciled_existing: true`.
Existing incomplete, changed or additional files are retained and refused.
Preserve a partial directory for diagnosis and use a fresh directory for a new
attempt; do not delete or repair component databases to reconcile settings.

## Checking proposed configuration

1. Prepare a version-2 installation declaration using the exact prepared output
   roots below. Pin every proposed service and receiver configuration's raw
   bytes. Keep all settings files outside the prepared payload directories.
2. For each scope, set `bundle_file` to the complete approved successor bundle,
   retain its original independent anchor and recipient pin, and omit an
   additional `successor_bundle_file`. Machine configurations must reference
   the exact successor public trust document. Provision public dependencies at
   their approved paths. Private reference paths may remain absent for this
   public-only inspection.
3. Run `pqc-control machine-rollover-successor-config-check` with the original
   installation file, prepared file, independently recorded prepared SHA-384,
   and proposed installation file, in that order. Use absolute paths. Apply the
   normal platform hardening procedure described in [operations](operations.md).
4. Read the returned configuration inventory, public file hashes and private
   references that were not read. Success explicitly reports
   `private_credentials_verified: false`, `ready: false` and `activated: false`.
   Correct a rejected proposal and check it again; never remove staging markers
   or edit prepared data to make a proposal pass.

This check authenticates the preparation and reinspects all prepared outputs
under staging custody. It can run before retirement because it creates no
approval, readiness pin or admission change. The later configuration decision
must bind the complete retirement certificate. It does not prove the source
graph is currently retired, that a proposed socket is provisioned, or that local
private credentials exist or can be used.

## Inputs and boundaries

Use the complete preparation and retirement certificates, independently pinned
successor trust and audit-recipient identity, and a proposed installation map.
Authenticate the full historical authority chain before using its component
roster as an approved roster. A deserialized preparation or layout is not itself
authority. Public verification of retirement proves signed authorization and
receipts; it does not establish present custody of any source or successor.

Keep proposed configurations and their public dependencies outside immutable
prepared payload directories. Private signing keys and TLS keys stay with their
local custodians. A coordinator receives public certificates, fingerprints and
signed possession evidence only. Never include private keys, bearer tokens,
customer shares, decrypted records or unseal material in a proposal or receipt.

## Exact roots before data inspection

Derive the layout from the authenticated prepared graph. Its components must
have distinct, non-overlapping absolute roots and matching admission bindings.
Before opening a component database, ownership anchor or lock, derive the typed
artifact map from the proposed service, receiver and local-audit configurations
and check it against that layout. Require complete, exact coverage:

| Component | Required path |
| --- | --- |
| Service database | Prepared service root / `store.sqlite` |
| Service Raft directory, when configured | Same prepared service root |
| Local denial audit directory | Prepared local-audit root |
| Receiver database | Prepared receiver root / `archive.sqlite` |

Reject unknown, duplicate or missing members, wrong payload filenames, relative
paths, traversal components and noncanonical spelling. Do not resolve arbitrary
proposed paths first and then infer approval from the resulting directory.
Structural preflight performs no filesystem access and proves no ownership,
inode identity, symlink safety, topology or credential possession. A subsequent
custody check must verify the exact prepared device/inode/owner and payload pins
while holding the required locks. Authenticated staged configuration inspection
now performs that custody check and runs structural preflight before opening
component anchors or locks. Existing runtime admission is unchanged.

## Public configuration inspection

The staged inspector uses a dedicated opaque capability created only while
the authenticated prepared graph and its staging locks remain held. That
capability binds exact staged guards and their prepared component identities.
It is non-deserializable, has no caller-selected bypass flag, requires complete
guard consumption and grants no runtime admission. Ordinary `Guard::admit`
remains genesis-only; original-source return authority stays separate.

Reuse typed installation inspection for profile definitions, storage cipher,
manual-unseal policy, machine trust, audit counterpart identity and TLS pins,
receiver limits/retention, and Raft manifest consistency. Discover and exclude
private references before following public dependencies. Revalidate files and
locks after the complete inspection. A change during inspection invalidates the
entire result, rather than producing a partial approved configuration.

Preserve identity-policy bytes exactly. The committed identity-policy fingerprint
hashes the raw JSON, so changing even a JWKS filename changes that policy. The
identity-policy file can move if its bytes stay unchanged. Provision referenced
public JWKS files independently at the required paths and check their exact
captured bytes too; the policy fingerprint alone does not pin external JWKS
contents. Policy changes require a separate authorized update. Do not silently
rewrite transformed data to accommodate a new configuration.

The retained Raft manifest binds membership and logical policy, rather than
transport addresses. The staged inspector separately preserves the captured
cluster/node identity, listener and complete peer configuration, including
addresses, server names and TLS pins. Changing those fields for initial cold
activation is not a file relocation and needs separate authorization. Local TLS
key-reference paths may change, subject to private credential possession checks.

## Configuration decision

The implementation exposes the following operator workflow. Its expanded
both-cipher retirement/configuration integration checkpoints are recorded in
[validation](validation.md); the commands do not establish local readiness.

| Command suffix after `machine-rollover-successor-config-` | Arguments, in order |
| --- | --- |
| `plan` | Original installation, retirement certificate, independently recorded retirement SHA-384, proposed installation, approval duration in seconds, new draft path |
| `approve` | Draft, independently recorded draft SHA-384, local successor signer configuration, new approval path |
| `authorize` | Original installation, draft, independently recorded draft SHA-384, new permit path, all approval files |
| `current-check` | Original installation, permit, independently recorded permit SHA-384 |
| `public-check` | Permit, independently recorded permit SHA-384, independent successor verification configuration, recipient public file, component kind (`service`, `local-audit` or `receiver`), scope, node ID |

Use absolute paths. Store new draft, approval and permit artifacts outside source,
capture and successor data roots and outside configuration/credential inputs.
Publication uses new private files and refuses existing outputs. On an uncertain
reply, inspect the retained file and compare its fingerprint rather than
overwriting it. Keep the recorded fingerprints independently of the artifacts.

Planning authenticates the complete retirement authority and observes the exact
prepared configuration. Each active successor machine identity in every scope
must approve that exact proposal. The required set counts `(scope, node ID)`
identities, not distinct people. One operator may hold several machine keys;
human separation of duties requires separate operational controls.

An approval signs the immutable proposal and its observed public file hashes.
Issuing an approval is intentionally public-evidence verification plus use of
that custodian's own signing key; it does not inspect every machine's current
filesystem or prove possession of its runtime TLS credentials. Collection checks
the exact full signer roster and signatures before reinspecting the configured
prepared graph. Missing, duplicate, unexpected or cross-proposal approvals fail.
Input changes cannot silently update an already approved snapshot.

The ceremony window is 60–3600 seconds. New approvals and live collection must
occur inside it. Completed authorizations can be verified historically after
that window, and `current-check` still checks their exact files. The ceremony
deadline is not a runtime credential lifetime or an automatic sealing timer.
`public-check` opens only the supplied artifact and independent public pin files;
it does not reopen any paths embedded in the proposal. Its success reports
configuration authorization, with actual-source inspection, private-credential
verification, readiness and activation all false.

An immutable proposal must bind the complete preparation and retirement
fingerprints, full component roster and root pins, successor epochs, exact
configuration locations and byte hashes, public dependency hashes, and declared
private credential references. Bound artifact counts and bytes before parsing
and define a versioned signing domain. Private reference paths are metadata;
they neither establish possession nor authorize reading those files centrally.

Require the full policy-defined successor approval set for the exact proposal.
No coordinator may omit an unavailable member or substitute a configuration
after approval. Approvals must distinguish configuration authorization from
local readiness. Competing or modified proposals must not share ready receipts.

## Checking local credentials

Run this step as the custodian of one assigned component after configuration
authorization and local provisioning. Use
`machine-rollover-successor-credentials-check` with these arguments, in order:
permit, independently recorded permit SHA-384, independent successor verification
configuration, recipient public file, component kind, scope, node ID, approved
main configuration file, and a new observation-file path. A service or local
audit component uses its service configuration; a receiver uses its receiver
configuration. Store observations outside lifecycle and configuration inputs.

Only that configuration's declared machine-signing and TLS private roles are
loaded. Public files must match the approved snapshot. The configured signing
identity must match the assigned successor; TLS certificate/key pairs are loaded
through the same constructors used by runtime transport, without binding a
listener or connecting to peers. Missing, mismatched or weak-permission private
material fails. Customer unseal shares and storage keys are not inputs.

Success returns a signed observation and reports private-credential checks true,
with data-root custody, network connectivity, readiness and activation false.
The observation records the specific permit/component/configuration, checked
roles, public file hashes, a fresh nonce and a five-minute verification window.
It is a point-in-time local check. It neither pins a data root nor promises that
credential files will remain available. Preserve the nonce and observation
fingerprint independently of the file. An existing observation output is refused.

For independent verification, use
`machine-rollover-successor-credentials-public-check` with permit, permit SHA-384,
observation file, recorded nonce, independent verification configuration,
recipient public file, component kind, scope and node ID. This verifies the
machine's signed observation without opening embedded configuration, credential,
capture or component paths. Its result lists the attested roles and reports
private-file opening, data-root custody, readiness and activation false. It does
not independently repeat private-key loading or a network handshake.

Readiness must perform fresh local credential checks together with actual data
custody and the durable readiness protocol below; it must not treat a credential
observation as an admission grant. Observation expiry does not seal a service or
expire an already authorized runtime configuration.

## Preparing one local successor

The following commands have native and actual Linux standalone both-cipher
API/CLI checkpoints. They
prepare a component for a future activation decision; they do not start it.
Keep every original root retired and every successor quarantined.

Run `pqc-control machine-rollover-successor-ready-status` with the configuration
permit, independently recorded permit SHA-384, independent successor verification
configuration, recipient public file, component kind, scope, node ID and selected
main configuration, in that order. Kinds are `service`, `local-audit` and
`receiver`. A local-audit component selects the same service configuration as its
associated service. All paths must be absolute. The public configuration bundle
must be available, together with this component's private credentials and exact
prepared directory. Provision both Unix socket parent directories before local
readiness: they must be owned by the operator, writable/searchable by that owner and not
group/world writable.
Socket paths must be distinct, unoccupied and outside protected data/configuration
inputs. When hand-writing proposed settings, allocate new socket paths before
configuration approval; retaining paths under an original retired data root is
refused. An existing entry is preserved and refused. This check does not reserve
a TCP port or test network connectivity. Other component roots and the capture
root are not needed.

Run the node-local ceremony and eventual daemon under the same effective user
that owns the prepared data. Preparation pins the directory path, device, inode
and owner; changing ownership or relocating the data afterward is not a supported
provisioning step. A separate coordinator account may receive public receipts,
but it must not gather other nodes' private credentials or data.

The status command is read-only. It freshly loads local machine/TLS credentials,
authenticates the assigned root and checks retained selection evidence. It reports
whether the selection, selected guard, pin and ready receipt are present. A
conflict causes refusal rather than a partial success. Status does not report
activation or network connectivity.

Use `machine-rollover-successor-ready-prepare` with the same arguments to publish
local readiness. It holds the local staging and runtime ownership locks, verifies
the immutable prepared payloads, and binds the exact configuration to a signed
selection. It synchronizes the intent, non-admitting guard, pin and receipt in
order. The result includes `ready_sha384` and `receipt_file`. Retain the fingerprint
independently. The receipt is `successor-selection.ready.json` within this exact
prepared root; no external output path is accepted.

If interrupted, preserve the entire root. Run status, then retry preparation with
the same permit, independent pins, component and configuration. The retained
selection is reused byte-for-byte. A different configuration or substituted,
truncated or unknown evidence is refused without replacement. Do not delete an
intent, pin, quarantine marker or temporary guard to force another selection.
A ready guard remains blocked from runtime startup. An old staged guard replay
cannot satisfy completed readiness while the retained pin/receipt remain.

For independent public verification, use
`machine-rollover-successor-ready-public-check` with permit, permit SHA-384,
ready receipt, independently recorded ready SHA-384, successor verification
configuration, recipient public file, component kind, scope and node ID. Copy
these public artifacts outside unavailable lifecycle roots when verifying offline.
The verifier checks the machine's signed readiness attestation without opening
embedded paths. It reports `local_readiness_attested: true` and current custody,
private-file opening and activation false. This is historical evidence, not a
fresh remote filesystem check or permission to start the component.

## Local readiness and final activation

The [complete activation authorization guide](successor-activation.md) covers
readiness collection, fresh successor approvals, immutable commit publication
and public checking. Local handoff proposal/status has native/Linux standalone
both-cipher checkpoints; neither stage installs local admission. The dedicated
local completion and active-status commands are implemented under validation.

The [readiness publication protocol](successor-readiness-protocol.md) specifies
the required durable write order, reconciliation and activation boundaries. It
is the implementation contract. Local selection has scoped native/Linux checks;
local activation delivery and runtime successor admission require the remaining
validation gates recorded in the activation guide.

Local readiness must be a separate component-local operation. The global
`current-check` inspects a complete stopped graph and is not a substitute for
local readiness on separately operated nodes. A local custodian must verify the
complete configuration authorization against independent successor trust and
recipient pins, then open only its assigned component's data. Other nodes'
public configuration can be distributed as a public bundle; their private
credentials and component data must not be gathered for this operation.

Bind each readiness receipt to the selected main configuration file and its
approved byte hash. Service and local-audit receipts for the same scope/node
must select the same service configuration. A complete readiness set must cover
every prepared component and every proposed service/receiver configuration
exactly; it must not combine different configurations for one service or leave
an approved component configuration unused.

Before the first durable readiness write, check the configured local machine
signing identity, matching TLS certificate/private-key pairs for every local
role, public dependency hashes and endpoint provisioning requirements. A private
credential preflight alone must report readiness and data-root custody false.
The readiness writer must additionally verify the exact prepared root binding,
directory identity, immutable payload hashes and initial staged guard while
holding local staging and runtime ownership locks. This is not permission to
copy, relocate or rebind an output onto a different filesystem.

Readiness selection needs a durable non-admitting guard transition as well as
its pin and receipt. Replaying an older staged guard while retained readiness
evidence exists must not select a competing configuration. Define exact intent,
guard, receipt and directory synchronization order before adding the writer;
interrupted retries must reconcile the same immutable operation and preserve
unknown/conflicting files. Recognize new readiness sidecars only after checking
their specialized authority proof. Never add a generic unknown-file exception
to the prepared-output inspector.

Once local readiness changes a guard, strict prepared-image generation/current
checking is not its reconciliation path. Provide a dedicated proof-aware local
status/retry path. Its completed retries must check the retained decision without
demanding that a legitimately activated, subsequently mutated database remain
identical to its initial prepared snapshot. Private credential observations are
not promises of future file availability; runtime must validate its actual
credentials and authorized configuration again before admitting customers.

Each local custodian checks the complete approved configuration decision, public
retirement certificate, exact staged payloads/guard, machine identity, private
signing/TLS credential possession, configured paths and expected trust. Publish
a durable readiness pin and signed receipt only after those checks pass. Bind
the component instance, epoch, operation, preparation, retirement and
configuration fingerprints. A readiness pin does not permit startup.

The final immutable activation commit requires the complete readiness set. All
original roots remain retired. Before the commit, all successors remain non-admitting.
Delivering an existing commit after an interrupted response is reconciliation,
not a new approval. Reject conflicting evidence without overwriting it. Specify
intent, file-sync, directory-sync and receipt publication order before adding
writers, including recovery after each uncertain write.

Runtime admission must verify the local pin and final commit before opening a
listener or performing customer mutations. Activation does not reconstruct
customer keys: cold startup remains sealed and requires manual quorum unsealing.
Completed delivery retries must allow legitimate subsequent state changes;
they must not require mutable databases to remain identical to a historical
prepared snapshot. Historical proof remains bound to its original artifacts.

## Acceptance gates

- Cover exact and hostile layouts for all three component kinds, including Raft
  redirection, missing/extra members, aliases and overlapping roots.
- Prove rejection before any unapproved component data or private reference is
  opened. Confirm ordinary startup and inspection still refuse staged outputs.
- Test modified identity bytes/JWKS, altered topology, substituted trust, missing
  private credentials, incomplete approval/readiness sets and conflicting commits.
- Interrupt every durable publication boundary. Check exact retries, evidence
  preservation, expired approvals and delayed delivery against the chosen policy.
- Exercise both storage ciphers, standalone and actual three-voter clusters,
  cold sealed startup, unseal, customer mutations, audit drain, restart and
  historical verification. Qualify both hardened six-SDK matrices separately.

Record structural unit checks separately from integrated configuration,
readiness, activation and hardened deployment evidence. Native checks do not
establish Linux hardening or power-loss behavior. Independent authority is still
required to resist replay of an entire previously valid graph. Repeated rollover
from returned roots and attempt-bound recovery remain separate open work.
