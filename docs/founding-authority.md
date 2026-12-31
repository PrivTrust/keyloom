# Prepare a founding authority document

Status: offline preparation, verification and public-trust export are available.
Optional rooted fixed-roster startup is implemented under focused validation.
Online admission, revision changes and join permits remain unavailable. Current
cluster manifest 16 requires fresh development state; preserve existing valuable
state and use the appropriate older build rather than editing its schema.
This procedure does not change a running roster.

Use the host-side `pqc-control` built with `operator-cli`. It does not need an
operator token, a running service, a machine signing secret or custodian shares.
The standard operator-client memory protections still apply. Keep the output
and its approved digest with the deployment's public configuration records.

## Input

Create a protected JSON preparation file with these fields:

| Field | Required value |
| --- | --- |
| `version` | `1`. |
| `cluster` | The public `cluster` object from `config/raft.example.json`, rather than the whole service configuration. All initial members must agree on the peer descriptors. Local paths, listener and local node ID may differ. No referenced TLS/private-key file is opened by this command. |
| `founding_keys` | The combined public machine trust document for exactly those three or five initial voters, in the existing version-1 trust format. Each node has one active key; historical keys and version bounds are rejected. Never include a secret-key document. |
| `identity_policy_sha384` | The approved identity policy's SHA-384 fingerprint, as 96 lowercase hexadecimal characters. The current identity policy fingerprint covers the policy file's exact bytes; formatting changes affect it. This command binds the supplied value, but does not load or approve that policy. |
| `minimum_distinct_approvers` | An explicit integer from 2 through 32. This is independent of voter count and the Shamir threshold. Review it against the intended human membership-administration policy; preparation does not authenticate approvers. |

Use an absolute input path, a regular file and permissions that prohibit group
or world writes. The input is limited to 256 KiB. Symlinks are rejected. Cluster
and machine scopes must match. Descriptors require unique node IDs, endpoints
and certificate pins, valid endpoint/server-name syntax and lowercase SHA-384
pins. The command validates public machine keys, but does not test TLS key-pair
possession, connectivity or certificate lifecycle.

The document sorts members, keys and equivalent certificate-pin sets. Changing
only the local listener, local paths, node ID or input ordering does not create
a different root. Changing an approved endpoint, server name, pin, machine key,
identity-policy fingerprint or approval requirement changes its digest.

Founding keys get explicit purpose sets in the output. Omitted input restrictions
expand to the currently defined purposes; explicit restrictions are retained and
must include replicated mutation, Raft entry, state manifest, snapshot and trust
transition. This validation is not a complete readiness test for every service
feature. Future admitted keys must receive purpose-restricted permissions through
the committed revision workflow, not this founding-key preparation command.

## Prepare and verify

Prepare a new document using a new output path:

```sh
pqc-control membership-root-prepare /secure/root-input.json /secure/founding-root.json
```

The command creates the output exclusively with mode 0600, synchronizes it and its
parent directory, and prints a summary containing the domain-separated root
digest, cluster ID, voters, policy fingerprint and approval requirement. It does
not print public-key material or any secret. `runtime_installation` is `"not_checked"`: this offline command does not query
a running service.

Review the complete document and provision its approved digest through an
operator-controlled channel. On a receiving machine, verify against that approved
digest:

```sh
pqc-control membership-root-verify /secure/founding-root.json EXPECTED_ROOT_SHA384
```

Replace `EXPECTED_ROOT_SHA384` with the reviewed 96-character value. Obtaining a
document and its alleged digest from the same untrusted response does not pin an
authority. Verification rejects a wrong digest, unsupported format, invalid key,
missing explicit permissions, unknown fields or noncanonical member/key/pin order.
The digest covers a canonical representation with the
`keyloom:membership-root:v1` domain; it is not the raw file's SHA-384 checksum.

Preparation and verification leave the service and existing state directories
unchanged. Use the following startup procedure only for a fresh fixed-roster
cluster. Rooted revisions, membership approvals, transport changes and online
membership remain implementation work.

## Output failure and QA

Existing output paths, including symlinks, are refused. An error after file
creation can leave partial or complete output; preserve it and investigate rather
than overwriting or deleting it to retry. Use the same source/build when comparing
results. The operator client accepts relative document paths by resolving them
against its current directory; deployment records should use absolute paths.

QA should test three/five voters, reordered equivalent input, changed bound
fields, missing/extra/retired keys, wrong scope, invalid endpoints/pins, missing
permissions, approval bounds, wrong expected digest, unknown/duplicate fields,
symlink refusal, exclusive output, mode 0600 and operation without any referenced
private/TLS/state files present. Check that output always describes a prepared
artifact rather than an installed runtime authority.


## Rooted fixed-roster startup

The authority document authenticates public cluster setup. It has a separate role
from the secret wrapping root in the key hierarchy and cannot unseal customer
keys. Rooted mode requires a configured identity policy and exactly three or five
founding voters. All members use the identical approved document and digest.

1. Export the exact explicit public trust after checking the approved digest:

   ```sh
   pqc-control membership-root-export-trust /secure/founding-root.json EXPECTED_ROOT_SHA384 /secure/founding-trust.json
   ```

   The output is a new mode-0600 public file. Configure
   `integrity.trusted_keys_file` to that exported document. Keep each node's own
   matching private signing key and audit recipient configuration. An unrestricted
   fallback trust file is rejected even when its public-key material matches.

2. Add `cluster.authority` with `document_file` set to the absolute approved root
   document path and `root_sha384` set to its approved 96-character digest.
   `config/rooted-raft-authority.example.json` supplies this object shape; replace
   its zeroed placeholder digest before use. Ensure
   the service account can read both public files and that neither is group/world
   writable. Use the existing private-key permissions and protected directories.

3. Configure `identity_file` with the reviewed policy. At fresh bootstrap its exact
   fingerprint must match the root's `identity_policy_sha384`. Keep its bytes
   consistent across initial members, including referenced public-key paths.

4. Use fresh empty development storage and the existing explicit
   `--bootstrap-raft` procedure. Root state is created in the signed application
   transaction. Bootstrap errors preserve evidence; they do not authorize deleting
   an existing directory or reinitializing a lost voter.

5. Perform normal manual unsealing. A restart preserves the root binding and starts
   sealed. It checks the actual loaded identity policy against the current signed
   committed policy, so an authorized policy reload does not require replacing the
   founding document. Out-of-band policy changes that disagree are refused.

The service validates the root/machine binding before opening application state.
Transport uses descriptors from the verified root; editing advisory `peers` cannot
change its approved endpoints, pins or roster. Local listener and TLS file paths
remain local settings. Certificate/key possession still goes through normal TLS
preflight. Different local document paths do not change the protocol digest.

A rooted store cannot be converted by removing its pin or providing another root.
Missing root rows fail even when the rest of the logical head has been newly
signed. Ordinary replicated SQL cannot replace the root. Snapshot installation
and public-only inspection verify the same binding. Inspection uses the stored
canonical body and independent pin and does not need the external root file.

Fixed-roster operation without an authority pin remains a separate mode; online
membership is unavailable there too. Adding a pin to an already initialized
unrooted store is refused. No in-place migration is supplied. Cold machine-signing
authority transformation of rooted state is currently refused until verified
authority revisions are integrated. This limit concerns machine authority; storage
key rotation and share rekey use their existing operator workflows.

Manifest 14 also requires explicit `membership-transition` and
`membership-possession` permissions on founding voter keys. Newly prepared
roots expand unrestricted preparation input into the complete explicit purpose
set. An older root that lacks these purposes is refused; do not widen a pinned
root in place. Offline [successor tools](membership-successors.md) preserve the
approved founding root and do not install live revisions.
