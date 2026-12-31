# Effective authority for attached application planning

Status: attached database and ordinary proposal paths use the committed storage
owner's verified authority. Fixed runtime/transport admission remains enforced;
this does not enable online membership or fresh learner startup.

## Read and planning snapshots

The application obtains an immutable verification view through the owner's weak
handle. Acquisition is bounded and refuses stopped, faulted, closed or poisoned
owners. The returned public verification context cannot retain voting ownership.
It is not a lease to mutate or a promise that membership will remain unchanged.

The public verification pointer is published separately from the application
mutex, under the same owned commit/install boundary. A standby observation that
already holds the application fence can therefore verify its database read
without trying to reacquire that mutex. Publication does not expose voting or
transport authorization, and the weak owner check still refuses closed owners.

The local database read retains one pinned SQLite snapshot while checking its
signed logical inventory and exact authority binding against that context. A
newer authority view cannot silently validate an older membership snapshot, and
an old view cannot validate changed authority rows. Failed acquisition or
verification releases the read snapshot rather than retaining a lock while the
owner needs to install or apply state.

A speculative replicated transaction carries the same view through model capture,
encrypted audit construction and signed state-transition creation. It does not
switch verification keys halfway through planning. The existing configured trust
remains the fallback for standalone storage; an attached database obtains its
view from the owner, including during attachment verification.

Replacing a stopped worker validates against the replacement owner directly,
without requiring the former worker to remain available. Configured scope,
machine identity, recipient and cipher must agree before attachment is accepted.

## Fresh signing and committed history

Replicated audit envelopes and state transitions check current signing permissions
under the captured view. Proposal signing obtains current owner authority again,
and the worker rechecks it before appending. An out-of-range, retired or disallowed
local signer is refused. Invalid local proposal authorization returns a refusal to the
caller without terminating consensus or skipping ready processing.

Fresh forwarded proposals use current permission checks. Committed ordinary
entries use the owner's historical verifier at their application boundary. A
membership change between planning and application can therefore cause a normal
state-version conflict or authorization refusal; a captured view is never a
permit to overwrite a later committed configuration.

Retirement does not invalidate legitimately retained historical audit evidence
within its purpose-specific frontier. Fresh signing still refuses an inactive
key, even when the requested sequence falls inside a historical interval.

## Scope and remaining integration

The focused model case uses real rooted learner admission/removal records to
exercise a new member's allowed state-manifest signature, rejection by founding
trust alone, stale-view refusal, ordinary voter proposal signing, learner write
denial, historical audit verification after retirement and fresh audit-signing
refusal. It stages owned commitment synthetically; it is not live configuration
consensus. Separate real-voter tests cover the attached ordinary paths.

Initial service opening, membership ceremony/status admission, transport and its
audit/key-preparation control channels still require coherent effective live
views. Fresh learner ownership and rooted state-transfer bootstrap, role
enforcement, stale connection closure, removed-member draining/key clearing and
operator outcome reconciliation remain required. No operator commit endpoint or
runtime override is introduced. This increment changes no schema or wire format.
See [the complete roadmap](capability-roadmap.md) and [storage authority](rooted-storage-replay.md).
