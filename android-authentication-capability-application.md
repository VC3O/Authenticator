# Android Authentication Capability Application — v2 Implementation and Release Baseline

## Purpose and boundary

This application removes routine human handling from authorized automated
authentication tests. It observes configured SMS, email, and numeric push-OTP
notifications, converts a uniquely attributable code into a short-lived
capability, and lets the authorized worker claim it through the gateway.

The VM/test worker remains responsible for the target workflow and for proving
the resulting identity, tenant, privilege, and service. An available OTP is
never evidence that authentication succeeded. Account creation, cloud
resource provisioning, role changes, and security-test verdicts remain outside
this application.

This document is the current implementation and release baseline. It aligns
the binding multi-program plan with the source that exists in this directory;
it is not a claim that real provider delivery or Android lifecycle acceptance
has been completed.

## Current implementation status

The source contains a v2 Android client, FastAPI gateway, deterministic Python
harness, and PostgreSQL adapter. Local automated checks cover the state
machine, isolation, candidate selection, secret redaction, event replay,
certificate paths, and Android OTP parsing/build behavior.

The following remain external acceptance work:

- real SMS delivery and subscription identification;
- real IMAP credentials, mailbox aliases, and IDLE/polling recovery;
- a real allowlisted push-OTP notification source;
- deployed gateway TLS, device certificates, protected keys, and PostgreSQL;
- screen-off, reboot, process-restart, Doze, permission-loss, and network-loss
  behavior on a physical device.

No result for any of those gates may be inferred from a local APK install,
unit test, or deterministic fake source.

## Architecture and authority

```text
SMS / SMS-app notification / IMAP mailbox / push-OTP notification
                              │
                              ▼
              Android Authentication Capability Application
                    │ HTTPS + device mTLS / WSS
                    ▼
                     Capability Gateway
              PostgreSQL state + encrypted secret buffer
                    │ HTTPS + worker-scoped WSS
                    ▼
                 Authorized VM/test worker
```

The gateway is authoritative for authorization, routing, challenge state,
attempt ordering, capability claims, expiry, and finalization. The Android
client may parse source content locally, but it cannot grant itself a profile,
override a workspace, or declare a test successful. The worker receives only
metadata on the event stream and obtains the OTP through an authenticated
claim response.

## Isolation model

The v2 model uses these entities:

- `Workspace`: one authorized program or engagement boundary.
- `Identity`: a test account belonging to one workspace.
- `PhysicalBinding`: one actual SMS subscription, mailbox connection, or
  notification package on one device.
- `SourceProfile`: the gateway-authorized mapping of an identity to a physical
  binding, channel, selectors, parser, timing policy, and collision domain.
- `CollisionDomain`: profiles whose deliveries could be indistinguishable.
- `Challenge`: one logical authentication transaction.
- `DeliveryAttempt`: one initial request or resend inside a challenge.
- `SourceEvent`: one observed and normalized source representation.
- `Capability`: encrypted, short-lived OTP material available to one worker.

One device may hold profiles from multiple workspaces. A challenge request
must name an existing `workspace_id`, `run_id`, and `source_profile_id`; the
gateway derives the assigned device, identity, physical binding, channel, and
collision domain from that profile. The caller cannot replace those derived
facts.

Profiles with indistinguishable selectors share an exclusive slot. Profiles
with one verifiable partition key may run concurrently in separate slots.
Equal, missing, or unverifiable partition values fall back to serialization.
Queued challenges receive FIFO promotion only after the preceding challenge
reaches a terminal state; the worker must not request a provider OTP while its
challenge is queued.

## Android implementation

### Local setup and enrollment

The Compose console provides the local setup flow. A locally authenticated
operator enters:

- an HTTPS gateway URL;
- the gateway CA PEM used for certificate pinning;
- a device identifier; and
- a short-lived, one-use enrollment token.

The app generates a non-exportable EC key in Android Keystore and sends its
public key to `POST /v2/devices/enroll` using the token in the
`X-Enrollment-Token` header. The gateway returns a device token, assignment
signing public key, and a client certificate chain. The token is cleared from
the setup state after the request. Subsequent production requests use the
device token and the gateway-issued certificate; test-mode harness requests
may intentionally omit production mTLS.

Provisioning changes require a secure Android screen lock. Re-enrollment or a
gateway/device identity change clears the device token, certificate, signed
assignments, mailbox secrets, cursors, queued source material, and local event
deduplication state before new authorization is accepted. Certificate rotation
invalidates active work and refreshes assignments.

### Assignment verification and local state

The gateway signs each source-profile assignment with Ed25519. The Android
client checks the signature, device binding, profile shape, revision, issue
time, expiry, parser bounds, timing bounds, and channel selectors both when an
assignment is received and when encrypted configuration is loaded after a
restart. Unverifiable or expired assignments are not used.

Sensitive local values are stored through `SecureStore`, which uses Keystore
AES-GCM encryption and a Keystore HMAC key. The local SQLite database stores
keyed source fingerprints, source metadata, cursors, uncertainty, processed
flags, and durable pending-delivery state. Raw pending source material is
encrypted at rest and is never placed in the metadata-only gateway views. The
queue applies explicit size, age, retry, and overflow policies and reports
overflow rather than silently dropping source events.

The console shows enrollment, connectivity, permissions, per-profile
readiness, assignments, and redacted errors. It never shows an OTP, complete
SMS/email/notification body, mailbox password, client private key, or claim
token.

### SMS and SMS-notification fallback

The direct receiver uses Android’s incoming-SMS broadcast, multipart message
identity, sender, receipt timestamp, and subscription identifier. A profile is
not ready for automatic routing when a multi-SIM subscription cannot be
identified or does not match its physical binding.

The notification listener is a fallback representation for an allowlisted SMS
application and can also observe an allowlisted push-OTP package. It checks
the installed package signing-certificate SHA-256 before creating a source
event. Direct SMS and notification representations are correlated by keyed
normalized content, sender, channel, and a fixed 60-second window. If several
direct messages or an unproven relationship exist, the representations remain
separate and are marked uncertain instead of being silently collapsed.

Only assigned profiles are considered. A notification is not selected for the
first profile in local configuration order; the gateway evaluates every
authorized matching profile.

### IMAP email

Each configured mailbox connection is independent, so multiple profiles and
aliases may share one mailbox when their selectors make the recipient
identity observable. The source connects over TLS with hostname validation,
uses IMAP IDLE when possible, and falls back to polling after an IDLE failure.
It persists `UIDVALIDITY:UID` cursors. A missing cursor or changed
`UIDVALIDITY` establishes a new high-water mark and does not reinterpret
existing mail as a newly delivered OTP.

The bounded MIME decoder accepts `text/plain` and sanitized `text/html`,
handles base64 and quoted-printable transfer encodings, recursively handles
multipart text up to five levels, and ignores attachments and other media
types. The IMAP response, message body, and fetched-message count are bounded
by the implementation. Mailbox arrival time is retained separately from the
message `Date` header. Recipient, delivered-to, original-recipient, sender,
subject, mailbox connection, UID, and body-marker selectors are available for
routing. If forwarding removes the configured recipient evidence, the source
cannot be uniquely routed.

Mailbox passwords remain on the device in Keystore-protected storage and are
never sent to the gateway. Raw mail content is parsed locally and is not sent
in a gateway event or ordinary view.

### Push-OTP notifications

The notification listener observes only an explicitly assigned package whose
installed signing certificate matches the assignment. It extracts numeric
codes from notification title/text fields using the bounded parser and can
use a provider attempt identifier or configured partition marker when the
provider exposes one. A profile without a verifiable partition remains
exclusive when concurrent notifications could be indistinguishable.

The application performs no action on the target notification, does not
intercept provider traffic, and does not use accessibility or generic UI
automation. A notification source can provide an OTP only when its contents
and identity satisfy the assigned profile.

## Challenge and OTP semantics

A `Challenge` has ordered attempts. Every resend is registered with the
gateway before the worker asks the target service to resend. Registration
supersedes the previous attempt and prevents its candidates from winning.
Each attempt records a source high-water baseline, request time, delivery
deadline, and optional superseded attempt.

The default bounds are:

- five-second quiet period after the most recent candidate;
- 120-second delivery window per attempt;
- 300-second queue timeout;
- 900-second logical challenge lifetime; and
- at most three attempts.

The gateway accepts candidates only when they are newer than the attempt
baseline, within the attempt and challenge windows, attributable to the
assigned profile and binding, and backed by valid match facts. It then:

1. correlates direct and notification representations;
2. excludes superseded-attempt candidates;
3. waits for the quiet period;
4. chooses the newest candidate only when its source ordering is reliable; and
5. issues one immutable capability.

Provider attempt IDs are used as identity unless the provider explicitly makes
them ordered. Numeric provider sequences, compatible source cursors, and
trusted observation order can establish ordering. Mixed sources, tied values,
changed IMAP UID namespaces, unreliable ordering, or ambiguous deduplication
fail closed as `ambiguous`. A later source event cannot replace an issued
capability; the worker must create a new attempt.

The public challenge states are:

`requested`, `queued`, `routed`, `waiting`, `candidate`, `available`,
`claimed`, `consumed`, `rejected`, `ambiguous`, `no_delivery`, `expired`,
`device_unavailable`, `delivery_unknown`, `invalidated`, and `cancelled`.

`available` is not a pass result. A claim lease belongs to one authenticated
worker and run. The default lease is 30 seconds, shortened when the source
OTP has less validity remaining. A lost or expired claim is
`delivery_unknown`; it is not silently reassigned.

## v2 gateway and worker contract

The reference endpoints and request fields are documented in
[`docs/API.md`](docs/API.md). The important operations are:

- device enrollment, certificate rotation, revocation, and profile retrieval;
- profile registration by an authorized worker/control plane;
- challenge creation, status, exception lookup, cancellation, and retry;
- device heartbeat, pending-challenge lookup, candidate submission, and
  ambiguity reporting;
- capability claim, consume, and reject; and
- post-authentication verification plus run-scoped WebSocket events.

Worker requests use `X-Worker-Id` and `X-Worker-Token` in production. Device
requests use the enrolled device token and production mTLS. Every mutating
operation whose schema defines an idempotency key rejects reuse with different
data. Error bodies have bounded codes/messages and never echo submitted OTPs,
credentials, source bodies, or unrestricted validation input.

The worker event stream is `WS /v2/events/{run_id}?cursor=...` and becomes
`wss` when the gateway URL is HTTPS. Events contain the run, workspace,
challenge, profile, device, redacted source metadata, capability reference,
expiry, event ID, and monotonic cursor. They do not contain an OTP, body,
credential, or claim token. A stale cursor produces
`events.resync_required`; the worker must query authoritative challenge state.

The device stream is `WS /v2/device/stream?device_id=...`. It requires a
`device.hello` envelope before a heartbeat. It accepts only bounded v2
metadata envelopes, rejects malformed or cross-device data, and never carries
secret source content.

`POST /v2/test/sources` is available only in explicit harness test mode. It is
not a production source path.

## Gateway persistence and PostgreSQL operations

Production selects `PostgresStore`; importing the Python module without a
database does not silently create a production in-memory gateway. The adapter
uses a JSON recovery snapshot plus relational projections for devices,
workspaces, identities, physical bindings, profiles, assignments, challenges,
attempts, source events/routes/cursors, capabilities, claims, active slots,
idempotency, audit records, and the event outbox.

At startup it applies the numbered, checksum-verified SQL migrations in
`harness/app/migrations`, restores the encrypted snapshot, recovers in-flight
claim state as `delivery_unknown`, and rebuilds the relational projection.
Mutating operations reload and update the singleton state row under
PostgreSQL `FOR UPDATE` inside one transaction. Event cursors are serialized
per run, and the outbox gives event delivery durable at-least-once semantics.
Plaintext OTPs are decrypted only for the short claim operation; stored
capability material is encrypted with the gateway buffer key. Applied
migrations are immutable; a backup and reviewed forward migration are required
for schema upgrades.

Required production configuration, protected-key handling, and startup
refusal conditions are in [`docs/DEVELOPMENT.md`](DEVELOPMENT.md).

## Recovery and readiness behavior

The Android foreground service maintains the device stream, sends HTTP and
WebSocket heartbeats, refreshes pending challenges, polls configured mailboxes,
and retries a disconnected session with bounded backoff. A boot/package
replacement receiver starts the relay again. Profile readiness includes the
local binding, permission, package/certificate, subscription, mailbox, and
credential checks relevant to that profile.

Readiness or connectivity loss changes gateway/device state to an explicit
unavailable or invalidated result. It must not be represented as an empty
inbox or successful authentication. The service is designed for screen-off
operation, but force-stop, OEM process removal, Doze, reboot timing, runtime
permission changes, and network behavior require physical acceptance evidence.

## Security and privacy invariants

- Use only test-owned sources and accounts inside the authorized program scope.
- Keep the gateway CA, device identity, client certificate, worker tokens,
  assignment signing key, buffer key, fingerprint key, and mailbox passwords
  outside source control.
- Keep raw source content on the device until the write-only candidate request;
  expose only redacted metadata thereafter.
- Encrypt short-lived capability material at the gateway and clear it on
  consume, reject, expiry, cancellation, invalidation, or delivery uncertainty.
- Treat cross-workspace, cross-run, cross-device, cross-profile, and
  cross-worker operations as authorization failures.
- Quarantine affected work when the physical source binding, assignment,
  certificate, permission, or device readiness changes.
- Do not weaken fail-closed behavior to make a deterministic test pass.

## Verification and acceptance

Run the commands in [`docs/DEVELOPMENT.md`](DEVELOPMENT.md). Record exact
outputs, APK paths and hashes, database configuration, and physical gates in
[`docs/VERIFICATION_REPORT.md`](VERIFICATION_REPORT.md). The physical sequence
is defined in [`docs/DEVICE_VALIDATION.md`](DEVICE_VALIDATION.md).

Local evidence may establish parser, contract, state-machine, redaction,
build, and launch-smoke behavior. It cannot establish that a carrier delivered
an SMS, an external mailbox delivered a message, a provider emitted a usable
notification, or the Android process survived a particular lifecycle event.
