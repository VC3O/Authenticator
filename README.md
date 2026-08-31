# Shared Multi-Program OTP Capability Application

The Shared Multi-Program OTP Capability Application is an authorized-testing
system for observing, routing, and delivering one-time passwords (OTPs) from
SMS, email, and push-OTP notifications to an automated testing pipeline. It is
designed for situations where several test accounts, workspaces, or bug-bounty
programs share one Android device or one physical source, while preserving
identity, scope, ordering, and audit boundaries.

The project contains three cooperating parts:

- A native Android source relay that observes configured sources locally and
  submits only validated candidates to the gateway.
- A v2 capability gateway that authorizes challenges, routes them to source
  profiles, handles collisions and retries, and releases short-lived OTP
  capabilities to an authorized worker.
- A deterministic Python harness that exercises the gateway contract without a
  phone or real provider delivery.

Use this project only with test accounts, devices, mailboxes, SIMs, notification
sources, and target services that are explicitly authorized for the relevant
testing program. It is not a general credential store, account-creation tool,
cookie manager, push-approval agent, or mechanism for bypassing a target's
authentication controls.

## Current status and scope

The repository contains the Android client, gateway contract, in-memory test
harness, PostgreSQL adapter, and operational documentation. The local harness
and Android tests are deterministic checks of the implementation; they do not
prove that a carrier, mailbox provider, push provider, Android permission,
background process, deployed TLS gateway, or PostgreSQL recovery procedure
works in a real environment.

A real release requires the external acceptance gates described in
[`docs/DEVICE_VALIDATION.md`](docs/DEVICE_VALIDATION.md), including a
test-owned Android device, real source channels, production gateway
configuration, and lifecycle testing.

## Capabilities

- Android 12/API 31+ native Kotlin and Jetpack Compose application.
- Non-exportable Android Keystore device identity.
- Device-scoped, short-lived, one-use enrollment with gateway-issued client
  certificates and signed profile assignments.
- Direct SMS observation, allowlisted SMS-notification fallback, TLS IMAP with
  IDLE and polling recovery, and allowlisted numeric push-OTP notification
  capture.
- Source-profile routing for multiple identities, workspaces, programs, and
  physical bindings on one device.
- Partitioned concurrency when account-specific source evidence exists.
- Exclusive FIFO collision handling when two accounts share an
  indistinguishable source.
- Attempt baselines, bounded retries, source deduplication, quiet-period
  stabilization, explicit expiry, and fail-closed ambiguity handling.
- PostgreSQL-backed production state and transactional event outbox.
- Authenticated device and worker WebSocket streams with cursor replay and
  explicit resynchronization.
- Short-lived encrypted OTP material returned only through an authorized worker
  claim.
- Metadata-only ordinary views, events, logs, and Android console; raw OTPs
  and source bodies are not shown there.

## What it does not do

The application does not:

- create or manage target test accounts;
- enter target-service credentials, browser cookies, or API keys for the
  testing pipeline;
- click, approve, dismiss, or otherwise act on push-authentication prompts;
- intercept FCM data, inspect application traffic, or use accessibility as a
  substitute for a supported source;
- treat an unavailable source as proof that an OTP was not sent;
- select an OTP when source ordering or account identity is ambiguous; or
- make an out-of-scope or unauthorized target request safe.

## Architecture at a glance

The intended flow is:

```text
Authorized control plane
        |
        | signed profile assignments / scoped enrollment
        v
Production gateway <---- authenticated WebSocket ---- Android source relay
        ^                                                   |
        |                                                   |
        | worker challenges, claims, and verification       |
        v                                                   v
Authorized testing pipeline                         SMS / IMAP / push source
```

The control plane creates and signs workspaces, identities, physical
bindings, source profiles, collision domains, and device assignments. The
gateway is authoritative for authorization, routing, collision slots, attempt
state, expiry, claims, and redacted events. The Android relay observes and
parses source material locally. The worker creates a challenge, waits for an
available capability event, claims the OTP, enters it into the authorized
target flow, and records independent authentication verification.

There is an API contract for the control-plane operations, but this repository
does not imply the existence of a separate control-plane UI. Use the authorized
control-plane integration documented in [`docs/API.md`](docs/API.md).

## Repository layout

```text
Authenticator/
├── app/                         Android Kotlin/Compose application
├── harness/                     FastAPI gateway and deterministic harness
│   ├── app/                     Gateway, stores, models, and migrations
│   └── tests/                   Python contract and state-machine tests
├── docs/
│   ├── API.md                   v2 gateway and worker/device API contract
│   ├── SECURITY.md              Trust boundaries and secret lifecycle
│   ├── DEVELOPMENT.md           Development, deployment, and migrations
│   ├── DEVICE_VALIDATION.md     Real-device acceptance sequence
│   └── VERIFICATION_REPORT.md   Recorded verification evidence and gates
├── bug-bounty-program-test-account-end-to-end-workflow.md
│                                Operator workflow after accounts exist
├── gradlew.bat                  Gradle wrapper entry point on Windows
└── settings.gradle.kts          Android project settings
```

## Prerequisites

### For local harness work

- Windows PowerShell or an equivalent Python environment.
- Python 3.11 or newer.
- Network access to install the declared Python dependencies, unless they are
  already available locally.

### For Android development or a device smoke check

- JDK 17.
- Android SDK with API 35 available, and `local.properties` pointing to that
  SDK installation.
- An Android 12/API 31 or newer device for physical checks. An emulator or no
  device is sufficient for code-level/unit checks, but cannot prove real
  provider delivery or lifecycle behavior.
- For production distribution, a signed release artifact and a test-owned
  device with a secure screen lock.

### For a real authorized deployment

- A reachable HTTPS/WSS production gateway backed by PostgreSQL.
- A test-owned SIM/subscription, mailbox, and/or allowlisted push-notification
  source, depending on the profiles being used.
- A control-plane integration that can create signed assignments and issue a
  device-scoped, one-use enrollment token.
- An authorized worker integration with a workspace-scoped credential.
- Explicit authorization for every target account, source, workspace, and
  concurrent test run.

## Quick start: deterministic local harness

This is the shortest path for a new developer to verify the gateway contract.
It uses synthetic accounts, source events, and OTPs. It does not require an
Android device and must not be reported as evidence of real SMS, email, push,
or production behavior.

From this directory (`Authenticator`):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e harness
python -m pytest harness\tests -q
python -m compileall -q harness
python harness\demo.py
```

To run the HTTP gateway explicitly in harness mode, open a separate PowerShell
session or keep the process running:

```powershell
$env:AUTHENTICATOR_HARNESS_MODE = "1"
python -m uvicorn app.main:app --app-dir harness --host 127.0.0.1 --port 8000
```

The test-only source-injection route exists only when
`AUTHENTICATOR_HARNESS_MODE=1`. Harness credentials and generated signing or
certificate material are synthetic and must never be copied into a deployed
gateway. See [`harness/README.md`](harness/README.md) for the harness-specific
contract.

## Android build and installation

1. Install JDK 17 and Android SDK API 35.
2. Create or update `local.properties` in this directory so `sdk.dir` points
   to the local Android SDK. The path is machine-specific; do not commit local
   credentials or machine-only paths that the project does not require.
3. From this directory, run the verification/build commands:

   ```powershell
   .\gradlew.bat test lint assembleDebug assembleRelease
   .\gradlew.bat bundleRelease
   ```

4. For a local launch smoke check, install the debug APK on an authorized
   device. Its application ID is `com.riftweld.authenticator.debug`.
5. For private distribution, use the signed release APK or bundle, verify its
   version and SHA-256 against the release record, and install it through the
   authorized distribution path.

The release artifact is unsigned unless all four variables below are supplied
at build time:

```text
RIFTWELD_SIGNING_STORE
RIFTWELD_SIGNING_STORE_PASSWORD
RIFTWELD_SIGNING_KEY_ALIAS
RIFTWELD_SIGNING_KEY_PASSWORD
```

Keep the keystore, passwords, generated certificates, and private keys outside
source control. A successful build or ADB install is only a build/smoke check;
it does not establish that any provider delivered an OTP.

## Production gateway prerequisites

Production must use PostgreSQL-backed state. The in-memory store and harness
source injection are for isolated deterministic tests only. Provide the
following through protected deployment secret storage or protected file mounts
as appropriate; do not put values in this repository, a README, a ticket, or a
log:

```text
AUTHENTICATOR_DATABASE_URL
AUTHENTICATOR_BUFFER_KEY
AUTHENTICATOR_FINGERPRINT_KEY
AUTHENTICATOR_WORKER_TOKENS
AUTHENTICATOR_CONTROL_PLANE_TOKENS
AUTHENTICATOR_CONTROL_PLANE_SIGNING_PUBLIC_KEY
AUTHENTICATOR_ASSIGNMENT_SIGNING_PRIVATE_KEY
AUTHENTICATOR_DEVICE_CA_CERT
AUTHENTICATOR_DEVICE_CA_KEY
AUTHENTICATOR_DEVICE_CA_KEY_PASSWORD       optional
AUTHENTICATOR_BOOTSTRAP_TOKEN
AUTHENTICATOR_TLS_CERTFILE
AUTHENTICATOR_TLS_KEYFILE
AUTHENTICATOR_TLS_CLIENT_CA_FILE
AUTHENTICATOR_TRUSTED_PROXY_CIDR            optional
```

The gateway also needs a network-reachable PostgreSQL instance, permission to
initialize and migrate its schema, and a verified backup/restore procedure.
When a reverse proxy terminates TLS, it must be explicitly trusted and must
validate the device certificate before forwarding the configured certificate
fingerprint. See [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) for the exact
deployment and migration boundary.

## Configuration model: server-side authorization and local materialization

The three setup sections in the Android console are the device-side part of a
larger configuration. Before entering them, the authorized control plane must
create the workspace, identities, physical bindings, source profiles,
collision domains, device assignment, and signed assignment data. The app does
not create those records or decide which account owns an ambiguous message.

The gateway-side records authorize what the device may observe and where a
candidate may be routed. The Android-side settings tell the device how to
reach that gateway and how to connect an authorized physical source. The
testing worker then selects an existing profile when creating a challenge.

This separation is important for shared bug-bounty mailboxes, SIMs, and
notification sources: a local binding identifies a physical input, while the
signed source profile supplies the workspace, account identity, selectors,
collision policy, parser limits, and timing policy.

## Configuration reference

### Local Gateway enrollment

| Field | What it represents | How it is obtained and used |
|---|---|---|
| **HTTPS gateway URL** | The production gateway's HTTPS endpoint | The gateway operator supplies it. The app uses it for enrollment, assignment retrieval, readiness heartbeats, candidate submission, and relay communication. Use the deployed HTTPS/WSS gateway, not an arbitrary local URL. |
| **Device ID** | The logical identity of this Android device | The authorized control plane registers or assigns it. It binds enrollment, certificates, assignments, challenges, and source activity to the intended device. It is not automatically interchangeable with the Android serial number. |
| **Pinned gateway CA PEM** | The PEM-encoded certificate authority trusted to sign the gateway certificate | Obtain it from the gateway deployment owner and paste the complete PEM value. It establishes the app's gateway trust boundary; it is not an OTP, worker token, or mailbox credential. |
| **Pinned gateway CA SHA-256** | The SHA-256 fingerprint of the pinned CA certificate | Obtain the canonical fingerprint from the gateway deployment owner. It is optional, but when supplied it provides an additional exact-CA check. It must refer to the pinned CA, not an unrelated target-app or device certificate. |
| **One-use enrollment token** | A short-lived bootstrap credential scoped to this device | The authorized control plane issues it for the exact device ID. It authorizes initial enrollment, is consumed on use, and must not be treated as a reusable worker or device credential. |

To configure this section, open **Local gateway enrollment**, enter the values
provided for the intended production deployment, tap **Save settings**, and
then tap **Enroll device**. Complete the Android PIN or biometric confirmation
when requested. Successful enrollment creates the non-exportable Android
Keystore key and obtains the device certificate, device token, and
assignment-signing verification material.

If enrollment fails because the token is expired, consumed, scoped to another
device, or rejected, obtain a fresh device-scoped token. Do not repeatedly
reuse a one-use token. The CA PEM and fingerprint must come from the same
gateway deployment; they cannot be inferred from a test account or SIM.

### Local IMAP connections

| Field | What it represents | How it is obtained and used |
|---|---|---|
| **Connection ID** | A unique, stable local name for one mailbox connection | Choose a stable identifier and use the same value as the email source binding's local identifier. It is a mailbox connection reference, not the target test-account identity. |
| **IMAP TLS host** | The mailbox provider's IMAP server hostname | Obtain it from the mailbox provider's IMAP documentation or administrator. It must be the IMAP TLS host, not an SMTP host or webmail URL. |
| **Mailbox username** | The account used to authenticate to IMAP | Obtain it from the mailbox provider; it is often the full mailbox address. It identifies the mailbox connection, not necessarily one target account alias. |
| **Mailbox** | The folder that the app monitors | Use `INBOX` for the normal incoming-mail folder unless the authorized mailbox uses another supported folder. This is a folder name, not an email address. |
| **App password** | A provider-issued application-specific IMAP credential | Generate it through the mailbox provider's approved security settings, preferably with only the access required for this test mailbox. It is not automatically the target account password. |

To configure a mailbox, open **Local IMAP connections**, enter all five values,
and tap **Save mailbox locally**. The app keeps the app password in
Keystore-protected encrypted storage; it is not sent to the gateway or worker.
The app uses IMAP TLS, IDLE when available, and polling recovery after an
IDLE disconnect. It persists IMAP `UIDVALIDITY` and UID cursors so an already
observed message cannot be reused as a new OTP.

Configure one connection per independent mailbox. For several target accounts
that forward to one shared mailbox, configure that mailbox once and use
account-specific aliases, recipient headers, subjects, or body markers in the
gateway source profiles. If forwarding removes the only distinguishing
evidence, the accounts cannot safely be partitioned and must use an exclusive
collision domain.

### Local Source bindings

| Field | What it represents | How it is obtained and used |
|---|---|---|
| **Physical binding ID** | The gateway identifier for an actual SIM/subscription, mailbox connection, or notification package | The authorized control plane creates and supplies it. Enter it exactly; do not invent a convenient replacement. Multiple profiles may reference one physical binding when their observable selectors are safe. |
| **Channel** | The source adapter and parser to use | Select `sms`, `email`, or `push_otp` according to the source profile. The channel must agree with the gateway assignment. |
| **Local identifier** | The Android-side handle for the configured physical input | For `email`, use the matching IMAP connection ID. For `sms`, use the receiving subscription/SIM identity expected by the profile. For `push_otp`, use the notification package name. |
| **Package certificate SHA-256** | The signing-certificate fingerprint of an approved push-notification package | Use it for `push_otp` and obtain it from the package owner or authorized deployment record. It prevents a notification from an impersonating package from being accepted. |
| **SMS fallback package** | The package name of the approved SMS app whose notification may represent an SMS | Enter it only when the authorized configuration uses SMS-notification fallback. It is not the target application package. |
| **SMS fallback certificate SHA-256** | The signing certificate fingerprint of that approved SMS app | Enter the fingerprint paired with the fallback package. The package and certificate are checked together before a notification fallback is accepted. |

To configure a source, open **Local source bindings**, enter the gateway-issued
physical binding ID, select the correct channel, enter the channel-specific
local identifier, add the required certificate/package values, and tap
**Save source binding**.

For direct SMS, the local identifier must identify the receiving Android
subscription/SIM, not merely an assumed phone number. A phone number (MSISDN),
SIM serial/ICCID, and Android subscription ID are different values; confirm
which identity the gateway profile expects and which one Android exposes after
the required phone-state permission is granted. On a multi-SIM device, select
the intended subscription explicitly.

For email, leave package and SMS-fallback fields unused and point the local
identifier to the saved IMAP connection. For push OTP, use the exact installed
notification package and its signing-certificate fingerprint, then enable
notification access. For SMS fallback, use the exact installed SMS package and
its certificate, and still validate the direct-SMS relationship before treating
the two representations as one event.

## Complete new-user setup and operating path

This is the end-to-end path for an authorized operator. It begins after the
test accounts for Bug Bounty Program A, or another explicitly authorized
program, have been created. Perform the provisioning steps once; subsequent
runs reuse the validated profiles and source bindings.

### 1. Build the account and source inventory

Before opening the Android app, create an internal mapping for every test
account:

| Test account | Workspace | Identity | Channel | Physical binding | Source profile | Collision domain |
|---|---|---|---|---|---|---|
| Program A account 1 | `program-A` | one account identity | email/SMS/push | actual mailbox, SIM, or package | account-specific profile | exclusive or partitioned |
| Program A account 2 | `program-A` | one account identity | email/SMS/push | actual mailbox, SIM, or package | account-specific profile | exclusive or partitioned |

Replace the example rows with the complete inventory. Do not assume that two
accounts are distinguishable merely because they were registered separately.
The received source must contain reliable account evidence, such as a
preserved email alias or recipient header, a subscription identity, a sender or
account marker, or a provider attempt identifier.

For every account, record:

- the authorized workspace and identity;
- the channel and physical source;
- the source profile ID and physical binding ID;
- the collision-domain ID and whether it is `exclusive` or `partitioned`;
- selectors and markers that prove account identity;
- the target service, tenant, and privilege that the worker must verify; and
- the worker that is allowed to use the profile.

If forwarding removes the only account-specific email evidence, if a shared
SMS source has no reliable subscription identity, or if push notifications
have no package/certificate plus account or attempt marker, configure the
profiles as exclusive or leave them unavailable. Never guess an identity from
arrival order alone.

### 2. Create authorized gateway records and assignments

Using the authorized control-plane integration:

1. Create or confirm the workspace for Program A.
2. Create one identity for each test account.
3. Create one physical binding for each actual source: SIM/subscription,
   mailbox connection, or notification package.
4. Create one source profile for each account-to-source mapping.
5. Set the channel, selectors, parser bounds, attempt timing, retry limits,
   source lifetime, and retention limits.
6. Put indistinguishable profiles in the same exclusive collision domain; use a
   partitioned domain only when observable source evidence can distinguish the
   profiles.
7. Assign the profiles to the intended Android device.
8. Sign each assignment with the configured assignment signer.
9. Issue a short-lived, device-scoped, one-use enrollment token for the exact
   device ID.

A source profile is authorization data, not a secret store. Do not put target
   passwords, mailbox passwords, OTPs, private keys, or claim tokens in it. The
   worker selects a profile ID; it cannot override that profile's identity,
   workspace, device, binding, selectors, or collision domain.

For shared email, configure the strongest available combination of mailbox
connection, recipient or alias, `Delivered-To`/`X-Original-To`, sender, subject,
and account marker. For SMS, use the receiving subscription or SIM identity,
sender, and account marker where available. For push OTP, use the exact package
name, package signing-certificate SHA-256, approved notification fields, and
provider attempt marker where available.

### 3. Install and enroll the Android device

On the test-owned Android 12/API 31+ device:

1. Confirm that the secure screen lock is enabled.
2. Install the signed release APK through the authorized private-distribution
   path. Use the debug APK only for local smoke checks.
3. Open **Riftweld Authenticator**.
4. In **Local gateway enrollment**, enter the production HTTPS gateway URL,
   device ID, pinned gateway CA PEM, and optional CA SHA-256 fingerprint.
5. Enter the one-use enrollment token.
6. Tap **Save settings**, then **Enroll device**.
7. Complete the Android PIN or biometric confirmation.

Successful enrollment creates a non-exportable Android Keystore device key,
submits a device-scoped CSR, and receives the device token, client certificate
chain, certificate metadata, and assignment-signing public key. The app stores
the credential set in encrypted local storage. The private key does not leave
Android Keystore, and the enrollment token is not a reusable device
credential.

If enrollment fails because the token is expired, consumed, scoped to another
device, or rejected, obtain a fresh token. Do not repeatedly reuse a one-use
token. Do not enter production secrets into screenshots, support tickets, or
chat transcripts.

### 4. Retrieve and verify assignments

After enrollment, tap **Refresh** or allow the authenticated relay to retrieve
assignments. Confirm that the app shows every expected Program A profile and
no unexpected profile. Check each entry for the expected workspace, identity,
channel, and profile label.

The Android client verifies the assignment signature, device ID, revision,
expiry, parser and timing bounds, selectors, enabled state, and profile shape
before using it. An assignment that is malformed, expired, assigned to another
device, unverifiable, or inconsistent with local configuration remains
unavailable until the control plane issues a valid replacement.

### 5. Configure local mailbox connections

For each mailbox used by an assigned email profile, open **Local IMAP
connections** and enter:

- connection ID;
- IMAP TLS host;
- mailbox username;
- mailbox name, normally `INBOX`; and
- the mailbox app password.

Tap **Save mailbox locally**. Configure a shared mailbox once; aliases and
recipient selectors belong to the source profiles. Do not copy the mailbox
password into the gateway profile or testing worker configuration.

The app stores the mailbox password in Keystore-protected encrypted storage.
Mailbox operation uses TLS, IMAP IDLE when available, and polling recovery
after an IDLE disconnect. IMAP `UIDVALIDITY` and UID cursors are persisted so a
previously observed message cannot be treated as a new OTP.

### 6. Bind each physical source locally

Open **Local source bindings** and use the exact physical binding IDs issued by
the gateway. Save one binding for each configured source.

For an SMS source, enter:

- the physical binding ID;
- channel `sms`;
- the receiving subscription or SIM identifier; and
- optional allowlisted SMS fallback package name and signing-certificate
  SHA-256.

For an email source, enter:

- the physical binding ID;
- channel `email`; and
- the local mailbox connection ID.

For a push-OTP source, enter:

- the physical binding ID;
- channel `push_otp`;
- the notification package name; and
- the package signing-certificate SHA-256.

Tap **Save source binding** after each source. A physical binding may be
referenced by multiple authorized profiles. The binding alone does not decide
which identity owns a message; signed profile selectors and gateway routing do
that.

### 7. Grant only the required Android permissions

Tap **Request source permissions** and grant only what the configured profiles
need:

- SMS receive and SMS read access for direct SMS;
- the phone-state/subscription access required to identify the receiving SIM;
- the foreground notification permission where required by the Android
  version; and
- notification-listener access for push OTP or SMS-notification fallback.

For notification access, tap **Notification access**, open Android's
notification-listener settings, and enable access for the application. Do not
grant accessibility as a substitute for a supported source. Notification
access is observation-only; it does not authorize the app to control the target
service.

### 8. Start the relay and verify readiness

Tap **Refresh**, then **Start relay**. Confirm readiness separately for every
profile that the worker may use:

- enrollment and gateway connection;
- relay process;
- SMS, IMAP, and/or Push OTP source;
- assignment count;
- mailbox count; and
- profile assignment and binding status.

The foreground relay maintains the authenticated device stream, monitors the
configured sources, records cursors and high-water marks, keeps any necessary
pending material in an encrypted bounded queue, submits only matching
candidates, and sends per-profile readiness heartbeats.

A missing permission, invalid binding, expired assignment, unavailable
mailbox, unknown subscription, or unverified notification package makes the
affected profile unavailable. It is not evidence that the provider did not
send an OTP. Resolve readiness before starting a production run.

### 9. Configure the testing worker

Give the authorized worker only what it needs:

- gateway URL;
- worker ID and worker token;
- Program A workspace allowlist;
- account-to-source-profile mapping;
- target service identifiers; and
- expected tenant and privilege values.

The worker must persist its run event cursor and must not receive or store
mailbox passwords, Android private keys, enrollment tokens, device CA private
material, raw source bodies, or claim tokens beyond the short claim operation.

The worker subscribes to `WS /v2/events/{run_id}`. It deduplicates events by
event ID and cursor. On reconnect it requests events after its last cursor; if
the gateway returns `events.resync_required`, it queries authoritative
challenge state before attempting a claim.

### 10. Run the first automated OTP challenge

For a target login or workflow that legitimately requires an OTP:

1. Select the account's existing `source_profile_id`.
2. Create a new run ID and challenge idempotency key.
3. Create a challenge containing the Program A workspace, run ID, profile ID,
   target service, expected tenant, expected privilege, and idempotency key.
4. Wait for the gateway to route the challenge or explicitly queue it in its
   collision domain.
5. Ask the target service to send the OTP only after the challenge is routed.
6. Let the Android relay observe and locally parse the SMS, email, or push
   notification.
7. Let the relay validate source identity, profile assignment, binding,
   parser result, source cursor, attempt baseline, expiry, and deduplication.
8. Let the relay submit the candidate through the authenticated device route.
9. Let the gateway recheck workspace, run, profile, identity, device, binding,
   selectors, attempt, ordering, expiry, and idempotency.
10. Wait through stabilization if more than one candidate may be present.
11. Wait for the metadata-only `capability.available` event.
12. Claim the capability as the authorized worker.
13. Enter the claimed OTP into the target service.
14. Consume the capability when the target accepts the OTP, or reject it when
    the target refuses it.
15. Submit independent verification of the authenticated identity, target
    service, tenant, and privilege.

The Android console, ordinary status endpoints, WebSocket events, logs, and
audit records do not display the OTP or complete source body. The raw OTP is
returned only in the authorized worker's claim response and is cleared on
consume, reject, expiry, cancellation, invalidation, or delivery uncertainty.

## Multi-program and multi-account operation

### Partitioned, distinguishable sources

Accounts may run concurrently when their source evidence is reliable. For
example, two accounts using one mailbox can be partitioned when each delivered
message preserves a different alias, recipient header, or account marker:

1. Create separate identities and source profiles.
2. Use the same physical mailbox binding.
3. Configure distinct selectors and partition values.
4. Confirm the received message contains the selector for exactly one account.
5. Mark the profiles partitioned only after that evidence is verified.
6. Start the challenges concurrently.

The same principle applies to SMS subscription identity or push package plus
account/attempt markers. A shared source is not automatically safe for
parallel use.

### Indistinguishable sources

When two accounts share a source that cannot distinguish their messages:

1. Put both profiles in one exclusive collision domain.
2. Permit only one active delivery attempt in that slot.
3. Keep the other challenge queued.
4. Do not ask the queued account's target service to send its OTP yet.
5. Wait for the active challenge to reach a terminal state.
6. Let the gateway promote the next challenge.
7. Request the next OTP only after promotion.

The queue is FIFO by gateway acceptance order. A queued challenge that reaches
its queue deadline becomes `no_delivery`. This behavior prevents a code from
one account or program from being assigned to another merely because it
arrived on the same device.

### Multiple authorized workspaces

A device may hold profiles for Program A and other authorized programs. Every
challenge remains bound to its workspace, run, identity, source profile,
physical binding, device, and worker authorization. A Program A worker cannot
claim another workspace's capability even when the programs share a mailbox,
SIM, or notification source.

## Delays, missing delivery, duplicates, and resends

The normal production defaults are a five-second quiet period after the most
recent candidate, a 120-second delivery window per attempt, a 300-second
maximum queue wait, a 900-second maximum logical challenge lifetime, and a
maximum of three attempts. A profile may narrow these bounds.

- **Delayed OTP:** an OTP within the current attempt window may be accepted;
  one arriving after the deadline is stale or expired.
- **Missing OTP:** the attempt becomes `no_delivery` when no usable candidate
  arrives before its deadline. A bounded retry may be created while the logical
  challenge remains valid.
- **Duplicate source event:** repeated submissions of the same provider event
  are idempotent. Direct SMS and its notification representation are merged
  only when provider identity or bounded sender/content/time evidence proves
  they are the same event.
- **Multiple OTPs:** the gateway may select the newest candidate only when a
  strict ordering signal exists, such as a provider sequence, trusted provider
  timestamp, source cursor, or reliable monotonic observation. Tied or
  uncertain ordering becomes `ambiguous`; the system never guesses.
- **Resend:** the worker registers a new attempt before asking the target to
  resend. The new attempt gets a new source high-water baseline, the prior
  attempt is superseded, and an old late code cannot satisfy the new attempt.
- **Late capability:** an already-issued capability is not silently replaced
  by a later OTP. The worker must create a fresh attempt when needed.
- **Notification fallback:** package and signing-certificate checks are
  mandatory. A notification is not accepted as a duplicate of direct SMS
  when several direct messages could match it; the relationship is marked
  uncertain instead.
- **Email mailbox reset:** an IMAP `UIDVALIDITY` change establishes a new
  baseline. Existing messages do not become new OTPs because the mailbox UID
  namespace changed.

Relevant public states include `requested`, `queued`, `routed`, `waiting`,
`candidate`, `available`, `claimed`, `consumed`, `rejected`, `ambiguous`,
`no_delivery`, `expired`, `device_unavailable`, `delivery_unknown`,
`invalidated`, and `cancelled`. `available` means a capability can be claimed;
it does not mean that the target authenticated successfully.

## Security and secret handling

The security boundary is deliberately narrow:

1. Source content is observed and parsed locally.
2. The OTP crosses to the gateway only in the authenticated candidate
   operation.
3. The gateway encrypts short-lived capability material and uses keyed
   fingerprints for source and idempotency checks.
4. Ordinary status, events, logs, crash data, and audit records contain
   redacted metadata only.
5. The authorized worker receives the OTP only in its worker-bound claim
   response.
6. Finalization, expiration, cancellation, invalidation, claim loss, or
   delivery uncertainty clears the secret material.

Never place OTPs, complete source bodies, mailbox passwords, enrollment tokens,
claim tokens, private keys, or device credentials in source control, logs,
screenshots, prompts, tickets, or model context. Keep deployment secrets in
protected storage. Treat all test accounts and their source channels as
sensitive even when the target program authorizes their use.

The Android app uses Keystore-protected encrypted storage for configuration,
credentials, cursors, certificates, and its bounded pending queue. Re-enrollment
or a device/gateway identity change clears the old device
credentials, assignments, mailbox secrets, cursors, queued source material,
and local deduplication state before new authorization is accepted.

See [`docs/SECURITY.md`](docs/SECURITY.md) for the complete trust model,
certificate rotation, proxy handling, persistence, and fail-closed rules.

## Verification and testing

### Local gateway and Python checks

Run from the project directory:

```powershell
.\.venv\Scripts\python.exe -m pytest harness\tests -q
.\.venv\Scripts\python.exe -m compileall -q harness
.\.venv\Scripts\python.exe harness\demo.py
```

### Android checks

```powershell
.\gradlew.bat test lint assembleDebug assembleRelease
.\gradlew.bat bundleRelease
```

### Real-device acceptance

Use [`docs/DEVICE_VALIDATION.md`](docs/DEVICE_VALIDATION.md) for the physical
sequence. It covers real SMS, email, push-notification, permissions,
backgrounding, Doze, reboot, network loss, gateway restart, certificate
rotation, collision behavior, stale and ambiguous OTPs, and claim recovery.
Record only redacted evidence such as APK hash, Android/API level, profile and
binding IDs, gateway environment, timestamps, state transitions, and recovery
observations.

Do not convert a skipped, failed, synthetic, or unavailable physical check into
a pass. The verification report is the authoritative record of what has
actually been tested:
[`docs/VERIFICATION_REPORT.md`](docs/VERIFICATION_REPORT.md).

## Troubleshooting and safe recovery

- **No assignments:** verify the device ID, enrollment state, assignment
  signature, assignment expiry, and control-plane device assignment. Refresh
  only after correcting the authorized configuration.
- **Profile unavailable:** inspect the specific readiness reason: permission,
  source binding, mailbox, subscription identity, notification package,
  assignment, or gateway connection. Do not interpret it as no provider
  delivery.
- **Enrollment rejected:** obtain a new device-scoped one-use token and verify
  the pinned gateway CA and device ID. Do not reuse a consumed token.
- **No email candidate:** verify TLS IMAP credentials, mailbox name, IDLE or
  polling connectivity, UID cursor state, recipient/alias evidence, and the
  attempt baseline.
- **No SMS candidate:** verify the required SMS and phone-state permissions,
  subscription identity, sender/marker selectors, and whether the device image
  supports the expected source path.
- **No push candidate:** verify notification access, exact package name,
  signing-certificate fingerprint, approved fields, and the configured account
  or attempt marker.
- **Ambiguous result:** do not choose a code manually. Correct the source
  partition/order configuration or serialize the profiles in an exclusive
  collision domain, then start a fresh attempt.
- **Lost or expired claim:** treat it as `delivery_unknown`; query authoritative
  challenge state and create a fresh challenge rather than assuming the OTP can
  be reclaimed.
- **Production startup failure:** verify PostgreSQL connectivity, protected
  keys, TLS/device-CA material, worker/control-plane credentials, migration
  checksums, and the deployment's backup/restore readiness.

## Detailed documentation

- [`bug-bounty-program-test-account-end-to-end-workflow.md`](bug-bounty-program-test-account-end-to-end-workflow.md) - the expanded operator
  workflow from created test accounts through repeated automated runs.
- [`docs/API.md`](docs/API.md) - gateway, control-plane, device, worker,
  challenge, candidate, capability, event, and harness contracts.
- [`docs/SECURITY.md`](docs/SECURITY.md) - trust boundaries, secret lifecycle,
  isolation, fail-closed behavior, and recovery.
- [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) - local development,
  production configuration, PostgreSQL migrations, and invariants.
- [`docs/DEVICE_VALIDATION.md`](docs/DEVICE_VALIDATION.md) - real-device
  acceptance and evidence requirements.
- [`docs/VERIFICATION_REPORT.md`](docs/VERIFICATION_REPORT.md) - current
  verification evidence and remaining release gates.

## License and contribution policy

No license or contribution policy is declared in the current project
documentation. Confirm the applicable repository ownership and reuse terms
before distributing, modifying, or contributing to the project. Do not submit
secrets or live OTP/source data with any change.
