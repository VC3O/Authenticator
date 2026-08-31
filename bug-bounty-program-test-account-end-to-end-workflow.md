# Bug Bounty Program Test Account: End-to-End Workflow

## Purpose

This document describes how an operator sets up and uses the Shared Multi-Program OTP Capability Application after the test accounts for Bug Bounty Program A have been created.

The workflow assumes that all accounts, mailboxes, SIMs, notification sources, and target testing are authorized under the relevant bug bounty program. The application automates OTP observation, safe routing, and delivery to the authorized testing pipeline. It does not create target accounts, manage browser cookies, approve push prompts, or act as a general credential store.

The normal result is that the operator performs the initial provisioning once. Subsequent test runs use the existing profiles and source bindings without manually reading or copying OTPs.

## Roles

- The operator performs one-time Android setup, local mailbox configuration, source binding, and permission approval.
- The authorized control plane creates workspaces, identities, source profiles, collision domains, and signed assignments.
- The testing pipeline acts as the worker. It creates challenges, requests OTPs from the target application, claims returned capabilities, enters OTPs into the target flow, and records verification results.
- The gateway is authoritative for authorization, routing, collision handling, ordering, expiry, claims, and redacted event delivery.

## Example account inventory

Before configuring the application, create an internal mapping for every Program A test account.

| Account | Workspace | OTP channel | Required distinguishing evidence |
|---|---|---|---|
| Program A account 1 | `program-A` | Shared IMAP mailbox | Account-specific alias or recipient header |
| Program A account 2 | `program-A` | Shared IMAP mailbox | Different alias or recipient header |
| Program A account 3 | `program-A` | SMS | Subscription/SIM identity, sender, or account marker |
| Program A account 4 | `program-A` | Push OTP | Package certificate plus account marker or provider attempt ID |

Do not assume that two accounts are distinguishable merely because they were registered separately. The received message must contain reliable identity evidence.

For shared email, confirm that `Delivered-To`, `X-Original-To`, recipient headers, aliases, or an account marker survive forwarding. If forwarding removes all account-specific evidence, the profiles cannot safely run concurrently.

For shared SMS, confirm that the receiving subscription can be identified. If multiple accounts share one indistinguishable SMS source, they must use an exclusive collision domain.

For shared push notifications, confirm that the package, signing certificate, and account or attempt marker are available. Without an account-specific marker, use exclusive serialization.

## 1. Prepare the authorized gateway

Before installing the application, the production gateway must be available with:

- HTTPS and WSS endpoints with the gateway CA available for pinning
- PostgreSQL configured as the production source of truth
- protected gateway buffer and fingerprint keys
- the device certificate authority
- the profile-assignment signing key
- scoped worker credentials
- a control-plane credential for profile creation
- a device-scoped, short-lived, one-use enrollment token
- a verified backup and restore procedure for PostgreSQL

The local in-memory harness is suitable for deterministic development tests only. It must not be used as the production gateway for Bug Bounty Program A.

Choose a unique device ID for the Android phone. The enrollment token must be scoped to that device ID and must be valid for only the short enrollment window.

## 2. Create Program A identities and source profiles

Using the authorized control plane, create or confirm the following records:

1. Create the workspace representing Bug Bounty Program A.
2. Create one identity for each test account.
3. Create a physical binding for each actual source: SIM/subscription, mailbox connection, or notification package.
4. Create one source profile per account-to-source mapping.
5. Define the collision domain for every profile.
6. Assign the profiles to the chosen Android device once the device is enrolled.
7. Ensure every assignment is signed by the gateway.

Each source profile should specify:

- workspace and identity
- channel: `sms`, `email`, or `push_otp`
- physical binding ID
- collision-domain ID
- `exclusive` or `partitioned` routing mode
- source selectors
- bounded OTP parser rules
- delivery, quiet-period, queue, retry, lifetime, and retention limits
- revision, enabled state, and assigned device

Do not put account passwords, mailbox passwords, OTPs, or private keys into a profile. The pipeline references the resulting profile ID; it does not override the profile's identity, device, binding, or collision domain.

### Configure email selectors

For each account using email, configure the strongest available selectors, such as:

- mailbox connection ID
- recipient or alias
- `Delivered-To` or `X-Original-To` value
- exact sender
- subject marker
- body/account marker

Two aliases on one mailbox can be partitioned only when the received message preserves enough evidence to distinguish them.

### Configure SMS selectors

For each SMS profile, configure the available combination of:

- subscription or SIM identifier
- stable line or SIM fingerprint
- sender
- required account marker

If subscription identity cannot be read reliably on a multi-SIM device, mark the profile unavailable for autonomous routing rather than treating the source as a generic inbox.

### Configure push-OTP selectors

For each push profile, configure:

- exact notification package name
- package signing-certificate SHA-256
- required title, body, account, or partition marker
- provider attempt ID if the provider supplies one

The application observes notification content only. It does not click, approve, dismiss, or otherwise operate the target notification.

## 3. Install the Android application

1. Use the authorized private-distribution path to install the signed release APK on an Android 12/API 31 or newer device.
2. Verify the APK version and SHA-256 against the release record.
3. Confirm the device has a secure screen lock.
4. Do not factory-reset the device or change its ownership state. MDM and Android Enterprise ownership are not required.
5. Open **Riftweld Authenticator**.

An unsigned debug APK can be used for local launch smoke checks, but it is not production distribution evidence.

## 4. Enroll the Android device

In the app's **Local gateway enrollment** section:

1. Enter the gateway's HTTPS URL.
2. Enter the pinned gateway CA PEM.
3. Enter the optional pinned CA SHA-256 fingerprint if used by the deployment.
4. Enter the selected device ID.
5. Enter the one-use enrollment token.
6. Tap **Save settings**.
7. Tap **Enroll device**.
8. Complete the Android PIN or biometric confirmation.

The app then:

- creates a non-exportable device key in Android Keystore
- creates a CSR whose subject is the device ID
- sends the CSR over the enrollment connection
- receives the device token, client certificate chain, certificate metadata, and assignment-signing public key
- commits the credential set to encrypted local storage
- removes the enrollment token from the active setup flow
- starts the relay
- prepares to receive signed profile assignments

The private key never leaves Android Keystore. The enrollment token is not a reusable device credential.

If enrollment fails, do not repeatedly reuse the same token. Obtain a fresh token when it is expired, consumed, or rejected.

## 5. Retrieve and verify Program A assignments

After enrollment, tap **Refresh** or allow the relay to retrieve assignments from the gateway.

Confirm that the app shows every expected Program A assignment and no unexpected assignment. Each entry should show the expected:

- workspace
- channel
- identity
- profile label

The application verifies the assignment signature, device ID, revision, expiry, parser bounds, timing bounds, selectors, and enabled state before using it.

If an assignment is malformed, expired, assigned to another device, unverifiable, or inconsistent with local configuration, the app must not use it. The corresponding profile remains unavailable until the control plane issues a valid replacement.

## 6. Configure mailbox connections locally

For every mailbox used by Program A, open **Local IMAP connections**.

Enter:

- connection ID
- IMAP TLS host
- mailbox username
- mailbox name, normally `INBOX`
- mailbox app password

Tap **Save mailbox locally**.

Repeat this for each independent mailbox. A shared mailbox is configured once; its aliases are represented by the source-profile selectors rather than by copying the password into multiple profiles.

The app stores the mailbox password in Keystore-protected encrypted storage. It is not sent to the gateway or testing pipeline.

Mailbox operation uses TLS, IMAP IDLE when available, and polling recovery when IDLE disconnects. IMAP `UIDVALIDITY` and UID cursors are persisted so previously observed messages cannot be reused as new OTPs.

## 7. Configure physical source bindings

Open **Local source bindings** and map each gateway physical binding to the actual Android source.

Use the exact physical binding ID issued by the gateway. Do not create a different local ID for convenience.

### SMS binding

Enter:

- physical binding ID
- channel: `sms`
- local identifier: the receiving subscription/SIM identifier
- optional SMS fallback package name
- optional SMS fallback signing-certificate SHA-256

The fallback package and certificate are used only for an allowlisted SMS-app notification representation.

### Email binding

Enter:

- physical binding ID
- channel: `email`
- local identifier: the configured mailbox connection ID

### Push-OTP binding

Enter:

- physical binding ID
- channel: `push_otp`
- local identifier: the notification package name
- package signing-certificate SHA-256

Tap **Save source binding** after each binding.

A physical binding can be referenced by several authorized profiles. The local binding does not select which identity owns an incoming message; signed profile selectors and gateway routing perform that decision.

## 8. Grant source permissions

Tap **Request source permissions** and grant only the permissions required by the configured profiles:

- SMS receive permission
- SMS read permission
- phone-state permission needed for subscription identity
- foreground notification permission where required by the Android version

For push OTP or SMS notification fallback:

1. Tap **Notification access**.
2. Open Android notification-listener settings.
3. Enable notification access for the application.

Do not grant or use accessibility as a substitute for a supported source. Notification access is used for observation and identity checks, not target-service control.

## 9. Start the relay and confirm readiness

Tap **Refresh**, then tap **Start relay**.

The foreground relay maintains the authenticated device stream and:

- receives gateway routing metadata
- monitors the configured source channels
- records source cursors and high-water marks
- stores pending source material in an encrypted local queue when necessary
- submits only matching candidates to the gateway
- reports readiness separately for each profile

Review the readiness section for:

- enrollment
- gateway connection
- relay
- SMS
- IMAP
- Push OTP
- assignment count
- mailbox count

Every Program A profile used by the pipeline must be ready. A missing permission, invalid binding, expired assignment, unavailable mailbox, unknown subscription, or unverified notification package makes that profile unavailable. It must not be interpreted as proof that no OTP was sent.

## 10. Configure the testing pipeline

Configure the authorized worker with:

- gateway URL
- worker ID
- worker token
- Program A workspace allowlist
- account-to-source-profile mapping
- target service identifiers
- expected tenant and privilege values
- a persistent WebSocket event cursor

The pipeline must not receive or store:

- mailbox passwords
- Android private keys
- enrollment tokens
- raw source bodies
- device certificate private material

The worker subscribes to `WS /v2/events/{run_id}` and stores the last event cursor. On reconnect it requests events after that cursor and handles an explicit resynchronization response by querying authoritative challenge state.

## 11. Run an automated OTP test for one account

For a target login requiring an OTP:

1. The pipeline selects the account's existing `source_profile_id`.
2. It creates a new run ID and challenge idempotency key.
3. It creates a challenge containing the Program A workspace, run ID, profile ID, target service, expected tenant, expected privilege, and idempotency key.
4. The gateway derives the identity, device, binding, channel, selectors, collision domain, and timing policy from the assigned profile.
5. The gateway routes the challenge immediately or places it in the collision-domain queue.
6. The pipeline waits for the challenge to be routed before asking the target service to send an OTP.
7. The target service sends the OTP to the account's configured source.
8. The Android source relay observes and locally parses the source.
9. The relay checks the source identity, profile assignment, binding, parser result, cursor, expiry, and deduplication status.
10. The relay submits the candidate to the authenticated device endpoint.
11. The gateway rechecks the device, workspace, profile, identity, binding, selectors, attempt baseline, ordering, expiry, and idempotency.
12. The gateway waits through the stabilization period when more than one candidate is possible.
13. The gateway emits a metadata-only availability event.
14. The authorized worker claims the capability.
15. The claim response returns the OTP only to that authorized worker.
16. The pipeline enters the OTP into the target service.
17. The worker consumes the capability if the target accepts the OTP, or rejects it if the target refuses it.
18. The pipeline submits independent verification of the authenticated identity, target service, tenant, and privilege.

The application UI, ordinary status endpoints, WebSocket events, logs, and audit records do not display the OTP or complete source body.

## 12. How each source is processed

### Direct SMS

The Android receiver captures the SMS, including multipart content where available, sender, timestamp, subscription identity, provider message identity, and source cursor. The parser extracts only a bounded numeric OTP that satisfies the assigned profile.

The app submits a candidate only when the subscription, sender, marker, timestamp, and attempt baseline are valid. A source observed before the current attempt's high-water baseline is stale.

### SMS notification fallback

The notification listener accepts only the configured SMS application and signing certificate. It captures the notification as a separate representation.

A direct SMS and notification are treated as one event only when provider identity or the fixed sender/content/time correlation proves that relationship. If multiple direct messages could correspond to the notification, the app retains them separately and marks the relationship uncertain.

### Email

The IMAP source uses IDLE for prompt detection and polling after a disconnect. It preserves mailbox arrival time separately from the email `Date` header, parses supported text content, ignores attachments, and uses mailbox/UID identity for ordering and deduplication.

The candidate must retain the configured alias, recipient, header, sender, subject, or body marker. If forwarding strips the only account-specific marker, it cannot create a safely routable capability.

### Push OTP

The notification listener accepts only an assigned package and verified signing certificate. It extracts a bounded numeric OTP from approved notification fields and requires the configured account or provider-attempt marker for partitioned concurrency.

The app does not intercept FCM data, inspect application traffic, click approval buttons, approve sign-in prompts, dismiss notifications, or automate Microsoft Authenticator-style approvals.

## 13. Running multiple Program A accounts

### Reliable partitions

If accounts A1 and A2 use a shared mailbox but have preserved, distinct aliases or recipient headers:

1. Create separate identities and profiles.
2. Use the same physical mailbox binding.
3. Configure different recipient/alias selectors.
4. Assign verified partition values or equivalent selectors.
5. Mark the profiles partitioned only when the actual messages contain those values.
6. Start challenges concurrently.

The gateway may route both challenges concurrently because each received message can be assigned to one profile using observable evidence.

### Indistinguishable sources

If A1 and A2 use a source whose messages cannot be distinguished:

1. Place both profiles in the same exclusive collision domain.
2. Allow only one active attempt.
3. Let the other challenge remain queued.
4. Do not ask the target service for the queued account's OTP.
5. Wait for the active challenge to reach a terminal state.
6. Allow the gateway to promote the next challenge.
7. Request the next OTP only after promotion.

The queue is FIFO by gateway acceptance order. A queued challenge that reaches its queue deadline becomes `no_delivery`.

### Multiple workspaces

A device may hold profiles for Program A and other authorized programs. Each challenge remains bound to its workspace, run, identity, profile, device, and worker authorization.

A Program A worker cannot claim a capability belonging to another workspace, even when both programs use the same physical mailbox, SIM, or notification source.

## 14. Delayed, missing, duplicate, and multiple OTP behavior

The normal production defaults are:

- five-second quiet period after the most recent candidate
- 120-second delivery window per attempt
- 300-second maximum queue wait
- 900-second maximum logical challenge lifetime
- maximum three attempts unless the profile narrows that limit

### Delayed OTP

An OTP arriving within the current attempt window may still be accepted. An OTP arriving after the deadline is rejected as stale or expired and cannot satisfy the attempt.

### Missing OTP

If no usable candidate arrives before the attempt deadline, the attempt becomes `no_delivery`. The pipeline may create a bounded retry while the logical challenge remains valid.

### Multiple OTPs in one attempt

The gateway collects candidates during the quiet period. It selects the newest candidate only when a strict ordering signal exists, such as a valid provider attempt sequence, trusted provider timestamp, source cursor, or reliable monotonic observation.

If candidates tie or their ordering cannot be proven, the attempt becomes `ambiguous`. The system never chooses based only on arrival timing when the source order is unknown.

### Resend

The pipeline must register a new delivery attempt with the gateway before requesting a resend from the target service.

The new attempt receives a new source high-water baseline. The prior attempt is superseded, and any unconsumed prior capability is invalidated. A late OTP from the old attempt cannot replace the new capability.

If an already-issued capability is later followed by another OTP, the later OTP cannot silently replace it. The pipeline must create a fresh attempt.

### Duplicate source representations

Repeated submissions of the same provider event are idempotent. A direct SMS and its corresponding notification may be correlated when identity evidence is sufficient.

Two distinct events carrying the same numeric OTP are not automatically duplicates. If their source identities differ, both remain in the ordering/ambiguity decision.

### One source matching multiple challenges

If one source event matches multiple active challenges, the gateway marks all affected work ambiguous. It does not choose one account and does not silently requeue the others.

## 15. Interruption and recovery behavior

If the gateway is temporarily unavailable, the Android application retains bounded pending source material in encrypted local storage and retries within policy limits.

Cursors, readiness state, configuration, event cursors, and source counters are durable. On restart, the application reloads encrypted state and revalidates assignments before using them.

If the device loses permissions, its binding changes, its assignment expires, or its source identity changes, affected profiles become unavailable and affected challenges cannot be treated as successful.

If a worker claim expires or the gateway cannot prove the final delivery state, the result is `delivery_unknown`. The capability is not silently reassigned.

## 16. Completing a test and repeating it

After a successful target authentication:

1. Consume the capability.
2. Confirm that the OTP secret is cleared.
3. Submit independent post-authentication verification.
4. Retain only redacted challenge and state-transition evidence.
5. Keep the profile and source binding available for future authorized runs.

For the next test:

1. Select the correct existing profile.
2. Create a new run ID.
3. Use new idempotency keys.
4. Create a new challenge.
5. Wait for routing and complete the target flow.

The operator should not need to re-enter the mailbox password, manually read an OTP, copy an OTP from a message, or paste an OTP into the pipeline.

## 17. Account retirement and reconfiguration

When a Program A account is retired or its source changes:

1. Disable or revoke its source profile in the authorized control plane.
2. Issue a revised signed assignment if the profile is being changed.
3. Remove the mailbox password locally if that mailbox is no longer needed.
4. Update the physical binding if the SIM, mailbox, package, or certificate changes.
5. Refresh assignments and confirm readiness.
6. Do not reuse an old profile ID for a different identity.

If the Android device or gateway identity changes, perform fresh enrollment. Re-enrollment removes old device credentials, assignments, mailbox secrets, cursors, queued source material, and local deduplication state before new authorization is accepted.

Certificate rotation replaces the active token and certificate. The previous pair is accepted only as a matching token/certificate pair during the bounded 60-second handoff; mixed pairs fail closed and the old pair is revoked after the handoff or earlier quarantine.

## 18. Evidence and security rules

For every run, retain redacted evidence for:

- APK version and SHA-256
- Android version and API level
- workspace, profile, identity, and physical-binding IDs
- gateway environment
- test timestamps
- challenge and attempt state transitions
- readiness and recovery observations
- event IDs and cursors

Never record:

- OTP values
- complete SMS or email bodies
- mailbox passwords
- enrollment tokens
- device private keys
- claim tokens
- copied notification content beyond approved redacted metadata

## 19. Current acceptance boundary

The deterministic harness and Android unit tests prove state-machine, parser, authorization, ordering, redaction, persistence-hook, and contract behavior locally. They do not prove real provider delivery.

Production acceptance still requires dedicated testing with:

- a test-owned SIM and real SMS delivery
- multipart and multi-SIM validation
- a test-owned mailbox and real IMAP IDLE/polling recovery
- a real allowlisted push-OTP provider
- the deployed HTTPS/WSS gateway and PostgreSQL
- signed-release installation
- screen-off, reboot, Doze, force-stop, permission-loss, process-restart, and network-recovery tests

Until those checks are run, a successful app launch, foreground service, unit test, or deterministic harness result must not be described as proof that a real carrier, mailbox, push provider, or Android lifecycle event succeeded.
