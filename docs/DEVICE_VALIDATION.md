# Physical Device Validation

The deterministic harness and Android unit tests do not prove that Android can
receive a real provider message while backgrounded. Physical acceptance must
use a test-owned Android device, real source channels, and a deployed gateway.
No local build, emulator, or fake source may be reported as proof of provider
delivery or lifecycle recovery.

## Preconditions

- Android 12/API 31 or newer, with the APK installed through the authorized
  private distribution path. An unsigned debug APK is suitable only for a
  launch smoke check; deployment acceptance requires the signed release APK.
- A reachable HTTPS gateway with production TLS, device CA, assignment signer,
  protected buffer/fingerprint keys, worker credentials, and PostgreSQL.
- A test-owned SIM/subscription and a profile that names its expected
  subscription identity.
- A test-owned mailbox with TLS IMAP credentials entered through the local
  setup screen, plus profiles for any shared aliases.
- A test-owned push-OTP source whose package and signing certificate can be
  allowlisted, with a profile that supplies any required partition marker or
  provider attempt identifier.
- A secure Android screen lock for provisioning changes and permission access.

## Acceptance sequence

1. Install the release APK, enter the gateway HTTPS URL and pinned CA PEM,
   enter the device ID and one-use enrollment token, and complete local device
   authentication. Confirm that the gateway returns the device certificate,
   device token, and assignment-signing key.
   Exercise certificate rotation with the old token/certificate pair during
   the documented 60-second handoff, verify that mixed old/new pairs fail,
   and verify that the old pair is rejected after the handoff expires.
2. Enter each test mailbox locally and map each gateway physical binding to the
   matching SMS subscription, mailbox connection, or notification package.
   Confirm that the console shows assignments and readiness per profile.
3. Grant only the permissions required by the configured profiles. For SMS,
   verify incoming-SMS and phone-state access. For notification sources,
   enable notification-listener access and, where required by Android, the
   foreground notification permission.
4. Confirm the foreground relay and authenticated device stream remain
   connected with the screen off, another app in the foreground, and the
   console backgrounded. Confirm that the gateway receives per-profile
   readiness heartbeats.
5. Send one SMS for each active profile. Verify subscription and sender
   matching, direct capture, candidate submission, quiet-period selection,
   capability claim, consume, and independent identity/tenant/privilege
   verification. Inspect logs and events for absence of the OTP and message
   body.
6. Deliver an SMS notification fallback representation. Verify package and
   signing-certificate checks and that a matching direct SMS plus notification
   becomes one usable source event. Repeat with mismatched sender or multiple
   possible direct messages and verify an uncertain/ambiguous outcome.
7. Deliver an email and verify IMAP IDLE detection. Cause an IDLE disconnect,
   verify polling recovery, and confirm that the same UID is not submitted
   twice. Change `UIDVALIDITY` and verify that existing messages establish a
   new high-water mark rather than satisfying a new attempt.
8. Run multiple workspace identities concurrently. Verify that distinct,
   observable partitions run in parallel; profiles sharing an indistinguishable
   physical source are serialized FIFO and a queued worker does not request a
   provider OTP before promotion.
9. For one logical challenge, register every resend before asking the target
   service to resend. Deliver old and newest codes together and verify that
   only the newest reliably ordered candidate for the current attempt can
   become available. Verify that a tied or unreliable ordering becomes
   `ambiguous`.
10. Exercise delayed, missing, duplicate, stale, late, mismatched, and
    multi-code deliveries. Verify `no_delivery`, `expired`, `ambiguous`,
    `device_unavailable`, and `delivery_unknown` are explicit and never count
    as a successful authentication.
11. Exercise network loss, gateway restart, process restart, reboot, Doze,
    permission removal, notification suppression, certificate rotation, and
    physical-binding changes. Confirm readiness, cursor, challenge, and claim
    recovery behavior; a lost claim must not be silently reassigned.
12. Record redacted evidence for the APK hash, device/API level, profile and
    binding IDs, gateway environment, timestamps, state transitions, and
    recovery observations. Do not record OTPs, source bodies, mailbox
    passwords, private keys, claim tokens, or enrollment tokens.

## Source-specific boundaries

Direct SMS access, subscription identification, and notification-listener
access depend on Android permissions, the device image, distribution, and
explicit user settings. A permission or source-identity failure is an
unavailable profile, not an empty inbox and not a successful negative test.

Push notification capture is observation-only. The application does not click,
approve, dismiss, or otherwise act on a target notification; it does not
intercept application traffic or use accessibility as a fallback. A source is
usable only when its package, signing certificate, content, and configured
partition/identity facts are sufficient for safe routing.

## Evidence and release interpretation

For every run, retain the APK version and SHA-256, device/API level, source
profile and physical-binding identifiers, gateway environment, exact test
times, state transitions, and redacted evidence references. Keep test sources
inside the authorized program scope.

An ADB install, running foreground service, permission prompt, or successful
unit test is only a smoke check. It does not prove that a carrier, mailbox, or
push provider delivered a message, nor that Android survived a particular
lifecycle event. The current local results and external gates are maintained
in [`VERIFICATION_REPORT.md`](VERIFICATION_REPORT.md).
