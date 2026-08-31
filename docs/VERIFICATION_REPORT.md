# Verification Report

Date: 2026-08-28

## Scope and interpretation

This report separates deterministic local evidence, source/configuration
inspection, and the limited physical-device smoke check from external release
acceptance. A local test or APK launch does not prove that a carrier, mailbox,
push provider, production gateway, PostgreSQL deployment, or Android lifecycle
event behaved correctly.

## Change inventory

Generated build outputs and Python cache files are excluded. The completed
scope changed or added the following implementation, test, build, and
documentation files:

- Android build/configuration: `build.gradle.kts`, `settings.gradle.kts`,
  `gradle.properties`, `gradlew`, `gradlew.bat`, and `app/build.gradle.kts`.
- Android app shell: `app/src/main/AndroidManifest.xml`,
  `app/src/main/java/com/riftweld/authenticator/AuthenticatorApplication.kt`,
  `app/src/main/java/com/riftweld/authenticator/ui/MainActivity.kt`,
  `app/src/main/res/drawable/ic_launcher.xml`,
  `app/src/main/res/values/colors.xml`,
  `app/src/main/res/values/themes.xml`,
  `app/src/main/res/values/strings.xml`,
  `app/src/main/res/xml/backup_rules.xml`, and
  `app/src/main/res/xml/data_extraction_rules.xml`.
- Android models and security: `app/src/main/java/com/riftweld/authenticator/model/Protocol.kt`,
  `app/src/main/java/com/riftweld/authenticator/model/LocalConfigurationStore.kt`,
  `app/src/main/java/com/riftweld/authenticator/security/SecureStore.kt`, and
  `app/src/main/java/com/riftweld/authenticator/security/AssignmentVerifier.kt`.
- Android network and relay: `app/src/main/java/com/riftweld/authenticator/network/CapabilityGatewayClient.kt`,
  `app/src/main/java/com/riftweld/authenticator/network/DeviceStreamEvent.kt`,
  `app/src/main/java/com/riftweld/authenticator/network/DeviceWebSocket.kt`,
  `app/src/main/java/com/riftweld/authenticator/network/TlsContextFactory.kt`, and
  `app/src/main/java/com/riftweld/authenticator/service/CapabilityForegroundService.kt`.
- Android source ingestion: `app/src/main/java/com/riftweld/authenticator/source/AuthenticatorNotificationListenerService.kt`,
  `BootReceiver.kt`, `CandidateStabilizer.kt`, `ImapMailboxSource.kt`,
  `IncomingSmsReceiver.kt`, `LocalEventDatabase.kt`, `MimeDecoder.kt`,
  `OtpParser.kt`, `PendingSourceQueue.kt`, `RecoveryAlarmReceiver.kt`,
  `SmsSourceReader.kt`, `SourceCandidateCodec.kt`,
  `SourceEventDeduplicator.kt`, `SourceMatcher.kt`, and `SourceOrdering.kt`.
- Android unit tests: `app/src/test/java/com/riftweld/authenticator/source/CandidateStabilizerTest.kt`,
  `MimeDecoderTest.kt`, `OtpParserTest.kt`, `SourceEventDeduplicatorTest.kt`,
  and `SourceMatcherTest.kt`.
- Gateway/harness: `harness/app/certificates.py`, `main.py`, `models.py`,
  `postgres_store.py`, `security.py`, `store.py`, `vm_client.py`,
  `harness/app/migrations/001_initial.sql`,
  `harness/app/migrations/002_multi_source_baselines.sql`,
  `harness/app/migrations/003_device_certificate_rotation_overlap.sql`,
  `harness/demo.py`,
  `harness/README.md`, `harness/pyproject.toml`,
  `harness/tests/test_capability_flow.py`, and
  `harness/tests/test_migrations.py`.
- Documentation: `README.md`, `docs/API.md`, `docs/DEVELOPMENT.md`,
  `docs/DEVICE_VALIDATION.md`, `docs/SECURITY.md`, and this report.

## Automated and local verification

| Check | Result | Evidence and limitation |
|---|---|---|
| `.\\.venv\\Scripts\\python.exe -m compileall -q harness` | Passed | Python sources compiled without an error. |
| `.\\.venv\\Scripts\\python.exe harness\\demo.py` | Passed | The deterministic claim, consume, and post-authentication verification flow returned `status: passed`; the output reported one event and `events_contain_otp: False`. A dependency deprecation warning was emitted. |
| `.\\.venv\\Scripts\\python.exe -m pytest harness\\tests -q` | Passed | **48 passed, 2 warnings** in 25.42 seconds. Warnings are dependency deprecations; no test failed. |
| `.\\gradlew.bat :app:testDebugUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease :app:bundleRelease` | Passed | Android unit tests, debug lint, debug APK, release APK, and release bundle all completed successfully. Compilation emitted one existing Java deprecation warning for the device-credential confirmation API. |

All deterministic local checks in the matrix are green. The release outputs
were assembled without optional production signing credentials and are not
distribution-ready.

## Current artifacts

These are the artifacts produced by the final verification run:

| Artifact | SHA-256 |
|---|---|
| `app/build/outputs/apk/debug/app-debug.apk` | `13FABF5D3186A8F40A10FDCD96C44328D047BBD9AD657BA5DF9A4A344A596AE8` |
| `app/build/outputs/apk/release/app-release-unsigned.apk` | `82375374A8CEC13399AB4EDA7C3000B0B6406C9FC35EA066BA74622AB43E325A` |
| `app/build/outputs/bundle/release/app-release.aab` | `0F12C50776E09D23793CCE4F1F8F539DED3203D91BD22E2B15BEB15C01C9E4EB` |

Production distribution still requires the authorized signing key, signed
release verification, deployed gateway/TLS infrastructure, and test-owned
source channels.

## Locally evidenced behavior

The passing harness cases and Android unit tests provide deterministic evidence
for the following areas:

- v2 challenge creation, idempotency, retry registration, ordered delivery
  attempts, stabilization, stale-source rejection, missing delivery, and
  fail-closed ambiguity;
- multi-workspace/profile routing on one device, collision-domain queueing,
  partitioned concurrency, source identity checks, and cross-scope
  authorization;
- single-use enrollment-token constraints, gateway-signed assignments, device
  certificate enrollment/rotation, trusted-proxy certificate forwarding, and
  run-scoped worker event replay/resynchronization;
- bounded certificate-rotation overlap: the previous token and certificate are
  retained only as a matching pair for 60 seconds, mixed pairs fail closed,
  and quarantine or superseding rotation revokes the retained pair;
- atomic capability claims, claim-lease uncertainty, consume/reject/finalize
  behavior, identity/tenant/privilege verification, and idempotent transitions;
- keyed source metadata, encrypted capability handling, bounded inputs, and
  redaction of OTPs and source bodies from ordinary events, views, and errors;
- candidate identity semantics in which distinct source events carrying the same
  OTP remain separately orderable; only a repeated strong provider identity,
  representation, and OTP may be collapsed;
- bounded numeric OTP parsing, account markers, duplicate-code handling,
  provider selectors, message-size limits, and MIME text decoding;
- durable local source-event deduplication scoped by physical binding,
  including same-binding direct-SMS/notification correlation and fail-closed
  treatment of ambiguous observations; and
- source inspection and successful Android compilation of the durable
  pending-source queue’s schema migration, stable payload idempotency, and
  retention of distinct same-event-ID/content variants so a changed
  notification cannot silently replace or hide the original payload. A
  runtime Android database-migration test was not available in the local unit
  test configuration.
- durable encrypted Android configuration, cursor, readiness, source-counter,
  and gateway-event state, plus atomic credential-set persistence for enrollment
  and certificate rotation. Short-lived database helpers in SMS, notification,
  and UI paths are explicitly closed.

The PostgreSQL-specific tests exercise snapshot restore, in-flight claim
recovery, and persistence hooks in process. They do not connect to a live
PostgreSQL server. The Android tests do not prove real SMS, IMAP, push
delivery, or background lifecycle behavior.

## Requirement and release-gate audit

| Area | Current result | Remaining boundary |
|---|---|---|
| Native Android 12+/API 31+ client and metadata-only console | Build-verified; fresh installation and launch smoke passed | Real source and lifecycle acceptance is still required. |
| v2 gateway/worker contract and capability flow | Deterministically exercised; harness is fully green | Deployed TLS, worker authentication, and production gateway behavior remain external gates. |
| SMS and SMS-app notification fallback | Source, binding checks, deterministic correlation, and binding-scoped deduplication are present | Test-owned SIM, subscription identification, runtime permissions, background delivery, and real direct/fallback correlation remain unverified. |
| TLS IMAP with IDLE and polling recovery | Source and deterministic parser/cursor paths are present | A test mailbox, real credentials, IDLE disconnect/recovery, and `UIDVALIDITY` behavior remain unverified. |
| Numeric push-OTP notification observation | Package/certificate and bounded-parser paths are present | An allowlisted real provider source and concurrent-account routing remain unverified; the application does not act on provider prompts. |
| Isolation, ordering, claims, expiry, and redaction | Deterministically exercised | Real multi-program delivery and operational monitoring remain unverified. |
| PostgreSQL durability | Adapter and schema source inspected; in-process recovery cases pass | No live database startup, restart, transaction-race, backup/restore, or upgrade acceptance was run. |
| Android lifecycle and readiness | Fresh launch and foreground-service smoke passed | Screen-off/background delivery, reboot, Doze, force-stop, network loss, permission removal, certificate rotation, and binding changes require physical acceptance. |
| Private release package | Debug and unsigned release artifacts assembled and hashed | Production signing, deployment, gateway infrastructure, and test-owned channels remain required. |

## PostgreSQL setup and migration boundary

Production must select `PostgresStore` with a network-reachable PostgreSQL
instance, a protected `AUTHENTICATOR_DATABASE_URL`, the required buffer and
fingerprint keys, worker credentials, assignment-signing material, device CA
material, and gateway TLS configuration. The database role must be able to
create the initial schema, and deployment must have a verified backup and
restore procedure.

The schema is defined by the immutable, checksum-verified SQL migrations in
`harness/app/migrations/` and applied in lexical version order by
`PostgresStore._apply_migrations`. The runner records migration names and
SHA-256 checksums, refuses changed migrations, restores the encrypted state,
recovers in-flight claims as `delivery_unknown`, and rebuilds the relational
projection. Migration 003 persists the bounded previous device-credential
metadata needed for certificate-rotation overlap. Mutations reload the
singleton state under PostgreSQL `FOR UPDATE` and commit the state and outbox
transactionally.

The repository therefore contains a migration runner and initial migration
files. Production still needs a verified backup/restore procedure, database
permissions, live startup/restart testing, transaction-race testing, and an
operator-reviewed upgrade run. The in-process migration tests and successful
source inspection are not evidence that a live production database was
upgraded.

No live PostgreSQL deployment or migration run was available for this audit.

## Enrollment contract alignment

The implementation matches the binding plan’s CSR flow: the Android client
submits `csr_pem` to `/v2/devices/enroll` and to certificate rotation, while the
private key remains in Android Keystore. The earlier report’s claim that the
client submitted only `public_key_base64` was obsolete and has been removed.

## Final static audit

The final source review checked the PostgreSQL projection against migrations
001–003, including the added certificate-overlap columns and the per-kind
source-cursor primary key. Projection inserts align with their declared column
lists, and migration filenames are parsed, ordered, checksum-recorded, and
refused when changed.

Legacy Android configuration and queue state is migrated only from encrypted
storage; authorization keys are kept separately and persisted assignments are
reverified before use. Invalid or unverifiable state is discarded and reported
as not ready. Credential rotation commits the token, certificate metadata, and
assignment-signing key as one encrypted preference transaction.

The Android source-event ledger and pending queue use binding-scoped,
provider-aware identity. OTP equality alone is never treated as event identity;
distinct same-code events remain visible to the ordering decision, while
uncertain direct-SMS/notification correlation is fail-closed. Short-lived
SQLite helpers and cursors are closed on the inspected source and UI paths.

## Physical-device smoke status

The connected device is `dfd2c95b`, model `23129RAA4G`, Android 15/API 35,
with verified boot state `green`. The freshly built debug package was
reinstalled over the prior debug installation during the final verification
run. Launching
`com.riftweld.authenticator.debug/com.riftweld.authenticator.ui.MainActivity`
returned successfully; `MainActivity` was the top resumed activity and the
process remained live. Starting the relay through the app’s visible UI
produced `CapabilityForegroundService` with `isForeground=true`, foreground
notification ID `401`, and remote-messaging service type `0x200`.

`RECEIVE_SMS`, `READ_SMS`, and `POST_NOTIFICATIONS` remain denied on the
device. The smoke check therefore establishes installation, launch, process,
and foreground-service state only. It does not establish source readiness or
message delivery. No device ownership change or factory reset was performed.

## External acceptance gates

The following have not been verified and must remain explicitly open:

- signed private-distribution installation and production HTTPS gateway
  connectivity with pinned CA and device certificate validation;
- test-owned SIM/subscription delivery, direct SMS capture, notification
  fallback, multipart handling, delayed/missing/duplicate messages, and
  binding-change quarantine;
- test-owned mailbox access over TLS IMAP, aliases, IDLE disconnect and
  polling recovery, cursor persistence, and mailbox identity changes;
- an allowlisted push-OTP package with a verifiable signing certificate and
  sufficient account/attempt markers for concurrent use;
- concurrent workspaces and identities on one device, including exclusive
  collision-domain FIFO scheduling and reliably ordered resend candidates;
- screen-off/background operation, reboot, Doze, force-stop, network loss,
  runtime permission removal, certificate rotation, and process recovery; and
- live PostgreSQL startup, restart recovery, transaction concurrency, backup
  restore, and a reviewed schema upgrade.

These are release gates, not failures that can be converted into local passes.
No OTP, source body, mailbox password, private key, claim token, or enrollment
token is recorded by this report.
