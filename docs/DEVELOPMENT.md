# Development, Deployment, and Verification

## Local deterministic harness

The harness uses synthetic workspaces, identities, profiles, source events,
and OTP values. It exercises the same v2 state machine and redaction rules as
the gateway contract, but it is not evidence of a carrier, mailbox, push
provider, or physical Android device.

From the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e harness
python -m pytest harness\tests -q
python -m compileall -q harness
python harness\demo.py
```

To run the HTTP gateway in explicit test mode:

```powershell
$env:AUTHENTICATOR_HARNESS_MODE = "1"
python -m uvicorn app.main:app --app-dir harness --host 127.0.0.1 --port 8000
```

Test mode accepts a synthetic worker credential. Supply
`AUTHENTICATOR_WORKER_TOKEN` through the local process environment or test
fixture; this document intentionally does not record its value. The
`POST /v2/test/sources` route exists only in this mode and must never be
exposed by a deployed gateway. Test mode may generate ephemeral signing and
certificate material; production must not use those fallbacks.

## Android project

The app is a native Kotlin/Jetpack project with `minSdk=31`, `targetSdk=35`,
Java/Kotlin target 17, and a Compose console. Configure `local.properties`
with the local Android SDK path, then run:

```powershell
.\gradlew.bat test lint assembleDebug assembleRelease
.\gradlew.bat bundleRelease
```

The debug APK is installable for local smoke checks. The release APK and
bundle are unsigned unless all four release-signing variables are supplied at
build time:

- `RIFTWELD_SIGNING_STORE`
- `RIFTWELD_SIGNING_STORE_PASSWORD`
- `RIFTWELD_SIGNING_KEY_ALIAS`
- `RIFTWELD_SIGNING_KEY_PASSWORD`

Keep the keystore, passwords, and generated certificates outside source
control. A successful build does not establish source-channel or lifecycle
acceptance.

## Production gateway prerequisites

Production selects `PostgresStore` and refuses to operate as an in-memory
gateway. Provide all of the following through protected deployment secret
storage or protected file mounts:

- `AUTHENTICATOR_DATABASE_URL` — PostgreSQL DSN.
- `AUTHENTICATOR_BUFFER_KEY` and `AUTHENTICATOR_FINGERPRINT_KEY` — URL-safe
  base64 values that decode to 32-byte keys.
- `AUTHENTICATOR_WORKER_TOKENS` — JSON mapping of worker IDs to distinct
  high-entropy tokens; each value may include a workspace allowlist.
- `AUTHENTICATOR_ASSIGNMENT_SIGNING_PRIVATE_KEY` — PEM Ed25519 private key
  used for source-profile assignments.
- `AUTHENTICATOR_DEVICE_CA_CERT` and `AUTHENTICATOR_DEVICE_CA_KEY` — the
  certificate and private key used to issue device client certificates.
- `AUTHENTICATOR_DEVICE_CA_KEY_PASSWORD` — optional password for the device CA
  private key.
- `AUTHENTICATOR_BOOTSTRAP_TOKEN` — a short-lived, device-scoped enrollment
  token issued by the authorized control plane.
- `AUTHENTICATOR_TLS_CERTFILE` and `AUTHENTICATOR_TLS_KEYFILE` — gateway
  server certificate and private key.
- `AUTHENTICATOR_TLS_CLIENT_CA_FILE` — CA used by the TLS listener to validate
  device client certificates.

If a reverse proxy terminates TLS, set
`AUTHENTICATOR_TRUSTED_PROXY_CIDR` to the exact proxy address or network. The
proxy must validate the device certificate and inject exactly one
`X-Client-Certificate-SHA256` value. Direct TLS deployments should expose the
peer certificate through the ASGI TLS extension.

The gateway also needs a network-reachable PostgreSQL instance, a role allowed
to create and update the gateway schema on first startup, and an operational
backup/restore procedure. Do not place any of these values in the repository.

## PostgreSQL initialization and migration boundary

The production schema is maintained as immutable, numbered SQL migrations in
[`harness/app/migrations`](../harness/app/migrations). `PostgresStore` creates
the schema-migration ledger, applies migrations in lexical version order, and
records each migration's SHA-256 checksum. A previously applied migration
whose filename or checksum changes causes startup to fail closed. The initial
migration creates the gateway state row, event outbox, device/profile/source
entities, challenges, attempts, source events and cursors, capabilities, claim
ownership, active collision slots, idempotency records, and audit records.
Migration `002_multi_source_baselines.sql` adds per-attempt source-baseline
arrays and changes cursor uniqueness to `(physical_binding_id, cursor_kind)`
so direct SMS and SMS-notification fallback observations remain independently
orderable. Migration `003_device_certificate_rotation_overlap.sql` adds the
fingerprint and expiry/revocation metadata for the bounded previous device
credential used during certificate rotation.

On startup the adapter:

1. connects using `AUTHENTICATOR_DATABASE_URL`;
2. creates the migration ledger and applies any unapplied, checksum-verified
   migrations;
3. locks and restores the encrypted gateway snapshot;
4. converts in-flight claims into `delivery_unknown` after a process restart;
5. writes the recovered snapshot; and
6. rebuilds the relational projection before serving requests.

Mutations reload the singleton state row with `FOR UPDATE`, apply the state
transition, replace the projection, and commit in one transaction. Event
outbox cursors are serialized per run. The database stores ciphertext for
capability material; plaintext OTPs are returned only during the authorized
claim operation.

Before upgrading a production deployment, take a verified backup, review the
next numbered migration, allow the gateway migration runner to apply it, and
verify the schema and recovery behavior. Do not edit an applied migration or
treat successful process startup as a substitute for backup/restore testing.

## Operational invariants

- PostgreSQL is the production source of truth; in-memory state is harness
  only.
- Every externally meaningful mutation whose request model defines an
  idempotency key must receive one.
- Source bodies and OTPs remain local until the authenticated candidate
  operation and are encrypted when retained by the gateway.
- Events, status views, logs, diagnostics, and crash data contain redacted
  metadata only.
- Missing, delayed, duplicate, stale, late, mismatched, or ambiguous source
  material becomes an explicit state; it is never treated as successful
  authentication.
- Workers independently verify the authenticated identity, target service,
  tenant, and privilege after using a capability.

## Verification record

Run the available commands and record exact results in
[`VERIFICATION_REPORT.md`](VERIFICATION_REPORT.md). Do not convert a failed,
skipped, or unavailable physical check into a pass. The physical sequence and
evidence rules are in [`DEVICE_VALIDATION.md`](DEVICE_VALIDATION.md).
