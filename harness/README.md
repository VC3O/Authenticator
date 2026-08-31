# Authentication Capability Gateway and Harness

This directory contains the FastAPI gateway and deterministic source harness
for the Android Authentication Capability Application.

The v2 gateway provides:

- Workspace-scoped identities and gateway-authorized source profiles.
- Multiple physical bindings and partitioned or exclusive collision domains.
- Ordered delivery attempts for OTP requests and resends.
- Five-second latest-candidate stabilization with fail-closed ambiguity.
- Encrypted short-lived capability buffering and worker claim leases.
- Metadata-only WebSocket events with run-scoped cursors and replay.
- Deterministic fake SMS, IMAP, and push-OTP injection in harness mode.

Production mode requires PostgreSQL, encrypted buffer keys, scoped worker
tokens, separate scoped control-plane tokens, the control-plane Ed25519
profile-signing public key, TLS server credentials, a client-certificate CA,
and a one-use device enrollment token. Profile registration accepts
`X-Control-Plane-Id`/`X-Control-Plane-Token` and verifies
`assignment_signature` over the canonical JSON `profile` object; worker
credentials cannot create or modify source profiles. The in-memory store is
intentionally available only for isolated harness tests.

## Harness run

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
$env:AUTHENTICATOR_HARNESS_MODE = "1"
uvicorn app.main:app --app-dir . --host 127.0.0.1 --port 8000
```

The test-only worker token is `test-worker-token`. It must not be used in a
deployed gateway.

## Test

```powershell
pytest
```

The `/v2/test/sources` endpoint exists only when
`AUTHENTICATOR_HARNESS_MODE=1`. It never exists in production mode. Source
bodies and OTPs are not emitted through run events; a worker receives an OTP
only through an authorized capability claim.
