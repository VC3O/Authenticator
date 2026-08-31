"""Run a metadata-only v2 capability flow against the deterministic harness."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app.certificates import AssignmentSigner
from app.main import create_app
from app.security import SecretBuffer
from app.store import InMemoryStore


WORKER_HEADERS = {
    "X-Worker-Token": "test-worker-token",
    "X-Worker-Id": "demo-worker",
}


def device_csr() -> str:
    private_key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "demo-device")]))
        .sign(private_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


def main() -> None:
    store = InMemoryStore(
        SecretBuffer(b"1" * 32, b"2" * 32),
        assignment_signer=AssignmentSigner.generate(),
    )
    with TestClient(create_app(store=store, test_mode=True)) as client:
        device = client.post(
            "/v2/devices/enroll",
            json={"device_id": "demo-device", "csr_pem": device_csr()},
        )
        device.raise_for_status()
        device_token = device.json()["device_token"]
        profile = {
            "source_profile_id": "demo-profile",
            "workspace_id": "demo-workspace",
            "identity_id": "demo-identity",
            "label": "Demo SMS",
            "channel": "sms",
            "physical_binding_id": "demo-sim",
            "collision_domain_id": "demo-domain",
            "routing_mode": "exclusive",
            "selectors": {"sender": "+15550000002"},
            "parser": {"code_min_length": 4, "code_max_length": 8, "resend_semantics": "latest_attempt_wins"},
            "timing": {"quiet_period_seconds": 1, "delivery_window_seconds": 30, "queue_timeout_seconds": 30, "max_challenge_lifetime_seconds": 120, "max_attempts": 3, "source_retention_seconds": 600},
            "revision": 1,
            "enabled": True,
            "assigned_device_id": "demo-device",
        }
        assignment = client.post(
            "/v2/profiles",
            headers=WORKER_HEADERS,
            json={
                "profile": profile,
                "assignment_signature": "control-plane-proof-123456",
                "idempotency_key": "demo-profile-registration",
            },
        )
        assignment.raise_for_status()
        challenge = client.post(
            "/v2/challenges",
            headers=WORKER_HEADERS,
            json={
                "workspace_id": "demo-workspace",
                "run_id": "demo-run",
                "source_profile_id": "demo-profile",
                "target_service": "demo-service",
                "expected_tenant_id": "demo-tenant",
                "expected_privilege": "standard",
                "idempotency_key": "demo-challenge",
            },
        )
        challenge.raise_for_status()
        challenge_body = challenge.json()
        attempt_id = challenge_body["attempts"][0]["attempt_id"]
        # The v2 baseline is captured when the gateway creates the attempt.
        # Take the fake source timestamp afterwards so the deterministic demo
        # represents a newly delivered message rather than a stale event.
        now = datetime.now(UTC)
        candidate = client.post(
            "/v2/test/sources",
            headers=WORKER_HEADERS,
            json={
                "challenge_id": challenge_body["challenge_id"],
                "attempt_id": attempt_id,
                "device_id": "demo-device",
                "source_profile_id": "demo-profile",
                "physical_binding_id": "demo-sim",
                "channel": "sms",
                "source_event_id": "demo-sms-1",
                "otp": "123456",
                "received_at": now.isoformat(),
                "source_expires_at": (now + timedelta(seconds=60)).isoformat(),
                "sender": "+15550000002",
                "source_cursor": {"kind": "sms", "value": "1", "reliable": True},
                "match_facts": {
                    "physical_binding_match": True,
                    "source_profile_match": True,
                    "sender_match": True,
                    "timestamp_valid": True,
                    "order_source": "source_cursor",
                    "order_value": "1",
                },
                "idempotency_key": "demo-candidate",
            },
        )
        candidate.raise_for_status()
        while True:
            status = client.get(f"/v2/challenges/{challenge_body['challenge_id']}", headers=WORKER_HEADERS)
            status.raise_for_status()
            status_body = status.json()
            if status_body["state"] == "available":
                break
            time.sleep(0.05)
        capability_id = status_body["capability_id"]
        claim = client.post(
            f"/v2/capabilities/{capability_id}/claim",
            headers=WORKER_HEADERS,
            json={"run_id": "demo-run", "worker_id": "demo-worker", "idempotency_key": "demo-claim"},
        )
        claim.raise_for_status()
        claim_body = claim.json()
        consumed = client.post(
            f"/v2/capabilities/{capability_id}/consume",
            headers=WORKER_HEADERS,
            json={"run_id": "demo-run", "worker_id": "demo-worker", "claim_token": claim_body["claim_token"], "idempotency_key": "demo-consume"},
        )
        consumed.raise_for_status()
        verification = client.post(
            "/v2/runs/demo-run/verification",
            headers=WORKER_HEADERS,
            json={
                "run_id": "demo-run",
                "challenge_id": challenge_body["challenge_id"],
                "capability_id": capability_id,
                "authenticated": True,
                "observed_identity_id": "demo-identity",
                "observed_target_service": "demo-service",
                "observed_tenant_id": "demo-tenant",
                "observed_privilege": "standard",
                "evidence_reference": "demo-evidence",
                "idempotency_key": "demo-verification",
            },
        )
        verification.raise_for_status()
        print({
            "status": verification.json()["status"],
            "capability_id": capability_id,
            "event_count": len(client.app.state.events.published),
            "events_contain_otp": any("otp" in event for event in client.app.state.events.published),
        })


if __name__ == "__main__":
    main()
