import asyncio
import base64
import json
import time
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi.testclient import TestClient

from app.certificates import AssignmentSigner, CertificateAuthority, assignment_signing_payload
from app.main import EventBus, client_certificate_fingerprint, create_app
from app.models import (
    AttemptState,
    CapabilityAvailableEvent,
    CapabilityState,
    CandidateSubmission,
    Channel,
    ChallengeRequest,
    DeviceRegistration,
    ProfileRegistration,
    SourceProfile,
    TimingPolicy,
)
from app.postgres_store import PostgresStore
from app.security import SecretBuffer, issue_enrollment_token
from app.store import (
    DEVICE_CERTIFICATE_ROTATION_OVERLAP_SECONDS,
    InMemoryStore,
    StoreError,
    utc_now,
)
from app.vm_client import EventContractError, EventDeduplicator


WORKER_HEADERS = {"X-Worker-Token": "test-worker-token", "X-Worker-Id": "worker-1"}


def public_key_base64() -> str:
    private_key = ec.generate_private_key(ec.SECP256R1())
    return base64.b64encode(
        private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode("ascii")


def csr_pem(device_id: str) -> str:
    private_key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, device_id)]))
        .sign(private_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


def control_plane_public_key_base64(private_key: ed25519.Ed25519PrivateKey) -> str:
    return base64.b64encode(
        private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode("ascii")


@pytest.fixture()
def client():
    store = InMemoryStore(
        SecretBuffer(b"1" * 32, b"2" * 32),
        assignment_signer=AssignmentSigner.generate(),
    )
    with TestClient(create_app(store=store, test_mode=True)) as value:
        yield value


def enroll(client: TestClient, device_id: str = "device-1") -> str:
    response = client.post(
        "/v2/devices/enroll",
        json={"device_id": device_id, "csr_pem": csr_pem(device_id)},
    )
    assert response.status_code == 200, response.text
    return response.json()["device_token"]


def profile_payload(
    *,
    profile_id: str = "profile-1",
    workspace_id: str = "workspace-1",
    identity_id: str = "identity-1",
    device_id: str = "device-1",
    channel: str = "sms",
    binding_id: str = "binding-1",
    domain_id: str | None = None,
    routing_mode: str = "exclusive",
    selectors: dict | None = None,
    timing: dict | None = None,
    revision: int = 1,
) -> dict:
    if selectors is None:
        selectors = {"sender": "+15550000002"} if channel == "sms" else {}
    if channel == "email":
        selectors = {"mailbox_connection_id": "mailbox-1", **selectors}
    if channel == "push_otp":
        selectors = {
            "package_name": "com.example.otp",
            "signing_certificate_sha256": "b" * 64,
            **selectors,
        }
    return {
        "source_profile_id": profile_id,
        "workspace_id": workspace_id,
        "identity_id": identity_id,
        "label": profile_id,
        "channel": channel,
        "physical_binding_id": binding_id,
        "collision_domain_id": domain_id or f"domain-{binding_id}",
        "routing_mode": routing_mode,
        "selectors": selectors,
        "parser": {
            "code_min_length": 4,
            "code_max_length": 8,
            "resend_semantics": "latest_attempt_wins",
        },
        "timing": {
            "quiet_period_seconds": 1,
            "delivery_window_seconds": 30,
            "queue_timeout_seconds": 30,
            "max_challenge_lifetime_seconds": 120,
            "max_attempts": 3,
            "source_retention_seconds": 600,
            **(timing or {}),
        },
        "revision": revision,
        "enabled": True,
        "assigned_device_id": device_id,
    }


def register_profile(
    client: TestClient,
    profile: dict | None = None,
    *,
    idempotency_key: str | None = None,
) -> dict:
    profile = profile or profile_payload()
    response = client.post(
        "/v2/profiles",
        headers=WORKER_HEADERS,
        json={
            "profile": profile,
            "assignment_signature": "control-plane-proof-123456",
            "idempotency_key": idempotency_key or f"register-{profile['source_profile_id']}-{profile['revision']}",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def challenge_payload(
    *,
    profile_id: str = "profile-1",
    workspace_id: str = "workspace-1",
    run_id: str = "run-1",
    challenge_id: str | None = None,
    idempotency_key: str = "challenge-1",
) -> dict:
    return {
        **({"challenge_id": challenge_id} if challenge_id else {}),
        "workspace_id": workspace_id,
        "run_id": run_id,
        "source_profile_id": profile_id,
        "target_service": "reference-service",
        "expected_tenant_id": "tenant-1",
        "expected_privilege": "standard",
        "idempotency_key": idempotency_key,
    }


def create_challenge(
    client: TestClient,
    *,
    profile_id: str = "profile-1",
    workspace_id: str = "workspace-1",
    run_id: str = "run-1",
    idempotency_key: str = "challenge-1",
) -> dict:
    response = client.post(
        "/v2/challenges",
        headers=WORKER_HEADERS,
        json=challenge_payload(
            profile_id=profile_id,
            workspace_id=workspace_id,
            run_id=run_id,
            idempotency_key=idempotency_key,
        ),
    )
    assert response.status_code == 200, response.text
    return response.json()


def _cursor_kind(channel: str) -> str:
    return {"sms": "sms", "email": "imap", "push_otp": "notification"}[channel]


def candidate_payload(
    challenge: dict,
    profile: dict | None = None,
    *,
    otp: str = "123456",
    source_event_id: str = "source-1",
    cursor: str | None = "1",
    order_source: str = "source_cursor",
    order_value: str | None = None,
    received_at: datetime | None = None,
    source_expires_at: datetime | None = None,
    idempotency_key: str | None = None,
    representation: str | None = None,
    **overrides,
) -> dict:
    profile = profile or profile_payload()
    now = datetime.now(UTC)
    received = received_at or now
    effective_representation = representation or "provider"
    cursor_kind = "notification" if effective_representation == "notification" else _cursor_kind(profile["channel"])
    if order_value is None:
        order_value = cursor or received.isoformat()
    selectors = profile["selectors"]
    body = overrides.pop("body", f"Use verification code {otp}")
    payload = {
        "challenge_id": challenge["challenge_id"],
        "attempt_id": challenge["attempts"][-1]["attempt_id"],
        "device_id": profile["assigned_device_id"],
        "source_profile_id": profile["source_profile_id"],
        "physical_binding_id": profile["physical_binding_id"],
        "channel": profile["channel"],
        "representation": effective_representation,
        "source_event_id": source_event_id,
        "otp": otp,
        "received_at": received.isoformat(),
        "source_expires_at": (source_expires_at or now + timedelta(seconds=60)).isoformat(),
        "sender": selectors.get("sender", "+15550000002"),
        "recipient": selectors.get("recipient"),
        "delivered_to": selectors.get("delivered_to"),
        "original_recipient": selectors.get("original_recipient"),
        "recipient_addresses": overrides.pop("recipient_addresses", []),
        "mailbox_connection_id": selectors.get("mailbox_connection_id"),
        "package_name": selectors.get("package_name"),
        "signing_certificate_sha256": selectors.get("signing_certificate_sha256"),
        "subscription_id": selectors.get("subscription_id"),
        "partition_value": selectors.get("partition_marker"),
        "provider_attempt_id": overrides.pop("provider_attempt_id", None),
        "deduplication_uncertain": overrides.pop("deduplication_uncertain", False),
        "match_facts": {
            "physical_binding_match": True,
            "source_profile_match": True,
            "subscription_match": True if selectors.get("subscription_id") else None,
            "sender_match": True if selectors.get("sender") else None,
            "recipient_match": True if any(
                selectors.get(key) for key in ("recipient", "delivered_to", "original_recipient")
            ) else None,
            "mailbox_connection_match": True if selectors.get("mailbox_connection_id") else None,
            "package_match": True if selectors.get("package_name") else None,
            "certificate_match": True if selectors.get("signing_certificate_sha256") else None,
            "provider_attempt_match": True if selectors.get("provider_attempt_id") else None,
            "partition_match": True if profile["routing_mode"] == "partitioned" else None,
            "subject_marker_match": True if selectors.get("subject_marker") else None,
            "body_marker_match": True if selectors.get("body_marker") else None,
            "timestamp_valid": True,
            "order_source": order_source,
            "order_value": order_value,
        },
        "idempotency_key": idempotency_key or f"candidate-{challenge['challenge_id']}-{source_event_id}",
    }
    if cursor is not None:
        payload["source_cursor"] = {"kind": cursor_kind, "value": cursor, "reliable": True}
    subject = overrides.pop("subject", None)
    if subject is not None:
        payload["subject"] = subject
    payload.update(overrides)
    return payload


def submit_candidate(client: TestClient, token: str, payload: dict) -> dict:
    response = client.post(
        f"/v2/devices/{payload['device_id']}/candidates",
        headers={"X-Device-Token": token},
        json=payload,
    )
    assert response.status_code == 200, response.text
    return response.json()


def wait_for_state(client: TestClient, challenge_id: str, expected: str, timeout: float = 5) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        response = client.get(f"/v2/challenges/{challenge_id}", headers=WORKER_HEADERS)
        assert response.status_code == 200, response.text
        last = response.json()
        if last["state"] == expected:
            return last
        time.sleep(0.05)
    raise AssertionError(f"expected {expected}, got {last}")


def ready_sms(client: TestClient, *, profile: dict | None = None) -> tuple[str, dict]:
    token = enroll(client)
    profile = profile or profile_payload()
    register_profile(client, profile)
    return token, profile


def test_sms_capability_is_claimed_consumed_and_verified(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    submit_candidate(client, token, candidate_payload(challenge, profile))
    available = wait_for_state(client, challenge["challenge_id"], "available")
    capability_id = available["capability_id"]

    event = client.app.state.events.published[-1]
    assert event["event_type"] == "capability.available"
    assert "otp" not in json.dumps(event)
    assert "body" not in json.dumps(event)

    claim = client.post(
        f"/v2/capabilities/{capability_id}/claim",
        headers=WORKER_HEADERS,
        json={
            "run_id": "run-1",
            "worker_id": "worker-1",
            "idempotency_key": "claim-happy-path",
        },
    )
    assert claim.status_code == 200
    claim_body = claim.json()
    assert claim_body["otp"] == "123456"
    repeat = client.post(
        f"/v2/capabilities/{capability_id}/claim",
        headers=WORKER_HEADERS,
        json={
            "run_id": "run-1",
            "worker_id": "worker-1",
            "claim_token": claim_body["claim_token"],
            "idempotency_key": "claim-happy-path",
        },
    )
    assert repeat.status_code == 200
    consumed = client.post(
        f"/v2/capabilities/{capability_id}/consume",
        headers=WORKER_HEADERS,
        json={
            "run_id": "run-1",
            "worker_id": "worker-1",
            "claim_token": claim_body["claim_token"],
            "idempotency_key": "consume-happy-path",
        },
    )
    assert consumed.status_code == 200
    verification = client.post(
        "/v2/runs/run-1/verification",
        headers=WORKER_HEADERS,
        json={
            "run_id": "run-1",
            "challenge_id": challenge["challenge_id"],
            "capability_id": capability_id,
            "authenticated": True,
            "observed_identity_id": "identity-1",
            "observed_target_service": "reference-service",
            "observed_tenant_id": "tenant-1",
            "observed_privilege": "standard",
            "evidence_reference": "evidence-happy-path",
            "idempotency_key": "verify-happy-path",
        },
    )
    assert verification.status_code == 200
    assert verification.json()["status"] == "passed"


def test_assignment_is_gateway_signed_and_profile_response_exposes_verifier(client: TestClient):
    token = enroll(client)
    assignment = register_profile(client)
    assert assignment["signature"] != "control-plane-proof-123456"
    response = client.get(
        "/v2/devices/device-1/profiles",
        headers={"X-Device-Token": token},
    )
    assert response.status_code == 200
    public_key_base64_value = response.json()["assignment_signing_public_key_base64"]
    assert public_key_base64_value
    assert response.json()["assignments"][0]["signature"] == assignment["signature"]
    public_key = serialization.load_der_public_key(base64.b64decode(public_key_base64_value))
    signed_profile = SourceProfile.model_validate(assignment["source_profile"])
    payload = assignment_signing_payload(
        assignment_id=assignment["assignment_id"],
        device_id=assignment["device_id"],
        issued_at=datetime.fromisoformat(assignment["issued_at"].replace("Z", "+00:00")),
        expires_at=datetime.fromisoformat(assignment["expires_at"].replace("Z", "+00:00")),
        source_profile=signed_profile.model_dump(mode="json", exclude_none=True),
    )
    public_key.verify(base64.b64decode(assignment["signature"]), payload)
    assert token


def test_profile_creation_requires_the_control_plane_when_configured(monkeypatch):
    monkeypatch.setenv(
        "AUTHENTICATOR_CONTROL_PLANE_TOKENS",
        json.dumps({"operator-1": {"token": "control-secret", "workspaces": ["workspace-1"]}}),
    )
    store = InMemoryStore(
        SecretBuffer(b"1" * 32, b"2" * 32),
        assignment_signer=AssignmentSigner.generate(),
    )
    profile = profile_payload()
    with TestClient(create_app(store=store, test_mode=True)) as configured_client:
        enroll(configured_client)
        worker_attempt = configured_client.post(
            "/v2/profiles",
            headers=WORKER_HEADERS,
            json={
                "profile": profile,
                "assignment_signature": "control-plane-proof-123456",
                "idempotency_key": "worker-profile-attempt",
            },
        )
        assert worker_attempt.status_code == 401

        control_plane_attempt = configured_client.post(
            "/v2/profiles",
            headers={
                "X-Control-Plane-Id": "operator-1",
                "X-Control-Plane-Token": "control-secret",
            },
            json={
                "profile": profile,
                "assignment_signature": "control-plane-proof-123456",
                "idempotency_key": "control-plane-profile-attempt",
            },
        )
        assert control_plane_attempt.status_code == 200, control_plane_attempt.text


def test_invalid_control_plane_signature_cannot_create_a_profile(monkeypatch):
    signing_key = ed25519.Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "AUTHENTICATOR_CONTROL_PLANE_TOKENS",
        json.dumps({"operator-1": "control-secret"}),
    )
    monkeypatch.setenv(
        "AUTHENTICATOR_CONTROL_PLANE_SIGNING_PUBLIC_KEY",
        control_plane_public_key_base64(signing_key),
    )
    store = InMemoryStore(
        SecretBuffer(b"1" * 32, b"2" * 32),
        assignment_signer=AssignmentSigner.generate(),
    )
    with TestClient(create_app(store=store, test_mode=True)) as configured_client:
        response = configured_client.post(
            "/v2/profiles",
            headers={
                "X-Control-Plane-Id": "operator-1",
                "X-Control-Plane-Token": "control-secret",
            },
            json={
                "profile": profile_payload(),
                "assignment_signature": "not-a-valid-signature",
                "idempotency_key": "invalid-control-signature",
            },
        )
        assert response.status_code == 403
        assert response.json()["detail"]["code"] == "control_plane_signature_invalid"
        assert store.profiles == {}


def test_enrollment_rejects_invalid_or_cross_device_csrs():
    store = InMemoryStore(
        SecretBuffer(b"1" * 32, b"2" * 32),
        bootstrap_token="csr-bootstrap",
        assignment_signer=AssignmentSigner.generate(),
    )
    with TestClient(create_app(store=store, test_mode=True)) as configured_client:
        malformed = configured_client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": "csr-bootstrap"},
            json={"device_id": "csr-device", "csr_pem": "x" * 128},
        )
        assert malformed.status_code == 422

        mismatched = configured_client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": "csr-bootstrap"},
            json={"device_id": "csr-device", "csr_pem": csr_pem("other-device")},
        )
        assert mismatched.status_code == 422
        assert store.devices == {}


def test_workspace_and_profile_scope_cannot_be_overridden(client: TestClient):
    token = enroll(client)
    profile = profile_payload(workspace_id="workspace-a", identity_id="identity-a")
    register_profile(client, profile)
    wrong_workspace = client.post(
        "/v2/challenges",
        headers=WORKER_HEADERS,
        json=challenge_payload(workspace_id="workspace-b"),
    )
    assert wrong_workspace.status_code == 403

    challenge = create_challenge(client, workspace_id="workspace-a")
    mismatched = candidate_payload(challenge, profile, source_event_id="wrong-profile")
    mismatched["source_profile_id"] = "other-profile"
    response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=mismatched,
    )
    assert response.status_code == 403
    assert "123456" not in response.text


@pytest.mark.parametrize("channel", ["email", "push_otp"])
def test_email_and_push_otp_profiles_share_one_device(client: TestClient, channel: str):
    token = enroll(client)
    profile = profile_payload(
        profile_id=f"{channel}-profile",
        channel=channel,
        binding_id=f"{channel}-binding",
    )
    register_profile(client, profile)
    challenge = create_challenge(
        client,
        profile_id=profile["source_profile_id"],
        idempotency_key=f"{channel}-challenge",
    )
    payload = candidate_payload(
        challenge,
        profile,
        source_event_id=f"{channel}-source",
        cursor="1:1" if channel == "email" else "1",
        idempotency_key=f"{channel}-candidate",
    )
    submit_candidate(client, token, payload)
    available = wait_for_state(client, challenge["challenge_id"], "available")
    assert available["channel"] == channel


def test_duplicate_candidate_submission_is_idempotent_and_emits_one_event(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    payload = candidate_payload(challenge, profile)
    first = submit_candidate(client, token, payload)
    second = submit_candidate(client, token, payload)
    assert first["state"] == second["state"] == "candidate"
    wait_for_state(client, challenge["challenge_id"], "available")
    events = [event for event in client.app.state.events.published if event["challenge_id"] == challenge["challenge_id"]]
    assert len(events) == 1
    assert all("otp" not in json.dumps(event) for event in events)


def test_latest_ordered_candidate_wins_after_stabilization(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    submit_candidate(
        client,
        token,
        candidate_payload(challenge, profile, otp="111111", source_event_id="old", cursor="1"),
    )
    submit_candidate(
        client,
        token,
        candidate_payload(challenge, profile, otp="222222", source_event_id="new", cursor="2"),
    )
    available = wait_for_state(client, challenge["challenge_id"], "available")
    claim = client.post(
        f"/v2/capabilities/{available['capability_id']}/claim",
        headers=WORKER_HEADERS,
        json={"run_id": "run-1", "worker_id": "worker-1", "idempotency_key": "claim-latest"},
    )
    assert claim.status_code == 200
    assert claim.json()["otp"] == "222222"


def test_distinct_same_otp_events_are_ordered_instead_of_collapsed(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    submit_candidate(
        client,
        token,
        candidate_payload(
            challenge,
            profile,
            otp="333333",
            source_event_id="same-code-old-event",
            cursor="10",
        ),
    )
    submit_candidate(
        client,
        token,
        candidate_payload(
            challenge,
            profile,
            otp="333333",
            source_event_id="same-code-new-event",
            cursor="11",
        ),
    )
    available = wait_for_state(client, challenge["challenge_id"], "available")
    assert available["attempts"][-1]["selected_source_event_id"] == "same-code-new-event"


def test_unreliably_ordered_candidates_fail_closed_as_ambiguous(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    received = datetime.now(UTC)
    for code, event_id in (("111111", "tie-a"), ("222222", "tie-b")):
        payload = candidate_payload(
            challenge,
            profile,
            otp=code,
            source_event_id=event_id,
            cursor=None,
            order_source="observed_at",
            order_value="2026-08-27T10:00:00Z",
            received_at=received,
            idempotency_key=f"candidate-{event_id}",
        )
        submit_candidate(client, token, payload)
    ambiguous = wait_for_state(client, challenge["challenge_id"], "ambiguous")
    assert ambiguous["capability_id"] is None


def test_stale_candidate_is_rejected_even_when_its_cursor_looks_new(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    stale = candidate_payload(
        challenge,
        profile,
        received_at=datetime.now(UTC) - timedelta(seconds=1),
        cursor="1",
    )
    response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=stale,
    )
    assert response.status_code == 422
    assert response.json()["detail"]["state"] == "expired"


def test_resend_supersedes_old_attempt_and_accepts_only_new_delivery(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    first = candidate_payload(challenge, profile, otp="111111", cursor="1")
    submit_candidate(client, token, first)
    retry = client.post(
        f"/v2/challenges/{challenge['challenge_id']}/attempts",
        headers=WORKER_HEADERS,
        json={"reason": "provider_resend", "idempotency_key": "resend-1"},
    )
    assert retry.status_code == 200
    resent = retry.json()
    assert len(resent["attempts"]) == 2
    assert resent["attempts"][0]["state"] == "superseded"
    old_attempt = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=first,
    )
    assert old_attempt.status_code == 409
    new_payload = candidate_payload(
        resent,
        profile,
        otp="222222",
        source_event_id="resend-source",
        cursor="2",
        idempotency_key="resend-candidate",
    )
    submit_candidate(client, token, new_payload)
    assert wait_for_state(client, challenge["challenge_id"], "available")["attempts"][-1]["state"] == "selected"


def test_partitioned_profiles_run_concurrently_but_exclusive_profiles_queue_fifo(client: TestClient):
    token = enroll(client)
    partition_a = profile_payload(
        profile_id="partition-a",
        binding_id="shared-mailbox",
        channel="email",
        routing_mode="partitioned",
        selectors={"mailbox_connection_id": "mailbox-shared", "recipient": "a@example.test", "partition_marker": "ACCOUNT-A"},
    )
    partition_b = profile_payload(
        profile_id="partition-b",
        identity_id="identity-b",
        binding_id="shared-mailbox",
        channel="email",
        routing_mode="partitioned",
        selectors={"mailbox_connection_id": "mailbox-shared", "recipient": "b@example.test", "partition_marker": "ACCOUNT-B"},
    )
    register_profile(client, partition_a)
    register_profile(client, partition_b)
    first = create_challenge(client, profile_id="partition-a", idempotency_key="partition-a-challenge")
    second = create_challenge(client, profile_id="partition-b", run_id="run-b", idempotency_key="partition-b-challenge")
    assert first["state"] == second["state"] == "waiting"

    exclusive = profile_payload(profile_id="exclusive", binding_id="exclusive-binding")
    register_profile(client, exclusive)
    one = create_challenge(client, profile_id="exclusive", idempotency_key="exclusive-one")
    two = create_challenge(client, profile_id="exclusive", run_id="run-two", idempotency_key="exclusive-two")
    assert one["state"] == "waiting"
    assert two["state"] == "queued"
    submit_candidate(client, token, candidate_payload(one, exclusive, source_event_id="exclusive-one-source"))
    available = wait_for_state(client, one["challenge_id"], "available")
    claim = client.post(
        f"/v2/capabilities/{available['capability_id']}/claim",
        headers=WORKER_HEADERS,
        json={"run_id": "run-1", "worker_id": "worker-1", "idempotency_key": "exclusive-claim"},
    ).json()
    consumed = client.post(
        f"/v2/capabilities/{available['capability_id']}/consume",
        headers=WORKER_HEADERS,
        json={"run_id": "run-1", "worker_id": "worker-1", "claim_token": claim["claim_token"], "idempotency_key": "exclusive-consume"},
    )
    assert consumed.status_code == 200
    promoted = wait_for_state(client, two["challenge_id"], "waiting")
    assert promoted["attempts"][0]["attempt_number"] == 1


def test_same_source_event_matching_two_active_challenges_ambiguous(client: TestClient):
    token = enroll(client)
    first_profile = profile_payload(profile_id="profile-a", binding_id="binding-a")
    second_profile = profile_payload(profile_id="profile-b", identity_id="identity-b", binding_id="binding-b")
    register_profile(client, first_profile)
    register_profile(client, second_profile)
    first = create_challenge(client, profile_id="profile-a", idempotency_key="collision-a")
    second = create_challenge(client, profile_id="profile-b", run_id="run-b", idempotency_key="collision-b")
    first_candidate = candidate_payload(first, first_profile, source_event_id="shared-event", cursor="1")
    second_candidate = candidate_payload(second, second_profile, source_event_id="shared-event", cursor="1")
    submit_candidate(client, token, first_candidate)
    response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=second_candidate,
    )
    assert response.status_code == 409
    assert response.json()["detail"]["state"] == "ambiguous"
    assert wait_for_state(client, first["challenge_id"], "ambiguous")["state"] == "ambiguous"


def test_source_identity_mismatch_and_sensitive_errors_are_redacted(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    payload = candidate_payload(challenge, profile, sender="+15550000999", otp="987654")
    response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=payload,
    )
    assert response.status_code == 422
    assert "987654" not in response.text
    assert "source identity" in response.text


def test_candidate_idempotency_key_cannot_change_otp(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    payload = candidate_payload(challenge, profile, idempotency_key="fixed-candidate-key")
    submit_candidate(client, token, payload)
    payload["otp"] = "654321"
    response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=payload,
    )
    assert response.status_code == 409
    assert "654321" not in response.text


def test_missing_delivery_expires_and_retry_is_bounded(client: TestClient):
    token = enroll(client)
    profile = profile_payload()
    register_profile(client, profile)
    challenge = create_challenge(client)
    client.app.state.store.challenges[challenge["challenge_id"]].attempts[0].delivery_deadline = datetime.now(UTC) - timedelta(seconds=1)
    asyncio.run(client.app.state.store.expire_stale())
    expired = client.get(f"/v2/challenges/{challenge['challenge_id']}", headers=WORKER_HEADERS).json()
    assert expired["state"] == "no_delivery"
    retry = client.post(
        f"/v2/challenges/{challenge['challenge_id']}/attempts",
        headers=WORKER_HEADERS,
        json={"reason": "no_delivery", "idempotency_key": "missing-retry"},
    )
    assert retry.status_code == 200
    assert len(retry.json()["attempts"]) == 2
    assert token


def test_ambiguous_report_is_idempotent_and_actionable(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    attempt_id = challenge["attempts"][0]["attempt_id"]
    body = {"attempt_id": attempt_id, "reason": "two OTPs 123456 and 654321", "idempotency_key": "ambiguous-1"}
    first = client.post(
        f"/v2/devices/device-1/challenges/{challenge['challenge_id']}/ambiguous",
        headers={"X-Device-Token": token},
        json=body,
    )
    assert first.status_code == 200
    second = client.post(
        f"/v2/devices/device-1/challenges/{challenge['challenge_id']}/ambiguous",
        headers={"X-Device-Token": token},
        json=body,
    )
    assert second.status_code == 200
    assert second.json()["state"] == "ambiguous"
    exception = client.get(
        f"/v2/challenges/{challenge['challenge_id']}/exception",
        headers=WORKER_HEADERS,
    )
    assert exception.status_code == 200
    assert "fresh" in exception.json()["required_action"]
    assert "123456" not in exception.text


def test_claim_race_allows_one_worker_only(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    submit_candidate(client, token, candidate_payload(challenge, profile))
    available = wait_for_state(client, challenge["challenge_id"], "available")
    capability_id = available["capability_id"]
    store = client.app.state.store

    async def race():
        return await asyncio.gather(
            store.claim(capability_id, "worker-a", "run-1", idempotency_key="race-a"),
            store.claim(capability_id, "worker-b", "run-1", idempotency_key="race-b"),
            return_exceptions=True,
        )

    results = asyncio.run(race())
    successes = [result for result in results if not isinstance(result, Exception)]
    failures = [result for result in results if isinstance(result, StoreError)]
    assert len(successes) == 1
    assert len(failures) == 1


def test_claim_lease_expiry_becomes_delivery_unknown(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    submit_candidate(client, token, candidate_payload(challenge, profile))
    available = wait_for_state(client, challenge["challenge_id"], "available")
    claim = client.post(
        f"/v2/capabilities/{available['capability_id']}/claim",
        headers=WORKER_HEADERS,
        json={"run_id": "run-1", "worker_id": "worker-1", "idempotency_key": "lease-claim"},
    )
    assert claim.status_code == 200
    capability = client.app.state.store.capabilities[available["capability_id"]]
    capability.claim_expires_at = datetime.now(UTC) - timedelta(seconds=1)
    asyncio.run(client.app.state.store.expire_stale())
    state = client.get(f"/v2/challenges/{challenge['challenge_id']}", headers=WORKER_HEADERS).json()
    assert state["state"] == "delivery_unknown"
    assert capability.encrypted_secret == b""


def test_cancel_and_revoke_require_idempotency(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    cancel_body = {"idempotency_key": "cancel-1"}
    first = client.post(
        f"/v2/challenges/{challenge['challenge_id']}/cancel",
        headers=WORKER_HEADERS,
        json=cancel_body,
    )
    assert first.status_code == 200
    repeat = client.post(
        f"/v2/challenges/{challenge['challenge_id']}/cancel",
        headers=WORKER_HEADERS,
        json=cancel_body,
    )
    assert repeat.status_code == 200
    revoked = client.post(
        "/v2/devices/device-1/revoke",
        headers=WORKER_HEADERS,
        json={"idempotency_key": "revoke-1"},
    )
    assert revoked.status_code == 200
    assert client.get(
        "/v2/devices/device-1/pending",
        headers={"X-Device-Token": token},
    ).status_code == 401


def test_websocket_replays_metadata_only_event_and_vm_deduplicates(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    submit_candidate(client, token, candidate_payload(challenge, profile))
    wait_for_state(client, challenge["challenge_id"], "available")
    with client.websocket_connect("/v2/events/run-1", headers=WORKER_HEADERS) as websocket:
        event = websocket.receive_json()
    assert event["event_type"] == "capability.available"
    assert "otp" not in json.dumps(event)
    deduplicator = EventDeduplicator()
    assert deduplicator.accept(event) == event
    assert deduplicator.accept(event) is None
    with client.websocket_connect("/v2/events/run-1?cursor=0", headers=WORKER_HEADERS) as websocket:
        replay = websocket.receive_json()
    assert replay["event_id"] == event["event_id"]


def test_vm_event_consumer_rejects_secret_bearing_or_v1_event():
    event = {
        "event_version": "1",
        "event_id": "event-1",
        "event_type": "capability.available",
        "event_cursor": 1,
        "challenge_id": "challenge-1",
        "capability_id": "capability-1",
        "workspace_id": "workspace-1",
        "run_id": "run-1",
        "source_profile_id": "profile-1",
        "device_id": "device-1",
        "channel": "sms",
        "source_metadata": {},
        "received_at": datetime.now(UTC).isoformat(),
        "expires_at": (datetime.now(UTC) + timedelta(minutes=1)).isoformat(),
        "capability_reference": "capability-1",
        "delivery_status": "available",
        "otp": "123456",
    }
    with pytest.raises(EventContractError):
        EventDeduplicator().accept(event)


def test_profile_readiness_is_reported_per_profile(client: TestClient):
    token = enroll(client)
    sms = profile_payload(profile_id="sms", binding_id="sms-binding")
    email = profile_payload(
        profile_id="email",
        binding_id="email-binding",
        channel="email",
    )
    register_profile(client, sms)
    register_profile(client, email)
    response = client.post(
        "/v2/devices/device-1/heartbeat",
        headers={"X-Device-Token": token},
        json={
            "device_id": "device-1",
            "connectivity": "connected",
            "battery_percent": 80,
            "charging": True,
            "app_version": "test",
            "granted_permissions": {"receive_sms": True},
            "profiles": [
                {"source_profile_id": "sms", "revision": 1, "ready": False, "reason": "SIM unavailable"},
                {"source_profile_id": "email", "revision": 1, "ready": True},
            ],
            "clock_skew_seconds": 0,
            "idempotency_key": "heartbeat-readiness",
        },
    )
    assert response.status_code == 200
    sms_challenge = client.post(
        "/v2/challenges",
        headers=WORKER_HEADERS,
        json=challenge_payload(profile_id="sms", idempotency_key="readiness-sms"),
    )
    assert sms_challenge.status_code == 409
    email_challenge = client.post(
        "/v2/challenges",
        headers=WORKER_HEADERS,
        json=challenge_payload(profile_id="email", idempotency_key="readiness-email"),
    )
    assert email_challenge.status_code == 200


def test_source_cursor_reports_prevent_reuse_and_separate_sms_fallback_order(client: TestClient):
    token = enroll(client)
    profile = profile_payload(
        selectors={
            "package_name": "com.example.sms",
            "signing_certificate_sha256": "a" * 64,
        },
    )
    register_profile(client, profile)

    observed = client.post(
        "/v2/devices/device-1/source-cursors",
        headers={"X-Device-Token": token},
        json={
            "physical_binding_id": "binding-1",
            "channel": "sms",
            "source_cursor": {"kind": "notification", "value": "5", "reliable": True},
            "idempotency_key": "cursor-observed-before-challenge",
        },
    )
    assert observed.status_code == 200, observed.text

    challenge = create_challenge(client)
    attempt = challenge["attempts"][-1]
    assert {value["kind"] for value in attempt["source_baselines"]} >= {"sms", "notification"}

    stale = candidate_payload(
        challenge,
        profile,
        source_event_id="stale-notification",
        cursor="5",
    )
    stale["source_cursor"] = {"kind": "notification", "value": "5", "reliable": True}
    stale["match_facts"]["package_match"] = True
    stale_response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=stale,
    )
    assert stale_response.status_code == 422

    fresh = candidate_payload(
        challenge,
        profile,
        source_event_id="fresh-notification",
        cursor="6",
        otp="654321",
    )
    fresh["source_cursor"] = {"kind": "notification", "value": "6", "reliable": True}
    fresh["match_facts"]["package_match"] = True
    assert submit_candidate(client, token, fresh)["challenge_id"] == challenge["challenge_id"]
    available = wait_for_state(client, challenge["challenge_id"], "available")
    claim = client.post(
        f"/v2/capabilities/{available['capability_id']}/claim",
        headers=WORKER_HEADERS,
        json={
            "run_id": "run-1",
            "worker_id": "worker-1",
            "idempotency_key": "claim-notification-baseline",
        },
    )
    assert claim.status_code == 200
    assert claim.json()["otp"] == "654321"


def test_device_certificate_enrollment_and_rotation():
    authority = CertificateAuthority.from_environment(test_mode=True)
    assert authority is not None
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = base64.b64encode(
        private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode("ascii")
    store = InMemoryStore(
        SecretBuffer(b"1" * 32, b"2" * 32),
        bootstrap_token="one-time-bootstrap",
        certificate_authority=authority,
        assignment_signer=AssignmentSigner.generate(),
        require_mtls=True,
    )
    app = create_app(store=store, test_mode=False)
    with TestClient(app) as client:
        registration = client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": "one-time-bootstrap"},
            json={"device_id": "certificate-device", "csr_pem": csr_pem("certificate-device")},
        )
        assert registration.status_code == 200
        body = registration.json()
        assert body["device_certificate_chain_pem"].count("BEGIN CERTIFICATE") == 2
        leaf = x509.load_pem_x509_certificate(body["device_certificate_chain_pem"].encode("ascii"))
        assert leaf.issuer == authority.certificate.subject
        assert body["device_certificate_fingerprint_sha256"] == leaf.fingerprint(hashes.SHA256()).hex()
        fingerprint = body["device_certificate_fingerprint_sha256"]
        assert store.authenticate_device("certificate-device", body["device_token"], fingerprint).registration.device_id == "certificate-device"
        old_token = body["device_token"]
        rotated_device, rotated_token, _ = asyncio.run(
            store.rotate_device_certificate("certificate-device", public_key, "certificate-rotate")
        )
        assert rotated_device.registration.device_id == "certificate-device"
        assert rotated_token != old_token
        rotated_fingerprint = rotated_device.certificate_fingerprint_sha256
        assert rotated_fingerprint is not None
        assert rotated_fingerprint != fingerprint

        # The old token and old certificate remain a valid pair only during
        # the bounded handoff window.  Mixing credentials from the two pairs
        # must fail closed.
        assert store.authenticate_device("certificate-device", old_token, fingerprint).registration.device_id == "certificate-device"
        assert store.authenticate_device("certificate-device", rotated_token, rotated_fingerprint).registration.device_id == "certificate-device"
        with pytest.raises(StoreError):
            store.authenticate_device("certificate-device", old_token, rotated_fingerprint)
        with pytest.raises(StoreError):
            store.authenticate_device("certificate-device", rotated_token, fingerprint)

        device = store.devices["certificate-device"]
        assert device.previous_credential_expires_at is not None
        assert device.previous_certificate_revoked_at is None
        device.previous_credential_expires_at = utc_now()
        with pytest.raises(StoreError):
            store.authenticate_device("certificate-device", old_token, fingerprint)
        assert device.previous_token_fingerprint is None
        assert device.previous_certificate_revoked_at is not None
        assert store.authenticate_device("certificate-device", rotated_token, rotated_fingerprint).registration.device_id == "certificate-device"


def test_device_certificate_rotation_overlap_survives_snapshot_restore():
    authority = CertificateAuthority.from_environment(test_mode=True)
    assert authority is not None
    secret_buffer = SecretBuffer(b"c" * 32, b"d" * 32)
    signer = AssignmentSigner.generate()

    class SnapshotPostgresStore(PostgresStore):
        async def _persist_state_and_outbox(self, event=None):
            return event

    store = SnapshotPostgresStore(
        "postgresql://unused",
        secret_buffer=secret_buffer,
        bootstrap_token="snapshot-bootstrap",
        certificate_authority=authority,
        assignment_signer=signer,
        require_mtls=True,
    )
    first_public_key = public_key_base64()
    second_public_key = public_key_base64()
    device, old_token, old_certificate = asyncio.run(
        InMemoryStore.register_device(
            store,
            DeviceRegistration(device_id="snapshot-rotation-device", public_key_base64=first_public_key),
            supplied_bootstrap_token="snapshot-bootstrap",
        )
    )
    rotated_device, new_token, new_certificate = asyncio.run(
        InMemoryStore.rotate_device_certificate(
            store,
            "snapshot-rotation-device",
            second_public_key,
            "snapshot-rotation",
        )
    )
    assert rotated_device.previous_credential_expires_at is not None
    assert rotated_device.previous_credential_expires_at > utc_now()
    snapshot = store._snapshot()
    restored = SnapshotPostgresStore(
        "postgresql://unused",
        secret_buffer=secret_buffer,
        certificate_authority=authority,
        assignment_signer=signer,
        require_mtls=True,
    )
    restored._restore(snapshot)
    restored_device = restored.devices["snapshot-rotation-device"]
    assert restored_device.previous_certificate_fingerprint_sha256 == old_certificate.fingerprint_sha256
    assert restored_device.previous_credential_expires_at is not None
    assert restored.authenticate_device(
        "snapshot-rotation-device",
        old_token,
        old_certificate.fingerprint_sha256,
    ).registration.device_id == "snapshot-rotation-device"
    assert restored.authenticate_device(
        "snapshot-rotation-device",
        new_token,
        new_certificate.fingerprint_sha256,
    ).registration.device_id == "snapshot-rotation-device"
    assert DEVICE_CERTIFICATE_ROTATION_OVERLAP_SECONDS == 60


def test_bootstrap_token_is_one_use_and_not_in_device_state():
    store = InMemoryStore(
        SecretBuffer(b"1" * 32, b"2" * 32),
        bootstrap_token="one-time-bootstrap",
        assignment_signer=AssignmentSigner.generate(),
    )
    with TestClient(create_app(store=store, test_mode=True)) as client:
        payload = {"device_id": "bootstrap-device", "csr_pem": csr_pem("bootstrap-device")}
        first = client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": "one-time-bootstrap"},
            json=payload,
        )
        assert first.status_code == 200
        second = client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": "one-time-bootstrap"},
            json={"device_id": "another-device", "csr_pem": csr_pem("another-device")},
        )
        assert second.status_code == 401
        assert store.devices["bootstrap-device"].token != "one-time-bootstrap"
        assert store.devices["bootstrap-device"].token_fingerprint != "one-time-bootstrap"


def test_client_certificate_forwarding_requires_trusted_proxy():
    fingerprint = "a" * 64
    scope = {
        "client": ("127.0.0.1", 8000),
        "headers": [(b"x-client-certificate-sha256", fingerprint.encode("ascii"))],
    }
    assert client_certificate_fingerprint(scope) is None


def test_event_contract_requires_exact_redacted_metadata():
    event = {
        "event_version": "2",
        "event_id": "event-1",
        "event_type": "capability.available",
        "event_cursor": 1,
        "challenge_id": "challenge-1",
        "capability_id": "capability-1",
        "workspace_id": "workspace-1",
        "run_id": "run-1",
        "source_profile_id": "profile-1",
        "device_id": "device-1",
        "channel": "sms",
        "source_metadata": {
            "source_fingerprint": "a" * 64,
            "source_profile_id": "profile-1",
            "sender_present": True,
            "recipient_present": False,
            "package_present": False,
            "provider_attempt_present": False,
            "order_source": "source_cursor",
        },
        "received_at": datetime.now(UTC).isoformat(),
        "expires_at": (datetime.now(UTC) + timedelta(minutes=1)).isoformat(),
        "capability_reference": "capability-1",
        "delivery_status": "available",
    }
    assert EventDeduplicator().accept(event) == event
    with pytest.raises(EventContractError):
        EventDeduplicator().accept({**event, "source_metadata": {**event["source_metadata"], "body": "secret"}})


def test_retry_from_available_invalidates_old_capability_and_uses_a_fresh_attempt(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    submit_candidate(client, token, candidate_payload(challenge, profile, cursor="1"))
    available = wait_for_state(client, challenge["challenge_id"], "available")
    old_capability_id = available["capability_id"]

    retry = client.post(
        f"/v2/challenges/{challenge['challenge_id']}/attempts",
        headers=WORKER_HEADERS,
        json={"reason": "rejected", "idempotency_key": "available-retry"},
    )
    assert retry.status_code == 200, retry.text
    retried = retry.json()
    assert retried["state"] == "waiting"
    assert len(retried["attempts"]) == 2
    assert retried["attempts"][0]["state"] == "superseded"
    old_capability = client.app.state.store.capabilities[old_capability_id]
    assert old_capability.state is CapabilityState.INVALIDATED
    assert old_capability.encrypted_secret == b""

    submit_candidate(
        client,
        token,
        candidate_payload(
            retried,
            profile,
            otp="654321",
            source_event_id="available-retry-source",
            cursor="2",
            idempotency_key="available-retry-candidate",
        ),
    )
    fresh = wait_for_state(client, challenge["challenge_id"], "available")
    assert fresh["capability_id"] != old_capability_id


def test_queued_retry_is_rejected_until_the_challenge_owns_its_slot(client: TestClient):
    token, profile = ready_sms(client)
    first = create_challenge(client, idempotency_key="queue-first")
    second = create_challenge(client, run_id="run-2", idempotency_key="queue-second")
    assert second["state"] == "queued"

    retry = client.post(
        f"/v2/challenges/{second['challenge_id']}/attempts",
        headers=WORKER_HEADERS,
        json={"reason": "provider_resend", "idempotency_key": "queued-retry"},
    )
    assert retry.status_code == 409
    assert retry.json()["detail"]["state"] == "queued"

    submit_candidate(client, token, candidate_payload(first, profile, source_event_id="queue-first-source"))
    available = wait_for_state(client, first["challenge_id"], "available")
    claim = client.post(
        f"/v2/capabilities/{available['capability_id']}/claim",
        headers=WORKER_HEADERS,
        json={"run_id": "run-1", "worker_id": "worker-1", "idempotency_key": "queue-first-claim"},
    ).json()
    consumed = client.post(
        f"/v2/capabilities/{available['capability_id']}/consume",
        headers=WORKER_HEADERS,
        json={
            "run_id": "run-1",
            "worker_id": "worker-1",
            "claim_token": claim["claim_token"],
            "idempotency_key": "queue-first-consume",
        },
    )
    assert consumed.status_code == 200
    promoted = wait_for_state(client, second["challenge_id"], "waiting")
    assert len(promoted["attempts"]) == 1


def test_strict_enrollment_tokens_enforce_scope_expiry_rate_limit_and_one_use():
    enrollment_key = b"e" * 32
    secret_buffer = SecretBuffer(b"1" * 32, b"2" * 32)
    scoped = issue_enrollment_token("strict-device", enrollment_key, lifetime_seconds=60)
    store = InMemoryStore(
        secret_buffer,
        bootstrap_token=scoped,
        strict_enrollment_tokens=True,
        enrollment_token_key=enrollment_key,
        assignment_signer=AssignmentSigner.generate(),
    )
    with TestClient(create_app(store=store, test_mode=True)) as client:
        wrong_scope = client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": scoped},
            json={"device_id": "other-device", "csr_pem": csr_pem("other-device")},
        )
        assert wrong_scope.status_code == 401
        enrolled = client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": scoped},
            json={"device_id": "strict-device", "csr_pem": csr_pem("strict-device")},
        )
        assert enrolled.status_code == 200
        replay = client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": scoped},
            json={"device_id": "strict-device-2", "csr_pem": csr_pem("strict-device-2")},
        )
        assert replay.status_code == 401

    expired = issue_enrollment_token(
        "expired-device",
        enrollment_key,
        issued_at=datetime.now(UTC) - timedelta(seconds=120),
        lifetime_seconds=60,
    )
    expired_store = InMemoryStore(
        SecretBuffer(b"3" * 32, b"4" * 32),
        bootstrap_token=expired,
        strict_enrollment_tokens=True,
        enrollment_token_key=enrollment_key,
        assignment_signer=AssignmentSigner.generate(),
    )
    with TestClient(create_app(store=expired_store, test_mode=True)) as client:
        response = client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": expired},
            json={"device_id": "expired-device", "csr_pem": csr_pem("expired-device")},
        )
        assert response.status_code == 401

    rate_store = InMemoryStore(
        SecretBuffer(b"5" * 32, b"6" * 32),
        bootstrap_token="configured-bootstrap",
        strict_enrollment_tokens=True,
        enrollment_token_key=enrollment_key,
        assignment_signer=AssignmentSigner.generate(),
    )
    with TestClient(create_app(store=rate_store, test_mode=True)) as client:
        for _ in range(5):
            response = client.post(
                "/v2/devices/enroll",
                headers={"X-Enrollment-Token": "invalid-token"},
                json={"device_id": "rate-device", "csr_pem": csr_pem("rate-device")},
            )
            assert response.status_code == 401
        limited = client.post(
            "/v2/devices/enroll",
            headers={"X-Enrollment-Token": "invalid-token"},
            json={"device_id": "rate-device", "csr_pem": csr_pem("rate-device")},
        )
        assert limited.status_code == 429


def test_candidate_source_expiry_and_exact_recipient_matching_are_fail_closed(client: TestClient):
    token = enroll(client)
    profile = profile_payload(
        profile_id="email-recipient",
        channel="email",
        binding_id="email-binding",
        selectors={"mailbox_connection_id": "mailbox-1", "recipient": "account@example.test"},
    )
    register_profile(client, profile)
    challenge = create_challenge(client, profile_id=profile["source_profile_id"], idempotency_key="email-recipient-challenge")

    wrong_recipient = candidate_payload(
        challenge,
        profile,
        source_event_id="wrong-recipient",
        cursor="1:1",
        recipient="other@example.test",
    )
    response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=wrong_recipient,
    )
    assert response.status_code == 422
    assert response.json()["detail"]["state"] == "rejected"
    assert "123456" not in response.text

    expired = candidate_payload(
        challenge,
        profile,
        source_event_id="expired-source",
        cursor="1:2",
        source_expires_at=datetime.now(UTC) - timedelta(seconds=1),
    )
    response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=expired,
    )
    assert response.status_code == 422
    assert response.json()["detail"]["state"] == "expired"

    beyond_retention = candidate_payload(
        challenge,
        profile,
        source_event_id="long-lived-source",
        cursor="1:3",
        source_expires_at=datetime.now(UTC) + timedelta(seconds=profile["timing"]["source_retention_seconds"] + 1),
    )
    response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=beyond_retention,
    )
    assert response.status_code == 422
    assert response.json()["detail"]["state"] == "expired"


def test_email_alias_in_recipient_headers_routes_and_stripped_alias_is_rejected(client: TestClient):
    token = enroll(client)
    profile = profile_payload(
        profile_id="email-alias",
        channel="email",
        binding_id="email-alias-binding",
        selectors={"mailbox_connection_id": "mailbox-1", "recipient": "alias@example.test"},
    )
    register_profile(client, profile)
    challenge = create_challenge(
        client,
        profile_id=profile["source_profile_id"],
        idempotency_key="email-alias-challenge",
    )

    stripped = candidate_payload(
        challenge,
        profile,
        source_event_id="stripped-alias",
        cursor="1:1",
        recipient="other@example.test",
        recipient_addresses=["other@example.test"],
    )
    rejected = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=stripped,
    )
    assert rejected.status_code == 422

    forwarded = candidate_payload(
        challenge,
        profile,
        source_event_id="forwarded-alias",
        cursor="1:2",
        recipient="other@example.test",
        recipient_addresses=["other@example.test", "alias@example.test"],
    )
    submit_candidate(client, token, forwarded)
    assert wait_for_state(client, challenge["challenge_id"], "available")["state"] == "available"


def test_same_source_event_can_retry_with_a_new_transport_idempotency_key(client: TestClient):
    token, profile = ready_sms(client)
    challenge = create_challenge(client)
    first = candidate_payload(challenge, profile, idempotency_key="source-transport-one")
    submit_candidate(client, token, first)
    second = dict(first)
    second["idempotency_key"] = "source-transport-two"
    response = client.post(
        "/v2/devices/device-1/candidates",
        headers={"X-Device-Token": token},
        json=second,
    )
    assert response.status_code == 200
    assert response.json()["state"] == "candidate"
    stored = client.app.state.store.challenges[challenge["challenge_id"]]
    assert len(stored.attempts[0].candidates) == 1
    wait_for_state(client, challenge["challenge_id"], "available")
    events = [event for event in client.app.state.events.published if event["challenge_id"] == challenge["challenge_id"]]
    assert len(events) == 1


def test_imap_uidvalidity_change_makes_competing_candidates_ambiguous(client: TestClient):
    token = enroll(client)
    profile = profile_payload(
        profile_id="uidvalidity-profile",
        channel="email",
        binding_id="uidvalidity-binding",
        selectors={"mailbox_connection_id": "mailbox-1"},
    )
    register_profile(client, profile)
    challenge = create_challenge(
        client,
        profile_id=profile["source_profile_id"],
        idempotency_key="uidvalidity-challenge",
    )
    submit_candidate(
        client,
        token,
        candidate_payload(
            challenge,
            profile,
            otp="111111",
            source_event_id="uid-a",
            cursor="validity-a:1",
        ),
    )
    submit_candidate(
        client,
        token,
        candidate_payload(
            challenge,
            profile,
            otp="222222",
            source_event_id="uid-b",
            cursor="validity-b:2",
        ),
    )
    ambiguous = wait_for_state(client, challenge["challenge_id"], "ambiguous")
    assert ambiguous["capability_id"] is None


def test_device_stream_accepts_v2_heartbeat_envelope_and_rejects_legacy_version(client: TestClient):
    token, _ = ready_sms(client)
    with client.websocket_connect(
        "/v2/device/stream?device_id=device-1",
        headers={"X-Device-Token": token},
    ) as websocket:
        assert websocket.receive_json()["event_type"] == "device.connected"
        websocket.send_json(
            {
                "event_version": "2",
                "event_type": "device.hello",
                "device_id": "device-1",
            },
        )
        assert websocket.receive_json()["event_type"] == "device.hello.accepted"
        websocket.send_json(
            {
                "event_version": "2",
                "event_type": "device.heartbeat",
                "device_id": "device-1",
                "connectivity": "connected",
                "battery_percent": 80,
                "charging": True,
                "app_version": "test",
                "granted_permissions": {"receive_sms": True},
                "profiles": [],
                "clock_skew_seconds": 0,
                "idempotency_key": "stream-heartbeat",
            },
        )
        assert websocket.receive_json()["event_type"] == "device.heartbeat.accepted"
        websocket.send_json({"event_version": "1", "event_type": "device.hello", "device_id": "device-1"})
        legacy = websocket.receive_json()
        assert legacy["event_type"] == "device.error"
        assert legacy["reason"] == "unsupported event version"


def test_event_bus_signals_resynchronization_when_memory_replay_is_truncated():
    bus = EventBus()

    def event(index: int) -> CapabilityAvailableEvent:
        return CapabilityAvailableEvent(
            event_id=f"event-{index}",
            event_cursor=1,
            challenge_id=f"challenge-{index}",
            capability_id=f"capability-{index}",
            workspace_id="workspace-1",
            run_id="run-replay",
            source_profile_id="profile-1",
            device_id="device-1",
            channel=Channel.SMS,
            source_metadata={
                "source_fingerprint": "a" * 64,
                "source_profile_id": "profile-1",
                "sender_present": True,
                "recipient_present": False,
                "package_present": False,
                "provider_attempt_present": False,
                "order_source": "source_cursor",
            },
            received_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(minutes=1),
            capability_reference=f"capability-{index}",
            delivery_status="available",
        )

    async def publish_and_subscribe():
        for index in range(1001):
            await bus.publish(event(index))
        return await bus.subscribe("run-replay", after_cursor=0)

    _, replay = asyncio.run(publish_and_subscribe())
    assert replay[0]["event_type"] == "events.resync_required"
    assert replay[1]["event_cursor"] == 2
    assert all("otp" not in json.dumps(value) for value in replay[1:])


def test_postgres_snapshot_restores_device_token_and_recovers_inflight_claim():
    class SnapshotPostgresStore(PostgresStore):
        async def _persist_state_and_outbox(self, event=None):
            return event

    secret_buffer = SecretBuffer(b"7" * 32, b"8" * 32)
    signer = AssignmentSigner.generate()
    store = SnapshotPostgresStore("postgresql://unused", secret_buffer=secret_buffer, assignment_signer=signer)

    async def create_claim():
        device, device_token, _ = await InMemoryStore.register_device(
            store,
            DeviceRegistration(device_id="persisted-device"),
        )
        profile = SourceProfile.model_validate(
            profile_payload(profile_id="persisted-profile", device_id=device.registration.device_id),
        )
        await InMemoryStore.register_profile(
            store,
            ProfileRegistration(
                profile=profile,
                assignment_signature="control-plane-proof-123456",
                idempotency_key="persisted-profile-key",
            ),
        )
        request = ChallengeRequest.model_validate(
            challenge_payload(profile_id=profile.source_profile_id, idempotency_key="persisted-challenge-key"),
        )
        challenge = await InMemoryStore.create_challenge(store, request)
        challenge_wire = {
            "challenge_id": challenge.challenge_id,
            "attempts": [{"attempt_id": challenge.attempts[0].attempt_id}],
        }
        candidate = CandidateSubmission.model_validate(
            candidate_payload(challenge_wire, profile.model_dump(mode="json")),
        )
        await InMemoryStore.submit_candidate(store, candidate, device.registration.device_id)
        await asyncio.sleep(profile.timing.quiet_period_seconds + 0.2)
        capability_id = store.challenges[challenge.challenge_id].capability_id
        assert capability_id is not None
        _, claim_token, _ = await InMemoryStore.claim(
            store,
            capability_id,
            "worker-1",
            "run-1",
            idempotency_key="persisted-claim-key",
        )
        return device_token, challenge.challenge_id, capability_id, claim_token

    device_token, challenge_id, capability_id, claim_token = asyncio.run(create_claim())
    snapshot = store._snapshot()
    serialized = json.dumps(snapshot)
    assert "123456" not in serialized
    assert claim_token not in serialized

    restored = SnapshotPostgresStore("postgresql://unused", secret_buffer=secret_buffer, assignment_signer=signer)
    restored._restore(snapshot, recover_claims=True)
    assert restored.devices["persisted-device"].token == device_token
    assert restored.capabilities[capability_id].state is CapabilityState.DELIVERY_UNKNOWN
    assert restored.capabilities[capability_id].encrypted_secret == b""
    assert restored.challenges[challenge_id].state is CapabilityState.DELIVERY_UNKNOWN


def test_postgres_background_settlement_persists_terminal_no_delivery_transition():
    class ProbePostgresStore(PostgresStore):
        def __init__(self):
            super().__init__("postgresql://unused", secret_buffer=SecretBuffer(b"9" * 32, b"a" * 32))
            self.persist_calls = 0

        async def _persist_state_and_outbox(self, event=None):
            self.persist_calls += 1
            return event

    store = ProbePostgresStore()
    asyncio.run(store._after_attempt_settled(None))
    assert store.persist_calls == 1
