from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Awaitable, Callable

from .certificates import (
    AssignmentSigner,
    CertificateAuthority,
    IssuedDeviceCertificate,
    assignment_signing_payload,
)
from .models import (
    AttemptState,
    AuthenticationVerification,
    CapabilityAvailableEvent,
    CapabilityState,
    CandidateSubmission,
    ChallengeRequest,
    ChallengeView,
    Channel,
    CoverageRecord,
    DeliveryAttemptView,
    DeviceHeartbeat,
    DeviceRegistration,
    ExceptionView,
    OrderSource,
    PhysicalBinding,
    ProfileAssignment,
    ProfileReadiness,
    ProfileRegistration,
    RoutingMode,
    SourceCursor,
    SourceCursorReport,
    SourceProfile,
)
from .security import (
    ENROLLMENT_TOKEN_MAX_LIFETIME_SECONDS,
    SecretBuffer,
    validate_enrollment_token,
)


CLAIM_LEASE_SECONDS = 30
CLAIM_SAFETY_MARGIN_SECONDS = 5
QUIET_PERIOD_SECONDS = 5
FUTURE_TIMESTAMP_TOLERANCE_SECONDS = 5
# A rotation must give an already-running client enough time to receive and
# persist the replacement credential, but an old credential must never remain
# a durable second login path.  The overlap is intentionally short and is
# enforced against both the previous token and its matching certificate.
DEVICE_CERTIFICATE_ROTATION_OVERLAP_SECONDS = 60

ACTIVE_CHALLENGE_STATES = {
    CapabilityState.REQUESTED,
    CapabilityState.QUEUED,
    CapabilityState.ROUTED,
    CapabilityState.WAITING,
    CapabilityState.CANDIDATE,
    CapabilityState.AVAILABLE,
    CapabilityState.CLAIMED,
}

RETRYABLE_CHALLENGE_STATES = {
    CapabilityState.ROUTED,
    CapabilityState.WAITING,
    CapabilityState.CANDIDATE,
    CapabilityState.AVAILABLE,
    CapabilityState.REJECTED,
    CapabilityState.NO_DELIVERY,
    CapabilityState.DEVICE_UNAVAILABLE,
}

FINAL_CHALLENGE_STATES = {
    CapabilityState.CONSUMED,
    CapabilityState.REJECTED,
    CapabilityState.AMBIGUOUS,
    CapabilityState.NO_DELIVERY,
    CapabilityState.EXPIRED,
    CapabilityState.DEVICE_UNAVAILABLE,
    CapabilityState.DELIVERY_UNKNOWN,
    CapabilityState.INVALIDATED,
    CapabilityState.CANCELLED,
}

EXCEPTION_ACTIONS = {
    CapabilityState.REQUESTED: "Wait for the gateway to route the challenge.",
    CapabilityState.QUEUED: "Wait for the collision-domain slot or cancel the queued challenge.",
    CapabilityState.ROUTED: "Start the OTP request only after the gateway reports the attempt.",
    CapabilityState.WAITING: "Wait for a uniquely matching source event or inspect source readiness.",
    CapabilityState.CANDIDATE: "Wait for candidate stabilization and authoritative selection.",
    CapabilityState.AVAILABLE: "Claim the capability with the authorized worker before expiry.",
    CapabilityState.CLAIMED: "Complete authentication and finalize the claim before its lease expires.",
    CapabilityState.REJECTED: "Inspect the target response and request a fresh delivery attempt.",
    CapabilityState.AMBIGUOUS: "Resolve source identity or ordering ambiguity and request a fresh challenge.",
    CapabilityState.NO_DELIVERY: "Request a bounded retry or a fresh challenge.",
    CapabilityState.EXPIRED: "Request a fresh challenge; stale source material cannot be reused.",
    CapabilityState.DEVICE_UNAVAILABLE: "Restore the assigned profile readiness or route to another authorized device.",
    CapabilityState.DELIVERY_UNKNOWN: "Treat delivery as unknown and request a fresh challenge.",
    CapabilityState.INVALIDATED: "Restore the profile/device assignment and request a fresh challenge.",
    CapabilityState.CANCELLED: "Request a new challenge if authentication is still required.",
    CapabilityState.CONSUMED: "No exception; perform independent post-authentication verification.",
}


def utc_now() -> datetime:
    return datetime.now(UTC)


def require_aware(value: datetime, field_name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise StoreError(422, f"{field_name} must include a timezone")


def _channel_cursor_kind(channel: Channel) -> str:
    return {
        Channel.SMS: "sms",
        Channel.EMAIL: "imap",
        Channel.PUSH_OTP: "notification",
    }[channel]


@dataclass
class Device:
    registration: DeviceRegistration
    token: str
    token_fingerprint: str | None = None
    ready: bool = True
    revoked: bool = False
    last_heartbeat: DeviceHeartbeat | None = None
    certificate_chain_pem: str | None = None
    certificate_serial: str | None = None
    certificate_fingerprint_sha256: str | None = None
    certificate_expires_at: datetime | None = None
    # During certificate rotation, retain only non-secret fingerprints and
    # certificate metadata for the immediately preceding credential pair.
    # The pair is accepted only until previous_credential_expires_at and is
    # then marked revoked.  No prior private key or certificate chain is
    # retained here.
    previous_token_fingerprint: str | None = None
    previous_certificate_serial: str | None = None
    previous_certificate_fingerprint_sha256: str | None = None
    previous_certificate_expires_at: datetime | None = None
    previous_credential_expires_at: datetime | None = None
    previous_certificate_revoked_at: datetime | None = None
    profile_readiness: dict[str, ProfileReadiness] = field(default_factory=dict)


@dataclass
class CandidateRecord:
    candidate: CandidateSubmission
    ingestion_sequence: int
    ingested_at: datetime


@dataclass
class DeliveryAttempt:
    attempt_id: str
    attempt_number: int
    state: AttemptState
    requested_at: datetime
    delivery_deadline: datetime
    source_baseline: SourceCursor
    # SMS can be represented by two independent provider streams: direct
    # inbox rows and an allowlisted SMS-app notification fallback.  Keep a
    # baseline for each cursor kind so one stream cannot make the other
    # permanently unorderable.
    source_baselines: list[SourceCursor] = field(default_factory=list)
    supersedes_attempt_id: str | None = None
    candidates: list[CandidateRecord] = field(default_factory=list)
    last_candidate_at: datetime | None = None
    selected_source_event_id: str | None = None


@dataclass
class Capability:
    capability_id: str
    challenge_id: str
    source_profile_id: str
    device_id: str
    source_metadata: dict[str, Any]
    received_at: datetime
    expires_at: datetime
    encrypted_secret: bytes
    fingerprint: str
    state: CapabilityState = CapabilityState.AVAILABLE
    claim_owner: str | None = None
    claim_token: str | None = None
    claim_token_fingerprint: str | None = None
    claim_expires_at: datetime | None = None
    consumed_at: datetime | None = None
    finalized_claim_fingerprint: str | None = None
    finalized_worker_id: str | None = None
    finalized_run_id: str | None = None


@dataclass
class Challenge:
    request: ChallengeRequest
    challenge_id: str
    device_id: str | None
    state: CapabilityState
    issued_at: datetime
    expires_at: datetime
    attempts: list[DeliveryAttempt] = field(default_factory=list)
    capability_id: str | None = None
    source_metadata: dict[str, Any] = field(default_factory=dict)
    claim_owner: str | None = None
    claim_expires_at: datetime | None = None
    pending_supersedes_attempt_id: str | None = None
    audit_reference: str = field(default_factory=lambda: f"audit_{secrets.token_urlsafe(16)}")


class StoreError(Exception):
    def __init__(self, status_code: int, detail: str, state: CapabilityState | None = None):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.state = state


class InMemoryStore:
    """Authoritative deterministic harness store.

    Production uses the PostgresStore adapter. This class deliberately remains
    useful for isolated tests and fake-source injection only.
    """

    def __init__(
        self,
        secret_buffer: SecretBuffer | None = None,
        bootstrap_token: str | None = None,
        certificate_authority: CertificateAuthority | None = None,
        assignment_signer: AssignmentSigner | None = None,
        require_mtls: bool = False,
        strict_enrollment_tokens: bool = False,
        enrollment_token_key: bytes | None = None,
    ):
        self.secret_buffer = secret_buffer or SecretBuffer.create_for_harness()
        # Keep only a keyed fingerprint of the configured one-use token.  A
        # strict deployment additionally verifies its signed device scope and
        # ten-minute expiry before comparing this fingerprint.
        self.bootstrap_token_fingerprint = (
            self.secret_buffer.fingerprint(bootstrap_token) if bootstrap_token else None
        )
        self.strict_enrollment_tokens = strict_enrollment_tokens
        self.enrollment_token_key = enrollment_token_key or self.secret_buffer.fingerprint_key
        self.certificate_authority = certificate_authority
        self.assignment_signer = assignment_signer or AssignmentSigner.generate()
        self.require_mtls = require_mtls
        self.used_bootstrap_fingerprints: set[str] = set()
        self.bootstrap_device_id: str | None = None
        self.bootstrap_issued_at = utc_now()
        self.enrollment_failure_counts: dict[str, int] = defaultdict(int)
        self.devices: dict[str, Device] = {}
        self.workspaces: dict[str, bool] = {}
        self.identities: dict[str, str] = {}
        self.profiles: dict[str, SourceProfile] = {}
        self.assignments: dict[str, ProfileAssignment] = {}
        self.bindings: dict[str, PhysicalBinding] = {}
        self.challenges: dict[str, Challenge] = {}
        self.capabilities: dict[str, Capability] = {}
        self.idempotency: dict[str, str] = {}
        self.retry_idempotency: dict[str, str] = {}
        self.retry_idempotency_fingerprints: dict[str, str] = {}
        self.candidate_idempotency: dict[str, str] = {}
        self.candidate_idempotency_fingerprints: dict[str, str] = {}
        self.rotation_idempotency: dict[str, tuple[str, str, IssuedDeviceCertificate]] = {}
        self.heartbeat_idempotency: dict[str, str] = {}
        self.profile_idempotency: dict[str, str] = {}
        self.profile_idempotency_fingerprints: dict[str, str] = {}
        self.claim_idempotency: dict[str, dict[str, str]] = {}
        self.finalize_idempotency: dict[str, str] = {}
        self.verification_idempotency: dict[str, str] = {}
        self.ambiguity_idempotency: dict[str, str] = {}
        self.cancel_idempotency: dict[str, str] = {}
        self.revoke_idempotency: dict[str, str] = {}
        self.active_slots: dict[str, str] = {}
        self.queued_slots: dict[str, deque[str]] = defaultdict(deque)
        self.source_event_routes: dict[str, set[str]] = defaultdict(set)
        self.source_event_fingerprints: dict[str, str] = {}
        self.source_sequence: dict[str, int] = defaultdict(int)
        self.source_high_water: dict[str, SourceCursor] = {}
        self.source_cursor_idempotency: dict[str, str] = {}
        self.ingestion_sequence = 0
        self.coverage: dict[str, CoverageRecord] = {}
        self.lock = asyncio.Lock()
        self.candidate_tasks: dict[str, asyncio.Task[None]] = {}
        self.on_capability_available: Callable[[Capability], Awaitable[None]] | None = None
        self.on_challenge_routed: Callable[[Challenge], Awaitable[None]] | None = None

    async def _after_capability_available(self, capability: Capability) -> None:
        callback = self.on_capability_available
        if callback is not None:
            await callback(capability)

    async def _after_attempt_settled(self, challenge: Challenge) -> None:
        """Hook for durable stores after a terminal attempt transition."""
        return None

    @asynccontextmanager
    async def _settlement_guard(self):
        """Serialize one settlement mutation with a durable-store commit.

        The in-memory harness has no extra guard.  PostgresStore overrides it
        so a background candidate-settlement task cannot be interleaved with
        a request that restores the shared snapshot.
        """
        yield

    async def _persist_settlement(
        self,
        challenge: Challenge,
        capability: Capability | None,
    ) -> None:
        """Persist a terminal settlement while ``_settlement_guard`` is held."""
        return None

    def _schedule_key(self, profile: SourceProfile) -> str:
        """Return the authoritative slot for a profile.

        A slot is calculated against *all* profiles on the physical binding.
        This is important when an exclusive profile is added after a
        partitioned profile: treating the two configuration values as
        unrelated would allow indistinguishable deliveries to run together.
        The control plane normally supplies the collision-domain ID, while
        this computation provides a defensive harness implementation of the
        same rule.
        """
        siblings = [
            value
            for value in self.profiles.values()
            if value.physical_binding_id == profile.physical_binding_id and value.enabled
        ]
        if profile.routing_mode is RoutingMode.EXCLUSIVE or any(
            value.routing_mode is RoutingMode.EXCLUSIVE for value in siblings
        ):
            return f"{profile.physical_binding_id}:exclusive"
        partition = self._partition_value(profile)
        if not partition:
            return f"{profile.physical_binding_id}:exclusive"
        # Equal partition values are indistinguishable even when two profiles
        # claim to be partitioned.  They therefore share an exclusive slot.
        sibling_partitions = {
            self._partition_value(value)
            for value in siblings
            if value.source_profile_id != profile.source_profile_id
        }
        if partition in sibling_partitions:
            return f"{profile.physical_binding_id}:exclusive"
        digest = hashlib.sha256(
            f"{profile.collision_domain_id}\x1f{partition.strip().casefold()}".encode()
        ).hexdigest()[:32]
        return f"{profile.physical_binding_id}:partition:{digest}"

    @staticmethod
    def _partition_value(profile: SourceProfile) -> str | None:
        selectors = profile.selectors
        # A single exact selector is the only partition key that can be
        # reasoned about without seeing raw source content.  If several
        # independent selectors are declared, the profile remains exclusive
        # unless the control plane gives it a dedicated partition marker.
        values = [
            value
            for value in (
                selectors.partition_marker,
                selectors.recipient,
                selectors.delivered_to,
                selectors.original_recipient,
                selectors.subject_marker,
                selectors.body_marker,
                selectors.provider_attempt_id,
            )
            if value
        ]
        if selectors.partition_marker:
            return selectors.partition_marker
        return values[0] if len(values) == 1 else None

    def _profile_for_challenge(self, challenge: Challenge) -> SourceProfile:
        profile = self.profiles.get(challenge.request.source_profile_id)
        if profile is None:
            raise StoreError(409, "source profile is no longer available", CapabilityState.INVALIDATED)
        return profile

    def _active_attempt(self, challenge: Challenge) -> DeliveryAttempt | None:
        for attempt in reversed(challenge.attempts):
            if attempt.state in {AttemptState.OPEN, AttemptState.CANDIDATE}:
                return attempt
        return None

    @staticmethod
    def _source_cursor_key(physical_binding_id: str, kind: str) -> str:
        return f"{physical_binding_id}\x00{kind}"

    @staticmethod
    def _source_cursor_kinds(channel: Channel) -> tuple[str, ...]:
        # SMS has two representations on the device.  They must have
        # independent high-water marks because a notification observation is
        # not numerically comparable with an SMS-provider row ID.
        if channel is Channel.SMS:
            return ("sms", "notification", "local")
        if channel is Channel.EMAIL:
            return ("imap", "local")
        return ("notification", "local")

    def _stored_source_cursor(self, physical_binding_id: str, kind: str) -> SourceCursor | None:
        value = self.source_high_water.get(self._source_cursor_key(physical_binding_id, kind))
        if value is not None:
            return value
        # Adopt the pre-multi-baseline representation used by the first v2
        # implementation.  This keeps an existing snapshot safe during the
        # in-process migration to keyed cursors.
        legacy = self.source_high_water.get(physical_binding_id)
        return legacy if legacy is not None and legacy.kind == kind else None

    def _current_source_cursors(self, profile: SourceProfile) -> list[SourceCursor]:
        binding_id = profile.physical_binding_id
        result: list[SourceCursor] = []
        for kind in self._source_cursor_kinds(profile.channel):
            existing = self._stored_source_cursor(binding_id, kind)
            if existing is not None:
                result.append(existing)
                continue
            if kind == "imap":
                result.append(SourceCursor(kind=kind, value="uninitialized", reliable=False))
            else:
                result.append(SourceCursor(kind=kind, value="0", reliable=True))
        return result

    def _current_source_cursor(self, profile: SourceProfile) -> SourceCursor:
        """Backward-compatible primary baseline for old clients/views."""
        return self._current_source_cursors(profile)[0]

    @staticmethod
    def _attempt_baselines(attempt: DeliveryAttempt) -> list[SourceCursor]:
        return attempt.source_baselines or [attempt.source_baseline]

    def _baseline_for_candidate(
        self,
        attempt: DeliveryAttempt,
        candidate: SourceCursor,
    ) -> SourceCursor | None:
        return next(
            (baseline for baseline in self._attempt_baselines(attempt) if baseline.kind == candidate.kind),
            None,
        )

    @staticmethod
    def _cursor_after(candidate: SourceCursor, baseline: SourceCursor) -> bool | None:
        """Compare source cursors, returning None when ordering is unknown."""
        if candidate.kind != baseline.kind:
            return None
        if not candidate.reliable:
            return None
        if not baseline.reliable:
            return True if baseline.value == "uninitialized" else None
        if candidate.kind in {"sms", "notification", "local"}:
            try:
                return int(candidate.value) > int(baseline.value)
            except ValueError:
                return candidate.value > baseline.value if candidate.value != baseline.value else False
        if candidate.kind == "imap":
            def split(value: str) -> tuple[str, int] | None:
                if ":" not in value:
                    return None
                uid_validity, uid = value.rsplit(":", 1)
                try:
                    return uid_validity, int(uid)
                except ValueError:
                    return None

            left = split(candidate.value)
            right = split(baseline.value)
            if left is None or right is None or left[0] != right[0]:
                return None
            return left[1] > right[1]
        return None

    def _new_attempt_unlocked(self, challenge: Challenge, supersedes: str | None = None) -> DeliveryAttempt:
        profile = self._profile_for_challenge(challenge)
        now = utc_now()
        baselines = self._current_source_cursors(profile)
        attempt = DeliveryAttempt(
            attempt_id=f"att_{secrets.token_urlsafe(16)}",
            attempt_number=len(challenge.attempts) + 1,
            state=AttemptState.OPEN,
            requested_at=now,
            delivery_deadline=min(
                now + timedelta(seconds=profile.timing.delivery_window_seconds),
                challenge.expires_at,
            ),
            source_baseline=baselines[0],
            source_baselines=baselines,
            supersedes_attempt_id=supersedes,
        )
        challenge.attempts.append(attempt)
        challenge.state = CapabilityState.WAITING
        return attempt

    def _queue_position_unlocked(self, challenge: Challenge) -> int | None:
        profile = self.profiles.get(challenge.request.source_profile_id)
        if not profile:
            return None
        queue = self.queued_slots[self._schedule_key(profile)]
        try:
            return list(queue).index(challenge.challenge_id) + 1
        except ValueError:
            return None

    def _remove_from_queues_unlocked(self, challenge_id: str) -> None:
        """Remove a challenge immediately; canceled entries must not occupy FIFO positions."""
        for queue in self.queued_slots.values():
            while True:
                try:
                    queue.remove(challenge_id)
                except ValueError:
                    break

    def _active_slot_keys_unlocked(self, challenge_id: str) -> list[str]:
        return [key for key, value in self.active_slots.items() if value == challenge_id]

    def _release_and_promote_unlocked(self, challenge: Challenge) -> None:
        profile = self.profiles.get(challenge.request.source_profile_id)
        if profile is None:
            return
        keys = set(self._active_slot_keys_unlocked(challenge.challenge_id))
        keys.add(self._schedule_key(profile))
        for key in keys:
            if self.active_slots.get(key) == challenge.challenge_id:
                self.active_slots.pop(key, None)
        self._remove_from_queues_unlocked(challenge.challenge_id)
        for key in keys:
            self._promote_next_unlocked(key)

    def _promote_next_unlocked(self, key: str) -> None:
        while key not in self.active_slots and self.queued_slots[key]:
            challenge_id = self.queued_slots[key].popleft()
            challenge = self.challenges.get(challenge_id)
            if challenge is None or challenge.state is not CapabilityState.QUEUED:
                continue
            now = utc_now()
            try:
                profile = self._profile_for_challenge(challenge)
            except StoreError:
                challenge.state = CapabilityState.INVALIDATED
                continue
            actual_key = self._schedule_key(profile)
            if actual_key != key:
                # A profile revision may have changed the collision domain
                # after this item was queued. Rehome it before promotion.
                self.queued_slots[actual_key].append(challenge_id)
                continue
            if now >= challenge.expires_at or now >= (
                challenge.issued_at + timedelta(seconds=profile.timing.queue_timeout_seconds)
            ):
                challenge.state = CapabilityState.NO_DELIVERY
                continue
            self.active_slots[key] = challenge_id
            challenge.state = CapabilityState.ROUTED
            supersedes = challenge.pending_supersedes_attempt_id
            challenge.pending_supersedes_attempt_id = None
            self._new_attempt_unlocked(challenge, supersedes)
            callback = self.on_challenge_routed
            if callback is not None:
                asyncio.create_task(callback(challenge))
            return

    def _transition_final_unlocked(self, challenge: Challenge, state: CapabilityState, reason: str | None = None) -> None:
        challenge.state = state
        if reason:
            challenge.source_metadata = {"reason": self._safe_reason(reason)}
        if challenge.capability_id:
            capability = self.capabilities.get(challenge.capability_id)
            if capability:
                capability.state = state
                capability.encrypted_secret = b""
                capability.claim_token = None
                capability.claim_token_fingerprint = None
                capability.claim_owner = None
                capability.claim_expires_at = None
        challenge.claim_owner = None
        challenge.claim_expires_at = None
        self._release_and_promote_unlocked(challenge)

    def _route_or_queue_unlocked(self, challenge: Challenge) -> None:
        """Acquire a slot before creating an attempt, or leave the challenge queued."""
        profile = self._profile_for_challenge(challenge)
        key = self._schedule_key(profile)
        self._remove_from_queues_unlocked(challenge.challenge_id)
        if key in self.active_slots and self.active_slots[key] != challenge.challenge_id:
            challenge.state = CapabilityState.QUEUED
            self.queued_slots[key].append(challenge.challenge_id)
            return
        self.active_slots[key] = challenge.challenge_id
        challenge.state = CapabilityState.ROUTED
        supersedes = challenge.pending_supersedes_attempt_id
        challenge.pending_supersedes_attempt_id = None
        self._new_attempt_unlocked(challenge, supersedes)

    def _invalidate_binding_challenges_unlocked(self, physical_binding_id: str) -> None:
        for challenge in list(self.challenges.values()):
            profile = self.profiles.get(challenge.request.source_profile_id)
            if (
                profile is not None
                and profile.physical_binding_id == physical_binding_id
                and challenge.state in ACTIVE_CHALLENGE_STATES
            ):
                self._transition_final_unlocked(
                    challenge,
                    CapabilityState.INVALIDATED,
                    "physical source routing changed",
                )

    def _ensure_not_expired_unlocked(self, challenge: Challenge) -> None:
        if challenge.state in FINAL_CHALLENGE_STATES:
            return
        now = utc_now()
        if now >= challenge.expires_at:
            self._transition_final_unlocked(challenge, CapabilityState.EXPIRED, "logical challenge expired")
            raise StoreError(409, "challenge expired", CapabilityState.EXPIRED)

    def _ensure_lifetime_for_retry_unlocked(self, challenge: Challenge) -> None:
        if utc_now() >= challenge.expires_at:
            if challenge.state not in {CapabilityState.EXPIRED, CapabilityState.CONSUMED}:
                self._transition_final_unlocked(challenge, CapabilityState.EXPIRED, "logical challenge expired")
            raise StoreError(409, "challenge expired", CapabilityState.EXPIRED)

    def _invalidate_device_challenges_unlocked(self, device_id: str) -> None:
        for challenge in self.challenges.values():
            if challenge.device_id == device_id and challenge.state in ACTIVE_CHALLENGE_STATES:
                self._transition_final_unlocked(challenge, CapabilityState.INVALIDATED, "device enrollment changed")

    def _invalidate_profile_challenges_unlocked(self, profile_id: str) -> None:
        for challenge in self.challenges.values():
            if challenge.request.source_profile_id == profile_id and challenge.state in ACTIVE_CHALLENGE_STATES:
                self._transition_final_unlocked(challenge, CapabilityState.INVALIDATED, "source profile changed")

    def _quarantine_device_unlocked(self, device: Device) -> None:
        self._revoke_previous_certificate_unlocked(device)
        device.revoked = True
        device.ready = False
        self._invalidate_device_challenges_unlocked(device.registration.device_id)

    @staticmethod
    def _revoke_previous_certificate_unlocked(
        device: Device,
        now: datetime | None = None,
    ) -> None:
        """Revoke the retained pre-rotation credential pair.

        Only fingerprints and public certificate metadata are retained, so
        revocation never requires recovering a bearer token or private key.
        Keeping the certificate fingerprint and revocation timestamp gives
        the durable audit projection an explicit record of what was revoked,
        while clearing the previous token and overlap deadline removes the
        authentication path.
        """
        if not (
            device.previous_token_fingerprint
            or device.previous_certificate_fingerprint_sha256
            or device.previous_credential_expires_at
        ):
            return
        device.previous_token_fingerprint = None
        device.previous_credential_expires_at = None
        if device.previous_certificate_revoked_at is None:
            device.previous_certificate_revoked_at = now or utc_now()

    def _expire_previous_certificate_unlocked(
        self,
        device: Device,
        now: datetime | None = None,
    ) -> None:
        """Materialize expiry as revocation before an auth decision."""
        current_time = now or utc_now()
        overlap_expired = (
            device.previous_credential_expires_at is not None
            and current_time >= device.previous_credential_expires_at
        )
        certificate_expired = (
            device.previous_certificate_expires_at is not None
            and current_time >= device.previous_certificate_expires_at
        )
        if overlap_expired or certificate_expired:
            self._revoke_previous_certificate_unlocked(device, current_time)

    def _issue_device_certificate(self, registration: DeviceRegistration) -> IssuedDeviceCertificate | None:
        if self.certificate_authority is None or not registration.public_key_base64:
            return None
        try:
            return self.certificate_authority.issue(
                device_id=registration.device_id,
                public_key_base64=registration.public_key_base64,
            )
        except ValueError as exc:
            raise StoreError(422, str(exc)) from exc

    @staticmethod
    def _apply_device_certificate(
        device: Device,
        certificate: IssuedDeviceCertificate | None,
    ) -> None:
        if certificate is None:
            device.certificate_chain_pem = None
            device.certificate_serial = None
            device.certificate_fingerprint_sha256 = None
            device.certificate_expires_at = None
            return
        device.certificate_chain_pem = certificate.certificate_chain_pem
        device.certificate_serial = certificate.serial
        device.certificate_fingerprint_sha256 = certificate.fingerprint_sha256
        device.certificate_expires_at = certificate.expires_at

    def _validate_enrollment_token_unlocked(
        self,
        supplied_token: str | None,
        requested_device_id: str,
    ) -> str:
        if self.bootstrap_token_fingerprint is None:
            if self.require_mtls:
                raise StoreError(503, "production enrollment requires a configured one-time enrollment token")
            return ""
        supplied = supplied_token or ""
        fingerprint = self.secret_buffer.fingerprint(supplied)
        if self.enrollment_failure_counts[fingerprint] >= 5:
            raise StoreError(429, "device enrollment is rate limited")
        valid_claim = (
            validate_enrollment_token(
                supplied,
                requested_device_id,
                self.enrollment_token_key,
            )
            if self.strict_enrollment_tokens
            else (
                datetime.now(UTC) < self.bootstrap_issued_at + timedelta(
                    seconds=ENROLLMENT_TOKEN_MAX_LIFETIME_SECONDS
                )
                and (self.bootstrap_device_id is None or self.bootstrap_device_id == requested_device_id)
            )
        )
        if (
            not valid_claim
            or fingerprint in self.used_bootstrap_fingerprints
            or not secrets.compare_digest(fingerprint, self.bootstrap_token_fingerprint)
        ):
            self.enrollment_failure_counts[fingerprint] += 1
            raise StoreError(401, "device enrollment authentication failed")
        return fingerprint

    async def register_device(
        self,
        registration: DeviceRegistration,
        supplied_bootstrap_token: str | None = None,
    ) -> tuple[Device, str, IssuedDeviceCertificate | None]:
        async with self.lock:
            enrollment_fingerprint = self._validate_enrollment_token_unlocked(
                supplied_bootstrap_token,
                registration.device_id,
            )
            existing = self.devices.get(registration.device_id)
            certificate = self._issue_device_certificate(registration)
            if self.require_mtls and certificate is None:
                raise StoreError(503, "production enrollment requires a gateway-issued device certificate")
            token = secrets.token_urlsafe(32)
            if existing and not existing.revoked:
                self._invalidate_device_challenges_unlocked(registration.device_id)
            stored = Device(
                registration=registration,
                token=token,
                token_fingerprint=self.secret_buffer.fingerprint(token),
            )
            self._apply_device_certificate(stored, certificate)
            self.devices[registration.device_id] = stored
            if self.bootstrap_token_fingerprint is not None:
                self.used_bootstrap_fingerprints.add(enrollment_fingerprint)
                if not self.strict_enrollment_tokens:
                    self.bootstrap_device_id = registration.device_id
            return stored, token, certificate

    def authenticate_device(
        self,
        device_id: str,
        token: str,
        certificate_fingerprint_sha256: str | None = None,
    ) -> Device:
        device = self.devices.get(device_id)
        now = utc_now()
        if device:
            self._expire_previous_certificate_unlocked(device, now)
        token_matches = False
        previous_credential = False
        if device:
            expected = device.token_fingerprint or self.secret_buffer.fingerprint(device.token)
            token_matches = secrets.compare_digest(expected, self.secret_buffer.fingerprint(token))
            if not token_matches and device.previous_token_fingerprint:
                previous_credential = (
                    device.previous_certificate_revoked_at is None
                    and device.previous_credential_expires_at is not None
                    and now < device.previous_credential_expires_at
                    and secrets.compare_digest(
                        device.previous_token_fingerprint,
                        self.secret_buffer.fingerprint(token),
                    )
                )
                token_matches = previous_credential
        if not device or device.revoked or not token_matches:
            raise StoreError(401, "device authentication failed")
        if self.require_mtls:
            expected_certificate = (
                device.previous_certificate_fingerprint_sha256
                if previous_credential
                else device.certificate_fingerprint_sha256
            )
            certificate_expires_at = (
                device.previous_certificate_expires_at
                if previous_credential
                else device.certificate_expires_at
            )
            if not certificate_fingerprint_sha256 or not expected_certificate:
                raise StoreError(401, "device certificate authentication failed")
            if certificate_expires_at is None or now >= certificate_expires_at:
                raise StoreError(401, "device certificate authentication failed")
            if previous_credential and (
                device.previous_certificate_revoked_at is not None
                or device.previous_credential_expires_at is None
                or now >= device.previous_credential_expires_at
            ):
                raise StoreError(401, "device certificate authentication failed")
            if not secrets.compare_digest(expected_certificate, certificate_fingerprint_sha256):
                raise StoreError(401, "device certificate authentication failed")
        return device

    async def authenticate_device_async(
        self,
        device_id: str,
        token: str,
        certificate_fingerprint_sha256: str | None = None,
    ) -> Device:
        async with self.lock:
            device = self.authenticate_device(device_id, token, certificate_fingerprint_sha256)
            return device

    async def challenge_for_access(self, challenge_id: str) -> Challenge:
        async with self.lock:
            challenge = self.challenges.get(challenge_id)
            if not challenge:
                raise StoreError(404, "challenge not found")
            return challenge

    async def capability_for_access(self, capability_id: str) -> tuple[Capability, Challenge]:
        async with self.lock:
            capability = self.capabilities.get(capability_id)
            if not capability:
                raise StoreError(404, "capability not found")
            challenge = self.challenges.get(capability.challenge_id)
            if not challenge:
                raise StoreError(404, "capability challenge not found")
            return capability, challenge

    async def workspace_for_run(self, run_id: str) -> str:
        async with self.lock:
            workspaces = {
                challenge.request.workspace_id
                for challenge in self.challenges.values()
                if challenge.request.run_id == run_id
            }
            if not workspaces:
                raise StoreError(404, "run not found")
            if len(workspaces) != 1:
                raise StoreError(409, "run is bound to multiple workspaces")
            return next(iter(workspaces))

    async def register_profile(self, registration: ProfileRegistration) -> ProfileAssignment:
        async with self.lock:
            profile = registration.profile
            registration_fingerprint = self.secret_buffer.fingerprint(
                json.dumps(
                    {
                        "profile": profile.model_dump(mode="json"),
                        "assignment_signature": registration.assignment_signature,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
            prior_assignment_id = self.profile_idempotency.get(registration.idempotency_key)
            if prior_assignment_id:
                prior = self.assignments.get(prior_assignment_id)
                if prior is not None:
                    if self.profile_idempotency_fingerprints.get(registration.idempotency_key) != registration_fingerprint:
                        raise StoreError(409, "profile idempotency key is bound to different data")
                    return prior
            device = self.devices.get(profile.assigned_device_id)
            if not device or device.revoked:
                raise StoreError(409, "assigned device is unavailable", CapabilityState.DEVICE_UNAVAILABLE)
            known_workspace = self.workspaces.get(profile.workspace_id)
            if known_workspace is False:
                raise StoreError(409, "workspace is disabled", CapabilityState.DEVICE_UNAVAILABLE)
            known_identity_workspace = self.identities.get(profile.identity_id)
            if known_identity_workspace is not None and known_identity_workspace != profile.workspace_id:
                raise StoreError(403, "identity belongs to another workspace")
            binding = self.bindings.get(profile.physical_binding_id)
            if binding is None:
                binding = PhysicalBinding(
                    physical_binding_id=profile.physical_binding_id,
                    device_id=profile.assigned_device_id,
                    channel=profile.channel,
                    label=profile.label,
                    source_kind={
                        Channel.SMS: "sms_subscription",
                        Channel.EMAIL: "imap_mailbox",
                        Channel.PUSH_OTP: "notification_package",
                    }[profile.channel],
                )
            if binding.device_id != profile.assigned_device_id or binding.channel != profile.channel:
                raise StoreError(409, "physical binding belongs to another device or channel")
            expected_source_kind = {
                Channel.SMS: "sms_subscription",
                Channel.EMAIL: "imap_mailbox",
                Channel.PUSH_OTP: "notification_package",
            }[profile.channel]
            if binding.source_kind != expected_source_kind:
                raise StoreError(409, "physical binding source kind does not match profile channel")
            prior = self.profiles.get(profile.source_profile_id)
            if prior and profile.revision <= prior.revision:
                raise StoreError(409, "profile revision is not newer")

            # Adding or revising a profile can change the set of messages that
            # are indistinguishable on this binding.  Existing active work is
            # therefore invalidated before the new assignment is trusted;
            # otherwise a newly exclusive profile could run beside an older
            # partitioned challenge that was routed under a different slot.
            if prior or any(
                value.physical_binding_id == profile.physical_binding_id
                for value in self.profiles.values()
            ):
                self._invalidate_binding_challenges_unlocked(profile.physical_binding_id)

            self.workspaces[profile.workspace_id] = True
            self.identities[profile.identity_id] = profile.workspace_id
            self.bindings[binding.physical_binding_id] = binding
            if prior:
                self._invalidate_profile_challenges_unlocked(profile.source_profile_id)
            self.profiles[profile.source_profile_id] = profile
            issued_at = utc_now()
            expires_at = issued_at + timedelta(days=365)
            assignment_id = f"assign_{secrets.token_urlsafe(12)}"
            signature = self.assignment_signer.sign(
                assignment_signing_payload(
                    assignment_id=assignment_id,
                    device_id=profile.assigned_device_id,
                    issued_at=issued_at,
                    expires_at=expires_at,
                    source_profile=profile.model_dump(mode="json", exclude_none=True),
                )
            )
            assignment = ProfileAssignment(
                source_profile=profile,
                assignment_id=assignment_id,
                device_id=profile.assigned_device_id,
                issued_at=issued_at,
                expires_at=expires_at,
                signature=signature,
            )
            self.assignments[profile.source_profile_id] = assignment
            self.profile_idempotency[registration.idempotency_key] = assignment.assignment_id
            self.profile_idempotency_fingerprints[registration.idempotency_key] = registration_fingerprint
            return assignment

    async def list_profile_assignments(self, device_id: str) -> list[ProfileAssignment]:
        async with self.lock:
            return [assignment for assignment in self.assignments.values() if assignment.device_id == device_id]

    def get_profile(self, profile_id: str) -> SourceProfile:
        profile = self.profiles.get(profile_id)
        if not profile:
            raise StoreError(404, "source profile not found")
        return profile

    async def rotate_device_certificate(
        self,
        device_id: str,
        public_key_base64: str,
        idempotency_key: str,
    ) -> tuple[Device, str, IssuedDeviceCertificate]:
        async with self.lock:
            device = self.devices.get(device_id)
            if not device or device.revoked:
                raise StoreError(401, "device authentication failed")
            if self.certificate_authority is None:
                raise StoreError(503, "gateway certificate issuance is not configured")
            key = f"{device_id}:{idempotency_key}"
            fingerprint = self.secret_buffer.fingerprint(public_key_base64)
            prior = self.rotation_idempotency.get(key)
            if prior:
                if prior[0] != fingerprint:
                    raise StoreError(409, "certificate rotation idempotency key is bound to different data")
                return device, prior[1], prior[2]
            registration = device.registration.model_copy(update={"public_key_base64": public_key_base64})
            certificate = self._issue_device_certificate(registration)
            if certificate is None:
                raise StoreError(422, "device public key is required for certificate rotation")
            rotation_started_at = utc_now()
            self._expire_previous_certificate_unlocked(device, rotation_started_at)
            # A second rotation supersedes the first overlap.  Revoke the
            # former retained pair before replacing it with the current one.
            self._revoke_previous_certificate_unlocked(device, rotation_started_at)
            previous_token_fingerprint = device.token_fingerprint or self.secret_buffer.fingerprint(device.token)
            previous_certificate_serial = device.certificate_serial
            previous_certificate_fingerprint = device.certificate_fingerprint_sha256
            previous_certificate_expires_at = device.certificate_expires_at
            self._invalidate_device_challenges_unlocked(device_id)
            device.registration = registration
            device.token = secrets.token_urlsafe(32)
            device.token_fingerprint = self.secret_buffer.fingerprint(device.token)
            device.revoked = False
            device.ready = True
            device.previous_token_fingerprint = previous_token_fingerprint
            device.previous_certificate_serial = previous_certificate_serial
            device.previous_certificate_fingerprint_sha256 = previous_certificate_fingerprint
            device.previous_certificate_expires_at = previous_certificate_expires_at
            device.previous_credential_expires_at = rotation_started_at + timedelta(
                seconds=DEVICE_CERTIFICATE_ROTATION_OVERLAP_SECONDS
            )
            device.previous_certificate_revoked_at = None
            self._apply_device_certificate(device, certificate)
            self.rotation_idempotency[key] = (fingerprint, device.token, certificate)
            return device, device.token, certificate

    async def revoke_device(self, device_id: str, idempotency_key: str) -> None:
        async with self.lock:
            fingerprint = self.secret_buffer.fingerprint(device_id)
            prior = self.revoke_idempotency.get(idempotency_key)
            if prior is not None:
                if prior != fingerprint:
                    raise StoreError(409, "device revocation idempotency key is bound to different data")
                return
            device = self.devices.get(device_id)
            if not device:
                raise StoreError(404, "device not registered")
            self._quarantine_device_unlocked(device)
            self.revoke_idempotency[idempotency_key] = fingerprint

    async def heartbeat(self, heartbeat: DeviceHeartbeat) -> None:
        async with self.lock:
            heartbeat_fingerprint = self.secret_buffer.fingerprint(
                str(heartbeat.model_dump(mode="json"))
            )
            prior_heartbeat = self.heartbeat_idempotency.get(heartbeat.idempotency_key)
            if prior_heartbeat is not None:
                if prior_heartbeat != f"{heartbeat.device_id}:{heartbeat_fingerprint}":
                    raise StoreError(409, "heartbeat idempotency key is bound to different data")
                return
            device = self.devices.get(heartbeat.device_id)
            if not device or device.revoked:
                raise StoreError(404, "device not registered")
            known = {p.source_profile_id for p in self.profiles.values() if p.assigned_device_id == device.registration.device_id}
            submitted = {p.source_profile_id for p in heartbeat.profiles}
            if len(submitted) != len(heartbeat.profiles) or not submitted.issubset(known):
                self._quarantine_device_unlocked(device)
                raise StoreError(409, "heartbeat contains an unassigned source profile", CapabilityState.INVALIDATED)
            for readiness in heartbeat.profiles:
                profile = self.profiles.get(readiness.source_profile_id)
                if profile is None or readiness.revision != profile.revision:
                    self._quarantine_device_unlocked(device)
                    raise StoreError(409, "heartbeat profile revision is not assigned", CapabilityState.INVALIDATED)
            device.last_heartbeat = heartbeat
            device.profile_readiness = {p.source_profile_id: p for p in heartbeat.profiles}
            self.heartbeat_idempotency[heartbeat.idempotency_key] = f"{heartbeat.device_id}:{heartbeat_fingerprint}"
            device.ready = heartbeat.connectivity == "connected" and heartbeat.clock_skew_seconds <= 30 and heartbeat.clock_skew_seconds >= -30
            if not device.ready:
                for challenge in self.challenges.values():
                    if challenge.device_id == device.registration.device_id and challenge.state in ACTIVE_CHALLENGE_STATES:
                        self._transition_final_unlocked(challenge, CapabilityState.DEVICE_UNAVAILABLE, "device heartbeat is unavailable")
            else:
                for profile_id, readiness in device.profile_readiness.items():
                    if not readiness.ready:
                        for challenge in self.challenges.values():
                            if challenge.request.source_profile_id == profile_id and challenge.state in ACTIVE_CHALLENGE_STATES:
                                self._transition_final_unlocked(challenge, CapabilityState.DEVICE_UNAVAILABLE, readiness.reason or "profile is not ready")

    async def report_source_cursor(
        self,
        report: SourceCursorReport,
        authenticated_device_id: str,
        idempotency_key: str | None = None,
    ) -> None:
        """Advance a device binding high-water mark without accepting OTP data.

        This is deliberately separate from candidate submission.  A source
        observed while no challenge is active must still become stale for a
        future challenge; otherwise a delayed queue retry could reuse an old
        OTP.  SMS direct rows and SMS-app notifications use separate cursor
        kinds because their provider identities are not comparable.
        """
        async with self.lock:
            if authenticated_device_id not in self.devices or self.devices[authenticated_device_id].revoked:
                raise StoreError(409, "device channel is unavailable", CapabilityState.DEVICE_UNAVAILABLE)
            binding = self.bindings.get(report.physical_binding_id)
            if (
                binding is None
                or binding.device_id != authenticated_device_id
                or binding.channel != report.channel
                or not binding.enabled
            ):
                raise StoreError(403, "source cursor binding is not assigned to this device")
            if report.source_cursor.kind not in self._source_cursor_kinds(report.channel):
                raise StoreError(422, "source cursor kind does not match binding channel")
            if not any(
                profile.physical_binding_id == report.physical_binding_id
                and profile.assigned_device_id == authenticated_device_id
                and profile.channel == report.channel
                and profile.enabled
                for profile in self.profiles.values()
            ):
                raise StoreError(403, "source cursor binding has no active profile assignment")
            key = idempotency_key or report.idempotency_key
            fingerprint = self.secret_buffer.fingerprint(
                json.dumps(
                    {
                        "device_id": authenticated_device_id,
                        "report": report.model_dump(mode="json"),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
            prior = self.source_cursor_idempotency.get(key)
            if prior is not None:
                if prior != fingerprint:
                    raise StoreError(409, "source cursor idempotency key is bound to different data")
                return

            cursor = report.source_cursor
            cursor_key = self._source_cursor_key(report.physical_binding_id, cursor.kind)
            current = self._stored_source_cursor(report.physical_binding_id, cursor.kind)
            should_store = current is None
            if current is not None:
                comparison = self._cursor_after(cursor, current)
                if comparison is True:
                    should_store = True
                elif comparison is None:
                    # IMAP UIDVALIDITY changes create a new namespace.  The
                    # new value is a valid high-water mark for future
                    # attempts, while candidates from the old namespace are
                    # rejected as unprovable.
                    if cursor.kind == "imap" and cursor.value.rsplit(":", 1)[0] != current.value.rsplit(":", 1)[0]:
                        should_store = True
                    else:
                        raise StoreError(409, "source cursor ordering is unavailable")
            if should_store:
                self.source_high_water[cursor_key] = cursor
                if cursor.kind == _channel_cursor_kind(report.channel):
                    # Retain the legacy key for snapshots created by the
                    # original v2 implementation and old read paths.
                    self.source_high_water[report.physical_binding_id] = cursor
                if cursor.value.isdigit():
                    sequence_key = self._source_cursor_key(report.physical_binding_id, cursor.kind)
                    self.source_sequence[sequence_key] = max(
                        self.source_sequence[sequence_key], int(cursor.value)
                    )
            self.source_cursor_idempotency[key] = fingerprint

    def _profile_ready_unlocked(self, profile: SourceProfile) -> bool:
        device = self.devices.get(profile.assigned_device_id)
        if not device or device.revoked or not device.ready or not profile.enabled:
            return False
        assignment = self.assignments.get(profile.source_profile_id)
        if assignment is None or assignment.expires_at <= utc_now() or assignment.source_profile.revision != profile.revision:
            return False
        readiness = device.profile_readiness.get(profile.source_profile_id)
        if device.last_heartbeat is not None and readiness is None:
            return False
        return readiness is None or readiness.ready

    async def create_challenge(self, request: ChallengeRequest) -> Challenge:
        async with self.lock:
            existing_id = self.idempotency.get(request.idempotency_key)
            if existing_id:
                existing = self.challenges[existing_id]
                if existing.request != request:
                    raise StoreError(409, "idempotency key is bound to a different challenge")
                return existing
            profile = self.profiles.get(request.source_profile_id)
            if not profile or not profile.enabled:
                raise StoreError(409, "source profile is unavailable", CapabilityState.DEVICE_UNAVAILABLE)
            if profile.workspace_id != request.workspace_id:
                raise StoreError(403, "source profile is outside the requested workspace")
            existing_run_workspaces = {
                challenge.request.workspace_id
                for challenge in self.challenges.values()
                if challenge.request.run_id == request.run_id
            }
            if existing_run_workspaces and existing_run_workspaces != {request.workspace_id}:
                raise StoreError(403, "run is bound to another workspace")
            if not self._profile_ready_unlocked(profile):
                raise StoreError(409, "source profile is not ready", CapabilityState.DEVICE_UNAVAILABLE)
            now = utc_now()
            challenge_id = request.challenge_id or f"ch_{secrets.token_urlsafe(16)}"
            if challenge_id in self.challenges:
                raise StoreError(409, "challenge ID is already in use")
            expires_at = now + timedelta(seconds=profile.timing.max_challenge_lifetime_seconds)
            challenge = Challenge(
                request=request,
                challenge_id=challenge_id,
                device_id=profile.assigned_device_id,
                state=CapabilityState.REQUESTED,
                issued_at=now,
                expires_at=expires_at,
            )
            self.challenges[challenge_id] = challenge
            self._route_or_queue_unlocked(challenge)
            self.idempotency[request.idempotency_key] = challenge_id
            return challenge

    async def retry_challenge(self, challenge_id: str, reason: str, idempotency_key: str) -> Challenge:
        async with self.lock:
            request_fingerprint = self.secret_buffer.fingerprint(
                f"{challenge_id}|{reason}"
            )
            prior_id = self.retry_idempotency.get(idempotency_key)
            if prior_id:
                if self.retry_idempotency_fingerprints.get(idempotency_key) != request_fingerprint:
                    raise StoreError(409, "retry idempotency key is bound to different data")
                return self.challenges[prior_id]
            challenge = self.challenges.get(challenge_id)
            if not challenge:
                raise StoreError(404, "challenge not found")
            self._ensure_lifetime_for_retry_unlocked(challenge)
            profile = self._profile_for_challenge(challenge)
            if len(challenge.attempts) >= profile.timing.max_attempts:
                raise StoreError(409, "maximum delivery attempts reached", CapabilityState.NO_DELIVERY)
            if challenge.state not in RETRYABLE_CHALLENGE_STATES:
                raise StoreError(409, "challenge cannot be retried in its current state", challenge.state)
            if challenge.state is CapabilityState.QUEUED:
                # There is no delivery attempt to supersede yet.  A resend
                # cannot be requested until this challenge owns the domain
                # slot, otherwise the provider response could be assigned to
                # the wrong queued profile.
                raise StoreError(409, "queued challenge must be promoted before retry", challenge.state)
            if not self._profile_ready_unlocked(profile):
                raise StoreError(409, "source profile is not ready", CapabilityState.DEVICE_UNAVAILABLE)
            if challenge.capability_id:
                capability = self.capabilities.get(challenge.capability_id)
                if capability and capability.state in {
                    CapabilityState.AVAILABLE,
                    CapabilityState.REJECTED,
                }:
                    capability.state = CapabilityState.INVALIDATED
                    capability.encrypted_secret = b""
                    capability.claim_token = None
                    capability.claim_owner = None
                    capability.claim_expires_at = None
                    challenge.capability_id = None
                    challenge.source_metadata = {}
            previous = challenge.attempts[-1] if challenge.attempts else None
            if previous and previous.state not in {
                AttemptState.SUPERSEDED,
                AttemptState.CANCELLED,
                AttemptState.NO_DELIVERY,
                AttemptState.AMBIGUOUS,
                AttemptState.EXPIRED,
            }:
                previous.state = AttemptState.SUPERSEDED

            # A terminal attempt has already released its slot. Re-enter the
            # collision-domain scheduler before creating the next attempt;
            # this preserves FIFO and prevents a retry from running outside
            # the exclusive/partitioned lock.
            challenge.state = CapabilityState.REQUESTED
            challenge.pending_supersedes_attempt_id = previous.attempt_id if previous else None
            self._route_or_queue_unlocked(challenge)
            self.retry_idempotency[idempotency_key] = challenge_id
            self.retry_idempotency_fingerprints[idempotency_key] = request_fingerprint
            return challenge

    async def _settle_attempt(self, attempt_id: str) -> None:
        try:
            settled: tuple[Challenge, Capability | None] | None = None
            while True:
                delay: float | None = None
                async with self._settlement_guard():
                    async with self.lock:
                        found: tuple[Challenge, DeliveryAttempt] | None = None
                        for challenge in self.challenges.values():
                            for attempt in challenge.attempts:
                                if attempt.attempt_id == attempt_id:
                                    found = (challenge, attempt)
                                    break
                            if found:
                                break
                        if found is None:
                            return
                        challenge, attempt = found
                        profile = self.profiles.get(challenge.request.source_profile_id)
                        if profile is None:
                            return
                        if attempt.state not in {AttemptState.OPEN, AttemptState.CANDIDATE}:
                            return
                        now = utc_now()
                        quiet_at = (attempt.last_candidate_at or now) + timedelta(
                            seconds=profile.timing.quiet_period_seconds
                        )
                        deadline = attempt.delivery_deadline
                        if attempt.candidates and now >= min(quiet_at, deadline):
                            capability = self._finalize_candidates_unlocked(challenge, attempt)
                            settled = (challenge, capability)
                        elif not attempt.candidates and now >= deadline:
                            challenge.state = CapabilityState.NO_DELIVERY
                            attempt.state = AttemptState.NO_DELIVERY
                            self._release_and_promote_unlocked(challenge)
                            settled = (challenge, None)
                        else:
                            wait_until = min(quiet_at if attempt.candidates else deadline, deadline)
                            delay = max(0.05, (wait_until - now).total_seconds())
                    if settled is not None:
                        await self._persist_settlement(settled[0], settled[1])
                if settled is not None:
                    break
                if delay is None:
                    return
                await asyncio.sleep(min(delay, 1.0))
            if settled is not None:
                challenge, capability = settled
                if capability is not None:
                    await self._after_capability_available(capability)
                else:
                    await self._after_attempt_settled(challenge)
        except asyncio.CancelledError:
            raise
        finally:
            self.candidate_tasks.pop(attempt_id, None)

    @staticmethod
    def _comparable_order_value(source: OrderSource, value: str) -> int | float | str | tuple[str, int] | None:
        if source in {OrderSource.PROVIDER_SEQUENCE, OrderSource.SOURCE_CURSOR}:
            try:
                return int(value)
            except ValueError:
                if source is OrderSource.SOURCE_CURSOR and ":" in value:
                    validity, uid = value.rsplit(":", 1)
                    try:
                        return validity, int(uid)
                    except ValueError:
                        return None
                return None
        if source is OrderSource.OBSERVED_AT:
            try:
                return datetime.fromisoformat(value).timestamp()
            except ValueError:
                try:
                    return float(value)
                except ValueError:
                    return None
        if source is OrderSource.PROVIDER_ATTEMPT_ID:
            # An attempt ID is an identity, not an ordering guarantee.  A
            # numeric provider sequence must be used when a provider claims
            # that its attempt IDs are ordered; arbitrary IDs fail closed.
            try:
                return int(value)
            except ValueError:
                return None
        return None

    def _select_candidate_unlocked(
        self,
        candidates: list[CandidateRecord],
    ) -> CandidateRecord | None:
        """Select the newest candidate only when a strict source order exists.

        OTP equality is not source identity.  Two separately delivered
        messages can legitimately carry the same code, and collapsing them
        by OTP would hide a delivery collision (and could select the first
        event merely because it arrived first).  Collapse only a repeated
        provider identity carrying the same OTP; all other source events stay
        in the ordering/ambiguity decision.
        """
        unique: dict[tuple[str, str, str, str], CandidateRecord] = {}
        unkeyed: list[CandidateRecord] = []
        for record in candidates:
            identity = self._candidate_duplicate_identity(record.candidate)
            if identity is None:
                unkeyed.append(record)
                continue
            identity_key = (*identity, record.candidate.otp)
            unique.setdefault(identity_key, record)
        records = [*unique.values(), *unkeyed]
        if len(records) == 1:
            return records[0]
        sources = {record.candidate.match_facts.order_source for record in records}
        if len(sources) != 1:
            return None
        source = next(iter(sources))
        if source is OrderSource.INGESTION_SEQUENCE:
            return None
        normalized = [
            self._comparable_order_value(source, record.candidate.match_facts.order_value)
            for record in records
        ]
        if any(value is None for value in normalized):
            return None
        # Provider/source values must be comparable within one source.  In
        # particular, two IMAP UIDVALIDITY values cannot be ordered merely by
        # their textual UID, and equal values are a real tie.
        if source is OrderSource.SOURCE_CURSOR:
            kinds = {record.candidate.source_cursor.kind if record.candidate.source_cursor else None for record in records}
            if len(kinds) != 1:
                return None
            if any(isinstance(value, tuple) for value in normalized):
                validities = {value[0] for value in normalized if isinstance(value, tuple)}
                if len(validities) != 1:
                    return None
        try:
            maximum = max(normalized)
            winners = [record for record, value in zip(records, normalized) if value == maximum]
        except TypeError:
            return None
        return winners[0] if len(winners) == 1 else None

    @staticmethod
    def _candidate_duplicate_identity(
        candidate: CandidateSubmission,
    ) -> tuple[str, str, str] | None:
        """Return a provider identity strong enough for same-code dedup.

        The representation is part of the key: a direct SMS row and an SMS
        notification are not interchangeable identities merely because they
        contain the same code.  Cross-representation correlation is handled
        by the Android binding-scoped deduplicator and its explicit
        ``deduplication_uncertain`` signal.
        """
        if not candidate.provider_message_id:
            return None
        return (
            candidate.channel.value,
            candidate.representation,
            candidate.provider_message_id,
        )

    def _finalize_candidates_unlocked(self, challenge: Challenge, attempt: DeliveryAttempt) -> Capability | None:
        if not attempt.candidates:
            challenge.state = CapabilityState.NO_DELIVERY
            attempt.state = AttemptState.NO_DELIVERY
            self._release_and_promote_unlocked(challenge)
            return None
        selected = self._select_candidate_unlocked(attempt.candidates)
        if selected is None:
            self._transition_final_unlocked(
                challenge,
                CapabilityState.AMBIGUOUS,
                "candidate order is not deterministic",
            )
            attempt.state = AttemptState.AMBIGUOUS
            return None
        candidate = selected.candidate
        attempt.state = AttemptState.SELECTED
        attempt.selected_source_event_id = candidate.source_event_id
        capability_id = f"cap_{secrets.token_urlsafe(16)}"
        capability = Capability(
            capability_id=capability_id,
            challenge_id=challenge.challenge_id,
            source_profile_id=challenge.request.source_profile_id,
            device_id=candidate.device_id,
            source_metadata=self._safe_source_metadata(candidate),
            received_at=candidate.received_at,
            expires_at=min(candidate.source_expires_at, challenge.expires_at),
            encrypted_secret=self.secret_buffer.put(capability_id, candidate.otp),
            fingerprint=self.secret_buffer.fingerprint(
                f"{candidate.channel.value}|{candidate.source_event_id}|{candidate.source_profile_id}"
            ),
        )
        self.capabilities[capability_id] = capability
        challenge.capability_id = capability_id
        challenge.source_metadata = capability.source_metadata
        challenge.state = CapabilityState.AVAILABLE
        return capability

    def _candidate_matches_profile(self, candidate: CandidateSubmission, profile: SourceProfile) -> bool:
        selectors = profile.selectors
        facts = candidate.match_facts
        if not facts.physical_binding_match or not facts.source_profile_match or not facts.timestamp_valid:
            return False
        if profile.channel is Channel.SMS:
            if candidate.representation in {"sms_direct", "provider", "local"}:
                if selectors.subscription_id and (
                    candidate.subscription_id != selectors.subscription_id or facts.subscription_match is not True
                ):
                    return False
                if selectors.line_fingerprint and (
                    candidate.line_fingerprint != selectors.line_fingerprint or facts.line_fingerprint_match is not True
                ):
                    return False
            elif candidate.representation == "notification":
                # A notification has no trustworthy SIM identity. It may
                # satisfy the SMS profile only through its independently
                # allowlisted SMS-app package and signing certificate.
                if not selectors.package_name or not selectors.signing_certificate_sha256:
                    return False
                if (
                    candidate.package_name != selectors.package_name
                    or facts.package_match is not True
                    or candidate.signing_certificate_sha256 is None
                    or candidate.signing_certificate_sha256.casefold()
                    != selectors.signing_certificate_sha256.casefold()
                    or facts.certificate_match is not True
                ):
                    return False
            else:
                return False
        elif profile.channel is Channel.EMAIL:
            if candidate.representation not in {"imap", "provider", "local"}:
                return False
        elif profile.channel is Channel.PUSH_OTP:
            if candidate.representation not in {"notification", "provider", "local"}:
                return False
            if not selectors.package_name or not selectors.signing_certificate_sha256:
                return False
            if (
                candidate.package_name != selectors.package_name
                or facts.package_match is not True
                or candidate.signing_certificate_sha256 is None
                or candidate.signing_certificate_sha256.casefold()
                != selectors.signing_certificate_sha256.casefold()
                or facts.certificate_match is not True
            ):
                return False

        if selectors.sender and (
            candidate.sender is None
            or candidate.sender.casefold() != selectors.sender.casefold()
            or facts.sender_match is not True
        ):
            return False
        recipient_pairs = (
            (selectors.recipient, candidate.recipient),
            (selectors.delivered_to, candidate.delivered_to),
            (selectors.original_recipient, candidate.original_recipient),
        )
        for expected, actual in recipient_pairs:
            if expected is not None and (
                not self._address_matches(expected, actual, candidate.recipient_addresses)
                or facts.recipient_match is not True
            ):
                return False
        if selectors.mailbox_connection_id and (
            candidate.mailbox_connection_id != selectors.mailbox_connection_id
            or facts.mailbox_connection_match is not True
        ):
            return False
        if selectors.provider_attempt_id and (
            candidate.provider_attempt_id != selectors.provider_attempt_id
            or facts.provider_attempt_match is not True
        ):
            return False
        if selectors.subject_marker and facts.subject_marker_match is not True:
            return False
        if selectors.body_marker and facts.body_marker_match is not True:
            return False
        partition = self._partition_value(profile)
        if profile.routing_mode is RoutingMode.PARTITIONED and (
            not partition or facts.partition_match is not True
        ):
            return False
        if selectors.partition_marker and candidate.partition_value != selectors.partition_marker:
            return False
        return True

    @staticmethod
    def _address_matches(expected: str, primary: str | None, all_addresses: list[str]) -> bool:
        expected_folded = expected.casefold()
        return (primary is not None and primary.casefold() == expected_folded) or any(
            value.casefold() == expected_folded for value in all_addresses
        )

    def _candidate_fingerprint(self, candidate: CandidateSubmission) -> str:
        # The OTP is included only inside the gateway HMAC.  This binds an
        # event to every identity and ordering fact without
        # retaining the raw value in ordinary state or error messages.
        # Idempotency keys are transport identifiers, not source identity;
        # including one here would turn a safe retry under a new transport key
        # into a false source-identity conflict.
        payload = candidate.model_dump(mode="json")
        payload.pop("idempotency_key", None)
        serialized = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
        )
        return self.secret_buffer.fingerprint(serialized)

    def _source_event_record_unlocked(self, source_event_id: str) -> CandidateRecord | None:
        for challenge in self.challenges.values():
            for attempt in challenge.attempts:
                for record in attempt.candidates:
                    if record.candidate.source_event_id == source_event_id:
                        return record
        return None

    async def submit_candidate(self, candidate: CandidateSubmission, authenticated_device_id: str) -> tuple[Capability | None, bool]:
        async with self.lock:
            if candidate.device_id != authenticated_device_id:
                raise StoreError(403, "candidate device does not match authenticated device")
            device = self.devices.get(authenticated_device_id)
            if not device or device.revoked:
                raise StoreError(409, "device channel is unavailable", CapabilityState.DEVICE_UNAVAILABLE)
            profile = self.profiles.get(candidate.source_profile_id)
            if not profile or profile.assigned_device_id != authenticated_device_id:
                raise StoreError(403, "source profile is not assigned to this device")
            if profile.channel != candidate.channel or profile.physical_binding_id != candidate.physical_binding_id:
                raise StoreError(422, "candidate source binding does not match profile", CapabilityState.REJECTED)
            binding = self.bindings.get(candidate.physical_binding_id)
            if (
                binding is None
                or binding.device_id != authenticated_device_id
                or binding.channel != candidate.channel
                or not binding.enabled
            ):
                raise StoreError(422, "candidate physical binding is not active", CapabilityState.REJECTED)
            challenge = self.challenges.get(candidate.challenge_id)
            if not challenge:
                raise StoreError(404, "challenge not found")
            if challenge.request.source_profile_id != candidate.source_profile_id:
                raise StoreError(403, "candidate profile does not match challenge")
            if challenge.device_id != authenticated_device_id:
                raise StoreError(403, "challenge is bound to another device")
            attempt = next((item for item in challenge.attempts if item.attempt_id == candidate.attempt_id), None)
            if not attempt:
                raise StoreError(404, "delivery attempt not found")

            fingerprint = self._candidate_fingerprint(candidate)
            prior_id = self.candidate_idempotency.get(candidate.idempotency_key)
            if prior_id is not None:
                prior_fingerprint = self.candidate_idempotency_fingerprints.get(candidate.idempotency_key)
                if prior_fingerprint != fingerprint:
                    raise StoreError(409, "candidate idempotency key is bound to different data")
                # Idempotency must remain valid after selection, expiration or
                # finalization. A superseded/terminal attempt is reported as
                # a conflict, but it is never re-applied or selected again.
                if attempt.state not in {AttemptState.OPEN, AttemptState.CANDIDATE}:
                    raise StoreError(409, "delivery attempt is no longer accepting candidates", challenge.state)
                if challenge.state not in {CapabilityState.WAITING, CapabilityState.CANDIDATE}:
                    raise StoreError(409, "challenge is no longer accepting candidates", challenge.state)
                return None, False

            prior_event_fingerprint = self.source_event_fingerprints.get(candidate.source_event_id)
            if prior_event_fingerprint is not None:
                if prior_event_fingerprint == fingerprint:
                    # The same event was submitted again under a different
                    # transport idempotency key.  The globally unique source
                    # event is already accounted for; do not add a duplicate
                    # candidate or emit a second capability.
                    self.candidate_idempotency[candidate.idempotency_key] = candidate.source_event_id
                    self.candidate_idempotency_fingerprints[candidate.idempotency_key] = fingerprint
                    return None, False
                affected = self.source_event_routes[candidate.source_event_id] | {challenge.challenge_id}
                for affected_id in affected:
                    affected_challenge = self.challenges.get(affected_id)
                    if affected_challenge and affected_challenge.state in ACTIVE_CHALLENGE_STATES:
                        self._transition_final_unlocked(
                            affected_challenge,
                            CapabilityState.AMBIGUOUS,
                            "source event identity changed",
                        )
                raise StoreError(409, "source event identity is ambiguous", CapabilityState.AMBIGUOUS)
            self._ensure_not_expired_unlocked(challenge)
            if attempt.state not in {AttemptState.OPEN, AttemptState.CANDIDATE}:
                raise StoreError(409, "delivery attempt is not accepting candidates", challenge.state)
            if challenge.state not in {CapabilityState.WAITING, CapabilityState.CANDIDATE}:
                raise StoreError(409, "challenge is not accepting candidates", challenge.state)
            require_aware(candidate.received_at, "received_at")
            require_aware(candidate.source_expires_at, "source_expires_at")
            now = utc_now()
            if candidate.received_at > now + timedelta(seconds=FUTURE_TIMESTAMP_TOLERANCE_SECONDS):
                raise StoreError(422, "candidate timestamp is in the future", CapabilityState.REJECTED)
            if candidate.received_at < attempt.requested_at:
                raise StoreError(422, "candidate predates delivery attempt", CapabilityState.EXPIRED)
            if candidate.received_at >= attempt.delivery_deadline or candidate.received_at >= challenge.expires_at:
                raise StoreError(422, "candidate is outside the delivery window", CapabilityState.EXPIRED)
            if candidate.source_expires_at <= now:
                raise StoreError(422, "source capability expired", CapabilityState.EXPIRED)
            profile = self.profiles[candidate.source_profile_id]
            if candidate.source_expires_at <= candidate.received_at:
                raise StoreError(422, "source capability expiry is invalid", CapabilityState.EXPIRED)
            if candidate.source_expires_at > candidate.received_at + timedelta(
                seconds=profile.timing.source_retention_seconds
            ):
                raise StoreError(422, "source capability expiry exceeds retention policy", CapabilityState.EXPIRED)
            if candidate.deduplication_uncertain:
                self._transition_final_unlocked(
                    challenge,
                    CapabilityState.AMBIGUOUS,
                    "source representation deduplication is uncertain",
                )
                attempt.state = AttemptState.AMBIGUOUS
                raise StoreError(
                    409,
                    "source representation deduplication is uncertain",
                    CapabilityState.AMBIGUOUS,
                )
            if candidate.source_cursor:
                baseline = self._baseline_for_candidate(attempt, candidate.source_cursor)
                after_baseline = (
                    self._cursor_after(candidate.source_cursor, baseline)
                    if baseline is not None
                    else None
                )
                if after_baseline is not True:
                    reason = (
                        "candidate source cursor is not newer than baseline"
                        if after_baseline is False
                        else "candidate source cursor ordering is unavailable"
                    )
                    raise StoreError(422, reason, CapabilityState.EXPIRED)
            elif any(
                baseline.reliable and baseline.value not in {"0", "uninitialized"}
                for baseline in self._attempt_baselines(attempt)
            ):
                raise StoreError(422, "candidate has no reliable source cursor after baseline", CapabilityState.EXPIRED)
            if not self._candidate_matches_profile(candidate, profile):
                raise StoreError(422, "candidate source identity does not match profile", CapabilityState.REJECTED)
            route = self.source_event_routes[candidate.source_event_id]
            if route and challenge.challenge_id not in route:
                for other_id in route:
                    other = self.challenges.get(other_id)
                    if other and other.state in ACTIVE_CHALLENGE_STATES:
                        self._transition_final_unlocked(other, CapabilityState.AMBIGUOUS, "source event matched multiple challenges")
                self._transition_final_unlocked(challenge, CapabilityState.AMBIGUOUS, "source event matched multiple challenges")
                raise StoreError(409, "source event matched multiple active challenges", CapabilityState.AMBIGUOUS)
            route.add(challenge.challenge_id)
            self.source_event_fingerprints[candidate.source_event_id] = fingerprint
            self.ingestion_sequence += 1
            attempt.candidates.append(CandidateRecord(candidate, self.ingestion_sequence, now))
            attempt.last_candidate_at = now
            attempt.state = AttemptState.CANDIDATE
            challenge.state = CapabilityState.CANDIDATE
            if attempt.attempt_id not in self.candidate_tasks or self.candidate_tasks[attempt.attempt_id].done():
                self.candidate_tasks[attempt.attempt_id] = asyncio.create_task(self._settle_attempt(attempt.attempt_id))
            self.candidate_idempotency[candidate.idempotency_key] = candidate.source_event_id
            self.candidate_idempotency_fingerprints[candidate.idempotency_key] = fingerprint
            if candidate.source_cursor:
                cursor_key = self._source_cursor_key(
                    profile.physical_binding_id,
                    candidate.source_cursor.kind,
                )
                current = self._stored_source_cursor(
                    profile.physical_binding_id,
                    candidate.source_cursor.kind,
                )
                comparison = (
                    self._cursor_after(candidate.source_cursor, current)
                    if current is not None
                    else True
                )
                if current is None or comparison is True or (
                    comparison is None and candidate.source_cursor.kind == "imap"
                ):
                    self.source_high_water[cursor_key] = candidate.source_cursor
                    if candidate.source_cursor.kind == _channel_cursor_kind(profile.channel):
                        self.source_high_water[profile.physical_binding_id] = candidate.source_cursor
                try:
                    self.source_sequence[cursor_key] = max(
                        self.source_sequence[cursor_key], int(candidate.source_cursor.value)
                    )
                except ValueError:
                    self.source_sequence[cursor_key] += 1
            else:
                self.source_sequence[profile.physical_binding_id] += 1
            return None, True

    async def mark_ambiguous(
        self,
        challenge_id: str,
        attempt_id: str,
        reason: str,
        authenticated_device_id: str,
        idempotency_key: str,
    ) -> None:
        async with self.lock:
            fingerprint = self.secret_buffer.fingerprint(
                f"{challenge_id}|{attempt_id}|{authenticated_device_id}|{reason}"
            )
            prior = self.ambiguity_idempotency.get(idempotency_key)
            if prior is not None:
                if prior != fingerprint:
                    raise StoreError(409, "ambiguity idempotency key is bound to different data")
                return
            challenge = self.challenges.get(challenge_id)
            if challenge is None:
                raise StoreError(404, "challenge not found")
            if challenge.device_id != authenticated_device_id:
                raise StoreError(403, "challenge is bound to another device")
            attempt = next((value for value in challenge.attempts if value.attempt_id == attempt_id), None)
            if attempt is None:
                raise StoreError(404, "delivery attempt not found")
            if challenge.state not in {CapabilityState.ROUTED, CapabilityState.WAITING, CapabilityState.CANDIDATE}:
                raise StoreError(409, "challenge is not accepting ambiguity reports", challenge.state)
            attempt.state = AttemptState.AMBIGUOUS
            self._transition_final_unlocked(challenge, CapabilityState.AMBIGUOUS, reason)
            self.ambiguity_idempotency[idempotency_key] = fingerprint

    async def expire_stale(self) -> None:
        async with self.lock:
            now = utc_now()
            for challenge in list(self.challenges.values()):
                if challenge.state in FINAL_CHALLENGE_STATES:
                    continue
                if now >= challenge.expires_at:
                    self._transition_final_unlocked(challenge, CapabilityState.EXPIRED, "logical challenge expired")
                    continue
                profile = self.profiles.get(challenge.request.source_profile_id)
                queue_timeout = profile.timing.queue_timeout_seconds if profile else 300
                if challenge.state is CapabilityState.QUEUED and now >= challenge.issued_at + timedelta(seconds=queue_timeout):
                    challenge.state = CapabilityState.NO_DELIVERY
                    self._release_and_promote_unlocked(challenge)
                    continue
                attempt = self._active_attempt(challenge)
                if attempt and now >= attempt.delivery_deadline and not attempt.candidates:
                    attempt.state = AttemptState.NO_DELIVERY
                    challenge.state = CapabilityState.NO_DELIVERY
                    self._release_and_promote_unlocked(challenge)
            for capability in self.capabilities.values():
                challenge = self.challenges.get(capability.challenge_id)
                if capability.state is CapabilityState.CLAIMED and (
                    capability.claim_expires_at is None or now >= capability.claim_expires_at
                ):
                    if challenge:
                        self._transition_final_unlocked(challenge, CapabilityState.DELIVERY_UNKNOWN, "claim lease expired")
                elif capability.state is CapabilityState.AVAILABLE and now >= capability.expires_at:
                    if challenge:
                        self._transition_final_unlocked(challenge, CapabilityState.EXPIRED, "capability expired")

    def _safe_source_metadata(self, candidate: CandidateSubmission) -> dict[str, Any]:
        return {
            "source_fingerprint": self.secret_buffer.fingerprint(
                f"{candidate.channel.value}|{candidate.source_event_id}|{candidate.source_profile_id}|{candidate.sender or ''}|{candidate.package_name or ''}"
            ),
            "source_profile_id": candidate.source_profile_id,
            "sender_present": candidate.sender is not None,
            "recipient_present": candidate.recipient is not None,
            "package_present": candidate.package_name is not None,
            "provider_attempt_present": candidate.provider_attempt_id is not None,
            "order_source": candidate.match_facts.order_source.value,
        }

    def _view_challenge_unlocked(self, challenge_id: str) -> ChallengeView:
        challenge = self.challenges.get(challenge_id)
        if not challenge:
            raise StoreError(404, "challenge not found")
        profile = self._profile_for_challenge(challenge)
        attempts = [
            DeliveryAttemptView(
                attempt_id=a.attempt_id,
                attempt_number=a.attempt_number,
                state=a.state,
                requested_at=a.requested_at,
                delivery_deadline=a.delivery_deadline,
                source_baseline=a.source_baseline,
                source_baselines=self._attempt_baselines(a),
                supersedes_attempt_id=a.supersedes_attempt_id,
                candidate_count=len(a.candidates),
                selected_source_event_id=a.selected_source_event_id,
            )
            for a in challenge.attempts
        ]
        current = self._active_attempt(challenge)
        return ChallengeView(
            challenge_id=challenge.challenge_id,
            workspace_id=challenge.request.workspace_id,
            run_id=challenge.request.run_id,
            identity_id=profile.identity_id,
            source_profile_id=profile.source_profile_id,
            physical_binding_id=profile.physical_binding_id,
            collision_domain_id=profile.collision_domain_id,
            target_service=challenge.request.target_service,
            expected_tenant_id=challenge.request.expected_tenant_id,
            expected_privilege=challenge.request.expected_privilege,
            channel=profile.channel,
            device_id=challenge.device_id,
            state=challenge.state,
            issued_at=challenge.issued_at,
            expires_at=challenge.expires_at,
            delivery_deadline=current.delivery_deadline if current else None,
            queue_position=self._queue_position_unlocked(challenge),
            queue_deadline=(
                challenge.issued_at + timedelta(seconds=profile.timing.queue_timeout_seconds)
                if challenge.state is CapabilityState.QUEUED
                else None
            ),
            capability_id=challenge.capability_id,
            claim_owner=challenge.claim_owner,
            claim_expires_at=challenge.claim_expires_at,
            attempts=attempts,
            source_metadata=challenge.source_metadata,
            audit_reference=challenge.audit_reference,
        )

    async def view_challenge(self, challenge_id: str) -> ChallengeView:
        async with self.lock:
            return self._view_challenge_unlocked(challenge_id)

    async def pending_for_device(self, device_id: str) -> list[ChallengeView]:
        async with self.lock:
            return [
                self._view_challenge_unlocked(c.challenge_id)
                for c in self.challenges.values()
                if c.device_id == device_id and c.state in {
                    CapabilityState.ROUTED,
                    CapabilityState.WAITING,
                    CapabilityState.CANDIDATE,
                }
            ]

    async def exception_for(self, challenge_id: str) -> ExceptionView:
        async with self.lock:
            challenge = self.challenges.get(challenge_id)
            if not challenge:
                raise StoreError(404, "challenge not found")
            if challenge.state is CapabilityState.CONSUMED:
                raise StoreError(409, "challenge has no active exception", challenge.state)
            return ExceptionView(
                exception_type=challenge.state.value,
                challenge_id=challenge.challenge_id,
                state=challenge.state,
                affected_run_id=challenge.request.run_id,
                required_action=EXCEPTION_ACTIONS[challenge.state],
                coverage_impact="This challenge cannot count as passed until a fresh valid capability and independent verification succeed.",
            )

    async def cancel(self, challenge_id: str, idempotency_key: str) -> None:
        async with self.lock:
            fingerprint = self.secret_buffer.fingerprint(challenge_id)
            prior = self.cancel_idempotency.get(idempotency_key)
            if prior is not None:
                if prior != fingerprint:
                    raise StoreError(409, "cancellation idempotency key is bound to different data")
                return
            challenge = self.challenges.get(challenge_id)
            if not challenge:
                raise StoreError(404, "challenge not found")
            if challenge.state in FINAL_CHALLENGE_STATES:
                if challenge.state is CapabilityState.CANCELLED:
                    self.cancel_idempotency[idempotency_key] = fingerprint
                    return
                raise StoreError(409, "challenge is already final", challenge.state)
            self._transition_final_unlocked(challenge, CapabilityState.CANCELLED, "worker cancelled challenge")
            self.cancel_idempotency[idempotency_key] = fingerprint

    async def claim(
        self,
        capability_id: str,
        worker_id: str,
        run_id: str,
        claim_token: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[Capability, str, str]:
        async with self.lock:
            capability = self.capabilities.get(capability_id)
            if not capability:
                raise StoreError(404, "capability not found")
            challenge = self.challenges[capability.challenge_id]
            if challenge.request.run_id != run_id:
                raise StoreError(403, "claim run does not match challenge")
            if idempotency_key:
                request_fingerprint = self.secret_buffer.fingerprint(
                    f"{capability_id}|{worker_id}|{run_id}"
                )
                prior = self.claim_idempotency.get(idempotency_key)
                if prior:
                    if prior.get("fingerprint") != request_fingerprint:
                        raise StoreError(409, "claim idempotency key is bound to different data")
                    if prior.get("capability_id") != capability_id or prior.get("worker_id") != worker_id:
                        raise StoreError(409, "claim idempotency key is bound to different data")
                    if capability.state is CapabilityState.CLAIMED:
                        if not self._claim_token_matches(capability, claim_token):
                            if capability.claim_token is None:
                                self._transition_final_unlocked(
                                    challenge,
                                    CapabilityState.DELIVERY_UNKNOWN,
                                    "claim token is unavailable after gateway recovery",
                                )
                            raise StoreError(409, "capability claim cannot be resumed", CapabilityState.DELIVERY_UNKNOWN)
                        try:
                            token = claim_token or capability.claim_token
                            if token is None:
                                raise ValueError("claim token is unavailable")
                            capability.claim_token = token
                            return capability, token, self.secret_buffer.get(
                                capability_id, capability.encrypted_secret
                            )
                        except Exception as exc:
                            self._transition_final_unlocked(
                                challenge, CapabilityState.DELIVERY_UNKNOWN, "capability secret unavailable"
                            )
                            raise StoreError(409, "capability secret is unavailable", CapabilityState.DELIVERY_UNKNOWN) from exc
            self._ensure_not_expired_unlocked(challenge)
            now = utc_now()
            if capability.state is CapabilityState.CLAIMED:
                if capability.claim_owner != worker_id or not self._claim_token_matches(capability, claim_token):
                    raise StoreError(409, "capability is claimed by another worker", CapabilityState.CLAIMED)
                if not capability.claim_expires_at or now >= capability.claim_expires_at:
                    self._transition_final_unlocked(challenge, CapabilityState.DELIVERY_UNKNOWN, "claim lease expired")
                    raise StoreError(409, "claim lease expired", CapabilityState.DELIVERY_UNKNOWN)
                try:
                    token = claim_token or capability.claim_token
                    if token is None:
                        raise ValueError("claim token is unavailable")
                    capability.claim_token = token
                    return capability, token, self.secret_buffer.get(capability_id, capability.encrypted_secret)
                except Exception as exc:
                    self._transition_final_unlocked(challenge, CapabilityState.DELIVERY_UNKNOWN, "capability secret unavailable")
                    raise StoreError(409, "capability secret is unavailable", CapabilityState.DELIVERY_UNKNOWN) from exc
            if capability.state is not CapabilityState.AVAILABLE:
                raise StoreError(409, "capability is not claimable", capability.state)
            remaining = (capability.expires_at - now).total_seconds()
            lease_seconds = min(CLAIM_LEASE_SECONDS, remaining - CLAIM_SAFETY_MARGIN_SECONDS)
            if lease_seconds <= 0:
                self._transition_final_unlocked(challenge, CapabilityState.EXPIRED, "not enough validity remains")
                raise StoreError(409, "not enough validity remains to claim", CapabilityState.EXPIRED)
            try:
                secret = self.secret_buffer.get(capability_id, capability.encrypted_secret)
            except Exception as exc:
                self._transition_final_unlocked(challenge, CapabilityState.DELIVERY_UNKNOWN, "capability secret unavailable")
                raise StoreError(409, "capability secret is unavailable", CapabilityState.DELIVERY_UNKNOWN) from exc
            token = secrets.token_urlsafe(32)
            capability.state = CapabilityState.CLAIMED
            capability.claim_owner = worker_id
            capability.claim_token = token
            capability.claim_token_fingerprint = self.secret_buffer.fingerprint(token)
            capability.claim_expires_at = now + timedelta(seconds=lease_seconds)
            challenge.state = CapabilityState.CLAIMED
            challenge.claim_owner = worker_id
            challenge.claim_expires_at = capability.claim_expires_at
            if idempotency_key:
                self.claim_idempotency[idempotency_key] = {
                    "fingerprint": request_fingerprint,
                    "capability_id": capability_id,
                    "worker_id": worker_id,
                    "claim_token": token,
                }
            return capability, token, secret

    async def finalize(
        self,
        capability_id: str,
        worker_id: str,
        run_id: str,
        claim_token: str | None,
        state: CapabilityState,
        idempotency_key: str | None = None,
    ) -> None:
        async with self.lock:
            capability = self.capabilities.get(capability_id)
            if not capability:
                raise StoreError(404, "capability not found")
            challenge = self.challenges[capability.challenge_id]
            if challenge.request.run_id != run_id:
                raise StoreError(403, "finalization run does not match challenge")
            if idempotency_key:
                request_fingerprint = self.secret_buffer.fingerprint(
                    f"{capability_id}|{worker_id}|{run_id}|{claim_token or ''}|{state.value}"
                )
                prior_fingerprint = self.finalize_idempotency.get(idempotency_key)
                if prior_fingerprint is not None:
                    if prior_fingerprint != request_fingerprint:
                        raise StoreError(409, "finalization idempotency key is bound to different data")
                    return
            if (
                capability.state == state
                and state in {CapabilityState.CONSUMED, CapabilityState.REJECTED, CapabilityState.INVALIDATED}
                and capability.finalized_worker_id == worker_id
                and capability.finalized_run_id == run_id
                and capability.finalized_claim_fingerprint
                and claim_token
                and secrets.compare_digest(
                    capability.finalized_claim_fingerprint,
                    self.secret_buffer.fingerprint(claim_token),
                )
            ):
                return
            if capability.claim_owner != worker_id or not self._claim_token_matches(capability, claim_token):
                raise StoreError(403, "worker does not own capability claim")
            if capability.claim_expires_at is None or utc_now() >= capability.claim_expires_at:
                self._transition_final_unlocked(challenge, CapabilityState.DELIVERY_UNKNOWN, "claim lease expired")
                raise StoreError(409, "claim lease expired", CapabilityState.DELIVERY_UNKNOWN)
            if state not in {CapabilityState.CONSUMED, CapabilityState.REJECTED, CapabilityState.INVALIDATED}:
                raise StoreError(422, "invalid final capability state")
            capability.state = state
            capability.encrypted_secret = b""
            if state is CapabilityState.CONSUMED:
                capability.consumed_at = utc_now()
            capability.finalized_claim_fingerprint = self.secret_buffer.fingerprint(claim_token)
            capability.finalized_worker_id = worker_id
            capability.finalized_run_id = run_id
            capability.claim_token = None
            capability.claim_token_fingerprint = None
            capability.claim_owner = None
            capability.claim_expires_at = None
            challenge.state = state
            challenge.claim_owner = None
            challenge.claim_expires_at = None
            if idempotency_key:
                self.finalize_idempotency[idempotency_key] = request_fingerprint
            self._release_and_promote_unlocked(challenge)

    async def verify_authentication(self, verification: AuthenticationVerification) -> CoverageRecord:
        async with self.lock:
            verification_fingerprint = self.secret_buffer.fingerprint(
                str(verification.model_dump(mode="json"))
            )
            prior_verification = self.verification_idempotency.get(verification.idempotency_key)
            if prior_verification is not None:
                if prior_verification != verification_fingerprint:
                    raise StoreError(409, "verification idempotency key is bound to different data")
                prior_record = self.coverage.get(verification.capability_id)
                if prior_record is not None:
                    return prior_record
            challenge = self.challenges.get(verification.challenge_id)
            capability = self.capabilities.get(verification.capability_id)
            if not challenge or not capability:
                raise StoreError(404, "challenge or capability not found")
            if challenge.request.run_id != verification.run_id or challenge.capability_id != capability.capability_id:
                raise StoreError(403, "verification does not match challenge")
            common = dict(
                run_id=verification.run_id,
                challenge_id=verification.challenge_id,
                capability_id=verification.capability_id,
                identity_id=verification.observed_identity_id,
                target_service=verification.observed_target_service,
                expected_tenant_id=challenge.request.expected_tenant_id,
                expected_privilege=challenge.request.expected_privilege,
                observed_tenant_id=verification.observed_tenant_id,
                observed_privilege=verification.observed_privilege,
                evidence_reference=self._safe_reason(verification.evidence_reference),
            )
            if challenge.state is not CapabilityState.CONSUMED:
                result = self._save_coverage(CoverageRecord(**common, status="inconclusive", reason=f"capability state is {challenge.state.value}"))
                self.verification_idempotency[verification.idempotency_key] = verification_fingerprint
                return result
            if not verification.authenticated:
                result = self._save_coverage(CoverageRecord(**common, status="failed", reason="target authentication did not succeed"))
                self.verification_idempotency[verification.idempotency_key] = verification_fingerprint
                return result
            profile = self._profile_for_challenge(challenge)
            if (
                verification.observed_identity_id != profile.identity_id
                or verification.observed_target_service != challenge.request.target_service
                or verification.observed_tenant_id != challenge.request.expected_tenant_id
                or verification.observed_privilege != challenge.request.expected_privilege
            ):
                result = self._save_coverage(CoverageRecord(**common, status="inconclusive", reason="post-authentication identity, tenant, privilege or target mismatch"))
                self.verification_idempotency[verification.idempotency_key] = verification_fingerprint
                return result
            result = self._save_coverage(CoverageRecord(**common, status="passed"))
            self.verification_idempotency[verification.idempotency_key] = verification_fingerprint
            return result

    def _save_coverage(self, record: CoverageRecord) -> CoverageRecord:
        self.coverage[record.capability_id] = record
        return record

    def _safe_reason(self, reason: str) -> str:
        return re.sub(r"\b\d{4,8}\b", "[redacted-code]", str(reason)).replace("\r", " ").replace("\n", " ").replace("\t", " ").strip()[:200]

    def _claim_token_matches(self, capability: Capability, token: str | None) -> bool:
        if not token:
            return False
        if capability.claim_token is not None and secrets.compare_digest(capability.claim_token, token):
            return True
        if capability.claim_token_fingerprint is not None:
            return secrets.compare_digest(
                capability.claim_token_fingerprint,
                self.secret_buffer.fingerprint(token),
            )
        return False

    def event_for(self, capability: Capability, event_cursor: int = 1) -> CapabilityAvailableEvent:
        challenge = self.challenges[capability.challenge_id]
        profile = self.profiles[challenge.request.source_profile_id]
        return CapabilityAvailableEvent(
            # The capability is immutable; a deterministic event ID makes a
            # retry or a gateway restart an at-least-once redelivery rather
            # than a second logical notification.
            event_id=f"evt_{capability.capability_id}",
            event_cursor=event_cursor,
            challenge_id=challenge.challenge_id,
            capability_id=capability.capability_id,
            workspace_id=challenge.request.workspace_id,
            run_id=challenge.request.run_id,
            source_profile_id=profile.source_profile_id,
            device_id=capability.device_id,
            channel=profile.channel,
            source_metadata=capability.source_metadata,
            received_at=capability.received_at,
            expires_at=capability.expires_at,
            capability_reference=capability.capability_id,
        )
