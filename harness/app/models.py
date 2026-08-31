from __future__ import annotations

from datetime import datetime
from enum import StrEnum
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Channel(StrEnum):
    SMS = "sms"
    EMAIL = "email"
    PUSH_OTP = "push_otp"


class RoutingMode(StrEnum):
    EXCLUSIVE = "exclusive"
    PARTITIONED = "partitioned"


class CapabilityState(StrEnum):
    REQUESTED = "requested"
    QUEUED = "queued"
    ROUTED = "routed"
    WAITING = "waiting"
    CANDIDATE = "candidate"
    AVAILABLE = "available"
    CLAIMED = "claimed"
    CONSUMED = "consumed"
    REJECTED = "rejected"
    AMBIGUOUS = "ambiguous"
    NO_DELIVERY = "no_delivery"
    EXPIRED = "expired"
    DEVICE_UNAVAILABLE = "device_unavailable"
    DELIVERY_UNKNOWN = "delivery_unknown"
    INVALIDATED = "invalidated"
    CANCELLED = "cancelled"


class AttemptState(StrEnum):
    OPEN = "open"
    CANDIDATE = "candidate"
    SELECTED = "selected"
    SUPERSEDED = "superseded"
    NO_DELIVERY = "no_delivery"
    AMBIGUOUS = "ambiguous"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class OrderSource(StrEnum):
    PROVIDER_ATTEMPT_ID = "provider_attempt_id"
    PROVIDER_SEQUENCE = "provider_sequence"
    SOURCE_CURSOR = "source_cursor"
    OBSERVED_AT = "observed_at"
    INGESTION_SEQUENCE = "ingestion_sequence"


def _required_id(value: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError("identifier must not be blank")
    if len(value) > 256:
        raise ValueError("identifier is too long")
    return value


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return value


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Workspace(StrictModel):
    workspace_id: str
    label: str = Field(min_length=1, max_length=200)
    enabled: bool = True

    _id = field_validator("workspace_id")(_required_id)


class Identity(StrictModel):
    identity_id: str
    workspace_id: str
    label: str = Field(min_length=1, max_length=200)
    enabled: bool = True

    _ids = field_validator("identity_id", "workspace_id")(_required_id)


class TimingPolicy(StrictModel):
    quiet_period_seconds: int = Field(default=5, ge=1, le=15)
    delivery_window_seconds: int = Field(default=120, ge=30, le=600)
    queue_timeout_seconds: int = Field(default=300, ge=30, le=900)
    max_challenge_lifetime_seconds: int = Field(default=900, ge=60, le=1800)
    max_attempts: int = Field(default=3, ge=1, le=3)
    source_retention_seconds: int = Field(default=600, ge=60, le=3600)


class ParserProfile(StrictModel):
    """Bounded parser configuration; arbitrary backtracking regex is excluded."""

    code_min_length: int = Field(default=4, ge=4, le=8)
    code_max_length: int = Field(default=8, ge=4, le=8)
    required_marker: str | None = Field(default=None, max_length=128)
    marker_case_sensitive: bool = False
    resend_semantics: Literal["latest_attempt_wins"] = "latest_attempt_wins"

    @model_validator(mode="after")
    def validate_code_range(self) -> "ParserProfile":
        if self.code_min_length > self.code_max_length:
            raise ValueError("code_min_length must not exceed code_max_length")
        return self


class SourceSelectors(StrictModel):
    """Selector values are configuration facts; secrets are never represented here."""

    subscription_id: str | None = Field(default=None, max_length=128)
    line_fingerprint: str | None = Field(default=None, max_length=128)
    sender: str | None = Field(default=None, max_length=320)
    recipient: str | None = Field(default=None, max_length=320)
    delivered_to: str | None = Field(default=None, max_length=320)
    original_recipient: str | None = Field(default=None, max_length=320)
    subject_marker: str | None = Field(default=None, max_length=128)
    body_marker: str | None = Field(default=None, max_length=128)
    package_name: str | None = Field(default=None, max_length=256)
    signing_certificate_sha256: str | None = Field(default=None, max_length=128)
    provider_attempt_id: str | None = Field(default=None, max_length=256)
    partition_marker: str | None = Field(default=None, max_length=128)
    mailbox_connection_id: str | None = Field(default=None, max_length=256)


class PhysicalBinding(StrictModel):
    physical_binding_id: str
    device_id: str
    channel: Channel
    label: str = Field(min_length=1, max_length=128)
    source_kind: Literal["sms_subscription", "imap_mailbox", "notification_package"]
    local_secret_ref: str | None = Field(default=None, max_length=256)
    revision: int = Field(default=1, ge=1)
    enabled: bool = True

    _id = field_validator("physical_binding_id", "device_id")( _required_id)


class SourceProfile(StrictModel):
    source_profile_id: str
    workspace_id: str
    identity_id: str
    label: str = Field(min_length=1, max_length=128)
    channel: Channel
    physical_binding_id: str
    collision_domain_id: str
    routing_mode: RoutingMode
    selectors: SourceSelectors
    parser: ParserProfile = Field(default_factory=ParserProfile)
    timing: TimingPolicy = Field(default_factory=TimingPolicy)
    revision: int = Field(default=1, ge=1)
    enabled: bool = True
    assigned_device_id: str

    _ids = field_validator(
        "source_profile_id",
        "workspace_id",
        "identity_id",
        "physical_binding_id",
        "collision_domain_id",
        "assigned_device_id",
    )(_required_id)

    @model_validator(mode="after")
    def validate_source(self) -> "SourceProfile":
        if self.channel is Channel.EMAIL and not self.selectors.mailbox_connection_id:
            raise ValueError("email profiles require mailbox_connection_id")
        if self.channel is Channel.PUSH_OTP and (
            not self.selectors.package_name or not self.selectors.signing_certificate_sha256
        ):
            raise ValueError("push_otp profiles require package and signing certificate")
        if self.channel is Channel.SMS and (
            (self.selectors.package_name is None) != (self.selectors.signing_certificate_sha256 is None)
        ):
            raise ValueError("SMS notification fallback requires package and signing certificate together")
        if self.selectors.signing_certificate_sha256 and not re.fullmatch(
            r"[0-9a-fA-F]{64}", self.selectors.signing_certificate_sha256
        ):
            raise ValueError("signing certificate selector must be a SHA-256 hex fingerprint")
        if self.channel is Channel.EMAIL and (
            self.selectors.subscription_id
            or self.selectors.package_name
            or self.selectors.signing_certificate_sha256
        ):
            raise ValueError("email profiles cannot contain SMS or push selectors")
        if self.channel is Channel.PUSH_OTP and (
            self.selectors.mailbox_connection_id or self.selectors.subscription_id
        ):
            raise ValueError("push profiles cannot contain mailbox or SMS selectors")
        if self.routing_mode is RoutingMode.PARTITIONED and not (
            self.selectors.partition_marker
            or self.selectors.recipient
            or self.selectors.delivered_to
            or self.selectors.original_recipient
            or self.selectors.subject_marker
            or self.selectors.body_marker
            or self.selectors.provider_attempt_id
        ):
            raise ValueError("partitioned profiles require an observable partition selector")
        if self.channel is Channel.SMS and not any(
            (
                self.selectors.subscription_id,
                self.selectors.line_fingerprint,
                self.selectors.sender,
                self.selectors.body_marker,
                self.selectors.partition_marker,
                self.selectors.package_name,
                self.selectors.signing_certificate_sha256,
            )
        ):
            raise ValueError("SMS profiles require at least one source selector")
        return self


class ProfileAssignment(StrictModel):
    source_profile: SourceProfile
    assignment_id: str
    device_id: str
    issued_at: datetime
    expires_at: datetime
    signature: str = Field(min_length=16)

    _ids = field_validator("assignment_id", "device_id")(_required_id)
    _times = field_validator("issued_at", "expires_at")(_aware)

    @model_validator(mode="after")
    def validate_assignment(self) -> "ProfileAssignment":
        if self.source_profile.assigned_device_id != self.device_id:
            raise ValueError("profile assignment device does not match profile")
        if self.expires_at <= self.issued_at:
            raise ValueError("assignment expiry must follow issuance")
        return self


class ProfileReadiness(StrictModel):
    source_profile_id: str
    revision: int = Field(ge=1)
    ready: bool
    reason: str | None = Field(default=None, max_length=200)
    last_source_event_at: datetime | None = None

    _id = field_validator("source_profile_id")( _required_id)
    _time = field_validator("last_source_event_at")(_aware)


class DeviceRegistration(StrictModel):
    device_id: str
    public_key_base64: str | None = None
    capabilities: set[Channel] = Field(default_factory=set)

    _id = field_validator("device_id")( _required_id)


class EnrollmentRequest(StrictModel):
    device_id: str
    csr_pem: str = Field(min_length=128, max_length=32_768)

    _id = field_validator("device_id")( _required_id)


class DeviceRegistrationResponse(StrictModel):
    device_id: str
    device_token: str
    status: str
    assignment_signing_public_key_base64: str | None = None
    device_certificate_chain_pem: str | None = None
    device_certificate_serial: str | None = None
    device_certificate_fingerprint_sha256: str | None = None
    device_certificate_expires_at: datetime | None = None


class DeviceCertificateRotationRequest(StrictModel):
    csr_pem: str = Field(min_length=128, max_length=32_768)
    idempotency_key: str = Field(min_length=8, max_length=256)


class DeviceHeartbeat(StrictModel):
    device_id: str
    connectivity: Literal["connected", "offline", "unknown"]
    battery_percent: int = Field(ge=0, le=100)
    charging: bool
    app_version: str = Field(min_length=1, max_length=128)
    granted_permissions: dict[str, bool] = Field(default_factory=dict)
    profiles: list[ProfileReadiness] = Field(default_factory=list)
    clock_skew_seconds: float = Field(default=0, ge=-86400, le=86400)
    idempotency_key: str = Field(min_length=8, max_length=256)

    _id = field_validator("device_id")( _required_id)


class ChallengeRequest(StrictModel):
    challenge_id: str | None = Field(default=None, max_length=256)
    workspace_id: str
    run_id: str
    source_profile_id: str
    target_service: str = Field(min_length=1, max_length=256)
    expected_tenant_id: str = Field(min_length=1, max_length=256)
    expected_privilege: str = Field(min_length=1, max_length=256)
    idempotency_key: str = Field(min_length=8, max_length=256)

    _ids = field_validator("workspace_id", "run_id", "source_profile_id")(_required_id)


class RetryRequest(StrictModel):
    reason: Literal["no_delivery", "rejected", "expired", "provider_resend"] = "provider_resend"
    idempotency_key: str = Field(min_length=8, max_length=256)


class CancelRequest(StrictModel):
    idempotency_key: str = Field(min_length=8, max_length=256)


class DeviceRevocationRequest(StrictModel):
    idempotency_key: str = Field(min_length=8, max_length=256)


class AmbiguityReport(StrictModel):
    attempt_id: str
    reason: str = Field(min_length=1, max_length=200)
    idempotency_key: str = Field(min_length=8, max_length=256)

    _id = field_validator("attempt_id")(_required_id)


class SourceCursor(StrictModel):
    kind: Literal["sms", "imap", "notification", "local"]
    value: str = Field(min_length=1, max_length=512)
    reliable: bool = True


class SourceCursorReport(StrictModel):
    """A device-only high-water update containing no source content."""

    physical_binding_id: str
    channel: Channel
    source_cursor: SourceCursor
    idempotency_key: str = Field(min_length=8, max_length=256)

    _id = field_validator("physical_binding_id")(_required_id)


class MatchFacts(StrictModel):
    physical_binding_match: bool
    source_profile_match: bool
    subscription_match: bool | None = None
    line_fingerprint_match: bool | None = None
    sender_match: bool | None = None
    recipient_match: bool | None = None
    mailbox_connection_match: bool | None = None
    subject_marker_match: bool | None = None
    body_marker_match: bool | None = None
    partition_match: bool | None = None
    package_match: bool | None = None
    certificate_match: bool | None = None
    provider_attempt_match: bool | None = None
    timestamp_valid: bool
    order_source: OrderSource
    order_value: str = Field(min_length=1, max_length=512)


class CandidateSubmission(StrictModel):
    challenge_id: str
    attempt_id: str
    device_id: str
    source_profile_id: str
    physical_binding_id: str
    channel: Channel
    representation: Literal["sms_direct", "notification", "imap", "local", "provider"] = "provider"
    source_event_id: str
    otp: str = Field(min_length=4, max_length=8, pattern=r"^\d{4,8}$")
    received_at: datetime
    source_expires_at: datetime
    provider_attempt_id: str | None = Field(default=None, max_length=256)
    provider_message_id: str | None = Field(default=None, max_length=256)
    sender: str | None = Field(default=None, max_length=320)
    line_fingerprint: str | None = Field(default=None, max_length=128)
    recipient: str | None = Field(default=None, max_length=320)
    delivered_to: str | None = Field(default=None, max_length=320)
    original_recipient: str | None = Field(default=None, max_length=320)
    recipient_addresses: list[str] = Field(default_factory=list, max_length=32)
    mailbox_connection_id: str | None = Field(default=None, max_length=256)
    subject: str | None = Field(default=None, max_length=512)
    package_name: str | None = Field(default=None, max_length=256)
    signing_certificate_sha256: str | None = Field(default=None, max_length=128)
    subscription_id: str | None = Field(default=None, max_length=128)
    partition_value: str | None = Field(default=None, max_length=128)
    deduplication_uncertain: bool = False
    source_cursor: SourceCursor | None = None
    match_facts: MatchFacts
    idempotency_key: str = Field(min_length=8, max_length=256)

    _ids = field_validator(
        "challenge_id",
        "attempt_id",
        "device_id",
        "source_profile_id",
        "physical_binding_id",
        "source_event_id",
    )(_required_id)
    _times = field_validator("received_at", "source_expires_at")(_aware)

    @field_validator("recipient_addresses")
    @classmethod
    def _addresses_are_bounded(cls, values: list[str]) -> list[str]:
        for value in values:
            if not value.strip() or len(value) > 320 or any(char in value for char in "\r\n\x00"):
                raise ValueError("recipient address is invalid")
        return values


class DeliveryAttemptView(StrictModel):
    attempt_id: str
    attempt_number: int = Field(ge=1)
    state: AttemptState
    requested_at: datetime
    delivery_deadline: datetime
    source_baseline: SourceCursor
    source_baselines: list[SourceCursor] = Field(default_factory=list)
    supersedes_attempt_id: str | None = None
    candidate_count: int = Field(default=0, ge=0)
    selected_source_event_id: str | None = None


class ChallengeView(StrictModel):
    challenge_id: str
    workspace_id: str
    run_id: str
    identity_id: str
    source_profile_id: str
    physical_binding_id: str
    collision_domain_id: str
    target_service: str
    expected_tenant_id: str
    expected_privilege: str
    channel: Channel
    device_id: str | None
    state: CapabilityState
    issued_at: datetime
    expires_at: datetime
    delivery_deadline: datetime | None = None
    queue_position: int | None = None
    queue_deadline: datetime | None = None
    capability_id: str | None = None
    claim_owner: str | None = None
    claim_expires_at: datetime | None = None
    attempts: list[DeliveryAttemptView] = Field(default_factory=list)
    source_metadata: dict[str, Any] = Field(default_factory=dict)
    audit_reference: str


class CapabilityAvailableEvent(StrictModel):
    event_version: Literal["2"] = "2"
    event_id: str
    event_type: Literal["capability.available"] = "capability.available"
    event_cursor: int = Field(ge=1)
    challenge_id: str
    capability_id: str
    workspace_id: str
    run_id: str
    source_profile_id: str
    device_id: str
    channel: Channel
    source_metadata: dict[str, Any] = Field(default_factory=dict)
    received_at: datetime
    expires_at: datetime
    capability_reference: str
    delivery_status: Literal["available"] = "available"


class ClaimRequest(StrictModel):
    run_id: str
    worker_id: str
    claim_token: str | None = None
    idempotency_key: str = Field(min_length=8, max_length=256)

    _ids = field_validator("run_id", "worker_id")(_required_id)


class ClaimResponse(StrictModel):
    capability_id: str
    challenge_id: str
    workspace_id: str
    run_id: str
    claim_token: str
    claimant_worker_id: str
    claim_expires_at: datetime
    otp: str


class StatusResponse(StrictModel):
    status: str
    detail: str | None = None


class ExceptionView(StrictModel):
    exception_type: str
    challenge_id: str
    state: CapabilityState
    affected_run_id: str
    required_action: str
    coverage_impact: str


class AuthenticationVerification(StrictModel):
    run_id: str
    challenge_id: str
    capability_id: str
    authenticated: bool
    observed_identity_id: str = Field(min_length=1)
    observed_target_service: str = Field(min_length=1)
    observed_tenant_id: str | None = None
    observed_privilege: str | None = None
    evidence_reference: str = Field(
        min_length=1,
        max_length=512,
        pattern=r"^[A-Za-z0-9._:/-]+$",
    )
    idempotency_key: str = Field(min_length=8, max_length=256)


class CoverageRecord(StrictModel):
    run_id: str
    challenge_id: str
    capability_id: str
    status: str
    identity_id: str
    target_service: str
    expected_tenant_id: str
    expected_privilege: str
    observed_tenant_id: str | None = None
    observed_privilege: str | None = None
    evidence_reference: str
    reason: str | None = None


class ProfileRegistration(StrictModel):
    profile: SourceProfile
    assignment_signature: str = Field(min_length=16)
    idempotency_key: str = Field(min_length=8, max_length=256)


class ErrorBody(StrictModel):
    code: str
    message: str
    retryable: bool = False
    request_id: str
    state: CapabilityState | None = None
    field_errors: dict[str, str] = Field(default_factory=dict)
