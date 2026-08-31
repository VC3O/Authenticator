from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import ssl
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, AsyncIterator

import uvicorn
from cryptography import x509
from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .certificates import (
    AssignmentSigner,
    CertificateAuthority,
    certificate_fingerprint,
    public_key_base64_from_csr,
    verify_profile_registration_signature,
)
from .models import (
    AuthenticationVerification,
    AmbiguityReport,
    CancelRequest,
    CapabilityAvailableEvent,
    CapabilityState,
    CandidateSubmission,
    ChallengeRequest,
    ChallengeView,
    ClaimRequest,
    ClaimResponse,
    DeviceCertificateRotationRequest,
    DeviceHeartbeat,
    DeviceRegistration,
    DeviceRegistrationResponse,
    DeviceRevocationRequest,
    EnrollmentRequest,
    ExceptionView,
    ProfileRegistration,
    RetryRequest,
    SourceCursorReport,
    StatusResponse,
)
from .postgres_store import PostgresStore
from .store import InMemoryStore, StoreError


MAX_DEVICE_EVENT_BYTES = 64 * 1024
DEVICE_HELLO_TIMEOUT_SECONDS = 10


class EventBus:
    """Harness event bus. Production persistence is supplied by the outbox adapter."""

    def __init__(self, durable_store: Any | None = None) -> None:
        self.durable_store = durable_store
        self.subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(set)
        self.replay: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.next_cursor: dict[str, int] = defaultdict(int)
        self.published: list[dict[str, Any]] = []
        self.lock = asyncio.Lock()

    async def publish(self, event: CapabilityAvailableEvent) -> CapabilityAvailableEvent:
        if self.durable_store is not None:
            event = await self.durable_store.persist_event(event)
        async with self.lock:
            if self.durable_store is None:
                cursor = self.next_cursor[event.run_id] + 1
                self.next_cursor[event.run_id] = cursor
                event = event.model_copy(update={"event_cursor": cursor})
            payload = jsonable_encoder(event)
            self.replay[event.run_id].append(payload)
            self.replay[event.run_id] = self.replay[event.run_id][-1000:]
            self.published.append(payload)
            self.published = self.published[-1000:]
            subscribers = list(self.subscribers[event.run_id])
        for queue in subscribers:
            await queue.put(payload)
        return event

    async def subscribe(
        self,
        run_id: str,
        after_cursor: int = 0,
    ) -> tuple[asyncio.Queue[dict[str, Any]], list[dict[str, Any]]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        async with self.lock:
            self.subscribers[run_id].add(queue)
            replay = [event for event in self.replay[run_id] if int(event.get("event_cursor", 0)) > after_cursor]
        if self.durable_store is not None:
            durable_replay, stale = await self.durable_store.replay_events(run_id, after_cursor)
            replay = durable_replay
            if stale:
                replay.insert(
                    0,
                    {
                        "event_version": "2",
                        "event_type": "events.resync_required",
                        "event_id": f"resync_{run_id}_{after_cursor}",
                        "run_id": run_id,
                        "after_cursor": after_cursor,
                    },
                )
        elif replay and after_cursor < int(replay[0].get("event_cursor", 0)) - 1:
            replay.insert(
                0,
                {
                    "event_version": "2",
                    "event_type": "events.resync_required",
                    "event_id": f"resync_{run_id}_{after_cursor}",
                    "run_id": run_id,
                    "after_cursor": after_cursor,
                },
            )
        return queue, replay

    async def unsubscribe(self, run_id: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        async with self.lock:
            self.subscribers[run_id].discard(queue)


class DeviceStreamRegistry:
    def __init__(self) -> None:
        self.connections: dict[str, set[WebSocket]] = defaultdict(set)
        self.lock = asyncio.Lock()

    async def add(self, device_id: str, websocket: WebSocket) -> None:
        async with self.lock:
            self.connections[device_id].add(websocket)

    async def remove(self, device_id: str, websocket: WebSocket) -> None:
        async with self.lock:
            self.connections[device_id].discard(websocket)
            if not self.connections[device_id]:
                self.connections.pop(device_id, None)

    async def send(self, device_id: str, payload: dict[str, Any]) -> None:
        async with self.lock:
            connections = list(self.connections.get(device_id, set()))
        stale: list[WebSocket] = []
        for websocket in connections:
            try:
                await websocket.send_json(payload)
            except Exception:
                stale.append(websocket)
        for websocket in stale:
            await self.remove(device_id, websocket)


def _error(exc: StoreError) -> HTTPException:
    detail: dict[str, Any] = {
        "code": re.sub(r"[^a-z0-9_]+", "_", exc.detail.lower()).strip("_")[:80] or "request_failed",
        "message": re.sub(r"\b\d{4,8}\b", "[redacted-code]", exc.detail)[:200],
        "retryable": exc.status_code in {409, 429, 503},
        "request_id": f"req_{os.urandom(8).hex()}",
    }
    if exc.state is not None:
        detail["state"] = exc.state.value
    return HTTPException(status_code=exc.status_code, detail=detail)


def _safe_transport_error(error: BaseException) -> str:
    return re.sub(r"\b\d{4,8}\b", "[redacted-code]", str(error)).replace("\r", " ").replace("\n", " ")[:160]


def client_certificate_fingerprint(scope: dict[str, Any]) -> str | None:
    tls = (scope.get("extensions") or {}).get("tls")
    if isinstance(tls, dict):
        chain = tls.get("client_cert_chain")
        if isinstance(chain, (list, tuple)) and chain:
            try:
                leaf = chain[0]
                certificate = leaf if isinstance(leaf, x509.Certificate) else x509.load_der_x509_certificate(leaf)
                return certificate_fingerprint(certificate)
            except (TypeError, ValueError):
                return None
    trusted_proxy = os.environ.get("AUTHENTICATOR_TRUSTED_PROXY_CIDR")
    client = scope.get("client")
    if not trusted_proxy or not isinstance(client, (list, tuple)) or not client:
        return None
    try:
        if ipaddress.ip_address(str(client[0])) not in ipaddress.ip_network(trusted_proxy, strict=False):
            return None
    except ValueError:
        return None
    values = [value for name, value in scope.get("headers", []) if name.lower() == b"x-client-certificate-sha256"]
    if len(values) != 1:
        return None
    try:
        fingerprint = values[0].decode("ascii").strip().lower()
    except UnicodeDecodeError:
        return None
    return fingerprint if re.fullmatch(r"[0-9a-f]{64}", fingerprint) else None


def create_app(
    store: InMemoryStore | None = None,
    bus: EventBus | None = None,
    test_mode: bool = False,
) -> FastAPI:
    if store is not None:
        state_store = store
    elif test_mode:
        state_store = InMemoryStore(
            bootstrap_token=os.environ.get("AUTHENTICATOR_BOOTSTRAP_TOKEN") or None,
            certificate_authority=CertificateAuthority.from_environment(test_mode=True),
            assignment_signer=AssignmentSigner.from_environment(test_mode=True),
            require_mtls=False,
        )
    else:
        assignment_signer = AssignmentSigner.from_environment(test_mode=False)
        if assignment_signer is None:
            raise ValueError("production gateway requires an assignment signing private key")
        state_store = PostgresStore.from_environment(
            bootstrap_token=os.environ.get("AUTHENTICATOR_BOOTSTRAP_TOKEN") or None,
            certificate_authority=CertificateAuthority.from_environment(test_mode=False),
            assignment_signer=assignment_signer,
            require_mtls=True,
            strict_enrollment_tokens=True,
        )
    if test_mode and state_store.certificate_authority is None:
        state_store.certificate_authority = CertificateAuthority.from_environment(test_mode=True)
    event_bus = bus or EventBus(
        durable_store=state_store if hasattr(state_store, "persist_event") else None
    )
    device_streams = DeviceStreamRegistry()

    worker_tokens: dict[str, str] = {}
    worker_workspaces: dict[str, set[str] | None] = {}
    raw_worker_tokens = os.environ.get("AUTHENTICATOR_WORKER_TOKENS")
    if raw_worker_tokens:
        try:
            parsed = json.loads(raw_worker_tokens)
        except json.JSONDecodeError as exc:
            raise ValueError("AUTHENTICATOR_WORKER_TOKENS must be a JSON object") from exc
        if not isinstance(parsed, dict) or not parsed:
            raise ValueError("AUTHENTICATOR_WORKER_TOKENS must be a non-empty JSON object")
        for worker_id, value in parsed.items():
            if isinstance(value, str) and value:
                worker_tokens[worker_id] = value
                worker_workspaces[worker_id] = None
            elif isinstance(value, dict) and isinstance(value.get("token"), str) and value["token"]:
                worker_tokens[worker_id] = value["token"]
                spaces = value.get("workspaces")
                worker_workspaces[worker_id] = set(spaces) if isinstance(spaces, list) and all(isinstance(x, str) for x in spaces) else None
            else:
                raise ValueError("worker token values must be strings or scoped objects")

    # Profile creation is a control-plane operation, not a worker operation.
    # Keep its credentials in a separate namespace so a pipeline token cannot
    # create or rewrite the source identities it is allowed to consume.
    control_plane_tokens: dict[str, str] = {}
    control_plane_workspaces: dict[str, set[str] | None] = {}
    control_plane_signing_public_key = os.environ.get("AUTHENTICATOR_CONTROL_PLANE_SIGNING_PUBLIC_KEY", "")
    raw_control_plane_tokens = os.environ.get("AUTHENTICATOR_CONTROL_PLANE_TOKENS")
    if raw_control_plane_tokens:
        try:
            parsed_control = json.loads(raw_control_plane_tokens)
        except json.JSONDecodeError as exc:
            raise ValueError("AUTHENTICATOR_CONTROL_PLANE_TOKENS must be a JSON object") from exc
        if not isinstance(parsed_control, dict) or not parsed_control:
            raise ValueError("AUTHENTICATOR_CONTROL_PLANE_TOKENS must be a non-empty JSON object")
        for control_id, value in parsed_control.items():
            if isinstance(value, str) and value:
                control_plane_tokens[control_id] = value
                control_plane_workspaces[control_id] = None
            elif isinstance(value, dict) and isinstance(value.get("token"), str) and value["token"]:
                control_plane_tokens[control_id] = value["token"]
                spaces = value.get("workspaces")
                control_plane_workspaces[control_id] = (
                    set(spaces)
                    if isinstance(spaces, list) and all(isinstance(item, str) for item in spaces)
                    else None
                )
            else:
                raise ValueError("control-plane token values must be strings or scoped objects")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        startup = getattr(state_store, "startup", None)
        shutdown = getattr(state_store, "shutdown", None)
        if startup is not None:
            await startup()
        cleanup_task = asyncio.create_task(_cleanup_expired_state())
        try:
            yield
        finally:
            cleanup_task.cancel()
            try:
                await cleanup_task
            except asyncio.CancelledError:
                pass
            for task in list(state_store.candidate_tasks.values()):
                task.cancel()
            if shutdown is not None:
                await shutdown()

    async def _cleanup_expired_state() -> None:
        while True:
            await state_store.expire_stale()
            await asyncio.sleep(1)

    app = FastAPI(title="Riftweld Authentication Capability Gateway", version="2.0.0", lifespan=lifespan)
    app.state.store = state_store
    app.state.events = event_bus
    app.state.device_streams = device_streams
    app.state.test_mode = test_mode
    app.state.transport_errors: list[dict[str, str]] = []

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Never serialize ``input`` from a validation error: it may contain an
        # OTP, a mailbox credential, or an entire source payload.
        field_errors: dict[str, str] = {}
        for item in exc.errors():
            location = ".".join(str(part) for part in item.get("loc", []) if part != "body")
            if location == "otp":
                location = "credential"
            field_errors[location or "request"] = str(item.get("type", "invalid"))[:80]
        return JSONResponse(
            status_code=422,
            content={
                "detail": {
                    "code": "validation_error",
                    "message": "request validation failed",
                    "retryable": False,
                    "request_id": f"req_{os.urandom(8).hex()}",
                    "field_errors": field_errors,
                }
            },
        )

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        value = exc.detail if isinstance(exc.detail, dict) else {}
        code = str(value.get("code", "request_failed"))[:80]
        message = str(value.get("message", "request failed"))[:200]
        message = re.sub(r"\b\d{4,8}\b", "[redacted-code]", message)
        payload: dict[str, Any] = {
            "code": code,
            "message": message,
            "retryable": bool(value.get("retryable", exc.status_code in {409, 429, 503})),
            "request_id": str(value.get("request_id", f"req_{os.urandom(8).hex()}")),
        }
        if value.get("state") is not None:
            state = value["state"]
            payload["state"] = state.value if isinstance(state, CapabilityState) else str(state)
        return JSONResponse(status_code=exc.status_code, content={"detail": payload})

    async def publish_capability(capability: Any) -> None:
        event = await event_bus.publish(state_store.event_for(capability))
        await device_streams.send(
            capability.device_id,
            {
                "event_version": "2",
                "event_type": "capability.ready",
                "event_id": f"ready_{capability.capability_id}",
                "challenge_id": capability.challenge_id,
                "source_profile_id": capability.source_profile_id,
                "capability_id": capability.capability_id,
                "expires_at": capability.expires_at.isoformat(),
                "event_cursor": event.event_cursor,
            },
        )

    async def publish_challenge_route(challenge: Any) -> None:
        if not challenge.device_id:
            return
        try:
            view = await state_store.view_challenge(challenge.challenge_id)
            if view.state not in {CapabilityState.ROUTED, CapabilityState.WAITING}:
                return
            attempt_id = view.attempts[-1].attempt_id if view.attempts else None
            await device_streams.send(
                challenge.device_id,
                {
                    "event_version": "2",
                    "event_type": "challenge.routed",
                    "event_id": f"route_{challenge.challenge_id}_{attempt_id or 'queued'}",
                    "challenge_id": challenge.challenge_id,
                    "workspace_id": challenge.request.workspace_id,
                    "run_id": challenge.request.run_id,
                    "source_profile_id": challenge.request.source_profile_id,
                    "device_id": challenge.device_id,
                    "channel": view.channel.value,
                    "attempt_id": attempt_id,
                    "queue_position": view.queue_position,
                    "expires_at": view.expires_at.isoformat(),
                },
            )
        except StoreError:
            # The authoritative status endpoint remains the recovery path for
            # a route event that is lost during a terminal-state transition.
            return

    state_store.on_capability_available = publish_capability
    state_store.on_challenge_routed = publish_challenge_route

    def record_transport_error(event_id: str, error: BaseException) -> None:
        app.state.transport_errors.append({"event_id": event_id, "error": _safe_transport_error(error)})
        app.state.transport_errors = app.state.transport_errors[-100:]

    def require_worker_token(
        x_worker_token: str | None = Header(default=None),
        x_worker_id: str | None = Header(default=None),
    ) -> str:
        if worker_tokens:
            if not x_worker_id or worker_tokens.get(x_worker_id) != x_worker_token:
                raise HTTPException(status_code=401, detail={"code": "worker_authentication_failed", "message": "worker authentication failed"})
            return x_worker_id
        if not test_mode:
            raise HTTPException(status_code=503, detail={"code": "worker_credentials_missing", "message": "production worker credentials are not configured"})
        expected = os.environ.get("AUTHENTICATOR_WORKER_TOKEN") or "test-worker-token"
        if x_worker_token != expected:
            raise HTTPException(status_code=401, detail={"code": "worker_authentication_failed", "message": "worker authentication failed"})
        return x_worker_id or "test-worker"

    def require_control_plane_token(
        x_control_plane_token: str | None = Header(default=None),
        x_control_plane_id: str | None = Header(default=None),
        x_worker_token: str | None = Header(default=None),
        x_worker_id: str | None = Header(default=None),
    ) -> str:
        if control_plane_tokens:
            if not x_control_plane_id or control_plane_tokens.get(x_control_plane_id) != x_control_plane_token:
                raise HTTPException(
                    status_code=401,
                    detail={"code": "control_plane_authentication_failed", "message": "control-plane authentication failed"},
                )
            return x_control_plane_id
        if not test_mode:
            raise HTTPException(
                status_code=503,
                detail={"code": "control_plane_credentials_missing", "message": "production control-plane credentials are not configured"},
            )
        # The deterministic harness has no separate operator identity. It
        # deliberately permits its existing test worker credential so the
        # fixture can provision profiles, while production cannot use this
        # fallback.
        return require_worker_token(x_worker_token, x_worker_id)

    def authorize_workspace(worker_id: str, workspace_id: str) -> None:
        spaces = worker_workspaces.get(worker_id)
        if spaces is not None and workspace_id not in spaces:
            raise HTTPException(status_code=403, detail={"code": "workspace_forbidden", "message": "worker is not authorized for workspace"})

    def authorize_control_plane_workspace(control_plane_id: str, workspace_id: str) -> None:
        spaces = control_plane_workspaces.get(control_plane_id)
        if spaces is not None and workspace_id not in spaces:
            raise HTTPException(
                status_code=403,
                detail={"code": "workspace_forbidden", "message": "control plane is not authorized for workspace"},
            )

    async def require_device(device_id: str, token: str | None, scope: dict[str, Any]) -> None:
        try:
            await state_store.authenticate_device_async(
                device_id,
                token or "",
                client_certificate_fingerprint(scope),
            )
        except StoreError as exc:
            raise _error(exc) from exc

    @app.get("/healthz", response_model=StatusResponse)
    async def healthz() -> StatusResponse:
        return StatusResponse(status="ok")

    @app.post("/v2/devices/enroll", response_model=DeviceRegistrationResponse)
    async def enroll_device(
        enrollment: EnrollmentRequest,
        x_enrollment_token: str | None = Header(default=None),
    ) -> DeviceRegistrationResponse:
        try:
            public_key_base64 = public_key_base64_from_csr(enrollment.csr_pem, enrollment.device_id)
            device, token, certificate = await state_store.register_device(
                DeviceRegistration(device_id=enrollment.device_id, public_key_base64=public_key_base64),
                x_enrollment_token,
            )
        except StoreError as exc:
            raise _error(exc) from exc
        except ValueError as exc:
            raise _error(StoreError(422, str(exc))) from exc
        return DeviceRegistrationResponse(
            device_id=device.registration.device_id,
            device_token=token,
            status="active",
            assignment_signing_public_key_base64=state_store.assignment_signer.public_key_base64,
            device_certificate_chain_pem=certificate.certificate_chain_pem if certificate else None,
            device_certificate_serial=certificate.serial if certificate else None,
            device_certificate_fingerprint_sha256=certificate.fingerprint_sha256 if certificate else None,
            device_certificate_expires_at=certificate.expires_at if certificate else None,
        )

    @app.post("/v2/devices/{device_id}/certificate/rotate", response_model=DeviceRegistrationResponse)
    async def rotate_device_certificate(
        device_id: str,
        rotation: DeviceCertificateRotationRequest,
        http_request: Request,
        x_device_token: str | None = Header(default=None),
    ) -> DeviceRegistrationResponse:
        await require_device(device_id, x_device_token, http_request.scope)
        try:
            public_key_base64 = public_key_base64_from_csr(rotation.csr_pem, device_id)
            device, token, certificate = await state_store.rotate_device_certificate(device_id, public_key_base64, rotation.idempotency_key)
        except StoreError as exc:
            raise _error(exc) from exc
        except ValueError as exc:
            raise _error(StoreError(422, str(exc))) from exc
        return DeviceRegistrationResponse(
            device_id=device.registration.device_id,
            device_token=token,
            status="rotated",
            assignment_signing_public_key_base64=state_store.assignment_signer.public_key_base64,
            device_certificate_chain_pem=certificate.certificate_chain_pem,
            device_certificate_serial=certificate.serial,
            device_certificate_fingerprint_sha256=certificate.fingerprint_sha256,
            device_certificate_expires_at=certificate.expires_at,
        )

    @app.post("/v2/profiles", response_model=dict[str, Any])
    async def register_profile(
        profile: ProfileRegistration,
        control_plane_id: str = Depends(require_control_plane_token),
    ) -> dict[str, Any]:
        authorize_control_plane_workspace(control_plane_id, profile.profile.workspace_id)
        if not test_mode or control_plane_signing_public_key:
            if not control_plane_signing_public_key:
                raise HTTPException(
                    status_code=503,
                    detail={
                        "code": "control_plane_signing_key_missing",
                        "message": "control-plane signing verification is not configured",
                    },
                )
            if not verify_profile_registration_signature(
                profile.profile.model_dump(mode="json", exclude_none=True),
                profile.assignment_signature,
                control_plane_signing_public_key,
            ):
                raise HTTPException(
                    status_code=403,
                    detail={
                        "code": "control_plane_signature_invalid",
                        "message": "control-plane profile authorization is invalid",
                    },
                )
        try:
            assignment = await state_store.register_profile(profile)
        except StoreError as exc:
            raise _error(exc) from exc
        return jsonable_encoder(assignment)

    @app.get("/v2/devices/{device_id}/profiles")
    async def profile_assignments(
        device_id: str,
        http_request: Request,
        x_device_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        await require_device(device_id, x_device_token, http_request.scope)
        return {
            "assignment_signing_public_key_base64": state_store.assignment_signer.public_key_base64,
            "assignments": jsonable_encoder(await state_store.list_profile_assignments(device_id)),
        }

    @app.post("/v2/devices/{device_id}/heartbeat", response_model=StatusResponse)
    async def heartbeat(
        device_id: str,
        heartbeat: DeviceHeartbeat,
        http_request: Request,
        x_device_token: str | None = Header(default=None),
    ) -> StatusResponse:
        await require_device(device_id, x_device_token, http_request.scope)
        if heartbeat.device_id != device_id:
            raise HTTPException(status_code=403, detail={"code": "device_id_mismatch", "message": "heartbeat device does not match route"})
        try:
            await state_store.heartbeat(heartbeat)
        except StoreError as exc:
            raise _error(exc) from exc
        return StatusResponse(status="accepted")

    @app.post("/v2/devices/{device_id}/source-cursors", response_model=StatusResponse)
    async def report_source_cursor(
        device_id: str,
        report: SourceCursorReport,
        http_request: Request,
        x_device_token: str | None = Header(default=None),
    ) -> StatusResponse:
        """Record a provider high-water mark without transporting source data."""
        await require_device(device_id, x_device_token, http_request.scope)
        try:
            await state_store.report_source_cursor(report, device_id)
        except StoreError as exc:
            raise _error(exc) from exc
        return StatusResponse(status="accepted")

    @app.post("/v2/devices/{device_id}/revoke", response_model=StatusResponse)
    async def revoke_device(
        device_id: str,
        revocation: DeviceRevocationRequest,
        _: str = Depends(require_worker_token),
    ) -> StatusResponse:
        try:
            await state_store.revoke_device(device_id, revocation.idempotency_key)
        except StoreError as exc:
            raise _error(exc) from exc
        return StatusResponse(status="revoked")

    @app.post("/v2/challenges", response_model=ChallengeView)
    async def create_challenge(request: ChallengeRequest, worker_id: str = Depends(require_worker_token)) -> ChallengeView:
        authorize_workspace(worker_id, request.workspace_id)
        try:
            challenge = await state_store.create_challenge(request)
            if challenge.device_id:
                view = await state_store.view_challenge(challenge.challenge_id)
                event_type = "challenge.queued" if view.state is CapabilityState.QUEUED else "challenge.routed"
                await device_streams.send(
                    challenge.device_id,
                    {
                        "event_version": "2",
                        "event_type": event_type,
                        "event_id": f"route_{challenge.challenge_id}",
                        "challenge_id": challenge.challenge_id,
                        "workspace_id": challenge.request.workspace_id,
                        "run_id": challenge.request.run_id,
                        "source_profile_id": challenge.request.source_profile_id,
                        "device_id": challenge.device_id,
                        "channel": view.channel.value,
                        "attempt_id": view.attempts[-1].attempt_id if view.attempts else None,
                        "queue_position": view.queue_position,
                        "expires_at": view.expires_at.isoformat(),
                    },
                )
            return await state_store.view_challenge(challenge.challenge_id)
        except StoreError as exc:
            raise _error(exc) from exc

    @app.post("/v2/challenges/{challenge_id}/attempts", response_model=ChallengeView)
    async def retry_challenge(
        challenge_id: str,
        retry: RetryRequest,
        worker_id: str = Depends(require_worker_token),
    ) -> ChallengeView:
        try:
            challenge = await state_store.challenge_for_access(challenge_id)
            authorize_workspace(worker_id, challenge.request.workspace_id)
            result = await state_store.retry_challenge(
                challenge_id,
                retry.reason,
                retry.idempotency_key,
            )
            view = await state_store.view_challenge(result.challenge_id)
            if result.device_id and view.state in {CapabilityState.QUEUED, CapabilityState.ROUTED, CapabilityState.WAITING}:
                await device_streams.send(
                    result.device_id,
                    {
                        "event_version": "2",
                        "event_type": "challenge.queued" if view.state is CapabilityState.QUEUED else "challenge.routed",
                        "event_id": f"route_{result.challenge_id}_{view.attempts[-1].attempt_id if view.attempts else 'queued'}",
                        "challenge_id": result.challenge_id,
                        "workspace_id": result.request.workspace_id,
                        "run_id": result.request.run_id,
                        "source_profile_id": result.request.source_profile_id,
                        "device_id": result.device_id,
                        "channel": view.channel.value,
                        "attempt_id": view.attempts[-1].attempt_id if view.attempts else None,
                        "queue_position": view.queue_position,
                        "expires_at": view.expires_at.isoformat(),
                    },
                )
            return view
        except StoreError as exc:
            raise _error(exc) from exc

    @app.get("/v2/challenges/{challenge_id}", response_model=ChallengeView)
    async def get_challenge(challenge_id: str, worker_id: str = Depends(require_worker_token)) -> ChallengeView:
        try:
            challenge = await state_store.challenge_for_access(challenge_id)
            authorize_workspace(worker_id, challenge.request.workspace_id)
            return await state_store.view_challenge(challenge_id)
        except StoreError as exc:
            raise _error(exc) from exc

    @app.get("/v2/challenges/{challenge_id}/exception", response_model=ExceptionView)
    async def challenge_exception(challenge_id: str, worker_id: str = Depends(require_worker_token)) -> ExceptionView:
        try:
            challenge = await state_store.challenge_for_access(challenge_id)
            authorize_workspace(worker_id, challenge.request.workspace_id)
            return await state_store.exception_for(challenge_id)
        except StoreError as exc:
            raise _error(exc) from exc

    @app.post("/v2/challenges/{challenge_id}/cancel", response_model=StatusResponse)
    async def cancel_challenge(
        challenge_id: str,
        cancellation: CancelRequest,
        worker_id: str = Depends(require_worker_token),
    ) -> StatusResponse:
        try:
            challenge = await state_store.challenge_for_access(challenge_id)
            authorize_workspace(worker_id, challenge.request.workspace_id)
            await state_store.cancel(challenge_id, cancellation.idempotency_key)
        except StoreError as exc:
            raise _error(exc) from exc
        return StatusResponse(status="cancelled")

    @app.get("/v2/devices/{device_id}/pending")
    async def pending_challenges(
        device_id: str,
        http_request: Request,
        x_device_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        await require_device(device_id, x_device_token, http_request.scope)
        return {"challenges": [jsonable_encoder(item) for item in await state_store.pending_for_device(device_id)]}

    @app.post("/v2/devices/{device_id}/candidates", response_model=ChallengeView)
    async def submit_candidate(
        device_id: str,
        candidate: CandidateSubmission,
        http_request: Request,
        x_device_token: str | None = Header(default=None),
    ) -> ChallengeView:
        await require_device(device_id, x_device_token, http_request.scope)
        try:
            await state_store.submit_candidate(candidate, device_id)
            return await state_store.view_challenge(candidate.challenge_id)
        except StoreError as exc:
            raise _error(exc) from exc

    @app.post("/v2/devices/{device_id}/challenges/{challenge_id}/ambiguous", response_model=ChallengeView)
    async def report_ambiguous(
        device_id: str,
        challenge_id: str,
        report: AmbiguityReport,
        http_request: Request,
        x_device_token: str | None = Header(default=None),
    ) -> ChallengeView:
        await require_device(device_id, x_device_token, http_request.scope)
        try:
            await state_store.mark_ambiguous(
                challenge_id,
                report.attempt_id,
                report.reason,
                device_id,
                report.idempotency_key,
            )
            return await state_store.view_challenge(challenge_id)
        except StoreError as exc:
            raise _error(exc) from exc

    @app.post("/v2/capabilities/{capability_id}/claim", response_model=ClaimResponse)
    async def claim_capability(
        capability_id: str,
        request: ClaimRequest,
        worker_id: str = Depends(require_worker_token),
    ) -> ClaimResponse:
        try:
            capability, challenge = await state_store.capability_for_access(capability_id)
            authorize_workspace(worker_id, challenge.request.workspace_id)
            if worker_id != request.worker_id:
                raise HTTPException(status_code=403, detail={"code": "worker_mismatch", "message": "claim worker does not match authenticated worker"})
            cap, token, otp = await state_store.claim(
                capability_id,
                request.worker_id,
                request.run_id,
                request.claim_token,
                request.idempotency_key,
            )
        except StoreError as exc:
            raise _error(exc) from exc
        return ClaimResponse(
            capability_id=cap.capability_id,
            challenge_id=cap.challenge_id,
            workspace_id=challenge.request.workspace_id,
            run_id=request.run_id,
            claim_token=token,
            claimant_worker_id=request.worker_id,
            claim_expires_at=cap.claim_expires_at,
            otp=otp,
        )

    async def finalize_capability(
        capability_id: str,
        request: ClaimRequest,
        state: CapabilityState,
        worker_id: str,
    ) -> StatusResponse:
        try:
            _, challenge = await state_store.capability_for_access(capability_id)
            authorize_workspace(worker_id, challenge.request.workspace_id)
            if worker_id != request.worker_id:
                raise HTTPException(status_code=403, detail={"code": "worker_mismatch", "message": "finalization worker does not match authenticated worker"})
            await state_store.finalize(
                capability_id,
                request.worker_id,
                request.run_id,
                request.claim_token,
                state,
                request.idempotency_key,
            )
        except StoreError as exc:
            raise _error(exc) from exc
        return StatusResponse(status=state.value)

    @app.post("/v2/capabilities/{capability_id}/consume", response_model=StatusResponse)
    async def consume(capability_id: str, request: ClaimRequest, worker_id: str = Depends(require_worker_token)) -> StatusResponse:
        return await finalize_capability(capability_id, request, CapabilityState.CONSUMED, worker_id)

    @app.post("/v2/capabilities/{capability_id}/reject", response_model=StatusResponse)
    async def reject(capability_id: str, request: ClaimRequest, worker_id: str = Depends(require_worker_token)) -> StatusResponse:
        return await finalize_capability(capability_id, request, CapabilityState.REJECTED, worker_id)

    @app.post("/v2/runs/{run_id}/verification", response_model=Any)
    async def verify_authentication(
        run_id: str,
        verification: AuthenticationVerification,
        worker_id: str = Depends(require_worker_token),
    ) -> Any:
        if verification.run_id != run_id:
            raise HTTPException(status_code=400, detail={"code": "run_id_mismatch", "message": "run ID mismatch"})
        try:
            challenge = await state_store.challenge_for_access(verification.challenge_id)
            authorize_workspace(worker_id, challenge.request.workspace_id)
            return await state_store.verify_authentication(verification)
        except StoreError as exc:
            raise _error(exc) from exc

    @app.websocket("/v2/events/{run_id}")
    async def events(websocket: WebSocket, run_id: str) -> None:
        token = websocket.headers.get("x-worker-token")
        worker_id = websocket.headers.get("x-worker-id") or "test-worker"
        if worker_tokens:
            if worker_tokens.get(worker_id) != token:
                await websocket.close(code=4401)
                return
        elif not test_mode or token != (os.environ.get("AUTHENTICATOR_WORKER_TOKEN") or "test-worker-token"):
            await websocket.close(code=4401)
            return
        try:
            run_workspace = await state_store.workspace_for_run(run_id)
            spaces = worker_workspaces.get(worker_id)
            if spaces is not None and run_workspace not in spaces:
                await websocket.close(code=4403)
                return
        except StoreError:
            await websocket.close(code=4404)
            return
        try:
            after_cursor = int(websocket.query_params.get("cursor", "0"))
            if after_cursor < 0:
                raise ValueError
        except ValueError:
            await websocket.close(code=4400)
            return
        await websocket.accept()
        queue, replay = await event_bus.subscribe(run_id, after_cursor=after_cursor)
        try:
            for event in replay:
                await websocket.send_json(event)
            while True:
                await websocket.send_json(await queue.get())
        except WebSocketDisconnect:
            pass
        finally:
            await event_bus.unsubscribe(run_id, queue)

    @app.websocket("/v2/device/stream")
    async def device_stream(websocket: WebSocket) -> None:
        device_id = websocket.query_params.get("device_id", "")
        try:
            await state_store.authenticate_device_async(
                device_id,
                websocket.headers.get("x-device-token", ""),
                client_certificate_fingerprint(websocket.scope),
            )
        except StoreError:
            await websocket.close(code=4401)
            return
        await websocket.accept()
        await device_streams.add(device_id, websocket)
        await websocket.send_json({"event_version": "2", "event_type": "device.connected", "device_id": device_id})
        hello_accepted = False
        try:
            while True:
                try:
                    raw_envelope = await asyncio.wait_for(
                        websocket.receive_text(),
                        timeout=DEVICE_HELLO_TIMEOUT_SECONDS if not hello_accepted else None,
                    )
                    if len(raw_envelope.encode("utf-8")) > MAX_DEVICE_EVENT_BYTES:
                        await websocket.send_json({"event_version": "2", "event_type": "device.error", "reason": "device event is too large"})
                        await websocket.close(code=1009)
                        break
                    envelope = json.loads(raw_envelope)
                except asyncio.TimeoutError:
                    await websocket.close(code=4408)
                    break
                except (TypeError, json.JSONDecodeError):
                    await websocket.send_json({"event_version": "2", "event_type": "device.error", "reason": "invalid event envelope"})
                    if not hello_accepted:
                        await websocket.close(code=4400)
                        break
                    continue
                if not isinstance(envelope, dict):
                    await websocket.send_json({"event_version": "2", "event_type": "device.error", "reason": "event envelope must be an object"})
                    if not hello_accepted:
                        await websocket.close(code=4400)
                        break
                    continue
                if envelope.get("event_version") != "2":
                    await websocket.send_json({"event_version": "2", "event_type": "device.error", "reason": "unsupported event version"})
                    if not hello_accepted:
                        await websocket.close(code=4400)
                        break
                    continue
                event_type = envelope.get("event_type")
                if event_type == "device.hello":
                    if hello_accepted or set(envelope) != {"event_version", "event_type", "device_id"} or envelope.get("device_id") != device_id:
                        await websocket.send_json({"event_version": "2", "event_type": "device.error", "reason": "device hello does not match stream"})
                        await websocket.close(code=4400)
                        break
                    else:
                        hello_accepted = True
                        await websocket.send_json({"event_version": "2", "event_type": "device.hello.accepted", "device_id": device_id})
                elif event_type == "device.heartbeat":
                    if not hello_accepted:
                        await websocket.send_json({"event_version": "2", "event_type": "device.error", "reason": "device hello is required first"})
                        await websocket.close(code=4400)
                        break
                    payload = {
                        key: value
                        for key, value in envelope.items()
                        if key not in {"event_version", "event_type"}
                    }
                    try:
                        heartbeat_payload = DeviceHeartbeat.model_validate(payload)
                        if heartbeat_payload.device_id != device_id:
                            raise StoreError(403, "heartbeat device does not match stream")
                        await state_store.heartbeat(heartbeat_payload)
                        await websocket.send_json({"event_version": "2", "event_type": "device.heartbeat.accepted", "device_id": device_id})
                    except StoreError as exc:
                        await websocket.send_json({"event_version": "2", "event_type": "device.error", "reason": _safe_transport_error(exc)})
                    except Exception as exc:
                        await websocket.send_json({"event_version": "2", "event_type": "device.error", "reason": _safe_transport_error(exc)})
                else:
                    await websocket.send_json({"event_version": "2", "event_type": "device.error", "reason": "unsupported device event"})
        except WebSocketDisconnect:
            pass
        finally:
            await device_streams.remove(device_id, websocket)

    @app.post("/v2/test/sources", response_model=ChallengeView)
    async def inject_source(
        candidate: CandidateSubmission,
        worker_id: str = Depends(require_worker_token),
    ) -> ChallengeView:
        if not test_mode:
            raise HTTPException(status_code=404, detail={"code": "test_source_disabled", "message": "test source injection is disabled"})
        try:
            challenge = await state_store.challenge_for_access(candidate.challenge_id)
            authorize_workspace(worker_id, challenge.request.workspace_id)
            await state_store.submit_candidate(candidate, candidate.device_id)
            return await state_store.view_challenge(candidate.challenge_id)
        except StoreError as exc:
            raise _error(exc) from exc

    return app


if os.environ.get("AUTHENTICATOR_HARNESS_MODE", "0") == "1":
    app = create_app(test_mode=True)
elif os.environ.get("AUTHENTICATOR_DATABASE_URL"):
    app = create_app(test_mode=False)
else:
    # Importing the module as a library (for tests or tooling) must not
    # silently create a production in-memory gateway.  A real process is
    # still refused by run() below until its PostgreSQL configuration exists.
    app = FastAPI(
        title="Riftweld Authentication Capability Gateway",
        version="2.0.0",
    )

    @app.get("/healthz", response_model=StatusResponse)
    async def unconfigured_healthz() -> StatusResponse:
        return StatusResponse(status="unconfigured")


def run() -> None:
    test_mode = os.environ.get("AUTHENTICATOR_HARNESS_MODE", "0") == "1"
    tls_options: dict[str, Any] = {}
    if not test_mode:
        required = (
            "AUTHENTICATOR_BUFFER_KEY",
            "AUTHENTICATOR_FINGERPRINT_KEY",
            "AUTHENTICATOR_WORKER_TOKENS",
            "AUTHENTICATOR_CONTROL_PLANE_TOKENS",
            "AUTHENTICATOR_CONTROL_PLANE_SIGNING_PUBLIC_KEY",
            "AUTHENTICATOR_DATABASE_URL",
        )
        if not all(os.environ.get(name) for name in required):
            raise RuntimeError("production gateway requires encrypted-buffer keys and scoped worker tokens")
        tls_certfile = os.environ.get("AUTHENTICATOR_TLS_CERTFILE")
        tls_keyfile = os.environ.get("AUTHENTICATOR_TLS_KEYFILE")
        tls_ca_certs = os.environ.get("AUTHENTICATOR_TLS_CLIENT_CA_FILE")
        if not all((tls_certfile, tls_keyfile, tls_ca_certs)):
            raise RuntimeError("production gateway requires server certificate, key, and client CA")
        tls_options = {
            "ssl_certfile": tls_certfile,
            "ssl_keyfile": tls_keyfile,
            "ssl_ca_certs": tls_ca_certs,
            "ssl_cert_reqs": ssl.CERT_OPTIONAL,
        }
        if not os.environ.get("AUTHENTICATOR_BOOTSTRAP_TOKEN"):
            raise RuntimeError("production gateway requires a one-time enrollment token")
    uvicorn.run(
        "app.main:app",
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8000")),
        reload=False,
        **tls_options,
    )


if __name__ == "__main__":
    run()
