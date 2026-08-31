from __future__ import annotations

import asyncio
import json
import re
from collections import deque
from typing import Any, AsyncIterator
from urllib.parse import quote, urlsplit, urlunsplit

import httpx
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed


class EventContractError(ValueError):
    """Raised when a transport event violates the metadata-only v2 contract."""


class EventResynchronizationRequired(EventContractError):
    """The gateway no longer has the cursor range requested by a consumer."""


class EventDeduplicator:
    _EVENT_KEYS = {
        "event_version",
        "event_id",
        "event_type",
        "event_cursor",
        "challenge_id",
        "capability_id",
        "workspace_id",
        "run_id",
        "source_profile_id",
        "device_id",
        "channel",
        "source_metadata",
        "received_at",
        "expires_at",
        "capability_reference",
        "delivery_status",
    }
    _SOURCE_KEYS = {
        "source_fingerprint",
        "source_profile_id",
        "sender_present",
        "recipient_present",
        "package_present",
        "provider_attempt_present",
        "order_source",
    }

    def __init__(self, max_events: int = 1_000):
        if max_events < 1:
            raise ValueError("max_events must be positive")
        self._seen_ids: set[str] = set()
        self._seen_order: deque[str] = deque()
        self._max_events = max_events

    def accept(self, event: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(event, dict) or set(event) != self._EVENT_KEYS:
            raise EventContractError("event is outside the v2 metadata-only contract")
        if event["event_version"] != "2" or event["event_type"] != "capability.available":
            raise EventContractError("unexpected event version or type")
        if not isinstance(event["event_cursor"], int) or event["event_cursor"] < 1:
            raise EventContractError("event cursor is invalid")
        for key in (
            "event_id",
            "challenge_id",
            "capability_id",
            "workspace_id",
            "run_id",
            "source_profile_id",
            "device_id",
            "channel",
            "received_at",
            "expires_at",
            "capability_reference",
            "delivery_status",
        ):
            if not isinstance(event[key], str) or not event[key]:
                raise EventContractError("event contains an invalid required value")
        if event["capability_reference"] != event["capability_id"] or event["delivery_status"] != "available":
            raise EventContractError("event capability reference is invalid")
        metadata = event["source_metadata"]
        if not isinstance(metadata, dict) or set(metadata) != self._SOURCE_KEYS:
            raise EventContractError("source metadata is not redacted")
        if not isinstance(metadata["source_fingerprint"], str) or not re.fullmatch(r"[0-9a-f]{64}", metadata["source_fingerprint"]):
            raise EventContractError("source fingerprint is invalid")
        for key in ("source_profile_id", "order_source"):
            if not isinstance(metadata[key], str) or not metadata[key]:
                raise EventContractError("source metadata contains an invalid value")
        if not all(isinstance(metadata[key], bool) for key in self._SOURCE_KEYS - {"source_fingerprint", "source_profile_id", "order_source"}):
            raise EventContractError("source presence flags are invalid")
        event_id = event["event_id"]
        if event_id in self._seen_ids:
            return None
        self._seen_ids.add(event_id)
        self._seen_order.append(event_id)
        while len(self._seen_order) > self._max_events:
            self._seen_ids.remove(self._seen_order.popleft())
        return event


class VmEventConsumer:
    def __init__(
        self,
        base_url: str,
        worker_token: str,
        worker_id: str | None = None,
        cursor: int = 0,
        deduplicator: EventDeduplicator | None = None,
    ):
        if cursor < 0:
            raise ValueError("cursor must not be negative")
        self.base_url = base_url.rstrip("/")
        self.worker_token = worker_token
        self.worker_id = worker_id
        self.last_cursor = cursor
        self.deduplicator = deduplicator or EventDeduplicator()

    def _websocket_url(self, run_id: str) -> str:
        parsed = urlsplit(self.base_url)
        scheme = {"http": "ws", "https": "wss"}.get(parsed.scheme.lower())
        if scheme is None:
            raise ValueError("event gateway URL must use HTTP or HTTPS")
        path = f"{parsed.path.rstrip('/')}/v2/events/{quote(run_id, safe='')}"
        return urlunsplit((scheme, parsed.netloc, path, f"cursor={self.last_cursor}", ""))

    async def stream(self, run_id: str) -> AsyncIterator[dict[str, Any]]:
        headers = {"X-Worker-Token": self.worker_token}
        if self.worker_id:
            headers["X-Worker-Id"] = self.worker_id
        async with connect(
            self._websocket_url(run_id),
            additional_headers=headers,
            open_timeout=8,
            ping_interval=20,
            ping_timeout=8,
        ) as websocket:
            async for raw in websocket:
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                try:
                    event = json.loads(raw)
                except (TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise EventContractError("event is not valid JSON") from exc
                if isinstance(event, dict) and event.get("event_type") == "events.resync_required":
                    raise EventResynchronizationRequired(
                        "gateway requires authoritative status resynchronization"
                    )
                accepted = self.deduplicator.accept(event)
                if accepted is None:
                    continue
                self.last_cursor = max(self.last_cursor, accepted["event_cursor"])
                yield accepted

    async def stream_forever(
        self,
        run_id: str,
        stop_event: asyncio.Event | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        delay = 1.0
        while stop_event is None or not stop_event.is_set():
            try:
                async for event in self.stream(run_id):
                    delay = 1.0
                    yield event
            except EventContractError:
                raise
            except (ConnectionClosed, ConnectionError, OSError, TimeoutError):
                pass
            if stop_event is not None:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=delay)
                    break
                except asyncio.TimeoutError:
                    pass
            else:
                await asyncio.sleep(delay)
            delay = min(delay * 2, 30.0)


class VmClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        worker_token: str = "test-worker-token",
        worker_id: str | None = None,
    ):
        headers = {"X-Worker-Token": worker_token, "Accept": "application/json"}
        if worker_id:
            headers["X-Worker-Id"] = worker_id
        self.client = httpx.Client(base_url=base_url.rstrip("/"), headers=headers, timeout=8)

    def close(self) -> None:
        self.client.close()

    def create_challenge(self, payload: dict[str, Any]) -> dict[str, Any]:
        response = self.client.post("/v2/challenges", json=payload)
        response.raise_for_status()
        return response.json()

    def retry_challenge(self, challenge_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        response = self.client.post(f"/v2/challenges/{challenge_id}/attempts", json=payload)
        response.raise_for_status()
        return response.json()

    def status(self, challenge_id: str) -> dict[str, Any]:
        response = self.client.get(f"/v2/challenges/{challenge_id}")
        response.raise_for_status()
        return response.json()

    def cancel(self, challenge_id: str, idempotency_key: str | None = None) -> dict[str, Any]:
        response = self.client.post(
            f"/v2/challenges/{challenge_id}/cancel",
            json={"idempotency_key": idempotency_key or f"cancel-{challenge_id}"},
        )
        response.raise_for_status()
        return response.json()

    def event_consumer(self, cursor: int = 0) -> VmEventConsumer:
        return VmEventConsumer(
            base_url=str(self.client.base_url),
            worker_token=self.client.headers.get("X-Worker-Token", ""),
            worker_id=self.client.headers.get("X-Worker-Id"),
            cursor=cursor,
        )

    def claim_available_event(self, event: dict[str, Any], worker_id: str) -> dict[str, Any] | None:
        status = self.status(event["challenge_id"])
        for key in ("challenge_id", "capability_id", "workspace_id", "run_id", "source_profile_id", "device_id", "channel"):
            if status.get(key) != event.get(key):
                raise EventContractError(f"event does not match authoritative {key}")
        if status.get("state") != "available":
            return None
        return self.claim(event["capability_id"], event["run_id"], worker_id)

    def claim(
        self,
        capability_id: str,
        run_id: str,
        worker_id: str,
        claim_token: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"run_id": run_id, "worker_id": worker_id}
        if claim_token:
            body["claim_token"] = claim_token
        body["idempotency_key"] = idempotency_key or f"claim-{capability_id}-{run_id}-{worker_id}"
        response = self.client.post(f"/v2/capabilities/{capability_id}/claim", json=body)
        response.raise_for_status()
        return response.json()

    def consume(
        self,
        capability_id: str,
        run_id: str,
        worker_id: str,
        claim_token: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        response = self.client.post(
            f"/v2/capabilities/{capability_id}/consume",
            json={
                "run_id": run_id,
                "worker_id": worker_id,
                "claim_token": claim_token,
                "idempotency_key": idempotency_key or f"consume-{capability_id}-{run_id}-{worker_id}",
            },
        )
        response.raise_for_status()
        return response.json()

    def reject(
        self,
        capability_id: str,
        run_id: str,
        worker_id: str,
        claim_token: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        response = self.client.post(
            f"/v2/capabilities/{capability_id}/reject",
            json={
                "run_id": run_id,
                "worker_id": worker_id,
                "claim_token": claim_token,
                "idempotency_key": idempotency_key or f"reject-{capability_id}-{run_id}-{worker_id}",
            },
        )
        response.raise_for_status()
        return response.json()

    def verify(
        self,
        run_id: str,
        challenge_id: str,
        capability_id: str,
        identity_id: str,
        target_service: str,
        authenticated: bool = True,
        evidence_reference: str = "demo-evidence",
        observed_tenant_id: str | None = None,
        observed_privilege: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        response = self.client.post(
            f"/v2/runs/{run_id}/verification",
            json={
                "run_id": run_id,
                "challenge_id": challenge_id,
                "capability_id": capability_id,
                "authenticated": authenticated,
                "observed_identity_id": identity_id,
                "observed_target_service": target_service,
                "observed_tenant_id": observed_tenant_id,
                "observed_privilege": observed_privilege,
                "evidence_reference": evidence_reference,
                "idempotency_key": idempotency_key or f"verify-{capability_id}-{run_id}",
            },
        )
        response.raise_for_status()
        return response.json()
