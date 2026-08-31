"""Durable PostgreSQL adapters for the production gateway.

The deterministic harness deliberately uses :class:`InMemoryStore`.  A
production process selects ``PostgresStore`` and stores an explicit JSON
snapshot containing only encrypted capability material and redacted source
metadata.  Every mutating operation reloads the row under ``FOR UPDATE`` and
commits the new snapshot in the same transaction, so separate workers cannot
silently overwrite one another's challenge state.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
from dataclasses import asdict
from datetime import datetime
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Awaitable, Callable

from .models import (
    AttemptState,
    CapabilityAvailableEvent,
    CapabilityState,
    CandidateSubmission,
    ChallengeRequest,
    CoverageRecord,
    DeviceHeartbeat,
    DeviceRegistration,
    PhysicalBinding,
    ProfileAssignment,
    ProfileReadiness,
    ProfileRegistration,
    SourceProfile,
    SourceCursor,
    SourceCursorReport,
)
from .store import (
    CandidateRecord,
    Capability,
    Challenge,
    DeliveryAttempt,
    Device,
    InMemoryStore,
    StoreError,
    utc_now,
)


MIGRATIONS_DIR = Path(__file__).with_name("migrations")
MIGRATION_NAME_PATTERN = re.compile(r"^(\d{3})_[A-Za-z0-9_-]+\.sql$")


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


class PostgresStore(InMemoryStore):
    """Production store with PostgreSQL row locking and restart recovery."""

    def __init__(self, dsn: str, **kwargs: Any):
        super().__init__(**kwargs)
        if not dsn:
            raise ValueError("a PostgreSQL DSN is required for production storage")
        self.dsn = dsn
        self.pool: Any = None
        self.database_lock = asyncio.Lock()
        self._settlement_persisted_challenges: set[str] = set()
        self._ready = False

    @classmethod
    def from_environment(cls, **kwargs: Any) -> "PostgresStore":
        import os

        return cls(os.environ.get("AUTHENTICATOR_DATABASE_URL", ""), **kwargs)

    async def _apply_migrations(self, connection: Any) -> None:
        """Apply immutable, checksum-verified SQL migrations in order.

        Existing installations that were bootstrapped by the old embedded
        schema are adopted safely: the first migration is idempotent and is
        recorded after it has been applied.  A changed migration is refused
        rather than silently changing production state.
        """
        await connection.execute(
            """
            CREATE TABLE IF NOT EXISTS authenticator_schema_migrations (
                version integer PRIMARY KEY,
                name text NOT NULL,
                checksum_sha256 text NOT NULL,
                applied_at timestamptz NOT NULL DEFAULT now()
            )
            """
        )
        migration_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
        if not migration_files:
            raise RuntimeError(f"no PostgreSQL migrations found in {MIGRATIONS_DIR}")
        for migration_file in migration_files:
            match = MIGRATION_NAME_PATTERN.fullmatch(migration_file.name)
            if match is None:
                raise RuntimeError(f"migration filename is invalid: {migration_file.name}")
            version = int(match.group(1))
            sql = migration_file.read_text(encoding="utf-8")
            checksum = hashlib.sha256(sql.encode("utf-8")).hexdigest()
            row = await connection.fetchrow(
                "SELECT name, checksum_sha256 FROM authenticator_schema_migrations WHERE version = $1",
                version,
            )
            if row is not None:
                if row["name"] != migration_file.name or row["checksum_sha256"] != checksum:
                    raise RuntimeError(f"migration checksum mismatch for version {version:03d}")
                continue
            async with connection.transaction():
                await connection.execute(sql)
                await connection.execute(
                    "INSERT INTO authenticator_schema_migrations(version, name, checksum_sha256) VALUES ($1, $2, $3)",
                    version,
                    migration_file.name,
                    checksum,
                )

    async def startup(self) -> None:
        try:
            import asyncpg
        except ImportError as exc:  # pragma: no cover - exercised in production environments
            raise RuntimeError("asyncpg is required for production PostgreSQL storage") from exc
        self.pool = await asyncpg.create_pool(self.dsn, min_size=1, max_size=10)
        async with self.pool.acquire() as connection:
            await self._apply_migrations(connection)
            async with connection.transaction():
                row = await connection.fetchrow(
                    "SELECT state FROM authenticator_gateway_state WHERE singleton_id = 1 FOR UPDATE"
                )
                if row and row["state"]:
                    stored_state = row["state"]
                    self._restore(
                        json.loads(stored_state) if isinstance(stored_state, str) else stored_state,
                        recover_claims=True,
                    )
                # Startup is also the recovery boundary: persist any in-flight
                # claim invalidation and rebuild the constrained projection
                # before serving requests.
                self._ready = True
                await connection.execute(
                    "UPDATE authenticator_gateway_state SET version = version + 1, state = $1::jsonb, updated_at = now() WHERE singleton_id = 1",
                    json.dumps(self._snapshot()),
                )
                await self._replace_relational_projection(connection)
        self._ready = True
        self._reschedule_candidates()

    async def shutdown(self) -> None:
        self._ready = False
        for task in list(self.candidate_tasks.values()):
            task.cancel()
        if self.pool is not None:
            await self.pool.close()
            self.pool = None

    @asynccontextmanager
    async def _settlement_guard(self):
        """Hold the database serialization lock for one state mutation.

        The base candidate waiter releases this guard while it sleeps, so a
        five-second stabilization period does not block ordinary gateway
        requests. The terminal mutation and its snapshot/outbox commit remain
        indivisible from request-driven restore operations.
        """
        async with self.database_lock:
            yield

    async def _transaction(self, operation: Callable[..., Awaitable[Any]], *args: Any) -> Any:
        if not self._ready or self.pool is None:
            raise StoreError(503, "production database is unavailable")
        async with self.database_lock:
            async with self.pool.acquire() as connection:
                async with connection.transaction():
                    row = await connection.fetchrow(
                        "SELECT version, state FROM authenticator_gateway_state WHERE singleton_id = 1 FOR UPDATE"
                    )
                    if row is None:
                        raise StoreError(503, "production database state row is missing")
                    stored_state = row["state"]
                    preserved_claims = {
                        capability.capability_id: (
                            capability.claim_token,
                            capability.claim_owner,
                            capability.claim_expires_at,
                        )
                        for capability in self.capabilities.values()
                        if capability.state is CapabilityState.CLAIMED and capability.claim_token
                    }
                    self._restore(
                        json.loads(stored_state) if isinstance(stored_state, str) else stored_state,
                        preserved_claims=preserved_claims,
                    )
                    result = await operation(*args)
                    await connection.execute(
                        "UPDATE authenticator_gateway_state SET version = version + 1, state = $1::jsonb, updated_at = now() WHERE singleton_id = 1",
                        json.dumps(self._snapshot()),
                    )
                    await self._replace_relational_projection(connection)
                    return result

    async def _replace_relational_projection(self, connection: Any) -> None:
        """Materialize constrained v2 entities alongside the recovery snapshot.

        The inherited store remains the deterministic state-machine engine, but
        production PostgreSQL must also expose database-enforced uniqueness for
        idempotency, source events, active collision slots, and claim
        ownership.  The singleton row lock held by the caller makes this
        projection replacement atomic with the JSON recovery state.
        """
        for table in (
            "authenticator_claim_ownership",
            "authenticator_active_domain_slots",
            "authenticator_source_event_routes",
            "authenticator_source_events",
            "authenticator_delivery_attempts",
            "authenticator_capabilities",
            "authenticator_challenges",
            "authenticator_idempotency",
            "authenticator_audit",
            "authenticator_profile_assignments",
            "authenticator_source_profiles",
            "authenticator_physical_bindings",
            "authenticator_identities",
            "authenticator_workspaces",
            "authenticator_devices",
            "authenticator_source_cursors",
        ):
            await connection.execute(f"DELETE FROM {table}")

        await connection.executemany(
            "INSERT INTO authenticator_devices(device_id, token_fingerprint, public_key_base64, revoked, ready, certificate_serial, certificate_fingerprint_sha256, certificate_expires_at, previous_token_fingerprint, previous_certificate_serial, previous_certificate_fingerprint_sha256, previous_certificate_expires_at, previous_credential_expires_at, previous_certificate_revoked_at, last_heartbeat) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb)",
            [
                (
                    device.registration.device_id,
                    device.token_fingerprint,
                    device.registration.public_key_base64,
                    device.revoked,
                    device.ready,
                    device.certificate_serial,
                    device.certificate_fingerprint_sha256,
                    device.certificate_expires_at,
                    device.previous_token_fingerprint,
                    device.previous_certificate_serial,
                    device.previous_certificate_fingerprint_sha256,
                    device.previous_certificate_expires_at,
                    device.previous_credential_expires_at,
                    device.previous_certificate_revoked_at,
                    json.dumps(device.last_heartbeat.model_dump(mode="json")) if device.last_heartbeat else None,
                )
                for device in self.devices.values()
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_workspaces(workspace_id, enabled) VALUES ($1,$2)",
            list(self.workspaces.items()),
        )
        await connection.executemany(
            "INSERT INTO authenticator_identities(identity_id, workspace_id, enabled) VALUES ($1,$2,true)",
            list(self.identities.items()),
        )
        await connection.executemany(
            "INSERT INTO authenticator_physical_bindings(physical_binding_id, device_id, channel, source_kind, revision, enabled) VALUES ($1,$2,$3,$4,$5,$6)",
            [
                (
                    binding.physical_binding_id,
                    binding.device_id,
                    binding.channel.value,
                    binding.source_kind,
                    binding.revision,
                    binding.enabled,
                )
                for binding in self.bindings.values()
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_source_profiles(source_profile_id, workspace_id, identity_id, physical_binding_id, collision_domain_id, routing_mode, revision, enabled, profile) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)",
            [
                (
                    profile.source_profile_id,
                    profile.workspace_id,
                    profile.identity_id,
                    profile.physical_binding_id,
                    profile.collision_domain_id,
                    profile.routing_mode.value,
                    profile.revision,
                    profile.enabled,
                    json.dumps(profile.model_dump(mode="json")),
                )
                for profile in self.profiles.values()
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_profile_assignments(source_profile_id, assignment_id, device_id, revision, expires_at, signature) VALUES ($1,$2,$3,$4,$5,$6)",
            [
                (
                    profile_id,
                    assignment.assignment_id,
                    assignment.device_id,
                    assignment.source_profile.revision,
                    assignment.expires_at,
                    assignment.signature,
                )
                for profile_id, assignment in self.assignments.items()
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_challenges(challenge_id, workspace_id, run_id, source_profile_id, device_id, collision_domain_id, state, issued_at, expires_at, request, source_metadata) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11::jsonb)",
            [
                (
                    challenge.challenge_id,
                    challenge.request.workspace_id,
                    challenge.request.run_id,
                    challenge.request.source_profile_id,
                    challenge.device_id,
                    self.profiles[challenge.request.source_profile_id].collision_domain_id,
                    challenge.state.value,
                    challenge.issued_at,
                    challenge.expires_at,
                    json.dumps(challenge.request.model_dump(mode="json")),
                    json.dumps(challenge.source_metadata),
                )
                for challenge in self.challenges.values()
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_delivery_attempts(attempt_id, challenge_id, attempt_number, state, requested_at, delivery_deadline, source_baseline, source_baselines, supersedes_attempt_id, candidate_count, selected_source_event_id) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9,$10,$11)",
            [
                (
                    attempt.attempt_id,
                    challenge.challenge_id,
                    attempt.attempt_number,
                    attempt.state.value,
                    attempt.requested_at,
                    attempt.delivery_deadline,
                    json.dumps(attempt.source_baseline.model_dump(mode="json")),
                    json.dumps([
                        item.model_dump(mode="json")
                        for item in (attempt.source_baselines or [attempt.source_baseline])
                    ]),
                    attempt.supersedes_attempt_id,
                    len(attempt.candidates),
                    attempt.selected_source_event_id,
                )
                for challenge in self.challenges.values()
                for attempt in challenge.attempts
            ],
        )

        source_records: dict[str, CandidateRecord] = {}
        for challenge in self.challenges.values():
            for attempt in challenge.attempts:
                for record in attempt.candidates:
                    source_records.setdefault(record.candidate.source_event_id, record)
        await connection.executemany(
            "INSERT INTO authenticator_source_events(source_event_id, event_fingerprint, channel, source_profile_id, physical_binding_id, received_at, source_cursor) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)",
            [
                (
                    event_id,
                    self.source_event_fingerprints.get(event_id) or self._candidate_fingerprint(record.candidate),
                    record.candidate.channel.value,
                    record.candidate.source_profile_id,
                    record.candidate.physical_binding_id,
                    record.candidate.received_at,
                    json.dumps(record.candidate.source_cursor.model_dump(mode="json"))
                    if record.candidate.source_cursor
                    else None,
                )
                for event_id, record in source_records.items()
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_source_event_routes(source_event_id, challenge_id) VALUES ($1,$2)",
            [
                (event_id, challenge_id)
                for event_id, challenge_ids in self.source_event_routes.items()
                for challenge_id in challenge_ids
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_source_cursors(physical_binding_id, cursor_kind, cursor_value, reliable) VALUES ($1,$2,$3,$4)",
            [
                (binding_id.split("\x00", 1)[0], cursor.kind, cursor.value, cursor.reliable)
                for binding_id, cursor in self.source_high_water.items()
                if "\x00" in binding_id
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_capabilities(capability_id, challenge_id, source_profile_id, device_id, state, received_at, expires_at, encrypted_secret, source_metadata, claim_owner, claim_expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11)",
            [
                (
                    capability.capability_id,
                    capability.challenge_id,
                    capability.source_profile_id,
                    capability.device_id,
                    capability.state.value,
                    capability.received_at,
                    capability.expires_at,
                    capability.encrypted_secret,
                    json.dumps(capability.source_metadata),
                    capability.claim_owner,
                    capability.claim_expires_at,
                )
                for capability in self.capabilities.values()
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_claim_ownership(capability_id, worker_id, run_id, claim_expires_at) VALUES ($1,$2,$3,$4)",
            [
                (
                    capability.capability_id,
                    capability.claim_owner,
                    self.challenges[capability.challenge_id].request.run_id,
                    capability.claim_expires_at,
                )
                for capability in self.capabilities.values()
                if capability.state is CapabilityState.CLAIMED
                and capability.claim_owner
                and capability.claim_expires_at
            ],
        )
        await connection.executemany(
            "INSERT INTO authenticator_active_domain_slots(slot_key, challenge_id) VALUES ($1,$2)",
            list(self.active_slots.items()),
        )

        idempotency_rows: list[tuple[str, str, str, str | None]] = []

        def add_idempotency(operation: str, key: str, fingerprint: str, reference: str | None = None) -> None:
            idempotency_rows.append((operation, key, fingerprint, reference))

        for key, reference in self.idempotency.items():
            add_idempotency("challenge.create", key, self.secret_buffer.fingerprint(f"challenge.create|{key}|{reference}"), reference)
        for key, reference in self.retry_idempotency.items():
            add_idempotency("challenge.retry", key, self.retry_idempotency_fingerprints.get(key, self.secret_buffer.fingerprint(key)), reference)
        for key, reference in self.candidate_idempotency.items():
            add_idempotency("candidate.submit", key, self.candidate_idempotency_fingerprints.get(key, self.secret_buffer.fingerprint(key)), reference)
        for key, fingerprint in self.heartbeat_idempotency.items():
            add_idempotency("device.heartbeat", key, fingerprint)
        for key, reference in self.profile_idempotency.items():
            add_idempotency("profile.register", key, self.profile_idempotency_fingerprints.get(key, self.secret_buffer.fingerprint(key)), reference)
        for key, value in self.claim_idempotency.items():
            add_idempotency("capability.claim", key, value["fingerprint"], value.get("capability_id"))
        for key, fingerprint in self.finalize_idempotency.items():
            add_idempotency("capability.finalize", key, fingerprint)
        for key, fingerprint in self.verification_idempotency.items():
            add_idempotency("authentication.verify", key, fingerprint)
        for key, fingerprint in self.ambiguity_idempotency.items():
            add_idempotency("challenge.ambiguous", key, fingerprint)
        for key, fingerprint in self.cancel_idempotency.items():
            add_idempotency("challenge.cancel", key, fingerprint)
        for key, fingerprint in self.revoke_idempotency.items():
            add_idempotency("device.revoke", key, fingerprint)
        for key, fingerprint in self.source_cursor_idempotency.items():
            add_idempotency("source.cursor", key, fingerprint)
        for key, value in self.rotation_idempotency.items():
            add_idempotency("device.rotate", key, value[0])
        await connection.executemany(
            "INSERT INTO authenticator_idempotency(operation, idempotency_key, request_fingerprint, result_reference) VALUES ($1,$2,$3,$4)",
            idempotency_rows,
        )
        await connection.executemany(
            "INSERT INTO authenticator_audit(audit_reference, challenge_id, state, details) VALUES ($1,$2,$3,$4::jsonb)",
            [
                (
                    challenge.audit_reference,
                    challenge.challenge_id,
                    challenge.state.value,
                    json.dumps({"source_metadata": challenge.source_metadata}),
                )
                for challenge in self.challenges.values()
            ],
        )

    async def register_device(self, registration: DeviceRegistration, supplied_bootstrap_token: str | None = None):
        return await self._transaction(super().register_device, registration, supplied_bootstrap_token)

    async def register_profile(self, registration: ProfileRegistration):
        return await self._transaction(super().register_profile, registration)

    async def rotate_device_certificate(self, device_id: str, public_key_base64: str, idempotency_key: str):
        return await self._transaction(super().rotate_device_certificate, device_id, public_key_base64, idempotency_key)

    async def revoke_device(self, device_id: str, idempotency_key: str):
        return await self._transaction(super().revoke_device, device_id, idempotency_key)

    async def heartbeat(self, heartbeat: DeviceHeartbeat):
        return await self._transaction(super().heartbeat, heartbeat)

    async def report_source_cursor(
        self,
        report: SourceCursorReport,
        authenticated_device_id: str,
        idempotency_key: str | None = None,
    ):
        return await self._transaction(
            super().report_source_cursor,
            report,
            authenticated_device_id,
            idempotency_key,
        )

    async def create_challenge(self, request: ChallengeRequest):
        return await self._transaction(super().create_challenge, request)

    async def retry_challenge(self, challenge_id: str, reason: str, idempotency_key: str):
        return await self._transaction(super().retry_challenge, challenge_id, reason, idempotency_key)

    async def submit_candidate(self, candidate: CandidateSubmission, authenticated_device_id: str):
        return await self._transaction(super().submit_candidate, candidate, authenticated_device_id)

    async def mark_ambiguous(self, challenge_id: str, attempt_id: str, reason: str, authenticated_device_id: str, idempotency_key: str):
        return await self._transaction(
            super().mark_ambiguous,
            challenge_id,
            attempt_id,
            reason,
            authenticated_device_id,
            idempotency_key,
        )

    async def expire_stale(self):
        return await self._transaction(super().expire_stale)

    async def cancel(self, challenge_id: str, idempotency_key: str):
        return await self._transaction(super().cancel, challenge_id, idempotency_key)

    async def claim(
        self,
        capability_id: str,
        worker_id: str,
        run_id: str,
        claim_token: str | None = None,
        idempotency_key: str | None = None,
    ):
        return await self._transaction(
            super().claim,
            capability_id,
            worker_id,
            run_id,
            claim_token,
            idempotency_key,
        )

    async def finalize(
        self,
        capability_id: str,
        worker_id: str,
        run_id: str,
        claim_token: str | None,
        state: CapabilityState,
        idempotency_key: str | None = None,
    ):
        return await self._transaction(
            super().finalize,
            capability_id,
            worker_id,
            run_id,
            claim_token,
            state,
            idempotency_key,
        )

    async def verify_authentication(self, verification):
        return await self._transaction(super().verify_authentication, verification)

    async def _read(self, operation: Callable[..., Awaitable[Any]], *args: Any) -> Any:
        if not self._ready or self.pool is None:
            raise StoreError(503, "production database is unavailable")
        async with self.database_lock:
            async with self.pool.acquire() as connection:
                async with connection.transaction():
                    row = await connection.fetchrow(
                        "SELECT state FROM authenticator_gateway_state WHERE singleton_id = 1"
                    )
                    if row is None:
                        raise StoreError(503, "production database state row is missing")
                    stored_state = row["state"]
                    preserved_claims = {
                        capability.capability_id: (
                            capability.claim_token,
                            capability.claim_owner,
                            capability.claim_expires_at,
                        )
                        for capability in self.capabilities.values()
                        if capability.state is CapabilityState.CLAIMED and capability.claim_token
                    }
                    self._restore(
                        json.loads(stored_state) if isinstance(stored_state, str) else stored_state,
                        preserved_claims=preserved_claims,
                    )
                    return await operation(*args)

    async def authenticate_device_async(self, device_id: str, token: str, certificate_fingerprint_sha256: str | None = None):
        return await self._read(
            super().authenticate_device_async,
            device_id,
            token,
            certificate_fingerprint_sha256,
        )

    async def challenge_for_access(self, challenge_id: str):
        return await self._read(super().challenge_for_access, challenge_id)

    async def capability_for_access(self, capability_id: str):
        return await self._read(super().capability_for_access, capability_id)

    async def workspace_for_run(self, run_id: str):
        return await self._read(super().workspace_for_run, run_id)

    async def view_challenge(self, challenge_id: str):
        return await self._read(super().view_challenge, challenge_id)

    async def exception_for(self, challenge_id: str):
        return await self._read(super().exception_for, challenge_id)

    async def pending_for_device(self, device_id: str):
        return await self._read(super().pending_for_device, device_id)

    async def list_profile_assignments(self, device_id: str):
        return await self._read(super().list_profile_assignments, device_id)

    async def persist_event(self, event: CapabilityAvailableEvent) -> CapabilityAvailableEvent:
        """Append an event transactionally and return its durable cursor."""
        if not self._ready or self.pool is None:
            raise StoreError(503, "production database is unavailable")
        async with self.database_lock:
            async with self.pool.acquire() as connection:
                async with connection.transaction():
                    existing = await connection.fetchrow(
                        "SELECT payload FROM authenticator_event_outbox WHERE event_id = $1",
                        event.event_id,
                    )
                    if existing is not None:
                        payload = existing["payload"]
                        return CapabilityAvailableEvent.model_validate(
                            json.loads(payload) if isinstance(payload, str) else payload
                        )
                    # Advisory locking supplies a per-run cursor lock without
                    # relying on an aggregate SELECT to lock a nonexistent
                    # row.  The state row remains the authoritative mutation
                    # lock for challenge/capability state.
                    await connection.execute(
                        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                        event.run_id,
                    )
                    cursor = await connection.fetchval(
                        "SELECT COALESCE(MAX(event_cursor), 0) + 1 FROM authenticator_event_outbox WHERE run_id = $1",
                        event.run_id,
                    )
                    durable = event.model_copy(update={"event_cursor": int(cursor)})
                    await connection.execute(
                        "INSERT INTO authenticator_event_outbox(event_id, run_id, event_cursor, payload) VALUES ($1, $2, $3, $4::jsonb)",
                        durable.event_id,
                        durable.run_id,
                        durable.event_cursor,
                        json.dumps(durable.model_dump(mode="json")),
                    )
                    return durable

    @asynccontextmanager
    async def _database_guard(self, lock_held: bool):
        if lock_held:
            yield
        else:
            async with self.database_lock:
                yield

    async def _persist_state_and_outbox(
        self,
        event: CapabilityAvailableEvent | None = None,
        *,
        lock_held: bool = False,
    ) -> CapabilityAvailableEvent | None:
        """Commit state and an optional availability event atomically."""
        if not self._ready or self.pool is None:
            raise StoreError(503, "production database is unavailable")
        async with self._database_guard(lock_held):
            async with self.pool.acquire() as connection:
                async with connection.transaction():
                    row = await connection.fetchrow(
                        "SELECT singleton_id FROM authenticator_gateway_state WHERE singleton_id = 1 FOR UPDATE"
                    )
                    if row is None:
                        raise StoreError(503, "production database state row is missing")
                    await connection.execute(
                        "UPDATE authenticator_gateway_state SET version = version + 1, state = $1::jsonb, updated_at = now() WHERE singleton_id = 1",
                        json.dumps(self._snapshot()),
                    )
                    await self._replace_relational_projection(connection)
                    if event is None:
                        return None
                    existing = await connection.fetchrow(
                        "SELECT payload FROM authenticator_event_outbox WHERE event_id = $1",
                        event.event_id,
                    )
                    if existing is not None:
                        payload = existing["payload"]
                        return CapabilityAvailableEvent.model_validate(
                            json.loads(payload) if isinstance(payload, str) else payload
                        )
                    await connection.execute(
                        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                        event.run_id,
                    )
                    cursor = await connection.fetchval(
                        "SELECT COALESCE(MAX(event_cursor), 0) + 1 FROM authenticator_event_outbox WHERE run_id = $1",
                        event.run_id,
                    )
                    durable = event.model_copy(update={"event_cursor": int(cursor)})
                    await connection.execute(
                        "INSERT INTO authenticator_event_outbox(event_id, run_id, event_cursor, payload) VALUES ($1, $2, $3, $4::jsonb)",
                        durable.event_id,
                        durable.run_id,
                        durable.event_cursor,
                        json.dumps(durable.model_dump(mode="json")),
                    )
                    return durable

    async def replay_events(self, run_id: str, after_cursor: int = 0) -> tuple[list[dict[str, Any]], bool]:
        if not self._ready or self.pool is None:
            raise StoreError(503, "production database is unavailable")
        async with self.database_lock:
            async with self.pool.acquire() as connection:
                rows = await connection.fetch(
                    "SELECT event_cursor, payload FROM authenticator_event_outbox WHERE run_id = $1 ORDER BY event_cursor ASC",
                    run_id,
                )
        if not rows:
            return [], False
        first_cursor = int(rows[0]["event_cursor"])
        stale = after_cursor < first_cursor - 1
        events = [
            json.loads(row["payload"]) if isinstance(row["payload"], str) else dict(row["payload"])
            for row in rows
            if int(row["event_cursor"]) > after_cursor
        ]
        return events, stale

    async def _persist_settlement(
        self,
        challenge: Challenge,
        capability: Capability | None,
    ) -> None:
        # The base settlement loop calls this while _settlement_guard is held.
        # Persist the terminal state (and, when applicable, its outbox event)
        # before allowing the guard to release.
        event = self.event_for(capability) if capability is not None and self.on_capability_available is not None else None
        await self._persist_state_and_outbox(event, lock_held=True)
        if capability is None:
            self._settlement_persisted_challenges.add(challenge.challenge_id)

    async def _persist_after_background_settle(self) -> None:
        await self._persist_state_and_outbox()

    async def _after_attempt_settled(self, challenge: Challenge) -> None:
        # Terminal settlement is persisted by _persist_settlement while the
        # database serialization guard is held.
        if challenge is not None and challenge.challenge_id in self._settlement_persisted_challenges:
            self._settlement_persisted_challenges.discard(challenge.challenge_id)
            return None
        # Retain a safe direct-call path for maintenance/test hooks that invoke
        # this lifecycle callback without going through the settlement loop.
        await self._persist_state_and_outbox()

    async def _after_capability_available(self, capability: Capability) -> None:
        # _persist_settlement has already committed the capability and its
        # transactional outbox record. This callback only performs delivery;
        # EventBus.persist_event is idempotent and runs after the guard is
        # released, avoiding a lock inversion with the outbox publisher.
        await super()._after_capability_available(capability)

    def _reschedule_candidates(self) -> None:
        for challenge in self.challenges.values():
            for attempt in challenge.attempts:
                if attempt.state is AttemptState.CANDIDATE and attempt.attempt_id not in self.candidate_tasks:
                    self.candidate_tasks[attempt.attempt_id] = asyncio.create_task(self._settle_attempt(attempt.attempt_id))

    def _snapshot(self) -> dict[str, Any]:
        def capability(value: Capability) -> dict[str, Any]:
            result = asdict(value)
            result["encrypted_secret"] = base64.b64encode(value.encrypted_secret).decode("ascii")
            # A claim token is a bearer secret.  It is deliberately not
            # recoverable after a process restart; an in-flight claim becomes
            # delivery_unknown and must be retried with a fresh challenge.
            result.pop("claim_token", None)
            for key in ("received_at", "expires_at", "claim_expires_at", "consumed_at"):
                if result[key] is not None:
                    result[key] = result[key].isoformat()
            return result

        def candidate(value: CandidateRecord) -> dict[str, Any]:
            candidate_payload = value.candidate.model_dump(mode="json")
            otp = candidate_payload.pop("otp")
            metadata_key = f"candidate-meta:{value.candidate.attempt_id}:{value.candidate.source_event_id}"
            metadata_ciphertext = self.secret_buffer.put(
                metadata_key,
                json.dumps(candidate_payload, sort_keys=True, separators=(",", ":")),
            )
            candidate_payload["otp_ciphertext"] = base64.b64encode(
                self.secret_buffer.put(
                    f"candidate:{value.candidate.attempt_id}:{value.candidate.source_event_id}",
                    otp,
                )
            ).decode("ascii")
            return {
                # Source headers, cursors, parser facts and the OTP are all
                # encrypted in the snapshot. Only the opaque event/attempt
                # references remain visible for recovery indexing.
                "candidate": {
                    "attempt_id": value.candidate.attempt_id,
                    "source_event_id": value.candidate.source_event_id,
                    "metadata_ciphertext": base64.b64encode(metadata_ciphertext).decode("ascii"),
                    "otp_ciphertext": candidate_payload["otp_ciphertext"],
                },
                "ingestion_sequence": value.ingestion_sequence,
                "ingested_at": value.ingested_at.isoformat(),
            }

        def attempt(value: DeliveryAttempt) -> dict[str, Any]:
            return {
                "attempt_id": value.attempt_id,
                "attempt_number": value.attempt_number,
                "state": value.state.value,
                "requested_at": value.requested_at.isoformat(),
                "delivery_deadline": value.delivery_deadline.isoformat(),
                "source_baseline": value.source_baseline.model_dump(mode="json"),
                "source_baselines": [
                    item.model_dump(mode="json")
                    for item in (value.source_baselines or [value.source_baseline])
                ],
                "supersedes_attempt_id": value.supersedes_attempt_id,
                "candidates": [candidate(item) for item in value.candidates],
                "last_candidate_at": value.last_candidate_at.isoformat() if value.last_candidate_at else None,
                "selected_source_event_id": value.selected_source_event_id,
            }

        def challenge(value: Challenge) -> dict[str, Any]:
            return {
                "request": value.request.model_dump(mode="json"),
                "challenge_id": value.challenge_id,
                "device_id": value.device_id,
                "state": value.state.value,
                "issued_at": value.issued_at.isoformat(),
                "expires_at": value.expires_at.isoformat(),
                "attempts": [attempt(item) for item in value.attempts],
                "capability_id": value.capability_id,
                "source_metadata": value.source_metadata,
                "claim_owner": value.claim_owner,
                "claim_expires_at": value.claim_expires_at.isoformat() if value.claim_expires_at else None,
                "pending_supersedes_attempt_id": value.pending_supersedes_attempt_id,
                "audit_reference": value.audit_reference,
            }

        devices = []
        for value in self.devices.values():
            encrypted_token = None
            if value.token:
                encrypted_token = base64.b64encode(
                    self.secret_buffer.put(f"device-token:{value.registration.device_id}", value.token)
                ).decode("ascii")
            devices.append({
                "registration": value.registration.model_dump(mode="json"),
                "token_fingerprint": value.token_fingerprint,
                "encrypted_token": encrypted_token,
                "ready": value.ready,
                "revoked": value.revoked,
                "last_heartbeat": value.last_heartbeat.model_dump(mode="json") if value.last_heartbeat else None,
                "certificate_chain_pem": value.certificate_chain_pem,
                "certificate_serial": value.certificate_serial,
                "certificate_fingerprint_sha256": value.certificate_fingerprint_sha256,
                "certificate_expires_at": value.certificate_expires_at.isoformat() if value.certificate_expires_at else None,
                "previous_token_fingerprint": value.previous_token_fingerprint,
                "previous_certificate_serial": value.previous_certificate_serial,
                "previous_certificate_fingerprint_sha256": value.previous_certificate_fingerprint_sha256,
                "previous_certificate_expires_at": value.previous_certificate_expires_at.isoformat() if value.previous_certificate_expires_at else None,
                "previous_credential_expires_at": value.previous_credential_expires_at.isoformat() if value.previous_credential_expires_at else None,
                "previous_certificate_revoked_at": value.previous_certificate_revoked_at.isoformat() if value.previous_certificate_revoked_at else None,
                "profile_readiness": {key: item.model_dump(mode="json") for key, item in value.profile_readiness.items()},
            })
        rotations = {
            key: {
                "fingerprint": value[0],
                "encrypted_token": base64.b64encode(
                    self.secret_buffer.put(f"rotation:{key}", value[1])
                ).decode("ascii"),
                "certificate": {
                    "certificate_chain_pem": value[2].certificate_chain_pem,
                    "serial": value[2].serial,
                    "fingerprint_sha256": value[2].fingerprint_sha256,
                    "expires_at": value[2].expires_at.isoformat(),
                },
            }
            for key, value in self.rotation_idempotency.items()
        }
        return {
            "devices": devices,
            "workspaces": self.workspaces,
            "identities": self.identities,
            "profiles": [value.model_dump(mode="json") for value in self.profiles.values()],
            "assignments": [value.model_dump(mode="json") for value in self.assignments.values()],
            "bindings": [value.model_dump(mode="json") for value in self.bindings.values()],
            "challenges": [challenge(value) for value in self.challenges.values()],
            "capabilities": [capability(value) for value in self.capabilities.values()],
            "idempotency": self.idempotency,
            "retry_idempotency": self.retry_idempotency,
            "retry_idempotency_fingerprints": self.retry_idempotency_fingerprints,
            "candidate_idempotency": self.candidate_idempotency,
            "candidate_idempotency_fingerprints": self.candidate_idempotency_fingerprints,
            "heartbeat_idempotency": self.heartbeat_idempotency,
            "profile_idempotency": self.profile_idempotency,
            "profile_idempotency_fingerprints": self.profile_idempotency_fingerprints,
            # Claim tokens are bearer secrets.  They are intentionally not
            # present in the durable snapshot; an in-flight claim is recovered
            # as delivery_unknown rather than resurrecting a token.
            "claim_idempotency": {
                key: {
                    item_key: item_value
                    for item_key, item_value in value.items()
                    if item_key != "claim_token"
                }
                for key, value in self.claim_idempotency.items()
            },
            "finalize_idempotency": self.finalize_idempotency,
            "verification_idempotency": self.verification_idempotency,
            "ambiguity_idempotency": self.ambiguity_idempotency,
            "cancel_idempotency": self.cancel_idempotency,
            "revoke_idempotency": self.revoke_idempotency,
            "rotation_idempotency": rotations,
            "active_slots": self.active_slots,
            "queued_slots": {key: list(value) for key, value in self.queued_slots.items()},
            "source_event_routes": {key: list(value) for key, value in self.source_event_routes.items()},
            "source_event_fingerprints": self.source_event_fingerprints,
            "source_sequence": dict(self.source_sequence),
            "source_high_water": {key: value.model_dump(mode="json") for key, value in self.source_high_water.items()},
            "source_cursor_idempotency": self.source_cursor_idempotency,
            "ingestion_sequence": self.ingestion_sequence,
            "coverage": [value.model_dump(mode="json") for value in self.coverage.values()],
            "used_bootstrap_fingerprints": list(self.used_bootstrap_fingerprints),
            "bootstrap_device_id": self.bootstrap_device_id,
            "enrollment_failure_counts": dict(self.enrollment_failure_counts),
        }

    def _restore(
        self,
        state: dict[str, Any],
        *,
        preserved_claims: dict[str, tuple[str | None, str | None, datetime | None]] | None = None,
        recover_claims: bool = False,
    ) -> None:
        if not state:
            return
        self.devices.clear()
        self.workspaces = dict(state.get("workspaces", {}))
        self.identities = dict(state.get("identities", {}))
        self.profiles.clear()
        self.assignments.clear()
        self.bindings.clear()
        self.challenges.clear()
        self.capabilities.clear()
        self.idempotency = dict(state.get("idempotency", {}))
        self.retry_idempotency = dict(state.get("retry_idempotency", {}))
        self.retry_idempotency_fingerprints = dict(state.get("retry_idempotency_fingerprints", {}))
        self.candidate_idempotency = dict(state.get("candidate_idempotency", {}))
        self.candidate_idempotency_fingerprints = dict(state.get("candidate_idempotency_fingerprints", {}))
        self.heartbeat_idempotency = dict(state.get("heartbeat_idempotency", {}))
        self.profile_idempotency = dict(state.get("profile_idempotency", {}))
        self.profile_idempotency_fingerprints = dict(state.get("profile_idempotency_fingerprints", {}))
        self.claim_idempotency = dict(state.get("claim_idempotency", {}))
        self.finalize_idempotency = dict(state.get("finalize_idempotency", {}))
        self.verification_idempotency = dict(state.get("verification_idempotency", {}))
        self.ambiguity_idempotency = dict(state.get("ambiguity_idempotency", {}))
        self.cancel_idempotency = dict(state.get("cancel_idempotency", {}))
        self.revoke_idempotency = dict(state.get("revoke_idempotency", {}))
        self.rotation_idempotency.clear()
        self.active_slots = dict(state.get("active_slots", {}))
        self.queued_slots = defaultdict(deque, {key: deque(value) for key, value in state.get("queued_slots", {}).items()})
        self.source_event_routes = defaultdict(set, {key: set(value) for key, value in state.get("source_event_routes", {}).items()})
        self.source_event_fingerprints = dict(state.get("source_event_fingerprints", {}))
        self.source_sequence = defaultdict(int, {key: int(value) for key, value in state.get("source_sequence", {}).items()})
        self.source_high_water = {
            key: SourceCursor.model_validate(value)
            for key, value in state.get("source_high_water", {}).items()
        }
        self.source_cursor_idempotency = dict(state.get("source_cursor_idempotency", {}))
        self.ingestion_sequence = int(state.get("ingestion_sequence", 0))
        self.used_bootstrap_fingerprints = set(state.get("used_bootstrap_fingerprints", []))
        self.bootstrap_device_id = state.get("bootstrap_device_id")
        self.enrollment_failure_counts = defaultdict(
            int,
            {key: int(value) for key, value in state.get("enrollment_failure_counts", {}).items()},
        )
        for key, value in state.get("rotation_idempotency", {}).items():
            certificate_value = value["certificate"]
            from .certificates import IssuedDeviceCertificate

            certificate = IssuedDeviceCertificate(
                certificate_chain_pem=certificate_value["certificate_chain_pem"],
                serial=certificate_value["serial"],
                fingerprint_sha256=certificate_value["fingerprint_sha256"],
                expires_at=datetime.fromisoformat(certificate_value["expires_at"]),
            )
            try:
                encrypted_token = base64.b64decode(value["encrypted_token"])
                token = self.secret_buffer.get(f"rotation:{key}", encrypted_token)
            except (KeyError, ValueError, TypeError):
                continue
            self.rotation_idempotency[key] = (value["fingerprint"], token, certificate)
        for value in state.get("profiles", []):
            profile = SourceProfile.model_validate(value)
            self.profiles[profile.source_profile_id] = profile
        for value in state.get("assignments", []):
            assignment = ProfileAssignment.model_validate(value)
            self.assignments[assignment.source_profile.source_profile_id] = assignment
        for value in state.get("bindings", []):
            binding = PhysicalBinding.model_validate(value)
            self.bindings[binding.physical_binding_id] = binding
        for value in state.get("devices", []):
            registration = DeviceRegistration.model_validate(value["registration"])
            readiness = {key: ProfileReadiness.model_validate(item) for key, item in value.get("profile_readiness", {}).items()}
            token = ""
            encrypted_token = value.get("encrypted_token")
            if encrypted_token:
                try:
                    token = self.secret_buffer.get(
                        f"device-token:{registration.device_id}",
                        base64.b64decode(encrypted_token),
                    )
                except (KeyError, ValueError, TypeError):
                    token = ""
            self.devices[registration.device_id] = Device(
                registration=registration,
                token=token,
                token_fingerprint=value.get("token_fingerprint"),
                ready=bool(value.get("ready", False)),
                revoked=bool(value.get("revoked", False)),
                last_heartbeat=DeviceHeartbeat.model_validate(value["last_heartbeat"]) if value.get("last_heartbeat") else None,
                certificate_chain_pem=value.get("certificate_chain_pem"),
                certificate_serial=value.get("certificate_serial"),
                certificate_fingerprint_sha256=value.get("certificate_fingerprint_sha256"),
                certificate_expires_at=_dt(value.get("certificate_expires_at")),
                previous_token_fingerprint=value.get("previous_token_fingerprint"),
                previous_certificate_serial=value.get("previous_certificate_serial"),
                previous_certificate_fingerprint_sha256=value.get("previous_certificate_fingerprint_sha256"),
                previous_certificate_expires_at=_dt(value.get("previous_certificate_expires_at")),
                previous_credential_expires_at=_dt(value.get("previous_credential_expires_at")),
                previous_certificate_revoked_at=_dt(value.get("previous_certificate_revoked_at")),
                profile_readiness=readiness,
            )
        for value in state.get("challenges", []):
            attempts: list[DeliveryAttempt] = []
            for item in value.get("attempts", []):
                candidates: list[CandidateRecord] = []
                for record in item.get("candidates", []):
                    stored_candidate = record.get("candidate", {})
                    if "otp_ciphertext" not in stored_candidate:
                        continue
                    attempt_id = stored_candidate["attempt_id"]
                    source_event_id = stored_candidate["source_event_id"]
                    if "metadata_ciphertext" in stored_candidate:
                        metadata = json.loads(
                            self.secret_buffer.get(
                                f"candidate-meta:{attempt_id}:{source_event_id}",
                                base64.b64decode(stored_candidate["metadata_ciphertext"]),
                            )
                        )
                    else:
                        # Read legacy snapshots created before candidate
                        # metadata encryption, then rewrite them encrypted on
                        # the next successful transaction.
                        metadata = {
                            key: value
                            for key, value in stored_candidate.items()
                            if key not in {"otp", "otp_ciphertext", "metadata_ciphertext"}
                        }
                    metadata["otp"] = self.secret_buffer.get(
                        f"candidate:{attempt_id}:{source_event_id}",
                        base64.b64decode(stored_candidate["otp_ciphertext"]),
                    )
                    candidates.append(
                        CandidateRecord(
                            candidate=CandidateSubmission.model_validate(metadata),
                            ingestion_sequence=int(record["ingestion_sequence"]),
                            ingested_at=datetime.fromisoformat(record["ingested_at"]),
                        )
                    )
                attempts.append(DeliveryAttempt(
                    attempt_id=item["attempt_id"],
                    attempt_number=int(item["attempt_number"]),
                    state=AttemptState(item["state"]),
                    requested_at=datetime.fromisoformat(item["requested_at"]),
                    delivery_deadline=datetime.fromisoformat(item["delivery_deadline"]),
                    source_baseline=SourceCursor.model_validate(item["source_baseline"]),
                    source_baselines=[
                        SourceCursor.model_validate(value)
                        for value in item.get("source_baselines", [])
                    ],
                    supersedes_attempt_id=item.get("supersedes_attempt_id"),
                    candidates=candidates,
                    last_candidate_at=_dt(item.get("last_candidate_at")),
                    selected_source_event_id=item.get("selected_source_event_id"),
                ))
            request = ChallengeRequest.model_validate(value["request"])
            self.challenges[value["challenge_id"]] = Challenge(
                request=request,
                challenge_id=value["challenge_id"],
                device_id=value.get("device_id"),
                state=CapabilityState(value["state"]),
                issued_at=datetime.fromisoformat(value["issued_at"]),
                expires_at=datetime.fromisoformat(value["expires_at"]),
                attempts=attempts,
                capability_id=value.get("capability_id"),
                source_metadata=dict(value.get("source_metadata", {})),
                claim_owner=value.get("claim_owner"),
                claim_expires_at=_dt(value.get("claim_expires_at")),
                pending_supersedes_attempt_id=value.get("pending_supersedes_attempt_id"),
                audit_reference=value["audit_reference"],
            )
        for value in state.get("capabilities", []):
            item = dict(value)
            item["encrypted_secret"] = base64.b64decode(item.get("encrypted_secret", ""))
            for key in ("received_at", "expires_at", "claim_expires_at", "consumed_at"):
                item[key] = _dt(item.get(key))
            item["state"] = CapabilityState(item["state"])
            if item["state"] is CapabilityState.CLAIMED:
                # The bearer token is never persisted. A fresh process marks
                # in-flight claims delivery-unknown; ordinary reads/transactions
                # may retain a token held in memory, or verify a worker's
                # supplied token against the persisted HMAC fingerprint.
                token_state = (preserved_claims or {}).get(item["capability_id"])
                if token_state is not None:
                    token, owner, expiry = token_state
                    if (
                        token
                        and owner == item.get("claim_owner")
                        and _dt(item.get("claim_expires_at")) == expiry
                        and item.get("claim_token_fingerprint")
                        and self.secret_buffer.fingerprint(token) == item["claim_token_fingerprint"]
                    ):
                        item["claim_token"] = token
                    else:
                        item["claim_token"] = None
                else:
                    item["claim_token"] = None
                if recover_claims or not item.get("claim_token_fingerprint"):
                    item["state"] = CapabilityState.DELIVERY_UNKNOWN
                    item["encrypted_secret"] = b""
                    item["claim_owner"] = None
                    item["claim_token"] = None
                    item["claim_token_fingerprint"] = None
                    challenge = self.challenges.get(item["challenge_id"])
                    if challenge is not None:
                        challenge.state = CapabilityState.DELIVERY_UNKNOWN
                        challenge.claim_owner = None
                        challenge.claim_expires_at = None
            self.capabilities[item["capability_id"]] = Capability(**item)
        self.coverage = {
            value["capability_id"]: CoverageRecord.model_validate(value)
            for value in state.get("coverage", [])
        }
