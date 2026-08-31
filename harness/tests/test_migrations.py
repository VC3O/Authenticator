import asyncio
from pathlib import Path

import pytest

from app.postgres_store import MIGRATIONS_DIR, PostgresStore


class _Transaction:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return False


class _MigrationConnection:
    def __init__(self):
        self.applied: dict[int, tuple[str, str]] = {}
        self.executed: list[str] = []

    async def execute(self, query: str, *args):
        self.executed.append(query)
        if query.lstrip().upper().startswith("INSERT INTO AUTHENTICATOR_SCHEMA_MIGRATIONS"):
            version, name, checksum = args
            self.applied[int(version)] = (str(name), str(checksum))

    async def fetchrow(self, query: str, version: int):
        if "authenticator_schema_migrations" not in query:
            raise AssertionError(f"unexpected migration query: {query}")
        value = self.applied.get(int(version))
        if value is None:
            return None
        return {"name": value[0], "checksum_sha256": value[1]}

    def transaction(self):
        return _Transaction()


def test_initial_migration_is_versioned_and_contains_all_authoritative_tables():
    migration = MIGRATIONS_DIR / "001_initial.sql"
    assert migration.is_file()
    text = migration.read_text(encoding="utf-8")
    for table in (
        "authenticator_gateway_state",
        "authenticator_event_outbox",
        "authenticator_workspaces",
        "authenticator_identities",
        "authenticator_physical_bindings",
        "authenticator_source_profiles",
        "authenticator_challenges",
        "authenticator_delivery_attempts",
        "authenticator_source_events",
        "authenticator_capabilities",
        "authenticator_claim_ownership",
        "authenticator_active_domain_slots",
        "authenticator_idempotency",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in text


def test_migration_runner_applies_once_and_is_idempotent():
    connection = _MigrationConnection()
    store = PostgresStore("postgresql://unused")

    asyncio.run(store._apply_migrations(connection))
    first_execution_count = len(connection.executed)
    assert connection.applied.keys() == {1, 2, 3}

    asyncio.run(store._apply_migrations(connection))
    assert len(connection.executed) == first_execution_count + 1
    assert connection.applied.keys() == {1, 2, 3}


@pytest.mark.parametrize("invalid_name", ["initial.sql", "002", "bad_name.sql.bak"])
def test_migration_filename_policy_is_strict(invalid_name: str):
    from app.postgres_store import MIGRATION_NAME_PATTERN

    assert MIGRATION_NAME_PATTERN.fullmatch(Path(invalid_name).name) is None
