"""Production-equivalent integration fixtures (D16-B).

The tests run against the REAL PostgreSQL + pgvector container (``deploy/local``), never
SQLite. Each session provisions an ISOLATED database with the same provisioning file the
container uses at first start, applies the real migrations with the migration role and
connects as the real application roles. If the database is not reachable the tests FAIL
(production-equivalent evidence is mandatory, not optional).
"""

import os
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import pytest

from panasa_providers_postgres.connection import connect, create_pool
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.settings import DatabaseSettings

REPO: Final = Path(__file__).resolve().parents[3]
LOCAL: Final = REPO / "deploy" / "local"
SECRETS: Final = LOCAL / "secrets"
PROVISION: Final = LOCAL / "postgres" / "initdb" / "20_provision_database.sql"
HOST: Final = os.environ.get("PANASA_PG_HOST", "127.0.0.1")
PORT: Final = int(os.environ.get("PANASA_PG_PORT", "55432"))
SECRET_OF: Final = {
    "postgres": "pg_bootstrap",
    "panasa_migrator": "pg_migrator",
    "panasa_factory": "pg_factory",
    "panasa_runtime": "pg_runtime",
    "panasa_ops": "pg_ops",
}


def role_settings(user: str, database: str) -> DatabaseSettings:
    password = (SECRETS / SECRET_OF[user]).read_text(encoding="utf-8").strip()
    return DatabaseSettings(
        host=HOST, port=PORT, database=database, user=user, password=password, sslmode="disable"
    )


@dataclass
class ProvisionedDatabase:
    name: str
    pools: dict[str, Any] = field(default_factory=dict)

    def settings(self, user: str) -> DatabaseSettings:
        return role_settings(user, self.name)

    async def pool(self, user: str, *, max_size: int = 5) -> Any:
        if user not in self.pools:
            self.pools[user] = await create_pool(
                self.settings(user), application_name=f"test-{user}", min_size=1, max_size=max_size
            )
        return self.pools[user]

    async def connection(self, user: str) -> Any:
        return await connect(self.settings(user), application_name=f"test-{user}")

    async def close(self) -> None:
        for pool in self.pools.values():
            await pool.close()
        self.pools.clear()


async def create_database(*, migrated: bool = True) -> ProvisionedDatabase:
    name = "panasa_test_" + secrets.token_hex(6)
    admin = await connect(role_settings("postgres", "panasa"), application_name="test-admin")
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')
    finally:
        await admin.close()
    bootstrap = await connect(role_settings("postgres", name), application_name="test-admin")
    try:
        await bootstrap.execute(PROVISION.read_text(encoding="utf-8"))
    finally:
        await bootstrap.close()
    database = ProvisionedDatabase(name)
    if migrated:
        migrator = await database.connection("panasa_migrator")
        try:
            await migrate(migrator)
        finally:
            await migrator.close()
    return database


async def drop_database(database: ProvisionedDatabase) -> None:
    await database.close()
    admin = await connect(role_settings("postgres", "panasa"), application_name="test-admin")
    try:
        await admin.execute(f'DROP DATABASE IF EXISTS "{database.name}" WITH (FORCE)')
    finally:
        await admin.close()


@pytest.fixture(scope="session")
async def database() -> AsyncIterator[ProvisionedDatabase]:
    db = await create_database()
    yield db
    await drop_database(db)


@pytest.fixture
async def fresh_database() -> AsyncIterator[ProvisionedDatabase]:
    """Provisioned but NOT migrated."""
    db = await create_database(migrated=False)
    yield db
    await drop_database(db)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Tests that restart the database always run last."""
    items.sort(key=lambda item: item.get_closest_marker("docker") is not None)
