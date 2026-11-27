"""D16F F7 closure (AR-1124-14, section 4): a complete outage of the tenant database is a typed,
classifiable store failure (``DatabaseUnavailableError``, an ``OSError``), never an
unclassified driver error. Real PostgreSQL: the DISPOSABLE database stops accepting connections
(``ALLOW_CONNECTIONS false``) and its sessions are terminated; the shared cluster is untouched."""

from collections.abc import AsyncIterator
from typing import Final

import pytest

from panasa_providers_postgres.connection import DatabaseUnavailableError, connect
from panasa_providers_postgres.pools import StaticTenantPools, retry_ambiguous, tenant_tx
from tests.conftest import ProvisionedDatabase, create_database, drop_database, role_settings

TENANT: Final = "tenant-outage"


@pytest.fixture
async def db() -> AsyncIterator[ProvisionedDatabase]:
    database = await create_database()
    try:
        yield database
    finally:
        await _available(database, True)
        await drop_database(database)


async def _available(db: ProvisionedDatabase, available: bool) -> None:
    admin = await connect(role_settings("postgres", "postgres"), application_name="test-admin")
    try:
        await admin.execute(
            f'ALTER DATABASE "{db.name}" ALLOW_CONNECTIONS {"true" if available else "false"}'
        )
        if not available:
            await admin.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = $1 AND pid <> pg_backend_pid()",
                db.name,
            )
    finally:
        await admin.close()


async def _pools(db: ProvisionedDatabase) -> StaticTenantPools:
    return StaticTenantPools(
        {TENANT: await db.tenant_settings(TENANT, "runtime")}, application_name="test-outage"
    )


async def test_an_unreachable_database_is_a_typed_store_failure_with_nothing_executed(
    db: ProvisionedDatabase,
) -> None:
    pools = await _pools(db)
    try:
        async with tenant_tx(pools, TENANT) as conn:  # the pool holds a live connection
            assert await conn.fetchval("SELECT 1") == 1
        await _available(db, False)
        with pytest.raises(DatabaseUnavailableError) as raised:
            async with tenant_tx(pools, TENANT) as conn:
                await conn.fetchval("SELECT 1")
        assert isinstance(raised.value, OSError)
        assert raised.value.ended_by_server is False  # nothing executed
        await _available(db, True)
        async with tenant_tx(pools, TENANT) as conn:  # availability returns: it recovers
            assert await conn.fetchval("SELECT 1") == 1
    finally:
        await pools.close()


async def test_a_connection_ended_inside_a_transaction_is_ambiguous_and_retried_once(
    db: ProvisionedDatabase,
) -> None:
    pools = await _pools(db)
    calls = {"n": 0}

    async def idempotent() -> int:
        calls["n"] += 1
        async with tenant_tx(pools, TENANT) as conn:
            if calls["n"] == 1:
                pid = await conn.fetchval("SELECT pg_backend_pid()")
                admin = await connect(role_settings("postgres", db.name), application_name="t")
                try:
                    await admin.execute("SELECT pg_terminate_backend($1)", pid)
                finally:
                    await admin.close()
            return int(await conn.fetchval("SELECT 1"))

    try:
        with pytest.raises(DatabaseUnavailableError) as raised:
            await idempotent()
        assert raised.value.ended_by_server is True
        calls["n"] = 0
        assert await retry_ambiguous(idempotent) == 1  # ONE repeat for idempotent operations
        assert calls["n"] == 2
    finally:
        await pools.close()


async def test_retry_ambiguous_never_repeats_when_nothing_executed(
    db: ProvisionedDatabase,
) -> None:
    pools = await _pools(db)
    calls = {"n": 0}

    async def operation() -> None:
        calls["n"] += 1
        async with tenant_tx(pools, TENANT) as conn:
            await conn.fetchval("SELECT 1")

    try:
        await _available(db, False)
        with pytest.raises(DatabaseUnavailableError):
            await retry_ambiguous(operation)
        assert calls["n"] == 1
    finally:
        await _available(db, True)
        await pools.close()
