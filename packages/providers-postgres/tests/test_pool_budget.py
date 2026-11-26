"""D16F-F2-R4/R5 primitives: a hard connection budget (``acquire_timeout``), pool metrics and
lending without ownership (``BorrowedPools``), on a real tenant login.

The budget fails BEFORE a transaction starts (nothing executes), counts its waiters, and is
opt-in: without ``acquire_timeout`` the pool behaves exactly as before."""

import asyncio
from typing import Any

import pytest

from panasa_providers_postgres.pools import (
    BorrowedPools,
    PoolExhaustedError,
    SingleTenantPools,
    UnknownTenantError,
    tenant_tx,
)
from tests.conftest import ProvisionedDatabase

TENANT = "tenant-pool-budget"


async def _take(pool: Any) -> Any:
    return await pool.acquire()


async def _pools(
    database: ProvisionedDatabase, *, max_size: int, wait: float | None
) -> SingleTenantPools:
    return SingleTenantPools(
        TENANT,
        await database.tenant_settings(TENANT, "runtime"),
        application_name="test-pool-budget",
        max_size=max_size,
        acquire_timeout=wait,
    )


async def _server_sessions(database: ProvisionedDatabase) -> int:
    credential = await database.tenant(TENANT, "runtime")
    ops = await database.connection("panasa_ops")
    try:
        value = await ops.fetchval(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND usename = $2",
            database.name,
            credential.role,
        )
        return int(value)
    finally:
        await ops.close()


async def test_the_budget_caps_connections_and_fails_fast(database: ProvisionedDatabase) -> None:
    pools = await _pools(database, max_size=2, wait=0.2)
    try:
        pool = await pools.pool(TENANT)
        first, second = await pool.acquire(), await pool.acquire()
        clock = asyncio.get_running_loop().time
        started = clock()
        with pytest.raises(PoolExhaustedError):
            async with tenant_tx(pools, TENANT):
                pass  # never reached: no connection free within the budget
        assert clock() - started < 5
        assert await _server_sessions(database) == 2  # never a third connection
        stats = pools.stats()[TENANT]
        assert stats == {
            "open": 2,
            "idle": 0,
            "in_use": 2,
            "waiting": 0,
            "exhausted": 1,
            "cluster_exhausted": 0,
            "critical_exhausted": 0,
            "reserved": 0,
            "max": 2,
        }
        waiter = asyncio.create_task(_take(pool))
        await asyncio.sleep(0.05)
        assert pools.stats()[TENANT]["waiting"] == 1  # a caller is waiting (backpressure)
        await pool.release(first)
        third = await waiter  # a released connection serves the waiter
        assert pools.stats()[TENANT]["waiting"] == 0
        for connection in (second, third):
            await pool.release(connection)
        async with tenant_tx(pools, TENANT) as db:  # usable again; tenant context set
            assert await db.fetchval("SELECT current_setting('app.tenant_id')") == TENANT
    finally:
        await pools.close()
    for _ in range(50):
        if await _server_sessions(database) == 0:
            break
        await asyncio.sleep(0.1)
    assert await _server_sessions(database) == 0


async def test_without_a_budget_the_pool_is_unchanged(database: ProvisionedDatabase) -> None:
    pools = await _pools(database, max_size=1, wait=None)
    try:
        pool = await pools.pool(TENANT)
        assert not hasattr(pool, "waiting")  # the plain asyncpg pool
        assert pools.stats()[TENANT]["waiting"] is None
        held = await pool.acquire()
        waiter = asyncio.create_task(_take(pool))
        await asyncio.sleep(0.3)
        assert not waiter.done()  # waits (no timeout), as before
        await pool.release(held)
        await pool.release(await waiter)
    finally:
        await pools.close()


async def test_borrowed_pools_serve_but_never_close(database: ProvisionedDatabase) -> None:
    owner = await _pools(database, max_size=2, wait=1.0)
    lent = BorrowedPools(owner)
    try:
        async with tenant_tx(lent, TENANT) as db:
            assert await db.fetchval("SELECT 1") == 1
        assert lent.tenants() == [TENANT] and lent.resolved(TENANT) is owner.resolved(TENANT)
        await lent.close()  # a borrower closing does nothing...
        async with tenant_tx(owner, TENANT) as db:  # ...the owner's pool still serves
            assert await db.fetchval("SELECT 1") == 1
        with pytest.raises(UnknownTenantError):
            await lent.pool("tenant-someone-else")  # lending never widens the tenant
    finally:
        await owner.close()
    assert owner.tenants() == []


def test_a_non_positive_acquire_timeout_is_refused() -> None:
    from panasa_providers_postgres.settings import DatabaseSettings

    settings = DatabaseSettings(
        host="127.0.0.1", port=1, database="x", user="x", password="x", sslmode="disable"
    )
    for timeout in (0, -1.0):
        with pytest.raises(ValueError, match="acquire_timeout"):
            SingleTenantPools(TENANT, settings, application_name="t", acquire_timeout=timeout)
