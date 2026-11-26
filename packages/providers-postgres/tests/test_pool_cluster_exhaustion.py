"""D16F F7.1 D1: the cluster refusing to OPEN a connection (SQLSTATE 53300 "too many
connections", 57P03 "cannot connect now") is the same backpressure as a full connection
budget: ``PoolExhaustedError("cluster_connections_exhausted")``, counted separately.

Unit level: a fake pool raises the real asyncpg exception classes from ``acquire`` (which is
where asyncpg opens a lazily-created connection), so no cluster has to be exhausted."""

from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.pools import (
    CLUSTER_REFUSED,
    PoolExhaustedError,
    ResolvedTenantPools,
    _BudgetedPool,
)

TENANT = "tenant-cluster-exhausted"


class _RefusingPool:
    """``acquire`` raises ``error`` (as asyncpg does when opening a new connection fails)."""

    def __init__(self, error: BaseException | None) -> None:
        self.error = error
        self.acquired = 0

    async def acquire(self, *, timeout: float | None = None) -> Any:  # noqa: ASYNC109 - mirrors asyncpg Pool.acquire
        self.acquired += 1
        if self.error is not None:
            raise self.error
        return object()

    async def release(self, connection: Any) -> None:
        return None

    def get_size(self) -> int:
        return 0

    def get_idle_size(self) -> int:
        return 0

    def get_max_size(self) -> int:
        return 3


@pytest.mark.parametrize(
    "error",
    [
        asyncpg.exceptions.TooManyConnectionsError("sorry, too many clients already"),
        asyncpg.exceptions.CannotConnectNowError("the database system is starting up"),
    ],
)
async def test_cluster_refusal_at_acquire_is_pool_exhaustion(error: BaseException) -> None:
    pool = _BudgetedPool(_RefusingPool(error), timeout=0.5)
    with pytest.raises(PoolExhaustedError, match=r"^cluster_connections_exhausted$") as raised:
        await pool.acquire()
    assert raised.value.__cause__ is None  # no server message carried along
    assert pool.cluster_exhausted == 1 and pool.exhausted == 0 and pool.waiting == 0
    with pytest.raises(PoolExhaustedError, match=r"^cluster_connections_exhausted$"):
        async with pool.acquire():
            pass  # never reached
    assert pool.cluster_exhausted == 2 and pool.waiting == 0


async def test_budget_timeout_keeps_its_own_code_and_counter() -> None:
    pool = _BudgetedPool(_RefusingPool(TimeoutError()), timeout=0.5)
    with pytest.raises(PoolExhaustedError, match=r"^connection_budget_exhausted$"):
        await pool.acquire()
    assert pool.exhausted == 1 and pool.cluster_exhausted == 0


async def test_other_errors_are_not_reclassified() -> None:
    error = asyncpg.exceptions.InvalidPasswordError("password authentication failed")
    pool = _BudgetedPool(_RefusingPool(error), timeout=0.5)
    with pytest.raises(asyncpg.exceptions.InvalidPasswordError):
        await pool.acquire()  # a credential problem is NOT backpressure
    assert pool.exhausted == 0 and pool.cluster_exhausted == 0 and pool.waiting == 0


def test_cluster_refusal_codes() -> None:
    assert {cls.sqlstate for cls in CLUSTER_REFUSED} == {"53300", "57P03"}


def test_stats_surface_the_cluster_counter() -> None:
    async def resolve(tenant: str) -> None:
        return None

    pools = ResolvedTenantPools(resolve, application_name="t", acquire_timeout=1.0)
    budgeted = _BudgetedPool(_RefusingPool(None), timeout=1.0)
    budgeted.cluster_exhausted = 4
    pools._pools[TENANT] = budgeted
    assert pools.stats()[TENANT] == {
        "open": 0,
        "idle": 0,
        "in_use": 0,
        "waiting": 0,
        "exhausted": 0,
        "cluster_exhausted": 4,
        "critical_exhausted": 0,
        "reserved": 0,
        "max": 3,
    }


async def test_cluster_refusal_while_creating_the_pool_is_pool_exhaustion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F7.1 performance finding 1: a full cluster refusing the pool's FIRST connections (the
    pool does not exist yet) is the same pre-execution backpressure, not an unhandled error."""
    from panasa_providers_postgres import pools as module
    from panasa_providers_postgres.settings import DatabaseSettings

    async def refuse(*_: Any, **__: Any) -> Any:
        raise asyncpg.exceptions.TooManyConnectionsError("sorry, too many clients already")

    monkeypatch.setattr(module, "create_pool", refuse)

    async def resolve(_: str) -> DatabaseSettings:
        return DatabaseSettings(host="db.invalid", database="d", user="u", password="p")

    pools = ResolvedTenantPools(resolve, application_name="test", acquire_timeout=0.5)
    with pytest.raises(PoolExhaustedError, match=r"^cluster_connections_exhausted$") as raised:
        await pools.pool(TENANT)
    assert raised.value.__cause__ is None
