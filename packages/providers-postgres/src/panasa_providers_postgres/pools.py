"""Tenant → connection pool resolution (D16-C decision 1).

Every PostgreSQL provider reaches the database ONLY through a ``TenantPools``: the pool for
a tenant logs in with that tenant's own role, so row-level security follows the
authenticated login. A runtime is built with ``SingleTenantPools`` (its own tenant only;
anything else is refused as unknown); the multi-tenant Factory resolves each tenant's
credential from the secret manager; tests supply several tenants' credentials.
"""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any, Final, Protocol

import asyncpg

from panasa_providers_postgres.connection import (
    ENDED_BY_SERVER,
    SessionLimits,
    TenantScope,
    create_pool,
    scoped,
)
from panasa_providers_postgres.migrations import verify_schema
from panasa_providers_postgres.settings import DatabaseSettings


class UnknownTenantError(LookupError):
    """Same refusal as an unknown record: no existence oracle."""


class PoolExhaustedError(ConnectionError):
    """No connection of the budget became free within its acquire timeout (D16F-F2-R5
    backpressure). Raised BEFORE a transaction starts, so nothing executed: the caller sees a
    dependency that is temporarily unavailable, never a partial write."""


CLUSTER_REFUSED: Final = (
    asyncpg.exceptions.TooManyConnectionsError,  # SQLSTATE 53300
    asyncpg.exceptions.CannotConnectNowError,  # SQLSTATE 57P03
)
"""The SERVER refused to open a new connection (cluster-wide connection limit reached, or
the cluster is starting up / shutting down). Raised while the pool OPENS a connection, i.e.
before any transaction starts: nothing executed (D16F F7.1 D1)."""


class TenantPools(Protocol):
    async def pool(self, tenant_id: str) -> Any: ...

    async def close(self) -> None: ...


class _Acquire:
    """``await pool.acquire()`` and ``async with pool.acquire()`` on a budgeted pool."""

    def __init__(self, owner: "_BudgetedPool") -> None:
        self._owner = owner
        self._connection: Any = None

    def __await__(self) -> Any:
        return self._owner._acquire().__await__()

    async def __aenter__(self) -> Any:
        self._connection = await self._owner._acquire()
        return self._connection

    async def __aexit__(self, *exc: object) -> None:
        await self._owner._pool.release(self._connection)


class _BudgetedPool:
    """An ``asyncpg`` pool whose acquire waits at most ``timeout`` seconds (then
    ``PoolExhaustedError``) and counts its waiters. Everything else is the pool itself."""

    def __init__(self, pool: Any, timeout: float) -> None:
        self._pool = pool
        self._timeout = timeout
        self.waiting = 0
        self.exhausted = 0
        """Callers refused because the budget stayed full (monitoring, AR-1120-1)."""
        self.cluster_exhausted = 0
        """Callers refused because the SERVER would not open a connection (D16F F7.1 D1)."""

    def acquire(self) -> _Acquire:
        return _Acquire(self)

    async def _acquire(self) -> Any:
        self.waiting += 1
        try:
            return await self._pool.acquire(timeout=self._timeout)
        except TimeoutError:
            self.exhausted += 1
            raise PoolExhaustedError("connection_budget_exhausted") from None
        except CLUSTER_REFUSED:
            # the pool tried to OPEN a connection and the cluster refused it: same backpressure
            # as a full budget (nothing executed), counted separately for monitoring
            self.cluster_exhausted += 1
            raise PoolExhaustedError("cluster_connections_exhausted") from None
        finally:
            self.waiting -= 1

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pool, name)


class ResolvedTenantPools:
    """Pools created on first use from ``resolve(tenant_id) -> DatabaseSettings | None``
    (e.g. a secret-manager lookup of the tenant's credential)."""

    def __init__(
        self,
        resolve: Callable[[str], Awaitable[DatabaseSettings | None]],
        *,
        application_name: str,
        min_size: int = 1,
        max_size: int = 10,
        check_schema: bool = False,
        limits: SessionLimits | None = None,
        acquire_timeout: float | None = None,
    ) -> None:
        """``acquire_timeout`` (seconds) turns ``max_size`` into a hard connection budget:
        a caller waits at most that long for a free connection, then gets
        ``PoolExhaustedError``. ``None`` keeps the unbounded wait (unchanged behaviour)."""
        if acquire_timeout is not None and acquire_timeout <= 0:
            raise ValueError("acquire_timeout must be positive")
        self._resolve = resolve
        self._check_schema = check_schema
        self._acquire_timeout = acquire_timeout
        self._args: dict[str, Any] = {
            "application_name": application_name,
            "min_size": min_size,
            "max_size": max_size,
            "limits": limits,
        }
        self._pools: dict[str, Any] = {}
        self._lock = asyncio.Lock()

    async def pool(self, tenant_id: str) -> Any:
        existing = self._pools.get(tenant_id)
        if existing is not None:
            return existing
        async with self._lock:
            if tenant_id not in self._pools:
                settings = await self._resolve(tenant_id)
                if settings is None:
                    raise UnknownTenantError("unknown tenant")
                try:
                    pool = await create_pool(settings, **self._args)
                except CLUSTER_REFUSED:
                    # F7.1 (D1, performance finding 1): the cluster refused the pool's FIRST
                    # connections: nothing executed, the same backpressure as at acquire
                    raise PoolExhaustedError("cluster_connections_exhausted") from None
                if self._check_schema:  # never run against a schema this release was not built for
                    try:
                        async with pool.acquire() as connection:
                            await verify_schema(connection)
                    except BaseException:
                        await pool.close()
                        raise
                if self._acquire_timeout is not None:
                    pool = _BudgetedPool(pool, self._acquire_timeout)
                self._pools[tenant_id] = pool
            return self._pools[tenant_id]

    def stats(self) -> dict[str, dict[str, int | None]]:
        """Per resolved tenant: connections open, idle, in use, waiting callers, callers
        refused by the budget and callers refused because the cluster would not open a
        connection (``None`` without a budget), and the maximum. Counts only; never
        connection details."""
        out: dict[str, dict[str, int | None]] = {}
        for tenant, pool in sorted(self._pools.items()):
            size, idle = pool.get_size(), pool.get_idle_size()
            budgeted = isinstance(pool, _BudgetedPool)
            out[tenant] = {
                "open": size,
                "idle": idle,
                "in_use": size - idle,
                "waiting": pool.waiting if budgeted else None,
                "exhausted": pool.exhausted if budgeted else None,
                "cluster_exhausted": pool.cluster_exhausted if budgeted else None,
                "max": pool.get_max_size(),
            }
        return out

    def resolved(self, tenant_id: str) -> Any:
        """The pool of a tenant whose credential was already resolved (``pool``)."""
        existing = self._pools.get(tenant_id)
        if existing is None:
            raise UnknownTenantError("unknown tenant")
        return existing

    def tenants(self) -> list[str]:
        return sorted(self._pools)

    async def close(self, *, grace_seconds: float = 10.0) -> None:
        """Graceful close; a connection still in use after ``grace_seconds`` is
        terminated, so shutdown never waits indefinitely on a stuck caller."""
        for pool in self._pools.values():
            try:
                await asyncio.wait_for(pool.close(), grace_seconds)
            except TimeoutError:
                pool.terminate()
        self._pools.clear()


class SingleTenantPools(ResolvedTenantPools):
    """A runtime: exactly one tenant, one credential."""

    def __init__(self, tenant_id: str, settings: DatabaseSettings, **kwargs: Any) -> None:
        async def resolve(requested: str) -> DatabaseSettings | None:
            return settings if requested == tenant_id else None

        super().__init__(resolve, **kwargs)
        self.tenant_id = tenant_id


class BorrowedPools:
    """Pools OWNED by someone else, lent to a component that must not close them (D16F-F2-R4):
    e.g. the one budgeted pool of a shared tenant runtime, used by every agent composition of
    that tenant. ``close`` does nothing; the owner closes the pools once, after every
    borrower has drained. Same tenant, same credential: lending never widens access."""

    def __init__(self, owner: ResolvedTenantPools) -> None:
        self._owner = owner

    async def pool(self, tenant_id: str) -> Any:
        return await self._owner.pool(tenant_id)

    def resolved(self, tenant_id: str) -> Any:
        return self._owner.resolved(tenant_id)

    def tenants(self) -> list[str]:
        return self._owner.tenants()

    async def close(self, *, grace_seconds: float = 10.0) -> None:
        return None


class StaticTenantPools(ResolvedTenantPools):
    """Fixed credentials per tenant (tests, single-customer databases)."""

    def __init__(self, credentials: dict[str, DatabaseSettings], **kwargs: Any) -> None:
        async def resolve(requested: str) -> DatabaseSettings | None:
            return credentials.get(requested)

        super().__init__(resolve, **kwargs)


async def retry_ambiguous[T](operation: Callable[[], Awaitable[T]]) -> T:
    """Run an IDEMPOTENT store operation; if its outcome is ambiguous (the connection ended
    during or after COMMIT, so the server may or may not have committed), run it ONCE
    more. Only for operations whose second run returns the first run's committed effect
    (keyed rows, operation tokens): never for anything that could apply twice."""
    try:
        return await operation()
    except ENDED_BY_SERVER:
        return await operation()


@asynccontextmanager
async def tenant_tx(
    pools: TenantPools,
    tenant_id: str,
    principals: tuple[str, ...] = (),
    scopes: tuple[str, ...] = (),
) -> AsyncIterator[Any]:
    """One transaction for ``tenant_id`` on that tenant's own pool."""
    scope = TenantScope(tenant_id, principals, scopes)
    async with scoped(await pools.pool(tenant_id), scope) as connection:
        yield connection


__all__ = [
    "CLUSTER_REFUSED",
    "BorrowedPools",
    "PoolExhaustedError",
    "ResolvedTenantPools",
    "SingleTenantPools",
    "StaticTenantPools",
    "TenantPools",
    "UnknownTenantError",
    "retry_ambiguous",
    "tenant_tx",
]
