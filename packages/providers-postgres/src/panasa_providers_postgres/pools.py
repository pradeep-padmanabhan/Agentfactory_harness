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
    NOT_ACCEPTING,
    DatabaseUnavailableError,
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

    def __init__(self, owner: "_BudgetedPool", critical: bool = False) -> None:
        self._owner = owner
        self._critical = critical
        self._connection: Any = None

    def __await__(self) -> Any:
        return self._owner._acquire(critical=self._critical).__await__()

    async def __aenter__(self) -> Any:
        self._connection = await self._owner._acquire(critical=self._critical)
        return self._connection

    async def __aexit__(self, *exc: object) -> None:
        await self._owner.release(self._connection)


class _BudgetedPool:
    """An ``asyncpg`` pool whose acquire waits at most ``timeout`` seconds (then
    ``PoolExhaustedError``) and counts its waiters. Everything else is the pool itself.

    D16F F7.2 (P1-5, F72-D6): ``reserved`` connections of the SAME bounded budget are kept
    for critical writes (mandatory audit, the final execution state, tool-journal settlement,
    lease renewal and the recovery sweeps). Normal admissions see ``max_size - reserved``
    connections: they can never take the reserve. A critical acquire may use any free
    connection (reserve included) and waits at most ``critical_timeout``. No second pool is
    opened; the asyncpg pool and its ``max_size`` are unchanged."""

    def __init__(
        self,
        pool: Any,
        timeout: float,
        *,
        reserved: int = 0,
        critical_timeout: float | None = None,
    ) -> None:
        self._pool = pool
        self._timeout = timeout
        maximum = int(pool.get_max_size())
        if reserved < 0 or (reserved and reserved >= maximum):
            raise ValueError("reserved connections must leave at least one normal connection")
        self.reserved = reserved
        self._critical_timeout = critical_timeout if critical_timeout is not None else timeout
        self._normal = asyncio.Semaphore(maximum - reserved) if reserved else None
        self._normal_held: set[int] = set()
        self.waiting = 0
        self.exhausted = 0
        """Callers refused because the budget stayed full (monitoring, AR-1120-1)."""
        self.cluster_exhausted = 0
        """Callers refused because the SERVER would not open a connection (D16F F7.1 D1)."""
        self.critical_exhausted = 0
        """Critical writers refused although the reserve exists (D16F F7.2): the reserve
        itself was full, or the server refused a connection."""

    def acquire(self, *, critical: bool = False) -> _Acquire:
        return _Acquire(self, critical)

    def critical(self) -> "_CriticalView":
        """The same pool seen by a critical writer (``tenant_tx(..., critical=True)``)."""
        return _CriticalView(self)

    async def _acquire(self, *, critical: bool = False) -> Any:
        self.waiting += 1
        try:
            if critical or self._normal is None:
                return await self._open(
                    self._critical_timeout if critical else self._timeout, critical
                )
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self._timeout
            try:
                async with asyncio.timeout(self._timeout):
                    await self._normal.acquire()
            except TimeoutError:
                self.exhausted += 1
                raise PoolExhaustedError("connection_budget_exhausted") from None
            try:
                connection = await self._open(max(0.001, deadline - loop.time()), False)
            except BaseException:
                self._normal.release()
                raise
            self._normal_held.add(id(connection))
            return connection
        finally:
            self.waiting -= 1

    async def _open(self, wait: float, critical: bool) -> Any:
        try:
            return await self._pool.acquire(timeout=wait)
        except TimeoutError:
            if critical:
                self.critical_exhausted += 1
                raise PoolExhaustedError("critical_connections_exhausted") from None
            self.exhausted += 1
            raise PoolExhaustedError("connection_budget_exhausted") from None
        except CLUSTER_REFUSED:
            # the pool tried to OPEN a connection and the cluster refused it: same backpressure
            # as a full budget (nothing executed), counted separately for monitoring
            self.cluster_exhausted += 1
            if critical:
                self.critical_exhausted += 1
            raise PoolExhaustedError("cluster_connections_exhausted") from None

    async def release(self, connection: Any, *args: Any, **kwargs: Any) -> None:
        try:
            await self._pool.release(connection, *args, **kwargs)
        finally:
            if self._normal is not None and id(connection) in self._normal_held:
                self._normal_held.discard(id(connection))
                self._normal.release()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pool, name)


class _CriticalView:
    """A budgeted pool as a critical writer sees it: ``acquire`` may use the reserve."""

    def __init__(self, owner: _BudgetedPool) -> None:
        self._owner = owner

    def acquire(self) -> _Acquire:
        return _Acquire(self._owner, True)

    async def release(self, connection: Any, *args: Any, **kwargs: Any) -> None:
        await self._owner.release(connection, *args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._owner, name)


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
        reserved_connections: int = 0,
        critical_acquire_timeout: float | None = None,
    ) -> None:
        """``acquire_timeout`` (seconds) turns ``max_size`` into a hard connection budget:
        a caller waits at most that long for a free connection, then gets
        ``PoolExhaustedError``. ``None`` keeps the unbounded wait (unchanged behaviour).

        D16F F7.2: ``reserved_connections`` of that budget are kept for critical writes
        (``tenant_tx(..., critical=True)``), which wait at most ``critical_acquire_timeout``
        (default: ``acquire_timeout``). Only with a budget."""
        if acquire_timeout is not None and acquire_timeout <= 0:
            raise ValueError("acquire_timeout must be positive")
        if reserved_connections < 0 or (reserved_connections and reserved_connections >= max_size):
            raise ValueError("reserved_connections must leave at least one normal connection")
        if reserved_connections and acquire_timeout is None:
            raise ValueError("reserved_connections requires an acquire_timeout budget")
        if critical_acquire_timeout is not None and critical_acquire_timeout <= 0:
            raise ValueError("critical_acquire_timeout must be positive")
        self._reserved = reserved_connections
        self._critical_timeout = critical_acquire_timeout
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
                except NOT_ACCEPTING as refused:
                    # D16F F7 closure: the tenant database refuses connections (outage)
                    raise DatabaseUnavailableError(
                        type(refused).__name__, ended_by_server=False
                    ) from refused
                if self._check_schema:  # never run against a schema this release was not built for
                    try:
                        async with pool.acquire() as connection:
                            await verify_schema(connection)
                    except BaseException:
                        await pool.close()
                        raise
                if self._acquire_timeout is not None:
                    pool = _BudgetedPool(
                        pool,
                        self._acquire_timeout,
                        reserved=self._reserved,
                        critical_timeout=self._critical_timeout,
                    )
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
                "critical_exhausted": pool.critical_exhausted if budgeted else None,
                "reserved": pool.reserved if budgeted else None,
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
    except DatabaseUnavailableError as unavailable:
        if not unavailable.ended_by_server:
            raise  # nothing executed: no ambiguity to resolve
        return await operation()


@asynccontextmanager
async def tenant_tx(
    pools: TenantPools,
    tenant_id: str,
    principals: tuple[str, ...] = (),
    scopes: tuple[str, ...] = (),
    *,
    critical: bool = False,
) -> AsyncIterator[Any]:
    """One transaction for ``tenant_id`` on that tenant's own pool. ``critical`` (D16F F7.2):
    a write that must not be starved by normal admissions (mandatory audit, final execution
    state, journal settlement, lease renewal, sweeps) may use the pool's reserve."""
    scope = TenantScope(tenant_id, principals, scopes)
    pool = await pools.pool(tenant_id)
    if critical and isinstance(pool, _BudgetedPool):
        pool = pool.critical()
    try:
        async with scoped(pool, scope) as connection:
            yield connection
    except ENDED_BY_SERVER as ended:
        # D16F F7 closure: the connection ended inside the transaction (database outage,
        # termination): a typed, classifiable store failure whose COMMIT may be ambiguous
        raise DatabaseUnavailableError(type(ended).__name__, ended_by_server=True) from ended


async def retry_exhausted[T](
    operation: Callable[[], Awaitable[T]],
    *,
    attempts: int = 3,
    delays: tuple[float, ...] = (0.05, 0.2),
) -> T:
    """D16F F7.2: run an IDEMPOTENT critical store operation, retrying ONLY when the SERVER
    refused a new connection before any transaction started (``cluster_connections_exhausted``:
    immediate, nothing executed). A budget or reserve timeout already waited its full acquire
    timeout and is NOT retried, so the caller's total wait stays bounded by one timeout.
    Ambiguous commits are still handled by ``retry_ambiguous`` inside ``operation``. Never for
    anything that could apply twice."""
    for attempt in range(1, attempts + 1):
        try:
            return await operation()
        except PoolExhaustedError as refused:
            if attempt == attempts or str(refused) != "cluster_connections_exhausted":
                raise
            await asyncio.sleep(delays[min(attempt - 1, len(delays) - 1)])
    raise AssertionError("unreachable")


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
    "retry_exhausted",
    "tenant_tx",
]
