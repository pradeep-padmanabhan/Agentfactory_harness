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
from typing import Any, Protocol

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


class TenantPools(Protocol):
    async def pool(self, tenant_id: str) -> Any: ...

    async def close(self) -> None: ...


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
    ) -> None:
        self._resolve = resolve
        self._check_schema = check_schema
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
                pool = await create_pool(settings, **self._args)
                if self._check_schema:  # never run against a schema this release was not built for
                    try:
                        async with pool.acquire() as connection:
                            await verify_schema(connection)
                    except BaseException:
                        await pool.close()
                        raise
                self._pools[tenant_id] = pool
            return self._pools[tenant_id]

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
    "ResolvedTenantPools",
    "SingleTenantPools",
    "StaticTenantPools",
    "TenantPools",
    "UnknownTenantError",
    "retry_ambiguous",
    "tenant_tx",
]
