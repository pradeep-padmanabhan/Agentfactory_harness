"""Connection pools and tenant-scoped transactions (D16-2).

Every application query runs inside ``scoped(...)``: ONE transaction whose first statement
sets the tenant, principal identities and scopes as TRANSACTION-LOCAL settings
(``set_config(..., true)``). The row-level security policies read them with
``current_setting(..., true)``; when the transaction ends the settings are gone, so a pooled
connection can never carry one request's tenant into the next (the pool also issues
``RESET ALL`` on release). A query outside ``scoped`` sees no tenant rows.

The values come from the VERIFIED security context only, never from model output, tool
arguments or query text.
"""

import re
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Final

import asyncpg

from panasa_providers_postgres.settings import DatabaseSettings

SEARCH_PATH: Final = "panasa, extensions"
_TENANT: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
SET_CONTEXT: Final = (
    "SELECT set_config('app.tenant_id', $1, true), "
    "set_config('app.principals', $2::text[]::text, true), "
    "set_config('app.scopes', $3::text[]::text, true)"
)


class TenantContextError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class TenantScope:
    tenant_id: str
    principals: tuple[str, ...] = ()
    scopes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not _TENANT.fullmatch(self.tenant_id):
            raise TenantContextError("invalid tenant id")
        for value in (*self.principals, *self.scopes):
            if not value or len(value) > 256:
                raise TenantContextError("invalid principal or scope")


async def create_pool(
    settings: DatabaseSettings,
    *,
    application_name: str,
    min_size: int = 1,
    max_size: int = 10,
) -> Any:
    """An ``asyncpg`` pool for ONE role. ``search_path`` is fixed by the client, never taken
    from the role or the database."""
    return await asyncpg.create_pool(
        host=settings.host,
        port=settings.port,
        database=settings.database,
        user=settings.user,
        password=settings.password,
        ssl=settings.ssl_context(),
        min_size=min_size,
        max_size=max_size,
        command_timeout=60,
        server_settings={"search_path": SEARCH_PATH, "application_name": application_name},
    )


async def connect(settings: DatabaseSettings, *, application_name: str) -> Any:
    return await asyncpg.connect(
        host=settings.host,
        port=settings.port,
        database=settings.database,
        user=settings.user,
        password=settings.password,
        ssl=settings.ssl_context(),
        command_timeout=300,
        server_settings={"search_path": SEARCH_PATH, "application_name": application_name},
    )


@asynccontextmanager
async def scoped(pool: Any, scope: TenantScope) -> AsyncIterator[Any]:
    async with pool.acquire() as connection, connection.transaction():
        await connection.execute(
            SET_CONTEXT, scope.tenant_id, list(scope.principals), list(scope.scopes)
        )
        yield connection


def tenant_scope(
    tenant_id: str, principals: Sequence[str] = (), scopes: Sequence[str] = ()
) -> TenantScope:
    return TenantScope(tenant_id, tuple(sorted(set(principals))), tuple(sorted(set(scopes))))


__all__ = [
    "SEARCH_PATH",
    "TenantContextError",
    "TenantScope",
    "connect",
    "create_pool",
    "scoped",
    "tenant_scope",
]
