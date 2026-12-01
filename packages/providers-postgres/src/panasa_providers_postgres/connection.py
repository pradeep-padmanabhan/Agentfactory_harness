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

import contextlib
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Final

import asyncpg

from panasa_providers_postgres.redaction import sanitize_connect_error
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


@dataclass(frozen=True, slots=True)
class SessionLimits:
    """Server-enforced bounds on every session of a pool (milliseconds). A statement, a lock
    wait (including the Factory's per-tenant advisory lock) or an open-but-idle transaction
    that exceeds its bound is cancelled BY THE SERVER, so a stuck client can never hold a
    tenant's lock or a connection indefinitely.

    Without explicit limits a pool keeps the ROLE defaults set at provisioning
    (``tenancy.SESSION_LIMITS``); explicit limits must never be looser than those for the
    same workload (the Factory's are tighter)."""

    statement_timeout_ms: int = 30_000
    lock_timeout_ms: int = 10_000
    idle_in_transaction_timeout_ms: int = 30_000

    def server_settings(self) -> dict[str, str]:
        return {
            "statement_timeout": str(self.statement_timeout_ms),
            "lock_timeout": str(self.lock_timeout_ms),
            "idle_in_transaction_session_timeout": str(self.idle_in_transaction_timeout_ms),
        }


async def create_pool(
    settings: DatabaseSettings,
    *,
    application_name: str,
    min_size: int = 1,
    max_size: int = 10,
    limits: SessionLimits | None = None,
) -> Any:
    """An ``asyncpg`` pool for ONE role. ``search_path`` is fixed by the client, never taken
    from the role or the database; ``limits`` are applied to every session.

    D16F B7-A: every connection the pool opens, at creation and later on demand, goes through
    ``_pool_connector``, so a failure is sanitised at the boundary (same exception type, no
    credential in its message, chain or frames)."""
    try:
        return await asyncpg.create_pool(
            host=settings.host,
            port=settings.port,
            database=settings.database,
            user=settings.user,
            password=settings.password_source(),
            ssl=settings.ssl_context(),
            min_size=min_size,
            max_size=max_size,
            command_timeout=60,
            server_settings={
                "search_path": SEARCH_PATH,
                "application_name": application_name,
                **(limits.server_settings() if limits is not None else {}),
            },
            connect=_pool_connector(settings),
        )
    except Exception as failed:
        raise sanitize_connect_error(failed, operation="create_pool", settings=settings) from None


def _pool_connector(settings: DatabaseSettings) -> Callable[..., Awaitable[Any]]:
    async def open_connection(*args: Any, **kwargs: Any) -> Any:
        try:
            return await asyncpg.connect(*args, **kwargs)
        except Exception as failed:
            raise sanitize_connect_error(
                failed, operation="pool_connect", settings=settings
            ) from None

    return open_connection


async def connect(settings: DatabaseSettings, *, application_name: str) -> Any:
    """One connection, sanitised at the boundary like the pool's (D16F B7-A)."""
    try:
        return await asyncpg.connect(
            host=settings.host,
            port=settings.port,
            database=settings.database,
            user=settings.user,
            password=settings.password_source(),
            ssl=settings.ssl_context(),
            command_timeout=300,
            server_settings={"search_path": SEARCH_PATH, "application_name": application_name},
        )
    except Exception as failed:
        raise sanitize_connect_error(failed, operation="connect", settings=settings) from None


ENDED_BY_SERVER: Final = (
    asyncpg.ConnectionDoesNotExistError,
    asyncpg.AdminShutdownError,
    asyncpg.InterfaceError,
    asyncpg.InternalClientError,  # a terminated connection racing its termination notice
    ConnectionResetError,
)
"""A pooled connection the server ended (rotation, deprovisioning, restart)."""

NOT_ACCEPTING: Final = (
    asyncpg.ObjectNotInPrerequisiteStateError,  # 55000 at login: database not accepting connections
    asyncpg.InvalidCatalogNameError,  # 3D000 at login: the database is gone
    asyncpg.CannotConnectNowError,  # 57P03: starting up / shutting down
    asyncpg.PostgresConnectionError,  # connection failure / does not exist
)
"""Errors with which the server refuses to OPEN a connection (D16F F7 closure)."""


class DatabaseUnavailableError(ConnectionError):
    """D16F F7 closure (AR-1124-14 section 4): the tenant database could not be reached.

    An ``OSError``, so the Harness and the runtime classify it as a store failure (retry-safe
    before a run's side-effect boundary, ``run_interrupted`` after it) instead of an
    unhandled error. ``ended_by_server`` is True when an open transaction's connection ended
    (its COMMIT outcome may be ambiguous: ``retry_ambiguous`` repeats only idempotent
    operations); False when no connection could be opened (nothing executed)."""

    def __init__(self, reason: str, *, ended_by_server: bool) -> None:
        super().__init__(f"database unavailable: {reason}")
        self.reason = reason
        self.ended_by_server = ended_by_server


async def begin(pool: Any, scope: TenantScope) -> tuple[Any, Any]:
    """Acquire, start a transaction and set the tenant context. A connection the server
    already ended is discarded and ONE fresh connection is tried: nothing has executed
    yet, so the retry cannot repeat work. Before retrying, every pooled connection is
    expired (after a server restart they are all dead). The fresh connection logs in with
    the CURRENT credential (``DatabaseSettings.password_file``)."""
    for attempt in (1, 2):
        try:
            connection = await pool.acquire()
        except NOT_ACCEPTING as refused:
            raise DatabaseUnavailableError(
                type(refused).__name__, ended_by_server=False
            ) from refused
        transaction = connection.transaction()
        try:
            await transaction.start()
            await connection.execute(
                SET_CONTEXT, scope.tenant_id, list(scope.principals), list(scope.scopes)
            )
            return connection, transaction
        except ENDED_BY_SERVER as ended:
            await pool.release(connection)
            if attempt == 2:
                # a fresh connection ended before any statement ran: nothing executed
                raise DatabaseUnavailableError(
                    type(ended).__name__, ended_by_server=False
                ) from ended
            # every pooled connection is suspect (a restart or termination ends them
            # all): replace them so the retry gets a FRESH connection
            await pool.expire_connections()
        except BaseException:
            await pool.release(connection)
            raise
    raise AssertionError("unreachable")


@asynccontextmanager
async def scoped(pool: Any, scope: TenantScope) -> AsyncIterator[Any]:
    connection, transaction = await begin(pool, scope)
    try:
        try:
            yield connection
        except BaseException:
            with contextlib.suppress(Exception):
                await transaction.rollback()
            raise
        await transaction.commit()
    finally:
        await pool.release(connection)


def tenant_scope(
    tenant_id: str, principals: Sequence[str] = (), scopes: Sequence[str] = ()
) -> TenantScope:
    return TenantScope(tenant_id, tuple(sorted(set(principals))), tuple(sorted(set(scopes))))


__all__ = [
    "ENDED_BY_SERVER",
    "NOT_ACCEPTING",
    "SEARCH_PATH",
    "DatabaseUnavailableError",
    "SessionLimits",
    "TenantContextError",
    "TenantScope",
    "begin",
    "connect",
    "create_pool",
    "scoped",
    "tenant_scope",
]
