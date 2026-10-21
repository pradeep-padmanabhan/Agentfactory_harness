"""D16-C decision 1 (review items 4-8): tenant credentials over their lifetime, resource
exhaustion, global tables and background workers. Real logins, raw SQL, real container.

Every test that ends sessions or drops roles uses a THROWAWAY tenant, so roles other
suites share are never touched. (Items 1-3 are ``test_tenant_isolation.py`` and
``test_isolation_catalog.py``.)"""

import asyncio
import secrets
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.connection import TenantScope, connect, create_pool, scoped
from panasa_providers_postgres.pools import (
    SingleTenantPools,
    StaticTenantPools,
    UnknownTenantError,
    tenant_tx,
)
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.tenancy import (
    CONNECTIONS,
    deprovision,
    enforce_limits,
    provision,
    role_name,
    rotate,
)
from tests.conftest import ProvisionedDatabase
from tests.seed import TENANT_A, TENANT_B
from tests.test_tenant_isolation import RUNTIME_STORE_TABLES, seed_runtime_stores

# a session the SERVER ended: asyncpg reports it in several ways (and, racing the
# termination notice, sometimes as an internal client-state error)
ENDED = (
    asyncpg.ConnectionDoesNotExistError,
    asyncpg.AdminShutdownError,
    asyncpg.InterfaceError,
    asyncpg.InternalClientError,
)


async def _server_sessions(database: ProvisionedDatabase, role: str) -> int:
    """The authoritative check: sessions of ``role`` the server still has."""
    ops = await database.connection("panasa_ops")
    try:
        for _ in range(50):  # termination is asynchronous; give the backends time to exit
            count = int(
                await ops.fetchval("SELECT count(*) FROM pg_stat_activity WHERE usename = $1", role)
            )
            if count == 0:
                return 0
            await asyncio.sleep(0.1)
        return count
    finally:
        await ops.close()


class Throwaway:
    def __init__(self, database: ProvisionedDatabase) -> None:
        self.database = database
        self.tenant = "tenant-tmp-" + secrets.token_hex(4)
        self.password = ""

    @property
    def role(self) -> str:
        return role_name(self.tenant, "runtime")

    def settings(self, password: str | None = None) -> DatabaseSettings:
        return self.database.settings("panasa_ops").with_user(self.role, password or self.password)

    async def login(self, password: str | None = None) -> Any:
        return await connect(self.settings(password), application_name="lifecycle")

    async def provisioner(self) -> Any:
        return await self.database.connection("panasa_provisioner")


@pytest.fixture
async def throwaway(database: ProvisionedDatabase) -> AsyncIterator[Throwaway]:
    t = Throwaway(database)
    provisioner = await t.provisioner()
    try:
        t.password = (await provision(provisioner, t.tenant, "runtime")).password
    finally:
        await provisioner.close()
    yield t
    provisioner = await t.provisioner()
    try:
        await deprovision(provisioner, t.tenant, "runtime")
    finally:
        await provisioner.close()


async def _write_and_count(connection: Any, tenant: str) -> int:
    async with connection.transaction():
        await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
        await connection.execute("SELECT panasa.append_audit_event($1)", '{"probe":1}')
        return int(await connection.fetchval("SELECT count(*) FROM panasa.audit_events"))


async def _count(connection: Any, tenant: str) -> int:
    async with connection.transaction():
        await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
        return int(await connection.fetchval("SELECT count(*) FROM panasa.audit_events"))


# --- 4. deprovisioning while sessions are active ----------------------------------------


async def test_unbinding_blinds_an_active_session_at_once(throwaway: Throwaway) -> None:
    session = await throwaway.login()
    try:
        assert await _write_and_count(session, throwaway.tenant) == 1
        provisioner = await throwaway.provisioner()
        try:
            await provisioner.execute("SELECT panasa.unregister_tenant_role($1)", throwaway.role)
        finally:
            await provisioner.close()
        # the SAME session, still connected: no tenant, so nothing visible or writable
        assert await _count(session, throwaway.tenant) == 0
        with pytest.raises(asyncpg.RaiseError, match="outside the session tenant"):
            await _write_and_count(session, throwaway.tenant)
    finally:
        await session.close()


async def test_deprovisioning_ends_active_sessions_and_blocks_logins(
    database: ProvisionedDatabase,
) -> None:
    t = Throwaway(database)
    provisioner = await t.provisioner()
    try:
        t.password = (await provision(provisioner, t.tenant, "runtime")).password
        sessions = [await t.login() for _ in range(3)]
        assert await _write_and_count(sessions[0], t.tenant) == 1
        await deprovision(provisioner, t.tenant, "runtime")
        assert await _server_sessions(database, t.role) == 0
        for session in sessions:  # every live session was ended by the server
            with pytest.raises(ENDED):
                await session.fetchval("SELECT 1")
        with pytest.raises(asyncpg.InvalidAuthorizationSpecificationError):
            await t.login()
    finally:
        await provisioner.close()


# --- 5. security-sensitive rotation ends old sessions immediately -----------------------


async def test_rotation_ends_sessions_opened_with_the_old_password(throwaway: Throwaway) -> None:
    old = await throwaway.login()
    assert await _write_and_count(old, throwaway.tenant) == 1
    provisioner = await throwaway.provisioner()
    try:
        new_password = (await rotate(provisioner, throwaway.tenant, "runtime")).password
    finally:
        await provisioner.close()
    assert await _server_sessions(throwaway.database, throwaway.role) == 0
    with pytest.raises(ENDED):
        await old.fetchval("SELECT 1")  # ended at once, not at its next login
    with pytest.raises(asyncpg.InvalidPasswordError):
        await throwaway.login(throwaway.password)
    fresh = await throwaway.login(new_password)
    try:
        assert await _count(fresh, throwaway.tenant) == 1  # the tenant's data is intact
    finally:
        await fresh.close()


async def test_pools_reconnect_with_the_rotated_secret_without_a_failed_request(
    throwaway: Throwaway, tmp_path: Path
) -> None:
    secret = tmp_path / "runtime"
    secret.write_text(throwaway.password, encoding="utf-8")
    env = {
        "PANASA_DB_HOST": throwaway.settings().host,
        "PANASA_DB_PORT": str(throwaway.settings().port),
        "PANASA_DB_NAME": throwaway.database.name,
        "PANASA_DB_USER": throwaway.role,
        "PANASA_DB_PASSWORD_FILE": str(secret),
        "PANASA_DB_SSLMODE": "disable",
    }
    pool = await create_pool(
        DatabaseSettings.from_env(env), application_name="rotation", min_size=2, max_size=2
    )
    try:
        async with scoped(pool, TenantScope(throwaway.tenant)) as db:
            await db.execute("SELECT panasa.append_audit_event($1)", "{}")
        provisioner = await throwaway.provisioner()
        try:
            rotated = await rotate(provisioner, throwaway.tenant, "runtime")
        finally:
            await provisioner.close()
        secret.write_text(rotated.password, encoding="utf-8")  # the secret manager update
        for _ in range(4):  # every pooled connection was ended; each request still works
            async with scoped(pool, TenantScope(throwaway.tenant)) as db:
                assert await db.fetchval("SELECT count(*) FROM panasa.audit_events") == 1
    finally:
        await pool.close()


# --- 6. resource exhaustion -------------------------------------------------------------


async def test_an_expensive_query_is_cancelled_by_the_role_default(throwaway: Throwaway) -> None:
    session = await throwaway.login()
    try:
        assert await session.fetchval("SHOW statement_timeout") == "10s"
        started = time.monotonic()
        with pytest.raises(asyncpg.QueryCanceledError):
            await session.fetchval("SELECT pg_sleep(30)")
        assert time.monotonic() - started < 15
    finally:
        await session.close()


@pytest.mark.parametrize(
    "statement",
    [
        "ALTER ROLE {role} CONNECTION LIMIT -1",
        "ALTER ROLE {role} BYPASSRLS",
        "ALTER ROLE {role} CREATEROLE",
        "ALTER DATABASE {db} SET statement_timeout = 0",
        "ALTER DATABASE {db} CONNECTION LIMIT -1",
    ],
)
async def test_a_tenant_cannot_change_its_connection_limit_attributes_or_database(
    throwaway: Throwaway, statement: str
) -> None:
    session = await throwaway.login()
    try:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await session.execute(
                statement.format(role=throwaway.role, db=f'"{throwaway.database.name}"')
            )
    finally:
        await session.close()


async def test_self_altered_defaults_and_runaway_queries_are_reverted_by_the_watchdog(
    throwaway: Throwaway,
) -> None:
    """FINDING (R6): PostgreSQL lets a role change its OWN session defaults, so a
    compromised tenant can remove its statement timeout persistently. The provisioner's
    scheduled watchdog (``enforce_limits``) restores the defaults and cancels statements
    that outlive the workload limit."""
    session = await throwaway.login()
    await session.execute(f"ALTER ROLE {throwaway.role} SET statement_timeout = 0")  # allowed
    await session.execute(
        f"ALTER ROLE {throwaway.role} SET idle_in_transaction_session_timeout = 0"
    )
    await session.close()
    runaway = await throwaway.login()
    try:
        assert await runaway.fetchval("SHOW statement_timeout") == "0"  # the attack took
        query = asyncio.create_task(runaway.fetchval("SELECT pg_sleep(60)"))
        await asyncio.sleep(12)  # past the runtime limit (10 s)
        provisioner = await throwaway.provisioner()
        try:
            report = await enforce_limits(provisioner, grace_seconds=0)
        finally:
            await provisioner.close()
        assert throwaway.role in report.roles_restored
        assert report.statements_cancelled >= 1
        with pytest.raises(asyncpg.QueryCanceledError):
            await query
    finally:
        await runaway.close()
    fresh = await throwaway.login()
    try:
        assert await fresh.fetchval("SHOW statement_timeout") == "10s"
        assert await fresh.fetchval("SHOW idle_in_transaction_session_timeout") == "15s"
    finally:
        await fresh.close()


async def test_an_abandoned_open_transaction_is_ended_by_the_watchdog(
    throwaway: Throwaway,
) -> None:
    stuck = await throwaway.login()
    await stuck.execute("SET idle_in_transaction_session_timeout = 0")  # evades the default
    await stuck.execute("BEGIN")
    await stuck.fetchval("SELECT 1")
    await asyncio.sleep(16)  # past the runtime idle limit (15 s)
    provisioner = await throwaway.provisioner()
    try:
        report = await enforce_limits(provisioner, grace_seconds=0)
    finally:
        await provisioner.close()
    assert report.idle_sessions_ended >= 1
    with pytest.raises(ENDED):
        await stuck.fetchval("SELECT 1")


async def test_a_self_changed_password_is_overwritten_by_rotation(throwaway: Throwaway) -> None:
    """Residual R8: a role can change its own password (PostgreSQL). It cannot widen
    access (the binding is to the role, not the password); the next rotation replaces it
    and ends the attacker's sessions."""
    attacker_password = secrets.token_urlsafe(32)
    session = await throwaway.login()
    await session.execute(f"ALTER ROLE {throwaway.role} PASSWORD '{attacker_password}'")
    provisioner = await throwaway.provisioner()
    try:
        rotated = await rotate(provisioner, throwaway.tenant, "runtime")
    finally:
        await provisioner.close()
    with pytest.raises(ENDED):
        await session.fetchval("SELECT 1")
    with pytest.raises(asyncpg.InvalidPasswordError):
        await throwaway.login(attacker_password)
    restored = await throwaway.login(rotated.password)
    await restored.close()


async def test_the_connection_limit_caps_a_tenant_that_raises_its_own_timeouts(
    throwaway: Throwaway,
) -> None:
    """R6: a session MAY raise its own statement_timeout, so the hard bound on one tenant's
    share of the server is its connection limit."""
    limit = CONNECTIONS["runtime"]
    sessions = []
    try:
        for _ in range(limit):
            sessions.append(await throwaway.login())
        await sessions[0].execute("SET statement_timeout = 0")  # allowed (documented, R6)
        with pytest.raises(asyncpg.TooManyConnectionsError):
            await throwaway.login()
    finally:
        await asyncio.gather(*(s.close() for s in sessions))


# --- 7. global tables expose no tenant data and are not writable ------------------------


@pytest.mark.parametrize("workload", ["runtime", "factory"])
async def test_global_tables_are_unreadable_or_read_only(
    database: ProvisionedDatabase, workload: str
) -> None:
    connection = await database.tenant_connection(TENANT_A, workload)  # type: ignore[arg-type]
    try:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await connection.fetch("SELECT * FROM panasa.tenant_roles")  # the mapping
        # migration history is readable (schema-version check) and holds no tenant data
        assert await connection.fetchval("SELECT count(*) FROM panasa.schema_migrations") > 0
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await connection.execute("DELETE FROM panasa.schema_migrations")
        catalogue = "panasa.connector_catalog_global"
        if workload == "factory":
            assert await connection.fetchval(f"SELECT count(*) FROM {catalogue}") > 0
            for statement in (
                f"DELETE FROM {catalogue}",
                f"UPDATE {catalogue} SET description = 'x'",
                f"INSERT INTO {catalogue} SELECT * FROM {catalogue} LIMIT 1",
            ):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await connection.execute(statement)
        else:
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await connection.fetch(f"SELECT * FROM {catalogue}")
    finally:
        await connection.close()


async def test_the_global_catalogue_has_no_tenant_columns(database: ProvisionedDatabase) -> None:
    ops = await database.connection("panasa_ops")
    try:
        columns = {
            r["column_name"]
            for r in await ops.fetch(
                "SELECT column_name FROM information_schema.columns WHERE table_schema = "
                "'panasa' AND table_name = 'connector_catalog_global'"
            )
        }
    finally:
        await ops.close()
    assert columns and not columns & {"tenant_id", "scope", "created_by", "user_id"}


# --- 8. background workers and recovery -------------------------------------------------


@pytest.fixture(scope="module")
async def tenant_b_runtime_data(database: ProvisionedDatabase) -> None:
    await seed_runtime_stores(database, TENANT_B)


async def test_a_runtime_pool_refuses_any_other_tenant(
    database: ProvisionedDatabase, tenant_b_runtime_data: None
) -> None:
    """A runtime (chat, resume, recovery loop, alerts, delegation receiver) holds ONE
    tenant's pools: another tenant is refused before any SQL is sent."""
    pools = SingleTenantPools(
        TENANT_A, await database.tenant_settings(TENANT_A, "runtime"), application_name="t"
    )
    try:
        with pytest.raises(UnknownTenantError):
            async with tenant_tx(pools, TENANT_B):
                pass
    finally:
        await pools.close()


@pytest.mark.parametrize("workload", ["runtime", "factory"])
async def test_a_misbound_credential_in_a_background_worker_sees_nothing(
    database: ProvisionedDatabase, tenant_b_runtime_data: None, workload: str
) -> None:
    """Worst case for a multi-tenant background worker (Factory restore, supervisor,
    deployer) or a recovery job: tenant A's credential is wired to tenant B's slot. The
    login, not the request, decides the tenant, so B's rows stay invisible and B's chain
    is never written."""
    pools = StaticTenantPools(
        {TENANT_B: await database.tenant_settings(TENANT_A, workload)},  # type: ignore[arg-type]
        application_name="misbound",
    )
    try:
        async with tenant_tx(pools, TENANT_B) as db:
            readable = [
                t
                for t in RUNTIME_STORE_TABLES
                if await db.fetchval("SELECT has_table_privilege($1, 'SELECT')", f"panasa.{t}")
            ]
            assert "audit_events" in readable
            for table in readable:
                assert await db.fetchval(f"SELECT count(*) FROM panasa.{table}") == 0, table
        with pytest.raises(asyncpg.RaiseError, match="outside the session tenant"):
            async with tenant_tx(pools, TENANT_B) as db:
                await db.execute("SELECT panasa.append_audit_event($1)", "{}")
    finally:
        await pools.close()


async def test_runtime_pools_keep_the_runtime_role_timeouts(throwaway: Throwaway) -> None:
    """Pools without explicit limits (every runtime) never override the role defaults."""
    pool = await create_pool(throwaway.settings(), application_name="runtime", max_size=1)
    try:
        async with scoped(pool, TenantScope(throwaway.tenant)) as db:
            assert await db.fetchval("SHOW statement_timeout") == "10s"
            assert await db.fetchval("SHOW idle_in_transaction_session_timeout") == "15s"
    finally:
        await pool.close()
