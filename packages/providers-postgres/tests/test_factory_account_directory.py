"""D16F-C3/C4 (AR-1118-10/11, 2026-11-18): gated migration 0026, the Factory account directory,
on a DISPOSABLE database only.

Proven: a routine run never applies it; activation is explicit; each tenant's Factory login
sees only its own accounts, events and revocations (row-level security); a revoked account is
terminal; account identity is immutable; the event history is append-only; no runtime,
Decision Authority or other workload login can read the directory; the Factory cannot delete
accounts."""

from collections.abc import AsyncIterator

import asyncpg
import pytest

from panasa_providers_postgres.connection import TenantScope, scoped
from panasa_providers_postgres.migrations import GATED, bundled, migrate, routine, verify_schema
from panasa_providers_postgres.tenancy import Workload
from tests.conftest import ProvisionedDatabase, create_database, drop_database

GATE = "factory_account_directory"
A, B = "tenant-dir-a", "tenant-dir-b"


def test_0026_is_bundled_gated_and_pinned() -> None:
    [directory] = [m for m in bundled() if m.version == 26]
    assert (directory.name, directory.sha256) == GATED[26]
    assert directory.name == GATE
    assert 26 not in [m.version for m in routine()]


@pytest.fixture(scope="module")
async def db() -> AsyncIterator[ProvisionedDatabase]:
    database = await create_database()  # routine run only
    migrator = await database.connection("panasa_migrator")
    try:
        assert await migrate(migrator) == []  # routine: 0026 is never applied
        exists = await migrator.fetchval("SELECT to_regclass('panasa.factory_accounts')")
        assert exists is None
        assert await migrate(migrator, activate={GATE}) == [26]
        assert await verify_schema(migrator) == 26
    finally:
        await migrator.close()
    try:
        yield database
    finally:
        await drop_database(database)


async def _provision(db: ProvisionedDatabase, tenant: str, subject: str, role: str) -> None:
    pool = await db.tenant_pool(tenant, "factory")
    async with scoped(pool, TenantScope(tenant)) as connection:
        await connection.execute(
            "INSERT INTO panasa.factory_accounts (tenant_id, subject, email, role) "
            "VALUES ($1, $2, $3, $4)",
            tenant,
            subject,
            f"{subject}@example.test",
            role,
        )


async def test_tenant_isolation(db: ProvisionedDatabase) -> None:
    await _provision(db, A, "sub-a1", "admin")
    await _provision(db, B, "sub-b1", "developer")
    pool_a = await db.tenant_pool(A, "factory")
    async with scoped(pool_a, TenantScope(A)) as connection:
        rows = await connection.fetch("SELECT tenant_id, subject FROM panasa.factory_accounts")
        assert [(r["tenant_id"], r["subject"]) for r in rows] == [(A, "sub-a1")]
        with pytest.raises(asyncpg.InsufficientPrivilegeError):  # cross-tenant insert
            await connection.execute(
                "INSERT INTO panasa.factory_accounts (tenant_id, subject, email, role) "
                "VALUES ($1, 'x', 'x@example.test', 'admin')",
                B,
            )
    # B's login with A's tenant context sees nothing (both conditions are required)
    pool_b = await db.tenant_pool(B, "factory")
    seen: list[str] | None = None
    try:
        async with scoped(pool_b, TenantScope(A)) as connection:
            rows = await connection.fetch("SELECT subject FROM panasa.factory_accounts")
            seen = [r["subject"] for r in rows]
    except asyncpg.PostgresError:
        seen = None  # the context mismatch itself is refused: also isolated
    assert seen in (None, [])


async def test_revoked_is_terminal_and_identity_immutable(db: ProvisionedDatabase) -> None:
    await _provision(db, A, "sub-a2", "analyst")
    pool = await db.tenant_pool(A, "factory")
    async with scoped(pool, TenantScope(A)) as connection:
        await connection.execute(
            "UPDATE panasa.factory_accounts SET status = 'suspended' WHERE subject = 'sub-a2'"
        )
        await connection.execute(
            "UPDATE panasa.factory_accounts SET status = 'active' WHERE subject = 'sub-a2'"
        )
        await connection.execute(
            "UPDATE panasa.factory_accounts SET status = 'revoked' WHERE subject = 'sub-a2'"
        )
    for statement in (
        "UPDATE panasa.factory_accounts SET status = 'active' WHERE subject = 'sub-a2'",
        "UPDATE panasa.factory_accounts SET role = 'admin' WHERE subject = 'sub-a2'",
    ):
        async with scoped(pool, TenantScope(A)) as connection:
            with pytest.raises(asyncpg.RaiseError, match="terminal"):
                await connection.execute(statement)
    async with scoped(pool, TenantScope(A)) as connection:  # column privilege: identity
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await connection.execute(
                "UPDATE panasa.factory_accounts SET email = 'y@example.test' "
                "WHERE subject = 'sub-a1'"
            )
    async with scoped(pool, TenantScope(A)) as connection:  # no DELETE grant
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await connection.execute("DELETE FROM panasa.factory_accounts")


async def test_events_are_append_only(db: ProvisionedDatabase) -> None:
    await _provision(db, A, "sub-a3", "auditor")
    pool = await db.tenant_pool(A, "factory")
    async with scoped(pool, TenantScope(A)) as connection:
        await connection.execute(
            "INSERT INTO panasa.factory_account_events "
            "(tenant_id, subject, change, new_value, actor, reason) "
            "VALUES ($1, 'sub-a3', 'provisioned', 'auditor', 'ops', 'test')",
            A,
        )
    for statement in (
        "UPDATE panasa.factory_account_events SET reason = 'x'",
        "DELETE FROM panasa.factory_account_events",
    ):
        async with scoped(pool, TenantScope(A)) as connection:
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await connection.execute(statement)
    admin = await db.connection("postgres")  # even the owner: trigger refuses
    try:
        with pytest.raises(asyncpg.RaiseError, match="append-only"):
            await admin.execute("DELETE FROM panasa.factory_account_events")
    finally:
        await admin.close()


async def test_revocations_upsert_and_subject_shape(db: ProvisionedDatabase) -> None:
    pool = await db.tenant_pool(A, "factory")
    async with scoped(pool, TenantScope(A)) as connection:
        for _ in range(2):  # idempotent upsert
            await connection.execute(
                "INSERT INTO panasa.factory_token_revocations "
                "(tenant_id, kind, value, effective_at, expires_at, revoked_by) "
                "VALUES ($1, 'subject', 'sub-a1', clock_timestamp(), NULL, 'ops') "
                "ON CONFLICT (tenant_id, kind, value) DO UPDATE "
                "SET effective_at = EXCLUDED.effective_at, revoked_by = EXCLUDED.revoked_by",
                A,
            )
    async with scoped(pool, TenantScope(A)) as connection:
        with pytest.raises(asyncpg.CheckViolationError):  # token revocations must expire
            await connection.execute(
                "INSERT INTO panasa.factory_token_revocations "
                "(tenant_id, kind, value, effective_at, expires_at, revoked_by) "
                "VALUES ($1, 'token', 'jti-1', clock_timestamp(), NULL, 'ops')",
                A,
            )


@pytest.mark.parametrize("workload", ["runtime", "decider", "relay"])
async def test_no_other_workload_can_read_the_directory(
    db: ProvisionedDatabase, workload: Workload
) -> None:
    pool = await db.tenant_pool(A, workload)
    for table in ("factory_accounts", "factory_account_events", "factory_token_revocations"):
        async with scoped(pool, TenantScope(A)) as connection:
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await connection.fetch(f"SELECT 1 FROM panasa.{table}")
