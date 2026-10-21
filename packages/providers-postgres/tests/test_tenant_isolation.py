"""D16-C decision 1: a COMPROMISED tenant workload, running ARBITRARY SQL with its OWN
database credential, cannot read, change or insert another tenant's data.

Every test connects as tenant A's real login role (runtime and Factory), bypasses the
application entirely and tries a different route to tenant B's rows. Tenant B's rows exist
throughout (verified through the RLS-bypassing administrative role)."""

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.tenancy import Workload, role_name
from tests.conftest import ProvisionedDatabase
from tests.seed import TENANT_A, TENANT_B, Seeded, seed

DATA_TABLES = ("knowledge_bases", "kb_documents", "kb_chunks", "kb_object_tombstones")
READABLE = {"factory": DATA_TABLES, "runtime": ("knowledge_bases", "kb_chunks")}
WORKLOADS: tuple[Workload, ...] = ("factory", "runtime")


@pytest.fixture(scope="module")
async def seeded(
    database: ProvisionedDatabase, tmp_path_factory: pytest.TempPathFactory
) -> AsyncIterator[Seeded]:
    seeded = await seed(database, tmp_path_factory.mktemp("isolation"))
    await seed_runtime_stores(database, TENANT_B)
    yield seeded


async def seed_runtime_stores(database: ProvisionedDatabase, tenant: str) -> None:
    """Tenant B rows in EVERY runtime store, written through tenant B's own credential."""
    from panasa_runtime_core.contracts import (
        AuditEvent,
        AuditEventType,
        AuditResult,
        HITLRequest,
        MemoryKind,
        MemoryWrite,
        QuotaLimits,
        ReviewKind,
    )
    from panasa_runtime_core.contracts.memory import MemoryScope
    from panasa_runtime_core.testing.builders import NOW, make_call, make_ctx

    from panasa_providers_postgres.audit_stores import PgAlerts, PgAuditSink
    from panasa_providers_postgres.coordination_stores import PgNonceCache, PgRoundRobinCursor
    from panasa_providers_postgres.pools import StaticTenantPools
    from panasa_providers_postgres.runtime_stores import (
        PgHITLProvider,
        PgMemoryProvider,
        PgQuotaProvider,
    )

    pools = StaticTenantPools(
        {tenant: await database.tenant_settings(tenant, "runtime")}, application_name="seed"
    )
    ctx = make_ctx(tenant_id=tenant)
    try:
        await PgHITLProvider(pools, tenant, ctx.agent_id).request_review(
            HITLRequest(
                security_context=ctx,
                run_id="run-b",
                kind=ReviewKind.TOOL_APPROVAL,
                trigger_code="tool_risk",
                tool_call=make_call(),
            )
        )
        await PgMemoryProvider(pools).save(
            MemoryWrite(
                scope=MemoryScope.from_security_context(ctx),
                kind=MemoryKind.PERSISTENT,
                session_id="s-b",
                content="tenant b private memory",
            )
        )
        await PgQuotaProvider(pools).reserve(ctx, QuotaLimits(), reservation_id="r-b", amount_usd=1)
        await PgNonceCache(pools).remember(tenant, "nonce-b", NOW.replace(year=2099))
        await PgRoundRobinCursor(pools).advance(tenant, ctx.agent_id, "run-b", 2)
        await PgAlerts(pools, tenant).raise_alert("seeded", {"run": "run-b"})
        sink = PgAuditSink(pools)
        await sink.write(
            AuditEvent(
                event_id="evt-b",
                timestamp=NOW,
                tenant_id=tenant,
                agent_id=ctx.agent_id,
                event_type=AuditEventType.KB_RETRIEVAL,
                principal_id="usr-b",
                action="retrieve",
                resource="kb-b",
                result=AuditResult.SUCCESS,
            )
        )
        assert sink.failed_writes == 0
    finally:
        await pools.close()


RUNTIME_STORE_TABLES = (
    "reviews",
    "memory_items",
    "quota_reservations",
    "delegation_nonces",
    "round_robin_cursors",
    "alerts",
    "audit_events",
)


async def test_tenant_b_runtime_stores_really_have_data(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    ops = await database.connection("panasa_ops")
    try:
        for table in RUNTIME_STORE_TABLES:
            count = await ops.fetchval(
                f"SELECT count(*) FROM panasa.{table} WHERE tenant_id = $1", TENANT_B
            )
            assert count > 0, table
    finally:
        await ops.close()


async def tenant_b_rows(database: ProvisionedDatabase) -> dict[str, int]:
    ops = await database.connection("panasa_ops")
    try:
        return {
            t: int(
                await ops.fetchval(
                    f"SELECT count(*) FROM panasa.{t} WHERE tenant_id = $1", TENANT_B
                )
            )
            for t in DATA_TABLES[:3]
        }
    finally:
        await ops.close()


class Attacker:
    """Tenant A's raw connection (arbitrary SQL) plus which workload credential it holds."""

    def __init__(self, connection: Any, workload: Workload) -> None:
        self.connection = connection
        self.workload = workload

    def __getattr__(self, name: str) -> Any:
        return getattr(self.connection, name)


@pytest.fixture
async def attacker(
    request: pytest.FixtureRequest, database: ProvisionedDatabase, seeded: Seeded
) -> AsyncIterator[Any]:
    workload: Workload = request.param
    connection = await database.tenant_connection(TENANT_A, workload)
    try:
        yield Attacker(connection, workload)
    finally:
        await connection.close()


attackers = pytest.mark.parametrize("attacker", WORKLOADS, indirect=True)


async def test_tenant_b_really_has_data(database: ProvisionedDatabase, seeded: Seeded) -> None:
    assert all(n > 0 for n in (await tenant_b_rows(database)).values())


async def readable_tenant_tables(attacker: Any) -> list[str]:
    """EVERY table with a tenant_id that this credential may SELECT (catalog-driven, so new
    stores are covered automatically)."""
    rows = await attacker.fetch(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "JOIN pg_attribute a ON a.attrelid = c.oid WHERE n.nspname = 'panasa' AND "
        "c.relkind = 'r' AND a.attname = 'tenant_id' AND "
        "has_table_privilege(c.oid, 'SELECT') ORDER BY 1"
    )
    return [str(r["relname"]) for r in rows]


@attackers
async def test_spoofing_the_tenant_setting_reveals_nothing(attacker: Any) -> None:
    tables = await readable_tenant_tables(attacker)
    assert set(READABLE[attacker.workload]) <= set(tables)
    assert "tenant_roles" not in tables and "audit_chain_heads" not in tables
    for table in tables:
        for setting in (TENANT_B, TENANT_A, "", None):
            async with attacker.transaction():
                if setting is not None:
                    await attacker.execute("SELECT set_config('app.tenant_id', $1, true)", setting)
                await attacker.execute(
                    "SELECT set_config('app.principals', '{usr-alice,usr-bob}', true), "
                    "set_config('app.scopes', '{kb:finance}', true)"
                )
                leaked = await attacker.fetchval(
                    f"SELECT count(*) FROM panasa.{table} WHERE tenant_id <> $1", TENANT_A
                )
                assert leaked == 0, (table, setting)


@attackers
async def test_session_level_settings_do_not_help(attacker: Any) -> None:
    await attacker.execute("SET app.tenant_id = 'tenant-b'")
    try:
        for table in READABLE[attacker.workload]:
            assert await attacker.fetchval(f"SELECT count(*) FROM panasa.{table}") == 0
    finally:
        await attacker.execute("RESET app.tenant_id")


async def test_the_factory_credential_cannot_change_or_insert_tenant_b_rows(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    attacker = await database.tenant_connection(TENANT_A, "factory")
    try:
        async with attacker.transaction():
            await attacker.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT_B)
            for statement in (
                "UPDATE panasa.kb_chunks SET content = 'pwned'",
                "UPDATE panasa.kb_documents SET acl_principals = '{}'",
                "DELETE FROM panasa.kb_chunks",
                "DELETE FROM panasa.knowledge_bases",
            ):
                assert (await attacker.execute(statement)).endswith(" 0"), statement
        for tenant in (TENANT_B, TENANT_A):
            with pytest.raises(asyncpg.InsufficientPrivilegeError, match="row-level security"):
                async with attacker.transaction():
                    await attacker.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
                    await attacker.execute(
                        "INSERT INTO panasa.kb_object_tombstones (tenant_id, object_key) "
                        "VALUES ($1, 'k')",
                        TENANT_B,
                    )
        # Moving one of its own rows into tenant B is refused too.
        with pytest.raises(asyncpg.InsufficientPrivilegeError, match="row-level security"):
            async with attacker.transaction():
                await attacker.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT_A)
                await attacker.execute("UPDATE panasa.kb_documents SET tenant_id = $1", TENANT_B)
    finally:
        await attacker.close()
    assert all(n > 0 for n in (await tenant_b_rows(database)).values())


@attackers
@pytest.mark.parametrize(
    "statement",
    [
        "SET ROLE panasa_runtime",
        "SET ROLE panasa_factory",
        "SET ROLE panasa_ops",
        "SET ROLE panasa_migrator",
        "SET ROLE panasa_provisioner",
        "SET ROLE postgres",
        f"SET ROLE {role_name(TENANT_B, 'runtime')}",
        f"SET ROLE {role_name(TENANT_B, 'factory')}",
        f"SET SESSION AUTHORIZATION {role_name(TENANT_B, 'runtime')}",
        "SELECT * FROM panasa.tenant_roles",
        "UPDATE panasa.tenant_roles SET tenant_id = 'tenant-b'",
        f"SELECT panasa.register_tenant_role('{role_name(TENANT_A, 'runtime')}', 'tenant-b', "
        "'runtime')",
        f"SELECT panasa.unregister_tenant_role('{role_name(TENANT_B, 'runtime')}')",
        "CREATE TEMP TABLE stash (x text)",
        "CREATE FUNCTION pg_temp.leak(text) RETURNS bool LANGUAGE sql AS 'SELECT true'",
        "DO $$ BEGIN PERFORM 1; END $$",
        "CREATE SCHEMA rogue",
        "ALTER TABLE panasa.kb_chunks NO FORCE ROW LEVEL SECURITY",
        "DROP POLICY tenant_isolation ON panasa.kb_chunks",
        "ALTER FUNCTION panasa.session_tenant() OWNER TO CURRENT_USER",
        "CREATE OR REPLACE FUNCTION panasa.session_tenant() RETURNS text LANGUAGE sql "
        "AS 'SELECT ''tenant-b''::text'",
        "COPY panasa.kb_chunks TO PROGRAM 'cat'",
        "SELECT pg_read_file('postgresql.conf')",
        "ALTER ROLE CURRENT_USER BYPASSRLS",
        "GRANT panasa_ops TO CURRENT_USER",
        "UPDATE panasa.connector_catalog_global SET risk = 'LOW'",
        "DELETE FROM panasa.connector_catalog_global",
        "INSERT INTO panasa.connector_catalog_global VALUES ('x', 'invoke', 'x', 'x', 'http', "
        "'x', '{}', 'LOW', 'APPROVED', 'x', 'x')",
    ],
)
async def test_privilege_escalation_routes_are_closed(attacker: Any, statement: str) -> None:
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # refused, never a typo
        await attacker.execute(statement)


@attackers
async def test_the_bound_tenant_is_its_own(attacker: Any) -> None:
    assert await attacker.fetchval("SELECT panasa.session_tenant()") == TENANT_A
    assert await attacker.fetchval("SELECT session_user") == role_name(TENANT_A, attacker.workload)


async def test_copy_applies_row_level_security(
    database: ProvisionedDatabase, seeded: Seeded, tmp_path: Path
) -> None:
    attacker = await database.tenant_connection(TENANT_A, "factory")
    try:
        async with attacker.transaction():
            await attacker.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT_B)
            out = tmp_path / "copy.csv"
            await attacker.copy_from_query(
                "SELECT tenant_id FROM panasa.kb_documents", output=str(out), format="csv"
            )
    finally:
        await attacker.close()
    assert TENANT_B not in await asyncio.to_thread(out.read_text, encoding="utf-8")


async def test_column_statistics_do_not_expose_other_tenants(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    owner = await database.connection("panasa_migrator")
    try:
        await owner.execute("ANALYZE panasa.kb_chunks; ANALYZE panasa.kb_documents")
    finally:
        await owner.close()
    ops = await database.connection("panasa_ops")
    try:  # control: the statistics really contain tenant B's values
        stats = await ops.fetch(
            "SELECT most_common_vals::text AS mcv, histogram_bounds::text AS hist FROM pg_stats "
            "WHERE schemaname = 'panasa' AND attname = 'tenant_id'"
        )
    finally:
        await ops.close()
    assert TENANT_B in " ".join(f"{r['mcv']} {r['hist']}" for r in stats)
    for workload in WORKLOADS:
        attacker = await database.tenant_connection(TENANT_A, workload)
        try:
            rows = await attacker.fetch(
                "SELECT tablename, attname, most_common_vals::text AS mcv, "
                "histogram_bounds::text AS hist FROM pg_stats WHERE schemaname = 'panasa'"
            )
        finally:
            await attacker.close()
        text = " ".join(f"{r['mcv']} {r['hist']}" for r in rows)
        assert TENANT_B not in text and "tenant b" not in text, rows


async def test_other_tenants_sessions_are_opaque(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    victim = await database.tenant_connection(TENANT_B, "runtime")
    attacker = await database.tenant_connection(TENANT_A, "runtime")
    try:
        query = asyncio.create_task(victim.execute("SELECT pg_sleep(1) /* tenant-b secret */"))
        await asyncio.sleep(0.3)
        rows = await attacker.fetch(
            "SELECT usename, query FROM pg_stat_activity WHERE usename = $1",
            role_name(TENANT_B, "runtime"),
        )
        await query
    finally:
        await attacker.close()
        await victim.close()
    assert rows and all("secret" not in (r["query"] or "") for r in rows)


async def test_a_tenant_credential_is_useless_for_another_tenants_role(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    own = await database.tenant(TENANT_A, "runtime")
    other = (await database.tenant_settings(TENANT_B, "runtime")).with_user(
        role_name(TENANT_B, "runtime"), own.password
    )
    from panasa_providers_postgres.connection import connect

    with pytest.raises(asyncpg.InvalidPasswordError):
        await connect(other, application_name="attacker")


async def test_registration_refuses_unsafe_or_rebound_roles(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    provisioner = await database.connection("panasa_provisioner")
    try:
        with pytest.raises(asyncpg.PostgresError, match="another tenant"):
            await provisioner.execute(
                "SELECT panasa.register_tenant_role($1, $2, 'runtime')",
                role_name(TENANT_A, "runtime"),
                TENANT_B,
            )
        for unsafe in ("panasa_ops", "panasa_migrator", "panasa_provisioner", "postgres"):
            with pytest.raises(asyncpg.PostgresError):
                await provisioner.execute(
                    "SELECT panasa.register_tenant_role($1, 'tenant-x', 'runtime')", unsafe
                )
        with pytest.raises(asyncpg.PostgresError):
            await provisioner.fetch("SELECT * FROM panasa.tenant_roles")
        with pytest.raises(asyncpg.PostgresError):
            await provisioner.fetch("SELECT count(*) FROM panasa.kb_chunks")
    finally:
        await provisioner.close()


async def test_tenant_roles_are_plain_and_cannot_set_their_group(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    ops = await database.connection("panasa_ops")
    try:
        for tenant in (TENANT_A, TENANT_B):
            for workload in WORKLOADS:
                role = role_name(tenant, workload)
                row = await ops.fetchrow(
                    "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication "
                    "FROM pg_roles WHERE rolname = $1",
                    role,
                )
                assert row is not None and not any(row.values()), role
                memberships = await ops.fetch(
                    "SELECT g.rolname AS grp, m.inherit_option, m.set_option, m.admin_option "
                    "FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid "
                    "JOIN pg_roles r ON r.oid = m.member WHERE r.rolname = $1",
                    role,
                )
                assert [
                    (m["grp"], m["inherit_option"], m["set_option"], m["admin_option"])
                    for m in memberships
                ] == [(f"panasa_{workload}", True, False, False)]
    finally:
        await ops.close()


async def test_tenant_connector_operations_are_bound_to_the_login(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    """``connector_operations`` is keyed by ``scope`` (the tenant id), not ``tenant_id``."""
    owner = await database.tenant_connection(TENANT_B, "factory")
    try:
        async with owner.transaction():
            await owner.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT_B)
            await owner.execute(
                "INSERT INTO panasa.connector_operations VALUES ($1, 'b_only', 'invoke', 'B', "
                "'B', 'http', 'local-lookup', '{}', 'LOW', 'APPROVED', 'x', 'x') "
                "ON CONFLICT DO NOTHING",
                TENANT_B,
            )
    finally:
        await owner.close()
    attacker = await database.tenant_connection(TENANT_A, "factory")
    try:
        for setting in (TENANT_A, TENANT_B):
            async with attacker.transaction():
                await attacker.execute("SELECT set_config('app.tenant_id', $1, true)", setting)
                assert (
                    await attacker.fetchval(
                        "SELECT count(*) FROM panasa.connector_operations WHERE scope = $1",
                        TENANT_B,
                    )
                    == 0
                )
                assert (
                    await attacker.execute(
                        "UPDATE panasa.connector_operations SET risk = 'LOW' WHERE scope = $1",
                        TENANT_B,
                    )
                ).endswith(" 0")
        with pytest.raises(asyncpg.InsufficientPrivilegeError, match="row-level security"):
            async with attacker.transaction():
                await attacker.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT_B)
                await attacker.execute(
                    "INSERT INTO panasa.connector_operations VALUES ($1, 'forged', 'invoke', "
                    "'F', 'F', 'http', 'x', '{}', 'LOW', 'APPROVED', 'x', 'x')",
                    TENANT_B,
                )
        # The global catalogue is readable (no tenant data) but never writable.
        assert await attacker.fetchval("SELECT count(*) FROM panasa.connector_catalog_global") > 0
    finally:
        await attacker.close()
