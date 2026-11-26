"""D16F F7.2 (F72-D4): gated migration 0028 on a DISPOSABLE database only.

- Bundled, gated and pinned; a routine run never applies it; services accept the schema with
  and without it (the runtime does not depend on it).
- The exporter role is read-only on its OWN tenant's audit chain: no write anywhere, no other
  table, no other tenant, no audit-append function. The runtime's privileges are unchanged.
- The run-state index exists and the sweeps' query uses it (plan measured before and after;
  the numbers are written to the F7.2 evidence when ``PANASA_F72_EVIDENCE`` is set).

The exporter's NOLOGIN group is cluster-level bootstrap (initdb/10_roles.sh); on this existing
local cluster it is created idempotently exactly as deploy/local/postgres/
add_audit_exporter_role.sql does. No persistent database is touched."""

import json
import os
import secrets
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Final

import asyncpg
import pytest

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import (
    GATED,
    SchemaVersionError,
    bundled,
    migrate,
    routine,
    verify_schema,
)
from panasa_providers_postgres.tenancy import provision
from tests.conftest import (
    LOCAL,
    ProvisionedDatabase,
    create_database,
    drop_database,
    role_settings,
)

GATE: Final = "audit_evidence_export"
TENANT: Final = "tenant-f72-exporter"
OTHER: Final = "tenant-f72-exporter-b"


async def _ensure_group(database: ProvisionedDatabase) -> None:
    admin = await connect(role_settings("postgres", "panasa"), application_name="test-admin")
    try:
        sql = (LOCAL / "postgres" / "add_audit_exporter_role.sql").read_text(encoding="utf-8")
        await admin.execute(sql)
    finally:
        await admin.close()
    bootstrap = await connect(role_settings("postgres", database.name), application_name="t")
    try:  # the per-database step (CONNECT), on this disposable database only
        sql = (LOCAL / "postgres" / "provision_audit_exporter_database.sql").read_text("utf-8")
        await bootstrap.execute(sql)
    finally:
        await bootstrap.close()


@pytest.fixture(scope="module")
async def db() -> AsyncIterator[ProvisionedDatabase]:
    database = await create_database()  # routine run only
    await _ensure_group(database)
    try:
        yield database
    finally:
        await drop_database(database)
        await _drop_exporter_logins()


async def _drop_exporter_logins() -> None:
    """Exporter logins are cluster-level roles: never leave one behind (other suites scan
    every tenant login on the shared cluster)."""
    provisioner = await connect(role_settings("panasa_provisioner", "panasa"), application_name="t")
    try:
        for row in await provisioner.fetch(
            "SELECT rolname FROM pg_roles WHERE rolname ~ '^pt_[0-9a-f]{20}_exporter$'"
        ):
            await provisioner.execute(f'DROP ROLE IF EXISTS "{row["rolname"]}"')
    finally:
        await provisioner.close()


def test_0028_is_bundled_gated_and_pinned() -> None:
    [m] = [m for m in bundled() if m.version == 28]
    assert (m.name, m.sha256) == GATED[28]
    assert 28 not in [r.version for r in routine()]


async def _seed_audit(db: ProvisionedDatabase, tenant: str, event_id: str) -> None:
    await db.tenant(tenant, "runtime")
    settings = await db.tenant_settings(tenant, "runtime")
    connection = await connect(settings, application_name="test-runtime")
    try:
        async with connection.transaction():
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
            document = json.dumps(
                {
                    "event_id": event_id,
                    "tenant_id": tenant,
                    "agent_id": "agent-x",
                    "event_type": "agent.invoked",
                },
                sort_keys=True,
            )
            await connection.fetchval("SELECT panasa.append_audit_event($1)", document)
    finally:
        await connection.close()


async def _exporter_login(db: ProvisionedDatabase, tenant: str) -> asyncpg.Connection:
    """The tenant's exporter login, provisioned through the production path
    (``tenancy.provision(..., "exporter")``): own login, group, connection and session
    limits, registered by ``register_tenant_role`` (which accepts the kind only after 0028).
    Database CONNECT comes from the group (provision_audit_exporter_database.sql)."""
    provisioner = await db.connection("panasa_provisioner")
    try:
        credential = await provision(provisioner, tenant, "exporter")
    finally:
        await provisioner.close()
    settings = role_settings("panasa_ops", db.name).with_user(credential.role, credential.password)
    return await connect(settings, application_name="test-exporter")


async def test_a_routine_run_never_applies_it_and_services_accept_both(
    db: ProvisionedDatabase,
) -> None:
    migrator = await db.connection("panasa_migrator")
    try:
        assert await migrate(migrator) == []  # routine: nothing (0028 is gated)
        before = await verify_schema(migrator)
        assert await migrate(migrator, activate={GATE}) == [28]
        assert await migrate(migrator, activate={GATE}) == []  # idempotent
        assert await verify_schema(migrator) >= before  # this release accepts it, as before
        with pytest.raises(SchemaVersionError):  # a release without 0028 fails closed
            await verify_schema(migrator, [m for m in bundled() if m.version != 28])
    finally:
        await migrator.close()


async def test_the_exporter_reads_only_its_own_tenants_chain(db: ProvisionedDatabase) -> None:
    migrator = await db.connection("panasa_migrator")
    try:
        await migrate(migrator, activate={GATE})
    finally:
        await migrator.close()
    await _seed_audit(db, TENANT, "evt-f72-own")
    await _seed_audit(db, OTHER, "evt-f72-other")
    exporter = await _exporter_login(db, TENANT)
    try:
        async with exporter.transaction():
            await exporter.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT)
            ids = [
                r["e"]
                for r in await exporter.fetch(
                    "SELECT event::jsonb ->> 'event_id' AS e FROM panasa.audit_events"
                )
            ]
            assert ids == ["evt-f72-own"]  # never the other tenant's
            heads = await exporter.fetch("SELECT tenant_id FROM panasa.audit_chain_heads")
            assert [h["tenant_id"] for h in heads] == [TENANT]
        async with exporter.transaction():
            # claiming another tenant in app.tenant_id only narrows: nothing is visible
            await exporter.execute("SELECT set_config('app.tenant_id', $1, true)", OTHER)
            assert await exporter.fetch("SELECT 1 FROM panasa.audit_events") == []
        for statement in (
            "DELETE FROM panasa.audit_events",
            "UPDATE panasa.audit_events SET event = event",
            "INSERT INTO panasa.audit_events (tenant_id) VALUES ('x')",
            "SELECT * FROM panasa.checkpoints",
            "SELECT * FROM panasa.tool_attempts",
            "SELECT panasa.append_audit_event('{}')",
            "TRUNCATE panasa.audit_events",
        ):
            with pytest.raises(asyncpg.PostgresError):
                async with exporter.transaction():
                    await exporter.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT)
                    await exporter.execute(statement)
    finally:
        await exporter.close()


async def test_an_exporter_login_cannot_be_bound_with_other_privileges(
    db: ProvisionedDatabase,
) -> None:
    migrator = await db.connection("panasa_migrator")
    try:
        await migrate(migrator, activate={GATE})
    finally:
        await migrator.close()
    role = f"pt_{secrets.token_hex(10)}_exporter"
    provisioner = await db.connection("panasa_provisioner")
    try:
        await provisioner.execute(
            f"CREATE ROLE {role} LOGIN PASSWORD '{secrets.token_urlsafe(32)}' NOBYPASSRLS"
        )
        await provisioner.execute(f"GRANT panasa_audit_exporter TO {role}")
        await provisioner.execute(f"GRANT panasa_runtime TO {role}")
        with pytest.raises(asyncpg.PostgresError, match="beyond its workload"):
            await provisioner.execute(
                "SELECT panasa.register_tenant_role($1, $2, 'exporter')", role, TENANT
            )
    finally:
        await provisioner.execute(f"DROP ROLE IF EXISTS {role}")
        await provisioner.close()


async def test_the_runtime_role_keeps_exactly_its_audit_privileges(db: ProvisionedDatabase) -> None:
    ops = await db.connection("panasa_ops")
    try:
        held = {
            privilege: await ops.fetchval(
                "SELECT has_table_privilege('panasa_runtime', 'panasa.audit_events', $1)",
                privilege,
            )
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")
        }
        exporter = {
            privilege: await ops.fetchval(
                "SELECT has_table_privilege('panasa_audit_exporter', 'panasa.audit_events', $1)",
                privilege,
            )
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")
        }
    finally:
        await ops.close()
    assert held == {
        "SELECT": True,
        "INSERT": False,
        "UPDATE": False,
        "DELETE": False,
        "TRUNCATE": False,
    }
    assert exporter == held  # read-only, exactly like the runtime (which appends via a function)


async def test_the_sweeps_query_uses_the_index(db: ProvisionedDatabase) -> None:
    migrator = await db.connection("panasa_migrator")
    try:
        await migrate(migrator, activate={GATE})
        bootstrap = await connect(role_settings("postgres", db.name), application_name="t")
        try:
            # synthetic checkpoints of several tenants and agents (timing evidence only)
            await bootstrap.execute(
                "INSERT INTO panasa.checkpoints (tenant_id, agent_id, run_id, sequence, "
                "created_at, body, write_token) SELECT 'tenant-' || (g % 20), 'agent-' || "
                "(g % 5), 'run-' || g, 0, now() - (g || ' seconds')::interval, '{}'::jsonb, 'x' "
                "FROM generate_series(1, 20000) g"
            )
            await bootstrap.execute("ANALYZE panasa.checkpoints")
            query = (
                "SELECT run_id FROM panasa.checkpoints WHERE tenant_id = 'tenant-3' AND "
                "agent_id = 'agent-3' AND created_at < now() - interval '1 hour'"
            )
            with_index = await bootstrap.fetchval(f"EXPLAIN (FORMAT JSON, ANALYZE) {query}")
            await bootstrap.execute("SET enable_indexscan = off; SET enable_bitmapscan = off")
            without = await bootstrap.fetchval(f"EXPLAIN (FORMAT JSON, ANALYZE) {query}")
            await bootstrap.execute("RESET enable_indexscan; RESET enable_bitmapscan")
            await bootstrap.execute("DELETE FROM panasa.checkpoints WHERE write_token = 'x'")
        finally:
            await bootstrap.close()
    finally:
        await migrator.close()
    plan = json.loads(with_index)[0]
    plain = json.loads(without)[0]
    assert "checkpoints_saved_at" in json.dumps(plan["Plan"])
    evidence = os.environ.get("PANASA_F72_EVIDENCE")
    if evidence:
        Path(evidence).write_text(  # noqa: ASYNC240 - one small evidence file, test only
            json.dumps(
                {
                    "rows": 20000,
                    "with_index_ms": plan["Execution Time"],
                    "without_index_ms": plain["Execution Time"],
                    "index_plan": plan["Plan"]["Node Type"],
                    "fallback_plan": plain["Plan"]["Node Type"],
                },
                indent=2,
            ),
            encoding="utf-8",
        )


async def test_exporter_provisioning_is_refused_where_0028_is_not_active() -> None:
    """The production provisioning path cannot register an exporter login in a database
    whose gated migration 0028 was never activated (persistent databases stay untouched)."""
    database = await create_database()  # routine migrations only
    try:
        provisioner = await database.connection("panasa_provisioner")
        try:
            with pytest.raises(asyncpg.PostgresError):
                await provision(provisioner, OTHER, "exporter")
        finally:
            await provisioner.close()
    finally:
        await drop_database(database)
        await _drop_exporter_logins()
