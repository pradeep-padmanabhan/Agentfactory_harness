"""Migrations 0021 and 0022: customer-signed activation records and revocations are TRANSPORTED,
never trusted, by the database.

* The relay (0022) is the only writer: INSERT of its own tenant's rows, nothing else (it
  cannot read, update or delete, and cannot write another tenant's row).
* The Factory reads its own tenant's records (its INSERT was revoked by 0022); the decider
  reads its own tenant's records and revocations; the runtime has no access.
* Re-inserting the same signed row is idempotent (``ON CONFLICT DO NOTHING``) for the relay.

Signatures are verified by the relay before insert and re-verified by the Decision Authority
at decision time (decision-authority tests)."""

import secrets
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.decision_authority import DecisionAuthorityStore
from panasa_providers_postgres.pools import tenant_tx
from tests.conftest import ProvisionedDatabase
from tests.test_runtime_stores import tenant_pools

AGENT = "agent-a"
INSERT = (
    "INSERT INTO panasa.activation_records (tenant_id, agent_id, version, environment, "
    "record_digest, signed_record) VALUES ($1, $2, $3, 'development', $4, $5)"
)
IDEMPOTENT = INSERT + " ON CONFLICT DO NOTHING"
CHECKPOINT = (
    "INSERT INTO panasa.activation_revocation_checkpoints (tenant_id, environment, sequence, "
    "checkpoint_digest, signed_checkpoint) VALUES ($1, 'development', $2, $3, $4)"
)
REVOKE = (
    "INSERT INTO panasa.activation_revocations (tenant_id, agent_id, version, environment, "
    "activation_digest, revocation_digest, signed_revocation) "
    "VALUES ($1, $2, $3, 'development', $4, $5, $6)"
)


def _tenant() -> str:
    return "tenant-ar-" + secrets.token_hex(4)


async def _as(
    database: ProvisionedDatabase, workload: str, tenant: str, sql: str, *args: Any
) -> Any:
    pools = tenant_pools(database, workload)
    try:
        async with tenant_tx(pools, tenant) as db:
            if sql.lstrip().upper().startswith("INSERT"):
                return await db.execute(sql, *args)
            return await db.fetch(sql, *args)
    finally:
        await pools.close()


async def test_the_relay_writes_and_the_decider_reads_its_own_tenants_records(
    database: ProvisionedDatabase,
) -> None:
    tenant, other = _tenant(), _tenant()
    for t in (tenant, other):
        await database.tenant(t, "decider")
    await _as(database, "relay", tenant, INSERT, tenant, AGENT, 2, "a" * 64, '{"r": 1}')
    await _as(database, "relay", other, INSERT, other, AGENT, 2, "b" * 64, '{"r": 2}')
    await _as(database, "relay", tenant, REVOKE, tenant, AGENT, 2, "a" * 64, "e" * 64, '{"v": 1}')
    await _as(database, "relay", other, REVOKE, other, AGENT, 2, "b" * 64, "f" * 64, '{"v": 2}')
    pools = tenant_pools(database, "decider")
    try:
        store = DecisionAuthorityStore(pools, tenant)
        records = await store.activation_records(AGENT, 2)
        revocations = await store.activation_revocations(AGENT, 2)
    finally:
        await pools.close()
    assert records == ['{"r": 1}']  # only its own tenant's, for exactly that version
    assert revocations == ['{"v": 1}']
    seen = await _as(database, "factory", tenant, "SELECT tenant_id FROM panasa.activation_records")
    assert {r["tenant_id"] for r in seen} == {tenant}


async def test_relay_ingestion_is_idempotent(database: ProvisionedDatabase) -> None:
    tenant = _tenant()
    args = (tenant, AGENT, 3, "1" * 64, '{"r": 3}')
    assert await _as(database, "relay", tenant, IDEMPOTENT, *args) == "INSERT 0 1"
    assert await _as(database, "relay", tenant, IDEMPOTENT, *args) == "INSERT 0 0"
    seen = await _as(database, "factory", tenant, "SELECT 1 FROM panasa.activation_records")
    assert len(seen) == 1


@pytest.mark.parametrize(
    "workload, sql",
    [
        ("factory", INSERT),  # revoked by 0022: the relay is the only writer
        ("factory", REVOKE),
        ("factory", "SELECT * FROM panasa.activation_revocations"),
        ("factory", "UPDATE panasa.activation_records SET signed_record = 'x'"),
        ("factory", "DELETE FROM panasa.activation_records"),
        ("decider", "UPDATE panasa.activation_records SET signed_record = 'x'"),
        ("decider", "DELETE FROM panasa.activation_records"),
        ("decider", "UPDATE panasa.activation_revocations SET signed_revocation = 'x'"),
        ("decider", "DELETE FROM panasa.activation_revocations"),
        ("decider", INSERT),
        ("decider", REVOKE),
        ("runtime", "SELECT * FROM panasa.activation_records"),
        ("runtime", "SELECT * FROM panasa.activation_revocations"),
        ("runtime", INSERT),
        ("runtime", REVOKE),
        ("relay", "SELECT * FROM panasa.activation_records"),
        ("relay", "SELECT * FROM panasa.activation_revocations"),
        ("relay", "UPDATE panasa.activation_records SET signed_record = 'x'"),
        ("relay", "DELETE FROM panasa.activation_records"),
        ("relay", "UPDATE panasa.activation_revocations SET signed_revocation = 'x'"),
        ("relay", "DELETE FROM panasa.activation_revocations"),
        ("relay", "SELECT * FROM panasa.reviews"),
        ("relay", "SELECT * FROM panasa.reconciliation_items"),
        ("relay", "SELECT * FROM panasa.agent_versions"),
        ("relay", "UPDATE panasa.reviews SET status = 'approved'"),
        # 0023 checkpoints: relay insert-only, decider read-only, nobody else
        ("relay", "SELECT * FROM panasa.activation_revocation_checkpoints"),
        ("relay", "UPDATE panasa.activation_revocation_checkpoints SET sequence = 9"),
        ("relay", "DELETE FROM panasa.activation_revocation_checkpoints"),
        ("decider", CHECKPOINT),
        ("decider", "UPDATE panasa.activation_revocation_checkpoints SET sequence = 9"),
        ("decider", "DELETE FROM panasa.activation_revocation_checkpoints"),
        ("factory", CHECKPOINT),
        ("factory", "SELECT * FROM panasa.activation_revocation_checkpoints"),
        ("runtime", CHECKPOINT),
        ("runtime", "SELECT * FROM panasa.activation_revocation_checkpoints"),
    ],
)
async def test_no_application_role_can_change_or_misuse_a_record(
    database: ProvisionedDatabase, workload: str, sql: str
) -> None:
    tenant = _tenant()
    await database.tenant(tenant, "decider")
    if sql == CHECKPOINT:
        args: tuple[Any, ...] = (tenant, 1, "c" * 64, "{}")
    elif sql == INSERT:
        args = (tenant, AGENT, 2, "c" * 64, "{}")
    elif sql == REVOKE:
        args = (tenant, AGENT, 2, "c" * 64, "d" * 64, "{}")
    else:
        args = ()
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await _as(database, workload, tenant, sql, *args)


@pytest.mark.parametrize("sql", [INSERT, REVOKE, CHECKPOINT])
async def test_the_relay_cannot_write_another_tenants_row(
    database: ProvisionedDatabase, sql: str
) -> None:
    tenant, other = _tenant(), _tenant()
    args: tuple[Any, ...] = {
        INSERT: (other, AGENT, 2, "d" * 64, "{}"),
        REVOKE: (other, AGENT, 2, "d" * 64, "e" * 64, "{}"),
        CHECKPOINT: (other, 1, "d" * 64, "{}"),
    }[sql]
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # row security WITH CHECK
        await _as(database, "relay", tenant, sql, *args)


async def test_the_relay_login_is_bound_and_least_privileged(
    database: ProvisionedDatabase,
) -> None:
    tenant = _tenant()
    credential = await database.tenant(tenant, "relay")
    admin = await database.connection("postgres")
    try:
        row = await admin.fetchrow(
            "SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
            "rolconnlimit FROM pg_roles WHERE rolname = $1",
            credential.role,
        )
        groups = {
            r["rolname"]
            for r in await admin.fetch(
                "SELECT g.rolname FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid "
                "JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = $1",
                credential.role,
            )
        }
        kind = await admin.fetchval(
            "SELECT kind FROM panasa.tenant_roles WHERE role_name = $1", credential.role
        )
        privileges = {
            (r["table_name"], r["privilege_type"])
            for r in await admin.fetch(
                "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = 'panasa_record_relay'"
            )
        }
    finally:
        await admin.close()
    assert row is not None and row["rolcanlogin"] and row["rolconnlimit"] == 2
    assert not any(row[k] for k in ("rolsuper", "rolbypassrls", "rolcreaterole", "rolcreatedb"))
    assert groups == {"panasa_record_relay"}
    assert kind == "relay"
    assert privileges == {
        ("activation_records", "INSERT"),
        ("activation_revocations", "INSERT"),
        ("activation_revocation_checkpoints", "INSERT"),
        ("schema_migrations", "SELECT"),
    }


async def test_0022_on_a_populated_0021_database_preserves_records_and_privileges() -> None:
    """A database at 0021 with the contract activated and a record written by the Factory (as
    0021 allowed) is migrated to 0022: the record is kept and still readable by the Factory
    and the decider; the Factory can no longer insert; no runtime decision privilege comes
    back; nothing else about the runtime changes."""
    from panasa_providers_postgres.migrations import bundled, migrate
    from tests.conftest import create_database, drop_database, security_admin
    from tests.test_decision_authority_contract import _runtime_privileges

    database = await create_database(migrated=False)
    try:
        tenant = _tenant()
        migrator = await database.connection("panasa_migrator")
        try:
            assert 22 not in await migrate(migrator, [m for m in bundled() if m.version < 22])
        finally:
            await migrator.close()
        for workload in ("runtime", "factory", "decider"):
            await database.tenant(tenant, workload)  # type: ignore[arg-type]
        await security_admin(database, "SELECT panasa.register_signing_key('i', 'oa-0022')")
        for state in ("authority_enabled", "authority_enforced"):
            await security_admin(
                database,
                "SELECT panasa.set_decision_enforcement($1, $2, '0022 populated test')",
                tenant,
                state,
            )
        decider = tenant_pools(database, "decider")
        try:
            async with tenant_tx(decider, tenant) as db:
                await db.fetchval("SELECT panasa.decision_authority_heartbeat()")
        finally:
            await decider.close()
        migrator = await database.connection("panasa_migrator")
        try:
            await migrate(
                migrator,
                [m for m in bundled() if m.version < 22],
                activate={"decision_authority_contract"},
            )
        finally:
            await migrator.close()
        await _as(database, "factory", tenant, INSERT, tenant, AGENT, 2, "7" * 64, '{"r": 0}')
        runtime_before = await _runtime_privileges(database)
        migrator = await database.connection("panasa_migrator")
        try:
            assert await migrate(migrator, [m for m in bundled() if m.version < 23]) == [22]
        finally:
            await migrator.close()
        assert await _runtime_privileges(database) == runtime_before
        seen = await _as(
            database, "factory", tenant, "SELECT signed_record FROM panasa.activation_records"
        )
        assert [r["signed_record"] for r in seen] == ['{"r": 0}']
        pools = tenant_pools(database, "decider")
        try:
            assert await DecisionAuthorityStore(pools, tenant).activation_records(AGENT, 2) == [
                '{"r": 0}'
            ]
        finally:
            await pools.close()
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await _as(database, "factory", tenant, INSERT, tenant, AGENT, 2, "8" * 64, "{}")
    finally:
        await drop_database(database)


async def test_the_relay_writes_and_the_decider_reads_its_own_tenants_checkpoints(
    database: ProvisionedDatabase,
) -> None:
    """0023: checkpoints are append-only, tenant-isolated, read only by the decider."""
    tenant, other = _tenant(), _tenant()
    for t in (tenant, other):
        await database.tenant(t, "decider")
    idempotent = CHECKPOINT + " ON CONFLICT DO NOTHING"
    assert await _as(database, "relay", tenant, idempotent, tenant, 1, "1" * 64, "{}") == (
        "INSERT 0 1"
    )
    assert await _as(database, "relay", tenant, idempotent, tenant, 1, "1" * 64, "{}") == (
        "INSERT 0 0"
    )
    await _as(database, "relay", other, CHECKPOINT, other, 1, "2" * 64, "[]")
    pools = tenant_pools(database, "decider")
    try:
        state = await DecisionAuthorityStore(pools, tenant).revocation_state("development")
    finally:
        await pools.close()
    assert state == (["{}"], [])


async def test_0023_on_a_populated_0022_database_preserves_records_and_privileges() -> None:
    """A database at 0022 (contract activated, a record and a revocation relayed) migrated to
    0023: everything kept and readable; the runtime's privileges identical; the relay and the
    decider gain exactly the checkpoint grants."""
    from panasa_providers_postgres.migrations import bundled, migrate
    from tests.conftest import create_database, drop_database, security_admin
    from tests.privilege_inventory import diff, inventory
    from tests.test_decision_authority_contract import _runtime_privileges, forbidden

    database = await create_database(migrated=False)
    try:
        tenant = _tenant()
        release_22 = [m for m in bundled() if m.version < 23]
        migrator = await database.connection("panasa_migrator")
        try:
            await migrate(migrator, release_22)
        finally:
            await migrator.close()
        principals = {}
        for workload in ("runtime", "factory", "decider", "relay"):
            credential = await database.tenant(tenant, workload)  # type: ignore[arg-type]
            principals[workload] = credential.role
        await security_admin(database, "SELECT panasa.register_signing_key('i', 'oa-0023')")
        for state in ("authority_enabled", "authority_enforced"):
            await security_admin(
                database,
                "SELECT panasa.set_decision_enforcement($1, $2, '0023 populated test')",
                tenant,
                state,
            )
        decider = tenant_pools(database, "decider")
        try:
            async with tenant_tx(decider, tenant) as db:
                await db.fetchval("SELECT panasa.decision_authority_heartbeat()")
        finally:
            await decider.close()
        migrator = await database.connection("panasa_migrator")
        try:
            await migrate(migrator, release_22, activate={"decision_authority_contract"})
        finally:
            await migrator.close()
        await _as(database, "relay", tenant, INSERT, tenant, AGENT, 2, "7" * 64, '{"r": 0}')
        await _as(
            database, "relay", tenant, REVOKE, tenant, AGENT, 2, "7" * 64, "8" * 64, '{"v": 0}'
        )
        admin = await database.connection("postgres")
        try:
            before = await inventory(admin, principals)
        finally:
            await admin.close()
        runtime_before = await _runtime_privileges(database)
        migrator = await database.connection("panasa_migrator")
        try:
            assert await migrate(migrator) == [23]
        finally:
            await migrator.close()
        admin = await database.connection("postgres")
        try:
            after = await inventory(admin, principals)
        finally:
            await admin.close()
        runtime_after = await _runtime_privileges(database)
        assert runtime_after == runtime_before and not forbidden(runtime_after)
        changes = diff(before, after)["effective"]
        assert changes["relay"] == {
            "added": ["table:activation_revocation_checkpoints:INSERT"],
            "removed": [],
        }
        assert changes["decider"] == {
            "added": ["table:activation_revocation_checkpoints:SELECT"],
            "removed": [],
        }
        assert changes["runtime"] == {"added": [], "removed": []}
        assert changes["factory"] == {"added": [], "removed": []}
        pools = tenant_pools(database, "decider")
        try:
            store = DecisionAuthorityStore(pools, tenant)
            assert await store.activation_records(AGENT, 2) == ['{"r": 0}']
            assert await store.revocation_state("development") == ([], ['{"v": 0}'])
        finally:
            await pools.close()
    finally:
        await drop_database(database)
