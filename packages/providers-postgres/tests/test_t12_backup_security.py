"""T12 (D16-C, 2026-11-13): backup security for the recovery identities (gated 0024) and the
trust floor (gated 0025), on DISPOSABLE databases only.

``panasa_ops`` is the read-only backup role (``BYPASSRLS`` + ``pg_read_all_data``) so a logical
backup is COMPLETE, recovery identities included: threat T12, accepted by design and
documented in ``D16C_T12_BACKUP_SECURITY.md``. This module proves the controls around it:

* restricted access: no workload, Factory, security-administration or tenant login can read
  the identity table directly; only the backup role (and the superuser) can;
* restore permissions: the backup role reads but can never write or restore; a restore runs as
  the bootstrap superuser and database-level grants are re-applied by provisioning;
* after a restore: the schema (gates included) verifies, tenant isolation still holds, expiry is
  still enforced at read, expired rows are still pruned with audit evidence, retirement still
  works, and the audit evidence is complete.

Encryption at rest and in transit, backup retention and deletion are customer-account controls
(RDS/KMS/S3 Object Lock); they cannot be evidenced locally and are listed as customer
dependencies in the document."""

import asyncio
from pathlib import Path
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.migrations import migrate, verify_schema
from panasa_providers_postgres.recovery_identity import PgRecoveryIdentityStore
from tests.conftest import LOCAL, ProvisionedDatabase, create_database, drop_database
from tests.test_operations import compose
from tests.test_recovery_identity_and_floor import CTX, GATES, OTHER, record
from tests.test_runtime_stores import tenant_pools

IDENTITIES = "panasa.run_recovery_identities"


async def _activated() -> ProvisionedDatabase:
    db = await create_database()
    migrator = await db.connection("panasa_migrator")
    try:
        await migrate(migrator, activate=GATES)
    finally:
        await migrator.close()
    return db


async def _readers(db: ProvisionedDatabase, table: str) -> set[str]:
    """Every NON-superuser role in the cluster with effective SELECT on ``table``, except the
    schema OWNER (``panasa_migrator``): an owner holds every privilege by definition, and the
    migrator is the deploy-time migration login, never a workload, backup or operator login."""
    connection = await db.connection("postgres")
    try:
        rows = await connection.fetch(
            "SELECT rolname FROM pg_roles WHERE NOT rolsuper AND rolname NOT LIKE 'pg\\_%' "
            "AND rolname <> 'panasa_migrator' "
            "AND has_table_privilege(rolname, $1, 'SELECT')",
            table,
        )
    finally:
        await connection.close()
    return {str(r["rolname"]) for r in rows}


async def _members_of(db: ProvisionedDatabase, group: str) -> set[str]:
    connection = await db.connection("postgres")
    try:
        rows = await connection.fetch(
            "SELECT rolname FROM pg_roles WHERE pg_has_role(rolname, $1, 'USAGE')", group
        )
    finally:
        await connection.close()
    return {str(r["rolname"]) for r in rows}


async def test_only_the_backup_role_can_read_recovery_identities_directly() -> None:
    db = await _activated()
    try:
        await db.tenant(CTX.tenant_id, "runtime")  # a provisioned tenant login exists
        readers = await _readers(db, IDENTITIES)
        backup = await _members_of(db, "panasa_ops") | await _members_of(db, "pg_read_all_data")
        assert readers <= backup, readers - backup  # nobody but the backup role (T12)
        assert "panasa_ops" in readers
        for group in ("panasa_runtime", "panasa_factory", "panasa_decider", "panasa_secadmin"):
            assert group not in readers
        tenant_login = (await db.tenant(CTX.tenant_id, "runtime")).role
        assert tenant_login not in readers  # the runtime reads ONLY through the functions
    finally:
        await drop_database(db)


async def test_the_backup_role_can_never_restore_or_write() -> None:
    db = await _activated()
    try:
        ops = await db.connection("panasa_ops")
        try:
            await ops.execute("SET default_transaction_read_only = off")  # even when tried
            for sql in (
                f"INSERT INTO {IDENTITIES} SELECT * FROM {IDENTITIES} LIMIT 0",
                f"TRUNCATE {IDENTITIES}",
                "CREATE TABLE panasa.t12_probe (x int)",
                "SELECT panasa.record_recovery_identity('a', 'r', 1, 'h', 'jwt', 'p', NULL, "
                "'none', 'MEDIUM', '{}', repeat('a', 64), 60)",
            ):
                with pytest.raises(
                    (asyncpg.InsufficientPrivilegeError, asyncpg.ReadOnlySQLTransactionError)
                ):
                    await ops.execute(sql)
        finally:
            await ops.close()
    finally:
        await drop_database(db)


async def _dump_and_restore(source: ProvisionedDatabase, restored: ProvisionedDatabase) -> None:
    dump = await asyncio.to_thread(
        compose,
        "exec",
        "-T",
        "postgres",
        "sh",
        "-c",
        'PGPASSWORD="$(cat /run/secrets/pg_ops)" pg_dump -h 127.0.0.1 -U panasa_ops '
        f"-d {source.name} --format=custom",
    )
    assert len(dump) > 1000
    superuser = ("exec", "-T", "-u", "postgres", "postgres")
    await asyncio.to_thread(compose, *superuser, "createdb", restored.name)
    await asyncio.to_thread(
        compose,
        *superuser,
        "pg_restore",
        "--exit-on-error",
        "--single-transaction",
        "-d",
        restored.name,
        stdin=dump,
    )
    provision = (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_bytes()
    await asyncio.to_thread(
        compose,
        *superuser,
        "psql",
        "-v",
        "ON_ERROR_STOP=1",
        "-q",
        "-d",
        restored.name,
        stdin=provision,
    )


async def _audit_count(db: ProvisionedDatabase) -> int:
    ops = await db.connection("panasa_ops")
    try:
        return int(await ops.fetchval("SELECT count(*) FROM panasa.audit_events"))
    finally:
        await ops.close()


@pytest.mark.docker
async def test_a_restored_backup_keeps_isolation_expiry_and_evidence(tmp_path: Path) -> None:
    source = await _activated()
    restored = ProvisionedDatabase(source.name + "_r")
    pools: list[Any] = []
    try:
        src = tenant_pools(source)
        pools.append(src)
        store = PgRecoveryIdentityStore(src)
        assert await record(store, CTX, run_id="run-" + "1" * 32)
        assert await record(store, OTHER, run_id="run-" + "2" * 32)
        assert await record(store, CTX, run_id="run-" + "3" * 32)
        await store.retire(CTX, "run-" + "3" * 32)  # a retired run before the backup
        await source.close()
        await _dump_and_restore(source, restored)

        factory = await restored.tenant_connection(CTX.tenant_id, "factory")
        try:
            assert await verify_schema(factory) == 25  # the gates came back with the data
        finally:
            await factory.close()
        assert await _audit_count(restored) == await _audit_count(source)

        dst = tenant_pools(restored)
        pools.append(dst)
        after = PgRecoveryIdentityStore(dst)
        # tenant isolation after the restore: each tenant sees only its own record
        assert await after.read(CTX, "run-" + "1" * 32) is not None
        assert await after.read(OTHER, "run-" + "1" * 32) is None
        assert await after.read(CTX, "run-" + "2" * 32) is None
        assert await after.read(OTHER, "run-" + "2" * 32) is not None
        # a retired run stays retired: never re-recorded from a restored copy
        assert await after.read(CTX, "run-" + "3" * 32) is None
        assert not await record(after, CTX, run_id="run-" + "3" * 32)
        # direct table access is still refused to the tenant login
        runtime = await restored.tenant_connection(CTX.tenant_id, "runtime")
        try:
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await runtime.fetchval(f"SELECT count(*) FROM {IDENTITIES}")
        finally:
            await runtime.close()
        # expiry is enforced at read and pruning still audits, after the restore
        admin = await restored.connection("postgres")
        try:  # time passes: the restored record is now past its lifetime
            await admin.execute(
                f"ALTER TABLE {IDENTITIES} DISABLE TRIGGER USER; "
                f"UPDATE {IDENTITIES} SET created_at = clock_timestamp() - interval '2 hours', "
                f"expires_at = clock_timestamp() - interval '1 minute' "
                f"WHERE tenant_id = '{CTX.tenant_id}'; "
                f"ALTER TABLE {IDENTITIES} ENABLE TRIGGER USER"
            )
        finally:
            await admin.close()
        assert await after.read(CTX, "run-" + "1" * 32) is None
        before = await _audit_count(restored)
        assert await after.prune_all(CTX) == 1
        assert await _audit_count(restored) == before + 1
        assert await after.read(OTHER, "run-" + "2" * 32) is not None  # untouched
    finally:
        for p in pools:
            await p.close()
        await drop_database(restored)
        await drop_database(source)
