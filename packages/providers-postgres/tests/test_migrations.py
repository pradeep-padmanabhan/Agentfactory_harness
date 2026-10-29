"""D16-7 migrations on the real database: checksums, locking, forward-only, failure
handling and the service start-up schema check."""

import asyncio

import pytest

from panasa_providers_postgres.migrations import (
    Migration,
    MigrationChecksumError,
    MigrationError,
    SchemaVersionError,
    bundled,
    migrate,
    parse,
    verify_schema,
)
from tests.conftest import ProvisionedDatabase


async def _ledger(db: ProvisionedDatabase) -> list[tuple[int, str]]:
    connection = await db.connection("panasa_migrator")
    try:
        rows = await connection.fetch(
            "SELECT version, sha256 FROM panasa.schema_migrations ORDER BY version"
        )
    finally:
        await connection.close()
    return [(int(r["version"]), str(r["sha256"])) for r in rows]


async def test_fresh_migration_applies_every_file_once(fresh_database: ProvisionedDatabase) -> None:
    connection = await fresh_database.connection("panasa_migrator")
    try:
        first = await migrate(connection)
        second = await migrate(connection)
        version = await verify_schema(connection)
    finally:
        await connection.close()
    release = bundled()
    assert first == [m.version for m in release]
    assert second == []  # idempotent
    assert version == len(release)
    assert await _ledger(fresh_database) == [(m.version, m.sha256) for m in release]


async def test_concurrent_runners_apply_each_migration_once(
    fresh_database: ProvisionedDatabase,
) -> None:
    connections = [await fresh_database.connection("panasa_migrator") for _ in range(2)]
    try:
        results = await asyncio.gather(*(migrate(c) for c in connections))
    finally:
        for connection in connections:
            await connection.close()
    applied = sorted(v for result in results for v in result)
    assert applied == [m.version for m in bundled()]  # the advisory lock serialised them


async def test_a_modified_applied_migration_stops_everything(
    fresh_database: ProvisionedDatabase,
) -> None:
    connection = await fresh_database.connection("panasa_migrator")
    try:
        await migrate(connection)
        tampered = [
            Migration(m.version, m.name, m.sql + "\n-- edited") if m.version == 1 else m
            for m in bundled()
        ]
        with pytest.raises(MigrationChecksumError):
            await migrate(connection, tampered)
        with pytest.raises(MigrationChecksumError):
            await verify_schema(connection, tampered)
    finally:
        await connection.close()


async def test_a_database_ahead_of_the_release_is_refused(
    fresh_database: ProvisionedDatabase,
) -> None:
    connection = await fresh_database.connection("panasa_migrator")
    try:
        await migrate(connection)
        with pytest.raises(SchemaVersionError):
            await verify_schema(connection, bundled()[:1])
        with pytest.raises(SchemaVersionError):
            await migrate(connection, bundled()[:1])
    finally:
        await connection.close()


async def test_a_failing_migration_leaves_no_partial_state(
    fresh_database: ProvisionedDatabase,
) -> None:
    release = bundled()
    broken = Migration(
        len(release) + 1,
        "broken",
        "CREATE TABLE panasa.half_done (id integer);\nSELECT * FROM panasa.does_not_exist;",
    )
    connection = await fresh_database.connection("panasa_migrator")
    try:
        with pytest.raises(MigrationError, match=f"{broken.version:04d}_broken failed"):
            await migrate(connection, [*release, broken])
        exists = await connection.fetchval("SELECT to_regclass('panasa.half_done') IS NOT NULL")
        locks = await connection.fetchval(
            # in THIS database: the shared-cluster runner lock lives in the maintenance
            # database (shared_cluster_lock) and is not the migration's
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND "
            "database = (SELECT oid FROM pg_database WHERE datname = current_database())"
        )
    finally:
        await connection.close()
    assert not exists  # the table of the failed migration was rolled back
    assert [v for v, _ in await _ledger(fresh_database)] == [m.version for m in release]
    assert locks == 0  # the migration lock was released


async def test_service_start_refuses_an_unmigrated_database(
    fresh_database: ProvisionedDatabase,
) -> None:
    connection = await fresh_database.connection("panasa_migrator")
    try:
        with pytest.raises(SchemaVersionError):
            await verify_schema(connection)
    finally:
        await connection.close()


async def test_service_roles_can_verify_but_not_migrate(database: ProvisionedDatabase) -> None:
    for workload in ("factory", "runtime"):
        connection = await database.tenant_connection("tenant-a", workload)  # type: ignore[arg-type]
        try:
            assert await verify_schema(connection) == len(bundled())
            with pytest.raises(MigrationError):
                await migrate(connection, [*bundled(), Migration(99, "x", "SELECT 1")])
        finally:
            await connection.close()


def test_file_numbering_must_be_contiguous_and_named() -> None:
    with pytest.raises(MigrationError, match="contiguous"):
        parse([("0001_a.sql", "SELECT 1"), ("0003_c.sql", "SELECT 1")])
    with pytest.raises(MigrationError, match="invalid migration file name"):
        parse([("1_a.sql", "SELECT 1")])


def test_line_endings_do_not_change_the_checksum() -> None:
    [lf] = parse([("0001_a.sql", "SELECT 1;\nSELECT 2;\n")])
    [crlf] = parse([("0001_a.sql", "SELECT 1;\r\nSELECT 2;\r\n")])
    assert lf.sha256 == crlf.sha256
