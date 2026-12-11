"""D16-7 migrations on the real database: checksums, locking, forward-only, failure
handling and the service start-up schema check."""

import asyncio
from typing import Final

import pytest

from panasa_providers_postgres.migrations import (
    GATED,
    ActivationError,
    Migration,
    MigrationChecksumError,
    MigrationError,
    SchemaVersionError,
    bundled,
    migrate,
    parse,
    routine,
    verify_schema,
)
from tests.conftest import ProvisionedDatabase

# Derived from the release (gated 0019 is skipped by a routine run), so a new routine
# migration does not need every literal updated.
ROUTINE_VERSIONS: Final = [m.version for m in routine()]
# 0024/0025 are gated too (2026-11-12, local only): activating 0019 applies every routine
# migration plus 0019, and the latest applied version is the highest routine one.
ALL_VERSIONS: Final = sorted({*[m.version for m in routine()], 19})
LATEST: Final = max(ALL_VERSIONS)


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
    release = routine()  # a routine run stops before the gated 0019
    assert first == [m.version for m in release]
    assert second == []  # idempotent
    assert version == max(m.version for m in release)  # 0020; 0019 not activated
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
    assert applied == [m.version for m in routine()]  # the advisory lock serialised them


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
    release = routine()
    broken = Migration(
        max(m.version for m in release) + 1,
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
            assert await verify_schema(connection) == max(m.version for m in routine())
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


# --- gated activation (D16-C, 2026-11-06): 0019 is bundled but applied only on request -------


def test_0019_is_bundled_gated_and_pinned_to_the_reviewed_checksum() -> None:
    [contract] = [m for m in bundled() if m.version == 19]
    assert (
        (contract.name, contract.sha256)
        == GATED[19]
        == (
            "decision_authority_contract",
            "c251570c252ee4bfaa30bdcc5c486731f5df68aab2e2a48fe2322f1b6fc9077d",
        )
    )
    assert [v for v in ALL_VERSIONS if v != 19] == ROUTINE_VERSIONS  # 0019 skipped
    assert sorted(GATED) == [19, 24, 25, 26, 27, 28, 29, 30]


async def test_a_routine_run_never_activates_and_activation_is_explicit(
    fresh_database: ProvisionedDatabase,
) -> None:
    """The gated migration is applied only with its name; a routine run before or after is
    a no-op for it, and services accept the schema at either point. (No tenant and an active
    key are needed for its precondition: registered here by security administration.)"""
    connection = await fresh_database.connection("panasa_migrator")
    try:
        assert await migrate(connection) == [m.version for m in routine()]
        assert await migrate(connection) == []  # still not activated
        assert await verify_schema(connection) == LATEST  # 0019 not activated: accepted
        with pytest.raises(MigrationError):  # its own precondition: no active signing key
            await migrate(connection, activate={"decision_authority_contract"})
        assert [v for v, _ in await _ledger(fresh_database)] == ROUTINE_VERSIONS  # refused
    finally:
        await connection.close()
    secadmin = await fresh_database.connection("panasa_secadmin_login")
    try:
        await secadmin.execute("SELECT panasa.register_signing_key('i', 'oa-gate-test')")
    finally:
        await secadmin.close()
    connection = await fresh_database.connection("panasa_migrator")
    try:
        assert await migrate(connection, activate={"decision_authority_contract"}) == [19]
        assert await migrate(connection) == []
        assert await verify_schema(connection) == LATEST
        assert [v for v, _ in await _ledger(fresh_database)] == ALL_VERSIONS
        # a release that does not know 0020 (b015097, f6512d6) refuses this schema: fail closed
        for previous in (
            [m for m in bundled() if m.version < 19],
            [m for m in bundled() if m.version < 20],
            [m for m in bundled() if m.version < 21],  # b2accf0: does not know 0021
            [m for m in bundled() if m.version < 22],  # d1ba603/8dec158: no 0022
            [m for m in bundled() if m.version < 23],  # d837522/86fe1b1: no 0023
        ):
            with pytest.raises(SchemaVersionError):
                await verify_schema(connection, previous)
    finally:
        await connection.close()


async def test_activation_refuses_an_unknown_name_or_an_altered_gated_file(
    fresh_database: ProvisionedDatabase,
) -> None:
    connection = await fresh_database.connection("panasa_migrator")
    try:
        await migrate(connection)  # the routine schema: 0001-0018 and 0020
        with pytest.raises(ActivationError):
            await migrate(connection, activate={"not_a_gate"})
        altered = [
            Migration(m.version, m.name, m.sql + "\n-- altered") if m.version == 19 else m
            for m in bundled()
        ]
        with pytest.raises(MigrationChecksumError):
            await migrate(connection, altered, activate={"decision_authority_contract"})
        with pytest.raises(MigrationChecksumError):  # even a routine run with that file
            await migrate(connection, altered)
        assert [v for v, _ in await _ledger(fresh_database)] == ROUTINE_VERSIONS
    finally:
        await connection.close()
