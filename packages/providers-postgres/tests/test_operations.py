"""Operational evidence on the real container: persistence across a database restart, and
logical backup (administrative role) + restore (bootstrap superuser) with the schema,
row-level security, policies, grants and data intact.

Marked ``docker``: these tests restart PostgreSQL, so they always run last."""

import asyncio
import os
import subprocess
from pathlib import Path
from typing import Final

import pytest

from panasa_providers_postgres.connection import TenantScope, scoped
from panasa_providers_postgres.migrations import routine, verify_schema
from tests.conftest import (
    LOCAL,
    ProvisionedDatabase,
    compose_isolation,
    create_database,
    drop_database,
)
from tests.seed import TENANT_A, requester, seed, unit

pytestmark = pytest.mark.docker
TABLES: Final = ("knowledge_bases", "kb_documents", "kb_chunks", "kb_object_tombstones")


def compose(*args: str, stdin: bytes | None = None) -> bytes:
    # P2-R1: only this run's disposable stack, through the isolation guard
    result = compose_isolation().compose_run(args, stdin=stdin, timeout=600)
    if result.returncode != 0:
        raise AssertionError(result.stderr.decode(errors="replace")[-2000:])
    return result.stdout


async def counts(db: ProvisionedDatabase) -> dict[str, int]:
    ops = await db.connection("panasa_ops")
    try:
        return {t: int(await ops.fetchval(f"SELECT count(*) FROM panasa.{t}")) for t in TABLES}
    finally:
        await ops.close()


async def security_catalog(db: ProvisionedDatabase) -> list[tuple[str, ...]]:
    ops = await db.connection("panasa_ops")
    try:
        policies = await ops.fetch(
            "SELECT tablename, policyname, permissive, roles::text, cmd, qual, with_check "
            "FROM pg_policies WHERE schemaname = 'panasa' ORDER BY 1, 2"
        )
        forced = await ops.fetch(
            "SELECT relname, relrowsecurity, relforcerowsecurity, "
            # NULL relacl means the default (owner only); pg_dump omits an explicit
            # default ACL, so compare the EFFECTIVE privileges.
            "coalesce(relacl, acldefault('r', relowner))::text FROM pg_class "
            "WHERE relnamespace = 'panasa'::regnamespace AND relkind = 'r' ORDER BY 1"
        )
    finally:
        await ops.close()
    return [tuple(str(v) for v in r.values()) for r in [*policies, *forced]]


async def alice_and_bob(db: ProvisionedDatabase, kb_id: str) -> tuple[int, int]:
    from panasa_providers_postgres.knowledge_index import PgKnowledgeIndex

    runtime = PgKnowledgeIndex(settings=await db.tenant_settings(TENANT_A, "runtime"))
    try:
        alice = await runtime.vector(requester(principal="usr-alice"), kb_id, unit(1, 1, 1, 1), 50)
        bob = await runtime.vector(requester(principal="usr-bob"), kb_id, unit(1, 1, 1, 1), 50)
    finally:
        await runtime.close()
    return len(alice), len(bob)


async def test_backup_and_restore_preserve_data_and_security(tmp_path: Path) -> None:
    source = await create_database()
    restored = ProvisionedDatabase(source.name + "_r")
    try:
        seeded = await seed(source, tmp_path / "objects")
        kb_a = seeded.kb(TENANT_A)
        await source.close()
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
        await asyncio.to_thread(
            compose, "exec", "-T", "-u", "postgres", "postgres", "createdb", restored.name
        )
        await asyncio.to_thread(
            compose,
            "exec",
            "-T",
            "-u",
            "postgres",
            "postgres",
            "pg_restore",
            "--exit-on-error",
            "--single-transaction",
            "-d",
            restored.name,
            stdin=dump,
        )
        # Database-level grants are not part of a logical dump: re-provision (idempotent).
        provision = (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_bytes()
        await asyncio.to_thread(
            compose,
            "exec",
            "-T",
            "-u",
            "postgres",
            "postgres",
            "psql",
            "-v",
            "ON_ERROR_STOP=1",
            "-q",
            "-d",
            restored.name,
            stdin=provision,
        )
        factory = await restored.tenant_connection(TENANT_A, "factory")
        try:
            assert await verify_schema(factory) == max(m.version for m in routine())
        finally:
            await factory.close()
        assert await counts(restored) == await counts(source)
        assert await security_catalog(restored) == await security_catalog(source)
        assert await alice_and_bob(restored, kb_a) == await alice_and_bob(source, kb_a)
        alice, bob = await alice_and_bob(restored, kb_a)
        assert alice > bob > 0  # document ACLs still enforced after the restore
    finally:
        await drop_database(restored)
        await drop_database(source)


async def test_data_survives_a_database_restart(tmp_path: Path) -> None:
    db = await create_database()
    try:
        seeded = await seed(db, tmp_path / "objects")
        before = await counts(db)
        await db.close()
        await asyncio.to_thread(compose, "restart", "postgres")
        await asyncio.to_thread(
            compose, "up", "-d", "--wait", "--no-build", "--pull", "never", "postgres"
        )
        assert await counts(db) == before
        async with scoped(
            await db.tenant_pool(TENANT_A, "runtime"), TenantScope(TENANT_A, ("usr-alice",))
        ) as c:
            assert await c.fetchval("SELECT count(*) FROM panasa.kb_chunks") > 0
        assert seeded.kbs
    finally:
        await drop_database(db)


def test_secret_files_are_not_tracked_by_git() -> None:
    tracked = subprocess.run(
        ["git", "ls-files", "--", str(LOCAL / "secrets")],
        capture_output=True,
        text=True,
        check=True,
        cwd=LOCAL,
    ).stdout
    assert tracked.strip() == ""
    assert "PANASA_DB_PASSWORD" not in os.environ
