"""D16-2 security on the real database: roles, forced RLS, tenant isolation, document ACLs
enforced by the database ALONE and by the application ALONE, connection-pool isolation,
revocation, deletion and concurrency. A SQL WHERE clause alone is never the evidence."""

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.connection import TenantScope, create_pool, scoped
from panasa_providers_postgres.knowledge_index import PgKnowledgeIndex, vector_literal
from panasa_providers_postgres.tenancy import Workload
from tests.conftest import ProvisionedDatabase
from tests.seed import (
    DOCUMENTS,
    TENANT_A,
    TENANT_B,
    Seeded,
    activate,
    requester,
    seed,
    unit,
)

TENANT_TABLES = ("knowledge_bases", "kb_documents", "kb_chunks", "kb_object_tombstones")
PROBE = vector_literal(unit(1, 1, 1, 1))


@pytest.fixture(scope="module")
async def seeded(
    database: ProvisionedDatabase, tmp_path_factory: pytest.TempPathFactory
) -> AsyncIterator[Seeded]:
    yield await seed(database, tmp_path_factory.mktemp("objects"))


def stored_objects(root: Path) -> int:
    return sum(1 for path in root.rglob("v*") if path.is_file())


def doc_ids(seeded: Seeded, *keys: str) -> set[str]:
    return {seeded.documents[k] for k in keys}


async def visible_documents(connection: Any) -> set[str]:
    rows = await connection.fetch("SELECT DISTINCT document_id FROM panasa.kb_chunks")
    return {str(r["document_id"]) for r in rows}


# --- roles and catalog ------------------------------------------------------------------------


async def test_every_tenant_table_has_row_level_security_enabled_and_forced(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    connection = await database.connection("panasa_ops")
    try:
        rows = await connection.fetch(
            "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c JOIN "
            "pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid "
            "WHERE n.nspname = 'panasa' AND c.relkind = 'r' AND a.attname = 'tenant_id'"
        )
    finally:
        await connection.close()
    # tenant_roles (the protected role→tenant mapping) is reachable by no application
    # role at all (checked in test_tenant_isolation.py); every DATA table has forced RLS.
    data = [r for r in rows if r["relname"] != "tenant_roles"]
    assert {r["relname"] for r in data} == set(TENANT_TABLES)
    for row in data:
        assert row["relrowsecurity"] and row["relforcerowsecurity"], row["relname"]


async def test_role_attributes_are_least_privilege(database: ProvisionedDatabase) -> None:
    connection = await database.connection("panasa_ops")
    try:
        rows = {
            r["rolname"]: r
            for r in await connection.fetch(
                "SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, "
                "rolreplication FROM pg_roles WHERE rolname LIKE 'panasa\\_%'"
            )
        }
        owners = await connection.fetch(
            "SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'panasa'"
        )
    finally:
        await connection.close()
    for role in ("panasa_migrator", "panasa_factory", "panasa_runtime", "panasa_ops"):
        row = rows[role]
        assert not (row["rolsuper"] or row["rolcreaterole"] or row["rolcreatedb"]), role
        assert not row["rolreplication"], role
        assert row["rolbypassrls"] is (role == "panasa_ops"), role
    assert [r["tableowner"] for r in owners] == ["panasa_migrator"]


@pytest.mark.parametrize("workload", ["factory", "runtime"])
@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TABLE panasa.x (id integer)",
        "CREATE TABLE public.x (id integer)",
        "CREATE TABLE extensions.x (id integer)",
        "ALTER TABLE panasa.kb_chunks DISABLE ROW LEVEL SECURITY",
        "ALTER TABLE panasa.kb_chunks NO FORCE ROW LEVEL SECURITY",
        "DROP POLICY tenant_isolation ON panasa.kb_chunks",
        "CREATE SCHEMA rogue",
        "SET ROLE panasa_ops",
    ],
)
async def test_application_roles_cannot_change_schema_or_security(
    database: ProvisionedDatabase, workload: Workload, statement: str
) -> None:
    connection = await database.tenant_connection(TENANT_A, workload)
    try:
        with pytest.raises(asyncpg.PostgresError):
            await connection.execute(statement)
    finally:
        await connection.close()


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT count(*) FROM panasa.kb_documents",
        "SELECT count(*) FROM panasa.kb_object_tombstones",
        "INSERT INTO panasa.knowledge_bases (tenant_id, kb_id, name, status, embedding_model, "
        "embedding_version, embedding_dimension, embedding_semantic, chunk_chars, "
        "overlap_chars) VALUES ('tenant-a', 'kb-0000000000000000', 'x', 'READY', 'm', '1', 4, "
        "false, 300, 40)",
        "UPDATE panasa.kb_chunks SET acl_open = true",
        "DELETE FROM panasa.kb_chunks",
        "UPDATE panasa.knowledge_bases SET allowed_agents = '{*}'",
    ],
)
async def test_the_runtime_role_is_read_only_and_never_sees_documents(
    database: ProvisionedDatabase, seeded: Seeded, statement: str
) -> None:
    async with scoped(await database.tenant_pool(TENANT_A, "runtime"), TenantScope(TENANT_A)) as db:
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await db.execute(statement)


async def test_the_migration_role_cannot_read_tenant_data(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    migrator = await database.connection("panasa_migrator")
    ops = await database.connection("panasa_ops")
    try:
        for table in TENANT_TABLES[:3]:
            assert await ops.fetchval(f"SELECT count(*) FROM panasa.{table}") > 0
            assert await migrator.fetchval(f"SELECT count(*) FROM panasa.{table}") == 0
    finally:
        await migrator.close()
        await ops.close()


async def test_the_administrative_role_is_read_only(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    ops = await database.connection("panasa_ops")
    try:
        with pytest.raises(asyncpg.PostgresError):
            await ops.execute("DELETE FROM panasa.kb_chunks")
        with pytest.raises(asyncpg.PostgresError):
            await ops.execute(
                "SET default_transaction_read_only = off; DELETE FROM panasa.kb_chunks"
            )
    finally:
        await ops.close()


# --- tenant context ---------------------------------------------------------------------------


@pytest.mark.parametrize("workload", ["factory", "runtime"])
async def test_no_tenant_context_sees_no_rows(
    database: ProvisionedDatabase, seeded: Seeded, workload: Workload
) -> None:
    connection = await database.tenant_connection(TENANT_A, workload)
    try:
        assert await connection.fetchval("SELECT count(*) FROM panasa.kb_chunks") == 0
        assert await connection.fetchval("SELECT count(*) FROM panasa.knowledge_bases") == 0
        # A context that was set and then ended reads as '' (not NULL): still nothing.
        async with connection.transaction():
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT_A)
            assert await connection.fetchval("SELECT count(*) FROM panasa.kb_chunks") > 0
        assert await connection.fetchval("SELECT current_setting('app.tenant_id', true)") == ""
        assert await connection.fetchval("SELECT count(*) FROM panasa.kb_chunks") == 0
    finally:
        await connection.close()


async def test_a_tenant_cannot_read_change_or_insert_another_tenants_rows(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    async with scoped(await database.tenant_pool(TENANT_A, "factory"), TenantScope(TENANT_A)) as db:
        assert (
            await db.fetchval(
                "SELECT count(*) FROM panasa.kb_chunks WHERE tenant_id = $1", TENANT_B
            )
            == 0
        )
        assert (
            await db.execute(
                "UPDATE panasa.kb_documents SET title = 'x' WHERE tenant_id = $1", TENANT_B
            )
            == "UPDATE 0"
        )
        assert (
            await db.execute("DELETE FROM panasa.kb_chunks WHERE tenant_id = $1", TENANT_B)
            == "DELETE 0"
        )
    with pytest.raises(asyncpg.InsufficientPrivilegeError, match="row-level security"):
        async with scoped(
            await database.tenant_pool(TENANT_A, "factory"), TenantScope(TENANT_A)
        ) as db:
            await db.execute(
                "UPDATE panasa.kb_documents SET tenant_id = $1 WHERE document_id = $2",
                TENANT_B,
                seeded.documents["a_open"],
            )
    with pytest.raises(asyncpg.InsufficientPrivilegeError, match="row-level security"):
        async with scoped(
            await database.tenant_pool(TENANT_A, "factory"), TenantScope(TENANT_A)
        ) as db:
            await db.execute(
                "INSERT INTO panasa.kb_object_tombstones (tenant_id, object_key) VALUES ($1, 'k')",
                TENANT_B,
            )
    # The index API itself is tenant-bound.
    assert await seeded.factory.get_kb(TENANT_A, seeded.kb(TENANT_B)) is None
    assert await seeded.factory.get_document(TENANT_A, seeded.documents["b_open"]) is None
    assert await seeded.factory.delete_document(TENANT_A, seeded.documents["b_open"]) is False


@pytest.mark.parametrize(
    ("principals", "scopes", "expected"),
    [
        (("usr-bob",), (), ("a_open",)),
        (("usr-alice",), (), ("a_open", "a_alice")),
        (("usr-bob",), ("kb:finance",), ("a_open", "a_finance")),
        ((), (), ("a_open",)),
    ],
)
async def test_the_database_alone_enforces_document_acls_for_the_runtime(
    database: ProvisionedDatabase,
    seeded: Seeded,
    principals: tuple[str, ...],
    scopes: tuple[str, ...],
    expected: tuple[str, ...],
) -> None:
    """No application predicate at all: raw SELECT under the runtime role."""
    scope = TenantScope(TENANT_A, principals, scopes)
    async with scoped(await database.tenant_pool(TENANT_A, "runtime"), scope) as db:
        assert await visible_documents(db) == doc_ids(seeded, *expected)


async def test_the_application_alone_enforces_tenant_and_acls(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    """The index's own predicates, through a role that BYPASSES row-level security."""
    bypass = PgKnowledgeIndex(pool=await database.pool("panasa_ops"))
    async with scoped(await database.pool("panasa_ops"), TenantScope(TENANT_A)) as db:
        # Control: this role really bypasses RLS (it sees every tenant and every ACL).
        assert set(seeded.documents.values()) <= await visible_documents(db)
    bob = requester(principal="usr-bob")
    kb_a = seeded.kb(TENANT_A)
    hits = await bypass.vector(bob, kb_a, unit(1, 1, 1, 1), 50)
    allowed_prefix = {f"{kb_a}:{seeded.documents['a_open']}:"}
    assert hits and all(any(ref.startswith(p) for p in allowed_prefix) for ref, _ in hits)
    lexical = await bypass.lexical(bob, kb_a, ["refund", "alice", "finance"], 50)
    assert lexical and all(ref.split(":")[1] == seeded.documents["a_open"] for ref in lexical)
    every_ref = [
        r
        for r, _ in await bypass.vector(
            requester("tenant-b"), seeded.kb(TENANT_B), unit(1, 1, 1, 1), 50
        )
    ]
    assert every_ref and await bypass.load(bob, kb_a, every_ref) == {}


async def test_retrieval_through_the_runtime_index(seeded: Seeded) -> None:
    kb_a = seeded.kb(TENANT_A)
    for who, expected in (
        (requester(principal="usr-bob"), {"a_open"}),
        (requester(principal="usr-alice"), {"a_open", "a_alice"}),
        (requester(scopes=frozenset({"kb:finance"})), {"a_open", "a_finance"}),
        (requester(tenant=TENANT_B), set()),  # tenant B asking for tenant A's KB
    ):
        refs = [r for r, _ in await seeded.runtime.vector(who, kb_a, unit(1, 1, 1, 1), 50)]
        refs += await seeded.runtime.lexical(who, kb_a, ["refund", "alice", "finance"], 50)
        seen = {ref.split(":")[1] for ref in refs}
        assert seen == doc_ids(seeded, *expected)
        loaded = await seeded.runtime.load(who, kb_a, refs)
        assert {v[1] for v in loaded.values()} == doc_ids(seeded, *expected)


# --- connection pool isolation ---------------------------------------------------------------


async def test_a_pooled_connection_never_carries_a_tenant_context(
    database: ProvisionedDatabase, seeded: Seeded
) -> None:
    pool = await create_pool(
        await database.tenant_settings(TENANT_A, "runtime"),
        application_name="pool-test",
        min_size=1,
        max_size=1,
    )
    try:
        async with scoped(pool, TenantScope(TENANT_A, ("usr-alice",))) as db:
            assert await visible_documents(db)
        async with pool.acquire() as raw:
            assert await raw.fetchval("SELECT current_setting('app.tenant_id', true)") in ("", None)
            assert await raw.fetchval("SELECT count(*) FROM panasa.kb_chunks") == 0
        with pytest.raises(RuntimeError):
            async with scoped(pool, TenantScope(TENANT_A, ("usr-alice",))):
                raise RuntimeError("request failed mid-transaction")
        async with pool.acquire() as raw:
            assert await raw.fetchval("SELECT count(*) FROM panasa.kb_chunks") == 0

        async def read(tenant: str) -> set[str]:
            async with scoped(pool, TenantScope(tenant, ("usr-alice",))) as db:
                return {
                    str(r["tenant_id"])
                    for r in await db.fetch("SELECT DISTINCT tenant_id FROM panasa.kb_chunks")
                }

        results = await asyncio.gather(*(read(t) for t in [TENANT_A, TENANT_B] * 20))
        for tenant, seen in zip([TENANT_A, TENANT_B] * 20, results, strict=True):
            # Tenant A's credential: its own rows only; asking for B yields nothing.
            assert seen == ({tenant} if tenant == TENANT_A else set())
    finally:
        await pool.close()


# --- revocation, deletion, concurrency, object storage ----------------------------------------


async def test_revocation_takes_effect_on_the_next_query(
    database: ProvisionedDatabase, tmp_path: Path
) -> None:
    seeded = await seed(database, tmp_path)
    kb_a = seeded.kb(TENANT_A)
    alice = requester(principal="usr-alice")
    refs = [r for r, _ in await seeded.runtime.vector(alice, kb_a, unit(1, 1, 1, 1), 50)]
    alice_refs = [r for r in refs if seeded.documents["a_alice"] in r]
    assert alice_refs
    access = DOCUMENTS["a_alice"][1].__class__(principals=frozenset({"usr-carol"}))
    assert await seeded.factory.set_document_access(TENANT_A, seeded.documents["a_alice"], access)
    assert await seeded.runtime.authorised(alice, kb_a, alice_refs) == set()  # citations drop
    assert await seeded.runtime.load(alice, kb_a, alice_refs) == {}
    carol = requester(principal="usr-carol")
    assert await seeded.runtime.authorised(carol, kb_a, alice_refs) == set(alice_refs)


async def test_deletion_removes_chunks_from_both_indexes_and_the_original(
    database: ProvisionedDatabase, tmp_path: Path
) -> None:
    seeded = await seed(database, tmp_path)
    document_id = seeded.documents["a_open"]
    kb_a = seeded.kb(TENANT_A)
    assert await seeded.factory.document_body(TENANT_A, document_id) is not None
    objects_before = stored_objects(tmp_path)
    assert await seeded.factory.delete_document(TENANT_A, document_id)
    bob = requester(principal="usr-bob")
    refs = [r for r, _ in await seeded.runtime.vector(bob, kb_a, unit(1, 1, 1, 1), 50)]
    refs += await seeded.runtime.lexical(bob, kb_a, ["refund", "receipts"], 50)
    assert all(document_id not in ref for ref in refs)
    assert stored_objects(tmp_path) == objects_before - 1
    async with scoped(await database.tenant_pool(TENANT_A, "factory"), TenantScope(TENANT_A)) as db:
        assert (
            await db.fetchval(
                "SELECT count(*) FROM panasa.kb_chunks WHERE document_id = $1", document_id
            )
            == 0
        )
        assert await db.fetchval("SELECT count(*) FROM panasa.kb_object_tombstones") == 0
        assert (
            await db.fetchval(
                "SELECT object_key FROM panasa.kb_documents WHERE document_id = $1", document_id
            )
            is None
        )


async def test_failed_object_deletion_is_retried_until_confirmed(
    database: ProvisionedDatabase, tmp_path: Path
) -> None:
    seeded = await seed(database, tmp_path)

    class Failing:
        production_ready = False

        async def put(self, *args: Any) -> str:
            raise AssertionError("unused")

        async def get(self, *args: Any) -> bytes | None:
            return None

        async def delete(self, tenant_id: str, key: str) -> None:
            raise OSError("object store unavailable")

    broken = PgKnowledgeIndex(
        pool=await database.tenant_pool(TENANT_A, "factory"), documents=Failing()
    )
    assert await broken.delete_document(TENANT_A, seeded.documents["a_finance"])
    async with scoped(await database.tenant_pool(TENANT_A, "factory"), TenantScope(TENANT_A)) as db:
        row = await db.fetchrow("SELECT object_key, attempts FROM panasa.kb_object_tombstones")
    assert row is not None and row["attempts"] == 1
    assert await seeded.factory.purge_deleted_objects(TENANT_A) == 1
    assert await seeded.store.get(TENANT_A, str(row["object_key"])) is None


async def test_activation_is_atomic_for_concurrent_readers(
    database: ProvisionedDatabase, tmp_path: Path
) -> None:
    seeded = await seed(database, tmp_path)
    kb_a = seeded.kb(TENANT_A)
    bob = requester(principal="usr-bob")
    key = "a_open"
    stop = asyncio.Event()
    torn: list[list[str]] = []
    reads = 0

    async def writer() -> None:
        for round_ in range(15):
            texts = tuple(f"refund version {round_} part {i}" for i in range(3 + round_ % 3))
            await activate(
                seeded.factory, TENANT_A, kb_a, key, DOCUMENTS[key][1], texts, seeded.documents
            )
        stop.set()

    async def reader() -> None:
        nonlocal reads
        while not stop.is_set():
            reads += 1
            refs = [r for r, _ in await seeded.runtime.vector(bob, kb_a, unit(1, 1, 1, 1), 50)]
            versions = {ref.split(":")[2] for ref in refs}
            if len(versions) != 1:
                torn.append(refs)
            await asyncio.sleep(0)

    await asyncio.gather(writer(), reader(), reader(), reader())
    assert reads > 15  # the readers really ran while versions were being replaced
    assert torn == []  # every reader saw exactly one complete version


async def test_object_keys_are_scoped_to_their_tenant(tmp_path: Path) -> None:
    from panasa_rag_engine.adapters import LocalFileDocumentStore

    store = LocalFileDocumentStore(tmp_path)
    key = await store.put(TENANT_A, "doc-0123456789abcdef", 1, b"secret")
    assert await store.get(TENANT_A, key) == b"secret"
    assert await store.get(TENANT_B, key) is None
    await store.delete(TENANT_B, key)
    assert await store.get(TENANT_A, key) == b"secret"
    assert await store.get(TENANT_A, "../../etc/passwd") is None


async def test_negative_control_without_the_policy_the_acl_leaks(tmp_path: Path) -> None:
    """Proves the database-only ACL test detects a missing policy: in a separate database the
    owner drops the restrictive policy and the same raw query then exposes alice's document."""
    from tests.conftest import create_database, drop_database

    db = await create_database()
    try:
        seeded = await seed(db, tmp_path)
        scope = TenantScope(TENANT_A, ("usr-bob",))
        async with scoped(await db.tenant_pool(TENANT_A, "runtime"), scope) as conn:
            assert await visible_documents(conn) == doc_ids(seeded, "a_open")
        owner = await db.connection("panasa_migrator")
        try:
            await owner.execute("DROP POLICY runtime_document_access ON panasa.kb_chunks")
        finally:
            await owner.close()
        async with scoped(await db.tenant_pool(TENANT_A, "runtime"), scope) as conn:
            assert doc_ids(seeded, "a_alice") <= await visible_documents(conn)
    finally:
        await drop_database(db)
