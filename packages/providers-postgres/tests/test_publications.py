"""D16F-F2-R3 (D-R3-5, AR-1120-1): gated migration 0027, the authoritative desired agent
versions, on a DISPOSABLE database only.

Proven: a routine run never applies it; only the Factory publishes and changes intent; pins
are immutable; every change advances the generation by one and a stale update changes nothing
(optimistic concurrency, also under real concurrency); every change is an append-only event;
a tenant runtime reads its own tenant's intent and reports status but can never publish,
change intent or read history; tenants never see each other's rows."""

import asyncio
from collections.abc import AsyncIterator

import asyncpg
import pytest

from panasa_providers_postgres.connection import TenantScope, scoped
from panasa_providers_postgres.migrations import GATED, bundled, migrate, routine, verify_schema
from panasa_providers_postgres.pools import StaticTenantPools
from panasa_providers_postgres.publications import (
    PgPublicationStore,
    PublicationConflictError,
    PublicationError,
    PublicationNotFoundError,
    StalePublicationError,
)
from tests.conftest import ProvisionedDatabase, create_database, drop_database

GATE = "agent_publications"
A, B = "tenant-pub-a", "tenant-pub-b"
HASH_1 = "sha256:" + "1" * 64
HASH_2 = "sha256:" + "2" * 64
CATALOG = "sha256:" + "c" * 64


def test_0027_is_bundled_gated_and_pinned() -> None:
    [publications] = [m for m in bundled() if m.version == 27]
    assert (publications.name, publications.sha256) == GATED[27]
    assert publications.name == GATE
    assert 27 not in [m.version for m in routine()]


@pytest.fixture(scope="module")
async def db() -> AsyncIterator[ProvisionedDatabase]:
    database = await create_database()  # routine run only
    migrator = await database.connection("panasa_migrator")
    try:
        assert await migrate(migrator) == []  # routine: 0027 is never applied
        assert await migrator.fetchval("SELECT to_regclass('panasa.agent_publications')") is None
        assert await migrate(migrator, activate={GATE}) == [27]
        assert await verify_schema(migrator) == 27
    finally:
        await migrator.close()
    try:
        yield database
    finally:
        await drop_database(database)


async def _store(db: ProvisionedDatabase, tenant: str, workload: str) -> PgPublicationStore:
    settings = await db.tenant_settings(tenant, workload)  # type: ignore[arg-type]
    return PgPublicationStore(StaticTenantPools({tenant: settings}, application_name="test"))


async def _publish(store: PgPublicationStore, tenant: str, agent: str, version: int = 1) -> int:
    published = await store.publish(
        tenant,
        agent,
        version,
        definition_hash=HASH_1 if version == 1 else HASH_2,
        catalog_hash=CATALOG,
        role="standard",
        actor="usr-dev",
        reason="deploy",
    )
    return published.generation


async def test_publish_change_and_history(db: ProvisionedDatabase) -> None:
    factory = await _store(db, A, "factory")
    published = await factory.publish(
        A,
        "payments",
        1,
        definition_hash=HASH_1,
        catalog_hash=CATALOG,
        role="standard",
        approved_orchestrators=["coordinator@2"],
        actor="usr-dev",
        reason="deploy v1",
    )
    assert (published.desired, published.generation) == ("active", 1)
    assert published.approved_orchestrators == ("coordinator@2",)
    # republishing the same pin is idempotent; another pin for the version is refused
    again = await factory.publish(
        A,
        "payments",
        1,
        definition_hash=HASH_1,
        catalog_hash=CATALOG,
        role="standard",
        actor="usr-dev",
        reason="retry",
    )
    assert again.generation == 1
    with pytest.raises(PublicationConflictError):
        await factory.publish(
            A,
            "payments",
            1,
            definition_hash=HASH_2,
            catalog_hash=CATALOG,
            role="standard",
            actor="usr-dev",
            reason="tamper",
        )
    retired = await factory.change(
        A,
        "payments",
        1,
        expected_generation=1,
        desired="inactive",
        actor="usr-admin",
        reason="rollback",
    )
    assert (retired.desired, retired.generation, retired.changed_by) == (
        "inactive",
        2,
        "usr-admin",
    )
    pins = await factory.change(
        A,
        "payments",
        1,
        expected_generation=2,
        approved_orchestrators=[],
        actor="usr-admin",
        reason="orchestrator retired",
    )
    assert (pins.generation, pins.approved_orchestrators) == (3, ())
    history = await factory.events(A, "payments")
    assert [(e["change"], e["generation"], e["new_value"]) for e in history] == [
        ("published", 1, "active"),
        ("desired", 2, "inactive"),
        ("approved_orchestrators", 3, "-"),
    ]
    assert history[1]["old_value"] == "active" and history[1]["reason"] == "rollback"


async def test_a_stale_update_changes_nothing(db: ProvisionedDatabase) -> None:
    factory = await _store(db, A, "factory")
    await _publish(factory, A, "orders")
    await factory.change(
        A, "orders", 1, expected_generation=1, desired="inactive", actor="a", reason="r"
    )
    with pytest.raises(StalePublicationError):  # a deployer that read generation 1
        await factory.change(
            A, "orders", 1, expected_generation=1, desired="active", actor="b", reason="r"
        )
    row = await factory.get(A, "orders", 1)
    assert row is not None and (row.desired, row.generation, row.changed_by) == (
        "inactive",
        2,
        "a",
    )
    with pytest.raises(PublicationNotFoundError):
        await factory.change(
            A, "missing", 1, expected_generation=1, desired="active", actor="a", reason="r"
        )


async def test_concurrent_changes_have_exactly_one_winner(db: ProvisionedDatabase) -> None:
    factory = await _store(db, A, "factory")
    await _publish(factory, A, "billing")

    async def attempt(desired: str) -> str:
        try:
            await factory.change(
                A,
                "billing",
                1,
                expected_generation=1,
                desired=desired,  # type: ignore[arg-type]
                actor=desired,
                reason="race",
            )
        except StalePublicationError:
            return "stale"
        return "won"

    results = await asyncio.gather(*(attempt(d) for d in ("inactive", "active") * 4))
    assert results.count("won") == 1 and results.count("stale") == 7
    row = await factory.get(A, "billing", 1)
    assert row is not None and row.generation == 2


async def test_pins_and_history_are_immutable_even_with_direct_sql(
    db: ProvisionedDatabase,
) -> None:
    factory = await _store(db, A, "factory")
    await _publish(factory, A, "refunds")
    pool = await db.tenant_pool(A, "factory")
    for sql in (
        "UPDATE panasa.agent_publications SET definition_hash = '" + HASH_2 + "'",
        "UPDATE panasa.agent_publications SET role = 'orchestrator'",
        "DELETE FROM panasa.agent_publications",
        "UPDATE panasa.agent_publication_events SET reason = 'rewritten'",
        "DELETE FROM panasa.agent_publication_events",
        "UPDATE panasa.agent_publications SET desired = 'inactive', generation = 9",
    ):
        with pytest.raises(asyncpg.PostgresError):
            async with scoped(pool, TenantScope(A)) as connection:
                await connection.execute(sql + " WHERE tenant_id = $1", A)


async def test_the_runtime_reads_and_reports_but_never_publishes(db: ProvisionedDatabase) -> None:
    factory = await _store(db, A, "factory")
    runtime = await _store(db, A, "runtime")
    await _publish(factory, A, "ledger")
    [*_, ledger] = [p for p in await runtime.desired_versions(A) if p.agent_id == "ledger"]
    assert (ledger.desired, ledger.definition_hash) == ("active", HASH_1)
    await runtime.report(A, "ledger", 1, generation=1, state="serving", instance_id="ins-1")
    await runtime.report(A, "ledger", 1, generation=1, state="refused", reason="x" * 400)
    observed = await factory.observed(A, "ledger", 1)
    assert observed is not None and (observed.state, len(observed.reason or "")) == (
        "refused",
        256,
    )
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # unauthorised publishing
        await _publish(runtime, A, "rogue")
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # cannot change intent
        await runtime.change(
            A, "ledger", 1, expected_generation=1, desired="inactive", actor="rt", reason="r"
        )
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # cannot read the history
        await runtime.events(A, "ledger")
    with pytest.raises(PublicationError, match="state_invalid"):
        await runtime.report(A, "ledger", 1, generation=1, state="active")  # type: ignore[arg-type]


async def test_tenants_never_see_or_publish_for_each_other(db: ProvisionedDatabase) -> None:
    factory_a = await _store(db, A, "factory")
    factory_b = await _store(db, B, "factory")
    await _publish(factory_a, A, "secret-agent")
    assert all(p.tenant_id == B for p in await factory_b.desired_versions(B))
    assert await factory_b.get(B, "secret-agent", 1) is None
    pool_b = await db.tenant_pool(B, "factory")
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # B's login, A's rows
        async with scoped(pool_b, TenantScope(B)) as connection:
            await connection.execute(
                "INSERT INTO panasa.agent_publications (tenant_id, agent_id, version, "
                "definition_hash, role, desired, published_by, changed_by) VALUES "
                "($1, 'x', 1, $2, 'standard', 'active', 'b', 'b')",
                A,
                HASH_1,
            )
    async with scoped(pool_b, TenantScope(A)) as connection:  # B's login in A's context
        seen = await connection.fetch("SELECT agent_id FROM panasa.agent_publications")
    assert seen == []


async def test_invalid_input_is_refused_before_the_database(db: ProvisionedDatabase) -> None:
    factory = await _store(db, A, "factory")
    with pytest.raises(PublicationError, match="hash_invalid"):
        await factory.publish(
            A, "x", 1, definition_hash="md5:1", catalog_hash=None, role="standard", actor="a",
            reason="r",
        )  # fmt: skip
    with pytest.raises(PublicationError, match="approved_orchestrator_invalid"):
        await factory.publish(
            A, "x", 1, definition_hash=HASH_1, catalog_hash=None, role="standard",
            approved_orchestrators=["../x@1"], actor="a", reason="r",
        )  # fmt: skip
