"""Gated migrations 0024 (F3T-D2 recovery identities) and 0025 (K2-F1 trust version floor) on
a DISPOSABLE database (D16-C, 2026-11-12). Privilege evidence: no application role touches the
tables; the runtime writes once, reads unexpired records of its own tenant and retires; the
floor only rises for workloads; only security administration lowers it, with a reason."""

import hashlib
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import pytest
from panasa_runtime_core.contracts import PrincipalType
from panasa_runtime_core.contracts.delegation import InitiatorAuthority
from panasa_runtime_core.contracts.security import SubjectSource
from panasa_runtime_core.testing.builders import make_ctx

from panasa_providers_postgres.migrations import GATED, bundled, migrate, routine, verify_schema
from panasa_providers_postgres.pools import ResolvedTenantPools, tenant_tx
from panasa_providers_postgres.recovery_identity import (
    PgRecoveryIdentityStore,
    PgTrustFloorStore,
)
from tests.conftest import (
    ProvisionedDatabase,
    create_database,
    drop_database,
    security_admin,
)
from tests.test_runtime_stores import tenant_pools

CTX = make_ctx(tenant_id="tenant-rid")
OTHER = make_ctx(tenant_id="tenant-rid-b")
RUN = "run-" + "a" * 32
HASH = "sha256:" + "b" * 64
SCOPES = hashlib.sha256(b"agent:invoke").hexdigest()
GATES = {"run_recovery_identities", "trust_version_floor"}


def alice(**overrides: Any) -> InitiatorAuthority:
    data: dict[str, Any] = {
        "principal_type": PrincipalType.JWT,
        "principal_id": "user-alice",
        "subject_id": "alice",
        "subject_source": SubjectSource.AUTHENTICATED,
        "max_risk": "MEDIUM",
    }
    data.update(overrides)
    return InitiatorAuthority.model_validate(data)


@pytest.fixture(scope="module")
async def activated() -> AsyncIterator[ProvisionedDatabase]:
    db = await create_database()  # the routine schema
    migrator = await db.connection("panasa_migrator")
    try:
        assert await migrate(migrator, activate=GATES) == [24, 25]
        assert await verify_schema(migrator) == 25
    finally:
        await migrator.close()
    yield db
    await drop_database(db)


@pytest.fixture
async def runtime(activated: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    pools = tenant_pools(activated)
    yield pools
    await pools.close()


async def record(store: PgRecoveryIdentityStore, ctx: Any = CTX, **kw: Any) -> bool:
    params: dict[str, Any] = {
        "initiator": alice(),
        "agent_version": 3,
        "definition_hash": HASH,
        "scope_digest": SCOPES,
    }
    params.update(kw)
    run = params.pop("run_id", RUN)
    return await store.record(ctx, run, **params)


async def superuser(db: ProvisionedDatabase, sql: str, *args: Any) -> Any:
    connection = await db.connection("postgres")
    try:
        return await connection.execute(sql, *args)
    finally:
        await connection.close()


# --- the gates ---------------------------------------------------------------------------


def test_both_migrations_are_bundled_gated_and_pinned() -> None:
    for version, name in ((24, "run_recovery_identities"), (25, "trust_version_floor")):
        [migration] = [m for m in bundled() if m.version == version]
        assert (migration.name, migration.sha256) == GATED[version] and migration.name == name
        assert version not in [m.version for m in routine()]  # never applied routinely


async def test_a_routine_database_is_unchanged_and_still_accepted(
    database: ProvisionedDatabase,
) -> None:
    migrator = await database.connection("panasa_migrator")
    try:
        assert await migrate(migrator) == []
        assert await verify_schema(migrator) == 23  # 0024/0025 not activated: accepted
        exists = await migrator.fetchval(
            "SELECT to_regclass('panasa.run_recovery_identities') IS NOT NULL"
        )
        assert exists is False
    finally:
        await migrator.close()


# --- recovery identities -------------------------------------------------------------------


async def test_the_runtime_has_no_table_privilege_at_all(
    activated: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    for sql in (
        "SELECT * FROM panasa.run_recovery_identities",
        "DELETE FROM panasa.run_recovery_identities",
        "UPDATE panasa.run_recovery_identities SET principal_id = 'x'",
        "INSERT INTO panasa.run_recovery_identities (tenant_id) VALUES ('tenant-rid')",
        "SELECT * FROM panasa.trust_version_floors",
        "UPDATE panasa.trust_version_floors SET floor_version = 0",
    ):
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            async with tenant_tx(runtime, CTX.tenant_id) as db:
                await db.execute(sql)


async def test_written_once_never_modified(runtime: ResolvedTenantPools) -> None:
    store = PgRecoveryIdentityStore(runtime)
    run = "run-" + "1" * 32
    assert await record(store, run_id=run)
    assert await record(store, run_id=run)  # identical: an ambiguous-commit retry
    assert not await record(store, run_id=run, initiator=alice(principal_id="user-mallory"))
    assert not await record(store, run_id=run, initiator=alice(max_risk="HIGH"))  # no escalation
    assert not await record(store, run_id=run, agent_version=4)
    stored = await store.read(CTX, run)
    assert stored is not None
    assert (stored.initiator.principal_id, stored.initiator.max_risk, stored.agent_version) == (
        "user-alice",
        "MEDIUM",
        3,
    )


async def test_expiry_is_enforced_at_read_time_and_pruned(
    activated: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    run = "run-" + "2" * 32
    assert await record(store, run_id=run)
    await superuser(
        activated,
        "UPDATE panasa.run_recovery_identities SET created_at = clock_timestamp() - "
        "interval '2 hours', expires_at = clock_timestamp() - interval '1 second' "
        "WHERE run_id = $1",
        run,
    )
    assert await store.read(CTX, run) is None  # expired: never returned
    assert await store.prune(CTX) >= 1


async def test_retired_when_the_run_terminates(runtime: ResolvedTenantPools) -> None:
    store = PgRecoveryIdentityStore(runtime)
    run = "run-" + "3" * 32
    assert await record(store, run_id=run)
    await store.retire(CTX, run)
    await store.retire(CTX, run)  # idempotent
    assert await store.read(CTX, run) is None


async def test_another_tenant_never_sees_or_retires_a_record(
    runtime: ResolvedTenantPools,
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    run = "run-" + "4" * 32
    assert await record(store, run_id=run)
    other = make_ctx(tenant_id=OTHER.tenant_id, agent_id=CTX.agent_id)
    assert await store.read(other, run) is None
    await store.retire(other, run)  # affects only tenant B's (absent) row
    assert await store.read(CTX, run) is not None
    assert await record(store, other, run_id=run, initiator=alice(principal_id="user-b"))
    assert (await store.read(CTX, run)).initiator.principal_id == "user-alice"  # type: ignore[union-attr]


async def test_another_agent_of_the_same_tenant_never_sees_the_record(
    runtime: ResolvedTenantPools,
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    run = "run-" + "5" * 32
    assert await record(store, run_id=run)
    assert await store.read(make_ctx(tenant_id=CTX.tenant_id, agent_id="agent-other"), run) is None


@pytest.mark.parametrize(
    "kw",
    [
        {"initiator": alice(principal_id="x" * 129)},
        {"definition_hash": "not-a-hash"},
        {"scope_digest": "eyJhbGciOiJIUzI1NiJ9.token"},  # a token never fits any column
        {"run_id": "run-not-a-run-id"},
    ],
)
async def test_values_that_are_not_identifiers_are_refused(
    runtime: ResolvedTenantPools, kw: dict[str, Any]
) -> None:
    with pytest.raises((asyncpg.CheckViolationError, ValueError)):
        await record(PgRecoveryIdentityStore(runtime), **kw)


async def test_no_column_can_hold_a_credential(activated: ProvisionedDatabase) -> None:
    connection = await activated.connection("postgres")
    try:
        columns = {
            r["column_name"]
            for r in await connection.fetch(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'panasa' AND table_name = 'run_recovery_identities'"
            )
        }
    finally:
        await connection.close()
    assert not any(w in c for c in columns for w in ("token", "secret", "credential", "password"))


async def test_the_lifetime_is_bounded() -> None:
    with pytest.raises(ValueError):
        PgRecoveryIdentityStore(None, ttl_seconds=86401)  # type: ignore[arg-type]


# --- the trust version floor ---------------------------------------------------------------


def digest(n: int) -> str:
    return hashlib.sha256(str(n).encode()).hexdigest()


async def test_the_floor_only_rises_for_workloads(runtime: ResolvedTenantPools) -> None:
    floors = PgTrustFloorStore(runtime)
    tenant, env = CTX.tenant_id, "production"
    assert await floors.read(tenant, env) == 0
    assert await floors.raise_to(tenant, env, 5, digest(5)) == "raised"
    assert await floors.raise_to(tenant, env, 5, digest(5)) == "unchanged"
    assert await floors.raise_to(tenant, env, 5, digest(55)) == "conflict"
    assert await floors.raise_to(tenant, env, 3, digest(3)) == "below_floor"
    assert await floors.read(tenant, env) == 5
    assert await floors.read(tenant, "development") == 0  # per environment


async def test_floors_are_tenant_isolated(runtime: ResolvedTenantPools) -> None:
    floors = PgTrustFloorStore(runtime)
    assert await floors.raise_to("tenant-rid-c", "production", 9, digest(9)) == "raised"
    assert await floors.read("tenant-rid-d", "production") == 0


async def test_a_version_beyond_bigint_can_never_be_recorded(runtime: ResolvedTenantPools) -> None:
    with pytest.raises((OverflowError, asyncpg.DataError, asyncpg.NumericValueOutOfRangeError)):
        await PgTrustFloorStore(runtime).raise_to("tenant-rid-e", "production", 2**63, digest(1))


async def test_only_security_administration_lowers_the_floor_with_a_reason(
    activated: ProvisionedDatabase, runtime: ResolvedTenantPools
) -> None:
    floors = PgTrustFloorStore(runtime)
    tenant = "tenant-rid-f"
    await floors.raise_to(tenant, "production", 1_000_000_000, digest(10**9))  # forged-high
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        async with tenant_tx(runtime, tenant) as db:
            await db.execute(
                "SELECT panasa.reset_trust_floor($1, 'production', 0, 'not allowed here')", tenant
            )
    with pytest.raises(asyncpg.RaiseError):  # a reason is mandatory
        await security_admin(
            activated, "SELECT panasa.reset_trust_floor($1, 'production', 6, 'short')", tenant
        )
    await security_admin(
        activated,
        "SELECT panasa.reset_trust_floor($1, 'production', 6, "
        "'trust root compromised: forged version 1e9 raised')",
        tenant,
    )
    assert await floors.read(tenant, "production") == 6
    assert await floors.raise_to(tenant, "production", 7, digest(7)) == "raised"
    connection = await activated.connection("panasa_secadmin_login")
    try:
        history = await connection.fetch(
            "SELECT action, to_version, reason FROM panasa.trust_version_floor_history "
            "WHERE tenant_id = $1 ORDER BY changed_at",
            tenant,
        )
    finally:
        await connection.close()
    assert [(h["action"], h["to_version"]) for h in history] == [
        ("raised", 1_000_000_000),
        ("reset", 6),
        ("raised", 7),
    ]
    assert "compromised" in history[1]["reason"]


async def test_the_decision_authority_reads_and_raises_the_floor(
    activated: ProvisionedDatabase,
) -> None:
    pools = tenant_pools(activated, "decider")
    try:
        floors = PgTrustFloorStore(pools)
        assert await floors.raise_to("tenant-rid-g", "production", 2, digest(2)) == "raised"
        assert await floors.read("tenant-rid-g", "production") == 2
    finally:
        await pools.close()
