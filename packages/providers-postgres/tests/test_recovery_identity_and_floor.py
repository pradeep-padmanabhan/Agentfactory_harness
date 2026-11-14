"""Gated migrations 0024 (F3T-D2 recovery identities) and 0025 (K2-F1 trust version floor) on
a DISPOSABLE database (D16-C, 2026-11-12; revised 2026-11-13). Privilege evidence:

* no application role touches the tables; the runtime writes once (original scopes checked
  against their digest), reads unexpired records of its own tenant, retires and prunes, with
  audit evidence in the same transaction;
* workloads only READ the floor; a separately registered trust-update login is the only
  principal that raises it, for its one tenant and environment, never with a revoked root;
* security administration resets only through two different administrators, with a reason,
  irreversible root revocations and append-only history, leaving the floor awaiting a new
  document."""

import asyncio
import hashlib
import secrets
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import pytest
from panasa_runtime_core.contracts import PrincipalType
from panasa_runtime_core.contracts.delegation import InitiatorAuthority
from panasa_runtime_core.contracts.security import SubjectSource
from panasa_runtime_core.testing.builders import make_ctx

from panasa_providers_postgres.audit_stores import PgAuditSink
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import GATED, bundled, migrate, routine, verify_schema
from panasa_providers_postgres.pools import ResolvedTenantPools, tenant_tx
from panasa_providers_postgres.recovery_identity import (
    PgRecoveryIdentityStore,
    PgTrustFloorReader,
    PgTrustUpdater,
    scope_digest,
)
from tests.conftest import (
    ProvisionedDatabase,
    create_database,
    drop_database,
    role_settings,
)
from tests.test_runtime_stores import tenant_pools

CTX = make_ctx(tenant_id="tenant-rid")
OTHER = make_ctx(tenant_id="tenant-rid-b")
RUN = "run-" + "a" * 32
HASH = "sha256:" + "b" * 64
SCOPES = ("agent:invoke", "kyc:approve")
GATES = {"run_recovery_identities", "trust_version_floor"}
ENV = "production"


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


class Logins:
    """Test-only cluster logins (a second security administrator, trust-update principals),
    created by the bootstrap superuser and always dropped (after the disposable database)."""

    def __init__(self, db: ProvisionedDatabase) -> None:
        self.db = db
        self.created: list[str] = []

    async def create(self, prefix: str, *groups: str) -> tuple[str, str]:
        role = f"panasa_test_{prefix}_{secrets.token_hex(4)}"
        password = secrets.token_hex(24)
        admin = await connect(role_settings("postgres", "panasa"), application_name="test-roles")
        try:
            in_role = f" IN ROLE {', '.join(groups)}" if groups else ""
            await admin.execute(f"CREATE ROLE {role} LOGIN PASSWORD '{password}'{in_role}")
        finally:
            await admin.close()
        self.created.append(role)
        return role, password

    def settings(self, role: str, password: str) -> Any:
        return self.db.settings("panasa_ops").with_user(role, password)

    async def drop(self) -> None:
        admin = await connect(role_settings("postgres", "panasa"), application_name="test-roles")
        try:
            for role in self.created:
                await admin.execute(f"DROP ROLE IF EXISTS {role}")
        finally:
            await admin.close()


@pytest.fixture(scope="module")
async def env() -> AsyncIterator[tuple[ProvisionedDatabase, Logins]]:
    db = await create_database()  # the routine schema
    migrator = await db.connection("panasa_migrator")
    try:
        assert await migrate(migrator, activate=GATES) == [24, 25]
        assert await verify_schema(migrator) == 25
    finally:
        await migrator.close()
    logins = Logins(db)
    try:
        yield db, logins
    finally:
        await drop_database(db)
        await logins.drop()


@pytest.fixture
async def runtime(env: tuple[ProvisionedDatabase, Logins]) -> AsyncIterator[ResolvedTenantPools]:
    pools = tenant_pools(env[0])
    yield pools
    await pools.close()


async def record(store: PgRecoveryIdentityStore, ctx: Any = CTX, **kw: Any) -> bool:
    scopes = kw.pop("original_scopes", SCOPES)
    params: dict[str, Any] = {
        "initiator": alice(),
        "agent_version": 3,
        "definition_hash": HASH,
        "original_scopes": scopes,
        "scope_digest": kw.pop("scope_digest", scope_digest(scopes)),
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


def run_id(n: int) -> str:
    return "run-" + f"{n:032x}"


async def expire(db: ProvisionedDatabase, run: str) -> None:
    await superuser(
        db,
        "UPDATE panasa.run_recovery_identities SET created_at = clock_timestamp() - "
        "interval '2 hours', expires_at = clock_timestamp() - interval '1 second' "
        "WHERE run_id = $1",
        run,
    )


# --- the gates ---------------------------------------------------------------------------


def test_both_migrations_are_bundled_gated_and_pinned() -> None:
    for version, name in ((24, "run_recovery_identities"), (25, "trust_version_floor")):
        [migration] = [m for m in bundled() if m.version == version]
        assert (migration.name, migration.sha256) == GATED[version] and migration.name == name
        assert version not in [m.version for m in routine()]


async def test_a_routine_database_is_unchanged_and_still_accepted(
    database: ProvisionedDatabase,
) -> None:
    migrator = await database.connection("panasa_migrator")
    try:
        assert await migrate(migrator) == []
        assert await verify_schema(migrator) == 23
        assert not await migrator.fetchval(
            "SELECT to_regclass('panasa.run_recovery_identities') IS NOT NULL"
        )
    finally:
        await migrator.close()


# --- recovery identities -------------------------------------------------------------------


async def test_the_runtime_has_no_table_privilege_at_all(runtime: ResolvedTenantPools) -> None:
    for sql in (
        "SELECT * FROM panasa.run_recovery_identities",
        "DELETE FROM panasa.run_recovery_identities",
        "UPDATE panasa.run_recovery_identities SET principal_id = 'x'",
        "SELECT * FROM panasa.trust_version_floors",
        "UPDATE panasa.trust_version_floors SET floor_version = 0",
        "DELETE FROM panasa.trust_root_revocations",
        "SELECT * FROM panasa.trust_updaters",
        "DELETE FROM panasa.run_recovery_tombstones",
    ):
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            async with tenant_tx(runtime, CTX.tenant_id) as db:
                await db.execute(sql)


async def test_written_once_with_verified_original_scopes(runtime: ResolvedTenantPools) -> None:
    store = PgRecoveryIdentityStore(runtime)
    run = run_id(1)
    assert await record(store, run_id=run)
    assert await record(store, run_id=run)  # identical: an ambiguous-commit retry
    assert not await record(store, run_id=run, initiator=alice(principal_id="user-mallory"))
    assert not await record(store, run_id=run, original_scopes=(*SCOPES, "admin:all"))
    stored = await store.read(CTX, run)
    assert stored is not None
    assert stored.original_scopes == frozenset(SCOPES) and stored.agent_version == 3


async def test_scopes_must_match_their_digest_and_be_identifiers(
    runtime: ResolvedTenantPools,
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    with pytest.raises(asyncpg.RaiseError, match="scope digest"):
        await record(store, run_id=run_id(2), scope_digest="0" * 64)
    with pytest.raises(asyncpg.RaiseError, match="authorisation identifier"):
        await record(store, run_id=run_id(3), original_scopes=("Bearer eyJhbGciOi.x y",))


async def test_expiry_is_enforced_at_read_time(
    env: tuple[ProvisionedDatabase, Logins], runtime: ResolvedTenantPools
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    run = run_id(4)
    assert await record(store, run_id=run)
    await expire(env[0], run)
    assert await store.read(CTX, run) is None


async def test_retirement_is_audited_and_the_run_can_never_be_recovered_again(
    runtime: ResolvedTenantPools,
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    run = run_id(5)
    assert await record(store, run_id=run)
    await store.retire(CTX, run)
    await store.retire(CTX, run)  # idempotent
    assert await store.read(CTX, run) is None
    assert not await record(store, run_id=run)  # tombstone: never recorded again, by anyone
    assert await store.read(CTX, run) is None
    events = [e for e in await PgAuditSink(runtime).events(CTX.tenant_id) if e.get("run_id") == run]
    assert [e["event_type"] for e in events] == ["run.recovery_identity.retired"]
    assert "alice" not in str(events) and "kyc:approve" not in str(events)  # ids only


async def test_cleanup_removes_only_expired_rows_in_audited_batches(
    env: tuple[ProvisionedDatabase, Logins], runtime: ResolvedTenantPools
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    tenant = make_ctx(tenant_id="tenant-rid-clean")
    live, expired = run_id(10), [run_id(11), run_id(12), run_id(13)]
    for run in (live, *expired):
        assert await record(store, tenant, run_id=run)
    for run in expired:
        await expire(env[0], run)
    assert await store.prune(tenant, limit=1) == 1  # bounded batch
    assert await store.prune_all(tenant, limit=1) == 2
    assert await store.prune_all(tenant) == 0  # idempotent rerun
    assert await store.read(tenant, live) is not None  # an unexpired record is never removed
    events = await PgAuditSink(runtime).events(tenant.tenant_id)
    pruned = sorted(
        e["run_id"] for e in events if e["event_type"] == "run.recovery_identity.expired"
    )
    assert pruned == sorted(expired)


async def test_an_interrupted_cleanup_loses_nothing_and_a_rerun_finishes(
    env: tuple[ProvisionedDatabase, Logins], runtime: ResolvedTenantPools
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    tenant = make_ctx(tenant_id="tenant-rid-crash")
    run = run_id(20)
    assert await record(store, tenant, run_id=run)
    await expire(env[0], run)

    class WorkerDiedError(Exception):
        pass

    with pytest.raises(WorkerDiedError):
        async with tenant_tx(runtime, tenant.tenant_id) as db:
            assert await db.fetchval("SELECT panasa.prune_recovery_identities(10)") == 1
            raise WorkerDiedError()  # the worker dies before COMMIT: rolled back, no event
    events = await PgAuditSink(runtime).events(tenant.tenant_id)
    assert not [e for e in events if e.get("run_id") == run]
    assert await store.prune_all(tenant) == 1  # the next worker finishes it, exactly once
    events = await PgAuditSink(runtime).events(tenant.tenant_id)
    assert len([e for e in events if e.get("run_id") == run]) == 1


async def test_concurrent_cleanup_workers_never_double_delete(
    env: tuple[ProvisionedDatabase, Logins], runtime: ResolvedTenantPools
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    tenant = make_ctx(tenant_id="tenant-rid-race")
    runs = [run_id(30 + i) for i in range(6)]
    for run in runs:
        assert await record(store, tenant, run_id=run)
        await expire(env[0], run)
    results = await asyncio.gather(*(store.prune_all(tenant, limit=2) for _ in range(3)))
    assert sum(results) == len(runs)
    events = await PgAuditSink(runtime).events(tenant.tenant_id)
    assert sorted(e["run_id"] for e in events if e["event_type"].endswith(".expired")) == runs


async def test_cleanup_and_records_are_tenant_isolated(
    env: tuple[ProvisionedDatabase, Logins], runtime: ResolvedTenantPools
) -> None:
    store = PgRecoveryIdentityStore(runtime)
    run = run_id(40)
    assert await record(store, run_id=run)
    await expire(env[0], run)
    other = make_ctx(tenant_id=OTHER.tenant_id, agent_id=CTX.agent_id)
    assert await store.prune_all(other) == 0  # tenant B cannot remove tenant A's rows
    await store.retire(other, run)
    assert await store.read(make_ctx(tenant_id=CTX.tenant_id, agent_id="agent-other"), run) is None
    assert await store.prune_all(CTX) >= 1


async def test_no_column_can_hold_a_credential(env: tuple[ProvisionedDatabase, Logins]) -> None:
    connection = await env[0].connection("postgres")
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


# --- the trust version floor: privilege separation -------------------------------------------


def digest(n: int) -> str:
    return hashlib.sha256(str(n).encode()).hexdigest()


async def updater(
    env: tuple[ProvisionedDatabase, Logins], tenant: str
) -> tuple[str, PgTrustUpdater]:
    db, logins = env
    role, password = await logins.create("trustupd")
    # Provisioning (infrastructure, not a migration): CONNECT on the customer database is the
    # trust-update login's ONLY database-level privilege (E-1 removed it from PUBLIC).
    await superuser(db, f'GRANT CONNECT ON DATABASE "{db.name}" TO {role}')
    await as_settings(
        await admin(env, tenant),
        "SELECT panasa.register_trust_updater($1, $2, $3)",
        role,
        tenant,
        ENV,
    )
    return role, PgTrustUpdater(logins.settings(role, password))


async def executable(db: ProvisionedDatabase, role: str) -> set[str]:
    """Every panasa function the login can EXECUTE (effective, inherited grants included)."""
    connection = await db.connection("postgres")
    try:
        rows = await connection.fetch(
            "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = 'panasa' AND has_function_privilege($1, p.oid, 'EXECUTE')",
            role,
        )
    finally:
        await connection.close()
    return {str(r["proname"]) for r in rows}


async def table_privileges(db: ProvisionedDatabase, role: str) -> set[tuple[str, str]]:
    connection = await db.connection("postgres")
    try:
        rows = await connection.fetch(
            "SELECT c.relname, p.priv FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE']) AS p(priv) "
            "WHERE n.nspname = 'panasa' AND c.relkind = 'r' "
            "AND has_table_privilege($1, c.oid, p.priv)",
            role,
        )
    finally:
        await connection.close()
    return {(str(r["relname"]), str(r["priv"])) for r in rows}


async def test_workloads_can_only_read_the_floor(
    env: tuple[ProvisionedDatabase, Logins], runtime: ResolvedTenantPools
) -> None:
    db = env[0]
    for workload in ("runtime", "decider"):
        credential = await db.tenant("tenant-rid-w", workload)  # type: ignore[arg-type]
        functions = await executable(db, credential.role)
        assert "trust_floor_state" in functions
        assert not functions & {
            "raise_trust_floor",
            "register_trust_updater",
            "request_trust_floor_reset",
            "approve_trust_floor_reset",
            "trust_updater_view",
        }
        assert not {t for t, _ in await table_privileges(db, credential.role)} & {
            "trust_version_floors",
            "trust_version_floor_history",
            "trust_updaters",
            "trust_root_revocations",
            "trust_floor_reset_requests",
        }
    state = await PgTrustFloorReader(runtime).state("tenant-rid-w", ENV)
    assert (state.floor_version, state.state, state.revoked_roots) == (0, "normal", frozenset())
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        async with tenant_tx(runtime, "tenant-rid-w") as conn:
            await conn.execute(
                "SELECT panasa.raise_trust_floor('tenant-rid-w', 'production', 9, $1, 'r')",
                digest(9),
            )


async def test_the_trust_update_principal_is_narrow(
    env: tuple[ProvisionedDatabase, Logins],
) -> None:
    db = env[0]
    role, upd = await updater(env, "tenant-rid-u")
    functions = await executable(db, role)
    allowed = {"raise_trust_floor", "trust_updater_view"}
    assert allowed <= functions
    forbidden = {
        "register_trust_updater",
        "request_trust_floor_reset",
        "approve_trust_floor_reset",
        "trust_floor_state",
        "register_signing_key",
        "revoke_signing_key",
        "append_audit_event",
        "record_recovery_identity",
        "prune_recovery_identities",
    }
    assert not functions & forbidden, functions & forbidden
    assert await table_privileges(db, role) == set()  # no table, no signing key, no trust anchor
    assert await upd.raise_to("tenant-rid-u", ENV, 5, digest(5), "root-1") == "raised"
    assert await upd.raise_to("tenant-rid-u", ENV, 5, digest(5), "root-1") == "unchanged"
    assert await upd.raise_to("tenant-rid-u", ENV, 5, digest(55), "root-1") == "conflict"
    assert await upd.raise_to("tenant-rid-u", ENV, 3, digest(3), "root-1") == "below_floor"
    with pytest.raises(asyncpg.RaiseError, match="scope"):
        await upd.raise_to("tenant-rid-other", ENV, 9, digest(9), "root-1")  # cross-tenant
    with pytest.raises(asyncpg.RaiseError, match="scope"):
        await upd.raise_to("tenant-rid-u", "development", 9, digest(9), "root-1")
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # it can never lower or reset
        connection = await connect(upd._settings, application_name="t")
        try:
            await connection.execute(
                "SELECT panasa.request_trust_floor_reset('tenant-rid-u', 'production', 0, "
                "'operational', '{}', 'trying to lower the floor')"
            )
        finally:
            await connection.close()


async def test_only_plain_unprivileged_logins_can_become_trust_updaters(
    env: tuple[ProvisionedDatabase, Logins], runtime: ResolvedTenantPools
) -> None:
    db, logins = env
    member, _ = await logins.create("trustupd_inherits", "panasa_runtime")  # an inherited grant
    registrar = await admin(env, "tenant-rid-x")
    with pytest.raises(asyncpg.RaiseError, match="no other workload role"):
        await as_settings(
            registrar,
            "SELECT panasa.register_trust_updater($1, 'tenant-rid-x', 'production')",
            member,
        )
    tenant_login = (await db.tenant("tenant-rid-x", "runtime")).role
    with pytest.raises(asyncpg.RaiseError):
        await as_settings(
            registrar,
            "SELECT panasa.register_trust_updater($1, 'tenant-rid-x', 'production')",
            tenant_login,
        )
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # the runtime cannot register one
        async with tenant_tx(runtime, CTX.tenant_id) as conn:
            await conn.execute(
                "SELECT panasa.register_trust_updater('x', 'tenant-rid', 'production')"
            )


# --- the emergency reset ------------------------------------------------------------------------


async def admin(
    env: tuple[ProvisionedDatabase, Logins], tenant: str, environment: str = ENV
) -> Any:
    """F4: an INDIVIDUAL security administrator (one login, one person), registered by customer
    identity provisioning for one tenant and environment. Returns its connection settings."""
    db, logins = env
    role, password = await logins.create("secadm", "panasa_secadmin")
    provisioner = await db.connection("panasa_provisioner")
    try:
        await provisioner.execute(
            "SELECT panasa.register_security_administrator($1, $2, 'https://idp.customer.test', "
            f"$3, 'webauthn', clock_timestamp() - interval '1 minute', $4, $5, {ASSERTION})",
            role,
            f"person-{secrets.token_hex(4)}",
            f"sub-{secrets.token_hex(4)}",
            tenant,
            environment,
        )
    finally:
        await provisioner.close()
    return logins.settings(role, password)


async def exporter(env: tuple[ProvisionedDatabase, Logins]) -> Any:
    """F3: a registered audit-exporter login (reads pending outbox rows, acknowledges)."""
    db, logins = env
    role, password = await logins.create("auditexp")
    await superuser(db, f'GRANT CONNECT ON DATABASE "{db.name}" TO {role}')
    provisioner = await db.connection("panasa_provisioner")
    try:
        await provisioner.execute("SELECT panasa.register_trust_audit_exporter($1)", role)
    finally:
        await provisioner.close()
    return logins.settings(role, password)


async def acknowledge_all(settings: Any) -> int:
    """What a delivered export does: acknowledge every pending row with its exact digest."""
    connection = await connect(settings, application_name="test-exporter")
    try:
        rows = await connection.fetch("SELECT * FROM panasa.trust_audit_pending(1000)")
        for row in rows:
            await connection.fetchval(
                "SELECT panasa.acknowledge_trust_audit($1, $2, $3)",
                row["seq"],
                row["digest"],
                f"local-receipt-{row['seq']}",
            )
    finally:
        await connection.close()
    return len(rows)


async def as_settings(settings: Any, sql: str, *args: Any) -> Any:
    connection = await connect(settings, application_name="test-secadmin")
    try:
        return await connection.fetchval(sql, *args)
    finally:
        await connection.close()


REQUEST = "SELECT panasa.request_trust_floor_reset($1, 'production', $2, $3, $4, $5)"
APPROVE = "SELECT panasa.approve_trust_floor_reset($1)"

# K2E2-F4a: a single-use reference to a (test) IdP assertion; production registrations go
# through security_admin_identity.PgSecurityAdminProvisioner with a VERIFIED assertion.
ASSERTION = "'a-' || md5(random()::text), encode(sha256(random()::text::bytea), 'hex')"


async def test_reset_needs_two_different_security_administrators(
    env: tuple[ProvisionedDatabase, Logins],
) -> None:
    tenant = "tenant-rid-r1"
    _, upd = await updater(env, tenant)
    first, second, export = await admin(env, tenant), await admin(env, tenant), await exporter(env)
    assert await upd.raise_to(tenant, ENV, 4, digest(4), "root-good") == "raised"
    assert await upd.raise_to(tenant, ENV, 10**9, digest(10**9), "root-stolen") == "raised"
    request = await as_settings(
        first,
        REQUEST,
        tenant,
        5,
        "root_compromise",
        ["root-stolen"],
        "trust root compromised; forged version raised the floor",
    )
    await acknowledge_all(export)
    with pytest.raises(asyncpg.RaiseError, match="independent approval"):
        await as_settings(first, APPROVE, request)
    await as_settings(second, APPROVE, request)
    state = await upd.state(tenant, ENV)
    assert (state.floor_version, state.state, state.revoked_roots) == (
        5,
        "awaiting_new_document",
        frozenset({"root-stolen"}),
    )
    # fail closed until a NEW verified document is raised above the reset value
    assert await upd.raise_to(tenant, ENV, 5, digest(5), "root-good") == "not_above_reset"
    assert await upd.raise_to(tenant, ENV, 10**9 + 1, digest(1), "root-stolen") == "root_revoked"
    assert await upd.raise_to(tenant, ENV, 6, digest(6), "root-new") == "evidence_not_exported"
    await acknowledge_all(export)
    assert await upd.raise_to(tenant, ENV, 6, digest(6), "root-new") == "raised"
    assert (await upd.state(tenant, ENV)).state == "normal"
    with pytest.raises(asyncpg.RaiseError):  # a request is approved at most once
        await as_settings(second, APPROVE, request)


async def test_a_reset_can_never_reactivate_older_trust(
    env: tuple[ProvisionedDatabase, Logins],
) -> None:
    tenant = "tenant-rid-r2"
    _, upd = await updater(env, tenant)
    first, second, export = await admin(env, tenant), await admin(env, tenant), await exporter(env)
    assert await upd.raise_to(tenant, ENV, 7, digest(7), "root-good") == "raised"
    request = await as_settings(
        first, REQUEST, tenant, 3, "operational", [], "operator error: wants the floor back at 3"
    )
    await acknowledge_all(export)
    with pytest.raises(asyncpg.RaiseError, match="would reactivate older trust"):
        await as_settings(second, APPROVE, request)
    assert (await upd.state(tenant, ENV)).floor_version == 7  # unchanged


async def test_reset_requests_need_a_reason_the_right_category_and_freshness(
    env: tuple[ProvisionedDatabase, Logins],
) -> None:
    db = env[0]
    tenant = "tenant-rid-r3"
    first, second, export = await admin(env, tenant), await admin(env, tenant), await exporter(env)
    for args in (
        (tenant, 1, "root_compromise", [], "a compromise must name the compromised roots"),
        (tenant, 1, "operational", ["root-x"], "an operational reset revokes nothing at all"),
        (tenant, 1, "operational", [], "short"),
    ):
        with pytest.raises(asyncpg.CheckViolationError):
            await as_settings(first, REQUEST, *args)
    request = await as_settings(first, REQUEST, tenant, 0, "operational", [], "a stale request x")
    await acknowledge_all(export)
    await superuser(
        db,
        "ALTER TABLE panasa.trust_floor_reset_requests DISABLE TRIGGER reset_requests_guard; "
        "UPDATE panasa.trust_floor_reset_requests SET requested_at = clock_timestamp() - "
        f"interval '25 hours' WHERE request_id = '{request}'; "
        "ALTER TABLE panasa.trust_floor_reset_requests ENABLE TRIGGER reset_requests_guard",
    )
    with pytest.raises(asyncpg.RaiseError, match="expired"):
        await as_settings(second, APPROVE, request)


async def test_history_and_revocations_are_immutable_evidence(
    env: tuple[ProvisionedDatabase, Logins],
) -> None:
    db = env[0]
    tenant = "tenant-rid-r4"
    first, second, export = await admin(env, tenant), await admin(env, tenant), await exporter(env)
    _, upd = await updater(env, tenant)
    assert await upd.raise_to(tenant, ENV, 2, digest(2), "root-a") == "raised"
    request = await as_settings(
        first, REQUEST, tenant, 2, "root_compromise", ["root-a"], "root a compromised: test drill"
    )
    await acknowledge_all(export)
    await as_settings(second, APPROVE, request)
    for sql in (
        "UPDATE panasa.trust_version_floor_history SET reason = 'rewritten'",
        "DELETE FROM panasa.trust_version_floor_history",
        "DELETE FROM panasa.trust_root_revocations",  # no silent reactivation
        "DELETE FROM panasa.trust_audit_outbox",
        "UPDATE panasa.trust_audit_outbox SET body = 'rewritten'",
        "DELETE FROM panasa.trust_floor_reset_requests",
    ):
        with pytest.raises(asyncpg.RaiseError, match=r"append-only|immutable"):
            await superuser(db, sql)  # a plain statement, even by the superuser (who CAN
            # disable triggers: not superuser-proof; hence the external audit export)
    connection = await connect(first, application_name="t")
    try:
        actions = [
            r["action"]
            for r in await connection.fetch(
                "SELECT action FROM panasa.trust_version_floor_history WHERE tenant_id = $1 "
                "ORDER BY id",
                tenant,
            )
        ]
    finally:
        await connection.close()
    assert actions == [
        "admin_registered",
        "admin_registered",
        "admin_registered",  # the updater fixture's own registrar
        "updater_registered",
        "raised",
        "reset_requested",
        "root_revoked",
        "reset_approved",
    ]


async def test_the_backup_role_reads_but_can_never_write_or_reset(
    env: tuple[ProvisionedDatabase, Logins], runtime: ResolvedTenantPools
) -> None:
    """panasa_ops is the read-only BACKUP role (BYPASSRLS + pg_read_all_data, so a logical
    backup is complete): threat T12 in D16C_TENANT_ISOLATION.md, out of scope for RLS by design.
    It therefore CAN read these rows, like all other data; it can never write, retire, raise,
    reset or delete evidence."""
    db = env[0]
    store = PgRecoveryIdentityStore(runtime)
    assert await record(store, make_ctx(tenant_id="tenant-rid-ops"), run_id=run_id(50))
    connection = await db.connection("panasa_ops")
    try:
        assert (
            await connection.fetchval(
                "SELECT count(*) FROM panasa.run_recovery_identities "
                "WHERE tenant_id = 'tenant-rid-ops'"
            )
            == 1
        )  # T12: readable for backups (documented)
        for sql in (
            "UPDATE panasa.run_recovery_identities SET principal_id = 'x'",
            "DELETE FROM panasa.run_recovery_identities",
            "DELETE FROM panasa.trust_version_floor_history",
            "UPDATE panasa.trust_version_floors SET floor_version = 0",
            "SELECT panasa.raise_trust_floor('t', 'production', 1, repeat('a', 64), 'r')",
            "SELECT panasa.request_trust_floor_reset('t', 'production', 0, 'operational', "
            "'{}', 'the backup role tries')",
        ):
            with pytest.raises(
                (asyncpg.InsufficientPrivilegeError, asyncpg.ReadOnlySQLTransactionError)
            ):
                await connection.execute(sql)
    finally:
        await connection.close()
