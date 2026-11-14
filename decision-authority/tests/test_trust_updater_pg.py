"""K2-E1 (D16-C, 2026-11-13): the local trust-update execution path end to end on a REAL,
DISPOSABLE PostgreSQL database with gated migration 0025 activated (never a persistent one).
The trust parameter is a local file or an in-memory SSM double: nothing here can reach
customer SSM or AWS.

Proven: the signed document is verified BEFORE the floor moves; the updater login is bound to
its exact tenant and environment; no runtime, decider, Factory or operations login can raise
the floor; database and parameter-store failures fail closed; root rotation; a compromised
root is revoked by an independently approved two-person reset and never accepted again."""

import secrets
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.recovery_identity import PgTrustFloorReader, PgTrustUpdater
from panasa_providers_postgres.trust_audit_export import (
    LocalObjectLockStore,
    PgTrustAuditOutbox,
    TrustAuditExporter,
)

from panasa_decision_authority.trust_distribution import publish_signed
from panasa_decision_authority.trust_floor import FlooredTrustFetcher
from panasa_decision_authority.trust_signed import RootTrust
from panasa_decision_authority.trust_updater_local import (
    LocalParameterFile,
    LocalUpdaterRefusedError,
    local_trust_updater,
)
from panasa_decision_authority.trust_v2 import TrustUnavailableError
from tests.test_trust_distribution import NAME, FakeSSM, ReadOnly
from tests.test_trust_signed import ENV, ISSUER, T0, TENANT, RootKey, document, root, root_bytes
from tests.world import Database, admin

DEV = {"RUNTIME_ENVIRONMENT": "test"}
GATE = {"trust_version_floor"}
WORKLOADS = ("runtime", "decider", "factory", "relay")


class World:
    """One disposable database, its tenant logins, and test-only cluster logins (the
    trust-update principal, a second security administrator), always dropped."""

    def __init__(self) -> None:
        self.db = Database((TENANT, "tenant-other"))
        self.roles: list[str] = []
        self.exporter: TrustAuditExporter | None = None

    async def create(self) -> None:
        await self.db.create()
        migrator = await connect(admin("panasa_migrator", self.db.name), application_name="t")
        try:
            assert 25 in await migrate(migrator, activate=GATE)
        finally:
            await migrator.close()

    async def login(self, prefix: str, *groups: str) -> Any:
        role = f"panasa_test_{prefix}_{secrets.token_hex(4)}"
        password = secrets.token_hex(24)
        in_role = f" IN ROLE {', '.join(groups)}" if groups else ""
        await self.superuser(f"CREATE ROLE {role} LOGIN PASSWORD '{password}'{in_role}")
        self.roles.append(role)
        await self.superuser(f'GRANT CONNECT ON DATABASE "{self.db.name}" TO {role}')
        return role, admin("postgres", self.db.name).with_user(role, password)

    async def superuser(self, sql: str) -> None:
        connection = await connect(admin("postgres", "panasa"), application_name="t")
        try:
            await connection.execute(sql)
        finally:
            await connection.close()

    async def secadmin(self, tenant: str = TENANT, environment: str = ENV) -> Any:
        """K2E2-F4: an INDIVIDUAL security administrator registered by identity provisioning."""
        role, settings = await self.login("secadm", "panasa_secadmin")
        provisioner = await connect(admin("panasa_provisioner", self.db.name), application_name="t")
        try:
            await provisioner.execute(
                "SELECT panasa.register_security_administrator($1, $2, "
                "'https://idp.customer.test', $3, 'webauthn', clock_timestamp(), $4, $5, "
                "'a-' || md5(random()::text), encode(sha256(random()::text::bytea), 'hex'))",
                role,
                f"person-{secrets.token_hex(4)}",
                f"sub-{secrets.token_hex(4)}",
                tenant,
                environment,
            )
        finally:
            await provisioner.close()
        return settings

    async def as_(self, settings: Any, sql: str, *args: Any) -> Any:
        connection = await connect(settings, application_name="t")
        try:
            return await connection.fetchval(sql, *args)
        finally:
            await connection.close()

    async def export_evidence(self) -> None:
        """K2E2-F3: deliver the pending reset evidence to a local write-once store."""
        if self.exporter is None:
            role, settings = await self.login("auditexp")
            provisioner = await connect(
                admin("panasa_provisioner", self.db.name), application_name="t"
            )
            try:
                await provisioner.execute("SELECT panasa.register_trust_audit_exporter($1)", role)
            finally:
                await provisioner.close()
            self.exporter = TrustAuditExporter(
                PgTrustAuditOutbox(settings), LocalObjectLockStore(Path(tempfile.mkdtemp()))
            )
        report = await self.exporter.run_once()
        assert report.alert is None, report

    async def updater(self, tenant: str = TENANT, environment: str = ENV) -> PgTrustUpdater:
        role, settings = await self.login("trustupd")
        await self.as_(
            await self.secadmin(tenant, environment),
            "SELECT panasa.register_trust_updater($1, $2, $3)",
            role,
            tenant,
            environment,
        )
        return PgTrustUpdater(settings)

    def reader(self, tenant: str = TENANT, workload: str = "runtime") -> PgTrustFloorReader:
        return PgTrustFloorReader(self.db.pools(tenant, workload))

    async def floor(self, tenant: str = TENANT) -> int:
        return (await self.reader(tenant).state(tenant, ENV)).floor_version

    async def drop(self) -> None:
        await self.db.drop()
        for role in self.roles:
            await self.superuser(f"DROP ROLE IF EXISTS {role}")


@pytest.fixture
async def world() -> AsyncIterator[World]:
    w = World()
    await w.create()
    try:
        yield w
    finally:
        await w.drop()


def publish(ssm: FakeSSM, trust: RootTrust, envelope: str) -> None:
    publish_signed(
        ssm, NAME, envelope, issuer=ISSUER, root=trust, tenant_id=TENANT, environment=ENV, now=T0
    )


def worker(trust: RootTrust, ssm: Any, updater: Any, *, environment: str = ENV) -> Any:
    return local_trust_updater(
        DEV,
        trust,
        updater,
        issuer=ISSUER,
        tenant_id=TENANT,
        environment=environment,
        parameter_name=NAME,
        store=ReadOnly(ssm) if isinstance(ssm, FakeSSM) else ssm,
    )


# --- verify before raise ------------------------------------------------------------------


async def test_a_verified_document_raises_the_floor_workloads_only_read_it(world: World) -> None:
    signer = RootKey("root-1")
    trust, ssm = root(signer), FakeSSM()
    publish(ssm, trust, signer.sign(document(4)))
    assert await worker(trust, ssm, await world.updater()).run_once() == "raised"
    assert await world.floor() == 4
    fetcher = FlooredTrustFetcher(
        ReadOnly(ssm),
        NAME,
        ISSUER,
        trust,
        tenant_id=TENANT,
        environment=ENV,
        floor_reader=world.reader(),
    )
    await fetcher.start(T0)
    assert fetcher.floor == 4
    assert await world.floor("tenant-other") == 0  # another tenant is untouched


async def test_a_forged_document_never_moves_the_floor(world: World) -> None:
    signer, forger = RootKey("root-1"), RootKey("root-1")
    ssm = FakeSSM()
    ssm.put(NAME, forger.sign(document(10**6)))
    assert await worker(root(signer), ssm, await world.updater()).run_once() == "signature_invalid"
    assert await world.floor() == 0


async def test_the_updater_login_is_bound_to_its_tenant_and_environment(world: World) -> None:
    signer = RootKey("root-1")
    trust, ssm = root(signer), FakeSSM()
    publish(ssm, trust, signer.sign(document(4)))
    elsewhere = await world.updater(environment="test")  # registered for ANOTHER environment
    assert await worker(trust, ssm, elsewhere).run_once() == "version_floor_unverifiable"
    other_tenant = await world.updater(tenant="tenant-other")
    assert await worker(trust, ssm, other_tenant).run_once() == "version_floor_unverifiable"
    with pytest.raises(asyncpg.PostgresError):  # and the database refuses a direct attempt
        await other_tenant.raise_to(TENANT, ENV, 4, "a" * 64, "root-1")
    assert await world.floor() == 0


# --- privilege separation across every database role ---------------------------------------


async def test_no_workload_or_operations_login_can_raise_or_reset_the_floor(world: World) -> None:
    for workload in WORKLOADS:
        settings = world.db.settings(TENANT, workload)
        connection = await connect(settings, application_name="t")
        try:
            for sql in (
                "SELECT panasa.raise_trust_floor($1, $2, 9, repeat('a', 64), 'root-1')",
                "SELECT panasa.register_trust_updater(current_user, $1, $2)",
            ):
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await connection.fetchval(sql, TENANT, ENV)
        finally:
            await connection.close()
    effective = await world.db.superuser(
        "SELECT r.rolname, has_function_privilege(r.rolname, "
        "'panasa.raise_trust_floor(text, text, bigint, text, text)', 'EXECUTE') AS can_raise "
        "FROM pg_roles r WHERE r.rolname LIKE 'panasa%' AND r.rolname NOT LIKE 'panasa_test_%'"
    )
    raisers = {r["rolname"] for r in effective if r["can_raise"]}
    # Only registered trust-update logins can (none here) and the schema OWNER: the migrator
    # holds every privilege on what it owns, and is the deploy-time migration login only.
    assert raisers == {"panasa_migrator"}, raisers
    assert await world.floor() == 0


# --- fail closed ---------------------------------------------------------------------------


async def test_an_unavailable_database_fails_closed(world: World) -> None:
    signer = RootKey("root-1")
    trust, ssm = root(signer), FakeSSM()
    publish(ssm, trust, signer.sign(document(4)))
    role, _settings = await world.login("trustupd")
    wrong = admin("postgres", world.db.name).with_user(role, "not-the-password")
    assert await worker(trust, ssm, PgTrustUpdater(wrong)).run_once() == (
        "version_floor_unverifiable"
    )
    assert await world.floor() == 0


async def test_an_unavailable_parameter_store_fails_closed(world: World, tmp_path: Path) -> None:
    signer = RootKey("root-1")
    trust, ssm = root(signer), FakeSSM()
    publish(ssm, trust, signer.sign(document(4)))
    ssm.down = True
    updater = await world.updater()
    assert await worker(trust, ssm, updater).run_once() == "store_unavailable"
    missing = LocalParameterFile(tmp_path / "absent.json")
    assert await worker(trust, missing, updater).run_once() == "store_unavailable"
    assert await world.floor() == 0


async def test_the_local_parameter_file_path(world: World, tmp_path: Path) -> None:
    signer = RootKey("root-1")
    trust = root(signer)
    parameter = tmp_path / "trust.json"
    parameter.write_text(signer.sign(document(3)), encoding="utf-8")
    job = local_trust_updater(
        {**DEV, "PANASA_TRUST_PARAMETER_FILE": str(parameter)},
        trust,
        await world.updater(),
        issuer=ISSUER,
        tenant_id=TENANT,
        environment=ENV,
    )
    assert await job.run_once() == "raised"
    assert await world.floor() == 3
    with pytest.raises(PermissionError):
        LocalParameterFile(parameter).put(NAME, "x")  # the updater never writes trust


@pytest.mark.parametrize("environment", ["production", "", "staging"])
def test_the_local_updater_refuses_outside_development_and_test(environment: str) -> None:
    env = {"RUNTIME_ENVIRONMENT": environment} if environment else {}
    with pytest.raises(LocalUpdaterRefusedError, match="not_approved"):
        local_trust_updater(
            env, root(RootKey("r")), object(), issuer=ISSUER, tenant_id=TENANT, environment=ENV
        )  # type: ignore[arg-type]
    with pytest.raises(LocalUpdaterRefusedError, match="parameter_file_missing"):
        local_trust_updater(
            DEV, root(RootKey("r")), object(), issuer=ISSUER, tenant_id=TENANT, environment=ENV
        )  # type: ignore[arg-type]


# --- rotation and compromise ---------------------------------------------------------------


async def test_root_rotation_keeps_the_floor_monotonic(world: World) -> None:
    old, new = RootKey("root-a"), RootKey("root-b")
    before = RootTrust.from_bytes(root_bytes(old))
    after = RootTrust.from_bytes(root_bytes(old, new))  # rotation: both trusted, then new only
    ssm, updater = FakeSSM(), await world.updater()
    publish(ssm, before, old.sign(document(4)))
    assert await worker(before, ssm, updater).run_once() == "raised"
    ssm.put(NAME, new.sign(document(5)))
    assert await worker(after, ssm, updater).run_once() == "raised"
    only_new = RootTrust.from_bytes(root_bytes(new))
    ssm.put(NAME, old.sign(document(6)))  # the retired root, after rotation
    assert await worker(only_new, ssm, updater).run_once() == "unknown_root_key"
    ssm.put(NAME, new.sign(document(4)))  # an older version by the new root
    assert await worker(only_new, ssm, updater).run_once() == "below_floor"
    assert await world.floor() == 5


async def test_a_compromised_root_is_revoked_by_two_people_and_never_accepted(
    world: World,
) -> None:
    stolen, good, replacement = RootKey("root-a"), RootKey("root-b"), RootKey("root-c")
    before = RootTrust.from_bytes(root_bytes(stolen, good))
    ssm, updater = FakeSSM(), await world.updater()
    publish(ssm, before, good.sign(document(4)))
    await worker(before, ssm, updater).run_once()
    ssm.put(NAME, stolen.sign(document(1_000_000)))  # the attacker, while root-a is trusted
    assert await worker(before, ssm, updater).run_once() == "raised"
    first, second = await world.secadmin(), await world.secadmin()
    request = await world.as_(
        first,
        "SELECT panasa.request_trust_floor_reset($1, $2, 5, 'root_compromise', $3, $4)",
        TENANT,
        ENV,
        ["root-a"],
        "root-a compromised; forged version 1,000,000",
    )
    await world.export_evidence()  # K2E2-F3: no approval before the request left the database
    with pytest.raises(asyncpg.PostgresError):  # the requester can never approve
        await world.as_(first, "SELECT panasa.approve_trust_floor_reset($1)", request)
    await world.as_(second, "SELECT panasa.approve_trust_floor_reset($1)", request)
    state = await world.reader().state(TENANT, ENV)
    assert (state.floor_version, state.state) == (5, "awaiting_new_document")
    assert "root-a" in state.revoked_roots
    blocked = FlooredTrustFetcher(
        ReadOnly(ssm),
        NAME,
        ISSUER,
        before,
        tenant_id=TENANT,
        environment=ENV,
        floor_reader=world.reader(),
    )
    with pytest.raises(TrustUnavailableError):
        await blocked.start(T0)
    ssm.put(NAME, stolen.sign(document(1_000_001)))
    assert await worker(before, ssm, updater).run_once() == "root_revoked"
    after = RootTrust.from_bytes(root_bytes(good, replacement))
    ssm.put(NAME, replacement.sign(document(6)))
    assert await worker(after, ssm, updater).run_once() == "evidence_not_exported"
    await world.export_evidence()  # the approval and revocation reached the immutable store
    assert await worker(after, ssm, updater).run_once() == "raised"
    recovered = FlooredTrustFetcher(
        ReadOnly(ssm),
        NAME,
        ISSUER,
        after,
        tenant_id=TENANT,
        environment=ENV,
        floor_reader=world.reader(),
    )
    await recovered.start(T0)
    assert recovered.floor == 6
