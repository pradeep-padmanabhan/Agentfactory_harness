"""D16F-F2-R3 (D-R3-1..6, AR-1120-1): the shared tenant runtime PULLS what it serves, on a REAL
database with gated migration 0027 activated (disposable only).

Proven: published versions are retrieved, verified against the exact pin and served; storing
an artifact activates nothing; publishing is not activation (the Harness still decides); a
version no longer desired is retired while its artifact stays stored; rollback; tampered,
missing or foreign-tenant artifacts fail closed without touching other agents; an unreadable
desired state changes nothing; the control channel cannot push; a restarted runtime rebuilds
its active set alone; an orchestrator's pinned specialists are retrieved and verified too."""

import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.runner import example_catalog, example_definition
from panasa_providers_postgres.pools import StaticTenantPools
from panasa_providers_postgres.publications import PgPublicationStore
from panasa_runtime_core.config import DefinitionArtifact
from panasa_runtime_core.config.artifact_store import FileArtifactStore, bytes_digest, digest_of
from panasa_runtime_core.contracts import utc_now

from panasa_runtime_api.tenant_host import (
    ENV_ARTIFACT_STORE_DIR,
    ENV_DELIVERY,
    ENV_RECONCILE_SECONDS,
    TenantHostApp,
    TenantRuntimeHost,
)
from tests.asgi import call
from tests.cluster import ORCHESTRATOR, TENANT, orchestrator_definition, specialist_definition
from tests.pg_support import PgWorld
from tests.test_tenant_host import CHAT, CONTROL, _env

GATE = frozenset({"agent_publications"})
CATALOG = json.dumps(example_catalog()).encode()
CATALOG_HASH = "sha256:" + bytes_digest(CATALOG)


@pytest.fixture
async def world(tmp_path: Path) -> AsyncIterator[PgWorld]:
    w = PgWorld(tmp_path / "db", activate=GATE)
    await w.create()
    try:
        yield w
    finally:
        await w.drop()


class Tenant:
    """The Factory side (publisher) and the tenant runtime of one test."""

    def __init__(self, tmp: Path, world: PgWorld, **extra: str) -> None:
        self.store_dir = tmp / "artifacts"
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self.store = FileArtifactStore(self.store_dir)
        self.factory = PgPublicationStore(
            StaticTenantPools({TENANT: world.settings("factory")}, application_name="test")
        )
        self.env = _env(
            tmp,
            TENANT,
            **world.env(),
            **{
                ENV_DELIVERY: "reconcile",
                ENV_ARTIFACT_STORE_DIR: str(self.store_dir),
                ENV_RECONCILE_SECONDS: "0.2",
            },
            **extra,
        )
        self.app = TenantHostApp(TenantRuntimeHost.from_env(self.env), recovery_interval=None)

    @property
    def root(self) -> Path:
        return self.app.host.root

    def prepare(self, agent: str, version: int) -> None:
        """The deployer's local preparation (credentials only; never definitions)."""
        (self.root / agent / f"v{version}").mkdir(parents=True, exist_ok=True)

    async def put(self, artifact: DefinitionArtifact) -> None:
        raw = artifact.model_dump_json().encode()
        await self.store.put(TENANT, "artifacts", digest_of(artifact.definition_hash), raw)

    async def publish(
        self,
        artifact: DefinitionArtifact,
        *,
        role: str = "standard",
        store: bool = True,
        prepare: bool = True,
    ) -> int:
        if store:
            await self.put(artifact)
        await self.store.put(TENANT, "catalogs", bytes_digest(CATALOG), CATALOG)
        if prepare:
            self.prepare(artifact.agent_id, artifact.version)
        published = await self.factory.publish(
            TENANT,
            artifact.agent_id,
            artifact.version,
            definition_hash=artifact.definition_hash,
            catalog_hash=CATALOG_HASH,
            role=role,
            actor="usr-dev",
            reason="deploy",
        )
        return published.generation

    async def desire(self, agent: str, version: int, desired: str) -> None:
        row = await self.factory.get(TENANT, agent, version)
        assert row is not None
        await self.factory.change(
            TENANT,
            agent,
            version,
            expected_generation=row.generation,
            desired=desired,  # type: ignore[arg-type]
            actor="usr-dev",
            reason="test",
        )

    async def chat(self, agent: str, version: int = 1) -> int:
        token = local_token(self.root / agent / f"v{version}" / "developer_token")
        path = f"/agents/{agent}/v{version}/chat"
        return (await call(self.app, "POST", path, body=CHAT, token=token))[0]

    async def observed(self, agent: str, version: int = 1) -> Any:
        return await self.factory.observed(TENANT, agent, version)

    async def close(self) -> None:
        await self.app.host.close()


def artifact_of(agent: str, version: int = 1, tenant: str = TENANT) -> DefinitionArtifact:
    definition = example_definition(tenant, agent)
    if version != 1:
        definition = definition.model_copy(update={"version": version})
    return DefinitionArtifact.build(definition, created_at=utc_now())


@pytest.fixture
async def tenant(tmp_path: Path, world: PgWorld) -> AsyncIterator[Tenant]:
    t = Tenant(tmp_path, world)
    yield t
    await t.close()


async def test_published_versions_are_pulled_verified_and_served(tenant: Tenant) -> None:
    payments, orders = artifact_of("payments"), artifact_of("orders")
    for artifact in (payments, orders):
        await tenant.publish(artifact)
    summary = await tenant.app.host.reconcile()
    assert summary is not None and sorted(summary["activated"]) == ["orders@1", "payments@1"]
    for agent in ("payments", "orders"):
        assert await tenant.chat(agent) == 200
        observed = await tenant.observed(agent)
        assert observed is not None and (observed.state, observed.generation) == ("serving", 1)
    # the runtime wrote the VERIFIED bytes itself; the deployer never wrote definitions
    written = tenant.root / "payments" / "v1" / "definitions" / TENANT / "payments" / "1.json"
    assert written.read_bytes() == payments.model_dump_json().encode()
    assert (tenant.root / "payments" / "v1" / "catalog.json").read_bytes() == CATALOG
    again = await tenant.app.host.reconcile()  # steady state: nothing recomposed
    assert again is not None and again["activated"] == [] and again["refused"] == {}


async def test_storing_an_artifact_activates_nothing(tenant: Tenant) -> None:
    await tenant.put(artifact_of("payments"))  # stored, never published
    tenant.prepare("payments", 1)
    summary = await tenant.app.host.reconcile()
    assert summary is not None and summary["serving"] == 0
    assert tenant.app.host.activations() == []


async def test_publishing_is_not_activation_the_harness_still_decides(
    tmp_path: Path, world: PgWorld
) -> None:
    """Without pin-only permission and no customer-signed activation, a published, verified
    artifact is refused by the Harness: the Factory cannot authorise by publishing."""
    t = Tenant(tmp_path, world, PANASA_ALLOW_PIN_ONLY="false")
    try:
        await t.publish(artifact_of("payments"))
        summary = await t.app.host.reconcile()
        assert summary is not None
        assert summary["refused"]["payments@1"].startswith("activation:")
        observed = await t.observed("payments")
        assert observed is not None and observed.state == "refused"
        assert t.app.host.activations() == []
    finally:
        await t.close()


async def test_a_version_no_longer_desired_is_retired_but_stays_stored(tenant: Tenant) -> None:
    payments = artifact_of("payments")
    await tenant.publish(payments)
    await tenant.publish(artifact_of("orders"))
    await tenant.app.host.reconcile()
    await tenant.desire("payments", 1, "inactive")
    summary = await tenant.app.host.reconcile()
    assert summary is not None and summary["retired"] == ["payments@1"]
    assert await tenant.chat("payments") == 404  # no new execution
    assert await tenant.chat("orders") == 200  # the other agent is untouched
    observed = await tenant.observed("payments")
    assert observed is not None and observed.state == "inactive"
    stored = await tenant.store.get(TENANT, "artifacts", digest_of(payments.definition_hash))
    assert stored == payments.model_dump_json().encode()  # the artifact remains stored


async def test_rollback_reactivates_an_earlier_published_version(tenant: Tenant) -> None:
    await tenant.publish(artifact_of("payments", 1))
    await tenant.app.host.reconcile()
    await tenant.publish(artifact_of("payments", 2))
    await tenant.desire("payments", 1, "inactive")
    await tenant.app.host.reconcile()
    assert [(a.agent_id, a.version) for a in tenant.app.host.activations()] == [("payments", 2)]
    await tenant.desire("payments", 1, "active")  # roll back
    await tenant.desire("payments", 2, "inactive")
    summary = await tenant.app.host.reconcile()
    assert summary is not None and summary["activated"] == ["payments@1"]
    assert summary["retired"] == ["payments@2"]
    assert await tenant.chat("payments", 1) == 200 and await tenant.chat("payments", 2) == 404


async def test_missing_tampered_and_foreign_artifacts_fail_closed(tenant: Tenant) -> None:
    await tenant.publish(artifact_of("orders"))
    await tenant.publish(artifact_of("missing"), store=False)  # published, never stored
    tampered = artifact_of("tampered")
    await tenant.publish(tampered)
    path = tenant.store_dir / "tenants" / TENANT / "artifacts"
    target = path / f"sha256-{digest_of(tampered.definition_hash)}.json"
    target.write_bytes(artifact_of("tampered", 1).model_dump_json().encode().replace(b"1", b"1 "))
    # another tenant's artifact planted in this tenant's prefix under the pinned hash
    foreign = artifact_of("foreign", tenant="tenant-other")
    pinned = artifact_of("foreign")
    await tenant.publish(pinned, store=False)
    planted = path / f"sha256-{digest_of(pinned.definition_hash)}.json"
    planted.write_bytes(foreign.model_dump_json().encode())
    summary = await tenant.app.host.reconcile()
    assert summary is not None
    assert summary["activated"] == ["orders@1"]
    assert summary["refused"]["missing@1"] == "artifact_not_found"
    assert summary["refused"]["tampered@1"] in {"artifact_malformed", "artifact_pin_mismatch"}
    assert summary["refused"]["foreign@1"] == "artifact_pin_mismatch"
    for agent in ("missing", "tampered", "foreign"):
        assert tenant.app.host.get(agent, 1) is None
        observed = await tenant.observed(agent)
        assert observed is not None and observed.state == "refused"
    assert await tenant.chat("orders") == 200


async def test_an_unreadable_desired_state_changes_nothing(tenant: Tenant) -> None:
    await tenant.publish(artifact_of("payments"))
    await tenant.app.host.reconcile()
    reconciler = tenant.app.host.reconciler

    class Unavailable:
        async def desired_versions(self, tenant_id: str) -> list[Any]:
            raise ConnectionError("database down")

        async def report(self, *args: Any, **kwargs: Any) -> None:
            raise AssertionError("never reached")

    reconciler._publications = Unavailable()
    summary = await tenant.app.host.reconcile()
    assert summary is not None and summary["error"] == "desired_state_unavailable"
    assert summary["retired"] == [] and tenant.app.host.get("payments", 1) is not None


async def test_the_control_channel_cannot_push_in_reconcile_mode(tenant: Tenant) -> None:
    payments = artifact_of("payments")
    await tenant.publish(payments)
    for method in ("PUT", "DELETE"):
        status, body = await call(
            tenant.app,
            method,
            "/control/agents/payments/versions/1",
            body={"definition_hash": payments.definition_hash} if method == "PUT" else None,
            token=CONTROL,
        )
        assert (status, body["detail"]["reasons"]) == (409, ["control_channel_disabled"])
    assert tenant.app.host.activations() == []
    status, resources = await call(tenant.app, "GET", "/control/resources", token=CONTROL)
    assert status == 200 and resources["delivery"] == "reconcile"


async def test_a_restarted_runtime_rebuilds_its_active_set_alone(
    tmp_path: Path, world: PgWorld
) -> None:
    first = Tenant(tmp_path, world)
    await first.publish(artifact_of("payments"))
    await first.publish(artifact_of("orders"))
    await first.app.host.reconcile()
    await first.close()  # crash/stop: nothing serving
    second = TenantHostApp(TenantRuntimeHost.from_env(first.env), recovery_interval=None)
    try:
        async with Lifespan(second):  # start-up reconciles before serving
            assert sorted(a.agent_id for a in second.host.activations()) == ["orders", "payments"]
    finally:
        await second.host.close()


async def test_an_orchestrators_pinned_specialists_are_retrieved_and_verified(
    tmp_path: Path, world: PgWorld
) -> None:
    t = Tenant(tmp_path, world, PANASA_ORCHESTRATOR_TEST_ACTIVATION="enabled-incomplete")
    try:
        specialist = DefinitionArtifact.build(specialist_definition("orders"), created_at=utc_now())
        orchestrator = DefinitionArtifact.build(
            orchestrator_definition([specialist]), created_at=utc_now()
        )
        await t.put(specialist)  # stored for the orchestrator's pin
        await t.publish(orchestrator, role="orchestrator")
        summary = await t.app.host.reconcile()
        assert summary is not None and summary["activated"] == [f"{ORCHESTRATOR}@1"], summary
        definitions = t.root / ORCHESTRATOR / "v1" / "definitions" / TENANT
        assert (definitions / "orders" / "1.json").read_bytes() == (
            specialist.model_dump_json().encode()
        )
        activation = t.app.host.get(ORCHESTRATOR, 1)
        assert activation is not None and activation.role == "orchestrator"
    finally:
        await t.close()


class Lifespan:
    """Drive an ASGI app's lifespan (start-up, then shutdown) in process."""

    def __init__(self, app: TenantHostApp) -> None:
        self.app = app
        self.task: Any = None

    async def __aenter__(self) -> None:
        import asyncio

        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        await self.queue.put({"type": "lifespan.startup"})
        started = asyncio.Event()

        async def send(message: dict[str, Any]) -> None:
            if message["type"] == "lifespan.startup.complete":
                started.set()

        self.task = asyncio.create_task(self.app({"type": "lifespan"}, self.queue.get, send))
        await asyncio.wait_for(started.wait(), 60)

    async def __aexit__(self, *exc: object) -> None:
        await self.queue.put({"type": "lifespan.shutdown"})
        await self.task
