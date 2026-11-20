"""D16F-F2-R3 (AR-1120-1): Factory artifact-store delivery. The full lifecycle runs in
``test_e2e_processes`` (``local-per-tenant-artifact-store``); this file proves the mode's own
guarantees: it exists only with the shared topology, it never starts without gated migration
0027, publishing records an immutable pin and history in PostgreSQL and content-addressed
artifacts in the tenant's own prefix, and the Factory never uses the control channel to push."""

import asyncio
from pathlib import Path

import pytest
from panasa_providers_postgres.publications import PgPublicationStore
from panasa_runtime_core.config.artifact_store import digest_of

from panasa_factory_api.app import build_services
from panasa_factory_api.settings import SettingsError, load_settings
from panasa_factory_api.supervisor import RuntimeStartError
from panasa_factory_api.tenant_supervisor import TenantHostSupervisor
from tests.conftest import Factory, factory_env, make_factory, wizard_body

DELIVERY = "PANASA_FACTORY_ARTIFACT_DELIVERY"
TOPOLOGY = "PANASA_FACTORY_RUNTIME_TOPOLOGY"
PULL = {TOPOLOGY: "per-tenant", DELIVERY: "artifact-store"}


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    return factory_env(
        tmp_path,
        PANASA_TENANT_CREDENTIALS_DIR=str(tmp_path / "creds"),
        PANASA_DB_HOST="127.0.0.1",
        PANASA_DB_NAME="unused",
        **extra,
    )


def test_artifact_store_delivery_exists_only_with_the_shared_topology(tmp_path: Path) -> None:
    assert load_settings(_env(tmp_path)).artifact_delivery == "control"
    settings = load_settings(_env(tmp_path, **PULL))
    assert settings.artifact_delivery == "artifact-store"
    assert settings.artifact_store_dir is not None
    assert settings.artifact_store_dir.name == "artifact-store"
    for extra in ({DELIVERY: "artifact-store"}, {**PULL, DELIVERY: "push"}):
        with pytest.raises(SettingsError, match=DELIVERY):
            load_settings(_env(tmp_path, **extra))


async def test_a_tenant_runtime_never_starts_without_gated_0027(tmp_path: Path) -> None:
    # a database prepared WITHOUT the gated migration (control delivery)...
    await make_factory(tmp_path, **{TOPOLOGY: "per-tenant"})
    # ...refuses artifact-store provisioning instead of running without desired state
    services = build_services(
        factory_env(tmp_path, **_database_env(tmp_path), **PULL)  # same database
    )
    supervisor = services.supervisor
    assert isinstance(supervisor, TenantHostSupervisor)
    with pytest.raises(RuntimeStartError) as refused:
        await asyncio.to_thread(supervisor.provision_tenant, "tenant-a")
    assert refused.value.code == "publications_not_activated"


async def test_a_runtime_fed_another_way_is_never_adopted(tmp_path: Path) -> None:
    pull = await make_factory(tmp_path, **PULL)  # tenant runtimes started in pull mode
    try:
        services = build_services(
            factory_env(tmp_path, **_database_env(tmp_path), **{TOPOLOGY: "per-tenant"})
        )
        with pytest.raises(RuntimeStartError) as refused:  # a control-delivery Factory
            await asyncio.to_thread(services.supervisor.provision_tenant, "tenant-a")
        assert refused.value.code == "tenant_runtime_delivery_mismatch"
    finally:
        await asyncio.to_thread(pull.services.supervisor.stop_all)


def _database_env(root: Path) -> dict[str, str]:
    from tests.conftest import DATABASES_BY_ROOT

    return DATABASES_BY_ROOT[root].env()


@pytest.fixture
async def f(tmp_path: Path) -> Factory:
    factory = await make_factory(tmp_path, **PULL)
    yield factory  # type: ignore[misc]
    await asyncio.to_thread(factory.services.supervisor.stop_all)


async def test_deploying_publishes_a_pin_history_and_tenant_scoped_artifacts(f: Factory) -> None:
    status, created = await f.call("dev", "POST", "/api/v1/agents", wizard_body("Published"))
    assert status == 201, created
    agent = created["agent_id"]
    assert (await f.call("dev", "POST", f"/api/v1/agents/{agent}/generate-iac"))[0] == 200
    status, started = await f.call("dev", "POST", f"/api/v1/agents/{agent}/deploy")
    assert status == 200, started
    await f.services.deployer.wait(started["deployment_id"])
    _, record = await f.call("dev", "GET", f"/api/v1/deployments/{started['deployment_id']}")
    assert record["status"] == "ACTIVE", record
    db = f.services.db
    publications = PgPublicationStore(db.pools)
    row = await asyncio.to_thread(db.run, publications.get("tenant-a", agent, 1))
    assert row is not None and (row.desired, row.generation, row.role) == (
        "active",
        1,
        "standard",
    )
    history = await asyncio.to_thread(db.run, publications.events("tenant-a", agent))
    assert [(e["change"], e["actor"]) for e in history] == [("published", "factory-deployer")]
    observed = await asyncio.to_thread(db.run, publications.observed("tenant-a", agent, 1))
    assert observed is not None and observed.state == "serving"
    store = f.services.settings.artifact_store_dir
    assert store is not None
    stored = (
        store
        / "tenants"
        / "tenant-a"
        / "artifacts"
        / f"sha256-{digest_of(row.definition_hash)}.json"
    )
    assert stored.is_file()
    assert not (store / "tenants" / "tenant-b").exists()  # nothing in another tenant's prefix
    # the other tenant's Factory login sees none of tenant A's publications
    assert await asyncio.to_thread(db.run, publications.get("tenant-b", agent, 1)) is None
