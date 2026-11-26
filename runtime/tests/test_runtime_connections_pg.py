"""D16F-F2-R4/R5: PostgreSQL connection ownership, cleanup and budgets, on a REAL database.

Connections are counted by the SERVER (``pg_stat_activity``, by database and the tenant's own
runtime login), never by the client's own bookkeeping.

* Per-agent topology (one composition per process, ``compose_runtime``): the whole
  composition, orchestrator included, uses ONE pool set it owns; ``aclose`` (and the app's
  lifespan shutdown) returns the server to zero connections; a composition that fails part-way
  releases what it opened.
* Shared tenant runtime: the host owns one budgeted pool set for its tenant and lends it to
  every agent composition; activation, deactivation, replacement, rollback, failed
  activations and orchestrator cycles never exceed the budget or close connections other
  agents use; exhaustion fails fast (503 ``runtime_busy``) and recovers; shutdown drains then
  returns to zero; the tenant's pool can never serve another tenant."""

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from agent_harness.errors import HarnessStartupError
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.runner import LocalRunner, example_catalog, write_example
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.pools import (
    PoolExhaustedError,
    StaticTenantPools,
    UnknownTenantError,
    tenant_tx,
)
from panasa_providers_postgres.tenancy import provision, role_name
from panasa_runtime_core.config import DefinitionArtifact
from panasa_runtime_core.contracts import utc_now

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import compose_runtime
from panasa_runtime_api.tenant_host import (
    ENV_DB_ACQUIRE_TIMEOUT,
    ENV_DB_MAX_CONNECTIONS,
    TenantHostApp,
    TenantRuntimeHost,
)
from tests.asgi import call
from tests.cluster import ORCHESTRATOR, TENANT, orchestrator_definition, specialist_definition
from tests.conftest import local_env
from tests.pg_support import PgWorld, admin_settings, role_password
from tests.test_tenant_host import CHAT, CONTROL, _activate, _agent, _env

OTHER = "tenant-other"
ENV_H6 = "PANASA_ORCHESTRATOR_TEST_ACTIVATION"
WRONG_HASH = "sha256:" + "0" * 64


@pytest.fixture
async def world(tmp_path: Path) -> AsyncIterator[PgWorld]:
    w = PgWorld(tmp_path / "db")
    await w.create()
    try:
        yield w
    finally:
        await w.drop()


async def server_connections(world: PgWorld, role: str | None = None) -> int:
    """Live sessions of the tenant runtime login on this test database (server's view)."""
    rows = await world.query(
        "SELECT count(*) AS n FROM pg_stat_activity WHERE datname = $1 AND usename = $2",
        world.name,
        role or world.credentials["runtime"].role,
    )
    return int(rows[0]["n"])


async def settle(world: PgWorld, expected: int, role: str | None = None) -> int:
    """Backends exit asynchronously after a client closes: wait briefly for ``expected``."""
    count = -1
    for _ in range(50):
        count = await server_connections(world, role)
        if count == expected:
            return count
        await asyncio.sleep(0.1)
    return count


async def chat(app: Any, agent: str | None, version: int, token: str) -> int:
    """One chat turn; ``agent=None`` for a single-agent app (routes at the root)."""
    path = "/chat" if agent is None else f"/agents/{agent}/v{version}/chat"
    return (await call(app, "POST", path, body=CHAT, token=token))[0]


async def deactivate(app: TenantHostApp, agent: str, version: int) -> int:
    path = f"/control/agents/{agent}/versions/{version}"
    return (await call(app, "DELETE", path, token=CONTROL))[0]


def token_of(root: Path, agent: str, version: int = 1) -> str:
    return local_token(root / agent / f"v{version}" / "developer_token")


# --- per-agent topology ---------------------------------------------------------------------


def _single(tmp_path: Path, world: PgWorld) -> dict[str, str]:
    data = tmp_path / "agent"
    write_example(data, data / "catalog.json")
    return local_env(data, **world.env())


def _orchestrator_dir(data: Path) -> dict[str, str]:
    """An orchestrator (H-6 test activation, development) with one specialist pin."""
    specialist = DefinitionArtifact.build(specialist_definition("orders"), created_at=utc_now())
    artifact = DefinitionArtifact.build(orchestrator_definition([specialist]), created_at=utc_now())
    target = data / "definitions" / TENANT / ORCHESTRATOR
    target.mkdir(parents=True, exist_ok=True)
    (target / f"{artifact.version}.json").write_text(artifact.model_dump_json(), encoding="utf-8")
    (data / "catalog.json").write_text(json.dumps(example_catalog()), encoding="utf-8")
    return {
        "TENANT_ID": TENANT,
        "AGENT_ID": ORCHESTRATOR,
        "AGENT_DEFINITION_VERSION": str(artifact.version),
        "AGENT_DEFINITION_HASH": artifact.definition_hash,
        ENV_H6: "enabled-incomplete",
    }


async def test_a_standard_composition_uses_one_pool_and_closes_it(
    tmp_path: Path, world: PgWorld
) -> None:
    env = _single(tmp_path, world)
    composition = await compose_runtime(env)
    app = create_app(composition)
    token = local_token(Path(env["PANASA_LOCAL_DATA_DIR"]) / "developer_token")
    for _ in range(3):  # stores, quota, audit and the tree-spend ledger all in use
        assert await chat(app, None, 1, token) == 200
    assert composition.owned_pools is not None
    assert composition.providers.stores.pools is composition.owned_pools  # one pool set
    assert 1 <= await server_connections(world) <= 10  # one pool's maximum, not 2-3 pools
    await composition.aclose()
    await composition.aclose()  # idempotent
    assert await settle(world, 0) == 0


async def test_the_app_lifespan_releases_the_compositions_connections(
    tmp_path: Path, world: PgWorld
) -> None:
    env = _single(tmp_path, world)
    composition = await compose_runtime(env)
    app = create_app(composition)
    token = local_token(Path(env["PANASA_LOCAL_DATA_DIR"]) / "developer_token")
    async with app.router.lifespan_context(app):
        assert await chat(app, None, 1, token) == 200
        assert await server_connections(world) >= 1
    assert await settle(world, 0) == 0  # a process shutdown no longer relies on exit


async def test_repeated_orchestrator_start_stop_cycles_leave_no_pool(
    tmp_path: Path, world: PgWorld
) -> None:
    """R4: the orchestrator's tree-spend ledger and its registry stores used to open their
    own pools, released only at process exit."""
    data = tmp_path / "orchestrator"
    env = local_env(data, **world.env(), **_orchestrator_dir(data))
    for _ in range(3):
        composition = await compose_runtime(env)
        assert composition.role == "orchestrator"
        token = local_token(data / "developer_token")
        # the specialist is unreachable: a refusal or failed delegation, never a crash
        assert await chat(create_app(composition), None, 1, token) != 500
        assert await server_connections(world) <= 10
        await composition.aclose()
        assert await settle(world, 0) == 0


async def test_a_composition_that_fails_part_way_releases_its_pool(
    tmp_path: Path, world: PgWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The runner (Harness, stores, ledger) is up and HOLDS connections, then a later
    composition step fails: the pool opened for it is released before the refusal."""
    env = _single(tmp_path, world)
    original = LocalRunner.start
    connected: list[int] = []

    async def start_and_connect(runner_env: Any, **kwargs: Any) -> Any:
        runner = await original(runner_env, **kwargs)
        assert runner.owned_pools is not None  # the per-agent runner owns ONE pool set
        await runner.owned_pools.pool(TENANT)  # connected (schema verified)
        connected.append(await server_connections(world))
        return runner

    def later_step_fails(*_: Any, **__: Any) -> Any:
        raise HarnessStartupError(["injected_after_connect"])

    monkeypatch.setattr(LocalRunner, "start", start_and_connect)
    monkeypatch.setattr(
        "panasa_runtime_api.composition.LocalOperatorAuthenticator", later_step_fails
    )
    for _ in range(3):
        with pytest.raises(HarnessStartupError):
            await compose_runtime(env)
        assert await settle(world, 0) == 0
    assert connected and all(n >= 1 for n in connected)
    # a pin the stored artifact does not match is refused too, holding nothing afterwards
    monkeypatch.undo()
    env["AGENT_DEFINITION_HASH"] = WRONG_HASH
    with pytest.raises(Exception, match=r"integrity"):
        await compose_runtime(env)
    assert await settle(world, 0) == 0


# --- shared tenant runtime ------------------------------------------------------------------


def _host(tmp_path: Path, world: PgWorld, **extra: str) -> TenantHostApp:
    env = _env(tmp_path, TENANT, **world.env(), **extra)
    return TenantHostApp(TenantRuntimeHost.from_env(env), recovery_interval=None)


async def _resources(app: TenantHostApp) -> dict[str, Any]:
    status, body = await call(app, "GET", "/control/resources", token=CONTROL)
    assert status == 200
    return body  # type: ignore[no-any-return]


async def _ready(app: TenantHostApp, agent: str, version: int = 1) -> str:
    digest = _agent(app.host.root, TENANT, agent, version)
    assert (await _activate(app, agent, version, digest))[0] == 200
    return token_of(app.host.root, agent, version)


async def test_many_agents_share_one_budgeted_pool_under_concurrency(
    tmp_path: Path, world: PgWorld
) -> None:
    app = _host(tmp_path, world, **{ENV_DB_MAX_CONNECTIONS: "3"})
    agents = ("payments", "orders", "billing", "refunds")
    tokens = {a: await _ready(app, a) for a in agents}
    statuses = await asyncio.gather(*(chat(app, a, 1, tokens[a]) for a in agents for _ in range(3)))
    assert statuses == [200] * 12  # they waited for a connection; none was lost
    resources = await _resources(app)
    assert resources["agents"] == 4
    database = resources["database"]
    assert database["budget"] == 3 and database["max"] == 3
    assert database["open"] <= 3 and database["waiting"] == 0
    assert await server_connections(world) <= 3  # four agents, one tenant budget
    await app.host.close()
    assert await settle(world, 0) == 0


async def test_activation_replacement_rollback_and_deactivation_stay_within_budget(
    tmp_path: Path, world: PgWorld
) -> None:
    app = _host(tmp_path, world, **{ENV_DB_MAX_CONNECTIONS: "2"})
    root = app.host.root
    orders = await _ready(app, "orders")
    digests = {v: _agent(root, TENANT, "payments", v) for v in (1, 2)}
    for version in (1, 2, 1, 2):  # deploy, upgrade, roll back, upgrade again
        assert (await _activate(app, "payments", version, digests[version]))[0] == 200
        assert await chat(app, "payments", version, token_of(root, "payments", version)) == 200
        assert await deactivate(app, "payments", 3 - version) in (200, 404)
        # the other agent keeps working on the shared pool: nothing it uses was closed
        assert await chat(app, "orders", 1, orders) == 200
        assert await server_connections(world) <= 2
    # a recompose of the same version (replacement) drains the old composition only
    (root / "payments" / "v2" / "trust.json").write_text("{}", encoding="utf-8")
    status, body = await _activate(app, "payments", 2, digests[2])
    assert (status, body["outcome"]) == (200, "replaced")
    await asyncio.gather(*list(app.host._draining))
    assert await chat(app, "orders", 1, orders) == 200
    assert await chat(app, "payments", 2, token_of(root, "payments", 2)) == 200
    assert (await _resources(app))["database"]["open"] <= 2
    await app.host.close()
    assert await settle(world, 0) == 0


async def test_failed_activations_never_leak_or_disturb_the_shared_pool(
    tmp_path: Path, world: PgWorld
) -> None:
    app = _host(tmp_path, world, **{ENV_DB_MAX_CONNECTIONS: "2"})
    orders = await _ready(app, "orders")
    _agent(app.host.root, TENANT, "payments")
    for _ in range(5):
        assert (await _activate(app, "payments", 1, WRONG_HASH))[0] == 409
    assert app.host.get("payments", 1) is None
    assert await chat(app, "orders", 1, orders) == 200
    assert await server_connections(world) <= 2
    await app.host.close()
    assert await settle(world, 0) == 0


async def test_repeated_orchestrator_activation_cycles_in_the_shared_runtime(
    tmp_path: Path, world: PgWorld
) -> None:
    app = _host(tmp_path, world, **{ENV_DB_MAX_CONNECTIONS: "2", ENV_H6: "enabled-incomplete"})
    root = app.host.root
    pin = _orchestrator_dir(root / ORCHESTRATOR / "v1")
    for _ in range(3):
        status, body = await _activate(app, ORCHESTRATOR, 1, pin["AGENT_DEFINITION_HASH"])
        assert (status, body["role"]) == (200, "orchestrator")
        assert await chat(app, ORCHESTRATOR, 1, token_of(root, ORCHESTRATOR)) != 500
        assert await deactivate(app, ORCHESTRATOR, 1) == 200
        await asyncio.gather(*list(app.host._draining))
        assert await server_connections(world) <= 2
    await app.host.close()
    assert await settle(world, 0) == 0


async def test_exhausting_the_tenant_budget_fails_fast_and_recovers(
    tmp_path: Path, world: PgWorld
) -> None:
    # F72-D6: 0.5 s is the lowest accepted admission timeout (was 0.3 s before F7.2)
    app = _host(tmp_path, world, **{ENV_DB_MAX_CONNECTIONS: "1", ENV_DB_ACQUIRE_TIMEOUT: "0.5"})
    token = await _ready(app, "payments")
    assert app.host.pools is not None
    pool = await app.host.pools.pool(TENANT)
    held = await pool.acquire()  # every connection of the budget is busy
    try:
        with pytest.raises(PoolExhaustedError):
            await pool.acquire()
        clock = asyncio.get_running_loop().time
        started = clock()
        seen: dict[str, str] = {}
        status, body = await call(
            app, "POST", "/agents/payments/v1/chat", body=CHAT, token=token, response_headers=seen
        )
        # F71-D8: exhausted at admission, before anything executed: retry-safe
        assert (status, body) == (503, {"detail": "runtime_busy", "retry_safe": True})
        assert seen["retry-after"] == "1"  # AR-1120-1: callers back off, bounded retries
        assert clock() - started < 10
        assert await server_connections(world) == 1  # the budget held: no extra connection
    finally:
        await pool.release(held)
    assert await chat(app, "payments", 1, token) == 200
    database = (await _resources(app))["database"]
    assert database["waiting"] == 0 and database["exhausted"] >= 1  # monitored
    await app.host.close()
    assert await settle(world, 0) == 0


async def test_shutdown_waits_for_in_flight_work_then_returns_to_zero(
    tmp_path: Path, world: PgWorld
) -> None:
    app = _host(tmp_path, world, **{ENV_DB_MAX_CONNECTIONS: "2"})
    await _ready(app, "payments")
    activation = app.host.get("payments", 1)
    assert activation is not None and app.host.pools is not None
    pool = await app.host.pools.pool(TENANT)
    connection = await pool.acquire()  # an in-flight request mid-transaction
    activation.inflight += 1
    activation.idle.clear()
    closing = asyncio.create_task(app.host.close())
    await asyncio.sleep(0.5)
    assert not closing.done()  # shutdown waits for the in-flight request
    assert await connection.fetchval("SELECT 1") == 1  # its connection is still usable
    await pool.release(connection)
    activation.inflight -= 1
    activation.idle.set()
    await asyncio.wait_for(closing, 30)
    assert await settle(world, 0) == 0


async def test_connections_recover_after_the_server_ends_them(
    tmp_path: Path, world: PgWorld
) -> None:
    app = _host(tmp_path, world, **{ENV_DB_MAX_CONNECTIONS: "2"})
    token = await _ready(app, "payments")
    assert await chat(app, "payments", 1, token) == 200
    admin = await connect(admin_settings("postgres", world.name), application_name="test")
    try:  # a database restart / failover ends every session of the tenant login
        await admin.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = $1 AND usename = $2",
            world.name,
            world.credentials["runtime"].role,
        )
    finally:
        await admin.close()
    assert await settle(world, 0) == 0
    assert await chat(app, "payments", 1, token) == 200
    assert 1 <= await server_connections(world) <= 2
    await app.host.close()
    assert await settle(world, 0) == 0


async def test_a_tenant_runtime_pool_never_serves_another_tenant(
    tmp_path: Path, world: PgWorld
) -> None:
    provisioner = await connect(
        admin_settings("panasa_provisioner", world.name), application_name="test"
    )
    try:
        other = await provision(
            provisioner, OTHER, "runtime", password=role_password(role_name(OTHER, "runtime"))
        )
    finally:
        await provisioner.close()
    world.credentials["other"] = other  # dropped with the world's roles
    app = _host(tmp_path, world, **{ENV_DB_MAX_CONNECTIONS: "2"})
    token = await _ready(app, "payments")
    assert await chat(app, "payments", 1, token) == 200
    assert app.host.pools is not None and app.host._lent is not None
    for pools in (app.host.pools, app.host._lent):
        with pytest.raises(UnknownTenantError):
            await pools.pool(OTHER)  # one tenant, one credential
    assert app.host.pools.tenants() == [TENANT]
    assert await server_connections(world, other.role) == 0  # never logs in as another tenant
    # the other tenant's own login sees none of this tenant's rows (row-level security)
    theirs = StaticTenantPools(
        {OTHER: world.settings("runtime").with_user(other.role, other.password)},
        application_name="test",
    )
    try:
        async with tenant_tx(theirs, OTHER) as db:
            assert await db.fetchval("SELECT count(*) FROM panasa.audit_events") == 0
        with pytest.raises(UnknownTenantError):
            async with tenant_tx(theirs, TENANT):
                pass
    finally:
        await theirs.close()
    mine = await world.query(
        "SELECT count(*) AS n FROM panasa.audit_events WHERE tenant_id = $1", TENANT
    )
    assert mine[0]["n"] > 0
    await app.host.close()
    assert await settle(world, 0) == 0
