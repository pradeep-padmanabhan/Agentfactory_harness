"""D16F F2 (AR-1118-16): the shared Harness runtime of ONE tenant, in process.

Many agents of one tenant in one host; every agent composed by the unchanged single-agent
path (its own credential, stores, audit and Harness verification); the tenant fixed by the
deployment environment and never by a request; control and agent credentials separated;
per-tenant and per-agent limits; failed activations isolated; rollback and shutdown."""

import asyncio
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from agent_harness.errors import HarnessStartupError
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.runner import example_catalog, example_definition
from panasa_runtime_core.config import DefinitionArtifact
from panasa_runtime_core.contracts import utc_now

from panasa_runtime_api.composition import RuntimeComposition, compose_runtime
from panasa_runtime_api.tenant_host import (
    ENV_CONTROL_TOKEN_FILE,
    ENV_MAX_AGENT_INFLIGHT,
    ENV_MAX_AGENTS,
    ENV_ROOT,
    ActivationRequest,
    TenantHostApp,
    TenantRuntimeHost,
)
from tests.asgi import call

CONTROL = "c" * 48
CHAT = {"message": "What is the status of order 42?", "session_id": "s-1"}


def _agent(root: Path, tenant: str, agent_id: str, version: int = 1, *, owner: str = "") -> str:
    """The deployer's preparation of one agent version under the tenant root. ``owner``
    writes ANOTHER tenant's artifact into the directory (a spoofing attempt)."""
    definition = example_definition(owner or tenant, agent_id)
    if version != 1:
        definition = definition.model_copy(update={"version": version})
    artifact = DefinitionArtifact.build(definition, created_at=utc_now())
    data = root / agent_id / f"v{version}"
    target = data / "definitions" / artifact.tenant_id / agent_id
    target.mkdir(parents=True, exist_ok=True)
    (target / f"{version}.json").write_text(artifact.model_dump_json(), encoding="utf-8")
    (data / "catalog.json").write_text(json.dumps(example_catalog()), encoding="utf-8")
    return artifact.definition_hash


def _env(tmp: Path, tenant: str, **extra: str) -> dict[str, str]:
    root = tmp / "runtimes" / tenant
    root.mkdir(parents=True, exist_ok=True)
    token = tmp / f"{tenant}-control"
    token.write_text(CONTROL, encoding="utf-8")
    env = {
        "RUNTIME_ENVIRONMENT": "development",
        "PANASA_DEPLOYMENT_TARGET": "local",
        "PANASA_MODEL_MODE": "mock",
        "TENANT_ID": tenant,
        ENV_ROOT: str(root),
        ENV_CONTROL_TOKEN_FILE: str(token),
        # F7-D2 (AR-1124-5): the activation mode is explicit; local development is pin-only
        "PANASA_TENANT_ACTIVATION": "pin-only",
    }
    env.update(extra)
    return env


def _root(env: Mapping[str, str]) -> Path:
    return Path(env[ENV_ROOT])


def _token(env: Mapping[str, str], agent: str, version: int = 1) -> str:
    return local_token(_root(env) / agent / f"v{version}" / "developer_token")


async def _activate(app: TenantHostApp, agent: str, version: int, hash_: str, **body: Any) -> Any:
    return await call(
        app,
        "PUT",
        f"/control/agents/{agent}/versions/{version}",
        body={"definition_hash": hash_, **body},
        token=CONTROL,
    )


def _app(env: dict[str, str], **kwargs: Any) -> TenantHostApp:
    return TenantHostApp(TenantRuntimeHost.from_env(env, **kwargs), recovery_interval=None)


# --- start-up refusals --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"TENANT_ID": ""}, "tenant_host_tenant_invalid"),
        ({"TENANT_ID": "../other"}, "tenant_host_tenant_invalid"),
        ({"AGENT_ID": "payments"}, "tenant_host_agent_pin_forbidden"),
        ({"AGENT_DEFINITION_VERSION": "1"}, "tenant_host_agent_pin_forbidden"),
        ({"PANASA_LOCAL_DATA_DIR": "/x"}, "tenant_host_agent_pin_forbidden"),
        ({ENV_ROOT: "does-not-exist"}, "tenant_host_root_missing"),
        ({ENV_CONTROL_TOKEN_FILE: ""}, "tenant_host_control_token_missing"),
        ({ENV_CONTROL_TOKEN_FILE: "missing-file"}, "tenant_host_control_token_unreadable"),
        ({ENV_MAX_AGENTS: "0"}, "tenant_host_limit_invalid"),
        ({ENV_MAX_AGENTS: "many"}, "tenant_host_limit_invalid"),
    ],
)
def test_the_host_refuses_to_start_without_a_single_safe_tenant(
    tmp_path: Path, change: dict[str, str], reason: str
) -> None:
    env = _env(tmp_path, "tenant-a")
    env.update(change)
    with pytest.raises(HarnessStartupError) as refused:
        TenantRuntimeHost.from_env(env)
    assert reason in refused.value.reasons


def test_a_weak_control_credential_is_refused(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    Path(env[ENV_CONTROL_TOKEN_FILE]).write_text("short", encoding="utf-8")
    with pytest.raises(HarnessStartupError, match="tenant_host_control_token_weak"):
        TenantRuntimeHost.from_env(env)


# --- many agents, one tenant --------------------------------------------------------------


async def test_many_agents_of_one_tenant_share_one_host_with_separate_credentials(
    tmp_path: Path,
) -> None:
    env = _env(tmp_path, "tenant-a")
    payments = _agent(_root(env), "tenant-a", "payments")
    orders = _agent(_root(env), "tenant-a", "orders")
    app = _app(env)
    status, first = await _activate(app, "payments", 1, payments)
    assert status == 200 and first["outcome"] == "activated", first
    status, second = await _activate(app, "orders", 1, orders)
    assert status == 200 and second["role"] == "standard"
    _, ready = await call(app, "GET", "/ready")
    assert ready == {"status": "ready", "mode": "tenant-host", "tenant_id": "tenant-a", "agents": 2}

    for agent in ("payments", "orders"):
        status, reply = await call(
            app, "POST", f"/agents/{agent}/v1/chat", body=CHAT, token=_token(env, agent)
        )
        assert status == 200 and reply["run_id"].startswith("run-"), reply
        _, agent_ready = await call(app, "GET", f"/agents/{agent}/v1/ready")
        assert agent_ready["agent_id"] == agent and agent_ready["version"] == 1

    # One agent's credential never reaches another agent; the control credential is not an
    # agent credential either.
    assert (
        await call(app, "POST", "/agents/orders/v1/chat", body=CHAT, token=_token(env, "payments"))
    )[0] == 401
    assert (await call(app, "POST", "/agents/orders/v1/chat", body=CHAT, token=CONTROL))[0] == 401
    assert (await call(app, "POST", "/agents/orders/v2/chat", body=CHAT))[0] == 404
    assert (await call(app, "POST", "/agents/unknown/v1/chat", body=CHAT))[0] == 404


async def test_the_control_channel_needs_the_tenants_control_credential(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    payments = _agent(_root(env), "tenant-a", "payments")
    app = _app(env)
    body = {"definition_hash": payments}
    path = "/control/agents/payments/versions/1"
    assert (await call(app, "PUT", path, body=body))[0] == 401
    assert (await call(app, "PUT", path, body=body, token="x" * 48))[0] == 401
    assert (await call(app, "GET", "/control/agents", token=_token(env, "payments")))[0] == 401
    # A request can never name a tenant, a path or an environment.
    for extra in ({"tenant_id": "tenant-b"}, {"data_dir": "/tmp"}, {"env": {"TENANT_ID": "b"}}):
        assert (await call(app, "PUT", path, body={**body, **extra}, token=CONTROL))[0] == 422
    assert (await call(app, "PUT", path, body={"definition_hash": "md5:1"}, token=CONTROL))[
        0
    ] == 422
    _, listed = await call(app, "GET", "/control/agents", token=CONTROL)
    assert listed == {"tenant_id": "tenant-a", "items": []}


# --- tenant isolation -----------------------------------------------------------------------


async def test_another_tenants_definition_is_never_activated(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    foreign = _agent(_root(env), "tenant-a", "payments", owner="tenant-b")
    app = _app(env)
    status, refused = await _activate(app, "payments", 1, foreign)
    assert status == 409 and refused["detail"]["reasons"], refused
    assert app.host.activations() == []


async def test_two_tenants_have_separate_hosts_and_never_see_each_other(tmp_path: Path) -> None:
    env_a, env_b = _env(tmp_path, "tenant-a"), _env(tmp_path, "tenant-b")
    hash_a = _agent(_root(env_a), "tenant-a", "shared-name")
    hash_b = _agent(_root(env_b), "tenant-b", "shared-name")
    app_a, app_b = _app(env_a), _app(env_b)
    assert (await _activate(app_a, "shared-name", 1, hash_a))[0] == 200
    assert (await _activate(app_b, "shared-name", 1, hash_b))[0] == 200
    assert hash_a != hash_b  # same agent id, different tenants: different definitions
    token_a, token_b = _token(env_a, "shared-name"), _token(env_b, "shared-name")
    assert token_a != token_b
    path = "/agents/shared-name/v1/chat"
    assert (await call(app_a, "POST", path, body=CHAT, token=token_a))[0] == 200
    assert (await call(app_a, "POST", path, body=CHAT, token=token_b))[0] == 401
    assert (await call(app_b, "POST", path, body=CHAT, token=token_a))[0] == 401
    # tenant B's definition hash does not activate on tenant A's host
    assert (await _activate(app_a, "shared-name", 1, hash_b))[0] == 409
    _, ready_a = await call(app_a, "GET", "/agents/shared-name/v1/ready")
    assert ready_a["definition_hash"] == hash_a  # the refusal changed nothing
    for app, tenant in ((app_a, "tenant-a"), (app_b, "tenant-b")):
        activation = app.host.get("shared-name", 1)
        assert activation is not None and activation.composition.tenant_id == tenant


async def test_path_traversal_and_unprepared_agents_are_refused(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    payments = _agent(_root(env), "tenant-a", "payments")
    app = _app(env)
    host = app.host
    for agent in ("..", "a/b", ".hidden", "x" * 200):
        with pytest.raises(Exception) as refused:
            await host.activate(agent, 1, ActivationRequest(definition_hash=payments))
        assert "agent_pin_invalid" in str(refused.value)
    status, body = await _activate(app, "orders", 1, payments)
    assert status == 409 and body["detail"]["reasons"] == ["agent_data_not_prepared"]


# --- versions, rollback, failure isolation ---------------------------------------------------


async def test_versions_replace_roll_back_and_never_restart_unchanged(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    v1 = _agent(_root(env), "tenant-a", "payments", 1)
    v2 = _agent(_root(env), "tenant-a", "payments", 2)
    app = _app(env)
    _, first = await _activate(app, "payments", 1, v1)
    _, again = await _activate(app, "payments", 1, v1)
    assert again["outcome"] == "unchanged" and again["instance_id"] == first["instance_id"]
    assert (await _activate(app, "payments", 2, v2))[1]["outcome"] == "activated"
    # R22: v1 keeps serving while v2 is active; both answer as their own pin.
    for version, expected in ((1, v1), (2, v2)):
        _, ready = await call(app, "GET", f"/agents/payments/v{version}/ready")
        assert ready["definition_hash"] == expected
    assert (await call(app, "DELETE", "/control/agents/payments/versions/1", token=CONTROL))[
        0
    ] == 200
    assert (await call(app, "GET", "/agents/payments/v1/ready"))[0] == 404
    assert (await call(app, "DELETE", "/control/agents/payments/versions/1", token=CONTROL))[
        0
    ] == 404
    # Rollback: the old version is activated again from its immutable artifact.
    _, back = await _activate(app, "payments", 1, v1)
    assert back["outcome"] == "activated" and back["instance_id"] != first["instance_id"]
    status, reply = await call(
        app, "POST", "/agents/payments/v1/chat", body=CHAT, token=_token(env, "payments")
    )
    assert status == 200, reply


async def test_a_failed_activation_changes_nothing_that_was_serving(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    payments = _agent(_root(env), "tenant-a", "payments")
    orders = _agent(_root(env), "tenant-a", "orders")
    calls: list[str] = []

    async def compose(agent_env: Mapping[str, str]) -> RuntimeComposition:
        calls.append(agent_env["AGENT_ID"])
        if agent_env["AGENT_ID"] == "orders" and len(calls) > 2:
            raise HarnessStartupError(["definition_rejected"])
        return await compose_runtime(agent_env)

    app = _app(env, compose=compose)
    assert (await _activate(app, "payments", 1, payments))[0] == 200
    _, before = await _activate(app, "orders", 1, orders)
    # A replacement of orders fails (new trust input forces a recompose): it is refused...
    (_root(env) / "orders" / "v1" / "trust.json").write_text("{}", encoding="utf-8")
    status, refused = await _activate(app, "orders", 1, orders)
    assert (status, refused["detail"]["reasons"]) == (409, ["definition_rejected"])
    # ...the previous orders activation and every other agent keep serving unchanged.
    assert app.host.get("orders", 1).instance_id == before["instance_id"]  # type: ignore[union-attr]
    for agent in ("payments", "orders"):
        status, _ = await call(
            app, "POST", f"/agents/{agent}/v1/chat", body=CHAT, token=_token(env, agent)
        )
        assert status == 200
    # a definition hash that does not match the artifact is refused by the Harness pin check
    wrong = "sha256:" + "0" * 64
    _agent(_root(env), "tenant-a", "billing")
    assert (await _activate(app, "billing", 1, wrong))[0] == 409
    assert app.host.get("billing", 1) is None


async def test_h6_switch_reaches_only_orchestrator_compositions(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a", PANASA_ORCHESTRATOR_TEST_ACTIVATION="enabled-incomplete")
    payments = _agent(_root(env), "tenant-a", "payments")
    seen: list[dict[str, str]] = []

    async def compose(agent_env: Mapping[str, str]) -> RuntimeComposition:
        seen.append(dict(agent_env))
        return await compose_runtime(agent_env)

    app = _app(env, compose=compose)
    assert (await _activate(app, "payments", 1, payments))[0] == 200
    assert "PANASA_ORCHESTRATOR_TEST_ACTIVATION" not in seen[0]
    assert seen[0]["TENANT_ID"] == "tenant-a" and seen[0]["AGENT_ID"] == "payments"


# --- limits ---------------------------------------------------------------------------------


async def test_agent_and_concurrency_limits_refuse_without_queueing(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a", **{ENV_MAX_AGENTS: "1", ENV_MAX_AGENT_INFLIGHT: "1"})
    payments = _agent(_root(env), "tenant-a", "payments")
    orders = _agent(_root(env), "tenant-a", "orders")
    app = _app(env)
    assert (await _activate(app, "payments", 1, payments))[0] == 200
    status, body = await _activate(app, "orders", 1, orders)
    assert (status, body["detail"]["reasons"]) == (429, ["tenant_runtime_agent_limit"])
    activation = app.host.get("payments", 1)
    assert activation is not None
    activation.inflight = 1  # one request already in flight for this agent
    token = _token(env, "payments")
    seen: dict[str, str] = {}
    assert await call(
        app, "POST", "/agents/payments/v1/chat", body=CHAT, token=token, response_headers=seen
    ) == (429, {"detail": "runtime_busy"})
    assert seen["retry-after"] == "1"  # AR-1120-1: back off before retrying
    assert app.host.resources()["rejected_busy"] == 1  # monitored
    activation.inflight = 0
    assert (await call(app, "POST", "/agents/payments/v1/chat", body=CHAT, token=token))[0] == 200


async def test_concurrent_requests_to_several_agents_all_complete(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    agents = [f"agent-{n}" for n in range(3)]
    app = _app(env)
    for agent in agents:
        assert (await _activate(app, agent, 1, _agent(_root(env), "tenant-a", agent)))[0] == 200
    replies = await asyncio.gather(
        *[
            call(
                app,
                "POST",
                f"/agents/{agent}/v1/chat",
                body={**CHAT, "session_id": f"s-{n}"},
                token=_token(env, agent),
            )
            for n in range(2)
            for agent in agents
        ]
    )
    assert [status for status, _ in replies] == [200] * 6
    assert len({reply["run_id"] for _, reply in replies}) == 6
    assert all(a.inflight == 0 for a in app.host.activations())


# --- delegation routing, shutdown -------------------------------------------------------------


async def test_root_delegations_are_routed_only_by_an_exact_pin(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    app = _app(env)
    assert (await call(app, "POST", "/delegations", raw=b"not json"))[0] == 400
    assert (await call(app, "POST", "/delegations", raw=b"x" * (300 * 1024)))[0] == 413
    assert (await call(app, "GET", "/delegations"))[0] == 404


async def test_tenant_shutdown_stops_every_agent(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    payments = _agent(_root(env), "tenant-a", "payments")
    app = _app(env)
    assert (await _activate(app, "payments", 1, payments))[0] == 200
    await app.host.sweep()  # one pass over every agent never raises
    await app.host.close()
    assert app.host.activations() == []
    status, _ = await call(
        app, "POST", "/agents/payments/v1/chat", body=CHAT, token=_token(env, "payments")
    )
    assert status == 404


def test_the_start_up_contract_names_are_pinned() -> None:
    """The Factory deploys this host with literal names (it never imports runtime code;
    pinned on its side in ``control-plane/tests/test_tenant_supervisor.py``)."""
    from panasa_runtime_api import tenant_host

    assert tenant_host.ENV_MODE == "PANASA_RUNTIME_MODE"
    assert tenant_host.TENANT_HOST == "tenant-host"
    assert tenant_host.ENV_ROOT == "PANASA_TENANT_RUNTIME_ROOT"
    assert tenant_host.ENV_CONTROL_TOKEN_FILE == "PANASA_TENANT_CONTROL_TOKEN_FILE"
    assert tenant_host.TRUST_FILE == "trust.json"
    assert tenant_host.ENDPOINTS_FILE == "specialist_endpoints.json"


# --- D16F-F2-R1: activation authority stays with the Harness --------------------------------
# The host is not an approval system: it can only start what the Harness itself verifies
# (signed activation in production, pin-only only where the Harness permits it outside
# production), the Factory's request cannot carry any authorisation, and every run is
# re-checked by the Harness. The customer-signed activation path (and revocation during
# execution) is proven on the AWS composition: providers-aws/tests/test_activation_runtime.py.


async def test_without_pin_only_permission_the_host_activates_nothing(tmp_path: Path) -> None:
    """No customer-signed activation source (local composition) and pin-only not permitted:
    the Harness refuses, so the host has nothing to serve."""
    env = _env(tmp_path, "tenant-a", PANASA_ALLOW_PIN_ONLY="false")
    payments = _agent(_root(env), "tenant-a", "payments")
    app = _app(env)
    status, refused = await _activate(app, "payments", 1, payments)
    assert status == 409, refused
    assert any("activation" in r for r in refused["detail"]["reasons"]), refused
    assert app.host.activations() == []


async def test_production_never_activates_an_unsigned_composition(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a", RUNTIME_ENVIRONMENT="production")
    payments = _agent(_root(env), "tenant-a", "payments")
    app = _app(env)
    status, refused = await _activate(app, "payments", 1, payments)
    assert status == 409 and refused["detail"]["reasons"], refused
    assert app.host.activations() == []


@pytest.mark.parametrize(
    "smuggled",
    [
        {"activation": {"signature": "x"}},
        {"approved": True},
        {"tenant_id": "tenant-b"},
        {"environment": "development"},
        {"allow_pin_only": True},
        {"signed_activation_record": "x"},
    ],
)
async def test_an_activation_request_cannot_carry_authorisation(
    tmp_path: Path, smuggled: dict[str, Any]
) -> None:
    env = _env(tmp_path, "tenant-a")
    payments = _agent(_root(env), "tenant-a", "payments")
    app = _app(env)
    status, _ = await _activate(app, "payments", 1, payments, **smuggled)
    assert status == 422
    assert app.host.activations() == []


async def test_every_run_in_the_shared_host_is_rechecked_by_the_harness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A withdrawn activation (revocation, expiry, unknown status) is enforced by the Harness
    before the NEXT run of that agent; the host caches no authorisation and other agents'
    activations are unaffected."""
    from agent_harness.errors import ActivationRefusedError as HarnessActivationRefused
    from agent_harness.runtime import HarnessRuntime

    env = _env(tmp_path, "tenant-a")
    app = _app(env)
    for agent in ("payments", "orders"):
        assert (await _activate(app, agent, 1, _agent(_root(env), "tenant-a", agent)))[0] == 200
    original = HarnessRuntime.verify_activation_now
    checked: list[str] = []

    async def withdrawn_for_payments(self: HarnessRuntime, definition: Any) -> None:
        checked.append(definition.definition.agent_id)
        if definition.definition.agent_id == "payments":
            raise HarnessActivationRefused(["activation_revoked"])
        await original(self, definition)

    monkeypatch.setattr(HarnessRuntime, "verify_activation_now", withdrawn_for_payments)
    token = _token(env, "payments")
    assert await call(app, "POST", "/agents/payments/v1/chat", body=CHAT, token=token) == (
        503,
        {"detail": "Agent not active"},
    )
    other = _token(env, "orders")
    assert (await call(app, "POST", "/agents/orders/v1/chat", body=CHAT, token=other))[0] == 200
    # checked per run, per agent: admission, then (orders only) response release (F71-D9)
    assert checked == ["payments", "orders", "orders"]
    assert app.host.get("payments", 1) is not None  # the version stays published; runs refuse


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"PANASA_TENANT_DB_MAX_CONNECTIONS": "0"}, "tenant_host_db_budget_invalid"),
        ({"PANASA_TENANT_DB_MAX_CONNECTIONS": "101"}, "tenant_host_db_budget_invalid"),
        ({"PANASA_TENANT_DB_MAX_CONNECTIONS": "many"}, "tenant_host_db_budget_invalid"),
        ({"PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS": "0"}, "tenant_host_db_budget_invalid"),
        ({"PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS": "61"}, "tenant_host_db_budget_invalid"),
        ({"PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS": "soon"}, "tenant_host_db_budget_invalid"),
        # D16F F7.2 (F72-D6): admission [0.5, 10] s, critical [1, 15] s and >= admission,
        # reserve [1, budget/2]
        ({"PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS": "0.25"}, "tenant_host_db_budget_invalid"),
        ({"PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS": "10.5"}, "tenant_host_db_budget_invalid"),
        (
            {"PANASA_TENANT_DB_CRITICAL_ACQUIRE_TIMEOUT_SECONDS": "0.5"},
            "tenant_host_db_budget_invalid",
        ),
        (
            {"PANASA_TENANT_DB_CRITICAL_ACQUIRE_TIMEOUT_SECONDS": "16"},
            "tenant_host_db_budget_invalid",
        ),
        (
            {
                "PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS": "8",
                "PANASA_TENANT_DB_CRITICAL_ACQUIRE_TIMEOUT_SECONDS": "5",
            },
            "tenant_host_db_budget_invalid",
        ),
        ({"PANASA_TENANT_DB_RESERVED_CONNECTIONS": "0"}, "tenant_host_db_budget_invalid"),
        ({"PANASA_TENANT_DB_RESERVED_CONNECTIONS": "6"}, "tenant_host_db_budget_invalid"),
        ({"PANASA_TENANT_DB_RESERVED_CONNECTIONS": "two"}, "tenant_host_db_budget_invalid"),
        ({"PANASA_STORE_BACKEND": "mysql"}, "tenant_host_store_backend_invalid"),
    ],
)
def test_an_invalid_connection_budget_is_refused(
    tmp_path: Path, change: dict[str, str], reason: str
) -> None:
    with pytest.raises(HarnessStartupError) as refused:
        TenantRuntimeHost.from_env(_env(tmp_path, "tenant-a", **change))
    assert reason in refused.value.reasons


def test_the_f72_connection_defaults() -> None:
    from panasa_runtime_api.tenant_host import _limits

    limits, problems = _limits({})
    assert problems == [] and limits is not None
    assert limits.db_acquire_timeout == 2.0 and limits.db_critical_acquire_timeout == 5.0
    assert limits.db_max_connections == 10 and limits.db_reserved_connections == 2
    one, _ = _limits({"PANASA_TENANT_DB_MAX_CONNECTIONS": "1"})
    assert one is not None and one.db_reserved_connections == 0  # never the only connection
    three, _ = _limits({"PANASA_TENANT_DB_MAX_CONNECTIONS": "3"})
    assert three is not None and three.db_reserved_connections == 1


async def test_sqlite_hosts_have_no_pool_and_report_no_database(tmp_path: Path) -> None:
    env = _env(tmp_path, "tenant-a")
    app = _app(env)
    assert app.host.pools is None
    status, body = await call(app, "GET", "/control/resources", token=CONTROL)
    assert status == 200 and body["database"] is None and body["agents"] == 0
    assert (await call(app, "GET", "/control/resources", token="x" * 48))[0] == 401


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"PANASA_TENANT_DELIVERY": "push"}, "tenant_host_delivery_invalid"),
        # D-R3-5: the authoritative desired state is PostgreSQL only
        ({"PANASA_TENANT_DELIVERY": "reconcile"}, "tenant_host_reconcile_requires_postgres"),
        # D16F F5-D1 (AR-1123-7) replaced "tenant_host_artifact_store_not_available": S3 is now
        # accepted, but never without its bucket, owner, tenant key and region
        (
            {"PANASA_TENANT_DELIVERY": "reconcile", "PANASA_ARTIFACT_STORE": "s3"},
            "tenant_host_missing:PANASA_ARTIFACT_BUCKET",
        ),
        (
            {"PANASA_TENANT_DELIVERY": "reconcile", "PANASA_ARTIFACT_STORE": "s3"},
            "tenant_host_missing:PANASA_ARTIFACT_KMS_KEY_ARN",
        ),
        # artifact or signed-activation settings are refused, never ignored, out of their mode
        ({"PANASA_ARTIFACT_STORE": "s3"}, "tenant_host_artifact_store_without_reconcile"),
        ({"PANASA_ARTIFACT_BUCKET": "b-1"}, "tenant_host_artifact_store_without_reconcile"),
        (
            {"PANASA_TRUST_ANCHORS_FILE": "anchors.json"},
            "tenant_host_signed_activation_settings_without_mode",
        ),
        ({"PANASA_TENANT_ACTIVATION": "maybe"}, "tenant_host_activation_invalid"),
        (
            {"PANASA_TENANT_DELIVERY": "reconcile", "PANASA_ARTIFACT_STORE": "ftp"},
            "tenant_host_artifact_store_invalid",
        ),
        ({"PANASA_TENANT_DELIVERY": "reconcile"}, "tenant_host_artifact_store_missing"),
        (
            {"PANASA_TENANT_DELIVERY": "reconcile", "PANASA_TENANT_RECONCILE_SECONDS": "0"},
            "tenant_host_reconcile_interval_invalid",
        ),
    ],
)
def test_an_incomplete_reconcile_configuration_is_refused(
    tmp_path: Path, change: dict[str, str], reason: str
) -> None:
    with pytest.raises(HarnessStartupError) as refused:
        TenantRuntimeHost.from_env(_env(tmp_path, "tenant-a", **change))
    assert reason in refused.value.reasons
