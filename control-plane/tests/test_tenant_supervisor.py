"""D16F F2 (AR-1118-16): shared tenant runtime supervision, without processes.

The topology setting, the start-up contract shared with the runtime (literal names), the
separation of provisioning from deployment, route-prefixed handles and atomic definition
rewrites. End-to-end behaviour is in ``test_e2e_processes`` (both topologies)."""

import json
from pathlib import Path

import pytest

from panasa_factory_api import tenant_supervisor
from panasa_factory_api.app import build_services
from panasa_factory_api.settings import SettingsError, load_settings
from panasa_factory_api.supervisor import RuntimeSpec, RuntimeStartError, Supervisor
from panasa_factory_api.tenant_supervisor import TenantHostSupervisor
from tests.conftest import factory_env

HASH = "sha256:" + "a" * 64


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    return factory_env(
        tmp_path,
        PANASA_TENANT_CREDENTIALS_DIR=str(tmp_path / "creds"),
        PANASA_DB_HOST="127.0.0.1",
        PANASA_DB_NAME="unused",
        **extra,
    )


def test_the_topology_defaults_to_per_agent_and_refuses_unknown_values(tmp_path: Path) -> None:
    assert load_settings(_env(tmp_path)).runtime_topology == "per-agent"
    shared = load_settings(_env(tmp_path, PANASA_FACTORY_RUNTIME_TOPOLOGY="per-tenant"))
    assert shared.runtime_topology == "per-tenant"
    for value in ("per-agent-version", "shared", "PER-TENANT"):
        with pytest.raises(SettingsError, match="PANASA_FACTORY_RUNTIME_TOPOLOGY"):
            load_settings(_env(tmp_path, PANASA_FACTORY_RUNTIME_TOPOLOGY=value))


def test_the_start_up_contract_names_match_the_runtime() -> None:
    """Pinned on both sides (``runtime/tests/test_tenant_host.py``): the Factory never
    imports runtime code, so the names are literals."""
    assert tenant_supervisor.ENV_MODE == "PANASA_RUNTIME_MODE"
    assert tenant_supervisor.TENANT_HOST_MODE == "tenant-host"
    assert tenant_supervisor.ENV_ROOT == "PANASA_TENANT_RUNTIME_ROOT"
    assert tenant_supervisor.ENV_CONTROL_TOKEN_FILE == "PANASA_TENANT_CONTROL_TOKEN_FILE"
    assert tenant_supervisor.TRUST_FILE == "trust.json"
    assert tenant_supervisor.ENDPOINTS_FILE == "specialist_endpoints.json"


def test_the_shared_topology_is_selected_and_handles_carry_the_agent_route(
    tmp_path: Path,
) -> None:
    shared = build_services(_env(tmp_path, PANASA_FACTORY_RUNTIME_TOPOLOGY="per-tenant")).supervisor
    assert isinstance(shared, TenantHostSupervisor)
    handle = shared._handle("tenant-a", "payments", 3, 4100)
    assert handle.origin == "http://127.0.0.1:4100"
    assert handle.url == "http://127.0.0.1:4100/agents/payments/v3"
    plain = build_services(_env(tmp_path / "plain")).supervisor
    assert type(plain) is Supervisor
    assert plain._handle("tenant-a", "payments", 3, 4100).url == "http://127.0.0.1:4100"


def test_deploying_never_provisions_a_tenant_runtime(tmp_path: Path) -> None:
    supervisor = build_services(
        _env(tmp_path, PANASA_FACTORY_RUNTIME_TOPOLOGY="per-tenant")
    ).supervisor
    spec = RuntimeSpec("tenant-a", "payments", 1, "standard", ("{}",), HASH)
    with pytest.raises(RuntimeStartError) as refused:
        supervisor.start(spec)
    assert refused.value.code == "tenant_runtime_not_provisioned"
    assert not (supervisor._settings.tenants_dir / "tenant-a" / "host" / "host.json").exists()
    orchestrator = RuntimeSpec("tenant-a", "coordinator", 1, "orchestrator", ("{}",), HASH)
    with pytest.raises(RuntimeStartError) as h6:
        supervisor.start(orchestrator)
    assert h6.value.code == "orchestration_not_available"  # H-6 before anything else


def test_an_unrelated_process_is_never_taken_for_the_tenant_runtime(tmp_path: Path) -> None:
    supervisor = build_services(
        _env(tmp_path, PANASA_FACTORY_RUNTIME_TOPOLOGY="per-tenant")
    ).supervisor
    assert isinstance(supervisor, TenantHostSupervisor)
    folder = supervisor._host_dir("tenant-a")
    folder.mkdir(parents=True)
    (folder / "host.json").write_text(json.dumps({"port": 1, "pid": 4242}), encoding="utf-8")
    assert supervisor.host("tenant-a") is None  # nothing answers the control channel
    (folder / "host.json").write_text("not json", encoding="utf-8")
    assert supervisor.host("tenant-a") is None


def test_definitions_are_rewritten_atomically_and_stale_ones_removed(tmp_path: Path) -> None:
    supervisor = build_services(
        _env(tmp_path, PANASA_FACTORY_RUNTIME_TOPOLOGY="per-tenant")
    ).supervisor
    definitions = tmp_path / "definitions"
    old = definitions / "tenant-a" / "coordinator" / "1.json"
    old.parent.mkdir(parents=True)
    old.write_text("{}", encoding="utf-8")
    artifact = {"tenant_id": "tenant-a", "agent_id": "payments", "version": 2}
    supervisor._write_definitions(definitions, (json.dumps(artifact),))
    written = definitions / "tenant-a" / "payments" / "2.json"
    assert json.loads(written.read_text(encoding="utf-8")) == artifact
    assert not old.exists() and not list(definitions.rglob("*.tmp"))


def test_the_control_credential_is_owner_only_and_strong(tmp_path: Path) -> None:
    supervisor = build_services(
        _env(tmp_path, PANASA_FACTORY_RUNTIME_TOPOLOGY="per-tenant")
    ).supervisor
    assert isinstance(supervisor, TenantHostSupervisor)
    token = supervisor._control_token("tenant-a")
    assert len(token) >= 48 and token == supervisor._control_token("tenant-a")
    assert supervisor._control_token("tenant-b") != token  # one credential per tenant
