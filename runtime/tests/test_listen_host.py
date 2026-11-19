"""F-E4 (D16-E, approved 2026-11-17): the runtime listener is loopback by default and widens
to exactly 0.0.0.0 only with the explicit task-network opt-in outside local-mock mode."""

from typing import Any, ClassVar

import pytest

from panasa_runtime_api import __main__ as entry

WIDE = {
    "PANASA_RUNTIME_HOST": "0.0.0.0",
    "PANASA_LISTEN_SCOPE": "task-network",
    "PANASA_DEPLOYMENT_TARGET": "aws",
}


def test_default_is_loopback() -> None:
    assert entry.listen_host({}) == "127.0.0.1"


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_loopback_values_are_accepted(host: str) -> None:
    assert entry.listen_host({"PANASA_RUNTIME_HOST": host}) == host


def test_all_interfaces_accepted_only_under_the_exact_conditions() -> None:
    assert entry.listen_host(dict(WIDE)) == "0.0.0.0"


def test_all_interfaces_refused_without_the_scope() -> None:
    env = {k: v for k, v in WIDE.items() if k != "PANASA_LISTEN_SCOPE"}
    assert entry.listen_host(env) is None


@pytest.mark.parametrize("scope", ["", "task_network", "TASK-NETWORK", "public", "host"])
def test_all_interfaces_refused_with_any_other_scope(scope: str) -> None:
    assert entry.listen_host({**WIDE, "PANASA_LISTEN_SCOPE": scope}) is None


@pytest.mark.parametrize("target", ["local", ""])
def test_all_interfaces_refused_in_local_mode_or_without_a_target(target: str) -> None:
    assert entry.listen_host({**WIDE, "PANASA_DEPLOYMENT_TARGET": target}) is None
    env = {k: v for k, v in WIDE.items() if k != "PANASA_DEPLOYMENT_TARGET"}
    assert entry.listen_host(env) is None


def test_all_interfaces_refused_with_the_egress_guard() -> None:
    assert entry.listen_host({**WIDE, "PANASA_EGRESS_GUARD_FILE": "/tmp/guard"}) is None


@pytest.mark.parametrize(
    "host", ["10.0.0.5", "::", "0.0.0.0 ", "0", "example.internal", "169.254.169.254", "[::]"]
)
def test_any_other_address_is_refused_even_with_the_scope(host: str) -> None:
    assert entry.listen_host({**WIDE, "PANASA_RUNTIME_HOST": host}) is None


class _Server:
    hosts: ClassVar[list[str]] = []

    def __init__(self, config: Any) -> None:
        self.config = config

    async def serve(self) -> None:
        _Server.hosts.append(self.config.host)


@pytest.fixture
def no_server(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    async def compose(env: dict[str, str]) -> object:
        return object()

    _Server.hosts = []
    monkeypatch.setattr(entry, "compose_runtime", compose)
    monkeypatch.setattr(entry, "create_app", lambda composition, recovery_interval: object())
    monkeypatch.setattr(entry.uvicorn, "Server", _Server)
    return _Server.hosts


async def test_serve_refuses_wide_bind_without_the_scope(no_server: list[str]) -> None:
    env = {"PANASA_RUNTIME_HOST": "0.0.0.0", "PANASA_RUNTIME_PORT": "8080"}
    assert await entry.serve(env) == entry.EXIT_REFUSED
    assert no_server == []


async def test_serve_refuses_wide_bind_in_local_mode(no_server: list[str]) -> None:
    env = {**WIDE, "PANASA_DEPLOYMENT_TARGET": "local", "PANASA_RUNTIME_PORT": "8080"}
    assert await entry.serve(env) == entry.EXIT_REFUSED
    assert no_server == []


async def test_serve_binds_loopback_by_default(no_server: list[str]) -> None:
    assert await entry.serve({"PANASA_RUNTIME_PORT": "8080"}) == 0
    assert no_server == ["127.0.0.1"]


async def test_serve_binds_all_interfaces_only_under_the_exact_conditions(
    no_server: list[str],
) -> None:
    assert await entry.serve({**WIDE, "PANASA_RUNTIME_PORT": "8080"}) == 0
    assert no_server == ["0.0.0.0"]


async def test_serve_refuses_an_unknown_runtime_mode(
    no_server: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    env = {"PANASA_RUNTIME_PORT": "8080", "PANASA_RUNTIME_MODE": "per-agent"}
    assert await entry.serve(env) == entry.EXIT_REFUSED
    assert no_server == [] and "runtime_mode_invalid" in capsys.readouterr().err


async def test_serve_refuses_a_tenant_host_without_its_tenant_contract(
    no_server: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """D16F F2: a tenant host with an agent pin in its environment never starts."""
    env = {
        "PANASA_RUNTIME_PORT": "8080",
        "PANASA_RUNTIME_MODE": "tenant-host",
        "TENANT_ID": "tenant-a",
        "AGENT_ID": "payments",
    }
    assert await entry.serve(env) == entry.EXIT_REFUSED
    err = capsys.readouterr().err
    assert no_server == [] and "tenant_host_agent_pin_forbidden" in err
    assert "tenant_host_root_missing" in err
