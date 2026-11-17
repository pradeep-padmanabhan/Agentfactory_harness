"""F-E4 (D16-E, approved 2026-11-17): the Factory listener is loopback by default and widens
to exactly 0.0.0.0 only with the task-network opt-in AND identity-provider authentication."""

from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from panasa_factory_api import __main__ as entry

ALL = "0.0.0.0"  # noqa: S104 - the value under test
WIDE = {"PANASA_FACTORY_HOST": ALL, "PANASA_LISTEN_SCOPE": "task-network"}


def test_default_is_loopback_in_both_auth_modes() -> None:
    assert entry.listen_host({}, "local") == "127.0.0.1"
    assert entry.listen_host({}, "cognito") == "127.0.0.1"


def test_all_interfaces_accepted_only_with_scope_and_cognito() -> None:
    assert entry.listen_host(dict(WIDE), "cognito") == ALL


def test_all_interfaces_refused_without_the_scope() -> None:
    assert entry.listen_host({"PANASA_FACTORY_HOST": ALL}, "cognito") is None


@pytest.mark.parametrize("scope", ["", "task_network", "Task-Network", "public"])
def test_all_interfaces_refused_with_any_other_scope(scope: str) -> None:
    assert entry.listen_host({**WIDE, "PANASA_LISTEN_SCOPE": scope}, "cognito") is None


def test_all_interfaces_refused_with_local_mock_auth() -> None:
    assert entry.listen_host(dict(WIDE), "local") is None


@pytest.mark.parametrize(
    "host", ["localhost", "::1", "::", "10.0.0.5", "0.0.0.0 ", "factory.internal", "[::]"]
)
def test_any_other_address_is_refused(host: str) -> None:
    assert entry.listen_host({**WIDE, "PANASA_FACTORY_HOST": host}, "cognito") is None


class _Server:
    hosts: ClassVar[list[str]] = []

    def __init__(self, config: Any) -> None:
        self.config = config

    async def serve(self) -> None:
        _Server.hosts.append(self.config.host)


def _serve(monkeypatch: pytest.MonkeyPatch, env: dict[str, str], auth_mode: str) -> int:
    services = SimpleNamespace(settings=SimpleNamespace(auth_mode=auth_mode))
    _Server.hosts = []
    for key in ("PANASA_FACTORY_HOST", "PANASA_LISTEN_SCOPE", "PANASA_FACTORY_PORT"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(entry, "build_services", lambda environment: services)
    monkeypatch.setattr(entry, "create_app", lambda s: object())
    monkeypatch.setattr(entry.uvicorn, "Server", _Server)
    return entry.main(["serve"])


def test_serve_binds_loopback_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _serve(monkeypatch, {}, "local") == 0
    assert _Server.hosts == ["127.0.0.1"]


def test_serve_refuses_wide_bind_with_local_mock_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _serve(monkeypatch, dict(WIDE), "local") == 3
    assert _Server.hosts == []


def test_serve_refuses_wide_bind_without_the_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _serve(monkeypatch, {"PANASA_FACTORY_HOST": ALL}, "cognito") == 3
    assert _Server.hosts == []


def test_serve_binds_all_interfaces_only_under_the_exact_conditions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _serve(monkeypatch, dict(WIDE), "cognito") == 0
    assert _Server.hosts == [ALL]
