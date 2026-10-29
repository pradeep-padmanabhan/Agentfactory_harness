"""Every adapter test runs with outbound network refused (loopback only, which the Windows
asyncio loop uses internally) and with no AWS environment."""

import asyncio
import socket
from collections.abc import Iterator, Mapping
from typing import Any

import pytest
from panasa_runtime_core.testing.virtual_time import virtual_time_loop

AWS_VARIABLES = (
    "AWS_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
)
ATTEMPTS: list[str] = []


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    for name in AWS_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    ATTEMPTS.clear()
    real_connect = socket.socket.connect

    def loopback_only(self: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if host not in ("127.0.0.1", "::1", "localhost"):
            ATTEMPTS.append(str(address))
            raise AssertionError("network access attempted in an adapter test")
        return real_connect(self, address)

    def refuse(address: Any, *args: Any, **kwargs: Any) -> None:
        ATTEMPTS.append(str(address))
        raise AssertionError("network access attempted in an adapter test")

    monkeypatch.setattr(socket.socket, "connect", loopback_only)
    monkeypatch.setattr(socket, "create_connection", refuse)
    yield ATTEMPTS


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "virtual_time: run on the virtual-clock loop (deadlines in virtual time; test only)",
    )


def pytest_asyncio_loop_factories(config: pytest.Config, item: pytest.Item) -> Mapping[str, Any]:
    """Crash-recovery tests marked ``virtual_time`` run on the virtual-clock loop
    (``panasa_runtime_core.testing.virtual_time``); every other test on the default loop."""
    if item.get_closest_marker("virtual_time") is None:
        return {"default": asyncio.new_event_loop}
    return {"virtual_time": virtual_time_loop}
