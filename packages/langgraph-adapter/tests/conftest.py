"""Every adapter test runs with outbound network refused (loopback only, which the Windows
asyncio loop uses internally) and with no AWS environment."""

import socket
from collections.abc import Iterator
from typing import Any

import pytest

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
