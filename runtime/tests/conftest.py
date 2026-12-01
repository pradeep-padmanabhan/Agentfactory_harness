"""Synthetic local fixtures. No AWS environment, credentials or network (any non-loopback
connection fails the test)."""

import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.pytest_redaction import (  # noqa: F401 - pytest hooks (D16F B7-A)
    pytest_collectreport,
    pytest_runtest_logreport,
    register_local_secret_directory,
)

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
def no_aws_and_no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in AWS_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    ATTEMPTS.clear()
    real_connect = socket.socket.connect

    def loopback_only(self: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if host not in ("127.0.0.1", "::1", "localhost"):
            ATTEMPTS.append(str(address))
            raise AssertionError("network access attempted in a runtime API test")
        return real_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", loopback_only)
    yield


def local_env(data: Path, **extra: str) -> dict[str, str]:
    env = {
        "RUNTIME_ENVIRONMENT": "development",
        "PANASA_DEPLOYMENT_TARGET": "local",
        "PANASA_MODEL_MODE": "mock",
        "PANASA_LOCAL_DATA_DIR": str(data),
        "PANASA_MODEL_CATALOG_FILE": str(data / "catalog.json"),
    }
    env.update(extra)
    return env


register_local_secret_directory(
    Path(__file__).resolve().parents[1].parent / "deploy" / "local" / "secrets"
)  # D16F B7-A
