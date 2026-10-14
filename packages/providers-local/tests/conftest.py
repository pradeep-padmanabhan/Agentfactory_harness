"""Synthetic local fixtures. No AWS variables, credentials or network."""

import json
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_local.runner import example_catalog, write_example

AWS_VARIABLES = (
    "AWS_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
)


@pytest.fixture(autouse=True)
def no_aws_and_no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Correction 9: LOCAL_MOCK needs no AWS environment and no network. Any outbound
    connection attempt fails the test."""
    for name in AWS_VARIABLES:
        monkeypatch.delenv(name, raising=False)

    real_connect = socket.socket.connect

    def loopback_only(self: socket.socket, address: Any) -> Any:
        # The asyncio event loop uses a loopback socket pair internally (Windows).
        host = address[0] if isinstance(address, tuple) else address
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError("network access attempted in a local test")
        return real_connect(self, address)

    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("network access attempted in a local test")

    monkeypatch.setattr(socket.socket, "connect", loopback_only)
    monkeypatch.setattr(socket, "create_connection", refuse)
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


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "local"
    write_example(data, data / "catalog.json")
    return data


def write_catalog(data: Path, **route: Any) -> None:
    catalog = example_catalog()
    catalog["routes"][0].update(route)
    (data / "catalog.json").write_text(json.dumps(catalog), encoding="utf-8")
