"""Harness test configuration: tests marked ``virtual_time`` run on the virtual-clock event
loop (``panasa_runtime_core.testing.virtual_time``); every other test runs on the default loop."""

import asyncio
from collections.abc import Mapping
from typing import Any

import pytest
from panasa_runtime_core.testing.virtual_time import virtual_time_loop


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "virtual_time: run on the virtual-clock loop (deadlines in virtual time; test only)",
    )


def pytest_asyncio_loop_factories(config: pytest.Config, item: pytest.Item) -> Mapping[str, Any]:
    """pytest-asyncio requires a mapping from every implementation: unmarked tests get the
    default loop (``asyncio.new_event_loop``, the same policy as before)."""
    if item.get_closest_marker("virtual_time") is None:
        return {"default": asyncio.new_event_loop}
    return {"virtual_time": virtual_time_loop}
