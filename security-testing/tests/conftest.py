"""Every self-test runs under the offline guard: P1 self-tests need no network (AR §15)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from panasa_security_testing.safety import offline_guard


@pytest.fixture(autouse=True)
def _offline() -> Iterator[None]:
    with offline_guard():
        yield
