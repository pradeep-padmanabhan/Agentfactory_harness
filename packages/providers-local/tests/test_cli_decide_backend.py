"""D16-C D-1: the developer CLI never records an unverified decision on PostgreSQL."""

from types import SimpleNamespace
from typing import Any

import pytest

from panasa_providers_local.runner import LocalRunner


async def test_the_cli_decision_refuses_on_postgres() -> None:
    called: list[Any] = []

    async def decide(*args: Any, **kwargs: Any) -> bool:
        called.append(args)
        return True

    runner: Any = LocalRunner.__new__(LocalRunner)
    runner.providers = SimpleNamespace(
        stores=SimpleNamespace(backend="postgres"), hitl=SimpleNamespace(decide=decide)
    )
    with pytest.raises(PermissionError):
        await runner.decide("TAPR-1", approve=True)
    assert called == []
