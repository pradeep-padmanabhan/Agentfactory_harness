from collections.abc import Mapping
from contextlib import AbstractContextManager, nullcontext

import pytest

from panasa_runtime_core.contracts import (
    MemoryProvider,
    MemoryQuery,
    MemoryResult,
    MemoryWrite,
    TelemetryProvider,
)
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistrationError,
    CapabilityRegistry,
    conformance_problems,
)
from panasa_runtime_core.testing.reference_fakes import InMemoryMemoryProvider
from tests.unit.registry.conftest import desc


def test_conformant_provider_has_no_problems() -> None:
    assert conformance_problems(InMemoryMemoryProvider(), MemoryProvider) == []


def test_missing_method() -> None:
    class OnlySearch:
        async def search(self, query: MemoryQuery) -> MemoryResult:
            return MemoryResult()

    assert any("lacks save()" in p for p in conformance_problems(OnlySearch(), MemoryProvider))


def test_sync_method_for_async_contract() -> None:
    class SyncSave(InMemoryMemoryProvider):
        def save(self, item: MemoryWrite) -> None:  # type: ignore[override]
            return None

    assert "save() must be async" in conformance_problems(SyncSave(), MemoryProvider)


def test_async_method_for_sync_contract() -> None:
    class AsyncTelemetry:
        async def start_span(
            self, name: str, attributes: Mapping[str, str | int | float | bool]
        ) -> AbstractContextManager[object]:
            return nullcontext()

        def record_metric(
            self, name: str, value: float, attributes: Mapping[str, str | int | float | bool]
        ) -> None:
            return None

    assert "start_span() must be sync" in conformance_problems(AsyncTelemetry(), TelemetryProvider)


def test_wrong_parameter_names() -> None:
    class WrongNames(InMemoryMemoryProvider):
        async def search(self, q: MemoryQuery) -> MemoryResult:  # type: ignore[override]
            return MemoryResult()

    problems = conformance_problems(WrongNames(), MemoryProvider)
    assert any("search() parameters ['q'] != contract ['query']" in p for p in problems)


def test_non_callable_attribute() -> None:
    class Attr:
        search = "not a method"

        async def save(self, item: MemoryWrite) -> None:
            return None

    assert any("lacks search()" in p for p in conformance_problems(Attr(), MemoryProvider))


def test_extra_methods_allowed() -> None:
    class Extra(InMemoryMemoryProvider):
        async def compact(self) -> None:
            return None

    assert conformance_problems(Extra(), MemoryProvider) == []


def test_registry_rejects_non_conformant_provider() -> None:
    with pytest.raises(CapabilityRegistrationError, match="does not conform"):
        CapabilityRegistry().register(desc(CapabilityName.MEMORY), object())
