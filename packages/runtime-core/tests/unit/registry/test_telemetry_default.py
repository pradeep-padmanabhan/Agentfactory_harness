"""Phase 2 rules 1, 6, 8: telemetry is always available and replaceable."""

from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager

import pytest

from panasa_runtime_core.registry import (
    BASIC_TELEMETRY_ID,
    BindingStatus,
    CapabilityName,
    CapabilityRegistrationError,
    CapabilityRegistry,
    ProviderOrigin,
    RegistryFrozenError,
    RequirementLevel,
    RuntimeEnvironment,
)
from panasa_runtime_core.telemetry import BasicTelemetryProvider
from tests.unit.registry.conftest import register, requirements

T = CapabilityName.TELEMETRY


class RecordingTelemetry:
    def __init__(self) -> None:
        self.spans: list[tuple[str, str]] = []

    def start_span(
        self, name: str, attributes: Mapping[str, str | int | float | bool]
    ) -> AbstractContextManager[object]:
        @contextmanager
        def span() -> Iterator[object]:
            try:
                yield object()
            except BaseException:
                self.spans.append((name, "error"))
                raise
            self.spans.append((name, "ok"))

        return span()

    def record_metric(
        self, name: str, value: float, attributes: Mapping[str, str | int | float | bool]
    ) -> None:
        return None


def test_default_is_builtin_basic_telemetry() -> None:
    registry = CapabilityRegistry()
    (descriptor,) = registry.registered()
    assert (descriptor.capability, descriptor.provider_id, descriptor.origin) == (
        T,
        BASIC_TELEMETRY_ID,
        ProviderOrigin.BUILTIN,
    )
    assert descriptor.production_ready is True
    resolved = registry.resolve(requirements(), RuntimeEnvironment.PRODUCTION)
    assert isinstance(resolved.telemetry, BasicTelemetryProvider)
    assert resolved.report.for_capability(T).status is BindingStatus.BASIC


def test_explicit_registration_replaces_basic() -> None:
    registry = CapabilityRegistry()
    real = register(registry, T, provider=RecordingTelemetry(), provider_id="otel-adapter")
    resolved = registry.resolve(requirements(), RuntimeEnvironment.PRODUCTION)
    assert resolved.telemetry is real
    entry = resolved.report.for_capability(T)
    assert (entry.status, entry.provider_id) == (BindingStatus.BOUND, "otel-adapter")


def test_second_explicit_telemetry_registration_is_duplicate() -> None:
    registry = CapabilityRegistry()
    register(registry, T, provider=RecordingTelemetry(), provider_id="first")
    with pytest.raises(CapabilityRegistrationError, match="already registered"):
        register(registry, T, provider=RecordingTelemetry(), provider_id="second")


def test_replacement_after_freeze_rejected() -> None:
    registry = CapabilityRegistry()
    registry.freeze()
    with pytest.raises(RegistryFrozenError):
        register(registry, T, provider=RecordingTelemetry())


async def test_replacement_receives_lifecycle_spans() -> None:
    registry = CapabilityRegistry()
    real = RecordingTelemetry()
    register(registry, T, provider=real)
    register(registry, CapabilityName.TOOLS)
    registry.resolve(
        requirements({CapabilityName.TOOLS: RequirementLevel.REQUIRED}), RuntimeEnvironment.TEST
    )
    await registry.start()
    assert ("registry.start", "ok") in real.spans
    await registry.stop()


async def test_registry_lifecycle_works_with_only_basic_telemetry() -> None:
    registry = CapabilityRegistry()
    registry.resolve(requirements(), RuntimeEnvironment.PRODUCTION)
    resolved = await registry.start()
    assert isinstance(resolved.telemetry, BasicTelemetryProvider)
    await registry.stop()
