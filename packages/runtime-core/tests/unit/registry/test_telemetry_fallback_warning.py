"""Phase 2 follow-up: a safe WARNING when full telemetry fails and basic telemetry takes over."""

import json
import logging
from typing import Any

import pytest

from panasa_runtime_core.registry import (
    TELEMETRY_FALLBACK_REASON,
    CapabilityName,
    CapabilityRegistry,
    HealthStatus,
    RuntimeEnvironment,
)
from panasa_runtime_core.telemetry import DEFAULT_LOGGER_NAME
from tests.unit.registry.conftest import provider_for, register, requirements, with_lifecycle
from tests.unit.registry.test_telemetry_default import RecordingTelemetry

T = CapabilityName.TELEMETRY


def _warnings(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    return [
        json.loads(r.getMessage())
        for r in caplog.records
        if r.name == DEFAULT_LOGGER_NAME and r.levelno == logging.WARNING
    ]


async def _start_with_telemetry(**behaviour: Any) -> CapabilityRegistry:
    registry = CapabilityRegistry()
    full = with_lifecycle(RecordingTelemetry(), "telemetry", [], **behaviour)
    register(registry, T, provider=full, provider_id="otel-adapter")
    registry.resolve(requirements(), RuntimeEnvironment.PRODUCTION)
    await registry.start(timeout_seconds=0.05)
    return registry


async def test_fallback_emits_exactly_one_safe_warning(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger=DEFAULT_LOGGER_NAME)
    registry = await _start_with_telemetry(fail_start=True)
    (warning,) = _warnings(caplog)
    assert warning == {
        "event": "telemetry.fallback",
        "capability": "telemetry",
        "provider_id": "otel-adapter",
        "reason_code": "start_failed",
        "outcome": "basic_telemetry_active",
    }
    # the failure detail ("SECRET-start-detail sk-live-123") never reaches the logs
    assert "SECRET" not in caplog.text and "sk-live" not in caplog.text
    await registry.stop()


async def test_fallback_warning_reports_timeout(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger=DEFAULT_LOGGER_NAME)
    registry = await _start_with_telemetry(hang_start=True)
    (warning,) = _warnings(caplog)
    assert warning["reason_code"] == "start_timeout"
    await registry.stop()


async def test_fallback_reported_as_degraded_health() -> None:
    registry = await _start_with_telemetry(fail_start=True)
    health = (await registry.health())[T]
    assert (health.status, health.reason_code) == (
        HealthStatus.DEGRADED,
        TELEMETRY_FALLBACK_REASON,
    )
    await registry.stop()


async def test_no_warning_without_fallback(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger=DEFAULT_LOGGER_NAME)
    healthy = await _start_with_telemetry()
    await healthy.stop()
    basic_only = CapabilityRegistry()
    register(basic_only, CapabilityName.TOOLS, provider=provider_for(CapabilityName.TOOLS))
    basic_only.resolve(requirements(), RuntimeEnvironment.PRODUCTION)
    await basic_only.start()
    await basic_only.stop()
    assert _warnings(caplog) == []
