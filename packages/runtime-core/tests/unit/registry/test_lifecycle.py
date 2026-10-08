import json
import logging

import pytest

from panasa_runtime_core.registry import (
    BindingStatus,
    CapabilityName,
    CapabilityRegistry,
    CapabilityResolutionError,
    HealthStatus,
    ProviderHealth,
    ProviderLifecycleError,
    RegistryFrozenError,
    RequirementLevel,
    RuntimeEnvironment,
)
from panasa_runtime_core.telemetry import BasicTelemetryProvider
from tests.unit.registry.conftest import (
    provider_for,
    register,
    requirements,
    with_lifecycle,
)

REQ, OPT = RequirementLevel.REQUIRED, RequirementLevel.OPTIONAL
C = CapabilityName


def _registry_with(
    log: list[str],
    specs: dict[CapabilityName, dict[str, object]],
    *,
    levels: dict[CapabilityName, RequirementLevel] | None = None,
) -> CapabilityRegistry:
    registry = CapabilityRegistry()
    for capability, behaviour in specs.items():
        provider = with_lifecycle(provider_for(capability), capability.value, log, **behaviour)  # type: ignore[arg-type]
        register(registry, capability, provider=provider)
    registry.resolve(
        requirements(levels or dict.fromkeys(specs, REQ)), RuntimeEnvironment.PRODUCTION
    )
    return registry


async def test_start_order_telemetry_then_security_critical_then_rest() -> None:
    log: list[str] = []
    specs: dict[CapabilityName, dict[str, object]] = {
        C.TOOLS: {},
        C.MEMORY: {},
        C.AUDIT: {},
        C.TELEMETRY: {},
        C.GUARDRAILS: {},
    }
    registry = _registry_with(log, specs)
    await registry.start()
    starts = [e.split(":")[1] for e in log if e.startswith("start:")]
    assert starts[0] == "telemetry"
    assert set(starts[1:3]) == {"guardrails", "audit"}
    assert set(starts[3:]) == {"memory", "tools"}
    await registry.stop()


async def test_stop_reverse_order_with_telemetry_last() -> None:
    log: list[str] = []
    registry = _registry_with(log, {C.TOOLS: {}, C.GUARDRAILS: {}, C.TELEMETRY: {}})
    await registry.start()
    log.clear()
    await registry.stop()
    assert log == ["stop:tools", "stop:guardrails", "stop:telemetry"]


async def test_required_failure_rolls_back_in_reverse_and_raises() -> None:
    log: list[str] = []
    registry = _registry_with(
        log,
        {C.GUARDRAILS: {}, C.AUDIT: {"fail_start": True}, C.TOOLS: {}},
    )
    with pytest.raises(ProviderLifecycleError) as info:
        await registry.start()
    assert info.value.failures == (("audit", "start_failed"),)
    assert "start:tools" not in log  # later providers never started
    assert log[-1] == "stop:guardrails"  # rolled back
    assert "SECRET" not in str(info.value)


async def test_optional_failure_continues_and_reports_unavailable() -> None:
    log: list[str] = []
    registry = _registry_with(
        log,
        {C.TOOLS: {"fail_start": True}, C.MEMORY: {}},
        levels={C.TOOLS: OPT, C.MEMORY: REQ},
    )
    await registry.start()
    assert "start:memory" in log
    health = await registry.health()
    assert health[C.TOOLS] == ProviderHealth(
        status=HealthStatus.UNAVAILABLE, reason_code="start_failed"
    )
    assert health[C.MEMORY].status is HealthStatus.OK
    await registry.stop()
    assert "stop:tools" not in log  # never started, never stopped


async def test_start_timeout() -> None:
    registry = _registry_with([], {C.TOOLS: {"hang_start": True}})
    with pytest.raises(ProviderLifecycleError) as info:
        await registry.start(timeout_seconds=0.05)
    assert info.value.failures == (("tools", "start_timeout"),)


async def test_stop_errors_collected_and_all_attempted() -> None:
    log: list[str] = []
    registry = _registry_with(
        log, {C.TOOLS: {"fail_stop": True}, C.MEMORY: {"hang_stop": True}, C.RAG: {}}
    )
    await registry.start()
    log.clear()
    with pytest.raises(ProviderLifecycleError) as info:
        await registry.stop(timeout_seconds=0.05)
    assert set(info.value.failures) == {("tools", "stop_failed"), ("memory", "stop_timeout")}
    assert {"stop:tools", "stop:memory", "stop:rag"} <= set(log)


async def test_stop_is_idempotent() -> None:
    log: list[str] = []
    registry = _registry_with(log, {C.TOOLS: {}})
    await registry.start()
    await registry.stop()
    await registry.stop()
    assert log.count("stop:tools") == 1


async def test_stop_before_start_is_noop() -> None:
    registry = _registry_with([], {C.TOOLS: {}})
    await registry.stop()


async def test_health_aggregation() -> None:
    specs: dict[CapabilityName, dict[str, object]] = {
        C.TOOLS: {},
        C.MEMORY: {"health": ProviderHealth(status=HealthStatus.DEGRADED, reason_code="slow")},
        C.RAG: {"health": RuntimeError("SECRET")},
    }
    registry = _registry_with([], specs)
    before = await registry.health()
    assert before[C.TOOLS].reason_code == "not_started"
    await registry.start()
    health = await registry.health()
    assert health[C.TOOLS].status is HealthStatus.OK
    assert health[C.MEMORY].reason_code == "slow"
    assert health[C.RAG] == ProviderHealth(
        status=HealthStatus.UNAVAILABLE, reason_code="health_failed"
    )
    assert health[C.TELEMETRY].status is HealthStatus.OK
    await registry.stop()


async def test_invalid_health_result() -> None:
    provider = provider_for(C.TOOLS)

    async def bad_health() -> object:
        return {"status": "ok"}

    provider.health = bad_health  # type: ignore[attr-defined]
    registry = CapabilityRegistry()
    register(registry, C.TOOLS, provider=provider)
    registry.resolve(requirements({C.TOOLS: REQ}), RuntimeEnvironment.TEST)
    await registry.start()
    assert (await registry.health())[C.TOOLS].reason_code == "invalid_health_result"
    await registry.stop()


async def test_single_start_only() -> None:
    registry = _registry_with([], {C.TOOLS: {}})
    await registry.start()
    with pytest.raises(RegistryFrozenError):
        await registry.start()
    await registry.stop()
    with pytest.raises(RegistryFrozenError):
        await registry.start()


async def test_start_requires_resolve() -> None:
    with pytest.raises(CapabilityResolutionError):
        await CapabilityRegistry().start()


async def test_lifecycle_failure_logged_by_basic_telemetry(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="panasa.runtime.telemetry")
    registry = _registry_with([], {C.GUARDRAILS: {"fail_start": True}})
    with pytest.raises(ProviderLifecycleError):
        await registry.start()
    errors = [json.loads(r.getMessage()) for r in caplog.records if r.levelno == logging.ERROR]
    provider_error = next(e for e in errors if e["span"] == "provider.start")
    assert provider_error["capability"] == "guardrails"
    assert provider_error["error_type"] == "RuntimeError"
    assert any(e["span"] == "registry.start" for e in errors)
    assert "SECRET" not in caplog.text


async def test_failed_optional_telemetry_falls_back_to_basic() -> None:
    log: list[str] = []
    registry = _registry_with(
        log, {C.TELEMETRY: {"fail_start": True}, C.TOOLS: {}}, levels={C.TOOLS: REQ}
    )
    resolved = await registry.start()
    assert isinstance(resolved.telemetry, BasicTelemetryProvider)
    entry = resolved.report.for_capability(C.TELEMETRY)
    assert (entry.status, entry.reason_code) == (BindingStatus.BASIC, "telemetry_fallback_basic")
    assert registry.resolved is resolved
    assert "start:tools" in log
    await registry.stop()


async def test_failed_required_telemetry_raises() -> None:
    registry = _registry_with([], {C.TELEMETRY: {"fail_start": True}})
    with pytest.raises(ProviderLifecycleError) as info:
        await registry.start()
    assert info.value.failures == (("telemetry", "start_failed"),)
