"""Every row of the Phase 2 plan §2.5 resolution matrix."""

import pytest
from pydantic import ValidationError

from panasa_runtime_core.registry import (
    DEFAULT_NOOPS,
    SECURITY_CRITICAL,
    BindingStatus,
    CapabilityDisabledError,
    CapabilityName,
    CapabilityRegistry,
    CapabilityRequirements,
    CapabilityResolutionError,
    RegistryFrozenError,
    RequirementLevel,
    RuntimeEnvironment,
)
from panasa_runtime_core.telemetry import BasicTelemetryProvider
from tests.unit.registry.conftest import register, requirements

ALL_ENVS = list(RuntimeEnvironment)
NON_PROD = [RuntimeEnvironment.DEVELOPMENT, RuntimeEnvironment.TEST]
REQ, OPT, DIS = RequirementLevel.REQUIRED, RequirementLevel.OPTIONAL, RequirementLevel.DISABLED
TOOLS, GUARD = CapabilityName.TOOLS, CapabilityName.GUARDRAILS


def _problem(exc: CapabilityResolutionError, capability: CapabilityName) -> str:
    return dict(exc.problems)[capability.value]


# Row 1: REQUIRED + production-ready -> bound (any environment)
@pytest.mark.parametrize("env", ALL_ENVS)
def test_required_production_ready_is_bound(env: RuntimeEnvironment) -> None:
    registry = CapabilityRegistry()
    provider = register(registry, TOOLS)
    resolved = registry.resolve(requirements({TOOLS: REQ}), env)
    assert resolved.tools is provider
    assert resolved.report.for_capability(TOOLS).status is BindingStatus.BOUND


# Row 2: REQUIRED + non-production in DEVELOPMENT/TEST -> degraded
@pytest.mark.parametrize("env", NON_PROD)
def test_required_non_production_degraded_outside_production(env: RuntimeEnvironment) -> None:
    registry = CapabilityRegistry()
    register(registry, TOOLS, production_ready=False)
    resolved = registry.resolve(requirements({TOOLS: REQ}), env)
    assert resolved.report.for_capability(TOOLS).status is BindingStatus.DEGRADED


# Row 3: REQUIRED + non-production in PRODUCTION -> error
def test_required_non_production_rejected_in_production() -> None:
    registry = CapabilityRegistry()
    register(registry, TOOLS, production_ready=False)
    with pytest.raises(CapabilityResolutionError) as info:
        registry.resolve(requirements({TOOLS: REQ}), RuntimeEnvironment.PRODUCTION)
    assert _problem(info.value, TOOLS) == "non_production_provider_in_production"


# Row 4: REQUIRED + missing -> error (any environment)
@pytest.mark.parametrize("env", ALL_ENVS)
def test_required_missing_rejected(env: RuntimeEnvironment) -> None:
    with pytest.raises(CapabilityResolutionError) as info:
        CapabilityRegistry().resolve(requirements({TOOLS: REQ}), env)
    assert _problem(info.value, TOOLS) == "required_capability_missing"


# Row 5: OPTIONAL + registered
@pytest.mark.parametrize("env", ALL_ENVS)
def test_optional_registered_production_ready_bound(env: RuntimeEnvironment) -> None:
    registry = CapabilityRegistry()
    register(registry, TOOLS)
    resolved = registry.resolve(requirements({TOOLS: OPT}), env)
    assert resolved.report.for_capability(TOOLS).status is BindingStatus.BOUND


def test_optional_non_production_non_critical_degraded_in_production() -> None:
    registry = CapabilityRegistry()
    register(registry, TOOLS, production_ready=False)
    resolved = registry.resolve(requirements({TOOLS: OPT}), RuntimeEnvironment.PRODUCTION)
    assert resolved.report.for_capability(TOOLS).status is BindingStatus.DEGRADED


@pytest.mark.parametrize("capability", sorted(SECURITY_CRITICAL))
def test_optional_non_production_security_critical_rejected_in_production(
    capability: CapabilityName,
) -> None:
    registry = CapabilityRegistry()
    register(registry, capability, production_ready=False)
    with pytest.raises(CapabilityResolutionError) as info:
        registry.resolve(requirements({capability: OPT}), RuntimeEnvironment.PRODUCTION)
    assert _problem(info.value, capability) == "non_production_provider_in_production"


@pytest.mark.parametrize("env", NON_PROD)
def test_optional_non_production_security_critical_degraded_outside_production(
    env: RuntimeEnvironment,
) -> None:
    registry = CapabilityRegistry()
    register(registry, GUARD, production_ready=False)
    resolved = registry.resolve(requirements({GUARD: OPT}), env)
    assert resolved.report.for_capability(GUARD).status is BindingStatus.DEGRADED


# Row 6: OPTIONAL + missing + non-security-critical -> built-in NoOp
@pytest.mark.parametrize("capability", sorted(DEFAULT_NOOPS))
@pytest.mark.parametrize("env", ALL_ENVS)
def test_optional_missing_non_critical_gets_noop(
    capability: CapabilityName, env: RuntimeEnvironment
) -> None:
    resolved = CapabilityRegistry().resolve(requirements({capability: OPT}), env)
    entry = resolved.report.for_capability(capability)
    assert entry.status is BindingStatus.NOOP
    assert entry.production_ready is False
    assert entry.provider_id == f"noop-{capability.value}"
    assert type(resolved.get(capability)) is DEFAULT_NOOPS[capability]


def test_telemetry_missing_is_basic() -> None:
    resolved = CapabilityRegistry().resolve(requirements(), RuntimeEnvironment.PRODUCTION)
    assert isinstance(resolved.telemetry, BasicTelemetryProvider)
    assert resolved.report.for_capability(CapabilityName.TELEMETRY).status is BindingStatus.BASIC


@pytest.mark.parametrize("capability", [CapabilityName.CONTEXT, CapabilityName.STATE])
def test_optional_missing_without_default_rejected(capability: CapabilityName) -> None:
    with pytest.raises(CapabilityResolutionError) as info:
        CapabilityRegistry().resolve(requirements({capability: OPT}), RuntimeEnvironment.TEST)
    assert _problem(info.value, capability) == "no_default_provider"


# Rows 7-8: OPTIONAL + missing + security-critical -> error in every environment
@pytest.mark.parametrize("capability", sorted(SECURITY_CRITICAL))
@pytest.mark.parametrize("env", ALL_ENVS)
def test_optional_missing_security_critical_rejected(
    capability: CapabilityName, env: RuntimeEnvironment
) -> None:
    with pytest.raises(CapabilityResolutionError) as info:
        CapabilityRegistry().resolve(requirements({capability: OPT}), env)
    assert _problem(info.value, capability) == "security_capability_missing"


# Row 9: DISABLED
def test_disabled_capability_not_bound_and_access_raises() -> None:
    registry = CapabilityRegistry()
    register(registry, TOOLS)
    resolved = registry.resolve(requirements({TOOLS: DIS}), RuntimeEnvironment.PRODUCTION)
    assert not resolved.is_bound(TOOLS)
    assert resolved.report.for_capability(TOOLS).status is BindingStatus.DISABLED
    with pytest.raises(CapabilityDisabledError):
        _ = resolved.tools
    with pytest.raises(CapabilityDisabledError):
        resolved.get(TOOLS)


def test_telemetry_cannot_be_disabled() -> None:
    with pytest.raises(ValidationError, match="telemetry cannot be DISABLED"):
        CapabilityRequirements.of({CapabilityName.TELEMETRY: DIS})
    with pytest.raises(ValidationError):
        CapabilityRequirements(default_level=DIS)


# Row 10: pinned provider id
def test_pinned_provider_mismatch_rejected() -> None:
    registry = CapabilityRegistry()
    register(registry, TOOLS, provider_id="tools-a")
    with pytest.raises(CapabilityResolutionError) as info:
        registry.resolve(
            requirements({TOOLS: REQ}, pins={TOOLS: "tools-b"}), RuntimeEnvironment.TEST
        )
    assert _problem(info.value, TOOLS) == "pinned_provider_not_registered"


def test_pinned_provider_match_bound() -> None:
    registry = CapabilityRegistry()
    register(registry, TOOLS, provider_id="tools-a")
    resolved = registry.resolve(
        requirements({TOOLS: REQ}, pins={TOOLS: "tools-a"}), RuntimeEnvironment.TEST
    )
    assert resolved.report.for_capability(TOOLS).provider_id == "tools-a"


# Aggregation, report, freezing
def test_all_problems_collected() -> None:
    with pytest.raises(CapabilityResolutionError) as info:
        CapabilityRegistry().resolve(
            requirements({TOOLS: REQ, GUARD: OPT, CapabilityName.CONTEXT: OPT}),
            RuntimeEnvironment.PRODUCTION,
        )
    assert dict(info.value.problems) == {
        "tools": "required_capability_missing",
        "guardrails": "security_capability_missing",
        "context": "no_default_provider",
    }
    assert "tools=required_capability_missing" in str(info.value)


def test_report_lists_every_capability_content_free() -> None:
    registry = CapabilityRegistry()
    register(registry, TOOLS)
    report = registry.resolve(requirements({TOOLS: REQ}), RuntimeEnvironment.TEST).report
    assert {e.capability for e in report.entries} == set(CapabilityName)
    tools = report.for_capability(TOOLS)
    assert (tools.provider_id, tools.provider_version, tools.production_ready) == (
        "test-tools",
        "1.0.0",
        True,
    )
    assert report.environment is RuntimeEnvironment.TEST


def test_default_level_optional_fails_closed_for_security_critical() -> None:
    with pytest.raises(CapabilityResolutionError) as info:
        CapabilityRegistry().resolve(CapabilityRequirements(), RuntimeEnvironment.DEVELOPMENT)
    problems = dict(info.value.problems)
    assert {c.value for c in SECURITY_CRITICAL} <= set(problems)


def test_resolve_freezes_but_may_repeat_until_start() -> None:
    registry = CapabilityRegistry()
    registry.resolve(requirements(), RuntimeEnvironment.TEST)
    assert registry.is_frozen
    again = registry.resolve(requirements({TOOLS: OPT}), RuntimeEnvironment.TEST)
    assert again.report.for_capability(TOOLS).status is BindingStatus.NOOP
    assert registry.resolved is again


async def test_resolve_after_start_rejected() -> None:
    registry = CapabilityRegistry()
    registry.resolve(requirements(), RuntimeEnvironment.TEST)
    await registry.start()
    with pytest.raises(RegistryFrozenError):
        registry.resolve(requirements(), RuntimeEnvironment.TEST)
    await registry.stop()


def test_typed_accessors_return_bound_providers() -> None:
    registry = CapabilityRegistry()
    providers = {
        c: register(registry, c) for c in CapabilityName if c is not CapabilityName.TELEMETRY
    }
    resolved = registry.resolve(
        requirements(dict.fromkeys(providers, REQ)), RuntimeEnvironment.PRODUCTION
    )
    for capability, provider in providers.items():
        assert getattr(resolved, capability.value) is provider
