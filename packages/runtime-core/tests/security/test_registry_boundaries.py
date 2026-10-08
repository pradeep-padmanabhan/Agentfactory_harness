"""Registry security boundaries (Phase 2 plan §2.9; approval conditions 6, 7)."""

import inspect
from pathlib import Path

import pytest

import panasa_runtime_core.registry as registry_pkg
import panasa_runtime_core.telemetry as telemetry_pkg
from panasa_runtime_core.registry import (
    CAPABILITY_PROTOCOLS,
    SECURITY_CRITICAL,
    CapabilityName,
    CapabilityRegistrationError,
    CapabilityRegistry,
    CapabilityResolutionError,
    NoOpHITLProvider,
    ProviderLifecycleError,
    RegistryFrozenError,
    RequirementLevel,
    ResolvedCapabilities,
    RuntimeEnvironment,
    dev_descriptor,
)
from panasa_runtime_core.registry import noop as noop_module
from tests.unit.registry.conftest import (
    provider_for,
    register,
    requirements,
    with_lifecycle,
)

REQ, OPT = RequirementLevel.REQUIRED, RequirementLevel.OPTIONAL
PROD = RuntimeEnvironment.PRODUCTION


@pytest.mark.parametrize("capability", sorted(SECURITY_CRITICAL))
@pytest.mark.parametrize("level", [REQ, OPT])
def test_security_critical_never_noop_or_dev_in_production(
    capability: CapabilityName, level: RequirementLevel
) -> None:
    missing = CapabilityRegistry()
    with pytest.raises(CapabilityResolutionError):
        missing.resolve(requirements({capability: level}), PROD)

    dev = CapabilityRegistry()
    dev.register(dev_descriptor(capability, f"dev-{capability.value}"), provider_for(capability))
    with pytest.raises(CapabilityResolutionError):
        dev.resolve(requirements({capability: level}), PROD)


def test_noop_hitl_explicitly_registered_rejected_in_production() -> None:
    registry = CapabilityRegistry()
    registry.register(dev_descriptor(CapabilityName.HITL, "noop-hitl"), NoOpHITLProvider())
    with pytest.raises(CapabilityResolutionError) as info:
        registry.resolve(requirements({CapabilityName.HITL: REQ}), PROD)
    assert dict(info.value.problems)["hitl"] == "non_production_provider_in_production"


def test_no_noop_exists_for_authentication_guardrails_quota_audit() -> None:
    forbidden = [
        CAPABILITY_PROTOCOLS[c]
        for c in (
            CapabilityName.AUTHENTICATION,
            CapabilityName.GUARDRAILS,
            CapabilityName.QUOTA,
            CapabilityName.AUDIT,
        )
    ]
    for _, cls in inspect.getmembers(noop_module, inspect.isclass):
        if cls.__module__ != noop_module.__name__:
            continue
        instance = cls()
        assert not any(isinstance(instance, protocol) for protocol in forbidden), cls.__name__


def test_no_registration_after_freeze() -> None:
    registry = CapabilityRegistry()
    registry.freeze()
    with pytest.raises(RegistryFrozenError):
        register(registry, CapabilityName.TOOLS)


def test_resolved_capabilities_are_immutable_and_registry_only() -> None:
    resolved = CapabilityRegistry().resolve(requirements(), RuntimeEnvironment.TEST)
    with pytest.raises(AttributeError):
        resolved.telemetry = object()  # type: ignore[misc]
    with pytest.raises(AttributeError):
        resolved._providers = {}  # type: ignore[misc]
    with pytest.raises(TypeError):
        ResolvedCapabilities(object(), {}, resolved.report)
    with pytest.raises(TypeError):
        resolved._providers[CapabilityName.TOOLS] = object()  # type: ignore[index]


async def test_error_messages_carry_no_provider_internals() -> None:
    log: list[str] = []
    registry = CapabilityRegistry()
    provider = with_lifecycle(provider_for(CapabilityName.TOOLS), "tools", log, fail_start=True)
    register(registry, CapabilityName.TOOLS, provider=provider)
    registry.resolve(requirements({CapabilityName.TOOLS: REQ}), RuntimeEnvironment.TEST)
    with pytest.raises(ProviderLifecycleError) as info:
        await registry.start()
    assert "SECRET" not in str(info.value) and "sk-live" not in str(info.value)

    class LeakyRepr:
        def __repr__(self) -> str:
            return "SECRET-repr"

    with pytest.raises(CapabilityRegistrationError) as reg:
        CapabilityRegistry().register(dev_descriptor(CapabilityName.TOOLS, "x"), LeakyRepr())
    assert "SECRET" not in str(reg.value)


async def test_registry_calls_only_lifecycle_hooks_never_capability_methods() -> None:
    """DT-17 (registry share): the registry never needs or creates a SecurityContext."""

    class Trap:
        def __init__(self, base: object) -> None:
            self._base = base

    registry = CapabilityRegistry()
    calls: list[str] = []
    for capability in CapabilityName:
        if capability is CapabilityName.TELEMETRY:
            continue
        provider = provider_for(capability)
        protocol = CAPABILITY_PROTOCOLS[capability]
        for name, member in vars(protocol).items():
            if name.startswith("_") or not inspect.isfunction(member):
                continue

            async def trap(*_: object, __name: str = name, **__: object) -> None:
                calls.append(__name)
                raise AssertionError(f"registry called capability method {__name}")

            original = getattr(provider, name)
            trap.__signature__ = inspect.signature(original)  # type: ignore[attr-defined]
            setattr(provider, name, trap)
        with_lifecycle(provider, capability.value, [])
        register(registry, capability, provider=provider)
    registry.resolve(requirements(dict.fromkeys(CapabilityName, REQ)), PROD)
    await registry.start()
    await registry.health()
    await registry.stop()
    assert calls == []


@pytest.mark.parametrize("package", [registry_pkg, telemetry_pkg], ids=["registry", "telemetry"])
def test_registry_and_telemetry_never_issue_security_contexts(package: object) -> None:
    root = Path(package.__file__).parent  # type: ignore[attr-defined]
    for source in root.glob("*.py"):
        text = source.read_text(encoding="utf-8")
        assert "SecurityContext.issue" not in text, source.name
        assert "SecurityContext(" not in text, source.name
