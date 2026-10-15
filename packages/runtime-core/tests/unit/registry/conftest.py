"""Shared registry test helpers (test-only)."""

import asyncio
from collections.abc import Callable, Mapping

from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistry,
    CapabilityRequirement,
    CapabilityRequirements,
    ProviderDescriptor,
    ProviderHealth,
    RequirementLevel,
)
from panasa_runtime_core.registry.noop import NoOpDelegationProvider
from panasa_runtime_core.testing.reference_fakes import (
    DictToolProvider,
    InMemoryHITLProvider,
    InMemoryMemoryProvider,
    InMemoryQuotaProvider,
    InMemoryStateProvider,
    StubAuditSink,
    StubAuthenticator,
    StubContextProvider,
    StubEvaluationProvider,
    StubGuardrailProvider,
    StubPlanningProvider,
    StubRAGProvider,
    StubRecoveryProvider,
    StubTelemetryProvider,
)

FACTORIES: Mapping[CapabilityName, Callable[[], object]] = {
    CapabilityName.CONTEXT: StubContextProvider,
    CapabilityName.MEMORY: InMemoryMemoryProvider,
    CapabilityName.PLANNING: StubPlanningProvider,
    CapabilityName.TOOLS: lambda: DictToolProvider({}),
    CapabilityName.RAG: StubRAGProvider,
    CapabilityName.GUARDRAILS: StubGuardrailProvider,
    CapabilityName.RECOVERY: StubRecoveryProvider,
    CapabilityName.STATE: InMemoryStateProvider,
    CapabilityName.HITL: InMemoryHITLProvider,
    CapabilityName.EVALUATION: StubEvaluationProvider,
    CapabilityName.TELEMETRY: StubTelemetryProvider,
    CapabilityName.AUTHENTICATION: StubAuthenticator,
    CapabilityName.QUOTA: InMemoryQuotaProvider,
    CapabilityName.AUDIT: StubAuditSink,
    CapabilityName.DELEGATION: NoOpDelegationProvider,  # draft.11
}


def desc(
    capability: CapabilityName,
    provider_id: str | None = None,
    *,
    production_ready: bool = True,
    contract_version: str = CONTRACT_VERSION,
) -> ProviderDescriptor:
    return ProviderDescriptor(
        capability=capability,
        provider_id=provider_id or f"test-{capability.value}",
        provider_version="1.0.0",
        contract_version=contract_version,
        production_ready=production_ready,
    )


def provider_for(capability: CapabilityName) -> object:
    return FACTORIES[capability]()


def register(
    registry: CapabilityRegistry,
    capability: CapabilityName,
    *,
    production_ready: bool = True,
    provider: object | None = None,
    provider_id: str | None = None,
) -> object:
    instance = provider if provider is not None else provider_for(capability)
    registry.register(desc(capability, provider_id, production_ready=production_ready), instance)
    return instance


def requirements(
    levels: Mapping[CapabilityName, RequirementLevel] | None = None,
    *,
    pins: Mapping[CapabilityName, str] | None = None,
    default_level: RequirementLevel = RequirementLevel.DISABLED,
) -> CapabilityRequirements:
    """Everything DISABLED by default except telemetry (OPTIONAL) and the given levels."""
    merged = {CapabilityName.TELEMETRY: RequirementLevel.OPTIONAL, **(levels or {})}
    pins = pins or {}
    return CapabilityRequirements(
        requirements={
            c: CapabilityRequirement(level=lvl, provider_id=pins.get(c))
            for c, lvl in merged.items()
        },
        default_level=default_level,
    )


def with_lifecycle(
    provider: object,
    name: str,
    log: list[str],
    *,
    fail_start: bool = False,
    hang_start: bool = False,
    fail_stop: bool = False,
    hang_stop: bool = False,
    health: ProviderHealth | Exception | None = None,
) -> object:
    """Attach recording async lifecycle hooks to a provider instance."""

    async def start() -> None:
        log.append(f"start:{name}")
        if hang_start:
            await asyncio.sleep(10)
        if fail_start:
            raise RuntimeError("SECRET-start-detail sk-live-123")

    async def stop() -> None:
        log.append(f"stop:{name}")
        if hang_stop:
            await asyncio.sleep(10)
        if fail_stop:
            raise RuntimeError("SECRET-stop-detail")

    async def health_hook() -> ProviderHealth:
        if isinstance(health, Exception):
            raise health
        return health if health is not None else ProviderHealth(status="ok")  # type: ignore[arg-type]

    provider.start = start  # type: ignore[attr-defined]
    provider.stop = stop  # type: ignore[attr-defined]
    provider.health = health_hook  # type: ignore[attr-defined]
    return provider
