"""Capability resolution (Phase 2 plan §2.5) and the immutable resolved bindings."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, NoReturn, cast

from panasa_runtime_core.contracts import (
    AuditSink,
    Authenticator,
    ContextProvider,
    DelegationProvider,
    EvaluationProvider,
    GuardrailProvider,
    HITLProvider,
    MemoryProvider,
    PlanningProvider,
    QuotaProvider,
    RAGProvider,
    RecoveryProvider,
    StateProvider,
    TelemetryProvider,
    ToolProvider,
)
from panasa_runtime_core.registry.capabilities import SECURITY_CRITICAL, CapabilityName
from panasa_runtime_core.registry.descriptors import (
    BindingStatus,
    CapabilityRequirements,
    CapabilityResolution,
    ProviderDescriptor,
    ProviderOrigin,
    RequirementLevel,
    ResolutionReport,
    RuntimeEnvironment,
)
from panasa_runtime_core.registry.errors import CapabilityDisabledError, CapabilityResolutionError
from panasa_runtime_core.registry.noop import DEFAULT_NOOPS, builtin_descriptor

_CREATE_TOKEN: Final = object()


@dataclass(frozen=True, slots=True)
class RegisteredProvider:
    descriptor: ProviderDescriptor
    provider: object


class ResolvedCapabilities:
    """Read-only capability bindings handed to the Harness.

    Not a CoreModel (it holds provider instances). Accessors return Protocol types
    only. Instances are created by the Registry; they cannot be built or modified by
    other code.
    """

    __slots__ = ("_providers", "_report")
    _providers: Mapping[CapabilityName, object]
    _report: ResolutionReport

    def __init__(
        self,
        token: object,
        providers: Mapping[CapabilityName, object],
        report: ResolutionReport,
    ) -> None:
        if token is not _CREATE_TOKEN:
            raise TypeError("ResolvedCapabilities is created by the CapabilityRegistry only")
        object.__setattr__(self, "_providers", MappingProxyType(dict(providers)))
        object.__setattr__(self, "_report", report)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("ResolvedCapabilities is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("ResolvedCapabilities is immutable")

    @property
    def report(self) -> ResolutionReport:
        return self._report

    def is_bound(self, capability: CapabilityName) -> bool:
        return capability in self._providers

    def get(self, capability: CapabilityName) -> object:
        try:
            return self._providers[capability]
        except KeyError:
            raise CapabilityDisabledError(f"Capability '{capability.value}' is disabled") from None

    def _with_telemetry(
        self, telemetry: object, descriptor: ProviderDescriptor, reason_code: str
    ) -> "ResolvedCapabilities":
        providers = dict(self._providers)
        providers[CapabilityName.TELEMETRY] = telemetry
        entries = tuple(
            _entry(
                CapabilityName.TELEMETRY,
                entry.level,
                BindingStatus.BASIC,
                descriptor,
                reason_code=reason_code,
            )
            if entry.capability is CapabilityName.TELEMETRY
            else entry
            for entry in self._report.entries
        )
        report = ResolutionReport(environment=self._report.environment, entries=entries)
        return ResolvedCapabilities(_CREATE_TOKEN, providers, report)

    @property
    def context(self) -> ContextProvider:
        return cast(ContextProvider, self.get(CapabilityName.CONTEXT))

    @property
    def memory(self) -> MemoryProvider:
        return cast(MemoryProvider, self.get(CapabilityName.MEMORY))

    @property
    def planning(self) -> PlanningProvider:
        return cast(PlanningProvider, self.get(CapabilityName.PLANNING))

    @property
    def tools(self) -> ToolProvider:
        return cast(ToolProvider, self.get(CapabilityName.TOOLS))

    @property
    def rag(self) -> RAGProvider:
        return cast(RAGProvider, self.get(CapabilityName.RAG))

    @property
    def guardrails(self) -> GuardrailProvider:
        return cast(GuardrailProvider, self.get(CapabilityName.GUARDRAILS))

    @property
    def recovery(self) -> RecoveryProvider:
        return cast(RecoveryProvider, self.get(CapabilityName.RECOVERY))

    @property
    def state(self) -> StateProvider:
        return cast(StateProvider, self.get(CapabilityName.STATE))

    @property
    def hitl(self) -> HITLProvider:
        return cast(HITLProvider, self.get(CapabilityName.HITL))

    @property
    def evaluation(self) -> EvaluationProvider:
        return cast(EvaluationProvider, self.get(CapabilityName.EVALUATION))

    @property
    def telemetry(self) -> TelemetryProvider:
        return cast(TelemetryProvider, self.get(CapabilityName.TELEMETRY))

    @property
    def authentication(self) -> Authenticator:
        return cast(Authenticator, self.get(CapabilityName.AUTHENTICATION))

    @property
    def quota(self) -> QuotaProvider:
        return cast(QuotaProvider, self.get(CapabilityName.QUOTA))

    @property
    def audit(self) -> AuditSink:
        return cast(AuditSink, self.get(CapabilityName.AUDIT))

    @property
    def delegation(self) -> DelegationProvider:
        """draft.11: parent-side transport to pinned specialists (orchestrators only)."""
        return cast(DelegationProvider, self.get(CapabilityName.DELEGATION))


def _entry(
    capability: CapabilityName,
    level: RequirementLevel,
    status: BindingStatus,
    descriptor: ProviderDescriptor | None,
    *,
    reason_code: str | None = None,
) -> CapabilityResolution:
    return CapabilityResolution(
        capability=capability,
        level=level,
        status=status,
        provider_id=descriptor.provider_id if descriptor else None,
        provider_version=descriptor.provider_version if descriptor else None,
        production_ready=descriptor.production_ready if descriptor else None,
        origin=descriptor.origin if descriptor else None,
        reason_code=reason_code,
    )


def resolve(
    registered: Mapping[CapabilityName, RegisteredProvider],
    requirements: CapabilityRequirements,
    environment: RuntimeEnvironment,
) -> ResolvedCapabilities:
    """Apply the §2.5 matrix. All problems are collected and raised together."""
    providers: dict[CapabilityName, object] = {}
    entries: list[CapabilityResolution] = []
    problems: list[tuple[str, str]] = []
    production = environment is RuntimeEnvironment.PRODUCTION

    for capability in CapabilityName:
        requirement = requirements.for_capability(capability)
        level = requirement.level
        current = registered.get(capability)
        critical = capability in SECURITY_CRITICAL

        if level is RequirementLevel.DISABLED:
            entries.append(_entry(capability, level, BindingStatus.DISABLED, None))
            continue

        if requirement.provider_id is not None and (
            current is None or current.descriptor.provider_id != requirement.provider_id
        ):
            problems.append((capability.value, "pinned_provider_not_registered"))
            continue

        if current is None:
            if level is RequirementLevel.REQUIRED:
                problems.append((capability.value, "required_capability_missing"))
            elif critical:
                problems.append((capability.value, "security_capability_missing"))
            elif capability in DEFAULT_NOOPS:
                descriptor = builtin_descriptor(
                    capability, f"noop-{capability.value}", production_ready=False
                )
                providers[capability] = DEFAULT_NOOPS[capability]()
                entries.append(_entry(capability, level, BindingStatus.NOOP, descriptor))
            else:
                problems.append((capability.value, "no_default_provider"))
            continue

        descriptor = current.descriptor
        if not descriptor.production_ready:
            if production and (level is RequirementLevel.REQUIRED or critical):
                problems.append((capability.value, "non_production_provider_in_production"))
                continue
            status = BindingStatus.DEGRADED
        elif capability is CapabilityName.TELEMETRY and descriptor.origin is ProviderOrigin.BUILTIN:
            status = BindingStatus.BASIC
        else:
            status = BindingStatus.BOUND
        providers[capability] = current.provider
        entries.append(_entry(capability, level, status, descriptor))

    if problems:
        raise CapabilityResolutionError(problems)
    report = ResolutionReport(environment=environment, entries=tuple(entries))
    return ResolvedCapabilities(_CREATE_TOKEN, providers, report)
