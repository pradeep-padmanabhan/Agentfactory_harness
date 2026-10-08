"""Registry value models. All are immutable CoreModels (Phase 1.1 rules apply)."""

from collections.abc import Mapping
from enum import StrEnum
from typing import Annotated, Self

from pydantic import Field, StringConstraints, model_validator

from panasa_runtime_core.contracts.common import (
    CoreModel,
    Frozen,
    Identifier,
    ReasonCode,
    VersionLabel,
)
from panasa_runtime_core.registry.capabilities import ALWAYS_BOUND, CapabilityName

ContractVersionText = Annotated[
    str,
    StringConstraints(
        pattern=r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
    ),
]


class ProviderOrigin(StrEnum):
    REGISTERED = "registered"
    DISCOVERED = "discovered"
    BUILTIN = "builtin"
    """Reserved for providers shipped in runtime-core (NoOps, BasicTelemetry)."""


class ProviderDescriptor(CoreModel):
    capability: CapabilityName
    provider_id: Identifier
    provider_version: VersionLabel
    contract_version: ContractVersionText
    production_ready: bool
    origin: ProviderOrigin = ProviderOrigin.REGISTERED
    description: Annotated[str, StringConstraints(max_length=512)] = ""


class RequirementLevel(StrEnum):
    REQUIRED = "required"
    OPTIONAL = "optional"
    DISABLED = "disabled"


class CapabilityRequirement(CoreModel):
    level: RequirementLevel
    provider_id: Identifier | None = None
    """Optional pin: resolution fails unless this exact provider is registered."""


class CapabilityRequirements(CoreModel):
    """Explicit requirements. Deriving them from an Agent Definition is Phase 3."""

    requirements: Annotated[dict[CapabilityName, CapabilityRequirement], Frozen] = Field(
        default_factory=dict
    )
    default_level: RequirementLevel = RequirementLevel.OPTIONAL
    """Applied to capabilities not listed. OPTIONAL fails closed for security-critical
    capabilities that have no provider."""

    @model_validator(mode="after")
    def _always_bound_cannot_be_disabled(self) -> Self:
        for capability in ALWAYS_BOUND:
            if self.for_capability(capability).level is RequirementLevel.DISABLED:
                raise ValueError(f"{capability.value} cannot be DISABLED")
        return self

    def for_capability(self, capability: CapabilityName) -> CapabilityRequirement:
        found = self.requirements.get(capability)
        return found if found is not None else CapabilityRequirement(level=self.default_level)

    @classmethod
    def of(
        cls,
        levels: Mapping[CapabilityName, RequirementLevel],
        *,
        default_level: RequirementLevel = RequirementLevel.OPTIONAL,
    ) -> "CapabilityRequirements":
        return cls(
            requirements={c: CapabilityRequirement(level=lvl) for c, lvl in levels.items()},
            default_level=default_level,
        )


class RuntimeEnvironment(StrEnum):
    PRODUCTION = "production"
    DEVELOPMENT = "development"
    TEST = "test"


class HealthStatus(StrEnum):
    OK = "ok"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


class ProviderHealth(CoreModel):
    status: HealthStatus
    reason_code: ReasonCode | None = None


class BindingStatus(StrEnum):
    BOUND = "bound"
    DEGRADED = "degraded"
    """A non-production provider bound in DEVELOPMENT/TEST or as OPTIONAL."""
    NOOP = "noop"
    BASIC = "basic"
    """Telemetry served by the built-in BasicTelemetryProvider."""
    DISABLED = "disabled"


class CapabilityResolution(CoreModel):
    capability: CapabilityName
    level: RequirementLevel
    status: BindingStatus
    provider_id: Identifier | None = None
    provider_version: VersionLabel | None = None
    production_ready: bool | None = None
    origin: ProviderOrigin | None = None
    reason_code: ReasonCode | None = None


class ResolutionReport(CoreModel):
    """Content-free resolution summary (input to readiness in Phase 6)."""

    environment: RuntimeEnvironment
    entries: tuple[CapabilityResolution, ...]

    def for_capability(self, capability: CapabilityName) -> CapabilityResolution:
        for entry in self.entries:
            if entry.capability is capability:
                return entry
        raise KeyError(capability.value)
