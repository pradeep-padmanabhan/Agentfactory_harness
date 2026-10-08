"""Capability Registry: providers are obtained only through Core Protocols (00 §7)."""

from panasa_runtime_core.registry.capabilities import (
    ALWAYS_BOUND,
    CAPABILITY_PROTOCOLS,
    SECURITY_CRITICAL,
    CapabilityName,
    start_order,
)
from panasa_runtime_core.registry.capability_registry import (
    BASIC_TELEMETRY_ID,
    TELEMETRY_FALLBACK_REASON,
    CapabilityRegistry,
)
from panasa_runtime_core.registry.conformance import conformance_problems
from panasa_runtime_core.registry.descriptors import (
    BindingStatus,
    CapabilityRequirement,
    CapabilityRequirements,
    CapabilityResolution,
    HealthStatus,
    ProviderDescriptor,
    ProviderHealth,
    ProviderOrigin,
    RequirementLevel,
    ResolutionReport,
    RuntimeEnvironment,
)
from panasa_runtime_core.registry.discovery import (
    ENTRY_POINT_GROUP,
    AllowedDistribution,
    DiscoveryReport,
    SkippedEntryPoint,
)
from panasa_runtime_core.registry.errors import (
    CapabilityDisabledError,
    CapabilityRegistrationError,
    CapabilityResolutionError,
    IncompatibleProviderError,
    ProviderLifecycleError,
    RegistryFrozenError,
)
from panasa_runtime_core.registry.lifecycle import LifecycleAware
from panasa_runtime_core.registry.noop import (
    DEFAULT_NOOPS,
    InMemoryStateProvider,
    NoOpEvaluationProvider,
    NoOpHITLProvider,
    NoOpMemoryProvider,
    NoOpPlanningProvider,
    NoOpRAGProvider,
    NoOpRecoveryProvider,
    NoOpToolProvider,
    dev_descriptor,
)
from panasa_runtime_core.registry.resolution import ResolvedCapabilities
from panasa_runtime_core.registry.versioning import ContractVersion, is_compatible

__all__ = [
    "ALWAYS_BOUND",
    "BASIC_TELEMETRY_ID",
    "CAPABILITY_PROTOCOLS",
    "DEFAULT_NOOPS",
    "ENTRY_POINT_GROUP",
    "SECURITY_CRITICAL",
    "TELEMETRY_FALLBACK_REASON",
    "AllowedDistribution",
    "BindingStatus",
    "CapabilityDisabledError",
    "CapabilityName",
    "CapabilityRegistrationError",
    "CapabilityRegistry",
    "CapabilityRequirement",
    "CapabilityRequirements",
    "CapabilityResolution",
    "CapabilityResolutionError",
    "ContractVersion",
    "DiscoveryReport",
    "HealthStatus",
    "InMemoryStateProvider",
    "IncompatibleProviderError",
    "LifecycleAware",
    "NoOpEvaluationProvider",
    "NoOpHITLProvider",
    "NoOpMemoryProvider",
    "NoOpPlanningProvider",
    "NoOpRAGProvider",
    "NoOpRecoveryProvider",
    "NoOpToolProvider",
    "ProviderDescriptor",
    "ProviderHealth",
    "ProviderLifecycleError",
    "ProviderOrigin",
    "RegistryFrozenError",
    "RequirementLevel",
    "ResolutionReport",
    "ResolvedCapabilities",
    "RuntimeEnvironment",
    "SkippedEntryPoint",
    "conformance_problems",
    "dev_descriptor",
    "is_compatible",
    "start_order",
]
