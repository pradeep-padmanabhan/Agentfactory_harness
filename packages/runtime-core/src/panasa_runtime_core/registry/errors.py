"""Registry errors on the EXISTING error codes (no error-contract change).

Messages carry only capability names, provider ids, versions and reason codes.
Underlying causes are chained, never echoed.
"""

from collections.abc import Iterable

from panasa_runtime_core.errors import ConfigurationError, DependencyUnavailableError


def _join(problems: Iterable[tuple[str, str]]) -> str:
    return "; ".join(f"{capability}={reason}" for capability, reason in problems)


class CapabilityRegistrationError(ConfigurationError):
    """A provider could not be registered."""


class RegistryFrozenError(CapabilityRegistrationError):
    """The registry no longer accepts changes (frozen by resolve/start)."""


class IncompatibleProviderError(CapabilityRegistrationError):
    """Provider was built against an incompatible contract version."""


class CapabilityResolutionError(ConfigurationError):
    """One or more capabilities could not be resolved. All problems are reported."""

    def __init__(self, problems: Iterable[tuple[str, str]]) -> None:
        self.problems: tuple[tuple[str, str], ...] = tuple(problems)
        super().__init__(f"Capability resolution failed: {_join(self.problems)}")


class CapabilityDisabledError(ConfigurationError):
    """A DISABLED capability was accessed."""


class ProviderLifecycleError(DependencyUnavailableError):
    """A provider failed to start or stop. All failures are reported."""

    def __init__(self, action: str, failures: Iterable[tuple[str, str]]) -> None:
        self.failures: tuple[tuple[str, str], ...] = tuple(failures)
        super().__init__(f"Provider {action} failed: {_join(self.failures)}")
