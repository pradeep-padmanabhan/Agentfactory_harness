"""Capability Registry (00 §7; Phase 2 plan rev. 2).

The Harness obtains capability providers only through this Registry and only as
Core Protocol types. Security boundaries:

- holds no configuration, credentials or secrets, and logs no provider internals;
- closed to registration once ``resolve()`` or ``start()`` has run;
- security-critical capabilities never resolve to NoOp/non-production providers in
  PRODUCTION;
- telemetry is always bound (BasicTelemetryProvider unless replaced);
- never constructs a SecurityContext and never calls capability methods, only the
  optional lifecycle hooks (DT-17).
"""

import asyncio
from collections.abc import Iterable, Mapping
from enum import StrEnum
from types import MappingProxyType

from panasa_runtime_core.contracts import TelemetryProvider
from panasa_runtime_core.registry.capabilities import (
    CAPABILITY_PROTOCOLS,
    CapabilityName,
    start_order,
)
from panasa_runtime_core.registry.conformance import conformance_problems
from panasa_runtime_core.registry.descriptors import (
    CapabilityRequirements,
    HealthStatus,
    ProviderDescriptor,
    ProviderHealth,
    ProviderOrigin,
    RequirementLevel,
    RuntimeEnvironment,
)
from panasa_runtime_core.registry.discovery import (
    AllowedDistribution,
    DiscoveryReport,
    EntryPointSource,
    discover_into,
)
from panasa_runtime_core.registry.errors import (
    CapabilityRegistrationError,
    CapabilityResolutionError,
    IncompatibleProviderError,
    ProviderLifecycleError,
    RegistryFrozenError,
)
from panasa_runtime_core.registry.lifecycle import has_hook, lifecycle_problems, safe_span
from panasa_runtime_core.registry.noop import builtin_descriptor
from panasa_runtime_core.registry.resolution import (
    RegisteredProvider,
    ResolvedCapabilities,
    resolve,
)
from panasa_runtime_core.registry.versioning import is_compatible
from panasa_runtime_core.telemetry import BasicTelemetryProvider

BASIC_TELEMETRY_ID = "basic-telemetry"
TELEMETRY_FALLBACK_REASON = "telemetry_fallback_basic"


class _State(StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"
    STARTED = "started"
    STOPPED = "stopped"


class CapabilityRegistry:
    def __init__(self, *, basic_telemetry: BasicTelemetryProvider | None = None) -> None:
        self._basic = basic_telemetry or BasicTelemetryProvider()
        self._basic_descriptor = builtin_descriptor(
            CapabilityName.TELEMETRY, BASIC_TELEMETRY_ID, production_ready=True
        )
        self._entries: dict[CapabilityName, RegisteredProvider] = {
            CapabilityName.TELEMETRY: RegisteredProvider(self._basic_descriptor, self._basic)
        }
        self._state = _State.OPEN
        self._resolved: ResolvedCapabilities | None = None
        self._started: list[CapabilityName] = []
        self._failed: set[CapabilityName] = set()
        self._telemetry_fallback = False
        self._lock = asyncio.Lock()

    # --- registration ---------------------------------------------------------------

    @property
    def is_frozen(self) -> bool:
        return self._state is not _State.OPEN

    def registered(self) -> tuple[ProviderDescriptor, ...]:
        return tuple(entry.descriptor for entry in self._entries.values())

    def register(self, descriptor: ProviderDescriptor, provider: object) -> None:
        """Checks, in order: conformance, version, uniqueness, frozen (plan §2.2)."""
        if not isinstance(descriptor, ProviderDescriptor):
            raise CapabilityRegistrationError("descriptor must be a ProviderDescriptor")
        capability = descriptor.capability
        label = f"'{capability.value}' provider '{descriptor.provider_id}'"
        if descriptor.origin is ProviderOrigin.BUILTIN:
            raise CapabilityRegistrationError(f"{label}: origin 'builtin' is reserved")

        problems = conformance_problems(provider, CAPABILITY_PROTOCOLS[capability])
        problems += lifecycle_problems(provider)
        if problems:
            raise CapabilityRegistrationError(f"{label} does not conform: {'; '.join(problems)}")

        if not is_compatible(descriptor.contract_version):
            raise IncompatibleProviderError(
                f"{label} targets contract {descriptor.contract_version}, "
                "which is not compatible with this runtime"
            )

        existing = self._entries.get(capability)
        if existing is not None and existing.descriptor.origin is not ProviderOrigin.BUILTIN:
            raise CapabilityRegistrationError(
                f"{label}: capability already registered "
                f"(provider '{existing.descriptor.provider_id}')"
            )

        if self.is_frozen:
            raise RegistryFrozenError(f"{label}: registry is frozen")

        self._entries[capability] = RegisteredProvider(descriptor, provider)

    def freeze(self) -> None:
        if self._state is _State.OPEN:
            self._state = _State.RESOLVED

    def discover(
        self, allowlist: Iterable[AllowedDistribution], *, source: EntryPointSource | None = None
    ) -> DiscoveryReport:
        """Explicit, allowlisted discovery. Never called implicitly."""
        if self.is_frozen:
            raise RegistryFrozenError("registry is frozen")
        return discover_into(self, allowlist, source)

    # --- resolution -----------------------------------------------------------------

    def resolve(
        self, requirements: CapabilityRequirements, environment: RuntimeEnvironment
    ) -> ResolvedCapabilities:
        """Resolve against explicit requirements. Freezes the registry. May be repeated
        until ``start()``."""
        if self._state in (_State.STARTED, _State.STOPPED):
            raise RegistryFrozenError("registry already started")
        resolved = resolve(self._entries, requirements, environment)
        self._resolved = resolved
        self._state = _State.RESOLVED
        return resolved

    @property
    def resolved(self) -> ResolvedCapabilities | None:
        """Current bindings (after ``start()`` this reflects any telemetry fallback)."""
        return self._resolved

    # --- lifecycle --------------------------------------------------------------------

    def _level(self, capability: CapabilityName) -> RequirementLevel:
        if self._resolved is None:  # explicit: survives python -O
            raise AssertionError("internal invariant violated: self._resolved is not None")
        return self._resolved.report.for_capability(capability).level

    def _provider_id(self, capability: CapabilityName) -> str:
        if self._resolved is None:  # explicit: survives python -O
            raise AssertionError("internal invariant violated: self._resolved is not None")
        return self._resolved.report.for_capability(capability).provider_id or "unknown"

    async def start(self, *, timeout_seconds: float = 30.0) -> ResolvedCapabilities:
        """Start bound providers: telemetry first, then security-critical, then the rest.
        A REQUIRED failure rolls back started providers (reverse order) and raises; an
        OPTIONAL failure marks the provider UNAVAILABLE. If a replaced telemetry provider
        fails to start and telemetry is not REQUIRED, BasicTelemetry takes over."""
        async with self._lock:
            if self._state in (_State.STARTED, _State.STOPPED):
                raise RegistryFrozenError("registry can only be started once")
            if self._resolved is None:
                raise CapabilityResolutionError([("registry", "not_resolved")])
            self._state = _State.STARTED

            await self._start_telemetry(timeout_seconds)
            telemetry = self._resolved.telemetry
            failures: list[tuple[str, str]] = []
            with safe_span(telemetry, "registry.start", {"status": "starting"}):
                for capability in start_order()[1:]:
                    if not self._resolved.is_bound(capability):
                        continue
                    provider = self._resolved.get(capability)
                    if not has_hook(provider, "start"):
                        self._started.append(capability)
                        continue
                    reason = await self._run_hook(
                        telemetry, provider, capability, "start", timeout_seconds
                    )
                    if reason is None:
                        self._started.append(capability)
                        continue
                    self._failed.add(capability)
                    if self._level(capability) is RequirementLevel.REQUIRED:
                        failures.append((capability.value, reason))
                        break
                if failures:
                    await self._stop_started(timeout_seconds)
                    self._state = _State.STOPPED
                    raise ProviderLifecycleError("start", failures)
            return self._resolved

    async def _start_telemetry(self, timeout_seconds: float) -> None:
        if self._resolved is None:  # explicit: survives python -O
            raise AssertionError("internal invariant violated: self._resolved is not None")
        provider = self._resolved.telemetry
        if provider is self._basic or not has_hook(provider, "start"):
            self._started.append(CapabilityName.TELEMETRY)
            return
        # The replacement is not running yet, so its start is traced by basic telemetry.
        reason = await self._run_hook(
            self._basic, provider, CapabilityName.TELEMETRY, "start", timeout_seconds
        )
        if reason is None:
            self._started.append(CapabilityName.TELEMETRY)
            return
        if self._level(CapabilityName.TELEMETRY) is RequirementLevel.REQUIRED:
            self._failed.add(CapabilityName.TELEMETRY)
            self._state = _State.STOPPED
            raise ProviderLifecycleError("start", [(CapabilityName.TELEMETRY.value, reason)])
        failed_provider_id = self._provider_id(CapabilityName.TELEMETRY)
        self._resolved = self._resolved._with_telemetry(
            self._basic, self._basic_descriptor, reason_code=TELEMETRY_FALLBACK_REASON
        )
        self._telemetry_fallback = True
        self._started.append(CapabilityName.TELEMETRY)
        # Safe operational warning: ids and reason codes only, never the failure detail.
        self._basic.warn(
            "telemetry.fallback",
            {
                "capability": CapabilityName.TELEMETRY.value,
                "provider_id": failed_provider_id,
                "reason_code": reason,
                "outcome": "basic_telemetry_active",
            },
        )

    async def _run_hook(
        self,
        telemetry: TelemetryProvider,
        provider: object,
        capability: CapabilityName,
        hook: str,
        timeout_seconds: float,
    ) -> str | None:
        """Run one lifecycle hook inside a span. Returns None on success or a reason code."""
        attributes = {"capability": capability.value, "provider_id": self._provider_id(capability)}
        try:
            with safe_span(telemetry, f"provider.{hook}", attributes):
                await asyncio.wait_for(getattr(provider, hook)(), timeout=timeout_seconds)
        except TimeoutError:
            return f"{hook}_timeout"
        except Exception:
            return f"{hook}_failed"
        return None

    async def _stop_started(self, timeout_seconds: float) -> list[tuple[str, str]]:
        if self._resolved is None:  # explicit: survives python -O
            raise AssertionError("internal invariant violated: self._resolved is not None")
        telemetry = self._resolved.telemetry
        failures: list[tuple[str, str]] = []
        others = [c for c in reversed(self._started) if c is not CapabilityName.TELEMETRY]
        for capability in others:
            provider = self._resolved.get(capability)
            if has_hook(provider, "stop"):
                reason = await self._run_hook(
                    telemetry, provider, capability, "stop", timeout_seconds
                )
                if reason is not None:
                    failures.append((capability.value, reason))
        if CapabilityName.TELEMETRY in self._started and has_hook(telemetry, "stop"):
            reason = await self._run_hook(
                self._basic, telemetry, CapabilityName.TELEMETRY, "stop", timeout_seconds
            )
            if reason is not None:
                failures.append((CapabilityName.TELEMETRY.value, reason))
        self._started.clear()
        return failures

    async def stop(self, *, timeout_seconds: float = 10.0) -> None:
        """Stop in reverse start order, telemetry last. Idempotent. Every provider is
        attempted; failures are collected and raised together."""
        async with self._lock:
            if self._state is not _State.STARTED:
                return
            self._state = _State.STOPPED
            failures = await self._stop_started(timeout_seconds)
            if failures:
                raise ProviderLifecycleError("stop", failures)

    async def health(
        self, *, timeout_seconds: float = 5.0
    ) -> Mapping[CapabilityName, ProviderHealth]:
        """Aggregate provider health for every bound capability."""
        results: dict[CapabilityName, ProviderHealth] = {}
        if self._resolved is None:
            return MappingProxyType(results)
        for capability in CapabilityName:
            if not self._resolved.is_bound(capability):
                continue
            if capability in self._failed:
                results[capability] = ProviderHealth(
                    status=HealthStatus.UNAVAILABLE, reason_code="start_failed"
                )
                continue
            if self._state is not _State.STARTED or capability not in self._started:
                results[capability] = ProviderHealth(
                    status=HealthStatus.UNAVAILABLE, reason_code="not_started"
                )
                continue
            if capability is CapabilityName.TELEMETRY and self._telemetry_fallback:
                results[capability] = ProviderHealth(
                    status=HealthStatus.DEGRADED, reason_code=TELEMETRY_FALLBACK_REASON
                )
                continue
            provider = self._resolved.get(capability)
            if not has_hook(provider, "health"):
                results[capability] = ProviderHealth(status=HealthStatus.OK)
                continue
            try:
                result = await asyncio.wait_for(provider.health(), timeout=timeout_seconds)  # type: ignore[attr-defined]
            except TimeoutError:
                result = ProviderHealth(
                    status=HealthStatus.UNAVAILABLE, reason_code="health_timeout"
                )
            except Exception:
                result = ProviderHealth(
                    status=HealthStatus.UNAVAILABLE, reason_code="health_failed"
                )
            if not isinstance(result, ProviderHealth):
                result = ProviderHealth(
                    status=HealthStatus.UNAVAILABLE, reason_code="invalid_health_result"
                )
            results[capability] = result
        return MappingProxyType(results)
