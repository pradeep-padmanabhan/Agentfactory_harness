"""Allowlisted entry-point discovery (approved Q2: disabled by default).

Discovery runs only when ``CapabilityRegistry.discover`` is called explicitly. An
entry point in group ``panasa.capabilities`` is imported only if its distribution
name AND exact version are on the allowlist; anything else is reported and never
imported. A loaded entry point must yield ``(ProviderDescriptor, provider)`` with
``origin=DISCOVERED`` and then goes through normal registration.
"""

import re
from collections.abc import Callable, Iterable
from importlib.metadata import entry_points
from typing import TYPE_CHECKING, Annotated, Any, Final, Protocol

from pydantic import StringConstraints

from panasa_runtime_core.contracts.common import CoreModel
from panasa_runtime_core.registry.descriptors import ProviderDescriptor, ProviderOrigin
from panasa_runtime_core.registry.errors import CapabilityRegistrationError

if TYPE_CHECKING:
    from panasa_runtime_core.registry.capability_registry import CapabilityRegistry

ENTRY_POINT_GROUP: Final = "panasa.capabilities"

DistributionName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
DistributionVersion = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._+!-]{0,63}$")
]


def normalize_distribution(name: str) -> str:
    """PEP 503 name normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


class AllowedDistribution(CoreModel):
    name: DistributionName
    version: DistributionVersion


class SkippedEntryPoint(CoreModel):
    entry_point: Annotated[str, StringConstraints(max_length=256)]
    distribution: Annotated[str, StringConstraints(max_length=256)] | None
    reason_code: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]


class DiscoveryReport(CoreModel):
    loaded: tuple[Annotated[str, StringConstraints(max_length=256)], ...] = ()
    skipped: tuple[SkippedEntryPoint, ...] = ()


class _Distribution(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def version(self) -> str: ...


class EntryPointLike(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def dist(self) -> _Distribution | None: ...

    def load(self) -> Any: ...


EntryPointSource = Callable[[], Iterable[EntryPointLike]]


def _installed_entry_points() -> Iterable[EntryPointLike]:
    return entry_points(group=ENTRY_POINT_GROUP)


def discover_into(
    registry: "CapabilityRegistry",
    allowlist: Iterable[AllowedDistribution],
    source: EntryPointSource | None = None,
) -> DiscoveryReport:
    allowed = {(normalize_distribution(a.name), a.version) for a in allowlist}
    allowed_names = {name for name, _ in allowed}
    loaded: list[str] = []
    skipped: list[SkippedEntryPoint] = []

    for ep in (source or _installed_entry_points)():
        dist = ep.dist
        dist_name = normalize_distribution(dist.name) if dist is not None else None
        if dist is None or dist_name is None:
            skipped.append(
                SkippedEntryPoint(
                    entry_point=ep.name[:256], distribution=None, reason_code="no_distribution"
                )
            )
            continue
        if (dist_name, dist.version) not in allowed:
            reason = "version_not_allowlisted" if dist_name in allowed_names else "not_allowlisted"
            skipped.append(
                SkippedEntryPoint(
                    entry_point=ep.name[:256], distribution=dist_name[:256], reason_code=reason
                )
            )
            continue
        try:
            target = ep.load()
            result = target() if callable(target) else target
        except Exception as exc:
            raise CapabilityRegistrationError(
                f"Discovered entry point '{ep.name[:64]}' failed to load"
            ) from exc
        if (
            not isinstance(result, tuple)
            or len(result) != 2
            or not isinstance(result[0], ProviderDescriptor)
        ):
            raise CapabilityRegistrationError(
                f"Discovered entry point '{ep.name[:64]}' must return "
                "(ProviderDescriptor, provider)"
            )
        descriptor, provider = result
        if descriptor.origin is not ProviderOrigin.DISCOVERED:
            raise CapabilityRegistrationError(
                f"Discovered entry point '{ep.name[:64]}' must declare origin=discovered"
            )
        registry.register(descriptor, provider)
        loaded.append(ep.name[:256])

    return DiscoveryReport(loaded=tuple(loaded), skipped=tuple(skipped))
