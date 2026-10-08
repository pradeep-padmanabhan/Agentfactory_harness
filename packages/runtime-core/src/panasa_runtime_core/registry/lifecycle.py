"""Provider lifecycle hooks and fail-safe telemetry spans.

Lifecycle hooks are optional. A provider may implement any of ``start``, ``stop``
and ``health``; each one it implements must be ``async``. The Registry calls ONLY
these hooks; it never calls capability methods (several take a SecurityContext,
which the Registry never has; see DT-17).
"""

import inspect
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from typing import Final, Protocol, runtime_checkable

from panasa_runtime_core.contracts import TelemetryProvider
from panasa_runtime_core.registry.descriptors import ProviderHealth

LIFECYCLE_HOOKS: Final = ("start", "stop", "health")


@runtime_checkable
class LifecycleAware(Protocol):
    """Documentation of the optional hooks; providers may implement a subset."""

    async def start(self) -> None: ...

    async def stop(self) -> None: ...

    async def health(self) -> ProviderHealth: ...


def lifecycle_problems(provider: object) -> list[str]:
    """Hooks that exist but are not async (rejected at registration)."""
    problems = []
    for hook in LIFECYCLE_HOOKS:
        member = getattr(provider, hook, None)
        if member is not None and callable(member) and not inspect.iscoroutinefunction(member):
            problems.append(f"lifecycle hook {hook}() must be async")
    return problems


def has_hook(provider: object, hook: str) -> bool:
    member = getattr(provider, hook, None)
    return member is not None and inspect.iscoroutinefunction(member)


@contextmanager
def safe_span(
    telemetry: TelemetryProvider, name: str, attributes: Mapping[str, str | int | float | bool]
) -> Iterator[None]:
    """A span that can never break the caller: telemetry failures are swallowed and the
    caller's exception is always re-raised (a telemetry provider cannot suppress it)."""
    span = None
    try:
        span = telemetry.start_span(name, attributes)
        span.__enter__()
    except Exception:
        span = None
    try:
        yield
    except BaseException as exc:
        if span is not None:
            with suppress(Exception):
                span.__exit__(type(exc), exc, exc.__traceback__)
        raise
    else:
        if span is not None:
            with suppress(Exception):
                span.__exit__(None, None, None)
