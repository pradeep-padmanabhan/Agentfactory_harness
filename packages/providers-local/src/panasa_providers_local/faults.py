"""DEVELOPMENT/TEST-ONLY fault injection for real-process crash tests.

``PANASA_FAULT_INJECTION`` (comma-separated):
- ``exit_on_model_call:N``: the process hard-exits (``os._exit``, no cleanup, exactly like a
  crash) INSIDE its N-th model call (a specialist mid-run, or a parent model attempt);
- ``exit_after_delegations:N``: the parent hard-exits right after its N-th DELEGATE reply
  arrived, before it can checkpoint the result;
- ``exit_after_tool:N``: the process hard-exits right after its N-th tool execution
  returned, before the attempt is finished or the step checkpointed (D16-C recovery);
- ``exit_after_claim:N``: the process hard-exits right after its N-th successful resume
  claim, before the run continues (D16-C recovery).

Refused unless ``RUNTIME_ENVIRONMENT`` is ``development`` or ``test`` and the deployment
target is ``local``; local providers are refused in production regardless.
"""

import os
from collections.abc import Mapping
from typing import Any, Final

from panasa_runtime_core.contracts import SecurityContext
from panasa_runtime_core.contracts.delegation import (
    DelegationAssertion,
    DelegationRequest,
    DelegationResult,
)

ENV_FAULT: Final = "PANASA_FAULT_INJECTION"
CRASH_EXIT_CODE: Final = 86
_ALLOWED_ENVIRONMENTS: Final = frozenset({"development", "test"})


def faults(env: Mapping[str, str]) -> dict[str, int]:
    raw = env.get(ENV_FAULT, "").strip()
    if not raw:
        return {}
    if (
        env.get("RUNTIME_ENVIRONMENT") not in _ALLOWED_ENVIRONMENTS
        or env.get("PANASA_DEPLOYMENT_TARGET") != "local"
    ):
        raise ValueError("fault injection is development/test-only and local-only")
    parsed: dict[str, int] = {}
    for item in raw.split(","):
        name, _, count = item.strip().partition(":")
        if name not in (
            "exit_on_model_call",
            "exit_after_delegations",
            "exit_after_tool",
            "exit_after_claim",
        ):
            raise ValueError(f"unknown fault: {name}")
        parsed[name] = max(1, int(count or "1"))
    return parsed


def _crash() -> None:
    os._exit(CRASH_EXIT_CODE)


class CrashingModel:
    """Wraps a model gateway; hard-exits inside the N-th ``complete``."""

    def __init__(self, inner: Any, after: int) -> None:
        self._inner = inner
        self._left = after

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def complete(self, request: Any) -> Any:
        self._left -= 1
        if self._left <= 0:
            _crash()
        return await self._inner.complete(request)


class CrashingTransport:
    """Wraps a ``DelegationProvider``; hard-exits after the N-th DELEGATE reply."""

    def __init__(self, inner: Any, after: int) -> None:
        self._inner = inner
        self._left = after

    async def delegate(
        self,
        assertion: DelegationAssertion,
        request: DelegationRequest,
        security_context: SecurityContext,
    ) -> DelegationResult:
        result: DelegationResult = await self._inner.delegate(assertion, request, security_context)
        self._left -= 1
        if self._left <= 0:
            _crash()
        return result

    async def status(
        self, assertion: DelegationAssertion, security_context: SecurityContext
    ) -> DelegationResult:
        result: DelegationResult = await self._inner.status(assertion, security_context)
        return result

    async def cancel(
        self, assertion: DelegationAssertion, security_context: SecurityContext
    ) -> DelegationResult:
        result: DelegationResult = await self._inner.cancel(assertion, security_context)
        return result


def with_tool_faults(tools: Any, env: Mapping[str, str]) -> Any:
    """Hard-exit right after the N-th tool execution returned. The provider's own
    ``execute`` is replaced on the instance, so it keeps its class and contract."""
    count = faults(env).get("exit_after_tool")
    if count is None:
        return tools
    inner = tools.execute
    left = [count]

    async def execute(call: Any, security_context: SecurityContext) -> Any:
        result = await inner(call, security_context)
        left[0] -= 1
        if left[0] <= 0:
            _crash()
        return result

    tools.execute = execute
    return tools


def with_claim_faults(hitl: Any, env: Mapping[str, str]) -> Any:
    """Hard-exit right after the N-th SUCCESSFUL resume claim (same instance patching)."""
    count = faults(env).get("exit_after_claim")
    if count is None:
        return hitl
    inner = hitl.claim_resume
    left = [count]

    async def claim_resume(review_id: str, security_context: SecurityContext) -> bool:
        claimed: bool = await inner(review_id, security_context)
        if claimed:
            left[0] -= 1
            if left[0] <= 0:
                _crash()
        return claimed

    hitl.claim_resume = claim_resume
    return hitl


def with_model_faults(model: Any, env: Mapping[str, str]) -> Any:
    count = faults(env).get("exit_on_model_call")
    return model if count is None else CrashingModel(model, count)


def with_transport_faults(transport: Any, env: Mapping[str, str]) -> Any:
    count = faults(env).get("exit_after_delegations")
    return transport if count is None else CrashingTransport(transport, count)


__all__ = [
    "CRASH_EXIT_CODE",
    "ENV_FAULT",
    "faults",
    "with_claim_faults",
    "with_model_faults",
    "with_tool_faults",
    "with_transport_faults",
]
