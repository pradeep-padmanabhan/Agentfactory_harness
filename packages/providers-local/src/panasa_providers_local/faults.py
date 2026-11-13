"""DEVELOPMENT/TEST-ONLY fault injection for real-process crash tests.

``PANASA_FAULT_INJECTION`` (comma-separated):
- ``exit_on_model_call:N``: the process hard-exits (``os._exit``, no cleanup, exactly like a
  crash) INSIDE its N-th model call (a specialist mid-run, or a parent model attempt);
- ``exit_after_delegations:N``: the parent hard-exits right after its N-th DELEGATE reply
  arrived, before it can checkpoint the result;
- ``exit_after_tool:N``: the process hard-exits right after its N-th tool execution
  returned, before the attempt is finished or the step checkpointed (D16-C recovery);
- ``exit_after_claim:N``: the process hard-exits right after its N-th successful resume
  claim, before the run continues (D16-C recovery);
- ``exit_before_begin:N`` / ``exit_after_begin:N``: the process hard-exits right before /
  right after its N-th write-ahead journal ``begin`` (draft.16 tool idempotency);
- ``exit_after_attempt_record:N``: the process hard-exits right after the N-th retry
  attempt was recorded as sent and before it is sent (draft.16);
- ``exit_after_finish:N``: the process hard-exits right after the N-th journal ``finish``
  durably recorded a DEFINITE outcome, before the step is checkpointed (F3T-E1: confirmed
  success / confirmed failure);
- ``revoke_principal_after:N``: the local principal-status service marks EVERY principal
  inactive right after its N-th successful answer (F3T-D3: a revocation between the recovery
  check and a tool call, deterministically);
- ``fail_recovery_precheck:N``: the first N attempts of the F3T-E1 start-up database check
  raise ``ConnectionError`` (the retry path).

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
            "exit_before_begin",
            "exit_after_begin",
            "exit_after_attempt_record",
            "exit_after_finish",
            "revoke_principal_after",
            "fail_recovery_precheck",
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
    inner_operation = getattr(tools, "execute_operation", None)
    if inner_operation is not None:  # draft.16: keyed sends count too

        async def execute_operation(
            call: Any, security_context: SecurityContext, operation: Any
        ) -> Any:
            result = await inner_operation(call, security_context, operation)
            left[0] -= 1
            if left[0] <= 0:
                _crash()
            return result

        tools.execute_operation = execute_operation
    return tools


def with_journal_faults(journal: Any, env: Mapping[str, str]) -> Any:
    """draft.16: hard-exit around the write-ahead journal (same instance patching)."""
    chosen = faults(env)
    before = chosen.get("exit_before_begin")
    after = chosen.get("exit_after_begin")
    recorded = chosen.get("exit_after_attempt_record")
    finished = chosen.get("exit_after_finish")
    if before is None and after is None and recorded is None and finished is None:
        return journal
    counts = {
        "before": before or 0,
        "after": after or 0,
        "recorded": recorded or 0,
        "finished": finished or 0,
    }

    def tick(name: str) -> None:
        if counts[name] <= 0:
            return
        counts[name] -= 1
        if counts[name] == 0:
            _crash()

    for method in ("begin", "begin_operation"):
        inner = getattr(journal, method)

        def wrap(inner: Any = inner) -> Any:
            async def begin(*args: Any, **kwargs: Any) -> Any:
                tick("before")
                result = await inner(*args, **kwargs)
                tick("after")
                return result

            return begin

        setattr(journal, method, wrap())
    inner_record = journal.record_attempt

    async def record_attempt(*args: Any, **kwargs: Any) -> Any:
        lease = args[3] if len(args) > 3 else kwargs.get("lease")
        attempt = args[4] if len(args) > 4 else kwargs.get("attempt")
        result = await inner_record(*args, **kwargs)
        if result is not None and lease is not None and attempt == lease.attempt + 1:
            tick("recorded")
        return result

    journal.record_attempt = record_attempt
    for method in ("finish", "finish_operation"):
        inner_finish = getattr(journal, method)

        def wrap_finish(inner: Any = inner_finish) -> Any:
            async def finish(*args: Any, **kwargs: Any) -> Any:
                result = await inner(*args, **kwargs)
                tick("finished")
                return result

            return finish

        setattr(journal, method, wrap_finish())
    return journal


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
    "with_journal_faults",
    "with_model_faults",
    "with_tool_faults",
    "with_transport_faults",
]


def with_principal_status_faults(status: Any, env: Mapping[str, str]) -> Any:
    """``revoke_principal_after:N``: after the N-th successful answer, rewrite the status file
    so that every principal is inactive (same instance patching)."""
    count = faults(env).get("revoke_principal_after")
    if count is None or status is None:
        return status
    inner = status.current
    remaining = {"n": count}

    async def current(*args: Any, **kwargs: Any) -> Any:
        answer = await inner(*args, **kwargs)
        remaining["n"] -= 1
        if remaining["n"] == 0:
            import json

            path = status.status_file
            loaded = json.loads(path.read_text(encoding="utf-8"))
            for entry in loaded["principals"].values():
                entry["active"] = False
            path.write_text(json.dumps(loaded), encoding="utf-8")
        return answer

    status.current = current
    return status


def precheck_failures(env: Mapping[str, str]) -> int:
    """``fail_recovery_precheck:N``: how many start-up check attempts must fail."""
    return faults(env).get("fail_recovery_precheck", 0)
