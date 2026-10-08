"""Reusable provider contract kits.

Capability packages run these against their real providers to prove conformance
with the Core contracts. Phase 1 runs them against in-memory reference fakes
(``reference_fakes.py``) and against deliberately broken fakes to show the kits
catch violations.
"""

import asyncio
import inspect
from collections.abc import Awaitable, Callable
from typing import Any

from panasa_runtime_core.contracts import (
    HITLProvider,
    HITLRequest,
    MemoryKind,
    MemoryProvider,
    MemoryQuery,
    MemoryScope,
    MemoryWrite,
    QuotaLimits,
    QuotaOutcome,
    QuotaProvider,
    ReviewStatus,
    SecurityContext,
    ToolCall,
    ToolOutcome,
    ToolProvider,
)

DecideFn = Callable[[str, ReviewStatus], Awaitable[None]]
"""Test hook that records a human decision for a review (e.g. via the provider's admin API)."""


class ContractViolationError(AssertionError):
    """A provider does not satisfy a Core contract."""


def _protocol_methods(protocol: type) -> dict[str, Callable[..., Any]]:
    return {
        name: member
        for name, member in vars(protocol).items()
        if not name.startswith("_") and inspect.isfunction(member)
    }


def assert_protocol_shape(implementation: object, protocol: type) -> None:
    """Every Protocol method exists, has the same async-ness and parameter names."""
    for name, expected in _protocol_methods(protocol).items():
        actual = getattr(implementation, name, None)
        if actual is None or not callable(actual):
            raise ContractViolationError(f"{type(implementation).__name__} lacks {name}()")
        if inspect.iscoroutinefunction(expected) != inspect.iscoroutinefunction(actual):
            kind = "async" if inspect.iscoroutinefunction(expected) else "sync"
            raise ContractViolationError(f"{name}() must be {kind}")
        expected_params = list(inspect.signature(expected).parameters)[1:]  # drop self
        actual_params = list(inspect.signature(actual).parameters)
        if expected_params != actual_params:
            raise ContractViolationError(
                f"{name}() parameters {actual_params} != contract {expected_params}"
            )
    if not isinstance(implementation, protocol):
        raise ContractViolationError(
            f"{type(implementation).__name__} is not a {protocol.__name__}"
        )


# --- HITL (LD-2) ------------------------------------------------------------------


async def check_hitl_claim_single_use(
    provider: HITLProvider, ctx: SecurityContext, request: HITLRequest, decide: DecideFn
) -> None:
    review = await provider.request_review(request)
    if await provider.claim_resume(review.review_id, ctx):
        raise ContractViolationError("claim_resume succeeded while the review was still PENDING")
    await decide(review.review_id, ReviewStatus.APPROVED)
    if not await provider.claim_resume(review.review_id, ctx):
        raise ContractViolationError("first claim_resume after a final decision must succeed")
    for _ in range(3):
        if await provider.claim_resume(review.review_id, ctx):
            raise ContractViolationError("claim_resume succeeded more than once")


async def check_hitl_concurrent_claims_single_winner(
    provider: HITLProvider,
    ctx: SecurityContext,
    request: HITLRequest,
    decide: DecideFn,
    attempts: int = 20,
) -> None:
    review = await provider.request_review(request)
    await decide(review.review_id, ReviewStatus.APPROVED)
    results = await asyncio.gather(
        *(provider.claim_resume(review.review_id, ctx) for _ in range(attempts))
    )
    if sum(results) != 1:
        raise ContractViolationError(
            f"{sum(results)} concurrent claims succeeded; exactly 1 allowed"
        )


async def check_hitl_unknown_review_never_approved(
    provider: HITLProvider, ctx: SecurityContext
) -> None:
    try:
        decision = await provider.get_decision("review-does-not-exist", ctx)
    except Exception:
        pass  # refusing is acceptable
    else:
        if decision.status is ReviewStatus.APPROVED:
            raise ContractViolationError("an unknown review was reported as APPROVED")
    try:
        claimed = await provider.claim_resume("review-does-not-exist", ctx)
    except Exception:
        return
    if claimed:
        raise ContractViolationError("an unknown review could be claimed for resume")


# --- Memory (LD-3) ----------------------------------------------------------------


async def check_memory_isolation(
    provider: MemoryProvider, make_ctx: Callable[..., SecurityContext]
) -> None:
    """Data saved for one tenant/agent/subject/kind is invisible to every other."""
    owner = make_ctx(tenant_id="tenant-a", agent_id="agent-a", subject_id="user-1")
    await provider.save(
        MemoryWrite(
            scope=MemoryScope.from_security_context(owner),
            session_id="s-1",
            kind=MemoryKind.PERSISTENT,
            content="owner-private-fact",
        )
    )

    async def found(ctx: SecurityContext, kind: MemoryKind = MemoryKind.PERSISTENT) -> bool:
        result = await provider.search(
            MemoryQuery(scope=MemoryScope.from_security_context(ctx), session_id="s-1", kind=kind)
        )
        return any(item.content == "owner-private-fact" for item in result.items)

    if not await found(owner):
        raise ContractViolationError("saved memory is not returned to its owner")
    others = {
        "other tenant": make_ctx(tenant_id="tenant-b", agent_id="agent-a", subject_id="user-1"),
        "other agent": make_ctx(tenant_id="tenant-a", agent_id="agent-b", subject_id="user-1"),
        "other subject": make_ctx(tenant_id="tenant-a", agent_id="agent-a", subject_id="user-2"),
    }
    for label, ctx in others.items():
        if await found(ctx):
            raise ContractViolationError(f"memory leaked across {label}")
    if await found(owner, MemoryKind.SESSION):
        raise ContractViolationError("memory leaked across memory kind")


# --- Tools (LD-1, R64) --------------------------------------------------------------


async def check_tool_result_echoes_call_id(
    provider: ToolProvider, ctx: SecurityContext, call: ToolCall
) -> None:
    result = await provider.execute(call, ctx)
    if result.call_id != call.call_id:
        raise ContractViolationError(f"result call_id {result.call_id!r} != {call.call_id!r}")


async def check_unknown_tool_is_an_outcome(provider: ToolProvider, ctx: SecurityContext) -> None:
    call = ToolCall(call_id="call-unknown", tool_name="tool_that_does_not_exist")
    try:
        result = await provider.execute(call, ctx)
    except Exception as exc:
        raise ContractViolationError("unknown tool raised instead of returning an outcome") from exc
    if result.call_id != call.call_id:
        raise ContractViolationError("unknown-tool result does not echo call_id")
    if result.outcome not in (ToolOutcome.DENIED, ToolOutcome.ERROR):
        raise ContractViolationError(f"unknown tool returned {result.outcome.value}")


# --- Quota (R29/R39) ----------------------------------------------------------------


async def check_budget_never_fails_open(
    provider: QuotaProvider, ctx: SecurityContext, exhausted: QuotaLimits
) -> None:
    decision = await provider.check(ctx, exhausted)
    if decision.outcome is not QuotaOutcome.BUDGET_EXCEEDED or decision.failed_open:
        raise ContractViolationError("an exhausted budget was not reported as BUDGET_EXCEEDED")
    await provider.record_cost(ctx, None)  # cost unavailable must be accepted
