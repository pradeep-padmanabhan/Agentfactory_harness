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
    Checkpoint,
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
    ReviewKind,
    ReviewStatus,
    SecurityContext,
    StateProvider,
    ToolCall,
    ToolOutcome,
    ToolProvider,
    approved_call_matches,
    tool_call_digest,
    utc_now,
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


async def check_hitl_binds_tool_call(
    provider: HITLProvider, ctx: SecurityContext, request: HITLRequest, decide: DecideFn
) -> None:
    """F-6: the approval is bound to the exact reviewed call; changes or replacements
    of the call are never executable."""
    if request.kind is not ReviewKind.TOOL_APPROVAL or request.tool_call is None:
        raise ValueError("kit requires a TOOL_APPROVAL request")
    call = request.tool_call
    review = await provider.request_review(request)
    if review.tool_call_digest != tool_call_digest(call):
        raise ContractViolationError("PendingReview does not carry the reviewed call's digest")
    await decide(review.review_id, ReviewStatus.APPROVED)
    decision = await provider.get_decision(review.review_id, ctx)
    if decision.tool_call_digest != tool_call_digest(call):
        raise ContractViolationError("decision digest differs from the reviewed call")
    if not approved_call_matches(decision, call):
        raise ContractViolationError("the approved call itself does not match its approval")
    changed = ToolCall(
        call_id=call.call_id,
        tool_name=call.tool_name,
        arguments={**call.arguments, "__changed__": True},
    )
    replaced = ToolCall(
        call_id=call.call_id + "-x", tool_name=call.tool_name, arguments=call.arguments
    )
    for label, candidate in (("changed arguments", changed), ("replaced call", replaced)):
        if approved_call_matches(decision, candidate):
            raise ContractViolationError(f"approval accepted a {label}")


async def check_hitl_cross_tenant_refused(
    provider: HITLProvider,
    owner: SecurityContext,
    others: list[SecurityContext],
    request: HITLRequest,
    decide: DecideFn,
) -> None:
    """F-7: another tenant or agent can neither read nor claim a review, and its
    attempts do not consume the owner's claim."""
    review = await provider.request_review(request)
    await decide(review.review_id, ReviewStatus.APPROVED)
    for other in others:
        try:
            decision = await provider.get_decision(review.review_id, other)
        except Exception:
            pass
        else:
            raise ContractViolationError(
                f"tenant {other.tenant_id}/agent {other.agent_id} read another tenant's "
                f"review (status {decision.status.value})"
            )
        try:
            claimed = await provider.claim_resume(review.review_id, other)
        except Exception:
            claimed = False
        if claimed:
            raise ContractViolationError("another tenant or agent claimed the review")
    if not await provider.claim_resume(review.review_id, owner):
        raise ContractViolationError("owner could not claim after refused foreign attempts")


# --- State (F-7) ------------------------------------------------------------------


async def check_state_cross_tenant_refused(
    provider: StateProvider, owner: SecurityContext, others: list[SecurityContext]
) -> None:
    checkpoint = Checkpoint(
        run_id="run-state-kit",
        tenant_id=owner.tenant_id,
        agent_id=owner.agent_id,
        agent_version="1",
        schema_version=1,
        created_at=utc_now(),
        payload_ref="checkpoints/run-state-kit/1",
    )
    await provider.save(checkpoint)
    if await provider.load(checkpoint.run_id, owner) != checkpoint:
        raise ContractViolationError("owner cannot load its own checkpoint")
    for other in others:
        try:
            await provider.load(checkpoint.run_id, other)
        except Exception:
            continue
        raise ContractViolationError(
            f"tenant {other.tenant_id}/agent {other.agent_id} loaded another tenant's checkpoint"
        )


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
