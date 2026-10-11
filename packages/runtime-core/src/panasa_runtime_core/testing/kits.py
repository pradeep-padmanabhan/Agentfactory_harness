"""Reusable provider contract kits.

Capability packages run these against their real providers to prove conformance
with the Core contracts. Phase 1 runs them against in-memory reference fakes
(``reference_fakes.py``) and against deliberately broken fakes to show the kits
catch violations.
"""

import asyncio
from collections.abc import Awaitable, Callable

from panasa_runtime_core.config import CatalogResolver
from panasa_runtime_core.contracts import (
    Checkpoint,
    CheckpointConflictError,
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
from panasa_runtime_core.registry.conformance import conformance_problems

DecideFn = Callable[[str, ReviewStatus], Awaitable[None]]
"""Test hook that records a human decision for a review (e.g. via the provider's admin API)."""


class ContractViolationError(AssertionError):
    """A provider does not satisfy a Core contract."""


def assert_protocol_shape(implementation: object, protocol: type) -> None:
    """Every Protocol method exists, has the same async-ness and parameter names.

    Delegates to the production check used by the Capability Registry at registration,
    so the kits and the runtime enforce the identical rule."""
    problems = conformance_problems(implementation, protocol)
    if problems:
        raise ContractViolationError("; ".join(problems))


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
        definition_hash="sha256:" + "0" * 64,
        schema_version=1,
        created_at=utc_now(),
        payload_ref="checkpoints/run-state-kit/1",
        sequence=0,
    )
    await provider.save(checkpoint, None)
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


async def check_state_compare_and_set(provider: StateProvider, owner: SecurityContext) -> None:
    """draft.4 D4-Q2: create once; stale or skipped sequences refused; one winner."""

    def cp(sequence: int) -> Checkpoint:
        return Checkpoint(
            run_id="run-cas-kit",
            tenant_id=owner.tenant_id,
            agent_id=owner.agent_id,
            agent_version="1",
            definition_hash="sha256:" + "0" * 64,
            schema_version=1,
            created_at=utc_now(),
            payload_ref=f"checkpoints/run-cas-kit/{sequence}",
            sequence=sequence,
        )

    async def refused(checkpoint: Checkpoint, expected: int | None) -> bool:
        try:
            await provider.save(checkpoint, expected)
        except CheckpointConflictError:
            return True
        return False

    await provider.save(cp(0), None)
    if not await refused(cp(0), None):
        raise ContractViolationError("a run was created twice")
    if not await refused(cp(2), 0):
        raise ContractViolationError("a sequence was skipped")
    if not await refused(cp(1), 5):
        raise ContractViolationError("a stale expectation was accepted")
    results = await asyncio.gather(
        *(provider.save(cp(1), 0) for _ in range(5)), return_exceptions=True
    )
    winners = [r for r in results if r is None]
    if len(winners) != 1 or not all(
        isinstance(r, CheckpointConflictError) for r in results if r is not None
    ):
        raise ContractViolationError("concurrent saves must produce exactly one winner")
    if (await provider.load("run-cas-kit", owner)).sequence != 1:
        raise ContractViolationError("the winning checkpoint was not stored")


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


# --- Catalog resolver (Phase 3.1, P3-F1) -------------------------------------------


def check_catalog_echoes_requested_id(
    resolver: CatalogResolver, tenant_id: str, kb_id: str, connector_id: str, policy_id: str
) -> None:
    """A resolver returns the reference for exactly the id it was asked for."""
    kb = resolver.resolve_knowledge_base(tenant_id, kb_id)
    if kb is None or kb.kb_id != kb_id:
        raise ContractViolationError("resolve_knowledge_base must echo the requested kb_id")
    connector = resolver.resolve_connector(tenant_id, connector_id)
    if connector is None or connector.connector_id != connector_id:
        raise ContractViolationError("resolve_connector must echo the requested connector_id")
    policy = resolver.resolve_guardrail_policy(tenant_id, policy_id)
    if policy is None or policy.policy_id != policy_id:
        raise ContractViolationError("resolve_guardrail_policy must echo the requested policy_id")


def check_catalog_unknown_is_none(resolver: CatalogResolver, tenant_id: str) -> None:
    """Unknown ids resolve to None; a resolver never substitutes another reference."""
    unknown = "kit-unknown-reference"
    if resolver.resolve_knowledge_base(tenant_id, unknown) is not None:
        raise ContractViolationError("unknown knowledge base must resolve to None")
    if resolver.resolve_connector(tenant_id, unknown) is not None:
        raise ContractViolationError("unknown connector must resolve to None")
    if resolver.resolve_guardrail_policy(tenant_id, unknown) is not None:
        raise ContractViolationError("unknown guardrail policy must resolve to None")


def check_catalog_cross_tenant_refused(
    resolver: CatalogResolver, other_tenant: str, kb_id: str, connector_id: str, policy_id: str
) -> None:
    """Ids owned by one tenant never resolve for another tenant.

    Pass TENANT-OWNED ids only: legacy connector catalog entries may be global
    (``ConnectorRecord.is_global``, Panasa-provided templates) and legitimately resolve
    for every tenant."""
    if resolver.resolve_knowledge_base(other_tenant, kb_id) is not None:
        raise ContractViolationError("knowledge base resolved for another tenant")
    if resolver.resolve_connector(other_tenant, connector_id) is not None:
        raise ContractViolationError("connector resolved for another tenant")
    if resolver.resolve_guardrail_policy(other_tenant, policy_id) is not None:
        raise ContractViolationError("guardrail policy resolved for another tenant")


def check_catalog_registry_echo(
    resolver: CatalogResolver, tenant_id: str, tool_id: str, connector_id: str
) -> None:
    """draft.4 §2: registry lookups echo the requested registry id / connector id."""
    entry = resolver.resolve_tool_registry(tenant_id, tool_id)
    if entry is None or entry.tool_id != tool_id:
        raise ContractViolationError("resolve_tool_registry must echo the requested tool_id")
    operations = resolver.resolve_connector_operations(tenant_id, connector_id)
    if not operations or any(r.connector_id != connector_id for r in operations):
        raise ContractViolationError(
            "resolve_connector_operations must return entries of the requested connector"
        )
    if len({r.operation for r in operations}) != len(operations):
        raise ContractViolationError("a connector must not register the same operation twice")
