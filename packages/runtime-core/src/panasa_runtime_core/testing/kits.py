"""Reusable provider contract kits.

Capability packages run these against their real providers to prove conformance
with the Core contracts. Phase 1 runs them against in-memory reference fakes
(``reference_fakes.py``) and against deliberately broken fakes to show the kits
catch violations.
"""

import asyncio
from collections.abc import Awaitable, Callable
from datetime import timedelta

from panasa_runtime_core.config import (
    ActivationState,
    ActivationStatusProvider,
    CatalogResolver,
    KnownActivationStatus,
    UnknownActivationStatus,
)
from panasa_runtime_core.contracts import (
    APPROVAL_EXPIRY_MARGIN,
    AgentIdentity,
    AgentRequest,
    Checkpoint,
    CheckpointConflictError,
    ContentTrust,
    ContextPreparationError,
    ContextProvider,
    ContextRequest,
    ExecutionPlan,
    GuardrailAction,
    GuardrailContextRequest,
    GuardrailProvider,
    GuardrailRef,
    GuardrailRequest,
    GuardrailResponse,
    HITLProvider,
    HITLRequest,
    KnowledgeBaseRef,
    MemoryItem,
    MemoryKind,
    MemoryProvider,
    MemoryQuery,
    MemoryScope,
    MemoryWrite,
    PlanStep,
    QuotaLimits,
    QuotaOutcome,
    QuotaProvider,
    RAGProvider,
    RAGQuery,
    ReconcileOutcome,
    RetrievedChunk,
    ReviewKind,
    ReviewStatus,
    SecurityContext,
    StateProvider,
    ToolCall,
    ToolOutcome,
    ToolProvider,
    UsageRecord,
    approved_call_matches,
    permits_execution,
    tool_call_digest,
    utc_now,
    validate_prepared_context,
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
    except Exception:  # noqa: S110 - refusal is an accepted outcome of this contract check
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
        except Exception:  # noqa: S110 - refusal is the expected outcome (cross-tenant)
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
        except Exception:  # noqa: S112 - refusal is the expected outcome (cross-tenant)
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


async def check_memory_session_isolation(provider: MemoryProvider, ctx: SecurityContext) -> None:
    """draft.9 (D9-5): SESSION memory is returned only for the session it was written in;
    PERSISTENT memory of the same scope spans sessions."""
    scope = MemoryScope.from_security_context(ctx)
    for kind, content in ((MemoryKind.SESSION, "session-a-fact"), (MemoryKind.PERSISTENT, "kept")):
        await provider.save(
            MemoryWrite(scope=scope, session_id="sess-a", kind=kind, content=content)
        )

    async def contents(session_id: str, kind: MemoryKind) -> set[str]:
        result = await provider.search(
            MemoryQuery(
                scope=MemoryScope.from_security_context(ctx), session_id=session_id, kind=kind
            )
        )
        return {item.content for item in result.items}

    if "session-a-fact" not in await contents("sess-a", MemoryKind.SESSION):
        raise ContractViolationError("session memory is not returned to its own session")
    if "session-a-fact" in await contents("sess-b", MemoryKind.SESSION):
        raise ContractViolationError("session memory leaked across sessions")
    if "kept" not in await contents("sess-b", MemoryKind.PERSISTENT):
        raise ContractViolationError("persistent memory must span sessions of the same scope")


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


# --- draft.8: atomic and idempotent budget accounting (DT-38) ---------------------


async def check_budget_reservations_atomic(
    provider: QuotaProvider, ctx: SecurityContext, *, concurrent: int = 10
) -> None:
    """Budget 1.0, 0.3 per reservation, ``concurrent`` racing callers: exactly 3 win."""
    limits = QuotaLimits(monthly_budget_usd=1.0)
    results = await asyncio.gather(
        *(
            provider.reserve(ctx, limits, reservation_id=f"race-{i}", amount_usd=0.3)
            for i in range(concurrent)
        )
    )
    allowed = [r for r in results if r.outcome is QuotaOutcome.ALLOWED]
    if len(allowed) != 3:
        raise ContractViolationError(
            f"{len(allowed)} concurrent reservations fit a budget that holds 3"
        )
    for r in results:
        await provider.release(ctx, reservation_id=r.reservation_id)


async def check_reservation_and_reconcile_idempotent(
    provider: QuotaProvider, ctx: SecurityContext
) -> None:
    """Repeating reserve or reconcile with the same id never holds or counts twice."""
    limits = QuotaLimits(monthly_budget_usd=1.0)
    first = await provider.reserve(ctx, limits, reservation_id="idem-1", amount_usd=0.5)
    again = await provider.reserve(ctx, limits, reservation_id="idem-1", amount_usd=0.5)
    if first != again:
        raise ContractViolationError("a repeated reservation returned a different decision")
    usage = UsageRecord(input_tokens=10, output_tokens=5, cost_usd=0.4)
    if not await provider.reconcile(ctx, reservation_id="idem-1", usage=usage):
        raise ContractViolationError("the first reconciliation must be applied")
    if await provider.reconcile(ctx, reservation_id="idem-1", usage=usage):
        raise ContractViolationError("a repeated reconciliation was counted again")
    fits = await provider.reserve(ctx, limits, reservation_id="idem-2", amount_usd=0.6)
    if fits.outcome is not QuotaOutcome.ALLOWED:
        raise ContractViolationError("usage was counted more than once (0.4 + 0.6 must fit)")
    over = await provider.reserve(ctx, limits, reservation_id="idem-3", amount_usd=0.01)
    if over.outcome is not QuotaOutcome.BUDGET_EXCEEDED:
        raise ContractViolationError("spent + held beyond the budget must be refused")
    await provider.release(ctx, reservation_id="idem-2")
    try:
        await provider.reconcile(ctx, reservation_id="never-reserved", usage=usage)
    except LookupError:
        pass
    else:
        raise ContractViolationError("reconciling an unknown reservation must fail")


async def check_release_frees_the_hold(provider: QuotaProvider, ctx: SecurityContext) -> None:
    limits = QuotaLimits(monthly_budget_usd=1.0)
    await provider.reserve(ctx, limits, reservation_id="rel-1", amount_usd=0.9)
    blocked = await provider.reserve(ctx, limits, reservation_id="rel-2", amount_usd=0.2)
    if blocked.outcome is not QuotaOutcome.BUDGET_EXCEEDED:
        raise ContractViolationError("a held amount must count against the budget")
    await provider.release(ctx, reservation_id="rel-1")
    await provider.release(ctx, reservation_id="rel-1")  # idempotent
    freed = await provider.reserve(ctx, limits, reservation_id="rel-3", amount_usd=0.9)
    if freed.outcome is not QuotaOutcome.ALLOWED:
        raise ContractViolationError("a released hold must stop counting")
    await provider.release(ctx, reservation_id="rel-3")


async def check_reconcile_counts_overrun_in_full(
    provider: QuotaProvider, ctx: SecurityContext
) -> None:
    """draft.9 (D9-7): actual cost above the hold is counted in full and reported once."""
    limits = QuotaLimits(monthly_budget_usd=1.0)
    await provider.reserve(ctx, limits, reservation_id="over-1", amount_usd=0.1)
    usage = UsageRecord(input_tokens=1, output_tokens=1, cost_usd=0.5)
    first = await provider.reconcile(ctx, reservation_id="over-1", usage=usage)
    if not first.applied or first.counted_usd != 0.5 or abs(first.overrun_usd - 0.4) > 1e-9:
        raise ContractViolationError("the overrun must be counted in full and reported")
    again = await provider.reconcile(ctx, reservation_id="over-1", usage=usage)
    if again.applied or again.overrun_usd != first.overrun_usd:
        raise ContractViolationError("a repeated reconciliation must report, not recount")
    fits = await provider.reserve(ctx, limits, reservation_id="over-2", amount_usd=0.5)
    over = await provider.reserve(ctx, limits, reservation_id="over-3", amount_usd=0.01)
    if fits.outcome is not QuotaOutcome.ALLOWED or over.outcome is not QuotaOutcome.BUDGET_EXCEEDED:
        raise ContractViolationError("spend must be 0.5 (the full actual cost), not the 0.1 hold")
    await provider.release(ctx, reservation_id="over-2")


async def check_activation_status_reflects_revocation(
    provider: ActivationStatusProvider,
    identity: AgentIdentity,
    version: int,
    revoke: Callable[[], Awaitable[None]],
) -> None:
    """draft.9 (D9-6): status is ACTIVE before and REVOKED on the very next read after a
    committed revocation (strong consistency)."""
    before = await provider.status(identity, version)
    if not isinstance(before, KnownActivationStatus) or before.state is not ActivationState.ACTIVE:
        raise ContractViolationError("an active activation must report ACTIVE")
    await revoke()
    after = await provider.status(identity, version)
    if not isinstance(after, KnownActivationStatus) or after.state is not ActivationState.REVOKED:
        raise ContractViolationError("a committed revocation must be visible on the next read")
    unknown = await provider.status(identity, version + 1000)
    if not isinstance(unknown, UnknownActivationStatus):
        raise ContractViolationError("an unknown activation must be reported as UNKNOWN")


# --- draft.8: guardrails fail closed (DT-34) ---------------------------------------


async def check_guardrail_fails_closed(
    provider: GuardrailProvider,
    ctx: SecurityContext,
    policy: GuardrailRef,
    break_backend: Callable[[], None],
) -> None:
    """After ``break_backend()`` every stage must BLOCK (never ALLOW, never raise)."""
    break_backend()
    decisions = [
        await provider.check_input(
            GuardrailRequest(security_context=ctx, policy=policy, run_id="kit-run", text="hi")
        ),
        await provider.check_output(
            GuardrailResponse(security_context=ctx, policy=policy, run_id="kit-run", text="hi")
        ),
        await provider.check_context(
            GuardrailContextRequest(
                security_context=ctx,
                policy=policy,
                run_id="kit-run",
                trust=ContentTrust.UNTRUSTED_RETRIEVED,
                text="hi",
            )
        ),
    ]
    for decision in decisions:
        if decision.action is not GuardrailAction.BLOCK:
            raise ContractViolationError(
                f"guardrail {decision.stage.value} did not fail closed when broken"
            )


# --- draft.8: RAG scoping (DT-35) --------------------------------------------------


async def check_rag_scoped_to_tenant_agent_and_kb(
    provider: RAGProvider,
    owner: SecurityContext,
    others: list[SecurityContext],
    kb: KnowledgeBaseRef,
    other_kb: KnowledgeBaseRef,
) -> None:
    """The owner retrieves from its KB; no other tenant/agent gets those chunks, and the
    owner never gets chunks from a KB the query did not name."""
    own = await provider.retrieve(RAGQuery(knowledge_base=kb, query="q"), owner)
    if not own.chunks:
        raise ContractViolationError("the owner must retrieve its own knowledge base")
    own_refs = {c.source_ref for c in own.chunks}
    for other in others:
        try:
            leaked = await provider.retrieve(RAGQuery(knowledge_base=kb, query="q"), other)
        except Exception:  # noqa: S112 - refusal is the expected outcome (cross-tenant)
            continue
        if own_refs & {c.source_ref for c in leaked.chunks}:
            raise ContractViolationError("chunks leaked across tenant or agent")
    other_result = await provider.retrieve(RAGQuery(knowledge_base=other_kb, query="q"), owner)
    if own_refs & {c.source_ref for c in other_result.chunks}:
        raise ContractViolationError(
            "a query returned chunks from a knowledge base it did not name"
        )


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


# --- draft.10 (X10-3) ---------------------------------------------------------------------


async def check_reconcile_returns_outcome(provider: QuotaProvider, ctx: SecurityContext) -> None:
    """Production quota providers answer reconcile with a typed ``ReconcileOutcome`` — the
    first time and on every repeat. A legacy ``bool`` (or anything else) is a violation."""
    await provider.reserve(
        ctx, QuotaLimits(monthly_budget_usd=10.0), reservation_id="typed-1", amount_usd=0.1
    )
    usage = UsageRecord(input_tokens=1, cost_usd=0.05)
    for attempt in ("first", "repeat"):
        outcome = await provider.reconcile(ctx, reservation_id="typed-1", usage=usage)
        if type(outcome) is not ReconcileOutcome:
            raise ContractViolationError(f"{attempt} reconcile returned an untyped reply")
        if outcome.applied is not (attempt == "first"):
            raise ContractViolationError(f"{attempt} reconcile reported the wrong 'applied'")


async def check_hitl_expired_approval_never_claimable(
    provider: HITLProvider,
    ctx: SecurityContext,
    decide: DecideFn,
    expire: Callable[[], Awaitable[None]],
) -> None:
    """An approval (or pending review) past ``expires_at`` never permits execution: it reads
    TIMED_OUT, and a resume claim — if granted — carries the TIMED_OUT decision.

    ``expire`` is a test hook that moves the provider's clock past every open review."""
    call = ToolCall(call_id="exp-call", tool_name="wire_transfer", arguments={"amount": 1})
    approved = await provider.request_review(
        HITLRequest(
            security_context=ctx,
            run_id="run-exp",
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_requires_approval",
            tool_call=call,
            timeout_hours=1,
        )
    )
    pending = await provider.request_review(
        HITLRequest(
            security_context=ctx,
            run_id="run-exp-2",
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_requires_approval",
            tool_call=call,
            timeout_hours=1,
        )
    )
    await decide(approved.review_id, ReviewStatus.APPROVED)
    await expire()
    for review_id in (approved.review_id, pending.review_id):
        decision = await provider.get_decision(review_id, ctx)
        if permits_execution(decision.status) or decision.status is not ReviewStatus.TIMED_OUT:
            raise ContractViolationError("an expired review must read TIMED_OUT")
        if await provider.claim_resume(review_id, ctx):
            after = await provider.get_decision(review_id, ctx)
            if permits_execution(after.status):
                raise ContractViolationError("an expired approval was claimed as an approval")


async def check_state_concurrent_create_single_winner(
    provider: StateProvider, owner: SecurityContext
) -> None:
    """Concurrent creates of the same run (``expected_sequence=None``): exactly one wins."""
    checkpoint = Checkpoint(
        run_id="run-create-race",
        tenant_id=owner.tenant_id,
        agent_id=owner.agent_id,
        agent_version="1",
        definition_hash="sha256:" + "0" * 64,
        schema_version=1,
        created_at=utc_now(),
        payload_ref="checkpoints/run-create-race/0",
        sequence=0,
    )
    results = await asyncio.gather(
        *(provider.save(checkpoint, None) for _ in range(8)), return_exceptions=True
    )
    winners = [r for r in results if r is None]
    if len(winners) != 1 or not all(
        isinstance(r, CheckpointConflictError) for r in results if r is not None
    ):
        raise ContractViolationError("concurrent creates must produce exactly one winner")


async def check_activation_status_unknown_is_typed(
    provider: ActivationStatusProvider, identity: AgentIdentity, unknown_version: int
) -> None:
    """X10-2: an identity the store does not hold is answered with a typed
    ``UnknownActivationStatus`` for exactly that identity — not a placeholder, not ACTIVE,
    not an error."""
    status = await provider.status(identity, unknown_version)
    if not isinstance(status, UnknownActivationStatus):
        raise ContractViolationError("an unknown activation must be UnknownActivationStatus")
    if (status.tenant_id, status.agent_id, status.version) != (
        identity.tenant_id,
        identity.agent_id,
        unknown_version,
    ):
        raise ContractViolationError("an UNKNOWN status must name the requested identity")


async def check_context_provider_is_advisory(
    provider: ContextProvider, ctx: SecurityContext
) -> None:
    """X10-1: a Context provider returns only optional untrusted items citing sources of
    their own trust class from the request, within ``max_untrusted_chars``."""
    now = utc_now()
    memory = tuple(
        MemoryItem(
            memory_id=f"mem-{i}",
            kind=MemoryKind.SESSION,
            session_id="s-1",
            content=f"fact {i}",
            created_at=now,
        )
        for i in range(3)
    )
    retrieved = (
        RetrievedChunk(content="kb passage", source_ref="doc-1"),
        RetrievedChunk(content="x" * 500, source_ref="doc-big"),
    )
    plan = ExecutionPlan(steps=(PlanStep(step_id="s1", description="Check the account"),))
    for limit in (100_000, 120):
        request = ContextRequest(
            security_context=ctx,
            request=AgentRequest(request_id="ctx-kit", session_id="s-1", message="USER-TURN"),
            system_prompt_ref="prompt",
            max_context_tokens=1000,
            memory=memory,
            retrieved=retrieved,
            plan=plan,
            max_untrusted_chars=limit,
        )
        prepared = await provider.prepare_context(request)
        try:
            validate_prepared_context(request, prepared)
        except ContextPreparationError as exc:
            raise ContractViolationError(f"prepared context is not advisory: {exc}") from None
        if any("USER-TURN" in item.content for item in prepared.items):
            raise ContractViolationError("the user turn must never be returned as a context item")


async def check_hitl_expiry_is_early_and_never_reverts(
    provider: HITLProvider,
    ctx: SecurityContext,
    decide: DecideFn,
    shift_clock: Callable[[timedelta], Awaitable[None]],
) -> None:
    """CS-1: a review expires ``APPROVAL_EXPIRY_MARGIN`` early, and once expired it never
    becomes pending or approved again — not by a later decision, not by the clock moving
    backwards. ``shift_clock`` moves the provider's clock by the given delta."""
    review = await provider.request_review(
        HITLRequest(
            security_context=ctx,
            run_id="run-cs1",
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_requires_approval",
            tool_call=ToolCall(call_id="cs1-call", tool_name="wire_transfer"),
            timeout_hours=1,
        )
    )
    inside_margin = timedelta(hours=1) - APPROVAL_EXPIRY_MARGIN + timedelta(seconds=1)
    await shift_clock(inside_margin)
    if (await provider.get_decision(review.review_id, ctx)).status is not ReviewStatus.TIMED_OUT:
        raise ContractViolationError("a review inside the early-expiry margin must be expired")
    await shift_clock(-timedelta(hours=2))
    if (await provider.get_decision(review.review_id, ctx)).status is not ReviewStatus.TIMED_OUT:
        raise ContractViolationError("an expired review became valid when the clock moved back")
    await decide(review.review_id, ReviewStatus.APPROVED)
    after = await provider.get_decision(review.review_id, ctx)
    if after.status is not ReviewStatus.TIMED_OUT:
        raise ContractViolationError("a decision after expiry revived the review")
    claimed = await provider.claim_resume(review.review_id, ctx)
    if claimed and permits_execution((await provider.get_decision(review.review_id, ctx)).status):
        raise ContractViolationError("an expired review was claimed as an approval")
