"""In-memory reference providers. Test-only: they demonstrate that the contracts are
implementable and that the contract kits accept correct behaviour."""

import asyncio
import itertools
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from datetime import datetime, timedelta

from panasa_runtime_core.contracts import (
    AgentIdentity,
    AuditEvent,
    BudgetReservation,
    Checkpoint,
    CheckpointCommitment,
    CheckpointCommitmentError,
    CheckpointConflictError,
    CommitmentState,
    ContentTrust,
    ContextRequest,
    Credentials,
    DroppedContext,
    EvaluationRequest,
    EvaluationResult,
    ExecutionPlan,
    ExecutionState,
    FailureContext,
    GuardrailAction,
    GuardrailContextRequest,
    GuardrailDecision,
    GuardrailRequest,
    GuardrailResponse,
    GuardrailStage,
    HITLRequest,
    MemoryItem,
    MemoryKind,
    MemoryQuery,
    MemoryResult,
    MemoryScope,
    MemoryWrite,
    PendingReview,
    PlanningRequest,
    PreparedContext,
    PreparedItem,
    QuotaDecision,
    QuotaLimits,
    QuotaOutcome,
    RAGQuery,
    ReconcileOutcome,
    RecoveryAction,
    RecoveryDecision,
    RetrievalResult,
    RetrievedChunk,
    ReviewDecision,
    ReviewStatus,
    SecurityContext,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
    UsageRecord,
    is_expired,
    optional_segments,
    reconcile_outcome,
    utc_now,
)


class InMemoryHITLProvider:
    """Reviews are owned by (tenant, agent). The tool-call digest is stored at request
    time and returned unchanged on every decision (F-6)."""

    def __init__(
        self, clock: Callable[[], datetime] = utc_now, *, enforce_commitments: bool = False
    ) -> None:
        self._decisions: dict[str, ReviewDecision] = {}
        self._commitments: dict[str, CheckpointCommitment] = {}
        self._enforce = enforce_commitments
        """P2-R1 SEC-F03 Gap 2 (reference behaviour): a review is claimable only with a
        recorded commitment, written once while the review is pending and unclaimed."""
        self._owners: dict[str, tuple[str, str]] = {}
        self._expires: dict[str, datetime] = {}
        self._claimed: dict[str, ReviewDecision] = {}
        self._lock = asyncio.Lock()
        self._ids = itertools.count(1)
        self._clock = clock

    async def request_review(self, request: HITLRequest) -> PendingReview:
        review_id = f"TAPR-{next(self._ids):04d}"
        now = self._clock()
        digest = request.tool_call_digest()
        ctx = request.security_context
        self._owners[review_id] = (ctx.tenant_id, ctx.agent_id)
        self._expires[review_id] = now + timedelta(hours=request.timeout_hours)
        self._decisions[review_id] = ReviewDecision(
            review_id=review_id,
            kind=request.kind,
            status=ReviewStatus.PENDING,
            tool_call_digest=digest,
        )
        return PendingReview(
            review_id=review_id,
            kind=request.kind,
            requested_at=now,
            expires_at=self._expires[review_id],
            tool_call_digest=digest,
        )

    async def decide(self, review_id: str, status: ReviewStatus) -> None:
        """Test hook standing in for the human decision API. A decision after expiry is
        ignored (the review stays TIMED_OUT)."""
        if self._effective(review_id).status is ReviewStatus.TIMED_OUT:
            return
        self._decisions[review_id] = self._decisions[review_id].model_copy(
            update={"status": status, "decided_at": self._clock()}
        )

    def _effective(self, review_id: str) -> ReviewDecision:
        """Expiry evaluated on read (I-5): past ``expires_at`` a pending review and an
        unclaimed approval both read TIMED_OUT. A claimed review keeps the decision it was
        claimed with."""
        claimed = self._claimed.get(review_id)
        if claimed is not None:
            return claimed
        decision = self._decisions[review_id]
        expires = self._expires[review_id]
        if decision.status in (ReviewStatus.PENDING, ReviewStatus.APPROVED) and is_expired(
            expires, self._clock()
        ):
            decision = decision.model_copy(
                update={"status": ReviewStatus.TIMED_OUT, "decided_at": self._clock()}
            )
            self._decisions[review_id] = decision  # latch: expiry never reverts (CS-1)
        return decision

    def _owned(self, review_id: str, security_context: SecurityContext) -> bool:
        owner = self._owners.get(review_id)
        return owner == (security_context.tenant_id, security_context.agent_id)

    async def get_decision(
        self, review_id: str, security_context: SecurityContext
    ) -> ReviewDecision:
        if not self._owned(review_id, security_context):
            raise LookupError("unknown review")  # same error as unknown: no existence oracle
        return self._effective(review_id)

    async def commit_checkpoint(
        self,
        review_id: str,
        security_context: SecurityContext,
        commitment: CheckpointCommitment,
    ) -> None:
        async with self._lock:
            if not self._owned(review_id, security_context):
                raise CheckpointCommitmentError()
            existing = self._commitments.get(review_id)
            if existing is not None:
                if existing != commitment:
                    raise CheckpointCommitmentError()  # written once, never replaced
                return
            if (
                review_id in self._claimed
                or self._effective(review_id).status is not ReviewStatus.PENDING
            ):
                raise CheckpointCommitmentError()
            self._commitments[review_id] = commitment

    async def commitment_state(
        self, review_id: str, security_context: SecurityContext
    ) -> CommitmentState:
        if not self._owned(review_id, security_context):
            raise LookupError("unknown review")
        return CommitmentState(enforced=self._enforce, commitment=self._commitments.get(review_id))

    async def claim_resume(self, review_id: str, security_context: SecurityContext) -> bool:
        async with self._lock:
            if not self._owned(review_id, security_context):
                return False
            decision = self._effective(review_id)
            if decision.status is ReviewStatus.PENDING or review_id in self._claimed:
                return False
            if self._enforce and review_id not in self._commitments:
                raise CheckpointCommitmentError()
            await asyncio.sleep(0)  # widen the race window; the lock must still hold
            self._claimed[review_id] = decision
            return True


class InMemoryStateProvider:
    """Checkpoints are owned by (tenant, agent); other tenants/agents are refused."""

    def __init__(self) -> None:
        self._checkpoints: dict[str, Checkpoint] = {}
        self._lock = asyncio.Lock()

    async def save(self, checkpoint: Checkpoint, expected_sequence: int | None) -> None:
        async with self._lock:
            await asyncio.sleep(0)  # widen the race window; the lock must still hold
            current = self._checkpoints.get(checkpoint.run_id)
            if expected_sequence is None:
                if current is not None or checkpoint.sequence != 0:
                    raise CheckpointConflictError()
            elif (
                current is None
                or current.sequence != expected_sequence
                or checkpoint.sequence != expected_sequence + 1
                or (current.tenant_id, current.agent_id)
                != (checkpoint.tenant_id, checkpoint.agent_id)
            ):
                raise CheckpointConflictError()
            self._checkpoints[checkpoint.run_id] = checkpoint

    async def load(self, run_id: str, security_context: SecurityContext) -> Checkpoint:
        checkpoint = self._checkpoints.get(run_id)
        if checkpoint is None or (checkpoint.tenant_id, checkpoint.agent_id) != (
            security_context.tenant_id,
            security_context.agent_id,
        ):
            raise LookupError("unknown checkpoint")
        return checkpoint

    def tamper(self, checkpoint: Checkpoint) -> None:
        """Test hook: overwrite stored metadata WITHOUT compare-and-set, simulating storage
        tampering or a buggy writer (draft.7 metadata-hash checks)."""
        self._checkpoints[checkpoint.run_id] = checkpoint


class InMemoryMemoryProvider:
    def __init__(self) -> None:
        self._items: dict[tuple[MemoryScope, str], list[MemoryItem]] = {}
        self._ids = itertools.count(1)

    async def search(self, query: MemoryQuery) -> MemoryResult:
        items = self._items.get((query.scope, query.kind.value), [])
        if query.kind is MemoryKind.SESSION:  # draft.9 (D9-5)
            items = [i for i in items if i.session_id == query.session_id]
        return MemoryResult(items=tuple(items[-query.limit :]))

    async def save(self, item: MemoryWrite) -> None:
        self._items.setdefault((item.scope, item.kind.value), []).append(
            MemoryItem(
                memory_id=f"m-{next(self._ids)}",
                kind=item.kind,
                session_id=item.session_id,
                content=item.content,
                created_at=utc_now(),
            )
        )


class DictToolProvider:
    """Executes only registered tools; everything else is DENIED (default deny, R64)."""

    def __init__(self, tools: Mapping[str, ToolDefinition]) -> None:
        self._tools = dict(tools)

    async def list_tools(self, security_context: SecurityContext) -> list[ToolDefinition]:
        return list(self._tools.values())

    async def execute(self, call: ToolCall, security_context: SecurityContext) -> ToolResult:
        if call.tool_name not in self._tools:
            return ToolResult(
                call_id=call.call_id, outcome=ToolOutcome.DENIED, reason_code="not_in_policy"
            )
        return ToolResult(call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content={"ok": True})


class InMemoryQuotaProvider:
    """Budget accounting per (tenant, agent) with atomic reservations (draft.8, C8-5).

    A lock makes reserve check-and-hold atomic; reservations and reconciliations are
    idempotent per reservation id. Tokens and unknown-cost calls are tracked separately."""

    def __init__(self, spent_usd: float = 0.0) -> None:
        self._initial_spent = spent_usd
        self._spent: dict[tuple[str, str], float] = {}
        self._held: dict[tuple[str, str], dict[str, float]] = {}
        self._decisions: dict[tuple[str, str, str], BudgetReservation] = {}
        self._reconciled: dict[tuple[str, str, str], ReconcileOutcome] = {}
        self.overrun_usd: dict[tuple[str, str], float] = {}
        self.tokens: dict[tuple[str, str], tuple[int, int]] = {}
        self.unpriced_calls: dict[tuple[str, str], int] = {}
        self._lock = asyncio.Lock()

    @staticmethod
    def _scope(security_context: SecurityContext) -> tuple[str, str]:
        return (security_context.tenant_id, security_context.agent_id)

    def spent(self, security_context: SecurityContext) -> float:
        return self._spent.get(self._scope(security_context), self._initial_spent)

    def held(self, security_context: SecurityContext) -> float:
        return sum(self._held.get(self._scope(security_context), {}).values())

    async def check(self, security_context: SecurityContext, limits: QuotaLimits) -> QuotaDecision:
        budget = limits.monthly_budget_usd
        if budget is not None and self.spent(security_context) >= budget:
            return QuotaDecision(
                outcome=QuotaOutcome.BUDGET_EXCEEDED, reason_code="monthly_budget_exceeded"
            )
        return QuotaDecision(outcome=QuotaOutcome.ALLOWED)

    async def record_cost(self, security_context: SecurityContext, cost_usd: float | None) -> None:
        if cost_usd is not None:
            scope = self._scope(security_context)
            self._spent[scope] = self.spent(security_context) + cost_usd

    async def reserve(
        self,
        security_context: SecurityContext,
        limits: QuotaLimits,
        *,
        reservation_id: str,
        amount_usd: float,
    ) -> BudgetReservation:
        scope = self._scope(security_context)
        async with self._lock:
            known = self._decisions.get((*scope, reservation_id))
            if known is not None:
                return known  # idempotent
            await asyncio.sleep(0)  # widen the race window; the lock must still hold
            budget = limits.monthly_budget_usd
            committed = self.spent(security_context) + self.held(security_context)
            if budget is not None and committed + amount_usd > budget:
                decision = BudgetReservation(
                    reservation_id=reservation_id,
                    outcome=QuotaOutcome.BUDGET_EXCEEDED,
                    reason_code="monthly_budget_exceeded",
                )
            else:
                self._held.setdefault(scope, {})[reservation_id] = amount_usd
                decision = BudgetReservation(
                    reservation_id=reservation_id,
                    outcome=QuotaOutcome.ALLOWED,
                    reserved_usd=amount_usd,
                )
            self._decisions[(*scope, reservation_id)] = decision
            return decision

    async def reconcile(
        self, security_context: SecurityContext, *, reservation_id: str, usage: UsageRecord
    ) -> ReconcileOutcome:
        scope = self._scope(security_context)
        key = (*scope, reservation_id)
        async with self._lock:
            if key not in self._decisions:
                raise LookupError("unknown reservation")
            known = self._reconciled.get(key)
            if known is not None:  # idempotent: never counted twice
                return known.model_copy(update={"applied": False})
            reserved = self._decisions[key].reserved_usd
            outcome = reconcile_outcome(reserved, usage, applied=True)
            self._reconciled[key] = outcome
            self._held.get(scope, {}).pop(reservation_id, None)
            self.overrun_usd[scope] = self.overrun_usd.get(scope, 0.0) + outcome.overrun_usd
            if usage.cost_usd is None:
                self.unpriced_calls[scope] = self.unpriced_calls.get(scope, 0) + 1
            else:
                self._spent[scope] = self.spent(security_context) + usage.cost_usd
            tokens_in, tokens_out = self.tokens.get(scope, (0, 0))
            self.tokens[scope] = (tokens_in + usage.input_tokens, tokens_out + usage.output_tokens)
            return outcome

    async def release(self, security_context: SecurityContext, *, reservation_id: str) -> None:
        scope = self._scope(security_context)
        async with self._lock:
            if (*scope, reservation_id) not in self._reconciled:
                self._held.get(scope, {}).pop(reservation_id, None)


# --- Minimal stubs used only for Protocol shape checks ------------------------------


class StubAuthenticator:
    async def authenticate(
        self, credentials: Credentials, agent: AgentIdentity
    ) -> SecurityContext | None:
        return None


class StubContextProvider:
    """Advisory reference provider (draft.10, X10-1): proposes the request's optional items
    in order, without compaction, within ``max_untrusted_chars``; reports the rest."""

    async def prepare_context(self, request: ContextRequest) -> PreparedContext:
        budget = request.max_untrusted_chars
        items: list[PreparedItem] = []
        dropped: dict[ContentTrust, list[int]] = {}
        for rank, segment in enumerate(
            optional_segments(request.memory, request.retrieved, request.plan)
        ):
            ref = segment.source_ref or "unknown"
            if len(segment.content) <= budget and segment.content:
                budget -= len(segment.content)
                items.append(
                    PreparedItem(
                        trust=segment.trust, content=segment.content, source_refs=(ref,), rank=rank
                    )
                )
            else:
                counts = dropped.setdefault(segment.trust, [0, 0])
                counts[0] += 1
                counts[1] += len(segment.content)
        return PreparedContext(
            items=tuple(items),
            dropped=tuple(
                DroppedContext(trust=t, items=n, chars=c, reason_code="context_size_limit")
                for t, (n, c) in dropped.items()
            ),
        )


class StubGuardrailProvider:
    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision:
        return GuardrailDecision(stage=GuardrailStage.INPUT, action=GuardrailAction.ALLOW)

    async def check_output(self, response: GuardrailResponse) -> GuardrailDecision:
        return GuardrailDecision(stage=GuardrailStage.OUTPUT, action=GuardrailAction.ALLOW)

    async def check_context(self, request: GuardrailContextRequest) -> GuardrailDecision:
        return GuardrailDecision(stage=GuardrailStage.CONTEXT, action=GuardrailAction.ALLOW)


class InMemoryRAGProvider:
    """Chunks stored per (tenant, agent, kb_id). A query returns only chunks of exactly the
    caller's tenant and agent AND the requested knowledge base (draft.8, C8-4)."""

    def __init__(self) -> None:
        self._corpus: dict[tuple[str, str, str], list[RetrievedChunk]] = {}
        self.queries: list[RAGQuery] = []

    def add(self, tenant_id: str, agent_id: str, kb_id: str, *chunks: RetrievedChunk) -> None:
        self._corpus.setdefault((tenant_id, agent_id, kb_id), []).extend(chunks)

    async def retrieve(self, query: RAGQuery, security_context: SecurityContext) -> RetrievalResult:
        self.queries.append(query)
        key = (security_context.tenant_id, security_context.agent_id, query.knowledge_base.kb_id)
        return RetrievalResult(chunks=tuple(self._corpus.get(key, [])[: query.top_k]))


class StubRAGProvider:
    async def retrieve(self, query: RAGQuery, security_context: SecurityContext) -> RetrievalResult:
        return RetrievalResult()


class StubPlanningProvider:
    async def plan(self, request: PlanningRequest) -> ExecutionPlan:
        return ExecutionPlan()


class StubRecoveryProvider:
    async def handle(self, failure: FailureContext, state: ExecutionState) -> RecoveryDecision:
        return RecoveryDecision(action=RecoveryAction.ABORT)


class StubStateProvider:
    async def save(self, checkpoint: Checkpoint, expected_sequence: int | None) -> None:
        return None

    async def load(self, run_id: str, security_context: SecurityContext) -> Checkpoint:
        raise LookupError("no checkpoint")


class StubEvaluationProvider:
    async def evaluate(self, request: EvaluationRequest) -> EvaluationResult:
        return EvaluationResult(passed=True)


class StubAuditSink:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    async def write(self, event: AuditEvent) -> None:
        self.events.append(event)

    async def write_required(self, event: AuditEvent) -> None:
        """P2-R1 D-F02-1: confirmed in-memory write, deduplicated by ``event_id`` (the
        ``RequiredAuditSink`` capability), so compositions with this fake are accepted."""
        if all(e.event_id != event.event_id for e in self.events):
            self.events.append(event)


class StubTelemetryProvider:
    def start_span(
        self, name: str, attributes: Mapping[str, str | int | float | bool]
    ) -> AbstractContextManager[object]:
        @contextmanager
        def _span() -> Iterator[object]:
            yield object()

        return _span()

    def record_metric(
        self, name: str, value: float, attributes: Mapping[str, str | int | float | bool]
    ) -> None:
        return None


class EnforcedDecisionAuthority:
    """P2-R1 D-F25-1 test probe: a tenant's human-decision enforcement as the database would
    report it. Defaults to the enforced state with the gated contract (0019) activated."""

    def __init__(self, state: str = "authority_enforced", *, activated: bool = True) -> None:
        self.decision_state = state
        self.activated = activated
        self.calls = 0

    async def state(self, tenant_id: str) -> str:
        self.calls += 1
        return self.decision_state

    async def contract_activated(self) -> bool:
        return self.activated


class FinalizingInMemoryStateProvider(InMemoryStateProvider):
    """``InMemoryStateProvider`` with the F7.2 ``RunFinalizer`` capability for production-
    composition tests: the final checkpoint save (compare-and-set) and its events are applied
    together, the events into ``sink`` (a confirmed audit fake)."""

    def __init__(self, sink: StubAuditSink | None = None) -> None:
        super().__init__()
        self.sink = sink
        self.finalized = 0

    async def finalize(
        self,
        checkpoint: Checkpoint,
        expected_sequence: int,
        events: Sequence[AuditEvent],
        payload: bytes | None = None,
    ) -> None:
        await self.save(checkpoint, expected_sequence)
        self.finalized += 1
        if self.sink is not None:
            for event in events:
                await self.sink.write_required(event)
