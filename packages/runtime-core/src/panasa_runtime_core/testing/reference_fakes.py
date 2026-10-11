"""In-memory reference providers. Test-only: they demonstrate that the contracts are
implementable and that the contract kits accept correct behaviour."""

import asyncio
import itertools
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from datetime import timedelta

from panasa_runtime_core.contracts import (
    AgentIdentity,
    AuditEvent,
    Checkpoint,
    CheckpointConflictError,
    ContentTrust,
    ContextRequest,
    ContextSegment,
    Credentials,
    EvaluationRequest,
    EvaluationResult,
    ExecutionPlan,
    ExecutionState,
    FailureContext,
    GuardrailAction,
    GuardrailDecision,
    GuardrailRequest,
    GuardrailResponse,
    GuardrailStage,
    HITLRequest,
    MemoryItem,
    MemoryQuery,
    MemoryResult,
    MemoryScope,
    MemoryWrite,
    ModelContext,
    PendingReview,
    PlanningRequest,
    QuotaDecision,
    QuotaLimits,
    QuotaOutcome,
    RAGQuery,
    RecoveryAction,
    RecoveryDecision,
    RetrievalResult,
    ReviewDecision,
    ReviewStatus,
    SecurityContext,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
    utc_now,
)


class InMemoryHITLProvider:
    """Reviews are owned by (tenant, agent). The tool-call digest is stored at request
    time and returned unchanged on every decision (F-6)."""

    def __init__(self) -> None:
        self._decisions: dict[str, ReviewDecision] = {}
        self._owners: dict[str, tuple[str, str]] = {}
        self._claimed: set[str] = set()
        self._lock = asyncio.Lock()
        self._ids = itertools.count(1)

    async def request_review(self, request: HITLRequest) -> PendingReview:
        review_id = f"TAPR-{next(self._ids):04d}"
        now = utc_now()
        digest = request.tool_call_digest()
        ctx = request.security_context
        self._owners[review_id] = (ctx.tenant_id, ctx.agent_id)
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
            expires_at=now + timedelta(hours=request.timeout_hours),
            tool_call_digest=digest,
        )

    async def decide(self, review_id: str, status: ReviewStatus) -> None:
        """Test hook standing in for the human decision API."""
        self._decisions[review_id] = self._decisions[review_id].model_copy(
            update={"status": status, "decided_at": utc_now()}
        )

    def _owned(self, review_id: str, security_context: SecurityContext) -> bool:
        owner = self._owners.get(review_id)
        return owner == (security_context.tenant_id, security_context.agent_id)

    async def get_decision(
        self, review_id: str, security_context: SecurityContext
    ) -> ReviewDecision:
        if not self._owned(review_id, security_context):
            raise LookupError("unknown review")  # same error as unknown: no existence oracle
        return self._decisions[review_id]

    async def claim_resume(self, review_id: str, security_context: SecurityContext) -> bool:
        async with self._lock:
            if not self._owned(review_id, security_context):
                return False
            decision = self._decisions[review_id]
            if decision.status is ReviewStatus.PENDING or review_id in self._claimed:
                return False
            await asyncio.sleep(0)  # widen the race window; the lock must still hold
            self._claimed.add(review_id)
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
    def __init__(self, spent_usd: float = 0.0) -> None:
        self._spent = spent_usd

    async def check(self, security_context: SecurityContext, limits: QuotaLimits) -> QuotaDecision:
        if limits.monthly_budget_usd is not None and self._spent >= limits.monthly_budget_usd:
            return QuotaDecision(
                outcome=QuotaOutcome.BUDGET_EXCEEDED, reason_code="monthly_budget_exceeded"
            )
        return QuotaDecision(outcome=QuotaOutcome.ALLOWED)

    async def record_cost(self, security_context: SecurityContext, cost_usd: float | None) -> None:
        if cost_usd is not None:
            self._spent += cost_usd


# --- Minimal stubs used only for Protocol shape checks ------------------------------


class StubAuthenticator:
    async def authenticate(
        self, credentials: Credentials, agent: AgentIdentity
    ) -> SecurityContext | None:
        return None


class StubContextProvider:
    async def build_context(self, request: ContextRequest) -> ModelContext:
        return ModelContext(
            system=ContextSegment(trust=ContentTrust.TRUSTED_SYSTEM, content="system"),
            segments=(
                ContextSegment(trust=ContentTrust.UNTRUSTED_USER, content=request.request.message),
            ),
        )


class StubGuardrailProvider:
    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision:
        return GuardrailDecision(stage=GuardrailStage.INPUT, action=GuardrailAction.ALLOW)

    async def check_output(self, response: GuardrailResponse) -> GuardrailDecision:
        return GuardrailDecision(stage=GuardrailStage.OUTPUT, action=GuardrailAction.ALLOW)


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
