"""Framework-neutral execution-loop interfaces (Phase 4A.1 design). The implementation is
``agent_harness.execution.HarnessExecutionLoop`` (Phase 4A.2).

The loop will be a ``GraphSpec`` executed by a Core ``ExecutionEngine`` (reference engine
in tests, the LangGraph adapter later, P4-D9). This module fixes the seams so that every
implementation is forced through the enforced boundaries of ``agent_harness.boundaries``:

    request ─► start/resume (HarnessRuntime: verified definition, fresh StepContext)
            ─► steps (each wrapped by ``guard_step``):
                 input_guardrail → context → model (``ModelGateway`` with ``ModelRequest``)
                 → tool_policy (default-deny, per-operation, R64)
                 → [HIGH/DESTRUCTIVE: HITL pause → checkpoint via ``GuardedPayloadStore``]
                 → tool (``GuardedToolProvider``, only on APPROVED + exact call match, LD-2)
                 → output_guardrail → respond
            ─► LoopResult (response, or pending review)

Nothing here holds or returns a ``StepContext``, ``SubjectBinder``, key ring or
``SecurityContext``: those stay inside the runtime and the engine.
"""

from enum import StrEnum
from typing import Annotated, Protocol, runtime_checkable

from panasa_runtime_core.contracts import Citation, SecurityContext, ToolCall, UsageRecord
from panasa_runtime_core.contracts.common import (
    CoreModel,
    FrozenJsonValue,
    Identifier,
    ReasonCode,
    ReviewId,
    RunId,
    SessionId,
)
from panasa_runtime_core.errors import ModelError
from pydantic import Field, NonNegativeFloat, NonNegativeInt, StringConstraints

from agent_harness.boundaries import ModelRequest

RoutePin = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class ModelReply(CoreModel):
    """What a model gateway returns. Text and tool calls only; never provider objects."""

    text: Annotated[str, StringConstraints(max_length=200_000)] | None = None
    tool_calls: tuple[ToolCall, ...] = Field(default=(), max_length=64)
    input_tokens: NonNegativeInt = 0
    output_tokens: NonNegativeInt = 0
    cost_usd: NonNegativeFloat | None = None
    """Priced by the model gateway; ``None`` = unknown (never recorded as zero)."""
    finish_reason: ReasonCode = "stop"
    route_pin: RoutePin | None = None
    """Phase 5 (correction 3): digest of the resolved route (model, inference profile,
    region, prices, catalog version). The Harness stores it on the first call of a run and
    sends it back as ``options["model_pin"]`` on every later call, including after a resume;
    a different pin fails the run (``model_pin_mismatch``)."""


class ModelBillingUncertainError(ModelError):
    """The gateway cannot tell whether the provider billed the call (timeout after the
    request was sent, lost response). The Harness keeps the budget hold (never released or
    reconciled automatically), audits, alerts and fails the run (correction 6)."""


class ModelReplyRejectedError(ModelError):
    """The provider answered (and billed) but the reply is unusable: an unknown tool name,
    malformed tool input. The Harness reconciles ``usage`` (accounted exactly once), then
    fails the run."""

    def __init__(self, usage: UsageRecord) -> None:
        self.usage = usage
        super().__init__()


@runtime_checkable
class ModelGateway(Protocol):
    """The single model boundary (``panasa-model-gateway``, Phase 5). Accepts only
    ``ModelRequest``, which can only be built through the isolation filter."""

    async def complete(self, request: ModelRequest) -> ModelReply: ...


@runtime_checkable
class CostEstimatingGateway(Protocol):
    """Optional (H-4): a gateway that can price the worst case of a request before it is
    sent. The Harness holds ``max(fixed reservation, estimate)``. Returning ``None`` or
    raising means the cost is unknown: the Harness refuses the call (correction 4)."""

    async def estimate_max_cost(self, request: ModelRequest) -> float | None: ...


@runtime_checkable
class TreeCappingGateway(Protocol):
    """Optional (G-O1): a gateway that caps a whole run tree in one shared store. The
    ROOT run opens its tree (``tree_ref`` = its own ledger reference) before any
    delegation; every model call of the tree (parent routing/synthesis, specialists,
    retries) then carries ``tree_ref`` and holds against the one cap. ``cap_usd=None``
    records the tree without a USD cap. Idempotent for the same cap."""

    async def open_tree(self, tree_ref: str, cap_usd: float | None) -> None: ...


class LoopRequest(CoreModel):
    """A new run. There is no ``run_id``: the Harness generates it (H-5) and returns it in
    ``LoopResult``. Supplying one is refused (unknown field)."""

    session_id: SessionId
    message: Annotated[str, StringConstraints(min_length=1, max_length=100_000)]
    business_reference: Identifier | None = None
    """draft.16 (N7): an optional caller-supplied business reference for duplicate
    prevention. Validated, stored in run state, never placed in a prompt; audited and
    logged only as the derived ``br1-`` digest."""


class LoopStatus(StrEnum):
    COMPLETED = "completed"
    PENDING_REVIEW = "pending_review"
    FAILED = "failed"
    CANCELLED = "cancelled"


class RunUsage(CoreModel):
    """draft.12: what a run consumed (counts only). ``cost_usd`` is ``None`` when any model
    call's cost was unknown (never reported as zero)."""

    input_tokens: NonNegativeInt = 0
    output_tokens: NonNegativeInt = 0
    cost_usd: NonNegativeFloat | None = 0.0
    steps: NonNegativeInt = 0


class LoopResult(CoreModel):
    run_id: RunId
    status: LoopStatus
    response: FrozenJsonValue = None
    review_id: ReviewId | None = None
    error_code: ReasonCode | None = None
    usage: RunUsage = Field(default_factory=RunUsage)
    citations: tuple[Citation, ...] = ()
    """draft.15: KB evidence actually supplied to the model, re-checked against the
    caller's permissions; empty for non-RAG answers."""
    evidence_status: str | None = None
    """draft.15: ``evidence``, ``insufficient_evidence`` or ``no_knowledge_base`` when the
    definition retrieves from a KB; ``None`` otherwise."""
    stage_ms: dict[str, float] = Field(default_factory=dict)
    """Step 6.10: milliseconds per Harness stage for this run (input_controls, memory,
    retrieval, context_controls, context_assembly, model, output_controls, tools)."""


@runtime_checkable
class ExecutionLoop(Protocol):
    """Implemented by ``agent_harness.execution.HarnessExecutionLoop``."""

    async def start(self, request: LoopRequest, security_context: SecurityContext) -> LoopResult:
        """Run a new request under the active verified definition."""
        ...

    async def resume(
        self, run_id: RunId, review_id: ReviewId, security_context: SecurityContext
    ) -> LoopResult:
        """Resume a paused run under its ORIGINAL definition with a freshly authenticated
        context. The decision is read from the HITL provider (never taken from the caller)
        and claimed once; refusals are classified (``resume_refusal``) and audited."""
        ...
