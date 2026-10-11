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

from panasa_runtime_core.contracts import SecurityContext, ToolCall
from panasa_runtime_core.contracts.common import (
    CoreModel,
    FrozenJsonValue,
    ReasonCode,
    ReviewId,
    RunId,
    SessionId,
)
from pydantic import Field, NonNegativeFloat, NonNegativeInt, StringConstraints

from agent_harness.boundaries import ModelRequest


class ModelReply(CoreModel):
    """What a model gateway returns. Text and tool calls only; never provider objects."""

    text: Annotated[str, StringConstraints(max_length=200_000)] | None = None
    tool_calls: tuple[ToolCall, ...] = Field(default=(), max_length=64)
    input_tokens: NonNegativeInt = 0
    output_tokens: NonNegativeInt = 0
    cost_usd: NonNegativeFloat | None = None
    """Priced by the model gateway; ``None`` = unknown (never recorded as zero)."""
    finish_reason: ReasonCode = "stop"


@runtime_checkable
class ModelGateway(Protocol):
    """The single model boundary (LiteLLM adapter in Phase 5). Accepts only ``ModelRequest``,
    which can only be built through the isolation filter."""

    async def complete(self, request: ModelRequest) -> ModelReply: ...


class LoopRequest(CoreModel):
    run_id: RunId
    session_id: SessionId
    message: Annotated[str, StringConstraints(min_length=1, max_length=100_000)]


class LoopStatus(StrEnum):
    COMPLETED = "completed"
    PENDING_REVIEW = "pending_review"
    FAILED = "failed"
    CANCELLED = "cancelled"


class LoopResult(CoreModel):
    run_id: RunId
    status: LoopStatus
    response: FrozenJsonValue = None
    review_id: ReviewId | None = None
    error_code: ReasonCode | None = None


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
