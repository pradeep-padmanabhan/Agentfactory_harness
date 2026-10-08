"""Agent response contract.

Expresses every legacy ``ChatResponse`` state (services/agent-runtime/main.py):
normal turn, tool-approval pause (HTTP 202), conversation-review pause, guardrail
block and failure. HTTP mapping is owned by the runtime API.
"""

from enum import StrEnum
from typing import Annotated, Self

from pydantic import (
    Field,
    NonNegativeFloat,
    NonNegativeInt,
    StringConstraints,
    model_validator,
)

from panasa_runtime_core.contracts.common import (
    CoreModel,
    FrozenJsonValue,
    ReviewId,
    RunId,
    SessionId,
)
from panasa_runtime_core.contracts.hitl import ReviewKind, ReviewStatus
from panasa_runtime_core.errors.codes import ErrorCode
from panasa_runtime_core.errors.exceptions import PanasaRuntimeError

PendingKind = ReviewKind
"""Kind of pause. Alias of ``ReviewKind`` (same values) to avoid two enums for one concept."""


class RunStatus(StrEnum):
    COMPLETED = "completed"
    PENDING = "pending"
    BLOCKED = "blocked"
    FAILED = "failed"


class PendingRun(CoreModel):
    kind: PendingKind
    review_id: ReviewId
    status: ReviewStatus = ReviewStatus.PENDING


class Usage(CoreModel):
    input_tokens: NonNegativeInt = 0
    output_tokens: NonNegativeInt = 0
    cost_usd: NonNegativeFloat | None = None
    """``None`` when the provider cannot report cost; never a reason to fail."""
    latency_ms: NonNegativeInt = 0


class ErrorInfo(CoreModel):
    code: ErrorCode
    safe_message: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    retryable: bool = False

    @classmethod
    def from_exception(cls, exc: BaseException) -> "ErrorInfo":
        """Build from an exception without ever copying its text, unless it is a
        ``PanasaRuntimeError`` whose ``safe_message`` is content-free by contract."""
        if isinstance(exc, PanasaRuntimeError):
            return cls(code=exc.code, safe_message=exc.safe_message, retryable=exc.retryable)
        fallback = PanasaRuntimeError()
        return cls(code=fallback.code, safe_message=fallback.safe_message, retryable=False)


class AgentResponse(CoreModel):
    run_id: RunId
    session_id: SessionId
    status: RunStatus
    output_text: str | None = None
    structured_output: FrozenJsonValue = None
    pending: PendingRun | None = None
    usage: Usage = Field(default_factory=Usage)
    error: ErrorInfo | None = None

    @model_validator(mode="after")
    def _status_rules(self) -> Self:
        if (self.status is RunStatus.PENDING) != (self.pending is not None):
            raise ValueError("pending is required for, and only for, status PENDING")
        if (self.status is RunStatus.FAILED) != (self.error is not None):
            raise ValueError("error is required for, and only for, status FAILED")
        if (
            self.status is RunStatus.COMPLETED
            and self.output_text is None
            and self.structured_output is None
        ):
            raise ValueError("COMPLETED requires output_text or structured_output")
        return self
