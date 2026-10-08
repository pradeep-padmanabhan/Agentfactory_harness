"""Human-in-the-loop contracts: review decision and idempotent resume (§6.1, LD-2).

LD-2: ``ReviewStatus`` is a CLOSED enum and only ``APPROVED`` permits
execution. Unknown or malformed statuses fail validation; they never fall
through to execution as they did in the legacy runtime.
"""

from enum import StrEnum
from typing import Literal, Protocol, Self, runtime_checkable

from pydantic import AwareDatetime, Field, model_validator

from panasa_runtime_core.contracts.common import CoreModel, ReasonCode, ReviewId, RunId
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.contracts.tools import ToolCall


class ReviewStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    TIMED_OUT = "timed_out"


class ReviewKind(StrEnum):
    TOOL_APPROVAL = "tool_approval"
    CONVERSATION_REVIEW = "conversation_review"


def permits_execution(status: ReviewStatus) -> bool:
    """True only for ``ReviewStatus.APPROVED``.

    Untyped input (e.g. the raw string ``"approved"``) is rejected: callers must
    parse into ``ReviewStatus`` first, so unvalidated data can never authorise
    execution.
    """
    return isinstance(status, ReviewStatus) and status is ReviewStatus.APPROVED


class HITLRequest(CoreModel):
    security_context: SecurityContext
    run_id: RunId
    kind: ReviewKind
    trigger_code: ReasonCode
    tool_call: ToolCall | None = None
    timeout_hours: int = Field(default=24, ge=1, le=720)

    @model_validator(mode="after")
    def _tool_approval_needs_call(self) -> Self:
        if self.kind is ReviewKind.TOOL_APPROVAL and self.tool_call is None:
            raise ValueError("TOOL_APPROVAL requires tool_call")
        return self


class PendingReview(CoreModel):
    review_id: ReviewId
    kind: ReviewKind
    status: Literal[ReviewStatus.PENDING] = ReviewStatus.PENDING
    requested_at: AwareDatetime
    expires_at: AwareDatetime

    @model_validator(mode="after")
    def _expiry_after_request(self) -> Self:
        if self.expires_at <= self.requested_at:
            raise ValueError("expires_at must be after requested_at")
        return self


class ReviewDecision(CoreModel):
    review_id: ReviewId
    status: ReviewStatus
    decided_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _decided_at_rules(self) -> Self:
        if (self.status is ReviewStatus.PENDING) != (self.decided_at is None):
            raise ValueError("decided_at is required for, and only for, a final status")
        return self


class ResumeOutcome(StrEnum):
    """Result of a resume attempt. Separate from ``ReviewStatus`` so legacy
    ``not_found`` / ``already_processed`` are representable without widening the
    closed decision enum."""

    RESUMED = "resumed"
    STILL_PENDING = "still_pending"
    NOT_FOUND = "not_found"
    ALREADY_PROCESSED = "already_processed"
    DENIED = "denied"


class ResumeResult(CoreModel):
    review_id: ReviewId
    outcome: ResumeOutcome
    decision: ReviewDecision | None = None

    @model_validator(mode="after")
    def _outcome_matches_decision(self) -> Self:
        status = self.decision.status if self.decision is not None else None
        if self.outcome is ResumeOutcome.RESUMED and status is not ReviewStatus.APPROVED:
            raise ValueError("RESUMED requires an APPROVED decision")
        if self.outcome is ResumeOutcome.DENIED and status not in (
            ReviewStatus.REJECTED,
            ReviewStatus.TIMED_OUT,
        ):
            raise ValueError("DENIED requires a REJECTED or TIMED_OUT decision")
        if self.outcome is ResumeOutcome.STILL_PENDING and status not in (
            None,
            ReviewStatus.PENDING,
        ):
            raise ValueError("STILL_PENDING requires no decision or a PENDING decision")
        if self.outcome is ResumeOutcome.NOT_FOUND and self.decision is not None:
            raise ValueError("NOT_FOUND must not carry a decision")
        return self


@runtime_checkable
class HITLProvider(Protocol):
    async def request_review(self, request: HITLRequest) -> PendingReview: ...

    async def get_decision(
        self, review_id: ReviewId, security_context: SecurityContext
    ) -> ReviewDecision:
        """Current decision. Implementations evaluate expiry (TIMED_OUT) on read.
        Must never return APPROVED for an unknown review."""
        ...

    async def claim_resume(self, review_id: ReviewId, security_context: SecurityContext) -> bool:
        """Atomically claim the right to resume. Returns True for exactly one caller,
        and only once the decision is final (not PENDING). Idempotent: every later
        call returns False."""
        ...
