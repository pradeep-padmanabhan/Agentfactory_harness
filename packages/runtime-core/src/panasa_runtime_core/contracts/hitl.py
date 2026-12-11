"""Human-in-the-loop contracts: review decision and idempotent resume (§6.1, LD-2).

LD-2: ``ReviewStatus`` is a CLOSED enum and only ``APPROVED`` permits
execution. Unknown or malformed statuses fail validation; they never fall
through to execution as they did in the legacy runtime.

F-6 (Phase 1.1): a tool approval is bound to the exact ``ToolCall`` that was
reviewed through its ``tool_call_digest``. ``approved_call_matches`` is the single
gate an executor must pass before running an approved call: the call may not be
changed or replaced after approval.
"""

import hmac
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Final, Literal, Protocol, Self, runtime_checkable

from pydantic import AwareDatetime, Field, model_validator

from panasa_runtime_core.contracts.common import CoreModel, ReasonCode, ReviewId, RunId
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.contracts.tools import ToolCall, ToolCallDigest
from panasa_runtime_core.contracts.tools import tool_call_digest as _digest


class ReviewStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    TIMED_OUT = "timed_out"


class ReviewKind(StrEnum):
    TOOL_APPROVAL = "tool_approval"
    CONVERSATION_REVIEW = "conversation_review"


class PauseKind(StrEnum):
    """draft.11: why an engine run is paused. A superset of ``ReviewKind`` values (draft.10
    checkpoints parse unchanged) plus ``WAITING_ON_SPECIALISTS`` — a runtime-owned
    coordination wait, NEVER a human review (``contracts.specialist_wait``)."""

    TOOL_APPROVAL = "tool_approval"
    CONVERSATION_REVIEW = "conversation_review"
    WAITING_ON_SPECIALISTS = "waiting_on_specialists"

    @property
    def is_human_review(self) -> bool:
        return self is not PauseKind.WAITING_ON_SPECIALISTS


def permits_execution(status: ReviewStatus) -> bool:
    """True only for ``ReviewStatus.APPROVED``.

    Untyped input (e.g. the raw string ``"approved"``) is rejected: callers must
    parse into ``ReviewStatus`` first, so unvalidated data can never authorise
    execution.
    """
    return isinstance(status, ReviewStatus) and status is ReviewStatus.APPROVED


MAX_APPROVAL_TIMEOUT_HOURS: Final = 720
"""Longest approval lifetime the platform permits (HITL request and definition settings)."""

APPROVAL_EXPIRY_MARGIN: Final = timedelta(seconds=5)
"""CS-1 (approved 2026-10-12): approvals expire this much EARLY, never late, to absorb clock
skew between replicas and the HITL store. A review is expired when
``now >= expires_at - APPROVAL_EXPIRY_MARGIN``; deployments alarm on clock drift above
``CLOCK_DRIFT_ALARM``."""

CLOCK_DRIFT_ALARM: Final = timedelta(seconds=1)
"""CS-1: clock drift above this raises an operational alarm (it does not refuse work)."""


def is_expired(expires_at: datetime, now: datetime) -> bool:
    """CS-1 expiry rule with the early-expiry margin."""
    return now >= expires_at - APPROVAL_EXPIRY_MARGIN


class HITLRequest(CoreModel):
    security_context: SecurityContext
    run_id: RunId
    kind: ReviewKind
    trigger_code: ReasonCode
    tool_call: ToolCall | None = None
    timeout_hours: int = Field(default=24, ge=1, le=MAX_APPROVAL_TIMEOUT_HOURS)

    @model_validator(mode="after")
    def _tool_call_rules(self) -> Self:
        if (self.kind is ReviewKind.TOOL_APPROVAL) != (self.tool_call is not None):
            raise ValueError("tool_call is required for, and only for, TOOL_APPROVAL")
        return self

    def tool_call_digest(self) -> str | None:
        """Digest the provider must store and return on the review and decision."""
        return _digest(self.tool_call) if self.tool_call is not None else None


def _check_digest_for_kind(kind: ReviewKind, digest: str | None) -> None:
    if (kind is ReviewKind.TOOL_APPROVAL) != (digest is not None):
        raise ValueError("tool_call_digest is required for, and only for, TOOL_APPROVAL")


class PendingReview(CoreModel):
    review_id: ReviewId
    kind: ReviewKind
    status: Literal[ReviewStatus.PENDING] = ReviewStatus.PENDING
    requested_at: AwareDatetime
    expires_at: AwareDatetime
    tool_call_digest: ToolCallDigest | None = None

    @model_validator(mode="after")
    def _check_rules(self) -> Self:
        if self.expires_at <= self.requested_at:
            raise ValueError("expires_at must be after requested_at")
        _check_digest_for_kind(self.kind, self.tool_call_digest)
        return self


class ReviewDecision(CoreModel):
    review_id: ReviewId
    kind: ReviewKind
    status: ReviewStatus
    decided_at: AwareDatetime | None = None
    tool_call_digest: ToolCallDigest | None = None
    """For TOOL_APPROVAL: digest of the exact call that was reviewed (F-6)."""

    @model_validator(mode="after")
    def _check_rules(self) -> Self:
        if (self.status is ReviewStatus.PENDING) != (self.decided_at is None):
            raise ValueError("decided_at is required for, and only for, a final status")
        _check_digest_for_kind(self.kind, self.tool_call_digest)
        return self


def approved_call_matches(decision: ReviewDecision, call: ToolCall) -> bool:
    """True only if ``decision`` APPROVES a tool call and ``call`` is exactly the call
    that was reviewed (same call id, tool name and arguments).

    This is the single gate before executing an approved tool call. It returns False
    for any non-APPROVED status, a conversation review, a missing digest, or a call
    that was changed or replaced after approval.
    """
    if not isinstance(decision, ReviewDecision) or not isinstance(call, ToolCall):
        return False
    if not permits_execution(decision.status) or decision.kind is not ReviewKind.TOOL_APPROVAL:
        return False
    if decision.tool_call_digest is None:
        return False
    return hmac.compare_digest(decision.tool_call_digest, _digest(call))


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


class DecisionEvidenceInvalidError(Exception):
    """P2-R1 D-F25-2: an ``approved`` review has no valid operator-signed decision evidence
    (missing, unverifiable, not bound to the review, outside its validity at the database
    record time, or signed by a key that is no longer active). Carries a code only; the
    resume claim was not taken and nothing may run."""

    code: Final = "decision_evidence_invalid"

    def __init__(self) -> None:
        super().__init__(self.code)


@runtime_checkable
class HITLProvider(Protocol):
    async def request_review(self, request: HITLRequest) -> PendingReview:
        """For TOOL_APPROVAL the returned review carries ``request.tool_call_digest()``."""
        ...

    async def get_decision(
        self, review_id: ReviewId, security_context: SecurityContext
    ) -> ReviewDecision:
        """Current decision. Implementations evaluate expiry (TIMED_OUT) on read, with the
        CS-1 early-expiry margin (``is_expired``). Expiry is monotonic: once a review has
        read TIMED_OUT it never reads PENDING or APPROVED again (a decision arriving after
        expiry, or a clock moving backwards, changes nothing).
        Must never return APPROVED for an unknown review, and must refuse reviews
        belonging to another tenant or agent. For TOOL_APPROVAL the decision carries
        the digest stored when the review was requested."""
        ...

    async def claim_resume(self, review_id: ReviewId, security_context: SecurityContext) -> bool:
        """Atomically claim the right to resume. Returns True for exactly one caller,
        and only once the decision is final (not PENDING). Idempotent: every later
        call returns False. Refuses reviews belonging to another tenant or agent.

        P2-R1 D-F25-2 (additive): a provider that stores operator-signed decision evidence
        verifies it for an ``APPROVED`` review inside the claim transaction and raises
        ``DecisionEvidenceInvalidError`` (claim NOT taken) when it is missing or invalid."""
        ...


# --- P2-R1 SEC-F03 Gap 2: approval-bound checkpoint commitments --------------------------


class CheckpointCommitment(CoreModel):
    """The checkpoint a human review pause is bound to: the run, the checkpoint sequence and
    the SHA-256 (hex) of the checkpoint payload bytes. Recorded ONCE, after the paused
    checkpoint is saved, by a store principal the runtime cannot use to alter it."""

    run_id: RunId
    sequence: int = Field(ge=0)
    payload_digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class CommitmentState(CoreModel):
    """``enforced`` is True when the store binds every review it holds to a commitment
    (a review without one can never be claimed). ``commitment`` is the recorded one."""

    enforced: bool
    commitment: CheckpointCommitment | None = None


class CheckpointCommitmentError(Exception):
    """P2-R1 SEC-F03 Gap 2: the checkpoint presented for a review does not match the
    commitment recorded at the pause (or a review that must carry one has none). Carries a
    code only; the claim (or decision) was not taken and nothing may run."""

    code: Final = "checkpoint_commitment_mismatch"

    def __init__(self) -> None:
        super().__init__(self.code)


@runtime_checkable
class CheckpointCommitmentProvider(Protocol):
    """Optional HITL store capability (Gap 2). A store that offers it records the
    commitment of a human review pause independently of the runtime's own writes, and its
    claim / decision paths refuse (``CheckpointCommitmentError``) when the stored
    checkpoint no longer matches. Ordinary checkpoints never touch it."""

    async def commit_checkpoint(
        self,
        review_id: ReviewId,
        security_context: SecurityContext,
        commitment: CheckpointCommitment,
    ) -> None:
        """Record the commitment once. Raises ``CheckpointCommitmentError`` when the
        presented values do not match the stored checkpoint, when a different commitment
        is already recorded, or when the review is no longer pending and unclaimed. A store
        that does not enforce commitments accepts and ignores the call."""
        ...

    async def commitment_state(
        self, review_id: ReviewId, security_context: SecurityContext
    ) -> CommitmentState:
        """The recorded commitment and whether this store enforces commitments."""
        ...
