from datetime import timedelta

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    HITLRequest,
    PendingReview,
    ResumeOutcome,
    ResumeResult,
    ReviewDecision,
    ReviewKind,
    ReviewStatus,
    SecurityContext,
)
from panasa_runtime_core.testing.builders import NOW, make_call


def test_decided_at_required_for_final_status() -> None:
    for status in (ReviewStatus.APPROVED, ReviewStatus.REJECTED, ReviewStatus.TIMED_OUT):
        with pytest.raises(ValidationError):
            ReviewDecision(kind=ReviewKind.CONVERSATION_REVIEW, review_id="r", status=status)
        assert (
            ReviewDecision(
                kind=ReviewKind.CONVERSATION_REVIEW, review_id="r", status=status, decided_at=NOW
            ).decided_at
            == NOW
        )


def test_pending_decision_must_not_have_decided_at() -> None:
    with pytest.raises(ValidationError):
        ReviewDecision(
            kind=ReviewKind.CONVERSATION_REVIEW,
            review_id="r",
            status=ReviewStatus.PENDING,
            decided_at=NOW,
        )
    assert (
        ReviewDecision(
            kind=ReviewKind.CONVERSATION_REVIEW, review_id="r", status=ReviewStatus.PENDING
        ).decided_at
        is None
    )


def test_pending_review_status_is_fixed() -> None:
    later = NOW + timedelta(hours=24)
    review = PendingReview(
        review_id="r", kind=ReviewKind.CONVERSATION_REVIEW, requested_at=NOW, expires_at=later
    )
    assert review.status is ReviewStatus.PENDING
    with pytest.raises(ValidationError):
        PendingReview(
            review_id="r",
            kind=ReviewKind.CONVERSATION_REVIEW,
            status=ReviewStatus.APPROVED,  # type: ignore[arg-type]
            requested_at=NOW,
            expires_at=later,
        )


def test_pending_review_expiry_after_request() -> None:
    with pytest.raises(ValidationError):
        PendingReview(
            review_id="r", kind=ReviewKind.CONVERSATION_REVIEW, requested_at=NOW, expires_at=NOW
        )


def test_tool_approval_request_requires_tool_call(ctx: SecurityContext) -> None:
    with pytest.raises(ValidationError):
        HITLRequest(
            security_context=ctx,
            run_id="run",
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_risk",
        )
    req = HITLRequest(
        security_context=ctx,
        run_id="run",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=make_call(),
    )
    assert req.timeout_hours == 24


@pytest.mark.parametrize("hours", [0, 721])
def test_timeout_hours_bounds(ctx: SecurityContext, hours: int) -> None:
    with pytest.raises(ValidationError):
        HITLRequest(
            security_context=ctx,
            run_id="run",
            kind=ReviewKind.CONVERSATION_REVIEW,
            trigger_code="high_risk_decision",
            timeout_hours=hours,
        )


def test_resume_denied_requires_rejected_or_timed_out() -> None:
    approved = ReviewDecision(
        kind=ReviewKind.CONVERSATION_REVIEW,
        review_id="r",
        status=ReviewStatus.APPROVED,
        decided_at=NOW,
    )
    rejected = ReviewDecision(
        kind=ReviewKind.CONVERSATION_REVIEW,
        review_id="r",
        status=ReviewStatus.REJECTED,
        decided_at=NOW,
    )
    with pytest.raises(ValidationError):
        ResumeResult(review_id="r", outcome=ResumeOutcome.DENIED, decision=approved)
    assert ResumeResult(review_id="r", outcome=ResumeOutcome.DENIED, decision=rejected)


def test_resume_not_found_has_no_decision() -> None:
    pending = ReviewDecision(
        kind=ReviewKind.CONVERSATION_REVIEW, review_id="r", status=ReviewStatus.PENDING
    )
    with pytest.raises(ValidationError):
        ResumeResult(review_id="r", outcome=ResumeOutcome.NOT_FOUND, decision=pending)
    assert ResumeResult(review_id="r", outcome=ResumeOutcome.NOT_FOUND).decision is None


def test_resume_still_pending_rejects_final_decision() -> None:
    approved = ReviewDecision(
        kind=ReviewKind.CONVERSATION_REVIEW,
        review_id="r",
        status=ReviewStatus.APPROVED,
        decided_at=NOW,
    )
    with pytest.raises(ValidationError):
        ResumeResult(review_id="r", outcome=ResumeOutcome.STILL_PENDING, decision=approved)


def test_resume_already_processed_allows_any_decision() -> None:
    approved = ReviewDecision(
        kind=ReviewKind.CONVERSATION_REVIEW,
        review_id="r",
        status=ReviewStatus.APPROVED,
        decided_at=NOW,
    )
    assert ResumeResult(review_id="r", outcome=ResumeOutcome.ALREADY_PROCESSED, decision=approved)
