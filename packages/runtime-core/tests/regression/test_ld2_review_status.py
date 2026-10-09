"""LD-2 regression: only an APPROVED decision may execute a paused tool, exactly once.

Legacy defect (services/agent-runtime/orchestrator.py:344-379): any approval status
other than ``rejected``/``timeout`` fell through to tool execution (fail-open).
"""

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    HITLRequest,
    PendingKind,
    PendingRun,
    ResumeOutcome,
    ResumeResult,
    ReviewDecision,
    ReviewKind,
    ReviewStatus,
    SecurityContext,
    permits_execution,
)
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import NOW, make_call
from panasa_runtime_core.testing.reference_fakes import InMemoryHITLProvider


@pytest.mark.parametrize(
    "raw_status",
    [
        "cancelled",
        "escalated",
        "approve",
        "approved ",
        " approved",
        "APPROVED",
        "Approved",
        "",
        None,
    ],
    ids=[
        "cancelled",
        "escalated",
        "approve",
        "trailing_ws",
        "leading_ws",
        "upper",
        "title",
        "empty",
        "none",
    ],
)
def test_unknown_or_malformed_status_rejected(raw_status: object) -> None:
    with pytest.raises(ValidationError):
        ReviewDecision.model_validate(
            {
                "review_id": "r",
                "kind": "conversation_review",
                "status": raw_status,
                "decided_at": NOW,
            }
        )


def test_review_status_is_closed() -> None:
    assert {s.value for s in ReviewStatus} == {"pending", "approved", "rejected", "timed_out"}


@pytest.mark.parametrize("status", list(ReviewStatus))
def test_only_approved_permits_execution(status: ReviewStatus) -> None:
    assert permits_execution(status) is (status is ReviewStatus.APPROVED)


@pytest.mark.parametrize("raw", ["approved", "APPROVED", 1, True, None])
def test_untyped_values_never_permit_execution(raw: object) -> None:
    assert permits_execution(raw) is False  # type: ignore[arg-type]


def test_pending_run_status_restricted_to_review_status() -> None:
    with pytest.raises(ValidationError):
        PendingRun.model_validate(
            {"kind": PendingKind.TOOL_APPROVAL, "review_id": "r", "status": "escalated"}
        )


@pytest.mark.parametrize(
    "decision",
    [
        None,
        ReviewDecision(
            kind=ReviewKind.CONVERSATION_REVIEW, review_id="r", status=ReviewStatus.PENDING
        ),
        ReviewDecision(
            kind=ReviewKind.CONVERSATION_REVIEW,
            review_id="r",
            status=ReviewStatus.REJECTED,
            decided_at=NOW,
        ),
        ReviewDecision(
            kind=ReviewKind.CONVERSATION_REVIEW,
            review_id="r",
            status=ReviewStatus.TIMED_OUT,
            decided_at=NOW,
        ),
    ],
    ids=["no_decision", "pending", "rejected", "timed_out"],
)
def test_resumed_requires_approved_decision(decision: ReviewDecision | None) -> None:
    with pytest.raises(ValidationError):
        ResumeResult(review_id="r", outcome=ResumeOutcome.RESUMED, decision=decision)


def test_resumed_with_approved_decision_is_valid() -> None:
    approved = ReviewDecision(
        kind=ReviewKind.CONVERSATION_REVIEW,
        review_id="r",
        status=ReviewStatus.APPROVED,
        decided_at=NOW,
    )
    assert ResumeResult(review_id="r", outcome=ResumeOutcome.RESUMED, decision=approved)


def _request(ctx: SecurityContext) -> HITLRequest:
    return HITLRequest(
        security_context=ctx,
        run_id="run-1",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=make_call(),
    )


async def test_resume_claim_is_single_use(ctx: SecurityContext) -> None:
    provider = InMemoryHITLProvider()
    await kits.check_hitl_claim_single_use(provider, ctx, _request(ctx), provider.decide)


async def test_concurrent_resume_claims_have_one_winner(ctx: SecurityContext) -> None:
    provider = InMemoryHITLProvider()
    await kits.check_hitl_concurrent_claims_single_winner(
        provider, ctx, _request(ctx), provider.decide
    )


async def test_unknown_review_is_never_approved(ctx: SecurityContext) -> None:
    await kits.check_hitl_unknown_review_never_approved(InMemoryHITLProvider(), ctx)
