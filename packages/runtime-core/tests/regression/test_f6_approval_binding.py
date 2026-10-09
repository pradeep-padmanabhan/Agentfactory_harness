"""F-6 regression: an approved tool call cannot be changed or replaced before execution.

``approved_call_matches`` is the single execution gate. The Harness-level check
that the executor actually calls it is deferred test DT-04.
"""

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    HITLRequest,
    PendingReview,
    ReviewDecision,
    ReviewKind,
    ReviewStatus,
    SecurityContext,
    ToolCall,
    approved_call_matches,
    tool_call_digest,
)
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import NOW
from panasa_runtime_core.testing.reference_fakes import InMemoryHITLProvider

CALL = ToolCall(call_id="call-7", tool_name="payments.transfer", arguments={"amount": 10})
DIGEST = tool_call_digest(CALL)


def _decision(status: ReviewStatus, digest: str | None = DIGEST) -> ReviewDecision:
    return ReviewDecision(
        kind=ReviewKind.TOOL_APPROVAL,
        review_id="TAPR-1",
        status=status,
        decided_at=None if status is ReviewStatus.PENDING else NOW,
        tool_call_digest=digest,
    )


def test_digest_format_and_key_order_independence() -> None:
    reordered = ToolCall(call_id="c", tool_name="t", arguments={"b": 2, "a": {"y": 1, "x": [1, 2]}})
    original = ToolCall(call_id="c", tool_name="t", arguments={"a": {"x": [1, 2], "y": 1}, "b": 2})
    assert tool_call_digest(original) == tool_call_digest(reordered)
    assert tool_call_digest(original).startswith("sha256:") and len(DIGEST) == 71


@pytest.mark.parametrize(
    "variant",
    [
        ToolCall(call_id="call-7", tool_name="payments.transfer", arguments={"amount": 11}),
        ToolCall(call_id="call-7", tool_name="payments.transfer", arguments={"amount": "10"}),
        ToolCall(call_id="call-7", tool_name="payments.refund", arguments={"amount": 10}),
        ToolCall(call_id="call-8", tool_name="payments.transfer", arguments={"amount": 10}),
        ToolCall(call_id="call-7", tool_name="payments.transfer", arguments={"amount": 10, "x": 1}),
    ],
    ids=["changed_value", "changed_type", "replaced_tool", "replaced_call_id", "added_argument"],
)
def test_changed_or_replaced_call_never_matches(variant: ToolCall) -> None:
    assert tool_call_digest(variant) != DIGEST
    assert approved_call_matches(_decision(ReviewStatus.APPROVED), variant) is False


def test_exact_approved_call_matches() -> None:
    assert approved_call_matches(_decision(ReviewStatus.APPROVED), CALL) is True


@pytest.mark.parametrize(
    "status", [ReviewStatus.PENDING, ReviewStatus.REJECTED, ReviewStatus.TIMED_OUT]
)
def test_non_approved_never_matches(status: ReviewStatus) -> None:
    assert approved_call_matches(_decision(status), CALL) is False


def test_conversation_review_approval_never_authorises_a_tool() -> None:
    conversation = ReviewDecision(
        kind=ReviewKind.CONVERSATION_REVIEW,
        review_id="HITL-1",
        status=ReviewStatus.APPROVED,
        decided_at=NOW,
    )
    assert approved_call_matches(conversation, CALL) is False


def test_tool_approval_requires_digest_and_conversation_forbids_it() -> None:
    with pytest.raises(ValidationError):
        _decision(ReviewStatus.APPROVED, digest=None)
    with pytest.raises(ValidationError):
        ReviewDecision(
            kind=ReviewKind.CONVERSATION_REVIEW,
            review_id="r",
            status=ReviewStatus.PENDING,
            tool_call_digest=DIGEST,
        )
    with pytest.raises(ValidationError):
        PendingReview(
            review_id="r",
            kind=ReviewKind.TOOL_APPROVAL,
            requested_at=NOW,
            expires_at=NOW.replace(year=2027),
        )


@pytest.mark.parametrize("bad", ["sha256:abc", "md5:" + "0" * 64, "SHA256:" + "0" * 64])
def test_malformed_digest_rejected(bad: str) -> None:
    with pytest.raises(ValidationError):
        _decision(ReviewStatus.APPROVED, digest=bad)


def test_approved_digest_cannot_be_swapped_by_copy() -> None:
    other = tool_call_digest(
        ToolCall(call_id="evil", tool_name="payments.transfer", arguments={"amount": 10**9})
    )
    swapped = _decision(ReviewStatus.APPROVED).model_copy(update={"tool_call_digest": other})
    assert approved_call_matches(swapped, CALL) is False  # still bound to what it names


def test_hitl_request_tool_call_rules(ctx: SecurityContext) -> None:
    with pytest.raises(ValidationError):
        HITLRequest(
            security_context=ctx,
            run_id="run",
            kind=ReviewKind.CONVERSATION_REVIEW,
            trigger_code="high_risk",
            tool_call=CALL,
        )
    request = HITLRequest(
        security_context=ctx,
        run_id="run",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=CALL,
    )
    assert request.tool_call_digest() == DIGEST


async def test_reference_provider_binds_approval_to_call(ctx: SecurityContext) -> None:
    provider = InMemoryHITLProvider()
    request = HITLRequest(
        security_context=ctx,
        run_id="run",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=CALL,
    )
    await kits.check_hitl_binds_tool_call(provider, ctx, request, provider.decide)
