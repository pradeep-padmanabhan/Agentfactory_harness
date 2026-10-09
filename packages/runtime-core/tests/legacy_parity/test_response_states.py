"""Every legacy ``ChatResponse`` state is representable by ``AgentResponse``.

Fixtures are literal copies of the legacy runtime's wire shapes
(legacy-reference/agent-factory-api/services/agent-runtime/main.py and
orchestrator.py). Legacy code is NOT imported. ``to_legacy`` stands in for the
compatibility adapter the runtime API will provide; it only proves the new
contract carries enough information to reproduce the legacy wire format.
"""

from typing import Any

import pytest

from panasa_runtime_core.contracts import (
    AgentResponse,
    PendingKind,
    PendingRun,
    ResumeOutcome,
    ResumeResult,
    ReviewDecision,
    ReviewKind,
    ReviewStatus,
    RunStatus,
    tool_call_digest,
)
from panasa_runtime_core.testing.builders import NOW, make_call

# Legacy fixed strings (services/agent-runtime/orchestrator.py:36-42, guardrail.py:29).
HITL_PENDING_MESSAGE = "This request requires human review. You will be notified."
APPROVAL_PENDING_MESSAGE = (
    "This action requires human approval before it can proceed. "
    "You will be notified once a decision is made."
)
BLOCKED_MESSAGE = "This request cannot be processed."


def to_legacy(resp: AgentResponse) -> tuple[int, dict[str, Any]]:
    body: dict[str, Any] = {
        "response": resp.output_text,
        "session_id": resp.session_id,
        "run_id": resp.run_id,
        "hitl_pending": False,
        "approval_review_id": None,
        "approval_status": None,
    }
    if resp.pending is not None:
        body["hitl_pending"] = True
        if resp.pending.kind is PendingKind.TOOL_APPROVAL:
            body["approval_review_id"] = resp.pending.review_id
            body["approval_status"] = resp.pending.status.value
            return 202, body
        # Legacy conversation-review pause: 200 and the review id was discarded (L5).
        return 200, body
    return 200, body


LEGACY_CASES: list[tuple[str, AgentResponse, int, dict[str, Any]]] = [
    (
        "normal_turn",
        AgentResponse(run_id="r1", session_id="s1", status=RunStatus.COMPLETED, output_text="Hi"),
        200,
        {
            "response": "Hi",
            "session_id": "s1",
            "run_id": "r1",
            "hitl_pending": False,
            "approval_review_id": None,
            "approval_status": None,
        },
    ),
    (
        "tool_approval_pause",
        AgentResponse(
            run_id="r2",
            session_id="s1",
            status=RunStatus.PENDING,
            output_text=APPROVAL_PENDING_MESSAGE,
            pending=PendingRun(kind=PendingKind.TOOL_APPROVAL, review_id="TAPR-1A2B3C4D"),
        ),
        202,
        {
            "response": APPROVAL_PENDING_MESSAGE,
            "session_id": "s1",
            "run_id": "r2",
            "hitl_pending": True,
            "approval_review_id": "TAPR-1A2B3C4D",
            "approval_status": "pending",
        },
    ),
    (
        "conversation_review_pause",
        AgentResponse(
            run_id="r3",
            session_id="s1",
            status=RunStatus.PENDING,
            output_text=HITL_PENDING_MESSAGE,
            pending=PendingRun(kind=PendingKind.CONVERSATION_REVIEW, review_id="HITL-9F8E7D6C"),
        ),
        200,
        {
            "response": HITL_PENDING_MESSAGE,
            "session_id": "s1",
            "run_id": "r3",
            "hitl_pending": True,
            "approval_review_id": None,
            "approval_status": None,
        },
    ),
    (
        "guardrail_block",
        AgentResponse(
            run_id="r4", session_id="s1", status=RunStatus.BLOCKED, output_text=BLOCKED_MESSAGE
        ),
        200,
        {
            "response": BLOCKED_MESSAGE,
            "session_id": "s1",
            "run_id": "r4",
            "hitl_pending": False,
            "approval_review_id": None,
            "approval_status": None,
        },
    ),
]


@pytest.mark.parametrize(
    ("response", "status", "body"),
    [case[1:] for case in LEGACY_CASES],
    ids=[case[0] for case in LEGACY_CASES],
)
def test_legacy_chat_response_states_representable(
    response: AgentResponse, status: int, body: dict[str, Any]
) -> None:
    assert to_legacy(response) == (status, body)


def test_new_contract_keeps_conversation_review_id() -> None:
    # The legacy wire format dropped it (L5); the contract retains it so a resume path exists.
    response = LEGACY_CASES[2][1]
    assert response.pending is not None and response.pending.review_id == "HITL-9F8E7D6C"


# Legacy resume ``approval_status`` <-> (ResumeOutcome, ReviewStatus | None).
LEGACY_RESUME_STATUSES: dict[str, tuple[ResumeOutcome, ReviewStatus | None]] = {
    "pending": (ResumeOutcome.STILL_PENDING, None),
    "not_found": (ResumeOutcome.NOT_FOUND, None),
    "approved": (ResumeOutcome.RESUMED, ReviewStatus.APPROVED),
    "rejected": (ResumeOutcome.DENIED, ReviewStatus.REJECTED),
    "timeout": (ResumeOutcome.DENIED, ReviewStatus.TIMED_OUT),
    "already_processed": (ResumeOutcome.ALREADY_PROCESSED, None),
}


def resume_to_legacy(result: ResumeResult) -> str:
    if result.outcome is ResumeOutcome.DENIED:
        assert result.decision is not None
        return "rejected" if result.decision.status is ReviewStatus.REJECTED else "timeout"
    return {
        ResumeOutcome.STILL_PENDING: "pending",
        ResumeOutcome.NOT_FOUND: "not_found",
        ResumeOutcome.RESUMED: "approved",
        ResumeOutcome.ALREADY_PROCESSED: "already_processed",
    }[result.outcome]


@pytest.mark.parametrize("legacy_status", list(LEGACY_RESUME_STATUSES))
def test_legacy_resume_statuses_map_one_to_one(legacy_status: str) -> None:
    outcome, review_status = LEGACY_RESUME_STATUSES[legacy_status]
    # Legacy resume applied to tool approvals only, so decisions carry the call digest.
    decision = (
        ReviewDecision(
            kind=ReviewKind.TOOL_APPROVAL,
            review_id="TAPR-1",
            status=review_status,
            decided_at=NOW,
            tool_call_digest=tool_call_digest(make_call()),
        )
        if review_status is not None
        else None
    )
    result = ResumeResult(review_id="TAPR-1", outcome=outcome, decision=decision)
    assert resume_to_legacy(result) == legacy_status


def test_resume_mapping_is_injective() -> None:
    assert len(set(LEGACY_RESUME_STATUSES.values())) == len(LEGACY_RESUME_STATUSES)
