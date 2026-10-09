"""F-1 regression: ``model_copy(update=...)`` can never produce an invalid contract.

Before Phase 1.1 a copy skipped all validators (P0_PHASE1_REVIEW.md F-1).
"""

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    AgentResponse,
    GuardrailAction,
    GuardrailDecision,
    GuardrailStage,
    QuotaDecision,
    QuotaOutcome,
    ReviewDecision,
    ReviewKind,
    ReviewStatus,
    RunStatus,
    ToolOutcome,
    ToolResult,
    permits_execution,
)
from panasa_runtime_core.testing.builders import NOW

PENDING = ReviewDecision(
    kind=ReviewKind.CONVERSATION_REVIEW, review_id="r", status=ReviewStatus.PENDING
)


def test_review_cannot_be_copied_to_approved_without_decided_at() -> None:
    with pytest.raises(ValidationError):
        PENDING.model_copy(update={"status": ReviewStatus.APPROVED})


def test_review_copy_with_raw_status_string_is_validated() -> None:
    copied = PENDING.model_copy(update={"status": "approved", "decided_at": NOW})
    assert copied.status is ReviewStatus.APPROVED  # parsed into the closed enum, not raw
    with pytest.raises(ValidationError):
        PENDING.model_copy(update={"status": "escalated", "decided_at": NOW})


def test_valid_copy_still_works() -> None:
    approved = PENDING.model_copy(update={"status": ReviewStatus.APPROVED, "decided_at": NOW})
    assert permits_execution(approved.status)


def test_tool_result_copy_cannot_drop_call_id_or_reason() -> None:
    ok = ToolResult(call_id="c1", outcome=ToolOutcome.SUCCESS)
    with pytest.raises(ValidationError):
        ok.model_copy(update={"call_id": ""})
    with pytest.raises(ValidationError):
        ok.model_copy(update={"outcome": ToolOutcome.DENIED})  # DENIED needs reason_code


def test_guardrail_copy_cannot_transform_without_text() -> None:
    allow = GuardrailDecision(stage=GuardrailStage.INPUT, action=GuardrailAction.ALLOW)
    with pytest.raises(ValidationError):
        allow.model_copy(update={"action": GuardrailAction.TRANSFORM})


def test_quota_copy_cannot_fail_open_on_budget() -> None:
    budget = QuotaDecision(outcome=QuotaOutcome.BUDGET_EXCEEDED, reason_code="monthly_budget")
    with pytest.raises(ValidationError):
        budget.model_copy(update={"failed_open": True})


def test_response_copy_status_rules_enforced() -> None:
    done = AgentResponse(run_id="r", session_id="s", status=RunStatus.COMPLETED, output_text="x")
    with pytest.raises(ValidationError):
        done.model_copy(update={"status": RunStatus.PENDING})


def test_unknown_field_in_update_rejected() -> None:
    with pytest.raises(ValidationError):
        PENDING.model_copy(update={"approved_by": "attacker"})


def test_copy_without_update_returns_same_immutable_object() -> None:
    assert PENDING.model_copy() is PENDING
    assert PENDING.model_copy(deep=True) is PENDING
