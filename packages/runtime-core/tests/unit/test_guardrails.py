import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    GuardrailAction,
    GuardrailDecision,
    GuardrailRequest,
    GuardrailStage,
    SecurityContext,
)
from panasa_runtime_core.testing.builders import GUARDRAIL_REF


def test_transform_requires_text() -> None:
    with pytest.raises(ValidationError):
        GuardrailDecision(stage=GuardrailStage.INPUT, action=GuardrailAction.TRANSFORM)
    decision = GuardrailDecision(
        stage=GuardrailStage.OUTPUT,
        action=GuardrailAction.TRANSFORM,
        transformed_text="Your account [REDACTED] is active.",
    )
    assert decision.transformed_text is not None


@pytest.mark.parametrize("action", [GuardrailAction.ALLOW, GuardrailAction.BLOCK])
def test_allow_and_block_forbid_text(action: GuardrailAction) -> None:
    with pytest.raises(ValidationError):
        GuardrailDecision(
            stage=GuardrailStage.INPUT, action=action, transformed_text="x", reason_code="r"
        )


def test_block_requires_reason() -> None:
    with pytest.raises(ValidationError):
        GuardrailDecision(stage=GuardrailStage.INPUT, action=GuardrailAction.BLOCK)
    decision = GuardrailDecision(
        stage=GuardrailStage.INPUT, action=GuardrailAction.BLOCK, reason_code="guardrail_intervened"
    )
    assert decision.reason_code == "guardrail_intervened"


def test_allow_without_reason() -> None:
    assert GuardrailDecision(stage=GuardrailStage.INPUT, action=GuardrailAction.ALLOW)


def test_request_carries_security_context(ctx: SecurityContext) -> None:
    assert (
        GuardrailRequest(
            security_context=ctx, policy=GUARDRAIL_REF, run_id="run-1", text="hello"
        ).security_context
        == ctx
    )
