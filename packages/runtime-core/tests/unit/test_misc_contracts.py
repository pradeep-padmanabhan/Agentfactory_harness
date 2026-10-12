"""State, recovery, planning, evaluation and telemetry contracts, plus package metadata."""

import pytest
from pydantic import ValidationError

import panasa_runtime_core
from panasa_runtime_core.contracts import (
    AgentRequest,
    Checkpoint,
    CorrelationContext,
    EvaluationRequest,
    EvaluationResult,
    ExecutionPlan,
    FailureContext,
    PlanningRequest,
    PlanStep,
    RecoveryAction,
    RecoveryDecision,
    SecurityContext,
    SpanName,
)
from panasa_runtime_core.errors import ErrorCode
from panasa_runtime_core.testing.builders import NOW


def test_package_versions() -> None:
    assert panasa_runtime_core.__version__ == "0.4.6"
    assert panasa_runtime_core.CONTRACT_VERSION == "1.0.0-draft.10"


def test_checkpoint_holds_payload_by_reference() -> None:
    cp = Checkpoint(
        run_id="r",
        tenant_id="t",
        agent_id="a",
        agent_version="4",
        definition_hash="sha256:" + "0" * 64,
        schema_version=1,
        created_at=NOW,
        payload_ref="checkpoints/r/1",
        sequence=0,
    )
    assert cp.payload_ref
    assert "payload" not in Checkpoint.model_fields
    with pytest.raises(ValidationError):
        Checkpoint.model_validate({**cp.model_dump(), "payload": {"messages": []}})


def test_recovery_models() -> None:
    failure = FailureContext(error_code=ErrorCode.TIMEOUT, stage="model.call", attempt=2)
    assert failure.attempt == 2
    with pytest.raises(ValidationError):
        FailureContext(error_code=ErrorCode.TIMEOUT, stage="model.call", attempt=0)
    assert RecoveryDecision(action=RecoveryAction.RETRY, delay_ms=500).delay_ms == 500


def test_planning_models(ctx: SecurityContext) -> None:
    req = PlanningRequest(
        security_context=ctx,
        request=AgentRequest(request_id="r", session_id="s", message="hi"),
        available_tools=("lookup",),
    )
    assert req.available_tools == ("lookup",)
    step = PlanStep(step_id="1", description="Look up company", tool_name="lookup")
    with pytest.raises(ValidationError):
        ExecutionPlan(steps=(step,) * 51)


def test_evaluation_models(ctx: SecurityContext) -> None:
    with pytest.raises(ValidationError):
        EvaluationRequest(security_context=ctx, run_id="r", metrics=())
    result = EvaluationResult(scores={"faithfulness": 0.9}, passed=True)
    assert result.passed


def test_correlation_context_and_span_names() -> None:
    corr = CorrelationContext(
        trace_id="tr",
        run_id="r",
        agent_id="a",
        agent_version="4",
        tenant_id="t",
        session_id="s",
        runtime_version="0.1.0",
    )
    assert corr.runtime_version == "0.1.0"
    assert {s.value for s in SpanName} == {
        "agent.run",
        "context.build",
        "memory.search",
        "planning.plan",
        "rag.retrieve",
        "model.call",
        "tool.execute",
        "guardrail.check",
        "recovery.handle",
        "state.checkpoint",
        "hitl.wait",
        "evaluation.run",
    }
