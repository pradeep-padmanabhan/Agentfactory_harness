"""draft.4 §6 engine contract validators, StepContext and subject binding (unit level)."""

import copy
import pickle
from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    ExecutionState,
    ReviewKind,
    bindings_equal,
    utc_now,
)
from panasa_runtime_core.contracts.responses import ErrorInfo
from panasa_runtime_core.errors import ErrorCode
from panasa_runtime_core.framework import (
    END,
    MAX_STATE_DATA_BYTES,
    EngineOutcome,
    EngineStatus,
    GraphSpec,
    InterruptRequest,
    ResumeInput,
    RunState,
    StepContext,
    StepResult,
    run_state_from_payload,
    run_state_payload,
)
from panasa_runtime_core.testing.engine_kit import BINDING_A, Harness
from panasa_runtime_core.testing.reference_engine import ReferenceEngine

INTERRUPT = InterruptRequest(kind=ReviewKind.TOOL_APPROVAL, review_id="r-1")


def _spec(**overrides: Any) -> GraphSpec:
    data: dict[str, Any] = {
        "name": "g",
        "entry": "a",
        "steps": ["a", "b"],
        "transitions": [{"from_step": "a", "to": ["b"]}, {"from_step": "b", "to": [END]}],
    }
    data.update(overrides)
    return GraphSpec.model_validate(data)


def _state(**overrides: Any) -> RunState:
    now = utc_now()
    data: dict[str, Any] = {
        "execution": ExecutionState(
            run_id="run-1",
            tenant_id="tenant-a",
            agent_id="agent-a",
            agent_version="1",
            definition_hash="sha256:" + "0" * 64,
            session_id="s-1",
            started_at=now,
            updated_at=now,
        ),
        "subject_binding": BINDING_A,
        "current_step": "a",
    }
    data.update(overrides)
    return RunState.model_validate(data)


def test_valid_graph() -> None:
    assert _spec().allowed_targets("a") == ("b",)


@pytest.mark.parametrize(
    "overrides",
    [
        {"steps": ["a", "a"]},
        {"entry": "z"},
        {"transitions": [{"from_step": "a", "to": ["b"]}]},
        {"transitions": [{"from_step": "a", "to": ["z"]}, {"from_step": "b", "to": [END]}]},
        {"transitions": [{"from_step": "a", "to": ["b"]}, {"from_step": "b", "to": ["a"]}]},
        {"steps": ["END"], "entry": "END", "transitions": [{"from_step": "END", "to": [END]}]},
    ],
    ids=[
        "duplicate",
        "bad-entry",
        "missing-transition",
        "undeclared-target",
        "no-end",
        "end-as-step",
    ],
)
def test_malformed_graphs_rejected(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _spec(**overrides)


def test_run_state_data_is_size_capped_json() -> None:
    assert _state(data={"k": "v"}).data["k"] == "v"
    with pytest.raises(ValidationError):
        _state(data={"blob": "x" * (MAX_STATE_DATA_BYTES + 1)})


def test_run_state_cannot_be_pending_and_resuming() -> None:
    with pytest.raises(ValidationError):
        _state(pending=INTERRUPT, resume=ResumeInput(review_id="r-1", status="approved"))


def test_interrupt_needs_a_next_step() -> None:
    with pytest.raises(ValidationError):
        StepResult(data={}, next=END, interrupt=INTERRUPT)


def test_outcome_invariants() -> None:
    state = _state()
    error = ErrorInfo(code=ErrorCode.INTERNAL_ERROR, safe_message="Agent execution failed")
    with pytest.raises(ValidationError):
        EngineOutcome(status=EngineStatus.INTERRUPTED, state=state)
    with pytest.raises(ValidationError):
        EngineOutcome(status=EngineStatus.COMPLETED, state=state, interrupt=INTERRUPT)
    with pytest.raises(ValidationError):
        EngineOutcome(status=EngineStatus.FAILED, state=state)
    with pytest.raises(ValidationError):
        EngineOutcome(status=EngineStatus.COMPLETED, state=state, error=error)


def test_payload_round_trip_is_json_only() -> None:
    state = _state(data={"n": 1}, pending=INTERRUPT)
    payload = run_state_payload(state)
    assert payload.startswith(b"{")
    assert run_state_from_payload(payload) == state
    for bad in (b"\x80\x04\x95", b"[]", b'{"execution": 1}'):
        with pytest.raises(ValueError):
            run_state_from_payload(bad)


async def test_step_context_never_serialised() -> None:
    harness = Harness(lambda s, p: ReferenceEngine(s, p))
    ctx = await harness.ctx()
    for attempt in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            attempt(ctx)
    with pytest.raises(AttributeError):
        ctx._subject_binder = None  # type: ignore[misc]
    assert repr(ctx) == "StepContext(<runtime-only>)"
    assert "security_context" not in RunState.model_fields


async def test_step_context_requires_verified_definition() -> None:
    harness = Harness(lambda s, p: ReferenceEngine(s, p))
    ctx = await harness.ctx()
    with pytest.raises(TypeError, match="VerifiedDefinition"):
        StepContext(
            ctx.security_context,
            ctx.capabilities,
            ctx.definition.definition,  # type: ignore[arg-type]
            ctx.subject_binder,
        )


async def test_step_context_requires_subject_binder() -> None:
    harness = Harness(lambda s, p: ReferenceEngine(s, p))
    ctx = await harness.ctx()
    with pytest.raises(TypeError, match="SubjectBinder"):
        StepContext(
            ctx.security_context,
            ctx.capabilities,
            ctx.definition,
            BINDING_A,  # type: ignore[arg-type]  # a precomputed binding is not accepted
        )


def test_subject_binding_format_and_comparison() -> None:
    with pytest.raises(ValidationError):
        _state(subject_binding="user-1")  # raw subject ids are never stored
    other = "hmac-sha256:v1:" + "c" * 64
    assert bindings_equal(BINDING_A, BINDING_A)
    assert not bindings_equal(BINDING_A, other)
    assert not bindings_equal(BINDING_A, None)
    assert not bindings_equal(None, BINDING_A)
    assert bindings_equal(None, None)
