"""H-6 (2026-10-15): orchestrator definitions are refused at start and resume until the
real orchestration path exists. No fallback to single-agent execution, ever."""

from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.contracts import PrincipalType, ReviewStatus, utc_now
from panasa_runtime_core.testing.builders import (
    make_ctx,
    orchestration,
    pinned_orchestration,
    policy,
    tool_binding,
)

from agent_harness.errors import (
    ORCHESTRATION_NOT_AVAILABLE,
    HarnessStartupError,
    OrchestrationUnavailableError,
)
from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from agent_harness.runtime import start_harness
from tests.helpers import DEV, PROD, Clock, World, environment, make_artifact
from tests.loop_fixtures import TOOL_SCHEMA, Deployment, ScriptedModel, deployment, tool_call

JWT: dict[str, Any] = {"subject_id": "user-1", "principal_type": PrincipalType.JWT}
TOOLS = {
    "bindings": [
        tool_binding("lookup", input_schema=TOOL_SCHEMA),
        tool_binding("wire_transfer", input_schema=TOOL_SCHEMA),
    ],
    "policies": [policy("lookup", "LOW"), policy("wire_transfer", "HIGH")],
}


def _orchestrator(version: int = 1) -> Any:
    return make_artifact(
        version=version,
        role="orchestrator",
        capabilities={"orchestration": orchestration("specialist-1", "specialist-2")},
    )


def _pinned_orchestrator(version: int = 1) -> Any:
    """A draft.11 orchestrator with valid version- and hash-pinned specialists."""
    return make_artifact(
        version=version,
        role="orchestrator",
        capabilities={"orchestration": pinned_orchestration("specialist-1", "specialist-2")},
    )


def _refusals(world: World) -> list[dict[str, Any]]:
    return [
        dict(e.attributes)
        for e in world.audit.events
        if e.event_type.value == "agent.activation_refused"
    ]


def test_the_refusal_is_typed() -> None:
    error = OrchestrationUnavailableError()
    assert error.reason == ORCHESTRATION_NOT_AVAILABLE == "orchestration_not_available"
    assert ResumeRefusalReason.ORCHESTRATION_NOT_AVAILABLE.value == ORCHESTRATION_NOT_AVAILABLE


@pytest.mark.parametrize("runtime_environment", [PROD, DEV])
async def test_start_refuses_an_orchestrator_and_audits_it(runtime_environment: str) -> None:
    artifact = _orchestrator()
    world = World(artifact, clock=Clock(utc_now()))
    world.activate(artifact, runtime_environment, approved_at=utc_now() - timedelta(hours=1))
    with pytest.raises(HarnessStartupError) as info:
        await start_harness(environment(artifact, runtime_environment), world.deps())
    assert info.value.reasons == (ORCHESTRATION_NOT_AVAILABLE,)
    assert _refusals(world) == [
        {"reason_code": ORCHESTRATION_NOT_AVAILABLE, "definition_version": "1"}
    ]


async def test_no_fallback_the_orchestrator_model_is_never_called() -> None:
    model = ScriptedModel("would have answered as a single agent")
    d = Deployment(model, artifact=_orchestrator())
    with pytest.raises(HarnessStartupError):
        await d.start_runtime()
    assert d.runtime is None and d.loop is None
    assert model.requests == []


async def test_resume_of_a_run_whose_definition_is_an_orchestrator_is_refused() -> None:
    """A paused run whose ORIGINAL definition (from checkpoint metadata) is an
    orchestrator: refused before the review is claimed or any tool runs, and audited."""
    artifact = make_artifact(capabilities={"tools": TOOLS, "hitl": {"enabled": True}})
    d = await deployment(
        ModelReply(tool_calls=(tool_call("wire_transfer"),)), "done", artifact=artifact
    )
    paused = await d.loop.start(d.request(), make_ctx(**JWT))  # type: ignore[union-attr]
    assert paused.status is LoopStatus.PENDING_REVIEW
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    orchestrator_v2 = _orchestrator(version=2)
    d.world.source.put(orchestrator_v2)
    d.world.activate(orchestrator_v2, approved_at=utc_now() - timedelta(hours=1))
    stored = await d.state.load(paused.run_id, make_ctx(**JWT))
    d.state.tamper(
        stored.model_copy(
            update={"agent_version": "2", "definition_hash": orchestrator_v2.definition_hash}
        )
    )
    with pytest.raises(ResumeRefusedError) as info:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))  # type: ignore[union-attr]
    assert info.value.reason is ResumeRefusalReason.ORCHESTRATION_NOT_AVAILABLE
    assert d.tools.calls == []
    assert await d.hitl.claim_resume(paused.review_id, make_ctx(**JWT))  # claim not burnt
    refused = [
        dict(e.attributes) for e in d.audit.events if e.event_type.value == "run.resume_refused"
    ]
    assert refused and refused[0]["reason_code"] == ORCHESTRATION_NOT_AVAILABLE


async def test_resume_definition_refuses_an_orchestrator_directly() -> None:
    d = await deployment("x")
    assert d.runtime is not None
    orchestrator_v2 = _orchestrator(version=2)
    d.world.source.put(orchestrator_v2)
    d.world.activate(orchestrator_v2, approved_at=utc_now() - timedelta(hours=1))
    checkpointish = type(
        "Execution",
        (),
        {
            "tenant_id": "tenant-a",
            "agent_id": "agent-a",
            "agent_version": "2",
            "definition_hash": orchestrator_v2.definition_hash,
        },
    )()
    with pytest.raises(ResumeRefusedError) as info:
        await d.runtime.resume_definition(checkpointish)  # type: ignore[arg-type]
    assert info.value.reason is ResumeRefusalReason.ORCHESTRATION_NOT_AVAILABLE


async def test_single_agents_are_unchanged() -> None:
    d = await deployment("hello")
    result = await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert result.status is LoopStatus.COMPLETED and result.response == "hello"
    assert not [e for e in d.world.audit.events if e.event_type.value == "agent.activation_refused"]


@pytest.mark.parametrize("runtime_environment", [PROD, DEV])
async def test_h6_still_refuses_a_pinned_draft11_orchestrator(runtime_environment: str) -> None:
    """draft.11 contracts exist, but the orchestration path does not: until O1-O10 pass,
    even a correctly pinned orchestrator is refused (decision 8)."""
    artifact = _pinned_orchestrator()
    world = World(artifact, clock=Clock(utc_now()))
    world.activate(artifact, runtime_environment, approved_at=utc_now() - timedelta(hours=1))
    with pytest.raises(HarnessStartupError) as info:
        await start_harness(environment(artifact, runtime_environment), world.deps())
    assert info.value.reasons == (ORCHESTRATION_NOT_AVAILABLE,)
    assert {"reason_code": ORCHESTRATION_NOT_AVAILABLE, "definition_version": "1"} in _refusals(
        world
    )


async def test_pinned_orchestrator_model_is_never_called() -> None:
    model = ScriptedModel("would have answered as a single agent")
    d = Deployment(model, artifact=_pinned_orchestrator())
    with pytest.raises(HarnessStartupError):
        await d.start_runtime()
    assert d.runtime is None and d.loop is None
    assert model.requests == []
