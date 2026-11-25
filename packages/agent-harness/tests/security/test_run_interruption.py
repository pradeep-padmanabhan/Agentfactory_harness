"""D16F F7.1 (F71-D8, F71-D9): execution-phase-aware failures and the response-release check.

- A store/connection failure escaping a start/resume request becomes
  ``RunInterruptedError`` (codes only): ``side_effects_possible`` is False before the run's
  first side-effect boundary (nothing executed: a retry is safe) and True after it (a tool
  call started, a HITL review was created, a resume claimed its review: never retry-safe).
- Nothing is retried automatically: the tool executes once, its journal entry exists once.
- After the final model step the activation status is read again; a refusal withholds the
  response, audits ``response_withheld`` and surfaces ``ActivationRefusedError`` (no tool
  executed) or ``RunInterruptedError`` (a tool executed)."""

from typing import Any

import pytest
from panasa_runtime_core.config import ActivationState
from panasa_runtime_core.contracts import ReviewStatus
from panasa_runtime_core.contracts.security import PrincipalType
from panasa_runtime_core.errors import DependencyUnavailableError, PanasaRuntimeError
from panasa_runtime_core.testing.builders import make_ctx
from panasa_runtime_core.testing.reference_engine import ReferenceEngine

from agent_harness.errors import ActivationRefusedError, RunInterruptedError
from agent_harness.execution import RESPONSE_WITHHELD, _cross_side_effect_boundary
from agent_harness.loop import LoopResult, LoopStatus, ModelReply
from agent_harness.runtime import start_harness
from tests.helpers import environment
from tests.loop_fixtures import Deployment, deployment, engine_type, tool_call

JWT: dict[str, Any] = {"subject_id": "user-1", "principal_type": PrincipalType.JWT}
LOOKUP = ModelReply(tool_calls=(tool_call("lookup", "c1"),))
HIGH = ModelReply(tool_calls=(tool_call("wire_transfer", "c1"),))


class Revoking:
    """Activation status reporting REVOKED once ``revoked`` is set."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.revoked = False
        self.reads = 0

    async def status(self, identity: Any, version: int) -> Any:
        self.reads += 1
        status = await self.inner.status(identity, version)
        return (
            status.model_copy(update={"state": ActivationState.REVOKED}) if self.revoked else status
        )


def _invoked(d: Deployment) -> list[dict[str, Any]]:
    return [dict(e.attributes) for e in d.audit.events if e.event_type.value == "agent.invoked"]


def _failing_quota(d: Deployment) -> None:
    async def down(*_: Any, **__: Any) -> Any:
        raise ConnectionError("connection_budget_exhausted")

    d.quota.check = down  # type: ignore[method-assign]


# --- F71-D8: before the boundary ---------------------------------------------------------


async def test_dependency_failure_before_any_side_effect_is_retry_safe() -> None:
    d = await deployment(LOOKUP, "done")
    assert d.loop is not None
    _failing_quota(d)
    with pytest.raises(RunInterruptedError) as info:
        await d.loop.start(d.request(), make_ctx())
    error = info.value
    assert isinstance(error, DependencyUnavailableError)  # existing handlers keep working
    assert error.side_effects_possible is False and error.retryable is True
    assert error.cause_code == "dependency_unavailable"
    assert error.run_id is not None and error.run_id.startswith("run-")
    assert d.tools.calls == [] and d.journal.attempts == {}
    assert _invoked(d) == [
        {
            "run_id": error.run_id,
            "status": "interrupted",
            "reason_code": "dependency_unavailable",
            "side_effects_possible": "false",
        }
    ]
    assert "connection_budget_exhausted" not in str(_invoked(d))  # codes only


async def test_raw_store_failure_before_the_boundary_is_wrapped() -> None:
    d = await deployment(LOOKUP, "done")
    assert d.loop is not None
    calls = {"n": 0}
    original = d.state.save

    async def save(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:  # the run's first checkpoint
            raise ConnectionError("too many connections")
        return await original(*args, **kwargs)

    d.state.save = save  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError) as info:
        await d.loop.start(d.request(), make_ctx())
    assert info.value.side_effects_possible is False
    assert info.value.cause_code == "store_unavailable"
    assert isinstance(info.value.__cause__, ConnectionError)
    assert d.tools.calls == []


async def test_unrelated_failures_keep_their_meaning() -> None:
    """Only store/connection failures are reclassified before the boundary."""
    d = await deployment("done")
    assert d.loop is not None

    async def broken(*_: Any, **__: Any) -> Any:
        raise DependencyUnavailableError()  # not caused by a connection failure

    d.quota.check = broken  # type: ignore[method-assign]
    with pytest.raises(DependencyUnavailableError) as info:
        await d.loop.start(d.request(), make_ctx())
    assert not isinstance(info.value, RunInterruptedError)


async def test_resume_failure_before_the_claim_is_retry_safe_and_keeps_the_claim() -> None:
    d = await deployment(HIGH, "done")
    assert d.loop is not None
    paused = await d.loop.start(d.request(), make_ctx(**JWT))
    assert paused.status is LoopStatus.PENDING_REVIEW and paused.review_id is not None
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    healthy = d.quota.check
    _failing_quota(d)
    with pytest.raises(RunInterruptedError) as info:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))
    assert info.value.side_effects_possible is False and info.value.run_id == paused.run_id
    assert d.tools.calls == []
    d.quota.check = healthy  # type: ignore[method-assign]
    result = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))
    assert result.status is LoopStatus.COMPLETED  # the single-use claim was not consumed
    assert [c.call_id for c in d.tools.calls] == ["c1"]


# --- F71-D8: after the boundary ----------------------------------------------------------


async def test_store_failure_after_a_tool_executed_is_never_retry_safe() -> None:
    if engine_type() is not ReferenceEngine:
        pytest.skip("targets the reference engine's unguarded completion save")
    d = await deployment(LOOKUP, "done")
    assert d.loop is not None
    original = d.state.save
    after_tool = {"n": 0}

    async def save(*args: Any, **kwargs: Any) -> Any:
        if d.tools.calls:
            after_tool["n"] += 1
            if after_tool["n"] == 3:  # tools->model, model->END, then the completion save
                raise ConnectionError("cluster_connections_exhausted")
        return await original(*args, **kwargs)

    d.state.save = save  # type: ignore[method-assign]
    with pytest.raises(RunInterruptedError) as info:
        await d.loop.start(d.request(), make_ctx())
    error = info.value
    assert error.side_effects_possible is True and error.retryable is False
    assert error.cause_code == "store_unavailable" and error.run_id is not None
    # executed exactly once; exactly one journal entry; nothing re-executed automatically
    assert [c.call_id for c in d.tools.calls] == ["c1"]
    assert list(d.journal.attempts) == [("tenant-a", "agent-a", error.run_id, "c1")]
    assert d.journal.attempts[("tenant-a", "agent-a", error.run_id, "c1")] == "finished:success"
    assert _invoked(d)[-1] == {
        "run_id": error.run_id,
        "status": "interrupted",
        "reason_code": "store_unavailable",
        "side_effects_possible": "true",
    }


async def test_failure_after_a_review_was_created_is_never_retry_safe() -> None:
    d = await deployment(HIGH)
    assert d.loop is not None

    async def lost(*_: Any, **__: Any) -> Any:
        raise OSError("lost")

    real = d.hitl.request_review

    async def request_review(request: Any) -> Any:
        pending = await real(request)
        d.payloads.put = lost  # type: ignore[method-assign]
        d.state.save = lost  # type: ignore[method-assign]
        return pending

    d.hitl.request_review = request_review  # type: ignore[method-assign]
    try:
        outcome = await d.loop.start(d.request(), make_ctx(**JWT))
    except RunInterruptedError as error:
        assert error.side_effects_possible is True
    else:  # the engine classified the checkpoint failure itself: a failed run, not a 500
        assert isinstance(outcome, LoopResult) and outcome.status is LoopStatus.FAILED
    assert d.tools.calls == []


async def test_boundary_marking_inside_a_request() -> None:
    d = await deployment("done")
    assert d.loop is not None

    async def tool_started_then_store_lost() -> Any:
        _cross_side_effect_boundary()
        raise LookupError("checkpoint vanished")

    with pytest.raises(RunInterruptedError) as info:
        await d.loop._interruptible(make_ctx(), "run-x", tool_started_then_store_lost)
    assert info.value.side_effects_possible is True
    assert info.value.cause_code == "internal_error"

    async def classified() -> Any:
        _cross_side_effect_boundary()
        raise ActivationRefusedError(["activation_revoked"])

    with pytest.raises(ActivationRefusedError):  # already-classified errors keep meaning
        await d.loop._interruptible(make_ctx(), "run-y", classified)

    async def dependency_after_boundary() -> Any:
        _cross_side_effect_boundary()
        raise DependencyUnavailableError()

    with pytest.raises(RunInterruptedError) as after:
        await d.loop._interruptible(make_ctx(), "run-z", dependency_after_boundary)
    assert after.value.side_effects_possible is True  # never "busy, retry" after effects
    _cross_side_effect_boundary()  # outside a request: no effect, no error


# --- F71-D9: response-release verification -----------------------------------------------


async def _with_status(d: Deployment) -> tuple[Any, Revoking]:
    status = Revoking(d.world.status)
    runtime = await start_harness(environment(d.artifact), d.world.deps(activation_status=status))
    return d.make_loop(runtime), status


async def test_response_withheld_when_revoked_during_the_final_model_step() -> None:
    d = await deployment()
    loop, status = await _with_status(d)

    def final(_: Any) -> ModelReply:
        status.revoked = True  # revocation lands while the model answers
        return ModelReply(text="secret answer")

    d.model.replies = [final]
    with pytest.raises(ActivationRefusedError):
        await loop.start(d.request(), make_ctx())
    invoked = _invoked(d)
    assert invoked[-1]["status"] == "failed"
    assert invoked[-1]["reason_code"] == RESPONSE_WITHHELD
    assert invoked[-1]["side_effects_possible"] == "false"
    assert all(i["status"] != "completed" for i in invoked)
    assert "secret answer" not in str([e.model_dump() for e in d.audit.events])


async def test_response_withheld_after_a_tool_executed_is_an_interruption() -> None:
    d = await deployment()
    loop, status = await _with_status(d)

    def final(_: Any) -> ModelReply:
        status.revoked = True
        return ModelReply(text="answer")

    d.model.replies = [LOOKUP, final]
    with pytest.raises(RunInterruptedError) as info:
        await loop.start(d.request(), make_ctx())
    error = info.value
    assert error.side_effects_possible is True and error.cause_code == RESPONSE_WITHHELD
    assert isinstance(error.__cause__, ActivationRefusedError)
    assert [c.call_id for c in d.tools.calls] == ["c1"]  # ran once; not reversed or repeated
    invoked = _invoked(d)
    assert invoked[-1]["reason_code"] == RESPONSE_WITHHELD
    assert invoked[-1]["side_effects_possible"] == "true"


async def test_release_check_passes_through_when_active() -> None:
    d = await deployment()
    loop, status = await _with_status(d)
    d.model.replies = [LOOKUP, "done"]
    status.reads = 0
    result = await loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED and result.response == "done"
    assert status.reads == 3  # admission, before the tool, at release


async def test_interruption_is_a_panasa_error() -> None:
    error = RunInterruptedError("run-1", side_effects_possible=True, cause_code="x")
    assert isinstance(error, PanasaRuntimeError) and error.retryable is False
    assert "run-1" not in str(error)  # fixed safe message only
