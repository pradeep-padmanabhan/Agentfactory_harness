"""Phase 4A.2: framework-neutral execution loop — behaviour and negative tests."""

import asyncio
import json
from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.contracts import AuditEventType, ReviewStatus, ToolOutcome, ToolResult
from panasa_runtime_core.errors import AuthorizationError, CheckpointError, ModelError
from panasa_runtime_core.testing.builders import make_ctx
from panasa_runtime_core.testing.reference_fakes import InMemoryHITLProvider

from agent_harness.errors import HarnessStartupError, RuntimeObjectLeakError
from agent_harness.execution import GRAPH
from agent_harness.loop import ExecutionLoop, LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from agent_harness.revocation import GuaranteedAuditSink, revoke_subject_key_version
from agent_harness.runtime import start_harness
from tests.helpers import RecordingAudit, environment
from tests.loop_fixtures import ScriptedModel, ScriptedTools, deployment, tool_call
from tests.security.test_resume import _Alerts, _Outbox

USER = {"subject_id": "user-1"}
HIGH = ModelReply(tool_calls=(tool_call("wire_transfer", amount="100"),))


def _resume_refusals(d: Any) -> list[dict[str, Any]]:
    return [
        dict(e.attributes)
        for e in d.audit.events
        if e.event_type is AuditEventType.RUN_RESUME_REFUSED
    ]


async def _paused(**kw: Any) -> tuple[Any, str]:
    d = await deployment(HIGH, "transfer complete", **kw)
    result = await d.loop.start(d.request(), make_ctx(**USER))
    assert result.status is LoopStatus.PENDING_REVIEW and result.review_id
    d.paused_run_id = result.run_id
    return d, result.review_id


# --- basic behaviour -------------------------------------------------------------------------


async def test_is_an_execution_loop_with_a_bounded_graph() -> None:
    d = await deployment("hi")
    assert isinstance(d.loop, ExecutionLoop)
    assert GRAPH.steps == ("prepare", "model", "tools")


async def test_end_turn_completes_and_audits() -> None:
    d = await deployment("final answer")
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED and result.response == "final answer"
    assert d.audit.types() == ["agent.invoked"]
    sent = json.loads(d.model.requests[0])
    assert sent["messages"][0]["role"] == "system"
    assert sorted(t["name"] for t in sent["tools"]) == ["lookup", "wire_transfer"]  # never "purge"


async def test_low_risk_tool_runs_and_result_returns_to_the_model() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call(),)), "answer")
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED and len(d.tools.calls) == 1
    assert "tool.invoked" in d.audit.types()
    tool_message = json.loads(d.model.requests[1])["messages"][-1]
    assert tool_message == {
        "role": "tool",
        "tool_call_id": "call-1",
        "outcome": "success",
        "content": {"ok": True},
    }


@pytest.mark.parametrize("name", ["purge", "delete_everything", "lookup__admin"])
async def test_unauthorized_tool_is_denied_and_never_executed(name: str) -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call(name),)), "ok")
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED and d.tools.calls == []
    assert "tool.denied" in d.audit.types()
    assert json.loads(d.model.requests[1])["messages"][-1]["outcome"] == "denied"


# --- HITL ------------------------------------------------------------------------------------


async def test_high_risk_tool_pauses_and_runs_once_after_approval() -> None:
    d, review_id = await _paused()
    assert d.tools.calls == [] and "human.approval.requested" in d.audit.types()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    result = await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED and result.response == "transfer complete"
    assert [c.tool_name for c in d.tools.calls] == ["wire_transfer"]
    assert "human.approval.granted" in d.audit.types()


@pytest.mark.parametrize("status", [ReviewStatus.REJECTED, ReviewStatus.TIMED_OUT])
async def test_rejected_or_timed_out_never_executes(status: ReviewStatus) -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, status)
    result = await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED and d.tools.calls == []
    expected = (
        "human.approval.timeout" if status is ReviewStatus.TIMED_OUT else "human.approval.rejected"
    )
    assert expected in d.audit.types()


async def test_pending_review_is_refused_without_burning_the_claim() -> None:
    d, review_id = await _paused()
    with pytest.raises(ResumeRefusedError) as info:
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert info.value.reason is ResumeRefusalReason.REVIEW_PENDING
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    assert (
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    ).status is LoopStatus.COMPLETED


async def test_wrong_review_id_refused() -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    with pytest.raises(ResumeRefusedError) as info:
        await d.loop.resume(d.paused_run_id, "TAPR-9999", make_ctx(**USER))
    assert info.value.reason is ResumeRefusalReason.CHECKPOINT_MISMATCH
    assert d.tools.calls == []


async def test_approved_but_changed_call_never_executes() -> None:
    """F-6: the decision's digest binds the exact call; a checkpoint whose pending call was
    altered after approval is denied, not executed."""
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    decision = await d.hitl.get_decision(review_id, make_ctx(**USER))
    d.hitl._decisions[review_id] = decision.model_copy(
        update={"tool_call_digest": "sha256:" + "0" * 64}
    )
    result = await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED and d.tools.calls == []
    assert "human.approval.rejected" in d.audit.types()


# --- duplicate and concurrent resume ---------------------------------------------------------


async def test_duplicate_resume_refused_tool_runs_once() -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    with pytest.raises(ResumeRefusedError):
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert len(d.tools.calls) == 1


async def test_concurrent_resumes_single_winner() -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    results = await asyncio.gather(
        *(d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER)) for _ in range(5)),
        return_exceptions=True,
    )
    winners = [r for r in results if not isinstance(r, BaseException)]
    assert len(winners) == 1 and len(d.tools.calls) == 1
    assert all(isinstance(r, CheckpointError) for r in results if isinstance(r, BaseException))


class AlwaysClaims(InMemoryHITLProvider):
    """Broken HITL provider: claim is not single-use. State compare-and-set must still hold."""

    async def claim_resume(self, review_id: str, security_context: Any) -> bool:
        return True


async def test_state_compare_and_set_holds_even_if_hitl_claim_is_broken() -> None:
    d, review_id = await _paused(hitl=AlwaysClaims())
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    results = await asyncio.gather(
        *(d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER)) for _ in range(5)),
        return_exceptions=True,
    )
    assert len([r for r in results if not isinstance(r, BaseException)]) == 1
    assert len(d.tools.calls) == 1


# --- identity, definition, keys --------------------------------------------------------------


async def test_cross_user_resume_refused_and_does_not_burn_the_claim() -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    with pytest.raises(AuthorizationError):
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(subject_id="user-2"))
    [refusal] = _resume_refusals(d)
    assert refusal["reason_code"] == "subject_mismatch"
    assert (
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    ).status is LoopStatus.COMPLETED


async def test_cross_tenant_resume_refused() -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    with pytest.raises((CheckpointError, AuthorizationError)):
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(tenant_id="tenant-b", **USER))
    assert d.tools.calls == []


async def test_definition_hash_mismatch_refused() -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    stored = await d.state.load(d.paused_run_id, make_ctx())
    d.state.tamper(stored.model_copy(update={"definition_hash": "sha256:" + "f" * 64}))
    with pytest.raises(CheckpointError):
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert d.tools.calls == []
    assert _resume_refusals(d)[0]["reason_code"] in {"activation_invalid", "checkpoint_mismatch"}


async def test_revoked_key_refused_and_audited_without_the_binding() -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    d.world.store.rotate()
    await revoke_subject_key_version(
        d.runtime._ring,
        d.world.store,
        1,
        audit=GuaranteedAuditSink(RecordingAudit(), _Outbox(), _Alerts()),
        tenant_id="tenant-a",
        agent_id="agent-a",
        revoked_by="customer-admin",
        reason_code="key_compromised",
        now=d.world.clock(),
    )
    with pytest.raises(AuthorizationError):
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    [refusal] = _resume_refusals(d)
    assert refusal == {
        "reason_code": "subject_key_revoked",
        "run_id": d.paused_run_id,
        "definition_version": "1",
        "key_state": "revoked",
        "key_version": 1,
    }
    assert d.tools.calls == []
    assert all("hmac-sha256" not in e.model_dump_json() for e in d.audit.events)


async def test_missed_invalidation_message_still_refuses_revoked_key() -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    other_replica = await start_harness(environment(d.artifact), d.world.deps())
    d.world.store.rotate()
    await other_replica._ring.refresh()
    await revoke_subject_key_version(
        other_replica._ring,
        d.world.store,
        1,
        audit=GuaranteedAuditSink(RecordingAudit(), _Outbox(), _Alerts()),
        tenant_id="tenant-a",
        agent_id="agent-a",
        revoked_by="customer-admin",
        reason_code="key_compromised",
        now=d.world.clock(),
        publisher=None,
    )
    with pytest.raises(AuthorizationError):
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert d.tools.calls == []


async def test_checkpoint_not_found_refused() -> None:
    d = await deployment("x")
    with pytest.raises(ResumeRefusedError) as info:
        await d.loop.resume("no-such-run", "TAPR-0001", make_ctx())
    assert info.value.reason is ResumeRefusalReason.CHECKPOINT_NOT_FOUND
    assert _resume_refusals(d)[0]["reason_code"] == "checkpoint_not_found"


async def test_unsigned_production_execution_impossible() -> None:
    d = await deployment("x")
    with pytest.raises(HarnessStartupError):
        await start_harness(environment(d.artifact), d.world.deps(verifier=None))
    with pytest.raises(HarnessStartupError):
        await start_harness(environment(d.artifact), d.world.deps(activation_source=None))


# --- failures and limits ---------------------------------------------------------------------


async def test_model_failure_is_a_safe_error() -> None:
    d = await deployment(RuntimeError("provider exploded with SECRET details"))
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "model_error"
    assert all("SECRET" not in e.model_dump_json() for e in d.audit.events)


async def test_model_runtime_error_keeps_its_code() -> None:
    d = await deployment(ModelError())
    assert (await d.loop.start(d.request(), make_ctx())).error_code == "model_error"


async def test_f1_a_tool_exception_is_an_unknown_outcome_never_shown_to_the_model() -> None:
    """F-1 (plan revision 3, D2): an unclassified provider exception may have taken effect
    externally. It is never returned to the model as a definite error (which could make it
    call the tool again): the run stops and the outcome is reconciled."""
    tools = ScriptedTools({"lookup": RuntimeError("SECRET backend detail")})
    d = await deployment(ModelReply(tool_calls=(tool_call(),)), "recovered", tools=tools)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "tool_error"
    assert len(d.model.requests) == 1  # the model never saw the uncertain outcome
    assert "tool.failed" in d.audit.types()
    assert "tool_outcome_unknown" in [code for code, _ in d.alerts.alerts]
    assert all("SECRET" not in e.model_dump_json() for e in d.audit.events)


async def test_a_provably_unexecuted_call_is_returned_to_the_model_as_an_error() -> None:
    from panasa_runtime_core.contracts.tool_idempotency import ToolNotExecutedError

    tools = ScriptedTools({"lookup": ToolNotExecutedError()})
    d = await deployment(ModelReply(tool_calls=(tool_call(),)), "recovered", tools=tools)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    assert json.loads(d.model.requests[1])["messages"][-1]["content"] == "tool_not_executed"


async def test_a_confirmed_rejection_is_returned_to_the_model_without_reconciliation() -> None:
    from panasa_runtime_core.contracts.tool_idempotency import ToolRejectedError

    tools = ScriptedTools({"lookup": ToolRejectedError()})
    d = await deployment(ModelReply(tool_calls=(tool_call(),)), "recovered", tools=tools)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    assert json.loads(d.model.requests[1])["messages"][-1]["content"] == "tool_rejected"
    assert "tool_outcome_unknown" not in [code for code, _ in d.alerts.alerts]


async def test_tool_result_with_wrong_call_id_fails_the_run() -> None:
    tools = ScriptedTools(
        {"lookup": lambda c: ToolResult(call_id="other", outcome=ToolOutcome.SUCCESS, content=1)}
    )
    d = await deployment(ModelReply(tool_calls=(tool_call(),)), tools=tools)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "tool_error"


async def test_iteration_limit_stops_a_tool_loop() -> None:
    always_tool = [ModelReply(tool_calls=(tool_call(call_id=f"c{i}"),)) for i in range(20)]
    d = await deployment(*always_tool)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "execution_limit_exceeded"
    assert len(d.tools.calls) <= d.settings.max_iterations


# --- runtime-object and content leakage ------------------------------------------------------


async def test_binding_shaped_user_message_refused_before_any_model_call() -> None:
    d = await deployment("x")
    with pytest.raises(RuntimeObjectLeakError):
        await d.loop.start(d.request("hmac-sha256:v1:" + "a" * 64), make_ctx())
    assert d.model.requests == []


async def test_leaky_tool_result_never_reaches_model_or_checkpoint() -> None:
    leak = "hmac-sha256:v1:" + "b" * 64
    tools = ScriptedTools({"lookup": {"echo": leak}})
    d = await deployment(ModelReply(tool_calls=(tool_call(),)), "never", tools=tools)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED
    assert all(leak not in r for r in d.model.requests)
    assert all(leak not in p.decode() for p in d.payloads.raw())


async def test_audit_telemetry_and_checkpoints_carry_no_content_or_identity() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call(q="SENTINEL-ARG"),)), "SENTINEL-OUT")
    await d.loop.start(d.request("SENTINEL-IN"), make_ctx(subject_id="SENTINEL-USER"))
    for event in d.audit.events:
        text = event.model_dump_json()
        assert "SENTINEL" not in text
    for _, attributes in d.telemetry.spans:
        assert not any("SENTINEL" in str(v) for v in attributes.values())
    for _, _, attributes in d.telemetry.metrics:
        assert set(attributes) <= {"run_id", "status", "error_code"}
    for payload in d.payloads.raw():
        assert "SENTINEL-USER" not in payload.decode()


async def test_checkpoint_lifetime_expired_resume_refused() -> None:
    d, review_id = await _paused()
    await d.hitl.decide(review_id, ReviewStatus.APPROVED)
    d.world.clock.now += timedelta(hours=721)
    with pytest.raises(ResumeRefusedError) as info:
        await d.loop.resume(d.paused_run_id, review_id, make_ctx(**USER))
    assert info.value.reason is ResumeRefusalReason.CHECKPOINT_EXPIRED
    assert d.tools.calls == []


def test_scripted_model_double_is_deterministic() -> None:
    model = ScriptedModel("a")
    assert model.replies == ["a"]
