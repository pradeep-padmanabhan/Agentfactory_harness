"""Phase 4A.3 approval: regression tests for missing, expired, mismatched or revoked tool
permissions and approvals. The Harness-side authorisation uses Runtime Core's approved
policy contracts (``exposed_operations``, ``needs_approval``, ``approved_call_matches``)."""

from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.contracts import ReviewStatus, utc_now
from panasa_runtime_core.errors import CheckpointError
from panasa_runtime_core.testing.builders import make_ctx, policy, tool_binding

from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from tests.helpers import make_artifact
from tests.loop_fixtures import TOOL_SCHEMA, ScriptedTools, deployment, tool_call

USER = {"subject_id": "user-1"}


def _artifact(*policies: dict[str, Any], provenance: str = "factory", **caps: Any) -> Any:
    names = {p["tool_name"] for p in policies} | {"lookup"}
    return make_artifact(
        provenance=provenance,
        capabilities={
            "tools": {
                "bindings": [
                    tool_binding(n, description=n, input_schema=TOOL_SCHEMA) for n in sorted(names)
                ],
                "policies": list(policies),
            },
            "hitl": {"enabled": True, "timeout_hours": 24},
            **caps,
        },
    )


def _sent_tools(d: Any, index: int = 0) -> list[str]:
    import json

    return sorted(t["name"] for t in json.loads(d.model.requests[index])["tools"])


# --- missing permission -------------------------------------------------------------------


async def test_bound_tool_without_any_policy_is_never_offered_or_executed() -> None:
    artifact = _artifact(policy("other", "LOW"))  # "lookup" is bound but has no policy
    d = await deployment(ModelReply(tool_calls=(tool_call("lookup"),)), "ok", artifact=artifact)
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    assert "lookup" not in _sent_tools(d) and d.tools.calls == []
    assert "tool.denied" in d.audit.types()


async def test_operation_not_in_the_policy_is_denied() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call("lookup__delete"),)), "ok")
    await d.loop.start(d.request(), make_ctx())
    assert d.tools.calls == [] and "tool.denied" in d.audit.types()


async def test_approval_needed_but_never_requested_cannot_execute() -> None:
    """A HIGH operation with no HITL decision always pauses; it is never executed directly."""
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer"),)))
    result = await d.loop.start(d.request(), make_ctx(**USER))
    assert result.status is LoopStatus.PENDING_REVIEW and d.tools.calls == []


# --- expired permission and approval ------------------------------------------------------


def _legacy_with_exception(expires_in: timedelta) -> Any:
    now = utc_now()
    exception = {
        "exception_id": "mx-1",
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "tool_name": "legacy_tool",
        "operations": ["invoke"],
        "approved_by_ref": "customer-approver-1",
        "approved_at": now - timedelta(days=1),
        "expires_at": now + expires_in,
        "reason_code": "registry_backfill_pending",
    }
    legacy_policy = policy("legacy_tool", "HIGH", registered=False, origin="migration_exception")
    legacy_policy["review"]["migration_exception"] = exception
    return _artifact(legacy_policy, provenance="legacy_projection")


async def test_expired_migration_exception_is_not_offered_and_denied() -> None:
    artifact = _legacy_with_exception(timedelta(seconds=1))
    d = await deployment(
        ModelReply(tool_calls=(tool_call("legacy_tool"),)), "ok", artifact=artifact
    )
    d.world.clock.now += timedelta(seconds=2)
    result = await d.loop.start(d.request(), make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED
    assert "legacy_tool" not in _sent_tools(d) and d.tools.calls == []
    assert "tool.denied" in d.audit.types()


async def test_exception_expiring_while_paused_blocks_execution_after_approval() -> None:
    artifact = _legacy_with_exception(timedelta(hours=1))
    d = await deployment(
        ModelReply(tool_calls=(tool_call("legacy_tool"),)), "ok", artifact=artifact
    )
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    assert paused.status is LoopStatus.PENDING_REVIEW and paused.review_id
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    d.world.clock.now += timedelta(hours=2)
    result = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED and d.tools.calls == []
    assert "tool.denied" in d.audit.types()


async def test_timed_out_approval_never_executes() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer"),)), "ok")
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    await d.hitl.decide(paused.review_id, ReviewStatus.TIMED_OUT)
    await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert d.tools.calls == [] and "human.approval.timeout" in d.audit.types()


# --- mismatched permission and approval ---------------------------------------------------


async def test_approval_for_one_call_never_authorises_another() -> None:
    """Two HIGH calls in one turn: the approval of the first never runs the second."""
    calls = (
        tool_call("wire_transfer", "call-1", amount="1"),
        tool_call("wire_transfer", "call-2", amount="9"),
    )
    d = await deployment(ModelReply(tool_calls=calls), "ok")
    first = await d.loop.start(d.request(), make_ctx(**USER))
    await d.hitl.decide(first.review_id, ReviewStatus.APPROVED)
    second = await d.loop.resume(first.run_id, first.review_id, make_ctx(**USER))
    assert second.status is LoopStatus.PENDING_REVIEW and second.review_id != first.review_id
    assert [c.call_id for c in d.tools.calls] == ["call-1"]


async def test_approval_digest_for_a_different_call_is_refused() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer", amount="100"),)), "ok")
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    decision = d.hitl._decisions[paused.review_id]
    from panasa_runtime_core.contracts import tool_call_digest

    other = tool_call_digest(tool_call("wire_transfer", amount="1000000"))
    d.hitl._decisions[paused.review_id] = decision.model_copy(update={"tool_call_digest": other})
    await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert d.tools.calls == [] and "human.approval.rejected" in d.audit.types()


async def test_unknown_review_is_refused_and_audited() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer"),)), "ok")
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    del d.hitl._decisions[paused.review_id]
    d.hitl._owners.pop(paused.review_id)
    with pytest.raises(ResumeRefusedError) as info:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert info.value.reason is ResumeRefusalReason.REVIEW_NOT_FOUND
    assert d.tools.calls == []


# --- revoked permission and approval ------------------------------------------------------


async def test_approval_withdrawn_before_resume_never_executes() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer"),)), "ok")
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    await d.hitl.decide(paused.review_id, ReviewStatus.REJECTED)  # reviewer withdraws
    await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert d.tools.calls == [] and "human.approval.rejected" in d.audit.types()


async def test_revoked_activation_blocks_a_paused_tool_call() -> None:
    """The customer revokes the run's definition activation while it waits for approval:
    the approved call never runs (P4-D8: resume fails safely)."""
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer"),)), "ok")
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    revoked_v1 = make_artifact(version=2, prompt={"system_prompt": "v2"})
    d.world.source.put(revoked_v1)
    d.world.activate(revoked_v1, approved_at=utc_now() - timedelta(hours=1))
    del d.world.activations.records[1]  # the customer revokes v1's activation
    from agent_harness.runtime import start_harness
    from tests.helpers import environment

    runtime_v2 = await start_harness(environment(revoked_v1), d.world.deps())
    loop_v2 = d.make_loop(runtime_v2)
    with pytest.raises(CheckpointError):
        await loop_v2.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert d.tools.calls == []


async def test_permission_removed_in_a_new_version_does_not_widen_or_narrow_a_paused_run() -> None:
    """P4-D8: a paused run stays bound to its original, still-activated definition; the
    newer definition never adds permissions to it."""
    v2 = make_artifact(version=2, prompt={"system_prompt": "v2"})  # no tools at all
    d = await deployment(ModelReply(tool_calls=(tool_call("wire_transfer"),)), "done")
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    d.world.source.put(v2)
    d.world.activate(v2, approved_at=utc_now() - timedelta(hours=1))
    from agent_harness.runtime import start_harness
    from tests.helpers import environment

    loop_v2 = d.make_loop(await start_harness(environment(v2), d.world.deps()))
    result = await loop_v2.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED
    assert [c.tool_name for c in d.tools.calls] == ["wire_transfer"]  # authorised by v1 only


def test_scripted_tools_record_calls() -> None:
    assert ScriptedTools().calls == []
