"""Phase 6 H-5 (review MGR-2): Harness-generated run ids and tenant/agent/run-bound ledger
references. Synthetic data only; no model, SDK or network."""

import json
from typing import Any

import pytest
from panasa_runtime_core.contracts import PrincipalType, ReviewStatus
from panasa_runtime_core.errors import DependencyUnavailableError
from panasa_runtime_core.testing.builders import make_ctx, policy, tool_binding

from agent_harness.errors import SubjectKeyStoreError
from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.run_identity import (
    RUN_ID_PATTERN,
    RUN_REF_PATTERN,
    ledger_run_ref,
    new_run_id,
)
from agent_harness.runtime import start_harness
from tests.helpers import environment, make_artifact
from tests.loop_fixtures import TOOL_SCHEMA, deployment, tool_call

JWT: dict[str, Any] = {"subject_id": "user-1", "principal_type": PrincipalType.JWT}
KEY = bytes(range(32))


def _artifact() -> Any:
    return make_artifact(
        capabilities={
            "tools": {
                "bindings": [
                    tool_binding("lookup", input_schema=TOOL_SCHEMA),
                    tool_binding("wire_transfer", input_schema=TOOL_SCHEMA),
                ],
                "policies": [policy("lookup", "LOW"), policy("wire_transfer", "HIGH")],
            },
            "hitl": {"enabled": True, "timeout_hours": 24},
        }
    )


def _refs(d: Any) -> list[str]:
    return [json.loads(r)["options"]["run_ref"] for r in d.model.requests]


# --- run ids ----------------------------------------------------------------------------


def test_run_ids_are_random_128_bit_and_unique() -> None:
    ids = {new_run_id() for _ in range(2000)}
    assert len(ids) == 2000
    assert all(RUN_ID_PATTERN.fullmatch(i) for i in ids)


async def test_every_run_gets_a_fresh_harness_generated_id() -> None:
    d = await deployment("a", "b", "c")
    results = [await d.loop.start(d.request(), make_ctx()) for _ in range(3)]  # type: ignore[union-attr]
    run_ids = [r.run_id for r in results]
    assert len(set(run_ids)) == 3 and all(RUN_ID_PATTERN.fullmatch(r) for r in run_ids)


# --- ledger references: binding and collisions -------------------------------------------


def test_reference_is_bound_to_tenant_agent_and_run() -> None:
    base = ledger_run_ref(KEY, 1, "tenant-a", "agent-a", "run-x")
    assert RUN_REF_PATTERN.fullmatch(base)
    assert base == ledger_run_ref(KEY, 1, "tenant-a", "agent-a", "run-x")  # stable
    others = {
        ledger_run_ref(KEY, 1, "tenant-b", "agent-a", "run-x"),  # cross-tenant
        ledger_run_ref(KEY, 1, "tenant-a", "agent-b", "run-x"),  # cross-agent
        ledger_run_ref(KEY, 1, "tenant-a", "agent-a", "run-y"),  # other run
        ledger_run_ref(bytes(32), 1, "tenant-a", "agent-a", "run-x"),  # other key
    }
    assert base not in others and len(others) == 4


def test_field_boundaries_cannot_be_shifted_to_collide() -> None:
    assert ledger_run_ref(KEY, 1, "ab", "c", "run") != ledger_run_ref(KEY, 1, "a", "bc", "run")
    assert ledger_run_ref(KEY, 1, "t", "a-b", "c") != ledger_run_ref(KEY, 1, "t", "a", "b-c")


def test_reference_is_domain_separated_from_subject_binding() -> None:
    import hashlib
    import hmac

    ref = ledger_run_ref(KEY, 1, "tenant-a", "agent-a", "run-x").rsplit("-", 1)[1]
    plain = hmac.new(KEY, b"tenant-a|agent-a|run-x", hashlib.sha256).hexdigest()
    assert ref != plain


@pytest.mark.parametrize("key", [b"", None])
def test_no_key_no_reference(key: Any) -> None:
    with pytest.raises((ValueError, TypeError)):
        ledger_run_ref(key, 1, "t", "a", "r")


async def test_the_runtime_binds_references_to_its_own_tenant_and_agent() -> None:
    d = await deployment("x")
    runtime = d.runtime
    assert runtime is not None
    same = runtime.ledger_run_ref("tenant-a", "agent-a", "run-x")
    assert same == runtime.ledger_run_ref("tenant-a", "agent-a", "run-x")
    assert same != runtime.ledger_run_ref("tenant-b", "agent-a", "run-x")
    assert same != runtime.ledger_run_ref("tenant-a", "agent-b", "run-x")


async def test_two_tenants_never_share_a_ledger_reference() -> None:
    a = await deployment("x")
    b = await deployment("y", artifact=make_artifact(tenant_id="tenant-b"))
    await a.loop.start(a.request(), make_ctx())  # type: ignore[union-attr]
    await b.loop.start(b.request(), make_ctx(tenant_id="tenant-b"))  # type: ignore[union-attr]
    assert set(_refs(a)).isdisjoint(_refs(b))


# --- persistence across calls, resume, restart and key rotation ---------------------------


async def test_one_reference_for_every_call_of_a_run() -> None:
    d = await deployment(ModelReply(tool_calls=(tool_call(),)), "done")
    result = await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    refs = _refs(d)
    assert len(refs) == 2 and len(set(refs)) == 1 and RUN_REF_PATTERN.fullmatch(refs[0])
    assert d.runtime is not None
    expected = d.runtime.ledger_run_ref("tenant-a", "agent-a", result.run_id)
    assert refs[0] == expected


async def test_reference_survives_resume_restart_and_key_rotation() -> None:
    d = await deployment(
        ModelReply(tool_calls=(tool_call("wire_transfer"),)), "done", artifact=_artifact()
    )
    paused = await d.loop.start(d.request(), make_ctx(**JWT))  # type: ignore[union-attr]
    assert paused.status is LoopStatus.PENDING_REVIEW
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    d.world.store.rotate()  # the customer rotates the subject key meanwhile
    restarted = d.make_loop(await start_harness(environment(d.artifact), d.world.deps()))
    done = await restarted.resume(paused.run_id, paused.review_id, make_ctx(**JWT))
    assert done.status is LoopStatus.COMPLETED and done.run_id == paused.run_id
    first, after_resume = _refs(d)
    assert first == after_resume  # identical despite restart and rotation
    assert first.startswith("lr1-v1-")


async def test_unavailable_key_store_refuses_new_runs() -> None:
    d = await deployment("x")
    d.world.store.fail_load = True
    d.world.store.fail_generation = True
    assert d.runtime is not None
    d.runtime._ring.invalidate()
    with pytest.raises((SubjectKeyStoreError, DependencyUnavailableError)):  # fail closed
        await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert d.model.requests == []


# --- contracts unchanged -------------------------------------------------------------------


async def test_audit_keeps_the_run_id_and_never_the_ledger_reference() -> None:
    d = await deployment("x")
    result = await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    [ref] = _refs(d)
    invoked = [e for e in d.audit.events if e.event_type.value == "agent.invoked"]
    assert invoked and invoked[0].attributes["run_id"] == result.run_id
    assert all(ref not in e.model_dump_json() for e in d.audit.events)
    assert all(ref not in json.dumps(m) for _, _, m in d.telemetry.metrics)


async def test_the_model_request_never_carries_the_plain_run_id() -> None:
    d = await deployment("x")
    result = await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert result.run_id not in d.model.requests[0]
