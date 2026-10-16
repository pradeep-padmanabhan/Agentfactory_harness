"""LOCAL_MOCK orchestrator end to end: one orchestrator (H-6 controlled test activation)
and pinned specialists, each a SEPARATE local runtime (own data directory, database,
subject keys and audit log). Durable SQLite run tree, waits and cursor. No AWS
environment, SDK, credentials or network (conftest refuses any outbound connection)."""

import builtins
import sys
from pathlib import Path
from typing import Any

import pytest
from agent_harness.errors import HarnessStartupError
from agent_harness.loop import LoopStatus

from panasa_providers_local.orchestra_testing import (
    ORCHESTRATOR,
    LocalOrchestra,
    ProcessCrash,
)

_BLOCKED = ("panasa_providers_aws", "boto3", "botocore", "langsmith")


@pytest.fixture(autouse=True)
def block_aws_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def guarded(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.split(".")[0] in _BLOCKED:
            raise ImportError(f"{name} is blocked in local orchestrator tests")
        return real_import(name, *args, **kwargs)

    for module in list(sys.modules):
        if module.split(".")[0] in _BLOCKED:
            monkeypatch.delitem(sys.modules, module)
    monkeypatch.setattr(builtins, "__import__", guarded)


def _types(events: list[dict[str, Any]], prefix: str) -> list[str]:
    return [e["event_type"] for e in events if e["event_type"].startswith(prefix)]


async def test_sequential_orchestration_end_to_end(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path).setup(["orders-local", "billing-local"])
    orchestrator = await o.start_orchestrator()
    result = await orchestrator.run("What is the status of order 42?")
    assert result.status is LoopStatus.COMPLETED
    text = str(result.response)
    assert "orders-local" in text and "billing-local" in text and "mock answer" in text
    assert [o.invoked("orders-local"), o.invoked("billing-local")] == [1, 1]
    parent = o.audit(ORCHESTRATOR)
    assert _types(parent, "agent.activation_recorded")  # the test activation is audited
    assert _types(parent, "agent.orchestration.routed")
    assert len(_types(parent, "agent.delegation.completed")) == 2
    for sid in ("orders-local", "billing-local"):
        child = o.audit(sid)
        assert _types(child, "agent.delegation") == [
            "agent.delegation.received",
            "agent.delegation.completed",
        ]
        received = next(e for e in child if e["event_type"] == "agent.delegation.received")
        assert received["attributes"]["root_run_id"] == result.run_id
    assert not {m.split(".")[0] for m in sys.modules} & set(_BLOCKED)


async def test_parallel_fan_out_end_to_end(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path).setup(
        ["a-local", "b-local", "c-local"], strategy="parallel", limits={"max_parallel": 2}
    )
    result = await (await o.start_orchestrator()).run("fan this out")
    assert result.status is LoopStatus.COMPLETED
    assert [o.invoked(s) for s in ("a-local", "b-local", "c-local")] == [1, 1, 1]


async def test_h6_refuses_without_the_test_activation(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path).setup(["orders-local"])
    with pytest.raises(HarnessStartupError):
        await o.start_orchestrator(PANASA_ORCHESTRATOR_TEST_ACTIVATION="")
    with pytest.raises(HarnessStartupError):
        await o.start_orchestrator(PANASA_ORCHESTRATOR_TEST_ACTIVATION="enabled")


async def test_parent_restart_recovers_without_re_executing(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path).setup(["orders-local", "billing-local"])
    first = await o.start_orchestrator()
    o.crash_after(1)  # orders executes; the parent process dies before it sees the reply
    with pytest.raises(ProcessCrash):
        await first.run("What is the status of order 42?")
    run_id = next(
        e["attributes"]["run_id"]
        for e in o.audit(ORCHESTRATOR)
        if e["event_type"] == "agent.orchestration.routed"
    )
    restarted = await o.start_orchestrator()  # a NEW process over the same durable data
    await o.start_specialist("orders-local")  # the specialist restarts too
    o.clock.advance(160)  # past the 150 s recovery lease, inside the 300 s tree deadline
    recovered = await restarted.loop.recover(run_id, await restarted.context())
    assert recovered.status is LoopStatus.COMPLETED
    assert str(recovered.response).count("mock answer") == 2  # orders' reply came from the ledger
    assert [o.invoked("orders-local"), o.invoked("billing-local")] == [1, 1]
    assert _types(o.audit(ORCHESTRATOR), "agent.orchestration.recovered")


async def test_forwarded_subject_requires_explicit_acceptance(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path).setup(["orders-local"], accept_subjects=False)
    result = await (await o.start_orchestrator()).run("What is the status of order 42?")
    assert "subject_not_accepted" in str(result.response)  # reported, never dropped
    assert o.invoked("orders-local") == 0


async def _crash_then_outage(o: LocalOrchestra, seconds: float) -> Any:
    first = await o.start_orchestrator()
    o.crash_after(1)
    with pytest.raises(ProcessCrash):
        await first.run("What is the status of order 42?")
    restarted = await o.start_orchestrator()
    o.clock.advance(seconds)
    run_id = next(
        e["attributes"]["run_id"]
        for e in o.audit(ORCHESTRATOR)
        if e["event_type"] == "agent.orchestration.routed"
    )
    return await restarted.loop.recover(run_id, await restarted.context())


async def test_finished_result_is_collected_after_the_tree_deadline(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path).setup(["orders-local"])
    recovered = await _crash_then_outage(o, 400)  # past the 300 s run-tree deadline
    assert recovered.status is LoopStatus.COMPLETED
    assert "mock answer" in str(recovered.response)  # collected by lookup, never lost
    assert o.invoked("orders-local") == 1  # and never re-executed


async def test_tree_deadline_refuses_new_stages_fail_closed(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path).setup(["orders-local", "billing-local"])
    recovered = await _crash_then_outage(o, 400)
    assert recovered.status is LoopStatus.FAILED
    assert recovered.error_code == "execution_limit_exceeded"
    assert o.invoked("billing-local") == 0  # no NEW work after the tree deadline
    assert o.invoked("orders-local") == 1
    refused = [
        e
        for e in o.audit(ORCHESTRATOR)
        if e["event_type"] == "agent.delegation.limit_exceeded"
        and e["attributes"].get("reason_code") == "deadline_passed"
    ]
    assert refused  # audited with the typed reason
