"""O-gates on LangGraph: the LOCAL_MOCK orchestrator scenario with ``PANASA_ENGINE=langgraph``
for EVERY process (orchestrator and specialists), each a separate local runtime with its own
data. LangGraph only schedules and routes: checkpoints, waits, budgets, HITL and
authorisation stay in Panasa stores and the Harness. Tracing is off; no AWS SDK; outbound
network refused (conftest)."""

import builtins
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from agent_harness.errors import HarnessStartupError
from agent_harness.loop import LoopStatus
from panasa_providers_local.orchestra_testing import ORCHESTRATOR, LocalOrchestra, ProcessCrash

from panasa_langgraph_adapter import LangGraphEngine
from tests.conftest import ATTEMPTS

# langsmith is NOT blocked: langchain-core imports it lazily during graph execution. Tracing
# is proven off by the absence of tracing variables and by zero outbound attempts.
_BLOCKED = ("panasa_providers_aws", "boto3", "botocore")


@pytest.fixture(autouse=True)
def block_aws_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def guarded(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.split(".")[0] in _BLOCKED:
            raise ImportError(f"{name} is blocked")
        return real_import(name, *args, **kwargs)

    for module in list(sys.modules):
        if module.split(".")[0] in _BLOCKED:
            monkeypatch.delitem(sys.modules, module)
    monkeypatch.setattr(builtins, "__import__", guarded)


def _routed_run(o: LocalOrchestra) -> str:
    return next(
        e["attributes"]["run_id"]
        for e in o.audit(ORCHESTRATOR)
        if e["event_type"] == "agent.orchestration.routed"
    )


async def test_orchestrator_and_specialists_run_on_langgraph(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path, engine="langgraph").setup(["orders-local", "billing-local"])
    orchestrator = await o.start_orchestrator()
    engine = orchestrator.loop._engine(
        orchestrator.runtime.resolve_capabilities(orchestrator.loop._registry)
    )
    assert isinstance(engine, LangGraphEngine)
    result = await orchestrator.run("What is the status of order 42?")
    assert result.status is LoopStatus.COMPLETED
    assert str(result.response).count("mock answer") == 2
    assert [o.invoked("orders-local"), o.invoked("billing-local")] == [1, 1]
    assert not ATTEMPTS
    assert not {m.split(".")[0] for m in sys.modules} & set(_BLOCKED)
    assert not any(k.startswith(("LANGSMITH_", "LANGCHAIN_")) for k in os.environ)


async def test_parallel_fan_out_on_langgraph(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path, engine="langgraph").setup(
        ["a-local", "b-local", "c-local"], strategy="parallel", limits={"max_parallel": 2}
    )
    result = await (await o.start_orchestrator()).run("fan this out")
    assert result.status is LoopStatus.COMPLETED
    assert [o.invoked(s) for s in ("a-local", "b-local", "c-local")] == [1, 1, 1]


async def test_h6_default_refusal_holds_on_langgraph(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path, engine="langgraph").setup(["orders-local"])
    with pytest.raises(HarnessStartupError):
        await o.start_orchestrator(PANASA_ORCHESTRATOR_TEST_ACTIVATION="")


@pytest.mark.virtual_time  # crash recovery: run deadline in virtual time
async def test_parent_restart_on_langgraph_never_re_executes(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path, engine="langgraph").setup(["orders-local", "billing-local"])
    first = await o.start_orchestrator()
    o.crash_after(1)
    with pytest.raises(ProcessCrash):
        await first.run("What is the status of order 42?")
    restarted = await o.start_orchestrator()  # a new process; LangGraph holds no state
    await o.start_specialist("orders-local")
    o.clock.advance(160)
    recovered = await restarted.loop.recover(_routed_run(o), await restarted.context())
    assert recovered.status is LoopStatus.COMPLETED
    assert [o.invoked("orders-local"), o.invoked("billing-local")] == [1, 1]
    assert not ATTEMPTS


@pytest.mark.virtual_time  # crash recovery: run deadline in virtual time
async def test_finished_result_collected_after_tree_deadline_on_langgraph(tmp_path: Path) -> None:
    o = await LocalOrchestra(tmp_path, engine="langgraph").setup(["orders-local"])
    first = await o.start_orchestrator()
    o.crash_after(1)
    with pytest.raises(ProcessCrash):
        await first.run("What is the status of order 42?")
    restarted = await o.start_orchestrator()
    o.clock.advance(400)
    recovered = await restarted.loop.recover(_routed_run(o), await restarted.context())
    assert recovered.status is LoopStatus.COMPLETED
    assert "mock answer" in str(recovered.response)
    assert o.invoked("orders-local") == 1
