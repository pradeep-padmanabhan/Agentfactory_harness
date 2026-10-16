"""A4: LOCAL_MOCK end to end for a SINGLE agent with ``PANASA_ENGINE=langgraph``, through
the real Harness (``compose_harness``) and the local providers. No AWS environment, network
or AWS SDK; HITL pause and resume across separate runner "processes" go through Panasa
checkpoints only."""

import builtins
import sys
from pathlib import Path
from typing import Any

import pytest
from agent_harness.loop import LoopStatus
from panasa_providers_local.runner import LocalRunner, write_example

from panasa_langgraph_adapter import LangGraphEngine, LangGraphEngineFactory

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


def _env(data: Path) -> dict[str, str]:
    return {
        "RUNTIME_ENVIRONMENT": "development",
        "PANASA_DEPLOYMENT_TARGET": "local",
        "PANASA_MODEL_MODE": "mock",
        "PANASA_LOCAL_DATA_DIR": str(data),
        "PANASA_MODEL_CATALOG_FILE": str(data / "catalog.json"),
        "PANASA_ENGINE": "langgraph",
    }


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "local"
    write_example(data, data / "catalog.json")
    return data


async def test_runner_uses_the_langgraph_engine(data_dir: Path) -> None:
    runner = await LocalRunner.start(_env(data_dir))
    assert isinstance(runner.composed.loop._engine_factory, LangGraphEngineFactory)
    engine = runner.composed.loop._engine(
        runner.composed.runtime.resolve_capabilities(runner.composed.registry)
    )
    assert isinstance(engine, LangGraphEngine)


async def test_plain_answer_and_tool_round_trip(data_dir: Path, no_network: list[str]) -> None:
    runner = await LocalRunner.start(_env(data_dir))
    answer = await runner.run("What is the status of order 42?")
    assert answer.status is LoopStatus.COMPLETED
    assert answer.response == "mock answer (31 characters received)"
    tool = await runner.run('#tool lookup {"q": "order 42"}')
    assert tool.status is LoopStatus.COMPLETED
    assert runner.providers.tools.executed == ["lookup"]
    assert no_network == []
    assert not {m.split(".")[0] for m in sys.modules} & set(_BLOCKED)


async def test_hitl_pause_and_resume_across_processes(data_dir: Path) -> None:
    first = await LocalRunner.start(_env(data_dir))
    paused = await first.run('#tool wire_transfer {"amount": 10}')
    assert paused.status is LoopStatus.PENDING_REVIEW and paused.review_id
    assert first.providers.tools.executed == []
    reviewer = await LocalRunner.start(_env(data_dir))
    assert await reviewer.decide(paused.review_id, approve=True)
    resumer = await LocalRunner.start(_env(data_dir))  # a fresh process: Panasa state only
    done = await resumer.resume(paused.run_id, paused.review_id)
    assert done.status is LoopStatus.COMPLETED
    assert resumer.providers.tools.executed == ["wire_transfer"]
    again = await LocalRunner.start(_env(data_dir))
    with pytest.raises(Exception):  # noqa: B017 - single claim: a second resume is refused
        await again.resume(paused.run_id, paused.review_id)
    assert again.providers.tools.executed == []
