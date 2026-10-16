"""Adapter controls (DT-29, P4-D9, L4): tracing suppressed, production refuses tracing,
no forbidden LangGraph or LangSmith features, no LangGraph persistence, JSON-only LangGraph
state carrying no identity, and no implicit retries."""

import ast
import itertools
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import langsmith.utils
import panasa_runtime_core
import pytest
from panasa_runtime_core.errors import ConfigurationError, InternalError
from panasa_runtime_core.framework import (
    END,
    EngineStatus,
    GraphSpec,
    RunState,
    StepContext,
    StepResult,
    Transition,
    run_state_from_payload,
)
from panasa_runtime_core.registry import RuntimeEnvironment
from panasa_runtime_core.testing import engine_kit
from panasa_runtime_core.testing.engine_kit import Harness

import panasa_langgraph_adapter
from panasa_langgraph_adapter import LangGraphEngine, engine
from panasa_langgraph_adapter.isolation import TRACING_VARIABLES, tracing_requested

SOURCE = Path(panasa_langgraph_adapter.__file__).parent
HOSTILE = {
    "LANGSMITH_TRACING": "true",
    "LANGCHAIN_TRACING_V2": "true",
    "LANGSMITH_ENDPOINT": "http://203.0.113.1:9",
    "LANGSMITH_API_KEY": "-".join(["test", "dummy", "value"]),
}


def _spec(*names: str) -> GraphSpec:
    transitions = [Transition(from_step=a, to=(b,)) for a, b in itertools.pairwise(names)]
    transitions.append(Transition(from_step=names[-1], to=(END,)))
    return GraphSpec(
        name="adapter-test", entry=names[0], steps=names, transitions=tuple(transitions)
    )


# --- tracing --------------------------------------------------------------------------


async def test_tracing_is_suppressed_even_when_the_environment_enables_it(
    monkeypatch: pytest.MonkeyPatch, no_network: list[str]
) -> None:
    for name, value in HOSTILE.items():
        monkeypatch.setenv(name, value)
    assert tracing_requested()
    seen: list[bool] = []

    async def probe(ctx: StepContext, state: RunState) -> StepResult:
        seen.append(bool(langsmith.utils.tracing_is_enabled()))
        return StepResult(data={"ok": True}, next=END)

    h = Harness(LangGraphEngine)
    outcome = await h.engine.run(
        _spec("only"),
        {"only": probe},
        h.initial("run-trace", entry="only"),
        await h.ctx(),
        engine_kit.SETTINGS,
    )
    assert outcome.status is EngineStatus.COMPLETED
    assert seen == [False]
    for check in engine_kit.ALL_CHECKS:  # the whole kit under a hostile environment
        await check(LangGraphEngine)
    assert no_network == []


def test_tracing_variables_are_recognised() -> None:
    assert not tracing_requested({})
    for name in TRACING_VARIABLES:
        assert tracing_requested({name: "TRUE"})
    assert not tracing_requested({"LANGSMITH_TRACING": "false"})


@pytest.mark.parametrize("environment", list(RuntimeEnvironment))
def test_production_refuses_to_run_while_tracing_is_enabled(
    environment: RuntimeEnvironment, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    ctx: Any = SimpleNamespace(
        capabilities=SimpleNamespace(report=SimpleNamespace(environment=environment))
    )
    if environment is RuntimeEnvironment.PRODUCTION:
        with pytest.raises(ConfigurationError):
            LangGraphEngine._refuse_tracing_in_production(ctx)
    else:
        LangGraphEngine._refuse_tracing_in_production(ctx)
    monkeypatch.setenv("LANGSMITH_TRACING", "false")
    LangGraphEngine._refuse_tracing_in_production(ctx)


# --- forbidden features ---------------------------------------------------------------

FORBIDDEN_MODULES = (
    "langgraph_sdk",
    "langgraph.pregel.remote",
    "langgraph.checkpoint",
    "langgraph.store",
    "langgraph.cache",
    "langgraph.func",
    "pickle",
    "dill",
    "agent_harness",  # L4: the adapter never depends on the Harness
    "panasa_runtime_core.testing",
)
FORBIDDEN_NAMES = {
    "interrupt",
    "Command",
    "RetryPolicy",
    "CachePolicy",
    "MemorySaver",
    "InMemorySaver",
    "RemoteGraph",
    "Client",
    "JsonPlusSerializer",
}


def _imports(path: Path) -> list[tuple[str, list[str]]]:
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found += [(a.name, []) for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append((node.module, [a.name for a in node.names]))
    return found


def _offenders(path: Path) -> list[str]:
    offenders = []
    for module, names in _imports(path):
        if any(module == m or module.startswith(m + ".") for m in FORBIDDEN_MODULES):
            offenders.append(f"{path.name}:{module}")
        if module.startswith("langsmith") and (
            path.name != "isolation.py" or module != "langsmith.run_helpers"
        ):
            offenders.append(f"{path.name}:{module}")
        offenders += [f"{path.name}:{module}.{n}" for n in names if n in FORBIDDEN_NAMES]
    return offenders


def test_adapter_source_uses_no_forbidden_module_or_feature() -> None:
    assert [o for path in SOURCE.rglob("*.py") for o in _offenders(path)] == []


def test_forbidden_import_scan_catches_violations(tmp_path: Path) -> None:
    bad = tmp_path / "bad.py"
    lines = [
        "import pickle",
        "from langgraph.types import interrupt, RetryPolicy",
        "from langgraph.checkpoint.memory import InMemorySaver",
        "from langsmith import Client",
        "from agent_harness.runtime import start_harness",
    ]
    bad.write_text("\n".join(lines) + "\n", encoding="utf-8")
    found = _offenders(bad)
    for expected in (
        "bad.py:pickle",
        "bad.py:langgraph.types.interrupt",
        "bad.py:langgraph.types.RetryPolicy",
        "bad.py:langgraph.checkpoint.memory",
        "bad.py:langsmith",
        "bad.py:agent_harness.runtime",
    ):
        assert expected in found


def test_core_and_harness_never_import_langgraph() -> None:
    import agent_harness  # test-only: the Harness is a dev dependency here

    for package in (panasa_runtime_core, agent_harness):
        root = Path(package.__file__).parent
        for path in root.rglob("*.py"):
            for module, _ in _imports(path):
                assert not module.startswith(("langgraph", "langsmith", "langchain")), path


# --- no LangGraph persistence, retries or identity in LangGraph state ------------------


def test_compiled_graph_has_no_persistence_cache_or_retry() -> None:
    async def node(state: Any) -> Any:
        return state

    graph = engine.compile_spec(_spec("first", "second"), lambda name: node)
    assert graph.checkpointer is None and graph.store is None and graph.cache is None
    for spec_node in graph.builder.nodes.values():
        assert spec_node.retry_policy is None and spec_node.cache_policy is None


async def test_langgraph_state_is_run_state_json_without_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[Any] = []
    original = engine.compile_spec

    def spying(spec: GraphSpec, factory: Any) -> Any:
        def wrapped(name: str) -> Any:
            inner = factory(name)

            async def node(state: Any) -> Any:
                seen.append(dict(state))
                return await inner(state)

            return node

        return original(spec, wrapped)

    monkeypatch.setattr(engine, "compile_spec", spying)
    h = Harness(LangGraphEngine)
    ctx = await h.ctx(subject_id="user-secret-1")
    spec, steps = engine_kit._pause_graph(h)
    await h.engine.run(spec, steps, h.initial("run-json"), ctx, engine_kit.SETTINGS)
    assert seen
    for state in seen:
        assert set(state) == {"run", "next"}
        assert isinstance(state["run"], str) and isinstance(state["next"], str)
        decoded = run_state_from_payload(state["run"].encode())
        assert decoded.execution.run_id == "run-json"
        text = json.dumps(state)
        assert "user-secret-1" not in text and ctx.security_context.principal_id not in text


async def test_a_failing_step_runs_exactly_once() -> None:
    calls: list[str] = []

    async def failing(ctx: StepContext, state: RunState) -> StepResult:
        calls.append("x")
        raise InternalError()

    h = Harness(LangGraphEngine)
    outcome = await h.engine.run(
        _spec("only"),
        {"only": failing},
        h.initial("run-once", entry="only"),
        await h.ctx(),
        engine_kit.SETTINGS,
    )
    assert outcome.status is EngineStatus.FAILED and calls == ["x"]
    stored = await h.state_provider.load("run-once", (await h.ctx()).security_context)
    assert stored.sequence >= 1  # failure checkpointed through Panasa, not LangGraph
