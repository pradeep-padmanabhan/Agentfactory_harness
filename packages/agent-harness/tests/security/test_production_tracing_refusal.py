"""D16-C test-gate clarification: a PRODUCTION run on the LangGraph engine while LangSmith
tracing is switched on through the environment is REFUSED (fail closed) before any model
call, tool call or HITL review, and the refusal is recorded. This is the behaviour the
tracing-on Harness run classifies its failures against; it is asserted here directly so the
normal gate proves it rather than only describing it.

LangSmith is third-party SaaS tracing (customer-data egress, R30/R45). Refusing it does NOT
disable Panasa's own tracing and observability, which stay inside the customer environment.

Runs only on the LangGraph engine (the reference engine has no LangSmith integration)."""

import os

import pytest
from panasa_runtime_core.errors import ConfigurationError
from panasa_runtime_core.testing.builders import make_ctx

from agent_harness.loop import LoopStatus, ModelReply
from tests.loop_fixtures import deployment, tool_call

pytestmark = pytest.mark.skipif(
    os.environ.get("PANASA_TEST_ENGINE") != "langgraph",
    reason="LangSmith tracing exists only on the LangGraph engine",
)


@pytest.fixture
def tracing_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")


async def test_production_run_with_tracing_on_is_refused_before_any_model_call(
    tracing_on: None,
) -> None:
    d = await deployment("must never be sent")
    with pytest.raises(ConfigurationError, match="tracing must be disabled in production"):
        await d.loop.start(d.request(), make_ctx())
    assert d.model.requests == []  # nothing left the process, not even to the model
    assert d.tools.calls == []


async def test_production_tool_and_hitl_paths_are_refused_with_tracing_on(
    tracing_on: None,
) -> None:
    d = await deployment(
        ModelReply(tool_calls=(tool_call("lookup"),)),
        ModelReply(tool_calls=(tool_call("wire_transfer", amount=10),)),
    )
    with pytest.raises(ConfigurationError):
        await d.loop.start(d.request(), make_ctx())
    assert d.model.requests == [] and d.tools.calls == []  # no tool, so no review either


async def test_the_same_production_run_executes_once_tracing_is_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LANGSMITH_TRACING", "false")
    monkeypatch.delenv("LANGCHAIN_TRACING_V2", raising=False)
    d = await deployment("answer")
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    assert len(d.model.requests) == 1
