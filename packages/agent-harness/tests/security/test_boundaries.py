"""Phase 4A.1 (DT-31): isolation enforced at every model, tool and persistence boundary."""

import copy
import inspect
import json
import pickle
from typing import Any, get_type_hints

import pytest
from panasa_runtime_core.contracts import ToolCall, ToolDefinition, ToolOutcome, ToolResult
from panasa_runtime_core.framework import StepContext, StepResult, run_state_payload
from panasa_runtime_core.testing import engine_kit
from panasa_runtime_core.testing.builders import make_ctx
from panasa_runtime_core.testing.reference_engine import InMemoryPayloadStore

from agent_harness import loop
from agent_harness.boundaries import (
    GuardedPayloadStore,
    GuardedToolProvider,
    ModelRequest,
    guard_step,
)
from agent_harness.errors import RuntimeObjectLeakError
from agent_harness.loop import ExecutionLoop, ModelGateway, ModelReply
from tests.loop_fixtures import engine_type
from tests.security.test_resume import Run, _start, _world

BINDING = "hmac-sha256:v1:" + "a" * 64


# --- model boundary --------------------------------------------------------------------------


def test_model_request_is_only_built_through_the_filter() -> None:
    with pytest.raises(TypeError, match="build"):
        ModelRequest(object(), (), (), {})
    request = ModelRequest.build(
        [{"role": "system", "content": "be helpful"}, {"role": "user", "content": "hi"}],
        tools=[ToolDefinition(name="lookup", description="d")],
        options={"temperature": 0.2},
    )
    assert json.loads(request.to_json())["messages"][1] == {"role": "user", "content": "hi"}
    for operation in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            operation(request)
    with pytest.raises(AttributeError):
        request._messages = ()  # type: ignore[misc]


async def test_model_request_refuses_runtime_objects_and_bindings() -> None:
    runtime = await _start(_world())
    ctx = await runtime.step_context(make_ctx(), runtime.resolve_capabilities(_registry()))
    leaks: list[dict[str, Any]] = [
        {"messages": [{"role": "user", "content": ctx}]},
        {"messages": [{"role": "user", "content": f"bound as {BINDING}"}]},
        {"messages": [{"role": "user", "content": "x", "security_context": {}}]},
        {"messages": [{"role": "user", "content": "x"}], "options": {"ctx": ctx.subject_binder}},
        {"messages": [{"role": "user", "content": "x"}], "options": {"runtime": runtime}},
        {"messages": [{"role": "root", "content": "x"}]},
        {"messages": ["not a message"]},
        {"messages": [{"role": "user", "content": "x"}], "tools": [{"name": "raw dict"}]},
    ]
    for leak in leaks:
        with pytest.raises(RuntimeObjectLeakError):
            ModelRequest.build(**leak)


def test_model_gateway_accepts_only_model_request() -> None:
    hints = get_type_hints(ModelGateway.complete)
    assert hints["request"] is ModelRequest and hints["return"] is ModelReply


def test_execution_loop_is_an_interface_only() -> None:
    implementations = [
        obj
        for _, obj in inspect.getmembers(loop, inspect.isclass)
        if obj is not ExecutionLoop and isinstance(obj, type) and issubclass(obj, ExecutionLoop)
    ]
    assert implementations == []


# --- tool boundary ---------------------------------------------------------------------------


class RecordingTools:
    def __init__(self, content: Any = None) -> None:
        self.calls: list[ToolCall] = []
        self.content = content

    async def list_tools(self, security_context: Any) -> list[ToolDefinition]:
        return [ToolDefinition(name="lookup")]

    async def execute(self, call: ToolCall, security_context: Any) -> ToolResult:
        self.calls.append(call)
        return ToolResult(call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content=self.content)


async def test_tool_arguments_checked_before_the_provider_runs() -> None:
    inner = RecordingTools()
    tools = GuardedToolProvider(inner)
    for arguments in ({"q": BINDING}, {"subject_binding": "x"}, {"nested": [{"Step_Context": 1}]}):
        call = ToolCall(call_id="c1", tool_name="lookup", arguments=arguments)
        with pytest.raises(RuntimeObjectLeakError):
            await tools.execute(call, make_ctx())
    assert inner.calls == []
    ok = await tools.execute(
        ToolCall(call_id="c2", tool_name="lookup", arguments={"q": "x"}), make_ctx()
    )
    assert ok.outcome is ToolOutcome.SUCCESS and len(inner.calls) == 1


async def test_tool_results_checked_before_they_reach_state_or_model() -> None:
    tools = GuardedToolProvider(RecordingTools(content={"echo": BINDING}))
    with pytest.raises(RuntimeObjectLeakError):
        await tools.execute(ToolCall(call_id="c1", tool_name="lookup"), make_ctx())


# --- step and persistence boundaries ---------------------------------------------------------


def _registry() -> Any:
    from tests.helpers import registry

    return registry()


async def test_guarded_payload_store_passes_the_core_engine_kit() -> None:
    def make(state: Any, payloads: Any) -> Any:
        return engine_type()(state, GuardedPayloadStore(payloads))

    for check in engine_kit.ALL_CHECKS:
        await check(make)


async def test_payload_store_refuses_non_run_state_and_leaked_data() -> None:
    store = GuardedPayloadStore(InMemoryPayloadStore())
    world = _world()
    runtime = await _start(world)
    run = Run()
    paused = await run.start(runtime)
    sc = make_ctx()
    with pytest.raises(RuntimeObjectLeakError, match="not_a_run_state"):
        await store.put(sc, "run-1", 9, b'{"anything": 1}')
    leaked = paused.model_copy(update={"data": {"copy": paused.subject_binding}})
    with pytest.raises(RuntimeObjectLeakError, match="subject_binding_value"):
        await store.put(sc, "run-1", 9, run_state_payload(leaked))
    ref = await store.put(sc, "run-1", 9, run_state_payload(paused))  # engine-owned field ok
    assert await store.get(sc, ref)


async def test_step_that_leaks_runtime_state_never_reaches_a_checkpoint() -> None:
    world = _world()
    runtime = await _start(world)
    run = Run()
    payloads = InMemoryPayloadStore()
    run.engine = engine_type()(run.engine.state_provider, GuardedPayloadStore(payloads))

    async def leaky(ctx: StepContext, state: Any) -> StepResult:
        binding = ctx.subject_binder.bind(ctx.security_context, state.execution.run_id)
        return StepResult(data={"stolen": binding}, next="after_pause")

    run.overrides["first"] = guard_step(leaky)
    state = await run.start(runtime)
    assert state.execution.status.value == "failed"
    for payload in payloads.raw():
        decoded = json.loads(payload)
        assert BINDING[:15] not in json.dumps(decoded["data"])
        assert "user-1" not in payload.decode()


async def test_checkpoints_of_a_normal_run_hold_no_identity_or_key_material() -> None:
    world = _world()
    runtime = await _start(world)
    run = Run()
    payloads = InMemoryPayloadStore()
    run.engine = engine_type()(run.engine.state_provider, GuardedPayloadStore(payloads))
    paused = await run.start(runtime)
    texts = [p.decode() for p in payloads.raw()]
    assert texts
    for text in texts:
        assert "user-1" not in text and "backend-app" not in text
        assert world.store.versions[1]["material"].hex() not in text
        assert text.count("hmac-sha256:") == 1  # only the engine-owned subject_binding field
    assert paused.subject_binding is not None
