"""DT-31 / I-8: trusted runtime objects never reach model prompts, tool arguments or
serialized execution payloads."""

import copy
import pickle
from typing import Any

import pytest
from panasa_runtime_core.contracts import ToolCall
from panasa_runtime_core.testing.builders import make_ctx

from agent_harness.errors import RuntimeObjectLeakError
from agent_harness.isolation import Boundary, ensure_boundary_safe, is_trusted_runtime_object
from agent_harness.key_ring import SecretStoreKeyRing
from agent_harness.runtime import HarnessRuntime, start_harness
from tests.helpers import World, environment, registry

BOUNDARIES = list(Boundary)


async def _runtime_objects() -> dict[str, object]:
    world = World()
    world.activate(world.artifact)
    runtime = await start_harness(environment(world.artifact), world.deps())
    capabilities = runtime.resolve_capabilities(registry())
    ctx = await runtime.step_context(make_ctx(), capabilities)
    return {
        "harness_runtime": runtime,
        "step_context": ctx,
        "subject_binder": ctx.subject_binder,
        "key_ring": runtime._ring,
        "security_context": ctx.security_context,
        "capabilities": capabilities,
        "verified_definition": ctx.definition,
        "verified_activation": ctx.definition.activation,
        "verifier": world.deps().verifier,
    }


@pytest.mark.parametrize("boundary", BOUNDARIES)
async def test_every_trusted_object_is_refused_directly_and_nested(boundary: Boundary) -> None:
    for name, obj in (await _runtime_objects()).items():
        for wrapped in (
            obj,
            [obj],
            {"messages": [{"role": "user", "content": "hi", "extra": obj}]},
            ({"deep": [[[obj]]]},),
        ):
            with pytest.raises(RuntimeObjectLeakError):
                ensure_boundary_safe(wrapped, boundary=boundary)
        if name != "harness_runtime":
            assert is_trusted_runtime_object(obj), name


@pytest.mark.parametrize("boundary", BOUNDARIES)
async def test_values_derived_from_runtime_state_are_refused(boundary: Boundary) -> None:
    objects = await _runtime_objects()
    ctx: Any = objects["step_context"]
    binding = ctx.subject_binder.bind(ctx.security_context, "run-1")
    for leaked in (
        {"note": f"binding={binding}"},
        {"subject_binding": "anything"},
        {"Security_Context": {}},
        {"key_ring": None},
        {"payload": b"\x00" * 32},  # raw bytes (e.g. key material) are never plain JSON
        {"n": float("nan")},
        {1: "non-string key"},
    ):
        with pytest.raises(RuntimeObjectLeakError):
            ensure_boundary_safe(leaked, boundary=boundary)


def test_plain_json_passes_as_a_fresh_copy() -> None:
    call = ToolCall(call_id="call-1", tool_name="lookup", arguments={"q": "x", "n": [1, 2.5, None]})
    value = {"messages": [{"role": "user", "content": "hello"}], "args": call.arguments, "ok": True}
    safe = ensure_boundary_safe(value, boundary=Boundary.TOOL_ARGUMENTS)
    assert safe == {
        "messages": [{"role": "user", "content": "hello"}],
        "args": {"q": "x", "n": [1, 2.5, None]},
        "ok": True,
    }
    assert type(safe["args"]) is dict and safe["args"] is not call.arguments  # type: ignore[index]


def test_str_subclasses_are_flattened_and_odd_numbers_refused() -> None:
    class Sneaky(str):
        secret = "hidden"

    safe = ensure_boundary_safe({"t": Sneaky("text")}, boundary=Boundary.MODEL_PROMPT)
    assert type(safe["t"]) is str  # type: ignore[index]
    from enum import IntEnum

    class Level(IntEnum):
        A = 1

    with pytest.raises(RuntimeObjectLeakError):
        ensure_boundary_safe({"level": Level.A}, boundary=Boundary.MODEL_PROMPT)


def test_size_and_depth_are_bounded() -> None:
    deep: Any = "x"
    for _ in range(40):
        deep = [deep]
    with pytest.raises(RuntimeObjectLeakError, match="too_deep"):
        ensure_boundary_safe(deep, boundary=Boundary.EXECUTION_PAYLOAD)
    with pytest.raises(RuntimeObjectLeakError, match="too_large"):
        ensure_boundary_safe(list(range(30_000)), boundary=Boundary.EXECUTION_PAYLOAD)


async def test_runtime_handles_cannot_be_serialised_or_shown() -> None:
    objects = await _runtime_objects()
    for name in ("harness_runtime", "step_context", "subject_binder", "key_ring", "verifier"):
        obj = objects[name]
        for operation in (pickle.dumps, copy.copy, copy.deepcopy):
            with pytest.raises(TypeError):
                operation(obj)
        text = repr(obj)
        assert "user-1" not in text and "\\x" not in text and "BEGIN" not in text, name
    runtime = objects["harness_runtime"]
    assert isinstance(runtime, HarnessRuntime) and isinstance(
        objects["key_ring"], SecretStoreKeyRing
    )
    with pytest.raises(TypeError, match="start_harness"):
        HarnessRuntime(
            object(),
            config=runtime._config,  # type: ignore[union-attr]
            definition=runtime.definition,  # type: ignore[union-attr]
            deps=runtime._deps,  # type: ignore[union-attr]
            ring=runtime._ring,  # type: ignore[union-attr]
            binder=runtime._binder,  # type: ignore[union-attr]
            lifetimes=runtime.lifetimes,  # type: ignore[union-attr]
        )
