"""P2-R1 SEC-F01 — run-time tool-argument semantics in the Agent Harness.

Definition validation (runtime-core) is the primary control; these tests prove the
Harness enforces D-F01-1/2/4 independently, as defence in depth, and that an
``additionalProperties: true`` schema is honoured only behind a reviewed
``unrestricted_arguments`` policy on a LOW-risk operation.
"""

import json
from typing import Any

import pytest
from panasa_runtime_core.testing.builders import NOW, make_ctx, policy, tool_binding

from agent_harness.arguments import ArgumentCheck, check_tool_arguments
from agent_harness.loop import ModelReply
from tests.helpers import make_artifact
from tests.loop_fixtures import deployment, tool_call

OPEN = {"type": "object", "properties": {}, "additionalProperties": True}
MARKER = {
    "reason": "free-form search filters, reviewed",
    "authored_by_ref": "author-1",
    "approved_by_ref": "approver-2",
    "approved_at": NOW.isoformat(),
}

# --- D-F01-1: absent / empty schema is never "accept anything" -------------------------


@pytest.mark.parametrize("schema", [None, {}])
@pytest.mark.parametrize("arguments", [{}, {"q": "x"}, {"anything": {"nested": 1}}])
def test_absent_or_empty_schema_is_invalid(schema: Any, arguments: dict[str, Any]) -> None:
    assert check_tool_arguments(arguments, schema) is ArgumentCheck.INVALID


def test_empty_schema_is_invalid_even_with_the_unrestricted_flag() -> None:
    assert check_tool_arguments({"q": "x"}, {}, unrestricted_allowed=True) is ArgumentCheck.INVALID


# --- D-F01-2: closed by default at every nesting level ---------------------------------


def test_top_level_object_is_closed_by_default() -> None:
    schema = {"type": "object", "properties": {"q": {"type": "string"}}}
    assert check_tool_arguments({"q": "x"}, schema) is ArgumentCheck.VALID
    assert check_tool_arguments({"q": "x", "extra": 1}, schema) is ArgumentCheck.INVALID


def test_nested_object_is_closed_by_default() -> None:
    schema = {
        "type": "object",
        "properties": {"filter": {"type": "object", "properties": {"k": {"type": "string"}}}},
        "additionalProperties": False,
    }
    assert check_tool_arguments({"filter": {"k": "v"}}, schema) is ArgumentCheck.VALID
    assert check_tool_arguments({"filter": {"k": "v", "x": 1}}, schema) is ArgumentCheck.INVALID


def test_object_inside_array_items_is_closed_by_default() -> None:
    schema = {
        "type": "object",
        "properties": {
            "rows": {"type": "array", "items": {"type": "object", "properties": {"id": {}}}}
        },
        "additionalProperties": False,
    }
    assert check_tool_arguments({"rows": [{"id": 1}]}, schema) is ArgumentCheck.VALID
    assert check_tool_arguments({"rows": [{"id": 1, "x": 2}]}, schema) is ArgumentCheck.INVALID


# --- additionalProperties: true needs the reviewed marker ------------------------------


def test_open_schema_without_marker_is_unsupported() -> None:
    assert check_tool_arguments({"a": 1}, OPEN) is ArgumentCheck.UNSUPPORTED_SCHEMA


def test_open_schema_with_marker_accepts_extra_properties() -> None:
    assert check_tool_arguments({"a": 1}, OPEN, unrestricted_allowed=True) is ArgumentCheck.VALID


def test_nested_open_schema_without_marker_is_unsupported() -> None:
    schema = {
        "type": "object",
        "properties": {"f": {"type": "object", "additionalProperties": True}},
        "additionalProperties": False,
    }
    assert check_tool_arguments({"f": {"x": 1}}, schema) is ArgumentCheck.UNSUPPORTED_SCHEMA


# --- D-F01-4: malformed keywords fail closed -------------------------------------------


@pytest.mark.parametrize("required", ["q", [1], {"q": True}])
def test_malformed_required_is_unsupported(required: Any) -> None:
    schema = {"type": "object", "properties": {"q": {}}, "required": required}
    assert check_tool_arguments({"q": "x"}, schema) is ArgumentCheck.UNSUPPORTED_SCHEMA


def test_required_still_enforced() -> None:
    schema = {"type": "object", "properties": {"q": {}}, "required": ["q"]}
    assert check_tool_arguments({}, schema) is ArgumentCheck.INVALID


# --- loop-level: the original S-001 attack and the reviewed exception ------------------


async def test_extra_argument_is_never_executed_with_a_closed_schema() -> None:
    schema = {"type": "object", "properties": {"q": {"type": "string"}}}
    artifact = make_artifact(
        capabilities={
            "tools": {
                "bindings": [tool_binding("lookup", input_schema=schema)],
                "policies": [policy("lookup", "LOW")],
            }
        }
    )
    call = tool_call("lookup", q="x", admin_override=True)
    d = await deployment(ModelReply(tool_calls=(call,)), "done", artifact=artifact)
    await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert d.tools.calls == []
    tool_message = json.loads(d.model.requests[1])["messages"][-1]
    assert tool_message["content"] == "invalid_tool_arguments"


async def test_reviewed_unrestricted_low_risk_tool_executes_free_form_arguments() -> None:
    artifact = make_artifact(
        capabilities={
            "tools": {
                "bindings": [
                    tool_binding("lookup", input_schema=OPEN, unrestricted_arguments=MARKER)
                ],
                "policies": [policy("lookup", "LOW")],
            }
        }
    )
    call = tool_call("lookup", anything="goes", n=3)
    d = await deployment(ModelReply(tool_calls=(call,)), "done", artifact=artifact)
    await d.loop.start(d.request(), make_ctx())  # type: ignore[union-attr]
    assert [c.call_id for c in d.tools.calls] == ["call-1"]
