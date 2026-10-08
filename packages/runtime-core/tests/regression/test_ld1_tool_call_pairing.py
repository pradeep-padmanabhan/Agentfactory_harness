"""LD-1 regression: tool calls and results are linked one-to-one by call_id.

Legacy defect (services/agent-runtime/orchestrator.py:216-225): after a tool call
the runtime sent ``{"role": "tool", "content": str(tool_results)}`` with no
``tool_call_id`` and Python ``str()`` content. The contracts make that state
unrepresentable. Provider message formatting itself is tested in Phase 5.
"""

import json
import random

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    ToolCall,
    ToolOutcome,
    ToolPairingError,
    ToolResult,
    validate_tool_result_pairing,
)


def _ok(call_id: str) -> ToolResult:
    return ToolResult(call_id=call_id, outcome=ToolOutcome.SUCCESS, content={"id": call_id})


def test_tool_call_without_call_id_rejected() -> None:
    with pytest.raises(ValidationError):
        ToolCall.model_validate({"tool_name": "lookup", "arguments": {}})


@pytest.mark.parametrize("call_id", ["", "   ", " padded "])
def test_tool_call_with_blank_call_id_rejected(call_id: str) -> None:
    with pytest.raises(ValidationError):
        ToolCall(call_id=call_id, tool_name="lookup")


def test_tool_result_without_call_id_rejected() -> None:
    with pytest.raises(ValidationError):
        ToolResult.model_validate({"outcome": "success", "content": "x"})


def test_legacy_json_string_arguments_rejected() -> None:
    # Legacy normalised tool calls to {"id", "name", "arguments": "<json string>"}.
    with pytest.raises(ValidationError):
        ToolCall.model_validate(
            {"call_id": "c1", "tool_name": "lookup", "arguments": '{"number": "123"}'}
        )


def test_legacy_flat_tool_call_shape_rejected() -> None:
    with pytest.raises(ValidationError):
        ToolCall.model_validate({"id": "c1", "name": "lookup", "arguments": {}})


def test_single_call_pairs() -> None:
    validate_tool_result_pairing([ToolCall(call_id="c1", tool_name="t")], [_ok("c1")])


def test_multiple_calls_pair_in_any_order() -> None:
    calls = [ToolCall(call_id=f"c{i}", tool_name="t") for i in range(3)]
    results = [_ok(f"c{i}") for i in range(3)]
    random.Random(7).shuffle(results)
    validate_tool_result_pairing(calls, results)


def test_missing_result_raises() -> None:
    calls = [ToolCall(call_id="c1", tool_name="t"), ToolCall(call_id="c2", tool_name="t")]
    with pytest.raises(ToolPairingError, match="no result"):
        validate_tool_result_pairing(calls, [_ok("c1")])


def test_extra_result_for_unknown_call_raises() -> None:
    with pytest.raises(ToolPairingError, match="unknown"):
        validate_tool_result_pairing(
            [ToolCall(call_id="c1", tool_name="t")], [_ok("c1"), _ok("c9")]
        )


def test_duplicate_call_ids_raise() -> None:
    calls = [ToolCall(call_id="c1", tool_name="t"), ToolCall(call_id="c1", tool_name="t")]
    with pytest.raises(ToolPairingError, match="duplicate"):
        validate_tool_result_pairing(calls, [_ok("c1")])


def test_two_results_for_one_call_raise() -> None:
    with pytest.raises(ToolPairingError, match="multiple results"):
        validate_tool_result_pairing(
            [ToolCall(call_id="c1", tool_name="t")], [_ok("c1"), _ok("c1")]
        )


def test_result_content_is_json_not_python_repr() -> None:
    result = ToolResult(
        call_id="c1",
        outcome=ToolOutcome.SUCCESS,
        content={"name": "ACME Ltd", "active": True, "officers": None},
    )
    dumped = result.model_dump(mode="json")
    encoded = json.dumps(dumped["content"])
    assert json.loads(encoded) == {"name": "ACME Ltd", "active": True, "officers": None}
    assert "True" not in encoded and "None" not in encoded  # i.e. not str(dict)


def test_non_json_content_rejected() -> None:
    with pytest.raises(ValidationError):
        ToolResult(call_id="c1", outcome=ToolOutcome.SUCCESS, content={1, 2})  # type: ignore[arg-type]
