import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import ToolCall, ToolDefinition, ToolOutcome, ToolResult


def test_tool_definition_valid() -> None:
    tool = ToolDefinition(
        name="companies_house.lookup",
        description="Look up a company",
        input_schema={"type": "object", "properties": {"number": {"type": "string"}}},
    )
    assert tool.name == "companies_house.lookup"


@pytest.mark.parametrize("name", ["", "has space", "slash/name", "x" * 129])
def test_tool_name_rejected(name: str) -> None:
    with pytest.raises(ValidationError):
        ToolDefinition(name=name)


def test_tool_call_arguments_must_be_object() -> None:
    assert ToolCall(call_id="c", tool_name="t", arguments={"a": 1}).arguments == {"a": 1}
    with pytest.raises(ValidationError):
        ToolCall(call_id="c", tool_name="t", arguments=["a"])  # type: ignore[arg-type]


def test_success_result() -> None:
    result = ToolResult(call_id="c", outcome=ToolOutcome.SUCCESS, content={"ok": True})
    assert result.content == {"ok": True}


def test_success_must_not_carry_reason() -> None:
    with pytest.raises(ValidationError):
        ToolResult(call_id="c", outcome=ToolOutcome.SUCCESS, reason_code="x")


@pytest.mark.parametrize("outcome", [ToolOutcome.DENIED, ToolOutcome.ERROR])
def test_denied_and_error_require_reason(outcome: ToolOutcome) -> None:
    with pytest.raises(ValidationError):
        ToolResult(call_id="c", outcome=outcome)
    assert ToolResult(call_id="c", outcome=outcome, reason_code="not_in_policy").reason_code


def test_approval_required_needs_review_id() -> None:
    with pytest.raises(ValidationError):
        ToolResult(call_id="c", outcome=ToolOutcome.APPROVAL_REQUIRED)
    result = ToolResult(
        call_id="c", outcome=ToolOutcome.APPROVAL_REQUIRED, approval_review_id="TAPR-1"
    )
    assert result.approval_review_id == "TAPR-1"


def test_review_id_only_for_approval_required() -> None:
    with pytest.raises(ValidationError):
        ToolResult(call_id="c", outcome=ToolOutcome.SUCCESS, approval_review_id="TAPR-1")


@pytest.mark.parametrize("reason", ["Has Spaces", "free text reason", "UPPER"])
def test_reason_code_must_be_machine_code(reason: str) -> None:
    with pytest.raises(ValidationError):
        ToolResult(call_id="c", outcome=ToolOutcome.DENIED, reason_code=reason)
