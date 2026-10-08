"""Tool contracts (00_AGENT_RUNTIME_CORE.md §6.1, R64, LD-1).

LD-1: every tool call carries a mandatory ``call_id`` and every result echoes
it, so tool results can be returned to a model as one correctly linked message
per call. Arguments are a parsed JSON object, never a raw string.
"""

from collections import Counter
from collections.abc import Sequence
from enum import StrEnum
from typing import Annotated, Protocol, Self, runtime_checkable

from pydantic import Field, JsonValue, StringConstraints, model_validator

from panasa_runtime_core.contracts.common import CoreModel, Identifier, ReasonCode, ReviewId
from panasa_runtime_core.contracts.security import SecurityContext

ToolName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]{1,128}$")]
ToolCallId = Identifier


class ToolDefinition(CoreModel):
    """Tool advertised to the model."""

    name: ToolName
    description: Annotated[str, StringConstraints(max_length=4096)] = ""
    input_schema: dict[str, JsonValue] = Field(default_factory=dict)


class ToolCall(CoreModel):
    call_id: ToolCallId
    tool_name: ToolName
    arguments: dict[str, JsonValue] = Field(default_factory=dict)


class ToolOutcome(StrEnum):
    SUCCESS = "success"
    ERROR = "error"
    DENIED = "denied"
    """Rejected by deterministic tool policy (R64 default deny)."""
    APPROVAL_REQUIRED = "approval_required"
    """HIGH/DESTRUCTIVE risk: paused for human approval (R64)."""


class ToolResult(CoreModel):
    call_id: ToolCallId
    outcome: ToolOutcome
    content: JsonValue = None
    reason_code: ReasonCode | None = None
    approval_review_id: ReviewId | None = None

    @model_validator(mode="after")
    def _check_outcome_fields(self) -> Self:
        if self.outcome in (ToolOutcome.DENIED, ToolOutcome.ERROR) and self.reason_code is None:
            raise ValueError(f"{self.outcome.value} requires reason_code")
        if (self.outcome is ToolOutcome.APPROVAL_REQUIRED) != (self.approval_review_id is not None):
            raise ValueError("approval_review_id is required for, and only for, APPROVAL_REQUIRED")
        if self.outcome is ToolOutcome.SUCCESS and self.reason_code is not None:
            raise ValueError("SUCCESS must not carry reason_code")
        return self


class ToolPairingError(ValueError):
    """Tool calls and tool results are not one-to-one by call_id."""


def validate_tool_result_pairing(calls: Sequence[ToolCall], results: Sequence[ToolResult]) -> None:
    """Raise ``ToolPairingError`` unless calls and results pair one-to-one by call_id.

    Order-independent. Detects duplicate call ids, missing results, extra
    results and results for unknown calls.
    """
    call_counts = Counter(call.call_id for call in calls)
    duplicates = sorted(cid for cid, count in call_counts.items() if count > 1)
    if duplicates:
        raise ToolPairingError(f"duplicate tool call ids: {duplicates}")
    result_counts = Counter(result.call_id for result in results)
    duplicate_results = sorted(cid for cid, count in result_counts.items() if count > 1)
    if duplicate_results:
        raise ToolPairingError(f"multiple results for tool call ids: {duplicate_results}")
    call_ids = set(call_counts)
    result_ids = set(result_counts)
    missing = sorted(call_ids - result_ids)
    unknown = sorted(result_ids - call_ids)
    if missing:
        raise ToolPairingError(f"no result for tool call ids: {missing}")
    if unknown:
        raise ToolPairingError(f"results for unknown tool call ids: {unknown}")


@runtime_checkable
class ToolProvider(Protocol):
    async def list_tools(self, security_context: SecurityContext) -> list[ToolDefinition]:
        """Tools this agent may advertise to the model for this caller."""
        ...

    async def execute(self, call: ToolCall, security_context: SecurityContext) -> ToolResult:
        """Execute one call. Policy denial and approval-required are outcomes, not exceptions.
        The result's call_id must equal ``call.call_id``."""
        ...
