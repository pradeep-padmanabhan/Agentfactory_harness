"""Local synthetic ``ToolProvider`` (no network; synthetic results only).

Tools are registered per (tenant, agent): a call from any other tenant or agent, or for an
unregistered tool, is DENIED (default deny, R64). Authorization, argument validation, HITL
and audit stay in the Harness (correction 7) — this provider only executes what the
Harness has already allowed.
"""

from collections.abc import Callable, Mapping
from typing import Any

from panasa_runtime_core.contracts import (
    SecurityContext,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
)

Handler = Callable[[Mapping[str, Any]], Any]


def _lookup(arguments: Mapping[str, Any]) -> Any:
    return {"result": "synthetic lookup result", "query_length": len(str(arguments.get("q", "")))}


def _transfer(arguments: Mapping[str, Any]) -> Any:
    return {"status": "synthetic transfer recorded", "amount": arguments.get("amount")}


SYNTHETIC_TOOLS: Mapping[str, tuple[ToolDefinition, Handler]] = {
    "lookup": (ToolDefinition(name="lookup", description="Synthetic lookup"), _lookup),
    "wire_transfer": (
        ToolDefinition(name="wire_transfer", description="Synthetic transfer"),
        _transfer,
    ),
}


class LocalToolProvider:
    def __init__(
        self,
        tenant_id: str,
        agent_id: str,
        tools: Mapping[str, tuple[ToolDefinition, Handler]] = SYNTHETIC_TOOLS,
    ) -> None:
        self._owner = (tenant_id, agent_id)
        self._tools = dict(tools)
        self.executed: list[str] = []  # tool names only

    def _owned(self, security_context: SecurityContext) -> bool:
        return (security_context.tenant_id, security_context.agent_id) == self._owner

    async def list_tools(self, security_context: SecurityContext) -> list[ToolDefinition]:
        if not self._owned(security_context):
            return []
        return [definition for definition, _ in self._tools.values()]

    async def execute(self, call: ToolCall, security_context: SecurityContext) -> ToolResult:
        entry = self._tools.get(call.tool_name)
        if entry is None or not self._owned(security_context):
            return ToolResult(
                call_id=call.call_id, outcome=ToolOutcome.DENIED, reason_code="not_in_policy"
            )
        self.executed.append(call.tool_name)
        try:
            content = entry[1](call.arguments)
        except Exception:
            return ToolResult(
                call_id=call.call_id, outcome=ToolOutcome.ERROR, reason_code="tool_failed"
            )
        return ToolResult(call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content=content)
