"""Local synthetic ``ToolProvider`` (no network; synthetic results only).

Tools are registered per (tenant, agent): a call from any other tenant or agent, or for an
unregistered tool, is DENIED (default deny, R64). Authorization, argument validation, HITL
and audit stay in the Harness (correction 7) — this provider only executes what the
Harness has already allowed.
"""

import json
import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from panasa_runtime_core.contracts import (
    SecurityContext,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
)
from panasa_runtime_core.contracts.tool_idempotency import (
    AdapterIdentity,
    LookupResult,
    ToolNotExecutedError,
    ToolOperation,
    ToolRejectedError,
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


# --- draft.16: a key-honouring fake EXTERNAL system (development and test only) ---------

ENV_EXTERNAL: Final = "PANASA_LOCAL_EXTERNAL_SYSTEM"
"""``1`` selects ``KeyedLocalToolProvider``: a synthetic ``pay`` tool behind a fake external
system kept in ``<data dir>/external_system.json`` (it survives process crashes, so a
restarted runtime meets the same external state). Development/test and local only."""
ENV_EXTERNAL_SCRIPT: Final = "PANASA_LOCAL_EXTERNAL_SCRIPT"
"""Comma-separated steps consumed per request: ``ok``, ``lost_ack`` (applied, then no
answer), ``timeout`` (not applied, no answer), ``reject``, ``not_executed``."""
LOCAL_KEYED_ADAPTER: Final = AdapterIdentity(adapter_id="local-keyed-fake", adapter_version="1.0.0")


class ExternalSystemFile:
    """Applies an operation at most once per idempotency key; a duplicate returns the
    original result. Requests without a key are applied every time."""

    def __init__(self, path: Path, script: Sequence[str] = ()) -> None:
        self.path = path
        if not path.exists():
            self._save({"received": [], "applied": {}, "effects": [], "script": list(script)})

    def _load(self) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads(self.path.read_text(encoding="utf-8"))
        return loaded

    def _save(self, state: Mapping[str, Any]) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state), encoding="utf-8")
        os.replace(tmp, self.path)

    def state(self) -> dict[str, Any]:
        return self._load()

    def handle(self, call: ToolCall, key: str | None) -> ToolResult:
        state = self._load()
        state["received"].append([key, call.tool_name, call.call_id])
        step = state["script"].pop(0) if state["script"] else "ok"
        if step == "not_executed":
            self._save(state)
            raise ToolNotExecutedError()
        if step == "reject":
            self._save(state)
            raise ToolRejectedError()
        if step == "timeout":
            self._save(state)
            raise TimeoutError("no response")
        if key is not None and key in state["applied"]:
            self._save(state)
            return ToolResult(
                call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content=state["applied"][key]
            )
        content = {"receipt": f"r-{len(state['effects']) + 1}"}
        state["effects"].append(call.call_id)
        if key is not None:
            state["applied"][key] = content
        self._save(state)
        if step == "lost_ack":
            raise TimeoutError("applied, acknowledgement lost")
        return ToolResult(call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content=content)


class KeyedLocalToolProvider(LocalToolProvider):
    """``IdempotentToolProvider`` over ``ExternalSystemFile`` (test adapter identity)."""

    def __init__(self, tenant_id: str, agent_id: str, external: ExternalSystemFile) -> None:
        tools = {
            **SYNTHETIC_TOOLS,
            "pay": (ToolDefinition(name="pay", description="Synthetic payment"), _transfer),
        }
        super().__init__(tenant_id, agent_id, tools)
        self.external = external

    def adapter_identity(self) -> AdapterIdentity:
        return LOCAL_KEYED_ADAPTER

    async def execute(self, call: ToolCall, security_context: SecurityContext) -> ToolResult:
        if call.tool_name != "pay":
            return await super().execute(call, security_context)
        if not self._owned(security_context):
            return ToolResult(
                call_id=call.call_id, outcome=ToolOutcome.DENIED, reason_code="not_in_policy"
            )
        self.executed.append(call.tool_name)
        return self.external.handle(call, None)

    async def execute_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> ToolResult:
        if not self._owned(security_context) or call.tool_name != "pay":
            return ToolResult(
                call_id=call.call_id, outcome=ToolOutcome.DENIED, reason_code="not_in_policy"
            )
        self.executed.append(call.tool_name)
        return self.external.handle(call, operation.idempotency_key)

    async def lookup_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> LookupResult:
        if not self._owned(security_context):
            return LookupResult(status="unknown", authoritative=False, evidence_code="denied")
        found = operation.idempotency_key in self.external.state()["applied"]
        return LookupResult(
            status="executed" if found else "not_executed",
            authoritative=True,
            evidence_code="found_by_key" if found else "absent_by_key",
        )


def local_tools(settings: Any, env: Mapping[str, str]) -> LocalToolProvider:
    tenant, agent = env.get("TENANT_ID", ""), env.get("AGENT_ID", "")
    if env.get(ENV_EXTERNAL) != "1":
        return LocalToolProvider(tenant, agent)
    if (
        env.get("RUNTIME_ENVIRONMENT") not in ("development", "test")
        or env.get("PANASA_DEPLOYMENT_TARGET") != "local"
    ):
        raise ValueError("the fake external system is development/test-only and local-only")
    script = [s.strip() for s in env.get(ENV_EXTERNAL_SCRIPT, "").split(",") if s.strip()]
    external = ExternalSystemFile(Path(settings.data_dir) / "external_system.json", script)
    return KeyedLocalToolProvider(tenant, agent, external)
