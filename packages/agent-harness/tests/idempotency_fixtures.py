"""Doubles for the draft.16 tool idempotency tests (plan revision 3).

``KeyHonouringSystem`` is a fake EXTERNAL system: it applies an operation at most once per
idempotency key (returning the original result for a duplicate, refusing a concurrent
in-flight duplicate) and can be scripted to lose acknowledgements. ``KeyedTools`` is the
tool adapter in front of it (``IdempotentToolProvider``). ``InMemoryBusinessGuard`` mirrors
the PostgreSQL guard's rules for Harness-level tests."""

import asyncio
from datetime import datetime, timedelta
from typing import Any, Literal

from panasa_runtime_core.contracts import (
    ReviewStatus,
    SecurityContext,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
)
from panasa_runtime_core.contracts.tool_idempotency import (
    AdapterIdentity,
    DuplicateApprovalRequest,
    LookupResult,
    ToolNotExecutedError,
    ToolOperation,
    ToolRejectedError,
    tool_arguments_digest,
)
from panasa_runtime_core.testing.builders import capability_record, capability_ref, policy

from tests.helpers import make_artifact
from tests.loop_fixtures import TOOL_SCHEMA

Step = Literal["ok", "lost_ack", "timeout", "reject", "not_executed", "hang"]


class KeyHonouringSystem:
    def __init__(self, script: list[Step] | None = None) -> None:
        self.script = list(script or [])
        self.received: list[tuple[str | None, str]] = []  # (key, tool) in arrival order
        self.applied: dict[str, dict[str, Any]] = {}  # key -> original result
        self.effects: list[str] = []  # one entry per APPLIED effect (call id)
        self.in_flight: set[str] = set()

    def _next(self) -> Step:
        return self.script.pop(0) if self.script else "ok"

    async def handle(self, call: ToolCall, key: str | None) -> ToolResult:
        self.received.append((key, call.tool_name))
        step = self._next()
        if step == "not_executed":
            raise ToolNotExecutedError()
        if step == "reject":
            raise ToolRejectedError()
        if step == "timeout":
            raise TimeoutError("no response")  # never applied
        if key is not None and key in self.in_flight:
            raise ToolRejectedError()  # rejects_in_progress
        if key is not None and key in self.applied:
            return ToolResult(
                call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content=self.applied[key]
            )
        if step == "hang":
            if key is not None:
                self.in_flight.add(key)
            await asyncio.sleep(3600)
        content = {"receipt": f"r-{len(self.effects) + 1}"}
        self.effects.append(call.call_id)
        if key is not None:
            self.applied[key] = content
        if step == "lost_ack":
            raise TimeoutError("applied, acknowledgement lost")
        return ToolResult(call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content=content)


class KeyedTools:
    def __init__(
        self,
        system: KeyHonouringSystem,
        adapter: AdapterIdentity | None = None,
    ) -> None:
        self.system = system
        self.adapter = adapter or AdapterIdentity(
            adapter_id="local-keyed-fake", adapter_version="1.0.0"
        )
        self.calls: list[ToolCall] = []
        self.operations: list[ToolOperation] = []

    def adapter_identity(self) -> AdapterIdentity:
        return self.adapter

    async def list_tools(self, security_context: Any) -> list[ToolDefinition]:
        return [ToolDefinition(name=n) for n in ("pay", "lookup")]

    async def execute(self, call: ToolCall, security_context: Any) -> ToolResult:
        self.calls.append(call)
        return await self.system.handle(call, None)

    async def execute_operation(
        self, call: ToolCall, security_context: Any, operation: ToolOperation
    ) -> ToolResult:
        self.calls.append(call)
        self.operations.append(operation)
        return await self.system.handle(call, operation.idempotency_key)

    async def lookup_operation(
        self, call: ToolCall, security_context: Any, operation: ToolOperation
    ) -> LookupResult:
        found = operation.idempotency_key in self.system.applied
        return LookupResult(
            status="executed" if found else "not_executed",
            authoritative=True,
            evidence_code="found_by_key" if found else "absent",
        )


class PlainTools(KeyedTools):
    """The same external system behind an adapter WITHOUT the protocol."""

    adapter_identity = None  # type: ignore[assignment]
    execute_operation = None  # type: ignore[assignment]
    lookup_operation = None  # type: ignore[assignment]


def keyed_artifact(
    *,
    idempotency: str | None = "keyed",
    risk: str = "LOW",
    retry_count: int = 3,
    timeout_ms: int = 1000,
    business_dedupe: dict[str, Any] | None = None,
    **record_overrides: Any,
) -> Any:
    """A definition whose ``pay`` operation is keyed under an approved capability (or
    ``NONE`` with ``idempotency=None``), plus a plain ``lookup``."""
    pay_binding = {
        "tool_name": "pay",
        "executor_type": "http",
        "executor_ref": "panasa-agent-a-tool-pay",
        "timeout_ms": timeout_ms,
        "retry_count": retry_count,
        "input_schema": {
            "type": "object",
            "properties": {"invoice": {"type": "string"}, "amount": {"type": "number"}},
        },
    }
    pay = policy("pay", risk)
    record = None
    if idempotency is not None:
        record = capability_record(idempotency=idempotency, **record_overrides)
        pay["operations"][0]["idempotency"] = idempotency
        pay["operations"][0]["idempotency_capability"] = capability_ref(record)
    if business_dedupe is not None:
        pay["operations"][0]["business_dedupe"] = business_dedupe
    return make_artifact(
        capabilities={
            "tools": {
                "bindings": [
                    pay_binding,
                    {
                        "tool_name": "lookup",
                        "executor_type": "http",
                        "executor_ref": "lk",
                        "input_schema": TOOL_SCHEMA,
                    },
                ],
                "policies": [pay, policy("lookup")],
                "idempotency_capabilities": [record] if record is not None else [],
            },
            "hitl": {"enabled": True, "timeout_hours": 24},
        }
    )


class InMemoryBusinessGuard:
    """TEST ONLY: the PostgreSQL guard's rules (claim, durable single-use approvals)."""

    def __init__(self, hitl: Any) -> None:
        self.hitl = hitl
        self.rows: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
        self.approvals: dict[str, dict[str, Any]] = {}
        self.settled: list[tuple[str, str, str]] = []

    def _first(self, sc: SecurityContext, scope: str, cls: str, ref: str) -> Any:
        return self.rows.get((sc.tenant_id, scope, cls, ref, ""))

    async def claim(
        self,
        security_context: SecurityContext,
        *,
        reference: str,
        scope_agent: str,
        operation_class: str,
        run_id: str,
        call_id: str,
        window_s: int,
    ) -> Literal["claimed", "duplicate"]:
        key = (security_context.tenant_id, scope_agent, operation_class, reference, "")
        row = self.rows.get(key)
        if row is None or row["state"] == "not_executed":
            self.rows[key] = {"run": run_id, "call": call_id, "state": "claimed"}
            return "claimed"
        if (row["run"], row["call"]) == (run_id, call_id):
            return "claimed"
        return "duplicate"

    async def consume_duplicate_approval(
        self, security_context: SecurityContext, request: DuplicateApprovalRequest
    ) -> bool:
        decision = await self.hitl.get_decision(request.review_id, security_context)
        if decision.status is not ReviewStatus.APPROVED:
            return False
        call = request.call
        binding = (
            security_context.tenant_id,
            request.provider,
            request.operation,
            request.business_reference,
            request.arguments_digest,
        )
        if request.arguments_digest != tool_arguments_digest(call.tool_name, call.arguments):
            return False
        approval = self.approvals.setdefault(
            request.review_id, {"binding": binding, "consumed": None}
        )
        if approval["binding"] != binding:
            return False
        if approval["consumed"] == (request.run_id, call.call_id):
            return True
        if approval["consumed"] is not None:
            return False
        approval["consumed"] = (request.run_id, call.call_id)
        key = (
            security_context.tenant_id,
            request.scope_agent,
            request.operation_class,
            request.business_reference,
            request.review_id,
        )
        self.rows[key] = {"run": request.run_id, "call": call.call_id, "state": "claimed"}
        return True

    async def settle(
        self,
        security_context: SecurityContext,
        *,
        run_id: str,
        call_id: str,
        state: Literal["executed", "not_executed", "unknown"],
    ) -> None:
        self.settled.append((run_id, call_id, state))
        for row in self.rows.values():
            if (row["run"], row["call"]) == (run_id, call_id) and row["state"] == "claimed":
                row["state"] = state


class MovableClock:
    """Database time for the in-memory journal; tests move it forward."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)
