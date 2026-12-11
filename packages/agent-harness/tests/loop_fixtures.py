"""Deterministic doubles and a composed loop for the execution-loop tests."""

import asyncio
import os
from collections.abc import Callable, Mapping
from datetime import timedelta
from typing import Any

from panasa_runtime_core.contracts import (
    AuditEvent,
    ExecutionPlan,
    ExecutionSettings,
    GuardrailAction,
    GuardrailContextRequest,
    GuardrailDecision,
    GuardrailRequest,
    GuardrailResponse,
    GuardrailStage,
    PlanningRequest,
    PlanStep,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
    utc_now,
)
from panasa_runtime_core.registry import CapabilityName
from panasa_runtime_core.testing.builders import policy, tool_binding
from panasa_runtime_core.testing.reference_engine import InMemoryPayloadStore, ReferenceEngine
from panasa_runtime_core.testing.reference_fakes import (
    EnforcedDecisionAuthority,
    InMemoryHITLProvider,
    InMemoryMemoryProvider,
    InMemoryQuotaProvider,
    InMemoryRAGProvider,
    InMemoryStateProvider,
)

from agent_harness.boundaries import ModelRequest
from agent_harness.execution import HarnessExecutionLoop
from agent_harness.loop import LoopRequest, ModelReply
from agent_harness.runtime import HarnessRuntime, start_harness
from agent_harness.tool_journal import InMemoryToolJournal
from tests.helpers import Clock, World, environment, make_artifact, registry

TOOL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"q": {}, "n": {}, "amount": {}},
    "additionalProperties": False,
}
"""P2-R1 SEC-F01: explicit, closed argument schema for the fixture tools (an absent or
empty schema is refused for an allowed tool; extra keys are refused)."""


def engine_type() -> Any:
    """The engine every Harness test runs on: Core's reference engine by default, or the
    LangGraph adapter with ``PANASA_TEST_ENGINE=langgraph`` (Phase 6: the whole security
    suite runs on both). The Harness itself never imports the adapter."""
    selected = os.environ.get("PANASA_TEST_ENGINE", "reference")
    if selected == "langgraph":
        from panasa_langgraph_adapter.engine import LangGraphEngine

        return LangGraphEngine
    if selected != "reference":
        raise RuntimeError(f"unknown PANASA_TEST_ENGINE {selected!r}")
    return ReferenceEngine


class StandInEngineFactory:
    """Test stand-in for the approved production engine adapter (Phase 5 H-3). The
    Reference engine itself is never production-grade; production loops refuse it."""

    production_grade = True

    def __call__(self, state: Any, payloads: Any) -> Any:
        return engine_type()(state, payloads)


SETTINGS = ExecutionSettings(max_iterations=6, timeout_seconds=5.0)
ARTIFACT = make_artifact(
    capabilities={
        "tools": {
            "bindings": [
                tool_binding("lookup", input_schema=TOOL_SCHEMA, description="Look something up"),
                tool_binding("wire_transfer", input_schema=TOOL_SCHEMA, description="Move money"),
                tool_binding("purge", input_schema=TOOL_SCHEMA, description="Forbidden"),
            ],
            "policies": [
                policy("lookup", "LOW"),
                policy("wire_transfer", "HIGH"),
                policy("purge", "LOW", effect="deny"),
            ],
        },
        "hitl": {"enabled": True, "timeout_hours": 24},
    }
)


def tool_call(name: str = "lookup", call_id: str = "call-1", **arguments: Any) -> ToolCall:
    return ToolCall(call_id=call_id, tool_name=name, arguments=arguments or {"q": "x"})


class ScriptedModel:
    """Replies in order; a callable entry is called with the request; an exception entry is
    raised. Records every request exactly as sent."""

    def __init__(self, *replies: Any) -> None:
        self.replies = list(replies)
        self.requests: list[str] = []

    async def complete(self, request: ModelRequest) -> ModelReply:
        self.requests.append(request.to_json())
        if not self.replies:
            return ModelReply(text="done")
        reply = self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        if callable(reply):
            reply = reply(request)
        return reply if isinstance(reply, ModelReply) else ModelReply(text=str(reply))


class ScriptedTools:
    """Tool provider double: records calls; ``behaviour`` maps a tool name to content, an
    exception, or a callable returning a ToolResult."""

    def __init__(self, behaviour: Mapping[str, Any] | None = None) -> None:
        self.behaviour = dict(behaviour or {})
        self.calls: list[ToolCall] = []

    async def list_tools(self, security_context: Any) -> list[ToolDefinition]:
        return [ToolDefinition(name=n) for n in ("lookup", "wire_transfer", "purge")]

    async def execute(self, call: ToolCall, security_context: Any) -> ToolResult:
        self.calls.append(call)
        await asyncio.sleep(0)
        action = self.behaviour.get(call.tool_name, {"ok": True})
        if isinstance(action, BaseException):
            raise action
        if callable(action):
            return action(call)  # type: ignore[no-any-return]
        return ToolResult(call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content=action)


class RecordingAuditSink:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    async def write(self, event: AuditEvent) -> None:
        self.events.append(event)

    async def write_required(self, event: AuditEvent) -> None:
        if all(e.event_id != event.event_id for e in self.events):
            self.events.append(event)

    def types(self) -> list[str]:
        return [e.event_type.value for e in self.events]


class RecordingTelemetry:
    def __init__(self) -> None:
        self.spans: list[tuple[str, dict[str, Any]]] = []
        self.metrics: list[tuple[str, float, dict[str, Any]]] = []

    def start_span(self, name: str, attributes: Mapping[str, Any]) -> Any:
        from contextlib import nullcontext

        self.spans.append((name, dict(attributes)))
        return nullcontext()

    def record_metric(self, name: str, value: float, attributes: Mapping[str, Any]) -> None:
        self.metrics.append((name, value, dict(attributes)))


class ScriptedGuardrail:
    """Guardrail double. ``rules`` maps (stage, substring) -> action ("block", "transform:<text>",
    "raise"); default ALLOW. Records every request for inspection."""

    def __init__(self, rules: dict[tuple[str, str], str] | None = None) -> None:
        self.rules = dict(rules or {})
        self.requests: list[Any] = []

    def _decide(self, stage: GuardrailStage, text: str) -> GuardrailDecision:
        for (rule_stage, needle), action in self.rules.items():
            if rule_stage == stage.value and needle in text:
                if action == "raise":
                    raise RuntimeError("guardrail backend down")
                if action == "block":
                    return GuardrailDecision(
                        stage=stage, action=GuardrailAction.BLOCK, reason_code="policy_violation"
                    )
                if action.startswith("transform:"):
                    return GuardrailDecision(
                        stage=stage,
                        action=GuardrailAction.TRANSFORM,
                        transformed_text=action[len("transform:") :],
                    )
        return GuardrailDecision(stage=stage, action=GuardrailAction.ALLOW)

    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision:
        self.requests.append(request)
        return self._decide(GuardrailStage.INPUT, request.text)

    async def check_output(self, response: GuardrailResponse) -> GuardrailDecision:
        self.requests.append(response)
        return self._decide(GuardrailStage.OUTPUT, response.text)

    async def check_context(self, request: GuardrailContextRequest) -> GuardrailDecision:
        self.requests.append(request)
        return self._decide(GuardrailStage.CONTEXT, request.text)


class ScriptedPlanner:
    def __init__(self, *steps: tuple[str, str | None], fail: bool = False) -> None:
        self.steps = steps
        self.fail = fail
        self.requests: list[PlanningRequest] = []

    async def plan(self, request: PlanningRequest) -> ExecutionPlan:
        self.requests.append(request)
        if self.fail:
            raise RuntimeError("planner down")
        return ExecutionPlan(
            steps=tuple(
                PlanStep(step_id=f"s{i}", description=d, tool_name=t)
                for i, (d, t) in enumerate(self.steps, 1)
            )
        )


class RecordingRecovery:
    def __init__(self, *, fail: bool = False) -> None:
        self.entries: list[Any] = []
        self.fail = fail

    async def record(self, entry: Any) -> None:
        if self.fail:
            raise OSError("recovery store down")
        self.entries.append(entry)


class RecordingAlerts:
    def __init__(self) -> None:
        self.alerts: list[tuple[str, dict[str, Any]]] = []

    async def raise_alert(self, code: str, attributes: dict[str, Any]) -> None:
        self.alerts.append((code, attributes))


class Deployment:
    """One customer deployment with the loop composed over deterministic doubles."""

    def __init__(
        self,
        model: ScriptedModel,
        *,
        tools: ScriptedTools | None = None,
        hitl: Any = None,
        artifact: Any = ARTIFACT,
        settings: ExecutionSettings = SETTINGS,
        guardrails: ScriptedGuardrail | None = None,
        planner: ScriptedPlanner | None = None,
        without: tuple[CapabilityName, ...] = (),
        env: dict[str, str] | None = None,
        journal: Any = None,
        clock: Any = None,
        business_guard: Any = None,
    ) -> None:
        self.business_guard = business_guard
        self.guardrails = guardrails or ScriptedGuardrail()
        self.quota = InMemoryQuotaProvider()
        self.memory = InMemoryMemoryProvider()
        self.rag = InMemoryRAGProvider()
        self.planner = planner or ScriptedPlanner()
        self.recovery = RecordingRecovery()
        self.alerts = RecordingAlerts()
        self.journal = journal if journal is not None else InMemoryToolJournal()
        self.without = without
        self.env = dict(env or {})
        self.world = World(artifact, clock=clock if clock is not None else Clock(utc_now()))
        self.world.activate(artifact, approved_at=utc_now() - timedelta(hours=1))
        self.artifact = artifact
        self.model = model
        self.tools = tools or ScriptedTools()
        self.hitl = hitl or InMemoryHITLProvider()
        self.state = InMemoryStateProvider()
        self.payloads = InMemoryPayloadStore()
        self.audit = RecordingAuditSink()
        self.decision_enforcement = EnforcedDecisionAuthority()  # P2-R1 D-F25-1
        self.telemetry = RecordingTelemetry()
        self.settings = settings
        self.runtime: HarnessRuntime | None = None
        self.loop: HarnessExecutionLoop | None = None

    async def start_runtime(self) -> "Deployment":
        self.runtime = await start_harness(
            environment(self.artifact, **self.env), self.world.deps()
        )
        self.loop = self.make_loop(self.runtime)
        return self

    def make_loop(self, runtime: HarnessRuntime) -> HarnessExecutionLoop:
        providers: dict[CapabilityName, object] = {
            CapabilityName.TOOLS: self.tools,
            CapabilityName.HITL: self.hitl,
            CapabilityName.STATE: self.state,
            CapabilityName.AUDIT: self.audit,
            CapabilityName.TELEMETRY: self.telemetry,
            CapabilityName.GUARDRAILS: self.guardrails,
            CapabilityName.QUOTA: self.quota,
            CapabilityName.MEMORY: self.memory,
            CapabilityName.RAG: self.rag,
            CapabilityName.PLANNING: self.planner,
        }
        engine_factory: Callable[..., Any] = StandInEngineFactory()
        return HarnessExecutionLoop(
            runtime=runtime,
            registry=registry(providers=providers, without=self.without),
            engine_factory=engine_factory,
            payload_store=self.payloads,
            model=self.model,
            settings=self.settings,
            reconciliation_recovery=self.recovery,
            alerts=self.alerts,
            tool_journal=self.journal,
            business_guard=self.business_guard,
            decision_enforcement=self.decision_enforcement,
        )

    def request(self, message: str = "hello", **extra: Any) -> LoopRequest:
        return LoopRequest(session_id="session-1", message=message, **extra)


async def deployment(*replies: Any, **kw: Any) -> Deployment:
    return await Deployment(ScriptedModel(*replies), **kw).start_runtime()
