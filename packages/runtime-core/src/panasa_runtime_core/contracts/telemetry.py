"""Telemetry conventions (00 §16). Conventions only; implementation is Phase 6.

Telemetry is sanitised metadata: attributes are bounded scalars, never prompts,
responses, tool payloads or secrets (R30, R45).
"""

from collections.abc import Mapping
from contextlib import AbstractContextManager
from enum import StrEnum
from typing import Protocol, runtime_checkable

from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    Identifier,
    RunId,
    SessionId,
    TenantId,
    VersionLabel,
)

TelemetryValue = str | int | float | bool


class CorrelationContext(CoreModel):
    trace_id: Identifier
    run_id: RunId
    agent_id: AgentId
    agent_version: VersionLabel
    tenant_id: TenantId
    session_id: SessionId
    runtime_version: VersionLabel


class SpanName(StrEnum):
    AGENT_RUN = "agent.run"
    CONTEXT_BUILD = "context.build"
    MEMORY_SEARCH = "memory.search"
    PLANNING_PLAN = "planning.plan"
    RAG_RETRIEVE = "rag.retrieve"
    MODEL_CALL = "model.call"
    TOOL_EXECUTE = "tool.execute"
    GUARDRAIL_CHECK = "guardrail.check"
    RECOVERY_HANDLE = "recovery.handle"
    STATE_CHECKPOINT = "state.checkpoint"
    HITL_WAIT = "hitl.wait"
    EVALUATION_RUN = "evaluation.run"


@runtime_checkable
class TelemetryProvider(Protocol):
    """Synchronous by design (00 §6): span/metric calls must not block on I/O."""

    def start_span(
        self, name: str, attributes: Mapping[str, TelemetryValue]
    ) -> AbstractContextManager[object]: ...

    def record_metric(
        self, name: str, value: float, attributes: Mapping[str, TelemetryValue]
    ) -> None: ...
