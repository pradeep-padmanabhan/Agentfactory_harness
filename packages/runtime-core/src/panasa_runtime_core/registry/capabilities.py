"""Capability names, their Protocols and security classification (00 §7, D6, Q1)."""

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from panasa_runtime_core.contracts import (
    AuditSink,
    Authenticator,
    ContextProvider,
    DelegationProvider,
    EvaluationProvider,
    GuardrailProvider,
    HITLProvider,
    MemoryProvider,
    PlanningProvider,
    QuotaProvider,
    RAGProvider,
    RecoveryProvider,
    StateProvider,
    TelemetryProvider,
    ToolProvider,
)


class CapabilityName(StrEnum):
    CONTEXT = "context"
    MEMORY = "memory"
    PLANNING = "planning"
    TOOLS = "tools"
    RAG = "rag"
    GUARDRAILS = "guardrails"
    RECOVERY = "recovery"
    STATE = "state"
    HITL = "hitl"
    EVALUATION = "evaluation"
    TELEMETRY = "telemetry"
    AUTHENTICATION = "authentication"
    QUOTA = "quota"
    AUDIT = "audit"
    DELEGATION = "delegation"
    """draft.11: REQUIRED for orchestrator definitions, DISABLED for standard agents."""


CAPABILITY_PROTOCOLS: Final[Mapping[CapabilityName, type]] = MappingProxyType(
    {
        CapabilityName.CONTEXT: ContextProvider,
        CapabilityName.MEMORY: MemoryProvider,
        CapabilityName.PLANNING: PlanningProvider,
        CapabilityName.TOOLS: ToolProvider,
        CapabilityName.RAG: RAGProvider,
        CapabilityName.GUARDRAILS: GuardrailProvider,
        CapabilityName.RECOVERY: RecoveryProvider,
        CapabilityName.STATE: StateProvider,
        CapabilityName.HITL: HITLProvider,
        CapabilityName.EVALUATION: EvaluationProvider,
        CapabilityName.TELEMETRY: TelemetryProvider,
        CapabilityName.AUTHENTICATION: Authenticator,
        CapabilityName.QUOTA: QuotaProvider,
        CapabilityName.AUDIT: AuditSink,
        CapabilityName.DELEGATION: DelegationProvider,
    }
)

SECURITY_CRITICAL: Final = frozenset(
    {
        CapabilityName.AUTHENTICATION,
        CapabilityName.GUARDRAILS,
        CapabilityName.QUOTA,
        CapabilityName.AUDIT,
        CapabilityName.HITL,
    }
)
"""Never satisfied by a NoOp or non-production provider in PRODUCTION (approved Q1)."""

ALWAYS_BOUND: Final = frozenset({CapabilityName.TELEMETRY})
"""Cannot be DISABLED; falls back to BasicTelemetryProvider (Phase 2 rule 8)."""


def start_order() -> tuple[CapabilityName, ...]:
    """Telemetry first, then security-critical, then the rest (enum order)."""
    rest = [c for c in CapabilityName if c is not CapabilityName.TELEMETRY]
    critical = [c for c in rest if c in SECURITY_CRITICAL]
    other = [c for c in rest if c not in SECURITY_CRITICAL]
    return (CapabilityName.TELEMETRY, *critical, *other)
