"""Panasa runtime contracts: framework-neutral Pydantic models and Protocols.

Capability packages implement these Protocols; the Harness depends only on them.
No LangGraph, LiteLLM or cloud SDK types may appear here.
"""

from panasa_runtime_core.contracts.audit import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    AuditSink,
)
from panasa_runtime_core.contracts.auth import AgentIdentity, Authenticator, Credentials
from panasa_runtime_core.contracts.common import CoreModel, FrozenDict, FrozenList, utc_now
from panasa_runtime_core.contracts.context import (
    ContentTrust,
    ContextProvider,
    ContextRequest,
    ContextSegment,
    ModelContext,
)
from panasa_runtime_core.contracts.evaluation import (
    EvaluationProvider,
    EvaluationRequest,
    EvaluationResult,
)
from panasa_runtime_core.contracts.execution import (
    ExecutionSettings,
    ExecutionState,
    ExecutionStatus,
)
from panasa_runtime_core.contracts.guardrails import (
    GuardrailAction,
    GuardrailDecision,
    GuardrailProvider,
    GuardrailRequest,
    GuardrailResponse,
    GuardrailStage,
)
from panasa_runtime_core.contracts.hitl import (
    HITLProvider,
    HITLRequest,
    PendingReview,
    ResumeOutcome,
    ResumeResult,
    ReviewDecision,
    ReviewKind,
    ReviewStatus,
    approved_call_matches,
    permits_execution,
)
from panasa_runtime_core.contracts.memory import (
    MemoryItem,
    MemoryKind,
    MemoryProvider,
    MemoryQuery,
    MemoryResult,
    MemoryScope,
    MemoryScopeError,
    MemoryWrite,
)
from panasa_runtime_core.contracts.planning import (
    ExecutionPlan,
    PlanningProvider,
    PlanningRequest,
    PlanStep,
)
from panasa_runtime_core.contracts.quota import (
    QuotaDecision,
    QuotaLimits,
    QuotaOutcome,
    QuotaProvider,
)
from panasa_runtime_core.contracts.rag import RAGProvider, RAGQuery, RetrievalResult, RetrievedChunk
from panasa_runtime_core.contracts.recovery import (
    FailureContext,
    RecoveryAction,
    RecoveryDecision,
    RecoveryProvider,
)
from panasa_runtime_core.contracts.requests import AgentRequest
from panasa_runtime_core.contracts.responses import (
    AgentResponse,
    ErrorInfo,
    PendingKind,
    PendingRun,
    RunStatus,
    Usage,
)
from panasa_runtime_core.contracts.security import (
    DelegationMode,
    PrincipalType,
    SecurityContext,
    Subject,
    SubjectSource,
)
from panasa_runtime_core.contracts.state import (
    Checkpoint,
    CheckpointConflictError,
    StateProvider,
)

# SubjectBinder (an adapter Protocol, not a capability) is imported from
# panasa_runtime_core.contracts.subject; the root exports capability Protocols only.
from panasa_runtime_core.contracts.subject import SubjectBinding, bindings_equal
from panasa_runtime_core.contracts.telemetry import CorrelationContext, SpanName, TelemetryProvider
from panasa_runtime_core.contracts.tools import (
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolPairingError,
    ToolProvider,
    ToolResult,
    tool_call_digest,
    validate_tool_result_pairing,
)

__all__ = [
    "AgentIdentity",
    "AgentRequest",
    "AgentResponse",
    "AuditEvent",
    "AuditEventType",
    "AuditResult",
    "AuditSink",
    "Authenticator",
    "Checkpoint",
    "CheckpointConflictError",
    "ContentTrust",
    "ContextProvider",
    "ContextRequest",
    "ContextSegment",
    "CoreModel",
    "CorrelationContext",
    "Credentials",
    "DelegationMode",
    "ErrorInfo",
    "EvaluationProvider",
    "EvaluationRequest",
    "EvaluationResult",
    "ExecutionPlan",
    "ExecutionSettings",
    "ExecutionState",
    "ExecutionStatus",
    "FailureContext",
    "FrozenDict",
    "FrozenList",
    "GuardrailAction",
    "GuardrailDecision",
    "GuardrailProvider",
    "GuardrailRequest",
    "GuardrailResponse",
    "GuardrailStage",
    "HITLProvider",
    "HITLRequest",
    "MemoryItem",
    "MemoryKind",
    "MemoryProvider",
    "MemoryQuery",
    "MemoryResult",
    "MemoryScope",
    "MemoryScopeError",
    "MemoryWrite",
    "ModelContext",
    "PendingKind",
    "PendingReview",
    "PendingRun",
    "PlanStep",
    "PlanningProvider",
    "PlanningRequest",
    "PrincipalType",
    "QuotaDecision",
    "QuotaLimits",
    "QuotaOutcome",
    "QuotaProvider",
    "RAGProvider",
    "RAGQuery",
    "RecoveryAction",
    "RecoveryDecision",
    "RecoveryProvider",
    "ResumeOutcome",
    "ResumeResult",
    "RetrievalResult",
    "RetrievedChunk",
    "ReviewDecision",
    "ReviewKind",
    "ReviewStatus",
    "RunStatus",
    "SecurityContext",
    "SpanName",
    "StateProvider",
    "Subject",
    "SubjectBinding",
    "SubjectSource",
    "TelemetryProvider",
    "ToolCall",
    "ToolDefinition",
    "ToolOutcome",
    "ToolPairingError",
    "ToolProvider",
    "ToolResult",
    "Usage",
    "approved_call_matches",
    "bindings_equal",
    "permits_execution",
    "tool_call_digest",
    "utc_now",
    "validate_tool_result_pairing",
]
