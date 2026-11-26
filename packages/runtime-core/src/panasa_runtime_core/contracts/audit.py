"""Audit-event contract (D6, R30, R61).

Event types match the legacy runtime's strings exactly
(services/agent-runtime). Events are content-free: ids, enums and bounded
scalar attributes only. Prompts, responses, tool payloads, raw user ids and
secret values can never be attached.
"""

from enum import StrEnum
from typing import Annotated, Final, Protocol, runtime_checkable

from pydantic import (
    AwareDatetime,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    StringConstraints,
    field_validator,
)

from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    Frozen,
    Identifier,
    PrincipalId,
    RequestId,
    TenantId,
)


class AuditEventType(StrEnum):
    AUTH_FAILED = "auth.failed"
    AUTH_TENANT_MISMATCH = "auth.tenant_mismatch"
    RATE_LIMIT_EXCEEDED = "rate_limit.exceeded"
    BUDGET_EXCEEDED = "budget.exceeded"
    AGENT_INVOKED = "agent.invoked"
    AGENT_CONFIG_INTEGRITY_FAILED = "agent.config_integrity_failed"
    GUARDRAIL_INPUT_BLOCKED = "guardrail.input_blocked"
    GUARDRAIL_OUTPUT_BLOCKED = "guardrail.output_blocked"
    TOOL_INVOKED = "tool.invoked"
    TOOL_FAILED = "tool.failed"
    TOOL_DENIED = "tool.denied"
    HUMAN_APPROVAL_REQUESTED = "human.approval.requested"
    HUMAN_APPROVAL_GRANTED = "human.approval.granted"
    HUMAN_APPROVAL_REJECTED = "human.approval.rejected"
    HUMAN_APPROVAL_TIMEOUT = "human.approval.timeout"
    SUBJECT_DELEGATED = "subject.delegated"
    """New (LD-3): a service principal asserted an end-user subject."""
    TOOL_MIGRATION_EXCEPTION_USED = "tool.migration_exception_used"
    """New (draft.4, D4-Q1b): a time-limited migration exception authorized a tool operation."""
    ACTIVATION_REFUSED = "agent.activation_refused"
    """New (draft.4, §5): activation-record verification refused start-up (reason code only)."""
    GUARDRAIL_CONTEXT_BLOCKED = "guardrail.context_blocked"
    """New (draft.8, C8-3): memory, retrieved or tool-result content blocked before the model."""
    GUARDRAIL_EXCEPTION_USED = "guardrail.exception_used"
    """New (draft.8, C8-7): a legacy agent ran without a guardrail policy under an approved,
    unexpired customer exception."""
    RUN_RESUME_REFUSED = "run.resume_refused"
    """New (draft.7, C4A-3): a paused run was not resumed. Attributes: reason code, run id,
    definition version, key-version state/number. Never the subject or its binding."""
    RUN_RECOVERED = "run.recovered"
    """New (F-3T, 2026-11-12, additive): a crashed STANDARD run was classified for automatic
    recovery. Result SUCCESS (continued, cases A/C) or DENIED (left to reconciliation, cases
    B/D). Attributes: recovery case, reason code, replayed call count, definition version,
    recovered_by. Codes only."""
    SUBJECT_KEY_REVOKED = "subject_key.revoked"
    """New (draft.6, G4): the customer explicitly revoked a subject-binding key version.
    Paused runs bound under it can no longer resume (fail closed)."""
    SUBJECT_KEY_ROTATED = "subject_key.rotated"
    """New (draft.10, X10-4): a new subject-key version became current. Version numbers and
    generation only; never key material."""
    QUOTA_RECONCILIATION_DEFERRED = "quota.reconciliation.deferred"
    """New (draft.10, X10-4): reconciliation failed after retries; the hold is kept and the
    usage recorded for replay. Ids and counters only."""
    QUOTA_RECONCILIATION_REPLAYED = "quota.reconciliation.replayed"
    """New (draft.10, X10-4): an operator replayed a pending reconciliation."""
    QUOTA_CONTRACT_VIOLATION = "quota.contract_violation"
    """New (draft.10, X10-4): a quota provider answered outside its contract (e.g. an untyped
    reconciliation reply); the runtime failed closed."""
    ACTIVATION_SIGNED = "agent.activation_signed"
    """New (Phase 4A.5-1): the customer approval system signed an activation record with a
    customer KMS key. Attributes: activation id, version, key id. Never the signature or the
    record payload."""
    ACTIVATION_RECORDED = "agent.activation_recorded"
    """New (Phase 4A.5-1): a signed activation was written to the customer activation store
    and became the current activation of its version. Attributes: activation id, version,
    generation, superseded activation id."""
    ACTIVATION_REVOKED = "agent.activation_revoked"
    """New (Phase 4A.5-1): an activation was irreversibly revoked. Attributes: activation id,
    version, generation, reason code."""
    DELEGATION_REQUESTED = "agent.delegation.requested"
    """draft.11: a parent issued a delegation. Attributes: delegation key, specialist pin,
    lineage ids. Never the input or output."""
    DELEGATION_RECEIVED = "agent.delegation.received"
    """draft.11: a specialist accepted a verified delegation (child side)."""
    DELEGATION_COMPLETED = "agent.delegation.completed"
    DELEGATION_PENDING = "agent.delegation.pending"
    DELEGATION_DENIED = "agent.delegation.denied"
    """draft.11: refused (by the specialist or the parent); attribute ``reason_code``."""
    DELEGATION_LIMIT_EXCEEDED = "agent.delegation.limit_exceeded"
    DELEGATION_CANCELLED = "agent.delegation.cancelled"
    SPECIALIST_WAIT_OPENED = "agent.specialist_wait.opened"
    SPECIALIST_WAIT_SETTLED = "agent.specialist_wait.settled"
    SPECIALIST_WAIT_EXPIRED = "agent.specialist_wait.expired"
    ORCHESTRATION_ROUTED = "agent.orchestration.routed"
    """draft.12: an orchestrator's routing decision. Attributes: strategy, selected agent
    ids, reason code (rule index, no_route, llm, round_robin cursor). Never the input."""
    ORCHESTRATION_RECOVERED = "agent.orchestration.recovered"
    ORCHESTRATION_MODEL_ATTEMPT_CHARGED = "agent.orchestration.model_attempt_charged"
    TOOL_OUTCOME_RECONCILED = "tool.outcome_reconciled"
    """New (D16F F7.2, additive): a ``started`` tool attempt whose owner's finish write was
    lost was settled from the run's saved execution evidence, which proved the exact attempt
    (operation id, attempt number, owner-token digest) and its definite outcome. Ids and
    codes only. Never an execution: nothing is sent."""
    KB_RETRIEVAL = "kb.retrieval"
    """draft.15: a knowledge-base retrieval for a run (kb id, evidence status, counts and
    chunk references only; never content)."""
    """draft.13 (D12-6): a parent model attempt interrupted by a crash, charged in full."""
    """draft.12: a crashed orchestrator run was continued from its last checkpoint."""


class AuditResult(StrEnum):
    SUCCESS = "success"
    ERROR = "error"
    DENIED = "denied"
    ALLOWED = "allowed"
    PENDING = "pending"


MAX_ATTRIBUTES: Final = 32

DENIED_ATTRIBUTE_PARTS: Final = frozenset(
    {
        "prompt",
        "response",
        "message",
        "content",
        "arguments",
        "payload",
        "secret",
        "token",
        "password",
        "credential",
        "credentials",
        "email",
        "phone",
    }
)
"""Attribute-key words that indicate content or secrets. Matched per ``_``-part."""

DENIED_ATTRIBUTE_PHRASES: Final = frozenset({"api_key", "user_id", "subject_binding"})
"""Multi-word phrases rejected anywhere in a key (e.g. raw ``user_id``; use a
keyed hash attribute such as ``subject_hash`` instead). Per-run subject bindings stay in
checkpoints only and are never audit attributes (R4-5)."""

AttributeKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
AttributeValue = StrictBool | StrictInt | StrictFloat | Annotated[StrictStr, Field(max_length=256)]


class AuditEvent(CoreModel):
    event_id: Identifier
    timestamp: AwareDatetime
    tenant_id: TenantId
    agent_id: AgentId
    event_type: AuditEventType
    principal_id: PrincipalId
    action: Annotated[str, StringConstraints(min_length=1, max_length=128, pattern=r"^\S+$")]
    resource: Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=r"^\S+$")]
    result: AuditResult
    request_id: RequestId | None = None
    source_ip: Annotated[str, StringConstraints(max_length=64)] | None = None
    attributes: Annotated[dict[AttributeKey, AttributeValue], Frozen] = Field(
        default_factory=dict, max_length=MAX_ATTRIBUTES
    )

    @field_validator("attributes")
    @classmethod
    def _reject_content_keys(cls, value: dict[str, AttributeValue]) -> dict[str, AttributeValue]:
        for key in value:
            parts = set(key.split("_"))
            if parts & DENIED_ATTRIBUTE_PARTS or any(p in key for p in DENIED_ATTRIBUTE_PHRASES):
                raise ValueError(f"audit attribute key '{key}' may carry content or secrets")
        return value


@runtime_checkable
class AuditSink(Protocol):
    async def write(self, event: AuditEvent) -> None:
        """Best-effort durable write; must never raise into the request path."""
        ...


# --- D16F F7.2 (additive): mandatory execution audit vs best-effort telemetry -------------


class AuditDurability(StrEnum):
    """How a runtime must treat the write of an audit event (D16F F7.2, P0-1)."""

    MANDATORY = "mandatory"
    """Execution audit: a response is released only if every mandatory event of the request
    was committed (F72-D5); a failed mandatory write is never silent."""
    INFORMATIONAL = "informational"
    """Best effort: a lost event never changes the request's outcome."""


MANDATORY_AUDIT_EVENTS: Final[frozenset[AuditEventType]] = frozenset(
    {
        AuditEventType.AGENT_INVOKED,
        AuditEventType.TOOL_INVOKED,
        AuditEventType.TOOL_FAILED,
        AuditEventType.TOOL_DENIED,
        AuditEventType.TOOL_OUTCOME_RECONCILED,
        AuditEventType.HUMAN_APPROVAL_REQUESTED,
        AuditEventType.HUMAN_APPROVAL_GRANTED,
        AuditEventType.HUMAN_APPROVAL_REJECTED,
        AuditEventType.HUMAN_APPROVAL_TIMEOUT,
        AuditEventType.RUN_RESUME_REFUSED,
        AuditEventType.RUN_RECOVERED,
        AuditEventType.GUARDRAIL_INPUT_BLOCKED,
        AuditEventType.GUARDRAIL_OUTPUT_BLOCKED,
        AuditEventType.GUARDRAIL_CONTEXT_BLOCKED,
        AuditEventType.GUARDRAIL_EXCEPTION_USED,
        AuditEventType.TOOL_MIGRATION_EXCEPTION_USED,
        AuditEventType.DELEGATION_REQUESTED,
        AuditEventType.DELEGATION_RECEIVED,
        AuditEventType.DELEGATION_COMPLETED,
        AuditEventType.DELEGATION_PENDING,
        AuditEventType.DELEGATION_DENIED,
        AuditEventType.DELEGATION_LIMIT_EXCEEDED,
        AuditEventType.DELEGATION_CANCELLED,
        AuditEventType.SPECIALIST_WAIT_OPENED,
        AuditEventType.SPECIALIST_WAIT_SETTLED,
        AuditEventType.SPECIALIST_WAIT_EXPIRED,
        AuditEventType.ORCHESTRATION_ROUTED,
        AuditEventType.ORCHESTRATION_RECOVERED,
    }
)
"""Events that record what a run did (execution audit). Everything else (retrieval
statistics, model-attempt charging, quota bookkeeping, rate-limit refusals of requests that
never ran) stays best effort."""


def audit_durability(event_type: AuditEventType) -> AuditDurability:
    return (
        AuditDurability.MANDATORY
        if event_type in MANDATORY_AUDIT_EVENTS
        else AuditDurability.INFORMATIONAL
    )


class AuditUnavailableError(ConnectionError):
    """A required audit write was NOT confirmed committed (D16F F7.2). Carries a code only.
    Raised by ``RequiredAuditSink.write_required``; never by ``AuditSink.write``."""

    def __init__(self, code: str = "audit_unavailable") -> None:
        super().__init__(code)
        self.code = code


@runtime_checkable
class RequiredAuditSink(Protocol):
    """Optional capability of an ``AuditSink`` (D16F F7.2, additive). ``write`` keeps its
    best-effort contract unchanged; ``write_required`` returns only after the event is
    durably committed (deduplicated by ``event_id``, so a retry never adds a second record)
    and raises ``AuditUnavailableError`` otherwise. No persistence is claimed while the
    store itself is unavailable."""

    async def write_required(self, event: AuditEvent) -> None: ...
