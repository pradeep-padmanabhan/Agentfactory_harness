"""Agent Definition v1: immutable, versioned, framework-neutral agent configuration.

Decisions applied (DECISIONS_AND_CONFLICTS.md, approved 2026-10-08):
- D2: role is ``standard | orchestrator``; retired legacy types are normalised with
  exactly the legacy control plane's table.
- D3: the definition is delivered as a pinned, verified artifact (``artifact.py``).
- D4: legacy configurations are projected by ``legacy_adapter.py``.
- LD-3: delegated identity defaults to DISABLED and is never enabled for new agents
  without an explicit origin.

No secret values appear anywhere in a definition; credentials are references only.
"""

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, ClassVar, Final, Literal, NamedTuple, Self

from pydantic import (
    AwareDatetime,
    Field,
    NonNegativeInt,
    PositiveFloat,
    PositiveInt,
    StringConstraints,
    model_validator,
)

from panasa_runtime_core.config.catalog import (
    INVOKE,
    WILDCARD_SCOPES,
    ExecutorType,
    GuardrailRef,
    KnowledgeBaseRef,
    OperationName,
    ProviderRef,
    ScopeEntry,
    ToolRisk,
    is_wildcard_scope,
    risk_rank,
)
from panasa_runtime_core.config.tool_schema import (
    SCHEMA_UNRESTRICTED_WITHOUT_POLICY,
    UNRESTRICTED_POLICY_WITHOUT_UNRESTRICTED_SCHEMA,
    UNRESTRICTED_RISK_ABOVE_LOW,
    inspect_tool_schema,
)
from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    FrozenJsonObject,
    Identifier,
    ReasonCode,
    TenantId,
    VersionLabel,
)
from panasa_runtime_core.contracts.tool_idempotency import ToolIdempotency

__all__ = ["WILDCARD_SCOPES", "ToolRisk", "is_wildcard_scope"]  # re-exported (moved to catalog)
from panasa_runtime_core.contracts.hitl import MAX_APPROVAL_TIMEOUT_HOURS
from panasa_runtime_core.contracts.security import DelegationMode
from panasa_runtime_core.contracts.tools import ToolName

DEFINITION_SCHEMA_VERSION: Final = "1"

ShortText = Annotated[str, StringConstraints(max_length=4096)]
Label = Annotated[str, StringConstraints(min_length=1, max_length=256)]
Condition = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_ .:-]{0,127}$")]
EmailLike = Annotated[
    str, StringConstraints(max_length=254, pattern=r"^[^@\s]{1,64}@[^@\s]{1,189}$")
]


# --- D2: roles -------------------------------------------------------------------------


class AgentRole(StrEnum):
    STANDARD = "standard"
    ORCHESTRATOR = "orchestrator"


LEGACY_ROLE_MAP: Final[Mapping[str, AgentRole]] = MappingProxyType(
    {
        # identical to legacy app/modules/registry/models.py _LEGACY_AGENT_TYPE_MAP
        "conversational": AgentRole.STANDARD,
        "task": AgentRole.STANDARD,
        "multi-step": AgentRole.ORCHESTRATOR,
        "rag": AgentRole.STANDARD,
        "tool_executor": AgentRole.STANDARD,
        # current vocabulary
        "standard": AgentRole.STANDARD,
        "orchestrator": AgentRole.ORCHESTRATOR,
    }
)


def normalise_role(value: str) -> AgentRole:
    """Map a stored legacy ``agent_type`` to a role. Unknown values are rejected."""
    try:
        return LEGACY_ROLE_MAP[value]
    except (KeyError, TypeError):
        raise ValueError("unknown agent type") from None


# --- model / prompt / output ----------------------------------------------------------------


class ModelProvider(StrEnum):
    """The existing three providers (P3-Q4)."""

    BEDROCK = "bedrock"
    AZURE_OPENAI = "azure_openai"
    SELF_HOSTED = "self_hosted"


ModelId = Annotated[
    str, StringConstraints(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9][\x21-\x7e]*$")
]


class ModelSettings(CoreModel):
    provider: ModelProvider
    model_id: ModelId
    temperature: float = Field(default=0.3, ge=0.0, le=2.0)
    top_p: float = Field(default=0.9, ge=0.0, le=1.0)
    max_tokens: PositiveInt = Field(default=2048, le=200_000)
    fallback_model: ModelId | None = None
    """Explicitly configured fallback only (R38). Never implicit."""
    request_timeout_ms: PositiveInt | None = None
    retry_count: int | None = Field(default=None, ge=0, le=10)
    streaming: bool = False
    stop_sequences: tuple[Annotated[str, StringConstraints(max_length=256)], ...] = Field(
        default=(), max_length=16
    )
    presence_penalty: float | None = Field(default=None, ge=-2.0, le=2.0)
    frequency_penalty: float | None = Field(default=None, ge=-2.0, le=2.0)
    max_context_tokens: PositiveInt | None = None


class PromptSettings(CoreModel):
    system_prompt: Annotated[str, StringConstraints(min_length=1, max_length=100_000)]
    """TRUSTED content (R65): set at definition time, never from a request."""
    variables: tuple[
        Annotated[str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")], ...
    ] = ()
    prompt_version: Annotated[str, StringConstraints(max_length=64)] | None = None


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    MARKDOWN = "markdown"
    XML = "xml"
    STRUCTURED = "structured"


class OutputSettings(CoreModel):
    format: OutputFormat = OutputFormat.TEXT
    json_schema: FrozenJsonObject | None = None
    instructions: ShortText | None = None
    strict: bool = True
    max_retries: int = Field(default=2, ge=0, le=5)

    @model_validator(mode="after")
    def _schema_only_for_json(self) -> Self:
        if self.json_schema is not None and self.format is not OutputFormat.JSON:
            raise ValueError("json_schema is only valid with JSON output")
        return self


# --- capabilities ---------------------------------------------------------------------


class MemoryType(StrEnum):
    NONE = "none"
    SESSION = "session"
    PERSISTENT = "persistent"


class MemorySettings(CoreModel):
    memory_type: MemoryType
    ttl_days: int = Field(default=30, ge=1, le=3650)
    max_session_turns: int = Field(default=50, ge=1, le=1000)


class RAGSettings(CoreModel):
    CANONICAL_OMIT_IF_DEFAULT: ClassVar[frozenset[str]] = frozenset(
        {"candidate_limit", "require_evidence", "max_evidence_chars"}
    )

    knowledge_base: KnowledgeBaseRef
    top_k: int = Field(default=5, ge=1, le=50)
    reranking_enabled: bool = True
    hybrid_mode: bool = False
    fusion_weight: float = Field(default=0.5, ge=0.0, le=1.0)
    reranker_model: ModelId | None = None
    filter_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    # draft.15 (hash-neutral at default)
    candidate_limit: int = Field(default=30, ge=1, le=200)
    """Candidates per retriever before fusion and reranking. The effective limit is
    ``max(candidate_limit, top_k)`` (no validator: existing definitions stay valid)."""
    require_evidence: bool = False
    """No authorised evidence → a fixed insufficient-evidence answer, no model call."""
    max_evidence_chars: int = Field(default=12_000, ge=500, le=200_000)
    """Total characters of evidence supplied to the model."""


class UnrestrictedArgumentsPolicy(CoreModel):
    """P2-R1 D-F01-4: the only way a binding may accept unrestricted arguments
    (``additionalProperties: true``). Reviewed and approved by someone other than its
    author, embedded in the binding so the definition hash (and the customer-signed
    activation over it) covers it. Valid only when every operation of the binding is LOW
    risk; the ceiling cannot be raised above LOW."""

    reason: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    authored_by_ref: Identifier
    approved_by_ref: Identifier
    approved_at: AwareDatetime
    risk_ceiling: ToolRisk = ToolRisk.LOW

    @model_validator(mode="after")
    def _independent_low(self) -> Self:
        if self.authored_by_ref == self.approved_by_ref:
            raise ValueError(
                "unrestricted_arguments must be approved by someone other than its author"
            )
        if self.risk_ceiling is not ToolRisk.LOW:
            raise ValueError(f"{UNRESTRICTED_RISK_ABOVE_LOW}: the risk ceiling must be LOW")
        return self


class ToolBinding(CoreModel):
    CANONICAL_OMIT_IF_DEFAULT: ClassVar[frozenset[str]] = frozenset(
        {"input_schema", "unrestricted_arguments"}
    )

    tool_name: ToolName
    description: ShortText = ""
    input_schema: FrozenJsonObject | None = None
    """P2-R1 D-F01-1: ``None`` means "not configured" and ``{}`` is ambiguous; neither
    permits arguments, and a binding with an ALLOW policy is refused with either. A tool
    without arguments declares ``{"type":"object","properties":{},
    "additionalProperties":false}``. Object schemas are closed by default (D-F01-2).
    Hash-neutral: absent (``None``) is omitted from the canonical form, and every earlier
    definition stored an explicit mapping, so earlier hashes are unchanged."""
    unrestricted_arguments: UnrestrictedArgumentsPolicy | None = None
    """P2-R1 D-F01-4: required for, and only for, a schema with ``additionalProperties:
    true``; LOW-risk operations only. Hash-neutral at the default."""
    executor_type: ExecutorType
    executor_ref: ProviderRef
    """Where the tool runs (e.g. the per-agent tool Lambda). Required: no executor, no tool."""
    endpoint: Annotated[str, StringConstraints(max_length=2048)] | None = None
    auth_ref: ProviderRef | None = None
    """Reference to a secret (e.g. Secrets Manager ARN); never the secret value."""
    connection_id: Identifier | None = None
    timeout_ms: PositiveInt = Field(default=10_000, le=900_000)
    retry_count: NonNegativeInt = Field(default=1, le=10)
    error_handling: Literal["fail_request", "skip_tool", "use_fallback"] = "fail_request"
    operations: tuple[OperationName, ...] = Field(default=(INVOKE,), min_length=1, max_length=64)
    """Operations the executor accepts (draft.4 D4-Q1a). Legacy tools have one: ``invoke``."""

    @model_validator(mode="after")
    def _unique_operations(self) -> Self:
        if len(self.operations) != len(set(self.operations)):
            raise ValueError("tool binding operations must be unique")
        return self


_APPROVAL_RISKS: Final = frozenset({ToolRisk.HIGH, ToolRisk.DESTRUCTIVE})

MIGRATION_EXCEPTION_MAX_DAYS: Final = 90
"""D4-Q6: a migration exception never lasts longer than this."""

MIGRATION_EXCEPTION_MIN_RISK: Final = ToolRisk.HIGH
"""D4-Q1b/D4-Q6: an unregistered operation's risk is unknown, so it is treated as at least
HIGH, which makes every call require human approval."""


class MigrationException(CoreModel):
    """Time-limited, customer-approved permission for an UNREGISTERED legacy tool operation
    (draft.4 D4-Q1b, D4-Q6). Only for grandfathered legacy agents; never for new agents and
    never overriding a REJECTED registry entry."""

    exception_id: Identifier
    tenant_id: TenantId
    agent_id: AgentId
    tool_name: ToolName
    operations: tuple[OperationName, ...] = Field(min_length=1, max_length=16)
    approved_by_ref: Identifier
    approved_at: AwareDatetime
    expires_at: AwareDatetime
    reason_code: ReasonCode

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        if self.expires_at <= self.approved_at:
            raise ValueError("expires_at must be after approved_at")
        if self.expires_at - self.approved_at > timedelta(days=MIGRATION_EXCEPTION_MAX_DAYS):
            raise ValueError("a migration exception may last at most 90 days")
        if len(self.operations) != len(set(self.operations)):
            raise ValueError("migration exception operations must be unique")
        return self

    def is_active(self, at: datetime) -> bool:
        """True only inside [approved_at, expires_at). An expired exception authorizes nothing."""
        return self.approved_at <= at < self.expires_at


class PolicyOrigin(StrEnum):
    FACTORY_PROPOSED_CONFIRMED = "factory_proposed_confirmed"
    CUSTOMER_AUTHORED = "customer_authored"
    LEGACY_PROJECTED = "legacy_projected"
    MIGRATION_EXCEPTION = "migration_exception"


_LEGACY_ONLY_ORIGINS: Final = frozenset(
    {PolicyOrigin.LEGACY_PROJECTED, PolicyOrigin.MIGRATION_EXCEPTION}
)


class PolicyReview(CoreModel):
    """Review evidence for a tool policy (draft.4 §4). The definition hash, covered by the
    customer-signed activation record, is what makes this evidence trustworthy."""

    origin: PolicyOrigin
    reviewed_by_ref: Identifier | None = None
    reviewed_at: AwareDatetime | None = None
    migration_exception: MigrationException | None = None

    @model_validator(mode="after")
    def _evidence(self) -> Self:
        if self.origin is not PolicyOrigin.LEGACY_PROJECTED and (
            self.reviewed_by_ref is None or self.reviewed_at is None
        ):
            raise ValueError("reviewed_by_ref and reviewed_at are required for this origin")
        if (self.origin is PolicyOrigin.MIGRATION_EXCEPTION) != (
            self.migration_exception is not None
        ):
            raise ValueError("migration_exception is required for, and only for, that origin")
        return self


class ToolEffect(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


# --- tool idempotency (draft.16; D16-C tool idempotency plan revision 3) ------------------

EvidenceTopic = Literal[
    "duplicate", "parameter_mismatch", "concurrent", "expiry", "lookup", "takeover_stale_request"
]
JsonPointer = Annotated[
    str, StringConstraints(min_length=2, max_length=256, pattern=r"^(/([^/~]|~[01])*)+$")
]
_CONCURRENCY_GUARANTEES: Final = frozenset({"rejects_in_progress", "serialises"})


class EvidenceRef(CoreModel):
    """Evidence for one or more documented behaviours: an adapter integration test against
    a real provider sandbox, or an equivalent authoritative verification."""

    evidence_id: Identifier
    kind: Literal["sandbox_integration_test", "authoritative_verification"]
    covers: tuple[EvidenceTopic, ...] = Field(min_length=1, max_length=6)
    adapter_version: VersionLabel
    result_digest: Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
    recorded_at: AwareDatetime


def _covered(evidence: tuple[EvidenceRef, ...]) -> set[str]:
    return {topic for item in evidence for topic in item.covers}


class LookupCapability(CoreModel):
    side_effect_free: bool
    """Documented and tested: the lookup call changes nothing."""
    authoritative_for: tuple[Literal["executed", "not_executed"], ...] = Field(max_length=2)
    consistency: Literal["strong", "eventual"]
    max_visibility_delay_s: NonNegativeInt = Field(le=86_400)
    """Eventual consistency: an "absent" answer is not authoritative before this delay."""


class TakeoverResendGuarantee(CoreModel):
    """Provider-specific guarantee that a request still in flight from an earlier owner
    cannot cause a second effect when a new owner resends with the same key (§5.3)."""

    concurrent_same_key: Literal["rejects_in_progress", "serialises"]
    stale_request_bound_s: PositiveInt = Field(le=7 * 86_400)
    """A provider-ENFORCED limit after which an earlier request can no longer take effect."""
    documentation_ref: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    evidence: tuple[EvidenceRef, ...] = Field(min_length=1, max_length=32)

    @model_validator(mode="after")
    def _evidenced(self) -> Self:
        if not {"concurrent", "takeover_stale_request"} <= _covered(self.evidence):
            raise ValueError("takeover_resend needs concurrent and stale-request evidence")
        return self


class ToolIdempotencyCapability(CoreModel):
    """A reviewed, approved, versioned record of an external API's idempotency behaviour
    (D5 revised). Immutable once approved; embedded in the definition so the definition
    hash (and the customer-signed activation over it) covers it."""

    capability_id: Identifier
    version: PositiveInt
    provider: ProviderRef
    """The tool binding's ``executor_ref``."""
    tool_name: ToolName
    operation: OperationName
    adapter_id: Identifier
    adapter_versions: tuple[VersionLabel, ...] = Field(min_length=1, max_length=32)
    idempotency: Literal["keyed", "natural"]

    documentation_ref: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    key_transport: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    key_max_length: PositiveInt = Field(le=4096)
    key_charset: Literal["lower_hex_dash", "alnum_dash", "printable_ascii"]
    key_scope: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    retention_window_s: PositiveInt = Field(le=400 * 86_400)
    duplicate_behaviour: Literal[
        "returns_original_result", "returns_conflict", "returns_success_no_body"
    ]
    parameter_mismatch_behaviour: Literal["rejects", "ignores_new_parameters", "undocumented"]
    concurrent_request_behaviour: Literal["rejects_in_progress", "serialises", "undocumented"]
    expired_key_behaviour: Literal["treated_as_new", "rejected", "undocumented"]
    lookup: LookupCapability | None = None
    takeover_resend: TakeoverResendGuarantee | None = None
    """``None``: a takeover after lease expiry never resends (§5.3)."""

    evidence: tuple[EvidenceRef, ...] = Field(min_length=1, max_length=64)
    authored_by: Identifier
    approved_by: Identifier
    approved_at: AwareDatetime
    valid_until: AwareDatetime
    status: Literal["draft", "approved", "revoked"]

    @model_validator(mode="after")
    def _approval_criteria(self) -> Self:
        if self.authored_by == self.approved_by:
            raise ValueError("a capability must be approved by someone other than its author")
        if self.valid_until <= self.approved_at:
            raise ValueError("valid_until must be after approved_at")
        if len(set(self.adapter_versions)) != len(self.adapter_versions):
            raise ValueError("adapter versions must be unique")
        if self.concurrent_request_behaviour not in _CONCURRENCY_GUARANTEES:
            raise ValueError("a documented concurrent-request guarantee is required")
        if self.idempotency == "keyed" and self.parameter_mismatch_behaviour != "rejects":
            raise ValueError("keyed idempotency requires that a parameter mismatch is rejected")
        covered = _covered(self.evidence)
        required = {"duplicate", "concurrent"}
        if self.idempotency == "keyed":
            required.add("parameter_mismatch")
        if self.lookup is not None:
            required.add("lookup")
        if not required <= covered:
            raise ValueError(f"missing evidence for: {sorted(required - covered)}")
        if (
            self.takeover_resend is not None
            and self.takeover_resend.stale_request_bound_s >= self.retention_window_s
        ):
            raise ValueError("stale_request_bound_s must be shorter than the retention window")
        return self

    def accepts_key(self, key: str) -> bool:
        if len(key) > self.key_max_length:
            return False
        if self.key_charset == "lower_hex_dash":
            return re.fullmatch(r"[0-9a-f-]+", key) is not None
        if self.key_charset == "alnum_dash":
            return re.fullmatch(r"[A-Za-z0-9-]+", key) is not None
        return re.fullmatch(r"[\x21-\x7e]+", key) is not None

    def is_current(self, at: datetime) -> bool:
        """Approved and inside [approved_at, valid_until)."""
        return self.status == "approved" and self.approved_at <= at < self.valid_until


def capability_digest(capability: ToolIdempotencyCapability) -> str:
    """``sha256:`` over the record's canonical JSON (sorted keys, no whitespace)."""
    canonical = json.dumps(
        capability.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class CapabilityRef(CoreModel):
    capability_id: Identifier
    version: PositiveInt
    digest: Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]


class BusinessDedupePolicy(CoreModel):
    """Generic business-level duplicate prevention (§6). No payment logic: the policy names
    which argument fields (or a caller reference) identify one business operation."""

    operation_class: Identifier
    reference_source: Literal["arguments", "caller", "arguments_or_caller"]
    reference_fields: tuple[JsonPointer, ...] = Field(default=(), max_length=32)
    scope: Literal["tenant", "agent"]
    window_s: PositiveInt = Field(le=400 * 86_400)
    on_duplicate: Literal["deny", "require_approval"]

    @model_validator(mode="after")
    def _fields(self) -> Self:
        uses_arguments = self.reference_source in ("arguments", "arguments_or_caller")
        if uses_arguments != bool(self.reference_fields):
            raise ValueError("reference_fields are required for, and only for, argument sources")
        if len(set(self.reference_fields)) != len(self.reference_fields):
            raise ValueError("reference_fields must be unique")
        return self


class OperationPolicy(CoreModel):
    CANONICAL_OMIT_IF_DEFAULT: ClassVar[frozenset[str]] = frozenset(
        {"idempotency", "idempotency_capability", "business_dedupe"}
    )

    operation: OperationName
    registry_tool_id: Identifier | None
    """Registry entry of this operation. ``None`` only for DENY policies or under a
    migration exception (unregistered operation)."""
    declared_risk: ToolRisk
    effective_risk: ToolRisk
    """``max(declared_risk, registry risk_level)``; every control uses this value."""
    requires_human_approval: bool = False
    """Can only ADD an approval requirement (LD-4)."""
    # draft.16 (hash-neutral at default)
    idempotency: ToolIdempotency = ToolIdempotency.NONE
    idempotency_capability: CapabilityRef | None = None
    """Required for ``KEYED``/``NATURAL``; forbidden for ``NONE``. Must match a record in
    ``ToolSettings.idempotency_capabilities``."""
    business_dedupe: BusinessDedupePolicy | None = None

    @model_validator(mode="after")
    def _effective_not_lower(self) -> Self:
        if risk_rank(self.effective_risk) < risk_rank(self.declared_risk):
            raise ValueError("effective_risk can never be lower than declared_risk")
        if (self.idempotency is ToolIdempotency.NONE) != (self.idempotency_capability is None):
            raise ValueError(
                "an idempotency capability is required for, and only for, keyed/natural"
            )
        return self

    @property
    def needs_approval(self) -> bool:
        return self.effective_risk in _APPROVAL_RISKS or self.requires_human_approval


class ToolPolicy(CoreModel):
    tool_name: ToolName
    effect: ToolEffect
    operations: tuple[OperationPolicy, ...] = Field(min_length=1, max_length=64)
    data_scope: tuple[ScopeEntry, ...] = Field(default=(), max_length=32)
    review: PolicyReview

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        names = [o.operation for o in self.operations]
        if len(names) != len(set(names)):
            raise ValueError("policy operations must be unique")
        exception = self.review.migration_exception
        if exception is not None:
            if exception.tool_name != self.tool_name:
                raise ValueError("migration exception is for another tool")
            if not set(names) <= set(exception.operations):
                raise ValueError("operation outside the migration exception's scope")
            for op in self.operations:
                if op.registry_tool_id is not None:
                    raise ValueError("a migration exception only covers unregistered operations")
                if risk_rank(op.effective_risk) < risk_rank(MIGRATION_EXCEPTION_MIN_RISK):
                    raise ValueError("an excepted operation's effective risk is at least HIGH")
        elif self.effect is ToolEffect.ALLOW and any(
            op.registry_tool_id is None for op in self.operations
        ):
            raise ValueError("an allowed operation needs a registry entry or an exception")
        return self

    @property
    def needs_approval(self) -> bool:
        return self.effect is ToolEffect.ALLOW and any(o.needs_approval for o in self.operations)


class ToolSettings(CoreModel):
    CANONICAL_OMIT_IF_DEFAULT: ClassVar[frozenset[str]] = frozenset({"idempotency_capabilities"})

    bindings: tuple[ToolBinding, ...] = Field(min_length=1, max_length=128)
    policies: tuple[ToolPolicy, ...] = ()
    # draft.16 (hash-neutral at default)
    idempotency_capabilities: tuple[ToolIdempotencyCapability, ...] = Field(
        default=(), max_length=256
    )
    """Approved capability records referenced by keyed/natural operation policies (C-1)."""

    @model_validator(mode="after")
    def _capabilities(self) -> Self:
        records = {(c.capability_id, c.version): c for c in self.idempotency_capabilities}
        if len(records) != len(self.idempotency_capabilities):
            raise ValueError("capability records must be unique by id and version")
        bindings = {b.tool_name: b for b in self.bindings}
        for policy in self.policies:
            binding = bindings.get(policy.tool_name)
            for op in policy.operations:
                ref = op.idempotency_capability
                if ref is None:
                    continue
                record = records.get((ref.capability_id, ref.version))
                if record is None or capability_digest(record) != ref.digest:
                    raise ValueError("an operation refers to a missing or different capability")
                if record.status != "approved":
                    raise ValueError("an operation refers to a capability that is not approved")
                if (
                    binding is None
                    or record.provider != binding.executor_ref
                    or record.tool_name != policy.tool_name
                    or record.operation != op.operation
                    or record.idempotency != op.idempotency.value
                ):
                    raise ValueError("a capability does not match its operation")
        return self

    @model_validator(mode="after")
    def _names(self) -> Self:
        names = [b.tool_name for b in self.bindings]
        if len(names) != len(set(names)):
            raise ValueError("tool bindings must have unique names")
        policy_names = [p.tool_name for p in self.policies]
        if len(policy_names) != len(set(policy_names)):
            raise ValueError("at most one policy per tool")
        if set(policy_names) - set(names):
            raise ValueError("every tool policy must refer to a bound tool")
        accepted = {b.tool_name: set(b.operations) for b in self.bindings}
        for policy in self.policies:
            if not {o.operation for o in policy.operations} <= accepted[policy.tool_name]:
                raise ValueError("a policy lists an operation the tool binding does not accept")
        return self

    @model_validator(mode="after")
    def _argument_schemas(self) -> Self:
        """P2-R1 SEC-F01 (D-F01-1/2/4). Runs wherever a definition is constructed:
        definition validation, Factory publish, signed activation and run-time load. An
        existing signed definition is never reinterpreted: one that relied on ``{}`` or on
        an unrestricted schema without a reviewed policy is refused, not re-read."""
        policies = {p.tool_name: p for p in self.policies}
        for binding in self.bindings:
            name = binding.tool_name
            inspection = inspect_tool_schema(binding.input_schema)
            marker = binding.unrestricted_arguments
            if marker is not None and not inspection.unrestricted:
                raise ValueError(
                    f"{UNRESTRICTED_POLICY_WITHOUT_UNRESTRICTED_SCHEMA}: tool {name!r}"
                )
            policy = policies.get(name)
            if policy is None or policy.effect is not ToolEffect.ALLOW:
                continue  # not exposable: default deny already refuses every call
            if inspection.problem is not None:
                raise ValueError(f"{inspection.problem}: tool {name!r}")
            if not inspection.unrestricted:
                continue
            if marker is None:
                raise ValueError(f"{SCHEMA_UNRESTRICTED_WITHOUT_POLICY}: tool {name!r}")
            risks = {op.operation: op for op in policy.operations}
            for operation in binding.operations:
                op = risks.get(operation)
                if op is None or risk_rank(op.effective_risk) > risk_rank(marker.risk_ceiling):
                    raise ValueError(f"{UNRESTRICTED_RISK_ABOVE_LOW}: tool {name!r}")
        return self

    @property
    def needs_approval(self) -> bool:
        return any(p.needs_approval for p in self.policies)


# --- model-visible tool names (draft.4 D4-Q5) ------------------------------------------


class ToolNameRule(NamedTuple):
    pattern: re.Pattern[str]
    max_length: int


_OPENAI_STYLE_RULE: Final = ToolNameRule(re.compile(r"[A-Za-z0-9_-]+"), 64)

PROVIDER_TOOL_NAME_RULES: Final[Mapping[str, ToolNameRule]] = MappingProxyType(
    {
        # Bedrock Converse ToolSpecification.name: pattern [a-zA-Z0-9_-]+, length 1-64.
        "bedrock": _OPENAI_STYLE_RULE,
        # Azure OpenAI function name: a-z, A-Z, 0-9, underscores and dashes, max length 64.
        "azure_openai": _OPENAI_STYLE_RULE,
        # Customer OpenAI-compatible endpoint: the same rule.
        "self_hosted": _OPENAI_STYLE_RULE,
    }
)
"""Per-provider rule for names a model sees. Names are validated, never truncated."""

OPERATION_SEPARATOR: Final = "__"


class ExposedOperation(CoreModel):
    """An operation the model may call, resolved only from a verified definition."""

    model_visible_name: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    tool_name: ToolName
    operation: OperationName
    effective_risk: ToolRisk
    needs_approval: bool
    migration_exception: MigrationException | None = None
    # draft.16: derived from the verified definition, never supplied by a caller
    provider: ProviderRef | None = None
    """The binding's ``executor_ref``."""
    idempotency: ToolIdempotency = ToolIdempotency.NONE
    idempotency_capability: ToolIdempotencyCapability | None = None
    business_dedupe: BusinessDedupePolicy | None = None

    def is_executable_at(self, at: datetime) -> bool:
        """An expired migration exception never authorizes execution (D4-Q6)."""
        return self.migration_exception is None or self.migration_exception.is_active(at)


def model_visible_name(binding: ToolBinding, operation: str) -> str:
    """``tool_name`` for a single-``invoke`` tool, else ``{tool_name}__{operation}``."""
    if binding.operations == (INVOKE,):
        return binding.tool_name
    return f"{binding.tool_name}{OPERATION_SEPARATOR}{operation}"


def exposed_operations(tools: "ToolSettings | None") -> tuple[ExposedOperation, ...]:
    """Default-deny view: only operations listed in an ALLOW policy are exposed."""
    if tools is None:
        return ()
    bindings = {b.tool_name: b for b in tools.bindings}
    records = {(c.capability_id, c.version): c for c in tools.idempotency_capabilities}
    exposed: list[ExposedOperation] = []
    for policy in tools.policies:
        if policy.effect is not ToolEffect.ALLOW:
            continue
        binding = bindings[policy.tool_name]
        for op in policy.operations:
            ref = op.idempotency_capability
            exposed.append(
                ExposedOperation(
                    model_visible_name=model_visible_name(binding, op.operation),
                    tool_name=policy.tool_name,
                    operation=op.operation,
                    effective_risk=op.effective_risk,
                    needs_approval=op.needs_approval,
                    migration_exception=policy.review.migration_exception,
                    provider=binding.executor_ref,
                    idempotency=op.idempotency,
                    idempotency_capability=(
                        None if ref is None else records[(ref.capability_id, ref.version)]
                    ),
                    business_dedupe=op.business_dedupe,
                )
            )
    return tuple(exposed)


def tool_name_problems(
    provider: str, exposed: tuple[ExposedOperation, ...]
) -> list[tuple[str, str]]:
    """``(code, tool_name)`` for every invalid or colliding model-visible name (D4-Q5)."""
    rule = PROVIDER_TOOL_NAME_RULES[provider]
    problems: list[tuple[str, str]] = []
    seen: set[str] = set()
    for item in exposed:
        name = item.model_visible_name
        if len(name) > rule.max_length or rule.pattern.fullmatch(name) is None:
            problems.append(("invalid_tool_name_for_provider", item.tool_name))
        if name in seen:
            problems.append(("tool_name_collision", item.tool_name))
        seen.add(name)
    return problems


class GuardrailFlags(CoreModel):
    prompt_injection: bool = True
    pii_detection: bool = True
    toxicity_filter: bool = True
    topic_filter: bool = False
    blocked_topics: tuple[Annotated[str, StringConstraints(max_length=256)], ...] = ()
    hallucination_check: bool = True
    pii_strip_output: bool = True

    @property
    def any_enabled(self) -> bool:
        return any(
            (
                self.prompt_injection,
                self.pii_detection,
                self.toxicity_filter,
                self.topic_filter,
                self.hallucination_check,
                self.pii_strip_output,
            )
        )


GUARDRAIL_EXCEPTION_MAX_DAYS: Final = 90


class GuardrailException(CoreModel):
    """draft.8 (C8-7): customer-approved, time-limited permission for a LEGACY agent to run
    in production without a guardrail policy. Never for Factory-created agents; its use is
    audited (``guardrail.exception_used``); expired → the agent cannot run."""

    exception_id: Identifier
    tenant_id: TenantId
    agent_id: AgentId
    approved_by_ref: Identifier
    approved_at: AwareDatetime
    expires_at: AwareDatetime
    reason_code: ReasonCode

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        if self.expires_at <= self.approved_at:
            raise ValueError("expires_at must be after approved_at")
        if self.expires_at - self.approved_at > timedelta(days=GUARDRAIL_EXCEPTION_MAX_DAYS):
            raise ValueError("a guardrail exception lasts at most 90 days")
        return self

    def is_active(self, at: datetime) -> bool:
        return self.approved_at <= at < self.expires_at


class GuardrailSettings(CoreModel):
    policy: GuardrailRef | None = None
    flags: GuardrailFlags = Field(default_factory=GuardrailFlags)
    legacy_exception: GuardrailException | None = None
    """draft.8 (C8-7): only without a policy, only on legacy-projected definitions."""

    @model_validator(mode="after")
    def _exception_only_without_policy(self) -> Self:
        if self.legacy_exception is not None and self.policy is not None:
            raise ValueError("a guardrail exception is only valid without a policy")
        return self


class PlanningSettings(CoreModel):
    """draft.8 (C8-6): planning is advisory and DISABLED unless enabled here."""

    enabled: bool = False


class HITLSettings(CoreModel):
    enabled: bool
    trigger_conditions: tuple[Condition, ...] = Field(default=(), max_length=32)
    timeout_hours: int = Field(default=24, ge=1, le=MAX_APPROVAL_TIMEOUT_HOURS)
    reviewers: tuple[EmailLike, ...] = Field(default=(), max_length=50)
    threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    notification_ref: ProviderRef | None = None


class RoutingStrategy(StrEnum):
    LLM = "llm"
    RULES = "rules"
    ROUND_ROBIN = "round_robin"
    BROADCAST = "broadcast"
    PIPELINE = "pipeline"


class SubAgentRef(CoreModel):
    agent_id: AgentId
    agent_name: Label
    capability_description: ShortText = ""
    allowed_actions: tuple[Annotated[str, StringConstraints(max_length=64)], ...] = ()


# --- draft.11 delegation (orchestrators) --------------------------------------------------

DelegableRisk = Literal["LOW", "MEDIUM", "HIGH"]
"""D11-1: DESTRUCTIVE is never delegable (Phase 1), so it is not representable here."""
OperatorScopeText = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.:-]{0,127}$")]


class DelegationGrant(CoreModel):
    """Parent-side authorization for one specialist (draft.11 X11-4). Default ceiling MEDIUM
    (D11-2): HIGH needs this grant AND the specialist's acceptance AND the initiator's
    verified authority AND the specialist's own HITL approval."""

    operations: tuple[ToolName, ...] | Literal["specialist_definition"] = "specialist_definition"
    max_risk: DelegableRisk = "MEDIUM"
    allow_review_pause: bool = True


class SpecialistRef(CoreModel):
    """A version- AND hash-pinned specialist (draft.11 X11-1). Pins are part of the
    orchestrator definition and therefore of its definition hash (R08/R23)."""

    agent_id: AgentId
    version: PositiveInt
    definition_hash: Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
    agent_name: Label
    capability_description: ShortText = ""
    order: NonNegativeInt
    grant: DelegationGrant = Field(default_factory=DelegationGrant)


class OrchestrationStrategy(StrEnum):
    SEQUENTIAL = "sequential"
    PARALLEL = "parallel"
    RULES = "rules"
    LLM = "llm"
    ROUND_ROBIN = "round_robin"


ConditionText = Annotated[str, StringConstraints(max_length=256)]


class RoutingCondition(CoreModel):
    """Declarative routing condition (OA-4): no regex, expressions or code."""

    field: Literal["message"] = "message"
    op: Literal["contains", "not_contains", "equals", "starts_with", "one_of"]
    value: ConditionText | tuple[ConditionText, ...]
    case_sensitive: bool = False

    @model_validator(mode="after")
    def _value_shape(self) -> Self:
        if (self.op == "one_of") != isinstance(self.value, tuple):
            raise ValueError("one_of takes a list of values; other operators take one value")
        if isinstance(self.value, tuple) and not 1 <= len(self.value) <= 32:
            raise ValueError("one_of takes 1..32 values")
        return self

    def holds(self, message: str) -> bool:
        """Pure, bounded evaluation (no evaluation of anything else)."""
        text = message if self.case_sensitive else message.casefold()

        def norm(v: str) -> str:
            return v if self.case_sensitive else v.casefold()

        if self.op == "one_of":
            if not isinstance(self.value, tuple):  # explicit: survives python -O
                raise AssertionError("internal invariant violated: isinstance(self.value, tuple)")
            return text.strip() in {norm(v) for v in self.value}
        if not isinstance(self.value, str):  # explicit: survives python -O
            raise AssertionError("internal invariant violated: isinstance(self.value, str)")
        value = norm(self.value)
        if self.op == "contains":
            return value in text
        if self.op == "not_contains":
            return value not in text
        if self.op == "equals":
            return text.strip() == value
        return text.startswith(value)


class Rule(CoreModel):
    when: tuple[RoutingCondition, ...] = Field(min_length=1, max_length=8)
    route_to: AgentId


class SequentialStep(CoreModel):
    agent_id: AgentId
    input: Literal["original", "previous"] = "previous"
    condition: tuple[RoutingCondition, ...] = Field(default=(), max_length=8)
    on_failure: Literal["stop", "skip", "fallback"] = "stop"


SPECIALIST_OUTPUT_MAX_CHARS: Final = 32_000
"""D11-6: Phase 1 hard limit; larger results are rejected with a typed reason, never cut."""


class Aggregation(CoreModel):
    mode: Literal["concatenate", "summarize"] = "concatenate"  # OA-5


class SpecialistBudget(CoreModel):
    """D11-4: optional per-specialist cap on the run-tree slice it may receive."""

    agent_id: AgentId
    max_steps: PositiveInt | None = None
    max_tokens: PositiveInt | None = None
    max_cost_usd: PositiveFloat | None = None


class OrchestrationLimits(CoreModel):
    CANONICAL_OMIT_IF_DEFAULT: ClassVar[frozenset[str]] = frozenset({"max_specialist_wait_seconds"})

    max_delegation_depth: int = Field(default=2, ge=1, le=5)
    max_total_steps: int = Field(default=20, ge=1, le=200)
    max_parallel: int = Field(default=4, ge=1, le=8)
    tree_max_tokens: PositiveInt | None = None
    tree_cost_budget_usd: PositiveFloat | None = None
    tree_timeout_seconds: int = Field(default=300, ge=1, le=3600)
    specialist_budgets: tuple[SpecialistBudget, ...] = Field(default=(), max_length=64)
    max_specialist_wait_seconds: int = Field(default=86_400, ge=0, le=604_800)
    """draft.13 (D12-4): the longest time the run tree may spend PAUSED on human review
    (its own or a specialist's). Paused time does not consume ``tree_timeout_seconds``;
    the absolute bound is ``tree_timeout_seconds + max_specialist_wait_seconds``."""


class OrchestrationSettings(CoreModel):
    """Two shapes, never mixed:

    - legacy (draft.10): ``sub_agents`` + ``routing_strategy``/``max_delegation_depth``/
      ``execution_mode``. Parseable for projection and stored artifacts, but NEVER
      activatable (validation ERROR ``specialist_not_pinned``, D11 approval);
    - draft.11: ``specialists`` (version + hash pinned) + ``strategy``/``sequence``/
      ``rules``/``aggregation``/``limits``.

    New fields are omitted from the canonical definition hash while at their default, so
    every existing definition keeps its hash."""

    CANONICAL_OMIT_IF_DEFAULT: ClassVar[frozenset[str]] = frozenset(
        {"specialists", "strategy", "sequence", "rules", "aggregation", "limits"}
    )

    sub_agents: tuple[SubAgentRef, ...] = Field(default=(), max_length=64)
    routing_strategy: RoutingStrategy = RoutingStrategy.LLM
    fallback_agent_id: AgentId | None = None
    max_delegation_depth: int = Field(default=2, ge=1, le=5)
    execution_mode: Annotated[str, StringConstraints(max_length=32)] | None = None
    specialists: tuple[SpecialistRef, ...] = Field(default=(), max_length=64)
    strategy: OrchestrationStrategy = OrchestrationStrategy.SEQUENTIAL
    sequence: tuple[SequentialStep, ...] = Field(default=(), max_length=64)
    rules: tuple[Rule, ...] = Field(default=(), max_length=64)
    aggregation: Aggregation = Field(default_factory=Aggregation)
    limits: OrchestrationLimits = Field(default_factory=OrchestrationLimits)

    @property
    def is_pinned(self) -> bool:
        return bool(self.specialists)

    @property
    def agent_ids(self) -> tuple[str, ...]:
        if self.specialists:
            return tuple(s.agent_id for s in self.specialists)
        return tuple(s.agent_id for s in self.sub_agents)

    @model_validator(mode="after")
    def _unique(self) -> Self:
        ids = [s.agent_id for s in self.sub_agents]
        if len(ids) != len(set(ids)):
            raise ValueError("sub-agents must be unique")
        return self

    @model_validator(mode="after")
    def _one_shape(self) -> Self:
        if self.sub_agents and self.specialists:
            raise ValueError("mixed_orchestration_shapes")
        if not self.sub_agents and not self.specialists:
            raise ValueError(
                "orchestration_shape_required: legacy sub_agents or pinned specialists"
            )
        if self.specialists and (
            self.routing_strategy is not RoutingStrategy.LLM
            or self.max_delegation_depth != 2
            or self.execution_mode is not None
        ):
            raise ValueError("mixed_orchestration_shapes")
        if self.sub_agents and (
            self.sequence or self.rules or self.strategy is not OrchestrationStrategy.SEQUENTIAL
        ):
            raise ValueError("mixed_orchestration_shapes")
        return self

    @model_validator(mode="after")
    def _specialist_rules(self) -> Self:
        if not self.specialists:
            return self
        ids = [s.agent_id for s in self.specialists]
        orders = [s.order for s in self.specialists]
        if len(set(ids)) != len(ids) or len(set(orders)) != len(orders):
            raise ValueError("specialist agent ids and orders must be unique")
        known = set(ids)
        if self.fallback_agent_id is not None and self.fallback_agent_id not in known:
            raise ValueError("fallback must be a pinned specialist")
        if any(r.route_to not in known for r in self.rules):
            raise ValueError("rules may route only to pinned specialists")
        if any(step.agent_id not in known for step in self.sequence):
            raise ValueError("sequence may name only pinned specialists")
        if any(b.agent_id not in known for b in self.limits.specialist_budgets):
            raise ValueError("budgets may name only pinned specialists")
        if self.strategy is OrchestrationStrategy.RULES and not self.rules:
            raise ValueError("the rules strategy needs at least one rule")
        if self.rules and self.strategy is not OrchestrationStrategy.RULES:
            raise ValueError("rules are only valid with the rules strategy")
        if self.sequence and self.strategy is not OrchestrationStrategy.SEQUENTIAL:
            raise ValueError("a sequence is only valid with the sequential strategy")
        if (
            any(st.on_failure == "fallback" for st in self.sequence)
            and self.fallback_agent_id is None
        ):
            raise ValueError("on_failure=fallback needs an explicit fallback specialist")
        return self


SkillId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")]


class SkillRef(CoreModel):
    skill_id: SkillId
    config: FrozenJsonObject = Field(default_factory=dict)


class MCPServerRef(CoreModel):
    server_id: Identifier
    server_name: Label
    transport: Literal["sse", "http", "stdio"]
    endpoint: Annotated[str, StringConstraints(min_length=1, max_length=2048)]
    auth_ref: ProviderRef | None = None
    tool_filter: tuple[ToolName, ...] = ()


class CapabilitySettings(CoreModel):
    memory: MemorySettings | None = None
    rag: RAGSettings | None = None
    tools: ToolSettings | None = None
    guardrails: GuardrailSettings | None = None
    hitl: HITLSettings | None = None
    orchestration: OrchestrationSettings | None = None
    planning: PlanningSettings = Field(default_factory=PlanningSettings)
    builtin_skills: tuple[SkillRef, ...] = ()
    catalog_skills: tuple[SkillRef, ...] = ()
    mcp_servers: tuple[MCPServerRef, ...] = ()


class LimitSettings(CoreModel):
    rate_limit_rpm: PositiveInt | None = None
    rate_limit_rpd: PositiveInt | None = None
    monthly_budget_usd: PositiveFloat | None = None
    daily_budget_tokens: PositiveInt | None = None
    """Declared but not enforced by the legacy runtime (reported as a warning)."""
    cost_budget_usd: PositiveFloat | None = None
    """Declared but not enforced by the legacy runtime (reported as a warning)."""

    @property
    def has_enforced_limits(self) -> bool:
        return any(
            v is not None
            for v in (self.rate_limit_rpm, self.rate_limit_rpd, self.monthly_budget_usd)
        )


class DelegationOrigin(StrEnum):
    DEFAULT = "default"
    LEGACY_COMPAT = "legacy_compat"
    CUSTOMER_APPROVED = "customer_approved"


class DelegationAcceptance(CoreModel):
    """Specialist-side authorization (draft.11 X11-5): which orchestrator may delegate to
    this agent, up to which risk, and whether a forwarded end-user subject is accepted."""

    orchestrator_agent_id: AgentId
    max_risk: DelegableRisk = "MEDIUM"
    accept_delegated_subjects: bool = False


class IdentitySettings(CoreModel):
    """LD-3 (policy still open): delegation is DISABLED unless explicitly enabled with a
    recorded origin. New agents never enable it automatically.

    draft.11: ``accept_delegation_from`` (empty → this agent refuses every delegation) and
    ``high_risk_initiator_scopes`` (verified scopes that give an initiating principal HIGH
    authority; D11-2: never the principal type alone). Both are hash-neutral at default."""

    CANONICAL_OMIT_IF_DEFAULT: ClassVar[frozenset[str]] = frozenset(
        {"accept_delegation_from", "high_risk_initiator_scopes"}
    )

    delegated_subjects: DelegationMode = DelegationMode.DISABLED
    delegation_origin: DelegationOrigin = DelegationOrigin.DEFAULT
    accept_delegation_from: tuple[DelegationAcceptance, ...] = Field(default=(), max_length=64)
    high_risk_initiator_scopes: tuple[OperatorScopeText, ...] = Field(default=(), max_length=16)

    @model_validator(mode="after")
    def _unique_acceptance(self) -> Self:
        ids = [a.orchestrator_agent_id for a in self.accept_delegation_from]
        if len(ids) != len(set(ids)):
            raise ValueError("one acceptance entry per orchestrator")
        return self

    @model_validator(mode="after")
    def _explicit_enablement(self) -> Self:
        if (
            self.delegated_subjects is DelegationMode.ENABLED
            and self.delegation_origin is DelegationOrigin.DEFAULT
        ):
            raise ValueError("delegation can only be enabled with an explicit origin")
        return self


# --- definition ----------------------------------------------------------------------


class AgentDefinition(CoreModel):
    definition_schema_version: Literal["1"] = DEFINITION_SCHEMA_VERSION
    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    name: Label
    role: AgentRole
    model: ModelSettings
    prompt: PromptSettings
    output: OutputSettings = Field(default_factory=OutputSettings)
    capabilities: CapabilitySettings = Field(default_factory=CapabilitySettings)
    limits: LimitSettings = Field(default_factory=LimitSettings)
    identity: IdentitySettings = Field(default_factory=IdentitySettings)
    audit_enabled: bool = True
    observability_enabled: bool = True
    provenance: Literal["legacy_projection", "factory"]
    """draft.4: ``legacy_projection`` only from ``project_legacy_configuration``. Legacy-only
    policy origins are valid only on legacy-projected definitions."""

    @model_validator(mode="after")
    def _guardrail_exception(self) -> Self:
        guardrails = self.capabilities.guardrails
        exception = guardrails.legacy_exception if guardrails is not None else None
        if exception is None:
            return self
        if self.provenance != "legacy_projection":
            raise ValueError("guardrail exceptions are for legacy-projected definitions only")
        if (exception.tenant_id, exception.agent_id) != (self.tenant_id, self.agent_id):
            raise ValueError("guardrail exception is for another tenant or agent")
        return self

    @model_validator(mode="after")
    def _tool_policies(self) -> Self:
        tools = self.capabilities.tools
        if tools is None:
            return self
        for policy in tools.policies:
            if policy.review.origin in _LEGACY_ONLY_ORIGINS and (
                self.provenance != "legacy_projection"
            ):
                raise ValueError("legacy-only policy origin on a non-legacy definition")
            exception = policy.review.migration_exception
            if exception is not None and (
                exception.tenant_id != self.tenant_id or exception.agent_id != self.agent_id
            ):
                raise ValueError("migration exception is for another tenant or agent")
        problems = tool_name_problems(self.model.provider.value, exposed_operations(tools))
        if problems:
            raise ValueError(f"model-visible tool names rejected: {problems[0][0]}")
        return self

    @model_validator(mode="after")
    def _role_matches_orchestration(self) -> Self:
        orchestrating = self.capabilities.orchestration is not None
        if (self.role is AgentRole.ORCHESTRATOR) != orchestrating:
            raise ValueError("role_orchestration_mismatch")
        if orchestrating:
            if self.capabilities.orchestration is None:  # explicit: survives python -O
                raise AssertionError("internal invariant violated: orchestration is None")
            if self.agent_id in self.capabilities.orchestration.agent_ids:
                raise ValueError("an orchestrator cannot delegate to itself")
        return self
