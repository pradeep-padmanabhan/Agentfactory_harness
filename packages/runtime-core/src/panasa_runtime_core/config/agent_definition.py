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

import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Final, Literal, NamedTuple, Self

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
from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    FrozenJsonObject,
    Identifier,
    ReasonCode,
    TenantId,
)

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
    knowledge_base: KnowledgeBaseRef
    top_k: int = Field(default=5, ge=1, le=50)
    reranking_enabled: bool = True
    hybrid_mode: bool = False
    fusion_weight: float = Field(default=0.5, ge=0.0, le=1.0)
    reranker_model: ModelId | None = None
    filter_threshold: float | None = Field(default=None, ge=0.0, le=1.0)


class ToolBinding(CoreModel):
    tool_name: ToolName
    description: ShortText = ""
    input_schema: FrozenJsonObject = Field(default_factory=dict)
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


class OperationPolicy(CoreModel):
    operation: OperationName
    registry_tool_id: Identifier | None
    """Registry entry of this operation. ``None`` only for DENY policies or under a
    migration exception (unregistered operation)."""
    declared_risk: ToolRisk
    effective_risk: ToolRisk
    """``max(declared_risk, registry risk_level)``; every control uses this value."""
    requires_human_approval: bool = False
    """Can only ADD an approval requirement (LD-4)."""

    @model_validator(mode="after")
    def _effective_not_lower(self) -> Self:
        if risk_rank(self.effective_risk) < risk_rank(self.declared_risk):
            raise ValueError("effective_risk can never be lower than declared_risk")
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
    bindings: tuple[ToolBinding, ...] = Field(min_length=1, max_length=128)
    policies: tuple[ToolPolicy, ...] = ()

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
    exposed: list[ExposedOperation] = []
    for policy in tools.policies:
        if policy.effect is not ToolEffect.ALLOW:
            continue
        binding = bindings[policy.tool_name]
        for op in policy.operations:
            exposed.append(
                ExposedOperation(
                    model_visible_name=model_visible_name(binding, op.operation),
                    tool_name=policy.tool_name,
                    operation=op.operation,
                    effective_risk=op.effective_risk,
                    needs_approval=op.needs_approval,
                    migration_exception=policy.review.migration_exception,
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


class OrchestrationSettings(CoreModel):
    sub_agents: tuple[SubAgentRef, ...] = Field(min_length=1, max_length=64)
    routing_strategy: RoutingStrategy = RoutingStrategy.LLM
    fallback_agent_id: AgentId | None = None
    max_delegation_depth: int = Field(default=2, ge=1, le=5)
    execution_mode: Annotated[str, StringConstraints(max_length=32)] | None = None

    @model_validator(mode="after")
    def _unique(self) -> Self:
        ids = [s.agent_id for s in self.sub_agents]
        if len(ids) != len(set(ids)):
            raise ValueError("sub-agents must be unique")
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


class IdentitySettings(CoreModel):
    """LD-3 (policy still open): delegation is DISABLED unless explicitly enabled with a
    recorded origin. New agents never enable it automatically."""

    delegated_subjects: DelegationMode = DelegationMode.DISABLED
    delegation_origin: DelegationOrigin = DelegationOrigin.DEFAULT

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
            assert self.capabilities.orchestration is not None
            if any(s.agent_id == self.agent_id for s in self.capabilities.orchestration.sub_agents):
                raise ValueError("an orchestrator cannot delegate to itself")
        return self
