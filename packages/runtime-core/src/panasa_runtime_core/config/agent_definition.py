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

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Final, Literal, Self

from pydantic import (
    Field,
    NonNegativeInt,
    PositiveFloat,
    PositiveInt,
    StringConstraints,
    field_validator,
    model_validator,
)

from panasa_runtime_core.config.catalog import (
    ExecutorType,
    GuardrailRef,
    KnowledgeBaseRef,
    ProviderRef,
)
from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    FrozenJsonObject,
    Identifier,
    TenantId,
)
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


class ToolRisk(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    DESTRUCTIVE = "DESTRUCTIVE"


_APPROVAL_RISKS: Final = frozenset({ToolRisk.HIGH, ToolRisk.DESTRUCTIVE})

WILDCARD_SCOPES: Final = frozenset({"*", "all", "admin"})
"""Scopes the legacy validator rejects (``config_validator.py:26``). Partial patterns such
as ``project:*`` are allowed, as in the legacy tool registry's ``allowed_scopes``."""


def is_wildcard_scope(scope: str) -> bool:
    """Case-insensitive like legacy; surrounding whitespace is also ignored (P3-F2)."""
    return scope.strip().casefold() in WILDCARD_SCOPES


class ToolPolicy(CoreModel):
    tool_name: ToolName
    allowed: bool = True
    risk: ToolRisk = ToolRisk.LOW
    requires_human_approval: bool = False
    """Can only ADD an approval requirement; HIGH/DESTRUCTIVE always require approval."""
    scope: Annotated[str, StringConstraints(max_length=256)] | None = None

    @field_validator("scope")
    @classmethod
    def _no_wildcard_scope(cls, value: str | None) -> str | None:
        if value is not None and is_wildcard_scope(value):
            raise ValueError("wildcard scope is not allowed")
        return value

    @property
    def needs_approval(self) -> bool:
        return self.allowed and (self.risk in _APPROVAL_RISKS or self.requires_human_approval)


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
        return self

    @property
    def needs_approval(self) -> bool:
        return any(p.needs_approval for p in self.policies)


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


class GuardrailSettings(CoreModel):
    policy: GuardrailRef | None = None
    flags: GuardrailFlags = Field(default_factory=GuardrailFlags)


class HITLSettings(CoreModel):
    enabled: bool
    trigger_conditions: tuple[Condition, ...] = Field(default=(), max_length=32)
    timeout_hours: int = Field(default=24, ge=1, le=720)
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
