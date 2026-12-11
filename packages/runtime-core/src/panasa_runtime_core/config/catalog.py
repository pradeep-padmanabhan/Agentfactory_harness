"""Catalog references resolved at artifact-build time (D3).

The legacy runtime looked these up in Factory tables at startup
(``panasa-knowledge-bases``, ``panasa-guardrail-policies``). In the new model the
control plane resolves them when it builds the Definition Artifact, so the deployed
runtime never reads Factory tables. ``CatalogResolver`` is implemented by the control
plane; Core only defines the contract.
"""

from enum import StrEnum
from typing import Annotated, Final, Protocol, runtime_checkable

from pydantic import AfterValidator, AwareDatetime, StringConstraints

from panasa_runtime_core.contracts.common import CoreModel, FrozenJsonObject, Identifier
from panasa_runtime_core.contracts.references import (  # moved in draft.8; re-exported
    GuardrailRef as GuardrailRef,
)
from panasa_runtime_core.contracts.references import (
    KnowledgeBaseRef as KnowledgeBaseRef,
)
from panasa_runtime_core.contracts.references import (
    ProviderRef as ProviderRef,
)


class ExecutorType(StrEnum):
    HTTP = "http"
    LAMBDA = "lambda"
    SQL = "sql"
    MCP = "mcp"
    BUILTIN = "builtin"


class ToolRisk(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    DESTRUCTIVE = "DESTRUCTIVE"


_RISK_ORDER: Final = (ToolRisk.LOW, ToolRisk.MEDIUM, ToolRisk.HIGH, ToolRisk.DESTRUCTIVE)


def risk_rank(risk: ToolRisk) -> int:
    return _RISK_ORDER.index(risk)


def max_risk(*risks: ToolRisk) -> ToolRisk:
    """Highest of the given risks (draft.4: effective risk never below registry risk)."""
    return max(risks, key=risk_rank)


OperationName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
"""Operation of a tool (draft.4 D4-Q1a). Lower-case so model-visible names stay valid."""

INVOKE: Final = "invoke"
"""The single operation of a single-endpoint tool (all legacy tools)."""

WILDCARD_SCOPES: Final = frozenset({"*", "all", "admin"})
"""Scopes the legacy validator rejects (``config_validator.py:26``). Partial patterns such
as ``project:*`` are allowed, as in the legacy tool registry's ``allowed_scopes``."""


def is_wildcard_scope(scope: str) -> bool:
    """Case-insensitive like legacy; surrounding whitespace is also ignored (P3-F2)."""
    return scope.strip().casefold() in WILDCARD_SCOPES


def _no_wildcard(scope: str) -> str:
    if is_wildcard_scope(scope):
        raise ValueError("wildcard scope is not allowed")
    return scope


ScopeEntry = Annotated[
    str, StringConstraints(min_length=1, max_length=256), AfterValidator(_no_wildcard)
]


class ToolRegistryStatus(StrEnum):
    """Legacy tool-registry statuses (``tool_registry/models.py:19``)."""

    APPROVED = "APPROVED"
    DEPRECATED = "DEPRECATED"
    REJECTED = "REJECTED"


class ToolRegistryRef(CoreModel):
    """One tool-registry entry: a single OPERATION (draft.4 D4-Q1a, Option B)."""

    tool_id: Identifier
    """Registry id of the operation (e.g. ``jira_search``); not a connector id."""
    connector_id: Identifier | None
    """The connector this operation belongs to; ``None`` for a legacy ``tools[]`` entry."""
    operation: OperationName
    status: ToolRegistryStatus
    risk_level: ToolRisk
    allowed_scopes: tuple[Annotated[str, StringConstraints(min_length=1, max_length=256)], ...] = ()
    """Scope patterns (``fnmatch`` style, e.g. ``project:*``) a policy may use."""
    input_schema: FrozenJsonObject | None = None
    """draft.11 (X11-14): the operation's argument schema; required for an operation an
    admin-managed registry may APPROVE (must use the Harness argument-validator subset)."""
    output_schema: FrozenJsonObject | None = None
    reviewed_by_ref: Identifier | None = None
    reviewed_at: AwareDatetime | None = None


class ConnectorSpec(CoreModel):
    """Connector catalog entry (legacy ``ConnectorRecord``). Carries no executor reference
    and no credentials; those come from the deployment and the connection."""

    connector_id: Identifier
    name: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    description: Annotated[str, StringConstraints(max_length=4096)] = ""
    executor_type: ExecutorType
    input_schema: FrozenJsonObject | None = None
    """P2-R1 D-F01-1: ``None`` = not configured (a projected binding with an ALLOW policy
    is then refused); never defaulted to ``{}``."""
    endpoint_template: Annotated[str, StringConstraints(max_length=2048)] | None = None


@runtime_checkable
class CatalogResolver(Protocol):
    """Pure lookups used while building an artifact. ``None`` means unresolved, which the
    projection always rejects (never a silent drop)."""

    def resolve_knowledge_base(self, tenant_id: str, kb_id: str) -> KnowledgeBaseRef | None: ...

    def resolve_guardrail_policy(self, tenant_id: str, policy_id: str) -> GuardrailRef | None: ...

    def resolve_connector(self, tenant_id: str, connector_id: str) -> ConnectorSpec | None: ...

    def tool_executor_ref(self, agent_id: str, tool_id: str) -> str | None:
        """Executor reference for a deployed per-agent tool (e.g. legacy Lambda name)."""
        ...

    def resolve_tool_registry(self, tenant_id: str, tool_id: str) -> ToolRegistryRef | None:
        """Registry entry by registry id (legacy ``tools[]`` path). Must echo ``tool_id``."""
        ...

    def resolve_connector_operations(
        self, tenant_id: str, connector_id: str
    ) -> tuple[ToolRegistryRef, ...]:
        """All registry entries of a connector, any status. Every returned entry must carry
        ``connector_id``. An empty tuple means the connector has no registered operation."""
        ...
