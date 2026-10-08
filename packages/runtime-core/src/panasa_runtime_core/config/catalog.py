"""Catalog references resolved at artifact-build time (D3).

The legacy runtime looked these up in Factory tables at startup
(``panasa-knowledge-bases``, ``panasa-guardrail-policies``). In the new model the
control plane resolves them when it builds the Definition Artifact, so the deployed
runtime never reads Factory tables. ``CatalogResolver`` is implemented by the control
plane; Core only defines the contract.
"""

from enum import StrEnum
from typing import Annotated, Protocol, runtime_checkable

from pydantic import Field, StringConstraints

from panasa_runtime_core.contracts.common import CoreModel, FrozenJsonObject, Identifier

ProviderRef = Annotated[
    str, StringConstraints(min_length=1, max_length=512, pattern=r"^[A-Za-z0-9][\x21-\x7e]*$")
]
"""Opaque provider reference (ARN, id, resource name). Printable ASCII, no spaces."""


class ExecutorType(StrEnum):
    HTTP = "http"
    LAMBDA = "lambda"
    SQL = "sql"
    MCP = "mcp"
    BUILTIN = "builtin"


class KnowledgeBaseRef(CoreModel):
    kb_id: Identifier
    provider_kb_ref: ProviderRef
    """e.g. the Bedrock knowledge-base id the legacy runtime resolved at startup."""


class GuardrailRef(CoreModel):
    policy_id: Identifier
    provider_guardrail_ref: ProviderRef
    provider_guardrail_version: Annotated[str, StringConstraints(min_length=1, max_length=64)]


class ConnectorSpec(CoreModel):
    """Connector catalog entry (legacy ``ConnectorRecord``). Carries no executor reference
    and no credentials; those come from the deployment and the connection."""

    connector_id: Identifier
    name: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    description: Annotated[str, StringConstraints(max_length=4096)] = ""
    executor_type: ExecutorType
    input_schema: FrozenJsonObject = Field(default_factory=dict)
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
