"""Builders for valid test data: SecurityContext, ToolCall, AgentDefinition, tool policies.

Part of ``panasa_runtime_core.testing`` (P4-D7): test support only, never imported by runtime
code. Values are fixed and non-secret.
"""

from datetime import UTC, datetime
from typing import Any

from panasa_runtime_core.config import (
    AgentDefinition,
    DefinitionArtifact,
    GuardrailRef,
    KnowledgeBaseRef,
)
from panasa_runtime_core.contracts import (
    PrincipalType,
    SecurityContext,
    Subject,
    SubjectSource,
    ToolCall,
)

NOW = datetime(2026, 10, 8, 12, 0, tzinfo=UTC)

_DELEGATING = (PrincipalType.API_KEY, PrincipalType.SERVICE)


def make_ctx(
    *,
    tenant_id: str = "tenant-a",
    agent_id: str = "agent-a",
    principal_id: str = "backend-app",
    principal_type: PrincipalType = PrincipalType.API_KEY,
    subject_id: str | None = "user-1",
    source: SubjectSource | None = None,
) -> SecurityContext:
    """Build a valid SecurityContext. With a subject, API-key/service principals get a
    DELEGATED subject and JWT principals an AUTHENTICATED one, unless ``source`` is given."""
    if subject_id is None:
        subject = Subject()
    else:
        if source is None:
            source = (
                SubjectSource.DELEGATED
                if principal_type in _DELEGATING
                else SubjectSource.AUTHENTICATED
            )
        subject = Subject(
            subject_id=subject_id,
            source=source,
            asserted_by=principal_id if source is SubjectSource.DELEGATED else None,
        )
    return SecurityContext.issue(
        tenant_id=tenant_id,
        agent_id=agent_id,
        principal_id=principal_id,
        principal_type=principal_type,
        subject=subject,
        authenticated_at=NOW,
    )


def make_call(call_id: str = "call-1", tool_name: str = "lookup", **arguments: str) -> ToolCall:
    return ToolCall(call_id=call_id, tool_name=tool_name, arguments=dict(arguments))


def definition_data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "version": 1,
        "name": "Agent A",
        "role": "standard",
        "model": {"provider": "bedrock", "model_id": "anthropic.claude-3-5-sonnet"},
        "prompt": {"system_prompt": "You are a helpful agent."},
        "provenance": "factory",
    }
    data.update(overrides)
    return data


def make_definition(**overrides: Any) -> AgentDefinition:
    return AgentDefinition.model_validate(definition_data(**overrides))


def make_artifact(**overrides: Any) -> DefinitionArtifact:
    return DefinitionArtifact.build(make_definition(**overrides), created_at=NOW)


KB_REF = KnowledgeBaseRef(kb_id="kb-1", provider_kb_ref="BDRKB0001")
GUARDRAIL_REF = GuardrailRef(
    policy_id="gp-1", provider_guardrail_ref="gr-abc123", provider_guardrail_version="1"
)


def tool_binding(name: str = "lookup", **overrides: Any) -> dict[str, Any]:
    return {
        "tool_name": name,
        "executor_type": "http",
        "executor_ref": f"panasa-agent-a-tool-{name}",
        **overrides,
    }


def policy(
    tool: str = "lookup",
    risk: str = "LOW",
    *,
    effect: str = "allow",
    requires: bool = False,
    operations: tuple[str, ...] = ("invoke",),
    effective: str | None = None,
    registered: bool = True,
    origin: str = "customer_authored",
    **overrides: Any,
) -> dict[str, Any]:
    """A draft.4 tool policy: one OperationPolicy per operation, reviewed by default."""
    review: dict[str, Any] = {"origin": origin}
    if origin != "legacy_projected":
        review |= {"reviewed_by_ref": "reviewer-1", "reviewed_at": NOW}
    return {
        "tool_name": tool,
        "effect": effect,
        "operations": [
            {
                "operation": op,
                "registry_tool_id": f"reg-{tool}-{op}" if registered else None,
                "declared_risk": risk,
                "effective_risk": effective or risk,
                "requires_human_approval": requires,
            }
            for op in operations
        ],
        "review": review,
        **overrides,
    }


def orchestration(*sub_agents: str) -> dict[str, Any]:
    return {
        "sub_agents": [
            {"agent_id": a, "agent_name": a.title(), "capability_description": "does things"}
            for a in sub_agents or ("sub-1",)
        ]
    }


def specialist(
    agent_id: str, order: int = 0, *, version: int = 1, fill: str = "b"
) -> dict[str, Any]:
    """A draft.11 version- and hash-pinned specialist reference."""
    return {
        "agent_id": agent_id,
        "version": version,
        "definition_hash": "sha256:" + fill * 64,
        "agent_name": agent_id.title(),
        "capability_description": "does things",
        "order": order,
    }


def pinned_orchestration(*agent_ids: str, **overrides: Any) -> dict[str, Any]:
    """A draft.11 pinned orchestration (sequential by default)."""
    return {
        "specialists": [specialist(a, i) for i, a in enumerate(agent_ids or ("specialist-1",))],
        **overrides,
    }
