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


NO_ARGUMENTS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {},
    "additionalProperties": False,
}
"""P2-R1 D-F01-1: the explicit form for a tool that takes no arguments."""


def tool_binding(name: str = "lookup", **overrides: Any) -> dict[str, Any]:
    """A tool binding with an explicit no-arguments schema by default (P2-R1 D-F01-1:
    an absent or empty schema is refused for a binding with an ALLOW policy)."""
    return {
        "tool_name": name,
        "executor_type": "http",
        "executor_ref": f"panasa-agent-a-tool-{name}",
        "input_schema": dict(NO_ARGUMENTS_SCHEMA),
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


# --- tool idempotency (draft.16) ------------------------------------------------------


def evidence(*covers: str, evidence_id: str = "ev-1") -> dict[str, Any]:
    return {
        "evidence_id": evidence_id,
        "kind": "sandbox_integration_test",
        "covers": list(covers),
        "adapter_version": "1.0.0",
        "result_digest": "sha256:" + "e" * 64,
        "recorded_at": NOW,
    }


def capability_record(
    tool: str = "pay",
    operation: str = "invoke",
    *,
    idempotency: str = "keyed",
    takeover_resend: bool = False,
    lookup: bool = False,
    **overrides: Any,
) -> dict[str, Any]:
    """A valid, approved idempotency capability record for ``tool_binding(tool)``."""
    covers = ["duplicate", "concurrent", "parameter_mismatch", "expiry"]
    if lookup:
        covers.append("lookup")
    record: dict[str, Any] = {
        "capability_id": f"cap-{tool}-{operation}",
        "version": 1,
        "provider": f"panasa-agent-a-tool-{tool}",
        "tool_name": tool,
        "operation": operation,
        "adapter_id": "local-keyed-fake",
        "adapter_versions": ["1.0.0"],
        "idempotency": idempotency,
        "documentation_ref": "https://example.invalid/docs/idempotency (retrieved 2026-10-28)",
        "key_transport": "header:Idempotency-Key",
        "key_max_length": 255,
        "key_charset": "alnum_dash",
        "key_scope": "per account",
        "retention_window_s": 86_400,
        "duplicate_behaviour": "returns_original_result",
        "parameter_mismatch_behaviour": "rejects",
        "concurrent_request_behaviour": "rejects_in_progress",
        "expired_key_behaviour": "treated_as_new",
        "lookup": (
            {
                "side_effect_free": True,
                "authoritative_for": ["executed", "not_executed"],
                "consistency": "strong",
                "max_visibility_delay_s": 0,
            }
            if lookup
            else None
        ),
        "takeover_resend": (
            {
                "concurrent_same_key": "rejects_in_progress",
                "stale_request_bound_s": 60,
                "documentation_ref": "https://example.invalid/docs/deadlines",
                "evidence": [evidence("concurrent", "takeover_stale_request", evidence_id="ev-2")],
            }
            if takeover_resend
            else None
        ),
        "evidence": [evidence(*covers)],
        "authored_by": "author-1",
        "approved_by": "approver-1",
        "approved_at": NOW,
        "valid_until": datetime(2027, 10, 8, 12, 0, tzinfo=UTC),
        "status": "approved",
    }
    record.update(overrides)
    return record


def capability_ref(record: dict[str, Any]) -> dict[str, Any]:
    from panasa_runtime_core.config import ToolIdempotencyCapability, capability_digest

    model = ToolIdempotencyCapability.model_validate(record)
    return {
        "capability_id": model.capability_id,
        "version": model.version,
        "digest": capability_digest(model),
    }


def keyed_tools(
    record: dict[str, Any] | None = None,
    *,
    risk: str = "LOW",
    business_dedupe: dict[str, Any] | None = None,
    extra_bindings: tuple[str, ...] = ("lookup",),
) -> dict[str, Any]:
    """Tool settings with a ``pay`` tool whose ``invoke`` is keyed (or ``NONE`` when
    ``record`` is ``None``), plus plain ``NONE`` tools."""
    pay = policy("pay", risk)
    op = pay["operations"][0]
    if record is not None:
        op["idempotency"] = record["idempotency"]
        op["idempotency_capability"] = capability_ref(record)
    if business_dedupe is not None:
        op["business_dedupe"] = business_dedupe
    return {
        "bindings": [tool_binding("pay"), *(tool_binding(n) for n in extra_bindings)],
        "policies": [pay, *(policy(n) for n in extra_bindings)],
        "idempotency_capabilities": [record] if record is not None else [],
    }
