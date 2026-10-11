"""P3-Q1 requirement derivation and cross-field validation; bridge to the Phase 2 registry."""

import pytest

from panasa_runtime_core.config import (
    AgentDefinition,
    Severity,
    requires_tool_approval,
    to_requirements,
    validate_definition,
)
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistry,
    CapabilityResolutionError,
    RequirementLevel,
    RuntimeEnvironment,
)
from panasa_runtime_core.testing.builders import (
    KB_REF,
    make_definition,
    orchestration,
    policy,
    tool_binding,
)
from tests.unit.registry.conftest import register

C = CapabilityName
REQ, OPT, DIS = RequirementLevel.REQUIRED, RequirementLevel.OPTIONAL, RequirementLevel.DISABLED
GUARDRAIL_REF = {
    "policy_id": "gp-1",
    "provider_guardrail_ref": "gr-1",
    "provider_guardrail_version": "1",
}


def _levels(definition: AgentDefinition) -> dict[CapabilityName, RequirementLevel]:
    req = to_requirements(definition)
    return {c: req.for_capability(c).level for c in CapabilityName}


def test_minimal_definition_derivation() -> None:
    levels = _levels(make_definition(audit_enabled=False))
    assert levels[C.CONTEXT] is REQ and levels[C.AUTHENTICATION] is REQ
    for c in (C.TELEMETRY, C.RECOVERY, C.EVALUATION):
        assert levels[c] is OPT
    for c in (
        C.MEMORY,
        C.RAG,
        C.TOOLS,
        C.GUARDRAILS,
        C.QUOTA,
        C.AUDIT,
        C.HITL,
        C.STATE,
        C.PLANNING,
    ):
        assert levels[c] is DIS


@pytest.mark.parametrize(
    ("overrides", "capability"),
    [
        ({"capabilities": {"memory": {"memory_type": "session"}}}, C.MEMORY),
        ({"capabilities": {"rag": {"knowledge_base": KB_REF}}}, C.RAG),
        ({"capabilities": {"tools": {"bindings": [tool_binding()]}}}, C.TOOLS),
        ({"capabilities": {"guardrails": {"policy": GUARDRAIL_REF}}}, C.GUARDRAILS),
        ({"limits": {"monthly_budget_usd": 10.0}}, C.QUOTA),
        ({"limits": {"rate_limit_rpm": 60}}, C.QUOTA),
        ({"audit_enabled": True}, C.AUDIT),
        ({"capabilities": {"hitl": {"enabled": True}}}, C.HITL),
        ({"capabilities": {"hitl": {"enabled": True}}}, C.STATE),
    ],
)
def test_capability_required_when_configured(
    overrides: dict[str, object], capability: CapabilityName
) -> None:
    assert _levels(make_definition(**overrides))[capability] is REQ


def test_memory_none_and_guardrail_flags_without_policy_stay_disabled() -> None:
    d = make_definition(capabilities={"memory": {"memory_type": "none"}, "guardrails": {}})
    assert _levels(d)[C.MEMORY] is DIS and _levels(d)[C.GUARDRAILS] is DIS


def test_declared_only_limits_do_not_require_quota() -> None:
    d = make_definition(limits={"daily_budget_tokens": 1000})
    assert _levels(d)[C.QUOTA] is DIS


@pytest.mark.parametrize("risk", ["HIGH", "DESTRUCTIVE"])
def test_high_risk_tool_requires_hitl_and_state(risk: str) -> None:
    d = make_definition(
        capabilities={
            "tools": {
                "bindings": [tool_binding("transfer")],
                "policies": [policy("transfer", risk)],
            }
        }
    )
    assert requires_tool_approval(d)
    levels = _levels(d)
    assert levels[C.HITL] is REQ and levels[C.STATE] is REQ


def test_explicit_approval_on_low_risk_tool_requires_hitl() -> None:
    d = make_definition(
        capabilities={
            "tools": {
                "bindings": [tool_binding()],
                "policies": [policy("lookup", requires=True)],
            }
        }
    )
    assert _levels(d)[C.HITL] is REQ


def test_low_risk_tool_does_not_require_hitl() -> None:
    d = make_definition(
        capabilities={"tools": {"bindings": [tool_binding()], "policies": [policy("lookup")]}}
    )
    assert _levels(d)[C.HITL] is DIS


async def test_high_risk_tool_never_runs_without_hitl_provider_in_production() -> None:
    """Condition 8: approval cannot be bypassed by a missing provider."""
    d = make_definition(
        audit_enabled=False,
        capabilities={
            "tools": {
                "bindings": [tool_binding("transfer")],
                "policies": [policy("transfer", "DESTRUCTIVE")],
            }
        },
    )
    registry = CapabilityRegistry()
    for capability in (C.CONTEXT, C.AUTHENTICATION, C.TOOLS):
        register(registry, capability)
    with pytest.raises(CapabilityResolutionError) as info:
        registry.resolve(to_requirements(d), RuntimeEnvironment.PRODUCTION)
    problems = dict(info.value.problems)
    assert problems["hitl"] == "required_capability_missing"
    assert problems["state"] == "required_capability_missing"


def test_derived_requirements_resolve_when_providers_present() -> None:
    d = make_definition(audit_enabled=False, capabilities={"rag": {"knowledge_base": KB_REF}})
    registry = CapabilityRegistry()
    for capability in (C.CONTEXT, C.AUTHENTICATION, C.RAG):
        register(registry, capability)
    resolved = registry.resolve(to_requirements(d), RuntimeEnvironment.PRODUCTION)
    assert resolved.is_bound(C.RAG) and not resolved.is_bound(C.TOOLS)


def test_validation_warnings() -> None:
    d = make_definition(
        capabilities={
            "memory": {"memory_type": "persistent"},
            "tools": {"bindings": [tool_binding()]},
            "guardrails": {},
        },
        limits={"daily_budget_tokens": 1000},
    )
    codes = {p.code for p in validate_definition(d, RuntimeEnvironment.PRODUCTION)}
    assert {
        "persistent_memory_needs_subject",
        "tool_without_policy_denied",
        "guardrail_flags_without_policy",
        "no_guardrail_policy_in_production",
        "declared_not_enforced",
    } <= codes


def test_validation_error_for_self_fallback() -> None:
    orch = {**orchestration(), "fallback_agent_id": "agent-a"}
    d = make_definition(role="orchestrator", capabilities={"orchestration": orch})
    problems = validate_definition(d, RuntimeEnvironment.TEST)
    assert any(p.code == "fallback_is_self" and p.severity is Severity.ERROR for p in problems)
