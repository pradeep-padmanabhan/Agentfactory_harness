"""Phase 3.1 regressions (P3-F1, P3-F2, P3-F8, P3-F12) from the Phase 3 review probes.

Each test pins one behaviour from ``docs/architecture/P0_PHASE3_1_PLAN.md`` §3.
"""

import asyncio
from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    KnowledgeBaseRef,
    ProjectionError,
    ProjectionOptions,
    ToolPolicy,
    project_legacy_configuration,
    to_requirements,
)
from panasa_runtime_core.contracts import DelegationMode
from panasa_runtime_core.registry import CapabilityName, RequirementLevel
from panasa_runtime_core.testing.builders import NOW
from tests.legacy_parity.fake_catalog import (
    RESOLVER_FAILURE_SENTINEL,
    FakeCatalog,
    agent_fields,
    load_fixture,
    project,
    projected_source_hash,
    stored_dict,
    with_changes,
)

WIZARD, PLANNER, KYC = "wizard_kb_tools", "task_planner", "pre_wizard_kyc"
WILDCARDS = ["*", "all", "admin", "ALL", "Admin", " admin ", "\t*\n"]


def _problems(name: str, configuration: Any = None, **catalog: Any) -> set[tuple[str, str]]:
    with pytest.raises(ProjectionError) as info:
        project(name, configuration, catalog=FakeCatalog(**catalog))
    return set(info.value.problems)


def _kyc_policy(**policy: Any) -> dict[str, Any]:
    base = {"tool": "companies-house", "allowed": True, "risk": "LOW", "scope": None}
    return with_changes(KYC, tool_policies=[{**base, **policy}])


# --- P3-F1: a resolver must echo the requested id ---------------------------------------


@pytest.mark.parametrize(
    ("name", "kind", "field"),
    [
        (WIZARD, "knowledge_base", "kb_id"),
        (WIZARD, "connector", "tool_instances[0].connector_id"),
        (WIZARD, "guardrail_policy", "guardrail_policy_id"),
    ],
)
def test_f1_resolver_returning_another_id_is_rejected(name: str, kind: str, field: str) -> None:
    assert (f"resolver_mismatch:{kind}", field) in _problems(name, wrong_id=frozenset({kind}))


def test_f1_swapped_knowledge_base_of_another_tenant_is_never_bound() -> None:
    """The Phase 3 review probe: a swapped KB reference used to be accepted."""

    class Swapping(FakeCatalog):
        def resolve_knowledge_base(self, tenant_id: str, kb_id: str) -> KnowledgeBaseRef | None:
            return KnowledgeBaseRef(kb_id="kb-of-another-tenant", provider_kb_ref="KBX")

    with pytest.raises(ProjectionError) as info:
        project(WIZARD, catalog=Swapping())
    assert ("resolver_mismatch:knowledge_base", "kb_id") in info.value.problems


@pytest.mark.parametrize("name", [WIZARD, PLANNER, KYC])
def test_f1_correct_resolver_is_unaffected(name: str) -> None:
    assert project(name).definition.agent_id == load_fixture(name)["agent"]["agent_id"]


# --- P3-F2: wildcard scopes ---------------------------------------------------------------


@pytest.mark.parametrize("scope", WILDCARDS)
def test_f2_projection_rejects_wildcard_scope(scope: str) -> None:
    assert ("invalid_scope", "tool_policies[0].scope") in _problems(KYC, _kyc_policy(scope=scope))


@pytest.mark.parametrize("scope", ["project:*", "project:X", "allowed", "administrator"])
def test_f2_non_wildcard_scopes_are_accepted(scope: str) -> None:
    tools = project(KYC, _kyc_policy(scope=scope)).definition.capabilities.tools
    assert tools is not None and tools.policies[0].data_scope == (scope,)


def test_f2_no_scope_is_accepted() -> None:
    tools = project(KYC, _kyc_policy(scope=None)).definition.capabilities.tools
    assert tools is not None and tools.policies[0].data_scope == ()


@pytest.mark.parametrize("scope", WILDCARDS)
def test_f2_model_rejects_wildcard_scope_outside_projection(scope: str) -> None:
    with pytest.raises(ValidationError):
        ToolPolicy.model_validate(_reviewed_policy(scope))


def _reviewed_policy(scope: str) -> dict[str, Any]:
    return {
        "tool_name": "companies-house",
        "effect": "allow",
        "operations": [
            {
                "operation": "invoke",
                "registry_tool_id": "companies-house",
                "declared_risk": "LOW",
                "effective_risk": "LOW",
            }
        ],
        "data_scope": [scope],
        "review": {"origin": "customer_authored", "reviewed_by_ref": "r-1", "reviewed_at": NOW},
    }


# --- P3-F8: policies for tools that are not bound -----------------------------------------


def test_f8_policy_for_unbound_tool_is_dropped_with_warning() -> None:
    cfg = with_changes(
        KYC,
        tool_policies=[
            {"tool": "companies-house", "risk": "LOW"},
            {"tool": "stale-tool", "risk": "DESTRUCTIVE"},
        ],
    )
    result = project(KYC, cfg)
    tools = result.definition.capabilities.tools
    assert tools is not None
    assert [p.tool_name for p in tools.policies] == ["companies-house"]
    assert [b.tool_name for b in tools.bindings] == ["companies-house"]
    warnings = {(w.code, w.field) for w in result.report.warnings}
    assert ("policy_for_unbound_tool", "tool_policies[1]") in warnings
    assert "tool_policies[1]" in result.report.unmapped


def test_f8_dropped_policy_grants_nothing() -> None:
    """A stale DESTRUCTIVE policy neither binds a tool nor changes requirements."""
    cfg = with_changes(KYC, tool_policies=[{"tool": "stale-tool", "risk": "DESTRUCTIVE"}])
    definition = project(KYC, cfg).definition
    tools = definition.capabilities.tools
    assert tools is not None
    assert "stale-tool" not in {b.tool_name for b in tools.bindings}
    assert tools.policies == ()
    baseline = to_requirements(project(KYC, with_changes(KYC, tool_policies=[])).definition)
    assert to_requirements(definition) == baseline


@pytest.mark.parametrize("tool", [None, "", 7])
def test_f8_policy_without_tool_name_is_still_an_error(tool: Any) -> None:
    cfg = with_changes(KYC, tool_policies=[{"tool": tool, "risk": "LOW"}])
    assert ("invalid_value", "tool_policies[0].tool") in _problems(KYC, cfg)


def test_f8_policy_without_tool_key_is_an_error() -> None:
    cfg = with_changes(KYC, tool_policies=[{"risk": "LOW"}])
    assert ("invalid_value", "tool_policies[0].tool") in _problems(KYC, cfg)


def test_f8_high_risk_policy_for_bound_tool_still_requires_hitl() -> None:
    cfg = with_changes(KYC, tool_policies=[{"tool": "companies-house", "risk": "DESTRUCTIVE"}])
    requirements = to_requirements(project(KYC, cfg).definition)
    assert requirements.for_capability(CapabilityName.HITL).level is RequirementLevel.REQUIRED
    assert requirements.for_capability(CapabilityName.STATE).level is RequirementLevel.REQUIRED


# --- P3-F12: resolver exceptions ----------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "kind", "field"),
    [
        (WIZARD, "knowledge_base", "kb_id"),
        (WIZARD, "connector", "tool_instances[0].connector_id"),
        (WIZARD, "guardrail_policy", "guardrail_policy_id"),
        (KYC, "tool_executor", "tools[0]"),
    ],
)
def test_f12_resolver_exception_becomes_safe_problem(name: str, kind: str, field: str) -> None:
    with pytest.raises(ProjectionError) as info:
        project(name, catalog=FakeCatalog(raises=frozenset({kind})))
    error = info.value
    assert (f"resolver_failed:{kind}", field) in error.problems
    assert RESOLVER_FAILURE_SENTINEL not in str(error)
    assert RESOLVER_FAILURE_SENTINEL not in repr(error.problems)
    assert error.__cause__ is None


def test_f12_other_problems_are_still_collected() -> None:
    cfg = with_changes(WIZARD, model_provider="unsupported")
    problems = _problems(WIZARD, cfg, raises=frozenset({"knowledge_base", "guardrail_policy"}))
    assert ("resolver_failed:knowledge_base", "kb_id") in problems
    assert ("resolver_failed:guardrail_policy", "guardrail_policy_id") in problems
    assert ("unsupported_model_provider", "model_provider") in problems


class _Interrupting(FakeCatalog):
    def __init__(self, exc: BaseException) -> None:
        super().__init__()
        self._exc = exc

    def resolve_knowledge_base(self, tenant_id: str, kb_id: str) -> KnowledgeBaseRef | None:
        raise self._exc


@pytest.mark.parametrize("exc", [asyncio.CancelledError(), KeyboardInterrupt()])
def test_f12_cancellation_and_interrupts_propagate(exc: BaseException) -> None:
    with pytest.raises(type(exc)):
        project(WIZARD, catalog=_Interrupting(exc))


# --- unchanged behaviour ------------------------------------------------------------------


def test_unchanged_unresolved_references_keep_their_codes() -> None:
    assert ("unresolved:knowledge_base", "kb_id") in _problems(
        WIZARD, missing=frozenset({"kb-kyc-policies"})
    )
    assert ("unresolved:tool_executor", "tool_instances[0]") in _problems(
        PLANNER, no_executor=frozenset({"conn-payroll-api"})
    )


def test_unchanged_empty_executor_reference_is_unresolved() -> None:
    class EmptyExecutor(FakeCatalog):
        def tool_executor_ref(self, agent_id: str, tool_id: str) -> str | None:
            return ""

    with pytest.raises(ProjectionError) as info:
        project(PLANNER, catalog=EmptyExecutor())
    assert ("unresolved:tool_executor", "tool_instances[0]") in info.value.problems


@pytest.mark.parametrize("name", [WIZARD, PLANNER, KYC])
def test_unchanged_legacy_config_hash(name: str) -> None:
    assert project(name).source_config_hash == projected_source_hash(name)


def test_unchanged_lookup_for_another_tenant_is_unresolved() -> None:
    with pytest.raises(ProjectionError) as info:
        project_legacy_configuration(
            agent_fields(WIZARD, tenant_id="tenant-other"),
            stored_dict(WIZARD),
            FakeCatalog(),
            ProjectionOptions(
                delegation_for_legacy=DelegationMode.DISABLED,
                grandfathered_legacy=True,
                migration_exceptions=(),
                as_of=NOW,
                legacy_operation_grants={},
            ),
        )
    assert ("unresolved:knowledge_base", "kb_id") in info.value.problems
