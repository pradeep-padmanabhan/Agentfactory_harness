"""draft.4 §2 (tool registry, Option B, migration exceptions) and §4 (per-operation policy).

Each test names the approved rule it pins (`proposals/CONTRACT_DRAFT4_PROPOSAL.md` rev. 3).
"""

from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    AgentDefinition,
    MigrationException,
    PolicyOrigin,
    ProjectionError,
    ProjectionResult,
    ToolPolicy,
    ToolRegistryStatus,
    ToolRisk,
    exposed_operations,
    to_requirements,
    validate_definition,
)
from panasa_runtime_core.registry import CapabilityName, RequirementLevel, RuntimeEnvironment
from tests.factories import NOW
from tests.legacy_parity.fake_catalog import FakeCatalog, load_fixture, project, with_changes
from tests.unit.config.conftest import make_definition, policy, tool_binding

WIZARD, PLANNER, KYC = "wizard_kb_tools", "task_planner", "pre_wizard_kyc"


def _problems(name: str, cfg: Any = None, **kw: Any) -> set[tuple[str, str]]:
    with pytest.raises(ProjectionError) as info:
        project(name, cfg, **kw)
    return set(info.value.problems)


def _warnings(result: ProjectionResult) -> set[tuple[str, str]]:
    return {(w.code, w.field) for w in result.report.warnings}


def _kyc(**policy_fields: Any) -> dict[str, Any]:
    return with_changes(
        KYC, tool_policies=[{"tool": "companies-house", "risk": "LOW", **policy_fields}]
    )


def _planner_with_policy(**policy_fields: Any) -> dict[str, Any]:
    return with_changes(
        PLANNER, tool_policies=[{"tool": "conn-payroll-api", "risk": "LOW", **policy_fields}]
    )


def _exception(**overrides: Any) -> MigrationException:
    agent = load_fixture(PLANNER)["agent"]
    data: dict[str, Any] = {
        "exception_id": "mx-1",
        "tenant_id": agent["tenant_id"],
        "agent_id": agent["agent_id"],
        "tool_name": "conn-payroll-api",
        "operations": ["invoke"],
        "approved_by_ref": "customer-approver-1",
        "approved_at": NOW - timedelta(days=1),
        "expires_at": NOW + timedelta(days=30),
        "reason_code": "registry_backfill_pending",
    }
    data.update(overrides)
    return MigrationException.model_validate(data)


def _level(definition: AgentDefinition, capability: CapabilityName) -> RequirementLevel:
    return to_requirements(definition).for_capability(capability).level


# --- §2 Option B: operations come from the registry ------------------------------------


def test_connector_operations_come_from_registry_entries() -> None:
    tools = project(WIZARD).definition.capabilities.tools
    assert tools is not None
    operations = {b.tool_name: b.operations for b in tools.bindings}
    assert operations["conn-jira"] == ("create_issue", "search")
    assert operations["conn-companies-house"] == ("lookup",)


def test_unregistered_connector_without_policy_is_reported_and_denied() -> None:
    result = project(PLANNER)
    tools = result.definition.capabilities.tools
    assert tools is not None and tools.bindings[0].operations == ("invoke",)
    assert ("unregistered_tool", "tool_instances[0]") in _warnings(result)
    assert exposed_operations(tools) == ()  # no policy: nothing exposed


def test_legacy_tools_entry_maps_to_registry_invoke_operation() -> None:
    tools = project(KYC, _kyc()).definition.capabilities.tools
    assert tools is not None
    op = tools.policies[0].operations[0]
    assert (op.operation, op.registry_tool_id) == ("invoke", "companies-house")
    assert tools.policies[0].review.origin is PolicyOrigin.LEGACY_PROJECTED


# --- §2.3 status x grandfathering table -------------------------------------------------


@pytest.mark.parametrize("grandfathered", [True, False])
def test_approved_registry_entry_is_usable(grandfathered: bool) -> None:
    assert project(KYC, _kyc(), grandfathered=grandfathered).definition.capabilities.tools


def test_deprecated_entry_usable_with_warning_only_for_grandfathered() -> None:
    catalog = FakeCatalog(registry_status=ToolRegistryStatus.DEPRECATED)
    result = project(KYC, _kyc(), catalog=catalog, grandfathered=True)
    assert ("deprecated_tool", "tool_policies[0]") in _warnings(result)
    problems = _problems(KYC, _kyc(), catalog=catalog, grandfathered=False)
    assert ("unapproved_tool", "tool_policies[0]") in problems


@pytest.mark.parametrize("grandfathered", [True, False])
def test_rejected_entry_is_never_usable(grandfathered: bool) -> None:
    catalog = FakeCatalog(registry_status=ToolRegistryStatus.REJECTED)
    problems = _problems(KYC, _kyc(), catalog=catalog, grandfathered=grandfathered)
    assert ("unapproved_tool", "tool_policies[0]") in problems


@pytest.mark.parametrize("grandfathered", [True, False])
def test_unregistered_tool_with_allow_policy_is_blocked_by_default(grandfathered: bool) -> None:
    problems = _problems(PLANNER, _planner_with_policy(), grandfathered=grandfathered)
    assert ("unregistered_tool", "tool_policies[0]") in problems


def test_deny_policy_for_unregistered_tool_needs_no_registry_entry() -> None:
    result = project(PLANNER, _planner_with_policy(allowed=False))
    tools = result.definition.capabilities.tools
    assert tools is not None and exposed_operations(tools) == ()


@pytest.mark.parametrize(("name", "field"), [(KYC, "tools[0]"), (WIZARD, "tool_instances[0]")])
def test_registry_echo_and_failure_rules(name: str, field: str) -> None:
    cfg = _kyc() if name == KYC else None
    wrong = _problems(name, cfg, catalog=FakeCatalog(wrong_id=frozenset({"tool_registry"})))
    assert ("resolver_mismatch:tool_registry", field) in wrong
    failed = _problems(name, cfg, catalog=FakeCatalog(raises=frozenset({"tool_registry"})))
    assert ("resolver_failed:tool_registry", field) in failed


# --- §2.4 migration exceptions (D4-Q1b, D4-Q6) ------------------------------------------


def test_active_exception_authorizes_with_high_minimum_risk_and_mandatory_hitl() -> None:
    result = project(PLANNER, _planner_with_policy(), exceptions=(_exception(),))
    assert ("migration_exception_applied", "tool_policies[0]") in _warnings(result)
    definition = result.definition
    tools = definition.capabilities.tools
    assert tools is not None
    policy_ = tools.policies[0]
    assert policy_.review.origin is PolicyOrigin.MIGRATION_EXCEPTION
    op = policy_.operations[0]
    assert op.registry_tool_id is None
    assert (op.declared_risk, op.effective_risk) == (ToolRisk.LOW, ToolRisk.HIGH)
    assert op.needs_approval
    assert _level(definition, CapabilityName.HITL) is RequirementLevel.REQUIRED
    assert _level(definition, CapabilityName.STATE) is RequirementLevel.REQUIRED


def test_expired_exception_never_authorizes_execution() -> None:
    exception = _exception()
    definition = project(PLANNER, _planner_with_policy(), exceptions=(exception,)).definition
    (exposed,) = exposed_operations(definition.capabilities.tools)
    assert exposed.is_executable_at(NOW)
    assert not exposed.is_executable_at(exception.expires_at)
    assert not exposed.is_executable_at(exception.expires_at + timedelta(seconds=1))
    problems = validate_definition(
        definition, RuntimeEnvironment.PRODUCTION, as_of=exception.expires_at
    )
    assert any(p.code == "migration_exception_not_active" for p in problems)


def test_exception_expired_at_projection_time_is_reported() -> None:
    problems = _problems(
        PLANNER,
        _planner_with_policy(),
        exceptions=(_exception(),),
        as_of=NOW + timedelta(days=31),
    )
    assert ("migration_exception_expired", "tool_policies[0]") in problems


def test_exception_only_for_grandfathered_agents() -> None:
    problems = _problems(
        PLANNER, _planner_with_policy(), exceptions=(_exception(),), grandfathered=False
    )
    assert ("unregistered_tool", "tool_policies[0]") in problems


@pytest.mark.parametrize(
    "override",
    [
        {"tenant_id": "tenant-other"},
        {"agent_id": "another-agent"},
        {"tool_name": "conn-other"},
        {"operations": ["write"]},
    ],
)
def test_exception_scope_is_limited(override: dict[str, Any]) -> None:
    problems = _problems(PLANNER, _planner_with_policy(), exceptions=(_exception(**override),))
    assert ("unregistered_tool", "tool_policies[0]") in problems


def test_exception_never_overrides_rejected_registry_entry() -> None:
    catalog = FakeCatalog(registry_status=ToolRegistryStatus.REJECTED)
    kyc_exception = _exception(tool_name="companies-house")
    problems = _problems(KYC, _kyc(), catalog=catalog, exceptions=(kyc_exception,))
    assert ("unapproved_tool", "tool_policies[0]") in problems


@pytest.mark.parametrize(
    ("approved", "expires"),
    [
        (NOW, NOW + timedelta(days=90, seconds=1)),
        (NOW, NOW),
        (NOW, NOW - timedelta(days=1)),
    ],
)
def test_exception_duration_bounded(approved: Any, expires: Any) -> None:
    with pytest.raises(ValidationError):
        _exception(approved_at=approved, expires_at=expires)


def test_exception_of_exactly_90_days_is_allowed() -> None:
    assert _exception(approved_at=NOW, expires_at=NOW + timedelta(days=90)).is_active(NOW)


# --- §4 effective risk -------------------------------------------------------------------


def test_legacy_low_risk_raised_to_registry_floor_and_hitl_required() -> None:
    catalog = FakeCatalog()
    catalog.registry["companies-house"] = catalog.registry["companies-house"].model_copy(
        update={"risk_level": ToolRisk.HIGH}
    )
    result = project(KYC, _kyc(risk="LOW"), catalog=catalog)
    assert ("risk_raised_to_registry_floor", "tool_policies[0].risk") in _warnings(result)
    tools = result.definition.capabilities.tools
    assert tools is not None
    op = tools.policies[0].operations[0]
    assert (op.declared_risk, op.effective_risk) == (ToolRisk.LOW, ToolRisk.HIGH)
    assert _level(result.definition, CapabilityName.HITL) is RequirementLevel.REQUIRED


def test_declared_risk_above_registry_is_kept() -> None:
    result = project(KYC, _kyc(risk="DESTRUCTIVE"))
    tools = result.definition.capabilities.tools
    assert tools is not None
    assert tools.policies[0].operations[0].effective_risk is ToolRisk.DESTRUCTIVE
    assert not any(w[0] == "risk_raised_to_registry_floor" for w in _warnings(result))


def test_per_operation_risk_on_multi_operation_connector() -> None:
    cfg = with_changes(WIZARD, tool_policies=[{"tool": "conn-jira", "risk": "LOW"}])
    grants = {"conn-jira": ("create_issue", "search")}  # R4-1: customer-confirmed
    tools = project(WIZARD, cfg, grants=grants).definition.capabilities.tools
    assert tools is not None
    risks = {o.operation: o.effective_risk for o in tools.policies[0].operations}
    assert risks == {"create_issue": ToolRisk.MEDIUM, "search": ToolRisk.LOW}


def test_effective_risk_can_never_be_lower_than_declared() -> None:
    with pytest.raises(ValidationError):
        ToolPolicy.model_validate(policy("t", "HIGH", effective="LOW"))


@pytest.mark.parametrize("missing", ["effect", "declared_risk"])
def test_no_implicit_allow_or_risk(missing: str) -> None:
    data = policy("t")
    if missing == "effect":
        del data["effect"]
    else:
        del data["operations"][0]["declared_risk"]
    with pytest.raises(ValidationError):
        ToolPolicy.model_validate(data)


def test_requires_human_approval_only_adds_approval() -> None:
    assert ToolPolicy.model_validate(policy("t", "LOW", requires=True)).needs_approval
    assert ToolPolicy.model_validate(policy("t", "HIGH", requires=False)).needs_approval


# --- §4 review evidence -------------------------------------------------------------------


def test_reviewed_origin_needs_reviewer_and_time() -> None:
    data = policy("t")
    del data["review"]["reviewed_by_ref"]
    with pytest.raises(ValidationError):
        ToolPolicy.model_validate(data)


@pytest.mark.parametrize("origin", ["legacy_projected", "migration_exception"])
def test_legacy_only_origins_rejected_on_factory_definitions(origin: str) -> None:
    review: dict[str, Any] = {"origin": origin}
    if origin == "migration_exception":
        review |= {
            "reviewed_by_ref": "r-1",
            "reviewed_at": NOW,
            "migration_exception": _exception(
                tenant_id="tenant-a", agent_id="agent-a", tool_name="lookup"
            ).model_dump(),
        }
    data = policy("lookup", "HIGH", registered=origin != "migration_exception", review=review)
    with pytest.raises(ValidationError, match="legacy-only policy origin"):
        make_definition(capabilities={"tools": {"bindings": [tool_binding()], "policies": [data]}})


def test_allowed_operation_needs_registry_entry_without_exception() -> None:
    with pytest.raises(ValidationError):
        ToolPolicy.model_validate(policy("t", registered=False))


# --- §4 default-deny for unlisted operations and exposure ------------------------------


def _jira_definition(*policies: dict[str, Any]) -> AgentDefinition:
    return make_definition(
        capabilities={
            "tools": {
                "bindings": [tool_binding("conn-jira", operations=["search", "create_issue"])],
                "policies": list(policies),
            }
        }
    )


def test_unlisted_operation_is_never_exposed() -> None:
    definition = _jira_definition(policy("conn-jira", operations=("search",)))
    names = [e.model_visible_name for e in exposed_operations(definition.capabilities.tools)]
    assert names == ["conn-jira__search"]


def test_policy_operation_must_be_accepted_by_binding() -> None:
    with pytest.raises(ValidationError):
        _jira_definition(policy("conn-jira", operations=("delete",)))


def test_deny_policy_exposes_nothing() -> None:
    definition = _jira_definition(policy("conn-jira", effect="deny", operations=("search",)))
    assert exposed_operations(definition.capabilities.tools) == ()


def test_single_invoke_tool_keeps_its_name() -> None:
    tools = project(KYC, _kyc()).definition.capabilities.tools
    assert [e.model_visible_name for e in exposed_operations(tools)] == ["companies-house"]


# --- D4-Q5 provider tool-name rules: reject, never truncate ------------------------------


@pytest.mark.parametrize("provider", ["bedrock", "azure_openai", "self_hosted"])
@pytest.mark.parametrize("tool_name", ["companies.house", "a" * 65, "x" * 30 + "__" + "y" * 40])
def test_invalid_model_visible_name_rejected_for_every_provider(
    provider: str, tool_name: str
) -> None:
    name, ops = (tool_name, ("invoke",))
    if "__" in tool_name:
        name, op = tool_name.split("__")
        ops = (op, "other")
    with pytest.raises(ValidationError, match="invalid_tool_name_for_provider"):
        make_definition(
            model={"provider": provider, "model_id": "m-1"},
            capabilities={
                "tools": {
                    "bindings": [tool_binding(name, operations=list(ops))],
                    "policies": [policy(name, operations=ops[:1])],
                }
            },
        )


def test_colliding_model_visible_names_rejected() -> None:
    with pytest.raises(ValidationError, match="tool_name_collision"):
        make_definition(
            capabilities={
                "tools": {
                    "bindings": [
                        tool_binding("a__b"),
                        tool_binding("a", operations=["b", "c"]),
                    ],
                    "policies": [policy("a__b"), policy("a", operations=("b",))],
                }
            }
        )


def test_projection_reports_invalid_tool_name_code() -> None:
    cfg = with_changes(
        KYC,
        tools=[{"tool_id": "companies.house", "tool_name": "CH", "executor_type": "http"}],
        tool_policies=[{"tool": "companies.house", "risk": "LOW"}],
    )
    catalog = FakeCatalog()
    catalog.registry["companies.house"] = catalog.registry["companies-house"].model_copy(
        update={"tool_id": "companies.house"}
    )
    problems = _problems(KYC, cfg, catalog=catalog)
    assert ("invalid_tool_name_for_provider", "tool_policies") in problems


def test_name_is_never_truncated_or_rewritten() -> None:
    long_name = "t" * 64
    definition = make_definition(
        capabilities={
            "tools": {"bindings": [tool_binding(long_name)], "policies": [policy(long_name)]}
        }
    )
    (exposed,) = exposed_operations(definition.capabilities.tools)
    assert exposed.model_visible_name == long_name


# --- registry scope allowlist ------------------------------------------------------------


def test_scope_must_match_registry_allowed_scopes() -> None:
    catalog = FakeCatalog(allowed_scopes=("project:*",))
    assert project(KYC, _kyc(scope="project:X"), catalog=catalog).definition
    problems = _problems(KYC, _kyc(scope="other:X"), catalog=catalog)
    assert ("scope_not_allowed", "tool_policies[0].scope") in problems
