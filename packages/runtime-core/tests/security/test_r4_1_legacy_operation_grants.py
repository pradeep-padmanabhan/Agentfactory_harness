"""R4-1: legacy permissions pinned to customer-approved operations (DT-25, core part).

Regression for the draft.4 review probe: registering a new operation (``delete_project``)
and re-projecting must never grant it automatically.
"""

from typing import Any

from panasa_runtime_core.config import (
    ProjectionError,
    ToolRegistryRef,
    ToolRegistryStatus,
    ToolRisk,
    exposed_operations,
)
from tests.legacy_parity.fake_catalog import FakeCatalog, project, with_changes

WIZARD = "wizard_kb_tools"
JIRA_POLICY = with_changes(WIZARD, tool_policies=[{"tool": "conn-jira", "risk": "LOW"}])


def _ops(catalog: FakeCatalog | None = None, **kw: Any) -> list[str]:
    result = project(WIZARD, JIRA_POLICY, catalog=catalog or FakeCatalog(), **kw)
    return sorted(e.operation for e in exposed_operations(result.definition.capabilities.tools))


def _catalog_with_new_operation() -> FakeCatalog:
    catalog = FakeCatalog()
    catalog.connector_operations["conn-jira"] = (
        *catalog.connector_operations["conn-jira"],
        ToolRegistryRef(
            tool_id="jira_delete_project",
            connector_id="conn-jira",
            operation="delete_project",
            status=ToolRegistryStatus.APPROVED,
            risk_level=ToolRisk.LOW,
        ),
    )
    return catalog


def test_review_probe_registry_addition_never_expands_permissions() -> None:
    grants = {"conn-jira": ("create_issue", "search")}
    before = _ops(grants=grants)
    after = _ops(_catalog_with_new_operation(), grants=grants)
    assert before == after == ["create_issue", "search"]


def test_grants_are_honoured_exactly() -> None:
    assert _ops(grants={"conn-jira": ("search",)}) == ["search"]


def test_no_grant_means_no_permission() -> None:
    result = project(WIZARD, JIRA_POLICY)
    tools = result.definition.capabilities.tools
    assert tools is not None and exposed_operations(tools) == ()
    warnings = {(w.code, w.field) for w in result.report.warnings}
    assert ("legacy_policy_needs_operation_confirmation", "tool_policies[0]") in warnings


def test_grant_for_unregistered_operation_is_an_error() -> None:
    try:
        project(WIZARD, JIRA_POLICY, grants={"conn-jira": ("search", "drop_database")})
    except ProjectionError as exc:
        assert ("grant_for_unregistered_operation", "tool_policies[0]") in exc.problems
    else:
        raise AssertionError("an ungranted-by-registry operation must be refused")


def test_single_invoke_legacy_tools_unaffected() -> None:
    cfg = with_changes("pre_wizard_kyc", tool_policies=[{"tool": "companies-house", "risk": "LOW"}])
    tools = project("pre_wizard_kyc", cfg).definition.capabilities.tools
    assert [e.operation for e in exposed_operations(tools)] == ["invoke"]


def test_deny_policies_need_no_grant() -> None:
    cfg = with_changes(WIZARD, tool_policies=[{"tool": "conn-jira", "allowed": False}])
    tools = project(WIZARD, cfg).definition.capabilities.tools
    assert tools is not None and exposed_operations(tools) == ()
    assert tools.policies[0].effect.value == "deny"
