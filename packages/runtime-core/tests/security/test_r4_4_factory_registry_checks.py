"""R4-4: registry checks for Factory-created agents as well as migrated agents (DT-27, core part).

Regression for the draft.4 review probe ``factory_def_with_unverified_registry_id_valid``.
"""

from datetime import timedelta
from typing import Any

import pytest

from panasa_runtime_core.config import (
    AgentDefinition,
    Severity,
    ToolRegistryRef,
    ToolRegistryStatus,
    ToolRisk,
    validate_tool_registry,
)
from tests.factories import NOW
from tests.legacy_parity.fake_catalog import FakeCatalog, project, with_changes
from tests.unit.config.conftest import make_definition, policy, tool_binding


class Registry:
    """Minimal resolver: registry entries by registry id for tenant-a."""

    def __init__(self, *entries: ToolRegistryRef, raises: bool = False) -> None:
        self.entries = {e.tool_id: e for e in entries}
        self.raises = raises

    def resolve_tool_registry(self, tenant_id: str, tool_id: str) -> ToolRegistryRef | None:
        if self.raises:
            raise RuntimeError("registry unavailable")
        return self.entries.get(tool_id) if tenant_id == "tenant-a" else None

    # Unused by the validator; present so the object satisfies CatalogResolver.
    def resolve_knowledge_base(self, tenant_id: str, kb_id: str) -> None:
        return None

    def resolve_guardrail_policy(self, tenant_id: str, policy_id: str) -> None:
        return None

    def resolve_connector(self, tenant_id: str, connector_id: str) -> None:
        return None

    def tool_executor_ref(self, agent_id: str, tool_id: str) -> None:
        return None

    def resolve_connector_operations(self, tenant_id: str, connector_id: str) -> tuple[()]:
        return ()


def _entry(
    tool_id: str = "reg-lookup-invoke",
    operation: str = "invoke",
    status: ToolRegistryStatus = ToolRegistryStatus.APPROVED,
    risk: ToolRisk = ToolRisk.LOW,
    scopes: tuple[str, ...] = (),
) -> ToolRegistryRef:
    return ToolRegistryRef(
        tool_id=tool_id,
        connector_id="conn-lookup",
        operation=operation,
        status=status,
        risk_level=risk,
        allowed_scopes=scopes,
    )


def _factory(**policy_kw: Any) -> AgentDefinition:
    return make_definition(
        capabilities={"tools": {"bindings": [tool_binding()], "policies": [policy(**policy_kw)]}}
    )


def _codes(definition: AgentDefinition, registry: Registry, **kw: Any) -> set[tuple[str, str]]:
    problems = validate_tool_registry(
        definition, registry, grandfathered_legacy=kw.get("grandfathered", False), as_of=NOW
    )
    return {(p.code, p.severity.value) for p in problems}


def test_review_probe_unverified_registry_id_is_caught() -> None:
    """A Factory definition naming a registry id that does not exist is an error."""
    assert ("unregistered_tool", "error") in _codes(_factory(), Registry())


def test_valid_factory_definition_passes() -> None:
    assert _codes(_factory(), Registry(_entry())) == set()


@pytest.mark.parametrize(
    ("entry", "code"),
    [
        (_entry(status=ToolRegistryStatus.REJECTED), "unapproved_tool"),
        (_entry(status=ToolRegistryStatus.DEPRECATED), "unapproved_tool"),
        (_entry(operation="delete"), "registry_operation_mismatch"),
        (_entry(risk=ToolRisk.HIGH), "risk_below_registry_floor"),
    ],
)
def test_factory_registry_rules(entry: ToolRegistryRef, code: str) -> None:
    assert (code, "error") in _codes(_factory(), Registry(entry))


def test_factory_definitions_never_grandfathered() -> None:
    deprecated = Registry(_entry(status=ToolRegistryStatus.DEPRECATED))
    assert ("unapproved_tool", "error") in _codes(_factory(), deprecated, grandfathered=True)


def test_scope_must_be_allowed_by_registry() -> None:
    registry = Registry(_entry(scopes=("project:*",)))
    assert _codes(_factory(data_scope=["project:A"]), registry) == set()
    assert ("scope_not_allowed", "error") in _codes(_factory(data_scope=["other:A"]), registry)


def test_echo_and_resolver_failures_fail_closed() -> None:
    swapped = _entry(tool_id="something-else")
    registry = Registry()
    registry.entries["reg-lookup-invoke"] = swapped
    assert ("resolver_mismatch.tool_registry", "error") in _codes(_factory(), registry)
    assert ("resolver_failed.tool_registry", "error") in _codes(_factory(), Registry(raises=True))


def test_deny_policies_are_not_checked() -> None:
    assert _codes(_factory(effect="deny"), Registry()) == set()


# --- migrated agents use the same validator ----------------------------------------------


def _migrated(policy_risk: str = "LOW", **kw: Any) -> AgentDefinition:
    cfg = with_changes(
        "pre_wizard_kyc", tool_policies=[{"tool": "companies-house", "risk": policy_risk}]
    )
    return project("pre_wizard_kyc", cfg, **kw).definition


def test_migrated_definition_passes_against_the_same_registry() -> None:
    catalog = FakeCatalog()
    definition = _migrated()
    problems = validate_tool_registry(definition, catalog, grandfathered_legacy=True, as_of=NOW)
    assert problems == ()


def test_migrated_definition_rejected_when_registry_entry_later_rejected() -> None:
    definition = _migrated()
    catalog = FakeCatalog(registry_status=ToolRegistryStatus.REJECTED)
    problems = validate_tool_registry(definition, catalog, grandfathered_legacy=True, as_of=NOW)
    assert {p.code for p in problems if p.severity is Severity.ERROR} == {"unapproved_tool"}


def test_expired_migration_exception_fails_validation() -> None:
    from tests.regression.test_draft4_tool_registry_and_policy import (
        _exception,
        _planner_with_policy,
    )

    exception = _exception()
    definition = project("task_planner", _planner_with_policy(), exceptions=(exception,)).definition
    active = validate_tool_registry(definition, FakeCatalog(), grandfathered_legacy=True, as_of=NOW)
    expired = validate_tool_registry(
        definition,
        FakeCatalog(),
        grandfathered_legacy=True,
        as_of=exception.expires_at + timedelta(seconds=1),
    )
    assert active == ()
    assert {p.code for p in expired} == {"unregistered_tool"}
