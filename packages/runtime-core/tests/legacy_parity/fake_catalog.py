"""Test CatalogResolver and fixture loading for legacy projection tests."""

import json
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from panasa_runtime_core.config import (
    ConnectorSpec,
    ExecutorType,
    GuardrailRef,
    KnowledgeBaseRef,
    LegacyAgentFields,
    MigrationException,
    ProjectionOptions,
    ProjectionResult,
    ToolRegistryRef,
    ToolRegistryStatus,
    ToolRisk,
    legacy_config_hash,
    project_legacy_configuration,
)
from panasa_runtime_core.contracts import DelegationMode
from panasa_runtime_core.testing.builders import NOW

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "legacy_configurations"
FIXTURE_NAMES = ("wizard_kb_tools", "task_planner", "pre_wizard_kyc")
FIXTURE_TENANT = "tenant-acme"
RESOLVER_FAILURE_SENTINEL = "SENTINEL-resolver-internal-detail-0451"
"""Message of the exception a failing FakeCatalog raises; must never surface (P3-F12)."""


class FakeCatalog:
    """Resolves the references used by the legacy fixtures. ``missing`` ids resolve to None.

    Fault injection (Phase 3.1): ``wrong_id`` kinds return a reference for another id;
    ``raises`` kinds raise. Kinds: ``knowledge_base``, ``connector``, ``guardrail_policy``,
    ``tool_executor``, ``tool_registry``. Lookups for any tenant other than ``tenant_id``
    return None.

    Tool registry (draft.4 Option B): ``registry`` holds legacy ``tools[]`` entries by
    registry id; ``connector_operations`` holds each connector's operation entries.
    ``conn-payroll-api`` is deliberately unregistered."""

    def __init__(
        self,
        *,
        missing: frozenset[str] = frozenset(),
        no_executor: frozenset[str] = frozenset(),
        wrong_id: frozenset[str] = frozenset(),
        raises: frozenset[str] = frozenset(),
        tenant_id: str = FIXTURE_TENANT,
        registry_status: ToolRegistryStatus | None = None,
        allowed_scopes: tuple[str, ...] = (),
    ) -> None:
        self.wrong_id = wrong_id
        self.raises = raises
        self.tenant_id = tenant_id
        self.knowledge_bases = {
            "kb-kyc-policies": "BDRKB0001",
            "kb-payroll-policy": "BDRKB0002",
            "kb-kyc-documents": "BDRKB0003",
            "kb-other": "BDRKB0009",
        }
        self.guardrails = {"gp-kyc-strict": ("gr-abc123", "3"), "gp-financial": ("gr-fin", "1")}
        self.connectors = {
            "conn-companies-house": ConnectorSpec(
                connector_id="conn-companies-house",
                name="Companies House",
                description="Look up a UK company",
                executor_type=ExecutorType.HTTP,
                input_schema={"type": "object", "properties": {"number": {"type": "string"}}},
                endpoint_template="https://api.company-information.service.gov.uk",
            ),
            "conn-jira": ConnectorSpec(
                connector_id="conn-jira",
                name="Jira",
                executor_type=ExecutorType.HTTP,
                endpoint_template="https://{domain}.atlassian.net/rest/api/3",
                # P2-R1 D-F01-1: catalog connectors declare an explicit schema.
                input_schema={
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                    "additionalProperties": False,
                },
            ),
            "conn-payroll-api": ConnectorSpec(
                connector_id="conn-payroll-api",
                name="Payroll API",
                executor_type=ExecutorType.LAMBDA,
                input_schema={
                    "type": "object",
                    "properties": {"employee_id": {"type": "string"}},
                    "additionalProperties": False,
                },
            ),
        }
        self.missing = missing
        self.no_executor = no_executor
        status = registry_status or ToolRegistryStatus.APPROVED

        def entry(
            tool_id: str, connector: str | None, op: str, risk: ToolRisk, **kw: Any
        ) -> ToolRegistryRef:
            return ToolRegistryRef(
                tool_id=tool_id,
                connector_id=connector,
                operation=op,
                status=status,
                risk_level=risk,
                **kw,
            )

        self.registry: dict[str, ToolRegistryRef] = {
            "companies-house": entry(
                "companies-house", None, "invoke", ToolRisk.LOW, allowed_scopes=allowed_scopes
            ),
        }
        self.connector_operations: dict[str, tuple[ToolRegistryRef, ...]] = {
            "conn-companies-house": (
                entry("ch_lookup", "conn-companies-house", "lookup", ToolRisk.LOW),
            ),
            "conn-jira": (
                entry("jira_search", "conn-jira", "search", ToolRisk.LOW),
                entry("jira_create_issue", "conn-jira", "create_issue", ToolRisk.MEDIUM),
            ),
            "conn-payroll-api": (),
        }

    def _fault(self, kind: str) -> None:
        if kind in self.raises:
            raise RuntimeError(RESOLVER_FAILURE_SENTINEL)

    def resolve_knowledge_base(self, tenant_id: str, kb_id: str) -> KnowledgeBaseRef | None:
        self._fault("knowledge_base")
        if tenant_id != self.tenant_id or kb_id in self.missing:
            return None
        if kb_id not in self.knowledge_bases:
            return None
        returned = f"{kb_id}-other" if "knowledge_base" in self.wrong_id else kb_id
        return KnowledgeBaseRef(kb_id=returned, provider_kb_ref=self.knowledge_bases[kb_id])

    def resolve_guardrail_policy(self, tenant_id: str, policy_id: str) -> GuardrailRef | None:
        self._fault("guardrail_policy")
        if tenant_id != self.tenant_id or policy_id in self.missing:
            return None
        if policy_id not in self.guardrails:
            return None
        ref, version = self.guardrails[policy_id]
        returned = f"{policy_id}-other" if "guardrail_policy" in self.wrong_id else policy_id
        return GuardrailRef(
            policy_id=returned, provider_guardrail_ref=ref, provider_guardrail_version=version
        )

    def resolve_connector(self, tenant_id: str, connector_id: str) -> ConnectorSpec | None:
        self._fault("connector")
        if tenant_id != self.tenant_id or connector_id in self.missing:
            return None
        spec = self.connectors.get(connector_id)
        if spec is not None and "connector" in self.wrong_id:
            return spec.model_copy(update={"connector_id": f"{connector_id}-other"})
        return spec

    def tool_executor_ref(self, agent_id: str, tool_id: str) -> str | None:
        self._fault("tool_executor")
        if tool_id in self.no_executor:
            return None
        return f"panasa-{agent_id}-tool-{tool_id}"  # legacy per-agent tool Lambda naming

    def resolve_tool_registry(self, tenant_id: str, tool_id: str) -> ToolRegistryRef | None:
        self._fault("tool_registry")
        if tenant_id != self.tenant_id or tool_id in self.missing:
            return None
        ref = self.registry.get(tool_id)
        if ref is not None and "tool_registry" in self.wrong_id:
            return ref.model_copy(update={"tool_id": f"{tool_id}-other"})
        return ref

    def resolve_connector_operations(
        self, tenant_id: str, connector_id: str
    ) -> tuple[ToolRegistryRef, ...]:
        self._fault("tool_registry")
        if tenant_id != self.tenant_id or connector_id in self.missing:
            return ()
        refs = self.connector_operations.get(connector_id, ())
        if "tool_registry" in self.wrong_id:
            return tuple(r.model_copy(update={"connector_id": "conn-other"}) for r in refs)
        return refs


def load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def stored_dict(name: str) -> dict[str, Any]:
    return json.loads(load_fixture(name)["stored_configuration"])  # type: ignore[no-any-return]


MIGRATED_TOOL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"number": {"type": "string"}},
    "additionalProperties": False,
}
"""P2-R1 D-F01-1 migration step (FEATURE_PRESERVATION_MATRIX): a legacy ``tools[]`` entry
without a schema (absent or ``{}``) must declare one before it can be activated. Tests
that exercise projection behaviour other than SEC-F01 use the migrated configuration; the
raw fixture is kept unmodified and is proven refused (``test_p2r1_f01_legacy_schema``)."""


def migrate_tool_schemas(configuration: Mapping[str, Any]) -> dict[str, Any]:
    """The stored configuration with the explicit migration applied to schema-less tools."""
    migrated = dict(configuration)
    tools = migrated.get("tools")
    if isinstance(tools, list):
        migrated["tools"] = [
            {**t, "input_schema": dict(MIGRATED_TOOL_SCHEMA)}
            if isinstance(t, Mapping) and not t.get("input_schema")
            else t
            for t in tools
        ]
    return migrated


def migrated_dict(name: str) -> dict[str, Any]:
    return migrate_tool_schemas(stored_dict(name))


def projected_source_hash(name: str) -> str:
    """The legacy hash ``project(name)`` must carry: the stored fixture's golden hash when
    the SEC-F01 migration changes nothing, otherwise the hash of the migrated configuration
    (the configuration actually projected). The golden hashes of the raw fixtures are
    still checked unchanged in ``test_p2r1_f01_legacy_schema``."""
    if migrated_dict(name) == stored_dict(name):
        return str(load_fixture(name)["legacy_config_hash"])
    return legacy_config_hash(migrated_dict(name))


def agent_fields(name: str, **overrides: Any) -> LegacyAgentFields:
    return LegacyAgentFields(**{**load_fixture(name)["agent"], **overrides})


def project(
    name: str,
    configuration: str | Mapping[str, Any] | None = None,
    *,
    catalog: FakeCatalog | None = None,
    delegation: DelegationMode = DelegationMode.DISABLED,
    grandfathered: bool = True,
    exceptions: tuple[MigrationException, ...] = (),
    as_of: datetime = NOW,
    grants: Mapping[str, tuple[str, ...]] | None = None,
    migrated: bool = True,
    **agent_overrides: Any,
) -> ProjectionResult:
    """Fixtures are existing legacy agents, so ``grandfathered`` defaults to True here.

    Without ``configuration``, the fixture is projected after the explicit SEC-F01 tool
    schema migration (``migrated=True``) or exactly as stored (``migrated=False``)."""
    fixture = load_fixture(name)
    if configuration is None:
        configuration = migrated_dict(name) if migrated else fixture["stored_configuration"]
    return project_legacy_configuration(
        agent_fields(name, **agent_overrides),
        configuration,
        catalog or FakeCatalog(),
        ProjectionOptions(
            delegation_for_legacy=delegation,
            grandfathered_legacy=grandfathered,
            migration_exceptions=exceptions,
            as_of=as_of,
            legacy_operation_grants=dict(grants or {}),
        ),
    )


def with_changes(name: str, **changes: Any) -> dict[str, Any]:
    """The migrated fixture configuration with top-level keys replaced (tools passed in
    ``changes`` get the same explicit SEC-F01 schema migration)."""
    return migrate_tool_schemas({**stored_dict(name), **changes})
