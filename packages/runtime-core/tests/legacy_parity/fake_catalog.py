"""Test CatalogResolver and fixture loading for legacy projection tests."""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from panasa_runtime_core.config import (
    ConnectorSpec,
    ExecutorType,
    GuardrailRef,
    KnowledgeBaseRef,
    LegacyAgentFields,
    ProjectionOptions,
    ProjectionResult,
    project_legacy_configuration,
)
from panasa_runtime_core.contracts import DelegationMode

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "legacy_configurations"
FIXTURE_NAMES = ("wizard_kb_tools", "task_planner", "pre_wizard_kyc")


class FakeCatalog:
    """Resolves the references used by the legacy fixtures. ``missing`` ids resolve to None."""

    def __init__(
        self, *, missing: frozenset[str] = frozenset(), no_executor: frozenset[str] = frozenset()
    ) -> None:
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
            ),
            "conn-payroll-api": ConnectorSpec(
                connector_id="conn-payroll-api",
                name="Payroll API",
                executor_type=ExecutorType.LAMBDA,
            ),
        }
        self.missing = missing
        self.no_executor = no_executor

    def resolve_knowledge_base(self, tenant_id: str, kb_id: str) -> KnowledgeBaseRef | None:
        if kb_id in self.missing or kb_id not in self.knowledge_bases:
            return None
        return KnowledgeBaseRef(kb_id=kb_id, provider_kb_ref=self.knowledge_bases[kb_id])

    def resolve_guardrail_policy(self, tenant_id: str, policy_id: str) -> GuardrailRef | None:
        if policy_id in self.missing or policy_id not in self.guardrails:
            return None
        ref, version = self.guardrails[policy_id]
        return GuardrailRef(
            policy_id=policy_id, provider_guardrail_ref=ref, provider_guardrail_version=version
        )

    def resolve_connector(self, tenant_id: str, connector_id: str) -> ConnectorSpec | None:
        if connector_id in self.missing:
            return None
        return self.connectors.get(connector_id)

    def tool_executor_ref(self, agent_id: str, tool_id: str) -> str | None:
        if tool_id in self.no_executor:
            return None
        return f"panasa-{agent_id}-tool-{tool_id}"  # legacy per-agent tool Lambda naming


def load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def stored_dict(name: str) -> dict[str, Any]:
    return json.loads(load_fixture(name)["stored_configuration"])  # type: ignore[no-any-return]


def agent_fields(name: str, **overrides: Any) -> LegacyAgentFields:
    return LegacyAgentFields(**{**load_fixture(name)["agent"], **overrides})


def project(
    name: str,
    configuration: str | Mapping[str, Any] | None = None,
    *,
    catalog: FakeCatalog | None = None,
    delegation: DelegationMode = DelegationMode.DISABLED,
    **agent_overrides: Any,
) -> ProjectionResult:
    fixture = load_fixture(name)
    return project_legacy_configuration(
        agent_fields(name, **agent_overrides),
        fixture["stored_configuration"] if configuration is None else configuration,
        catalog or FakeCatalog(),
        ProjectionOptions(delegation_for_legacy=delegation),
    )


def with_changes(name: str, **changes: Any) -> dict[str, Any]:
    """The stored fixture configuration with top-level keys replaced."""
    return {**stored_dict(name), **changes}
