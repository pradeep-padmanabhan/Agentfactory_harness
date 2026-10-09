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
FIXTURE_TENANT = "tenant-acme"
RESOLVER_FAILURE_SENTINEL = "SENTINEL-resolver-internal-detail-0451"
"""Message of the exception a failing FakeCatalog raises; must never surface (P3-F12)."""


class FakeCatalog:
    """Resolves the references used by the legacy fixtures. ``missing`` ids resolve to None.

    Fault injection (Phase 3.1): ``wrong_id`` kinds return a reference for another id;
    ``raises`` kinds raise. Kinds: ``knowledge_base``, ``connector``, ``guardrail_policy``,
    ``tool_executor``. Lookups for any tenant other than ``tenant_id`` return None."""

    def __init__(
        self,
        *,
        missing: frozenset[str] = frozenset(),
        no_executor: frozenset[str] = frozenset(),
        wrong_id: frozenset[str] = frozenset(),
        raises: frozenset[str] = frozenset(),
        tenant_id: str = FIXTURE_TENANT,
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
            ),
            "conn-payroll-api": ConnectorSpec(
                connector_id="conn-payroll-api",
                name="Payroll API",
                executor_type=ExecutorType.LAMBDA,
            ),
        }
        self.missing = missing
        self.no_executor = no_executor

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
