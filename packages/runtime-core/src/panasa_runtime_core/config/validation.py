"""Cross-field validation and the Agent Definition -> Capability Registry bridge.

``to_requirements`` implements the approved derivation table (P3-Q1). In particular, any
HIGH/DESTRUCTIVE (or explicitly approval-requiring) tool policy makes HITL and State
REQUIRED, so the Phase 2 registry fails closed if either provider is unavailable:
approval can never be bypassed by a missing provider.
"""

from datetime import datetime
from enum import StrEnum
from fnmatch import fnmatchcase

from panasa_runtime_core.config.agent_definition import AgentDefinition, MemoryType, ToolEffect
from panasa_runtime_core.config.catalog import CatalogResolver, ToolRegistryStatus, risk_rank
from panasa_runtime_core.contracts.common import CoreModel, ReasonCode
from panasa_runtime_core.contracts.security import DelegationMode
from panasa_runtime_core.registry.capabilities import CapabilityName
from panasa_runtime_core.registry.descriptors import (
    CapabilityRequirement,
    CapabilityRequirements,
    RequirementLevel,
    RuntimeEnvironment,
)

REQ, OPT, DIS = RequirementLevel.REQUIRED, RequirementLevel.OPTIONAL, RequirementLevel.DISABLED


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


class ValidationProblem(CoreModel):
    code: ReasonCode
    field: str
    severity: Severity


def requires_tool_approval(definition: AgentDefinition) -> bool:
    tools = definition.capabilities.tools
    return tools is not None and tools.needs_approval


def to_requirements(definition: AgentDefinition) -> CapabilityRequirements:
    caps = definition.capabilities
    hitl_needed = (caps.hitl is not None and caps.hitl.enabled) or requires_tool_approval(
        definition
    )
    memory_on = caps.memory is not None and caps.memory.memory_type is not MemoryType.NONE
    levels: dict[CapabilityName, RequirementLevel] = {
        CapabilityName.CONTEXT: REQ,
        CapabilityName.AUTHENTICATION: REQ,
        CapabilityName.TELEMETRY: OPT,
        CapabilityName.PLANNING: REQ if caps.planning.enabled else DIS,
        CapabilityName.RECOVERY: OPT,
        CapabilityName.EVALUATION: OPT,
        CapabilityName.MEMORY: REQ if memory_on else DIS,
        CapabilityName.RAG: REQ if caps.rag is not None else DIS,
        CapabilityName.TOOLS: REQ if caps.tools is not None else DIS,
        CapabilityName.GUARDRAILS: (
            REQ if caps.guardrails is not None and caps.guardrails.policy is not None else DIS
        ),
        CapabilityName.QUOTA: REQ if definition.limits.has_enforced_limits else DIS,
        CapabilityName.AUDIT: REQ if definition.audit_enabled else DIS,
        CapabilityName.HITL: REQ if hitl_needed else DIS,
        CapabilityName.STATE: REQ if (hitl_needed or caps.orchestration is not None) else DIS,
        CapabilityName.DELEGATION: REQ if caps.orchestration is not None else DIS,
    }
    return CapabilityRequirements(
        requirements={c: CapabilityRequirement(level=lvl) for c, lvl in levels.items()},
        default_level=DIS,
    )


def validate_definition(
    definition: AgentDefinition,
    environment: RuntimeEnvironment,
    *,
    as_of: datetime | None = None,
) -> tuple[ValidationProblem, ...]:
    """Cross-field checks beyond the model validators. Returns every problem found.

    With ``as_of``, migration exceptions that are not active at that instant are ERRORs:
    an expired exception never authorizes execution (D4-Q6)."""
    problems: list[ValidationProblem] = []
    caps = definition.capabilities

    def add(code: str, field: str, severity: Severity) -> None:
        problems.append(ValidationProblem(code=code, field=field, severity=severity))

    if as_of is not None and caps.tools is not None:
        for policy in caps.tools.policies:
            exception = policy.review.migration_exception
            if exception is not None and not exception.is_active(as_of):
                add(
                    "migration_exception_not_active",
                    f"capabilities.tools.{policy.tool_name}",
                    Severity.ERROR,
                )

    if (
        caps.memory is not None
        and caps.memory.memory_type is MemoryType.PERSISTENT
        and definition.identity.delegated_subjects is DelegationMode.DISABLED
    ):
        add("persistent_memory_needs_subject", "capabilities.memory", Severity.WARNING)

    if caps.tools is not None:
        policed = {p.tool_name for p in caps.tools.policies}
        for binding in caps.tools.bindings:
            if binding.tool_name not in policed:
                # Legacy R64: a tool without a policy is denied at runtime.
                add(
                    "tool_without_policy_denied",
                    f"capabilities.tools.{binding.tool_name}",
                    Severity.WARNING,
                )

    guardrails = caps.guardrails
    if guardrails is not None and guardrails.policy is None and guardrails.flags.any_enabled:
        add("guardrail_flags_without_policy", "capabilities.guardrails", Severity.WARNING)
    if environment is RuntimeEnvironment.PRODUCTION and (
        caps.guardrails is None or caps.guardrails.policy is None
    ):
        # draft.8 (C8-7, D43-1): a production agent needs a guardrail policy. Only a legacy
        # agent may run without one, under an approved, unexpired customer exception.
        guardrail_exception = (
            caps.guardrails.legacy_exception if caps.guardrails is not None else None
        )
        if guardrail_exception is not None and (
            as_of is None or guardrail_exception.is_active(as_of)
        ):
            add("guardrail_exception_in_use", "capabilities.guardrails", Severity.WARNING)
        else:
            add("no_guardrail_policy_in_production", "capabilities.guardrails", Severity.ERROR)

    if definition.limits.daily_budget_tokens is not None:
        add("declared_not_enforced", "limits.daily_budget_tokens", Severity.WARNING)
    if definition.limits.cost_budget_usd is not None:
        add("declared_not_enforced", "limits.cost_budget_usd", Severity.WARNING)

    orchestration = caps.orchestration
    if orchestration is not None and orchestration.fallback_agent_id == definition.agent_id:
        add("fallback_is_self", "capabilities.orchestration.fallback_agent_id", Severity.ERROR)
    if orchestration is not None and not orchestration.is_pinned:
        # draft.11: a legacy (unpinned) orchestration is never activatable.
        add("specialist_not_pinned", "capabilities.orchestration.sub_agents", Severity.ERROR)

    return tuple(problems)


def validate_tool_registry(
    definition: AgentDefinition,
    resolver: CatalogResolver,
    *,
    grandfathered_legacy: bool,
    as_of: datetime,
) -> tuple[ValidationProblem, ...]:
    """R4-4: registry checks for EVERY definition (Factory-created and migrated).

    Run by the control plane at Factory save and artifact build; the runtime never queries
    the registry (D3), and the customer-signed activation binds the validated definition.
    For each operation of each ALLOW policy: the registry entry must exist, echo the id,
    describe the same operation, be APPROVED (DEPRECATED only for grandfathered legacy
    definitions, as a warning), have ``effective_risk >= registry risk_level``, and allow
    every ``data_scope`` entry. An operation without a registry entry is valid only under an
    active migration exception of a grandfathered legacy definition. Resolver errors fail
    closed (codes ``resolver_failed.tool_registry`` / ``resolver_mismatch.tool_registry``;
    validation codes use ``.`` where projection codes use ``:``). Grandfathering never
    applies to Factory-created definitions.
    """
    problems: list[ValidationProblem] = []
    tools = definition.capabilities.tools
    if tools is None:
        return ()
    grandfathered = grandfathered_legacy and definition.provenance == "legacy_projection"

    def add(code: str, field: str, severity: Severity = Severity.ERROR) -> None:
        problems.append(ValidationProblem(code=code, field=field, severity=severity))

    for policy in tools.policies:
        if policy.effect is not ToolEffect.ALLOW:
            continue
        exception = policy.review.migration_exception
        for op in policy.operations:
            field = f"capabilities.tools.{policy.tool_name}.{op.operation}"
            if op.registry_tool_id is None:
                if not (
                    grandfathered
                    and exception is not None
                    and exception.is_active(as_of)
                    and op.operation in exception.operations
                ):
                    add("unregistered_tool", field)
                continue
            try:
                entry = resolver.resolve_tool_registry(definition.tenant_id, op.registry_tool_id)
            except Exception:
                add("resolver_failed.tool_registry", field)
                continue
            if entry is None:
                add("unregistered_tool", field)
                continue
            if entry.tool_id != op.registry_tool_id:
                add("resolver_mismatch.tool_registry", field)
                continue
            if entry.operation != op.operation:
                add("registry_operation_mismatch", field)
                continue
            if entry.status is ToolRegistryStatus.REJECTED:
                add("unapproved_tool", field)
            elif entry.status is ToolRegistryStatus.DEPRECATED:
                if grandfathered:
                    add("deprecated_tool", field, Severity.WARNING)
                else:
                    add("unapproved_tool", field)
            if risk_rank(op.effective_risk) < risk_rank(entry.risk_level):
                add("risk_below_registry_floor", field)
            if entry.allowed_scopes:
                for scope in policy.data_scope:
                    if not any(fnmatchcase(scope, pattern) for pattern in entry.allowed_scopes):
                        add("scope_not_allowed", f"{field}.data_scope")
    return tuple(problems)
