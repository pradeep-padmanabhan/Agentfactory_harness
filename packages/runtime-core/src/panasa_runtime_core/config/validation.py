"""Cross-field validation and the Agent Definition -> Capability Registry bridge.

``to_requirements`` implements the approved derivation table (P3-Q1). In particular, any
HIGH/DESTRUCTIVE (or explicitly approval-requiring) tool policy makes HITL and State
REQUIRED, so the Phase 2 registry fails closed if either provider is unavailable:
approval can never be bypassed by a missing provider.
"""

from datetime import datetime
from enum import StrEnum

from panasa_runtime_core.config.agent_definition import AgentDefinition, MemoryType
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
        CapabilityName.PLANNING: OPT,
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
        CapabilityName.STATE: REQ if hitl_needed else DIS,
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
        add("no_guardrail_policy_in_production", "capabilities.guardrails", Severity.WARNING)

    if definition.limits.daily_budget_tokens is not None:
        add("declared_not_enforced", "limits.daily_budget_tokens", Severity.WARNING)
    if definition.limits.cost_budget_usd is not None:
        add("declared_not_enforced", "limits.cost_budget_usd", Severity.WARNING)

    orchestration = caps.orchestration
    if orchestration is not None and orchestration.fallback_agent_id == definition.agent_id:
        add("fallback_is_self", "capabilities.orchestration.fallback_agent_id", Severity.ERROR)

    return tuple(problems)
