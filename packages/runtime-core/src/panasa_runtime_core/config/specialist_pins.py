"""draft.11 specialist pin resolution (X11-2, OA-8).

An orchestrator may only delegate to specialists it names by EXACT pin (agent id, version,
definition hash), and each pin must resolve, in the SAME tenant, to an approved version
with that hash. ``check_specialist_pins`` is run on save, on deploy and on activation; any
problem is an ERROR, so an orchestrator with an unknown, foreign, changed or unapproved
specialist never activates. A legacy (unpinned) orchestration is refused separately by
``validate_definition`` (``specialist_not_pinned``).
"""

from typing import Protocol, runtime_checkable

from pydantic import PositiveInt

from panasa_runtime_core.config.agent_definition import AgentDefinition
from panasa_runtime_core.config.validation import Severity, ValidationProblem
from panasa_runtime_core.contracts.common import AgentId, CoreModel, DefinitionHash, TenantId


class SpecialistRecord(CoreModel):
    """What the registry knows about one specialist version."""

    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    definition_hash: DefinitionHash
    approved: bool
    """True only for a version approved for use (signed activation / admin approval)."""


@runtime_checkable
class SpecialistPinResolver(Protocol):
    async def resolve_specialist_pin(
        self, tenant_id: str, agent_id: str, version: int
    ) -> SpecialistRecord | None:
        """Tenant-scoped lookup of one specialist version. ``None`` if unknown to the
        tenant (never an oracle for another tenant's agents)."""
        ...


async def check_specialist_pins(
    definition: AgentDefinition, resolver: SpecialistPinResolver
) -> tuple[ValidationProblem, ...]:
    orchestration = definition.capabilities.orchestration
    if orchestration is None or not orchestration.is_pinned:
        return ()
    problems: list[ValidationProblem] = []
    for index, ref in enumerate(orchestration.specialists):
        field = f"capabilities.orchestration.specialists[{index}]"
        record = await resolver.resolve_specialist_pin(
            definition.tenant_id, ref.agent_id, ref.version
        )
        if record is None:
            code = "specialist_unknown"
        elif record.tenant_id != definition.tenant_id:
            code = "specialist_cross_tenant"
        elif (record.agent_id, record.version) != (ref.agent_id, ref.version):
            code = "specialist_unknown"
        elif record.definition_hash != ref.definition_hash:
            code = "specialist_hash_mismatch"
        elif not record.approved:
            code = "specialist_not_approved"
        else:
            continue
        problems.append(ValidationProblem(code=code, field=field, severity=Severity.ERROR))
    return tuple(problems)
