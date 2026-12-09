"""P2-R1 D-F25-1 (SEC-F25): production requires the enforced decision authority.

The database already refuses runtime-recorded human decisions once a tenant is
``authority_enforced`` (trigger guard ``PD001``, migration 0016) and once the gated decision
contract (migration 0019 ``decision_authority_contract``) has revoked the runtime login's
decision, evidence and nonce privileges. This module lets the Harness prove, at start-up and
before every resume, that a PRODUCTION runtime only ever runs in that state.

The probe is read-only and supplied by the persistence provider (PostgreSQL:
``panasa.decision_enforcement_state`` and ``schema_migrations``). It never changes the
enforcement state; only ``panasa_secadmin`` can (``set_decision_enforcement``).
"""

from typing import Final, Protocol, runtime_checkable

AUTHORITY_ENFORCED: Final = "authority_enforced"
NOT_ENFORCED: Final = "production:decision_authority_not_enforced"
CONTRACT_NOT_ACTIVATED: Final = "production:decision_contract_not_activated"
PROBE_UNAVAILABLE: Final = "production:decision_enforcement_unavailable"


@runtime_checkable
class DecisionEnforcementProbe(Protocol):
    """Read-only view of the tenant's human-decision enforcement (codes only)."""

    async def state(self, tenant_id: str) -> str:
        """The tenant's effective ``decision_enforcement`` (``runtime_recorded``,
        ``authority_enabled`` or ``authority_enforced``)."""
        ...

    async def contract_activated(self) -> bool:
        """Whether the gated decision contract (0019) is recorded as applied with its
        pinned checksum."""
        ...


async def enforcement_problems(probe: DecisionEnforcementProbe, tenant_id: str) -> list[str]:
    """Codes that refuse a PRODUCTION runtime for ``tenant_id`` (empty when enforced).
    A probe failure is a refusal (fail closed), never a pass."""
    try:
        state = await probe.state(tenant_id)
        activated = await probe.contract_activated()
    except Exception:
        return [PROBE_UNAVAILABLE]
    problems: list[str] = []
    if state != AUTHORITY_ENFORCED:
        problems.append(NOT_ENFORCED)
    if not activated:
        problems.append(CONTRACT_NOT_ACTIVATED)
    return problems


__all__ = [
    "AUTHORITY_ENFORCED",
    "CONTRACT_NOT_ACTIVATED",
    "NOT_ENFORCED",
    "PROBE_UNAVAILABLE",
    "DecisionEnforcementProbe",
    "enforcement_problems",
]
