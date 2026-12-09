"""P2-R1 D-F25-1 (SEC-F25): read-only probe of human-decision enforcement for the Harness.

Implements ``agent_harness.decision_enforcement.DecisionEnforcementProbe`` with what the
runtime login can already read (no new privilege, no schema change):

* ``panasa.decision_enforcement_state(tenant)`` (EXECUTE granted to the runtime, 0016):
  ``runtime_recorded`` (the default when a tenant has no row), ``authority_enabled`` or
  ``authority_enforced``;
* ``panasa.schema_migrations`` (SELECT granted to the runtime, 0001): whether the gated
  decision contract (0019 ``decision_authority_contract``) is applied with the checksum
  pinned in ``migrations.GATED[19]``.

It never changes either; only ``panasa_secadmin`` changes enforcement and only
``panasa-db migrate --activate decision_authority_contract`` applies 0019.
"""

from typing import Final

from panasa_providers_postgres.migrations import GATED
from panasa_providers_postgres.pools import TenantPools, tenant_tx

CONTRACT_VERSION: Final = 19


class PgDecisionEnforcementProbe:
    def __init__(self, pools: TenantPools, tenant_id: str) -> None:
        self._pools = pools
        self._tenant = tenant_id

    async def state(self, tenant_id: str) -> str:
        async with tenant_tx(self._pools, tenant_id) as db:
            value = await db.fetchval("SELECT panasa.decision_enforcement_state($1)", tenant_id)
        return str(value)

    async def contract_activated(self) -> bool:
        name, checksum = GATED[CONTRACT_VERSION]
        async with tenant_tx(self._pools, self._tenant) as db:
            row = await db.fetchrow(
                "SELECT name, sha256 FROM panasa.schema_migrations WHERE version = $1",
                CONTRACT_VERSION,
            )
        return row is not None and (str(row["name"]), str(row["sha256"])) == (name, checksum)


__all__ = ["PgDecisionEnforcementProbe"]
