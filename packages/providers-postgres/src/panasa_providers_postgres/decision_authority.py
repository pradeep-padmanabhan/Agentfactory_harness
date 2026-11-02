"""The Decision Authority's database operations (D16-C D-B, Phase 2).

Runs ONLY with a tenant's decider login (``panasa_decider``): it can read what a decision
depends on and write only decision columns, nonces, evidence and the decision's audit
event (migrations 0015 to 0017). The transaction logic is the same code the runtime used
(``PgHITLProvider.decide_verified``, ``PgReconciliation.resolve``), run as the decider:
nonce, evidence, K-2a key status, separation of duties, current grant, D-3 fence, the
write and its audit in ONE transaction, which the database guards re-check.

Bindings never come from the caller: a review binds to the run, tool and agent version
recorded on the review row; a resolution binds to an agent version the FACTORY has approved
(``approved_agents``)."""

from dataclasses import dataclass
from datetime import datetime

from panasa_runtime_core.contracts import ReviewStatus
from panasa_runtime_core.contracts.operator_assertion import VerifiedOperator

from panasa_providers_postgres.pools import TenantPools, tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from panasa_providers_postgres.tool_journal import PgReconciliation, Resolution


@dataclass(frozen=True, slots=True)
class ReviewBinding:
    run_id: str
    tool_name: str | None
    agent_version: int


class DecisionAuthorityStore:
    def __init__(self, pools: TenantPools, tenant_id: str) -> None:
        self._pools = pools
        self._tenant = tenant_id

    async def review_binding(self, agent_id: str, review_id: str) -> ReviewBinding | None:
        """What the review is about, as recorded when it was raised (immutable: 0014)."""
        async with tenant_tx(self._pools, self._tenant) as db:
            row = await db.fetchrow(
                "SELECT run_id, tool_name, agent_version FROM panasa.reviews WHERE "
                "tenant_id = $1 AND agent_id = $2 AND review_id = $3",
                self._tenant,
                agent_id,
                review_id,
            )
        if row is None or row["agent_version"] is None:
            return None  # a review without a recorded version cannot be bound
        return ReviewBinding(str(row["run_id"]), row["tool_name"], int(row["agent_version"]))

    async def approved_version(self, agent_id: str, version: int) -> bool:
        async with tenant_tx(self._pools, self._tenant) as db:
            approved = await db.fetchval(
                "SELECT approved FROM panasa.approved_agents WHERE tenant_id = $1 AND "
                "agent_id = $2 AND version = $3",
                self._tenant,
                agent_id,
                version,
            )
        return bool(approved)

    async def item_exists(self, agent_id: str, item_id: str) -> bool:
        async with tenant_tx(self._pools, self._tenant) as db:
            found = await db.fetchval(
                "SELECT 1 FROM panasa.reconciliation_items WHERE tenant_id = $1 AND "
                "agent_id = $2 AND item_id = $3",
                self._tenant,
                agent_id,
                item_id,
            )
        return found is not None

    async def decide(
        self,
        agent_id: str,
        review_id: str,
        status: ReviewStatus,
        operator: VerifiedOperator,
        binding: ReviewBinding,
    ) -> bool:
        hitl = PgHITLProvider(
            self._pools, self._tenant, agent_id, version=binding.agent_version, writer="decider"
        )
        return await hitl.decide_verified(review_id, status, operator, binding.agent_version)

    async def resolve(
        self,
        agent_id: str,
        item_id: str,
        resolution: Resolution,
        operator: VerifiedOperator,
        version: int,
        at: datetime,
    ) -> bool:
        reconciliation = PgReconciliation(
            self._pools, self._tenant, agent_id, runtime_version=version, writer="decider"
        )
        return await reconciliation.resolve(item_id, resolution, operator, at, version=version)


__all__ = ["DecisionAuthorityStore", "ReviewBinding"]
