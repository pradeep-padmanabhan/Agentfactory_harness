"""``PgTreeSpendLedger``: the production Model Gateway run-tree ledger (G-O1, D16-C C1).

Same rules as the gateway's local ``TreeSpendLedger`` (the specification): opening is
idempotent for the same cap and refused for a different one; every attempt holds its
worst case before the call; a hold that would exceed settled + held + uncertain + new
worst case is refused; an unknown tree fails closed; success settles, certain non-billing
releases, uncertainty keeps the worst case until an operator settles it.

Bound to ONE tenant (the runtime's): a run tree never spans tenants, and the tenant comes
from the runtime's own credential, never from request input."""

import math
from decimal import Decimal
from typing import Final

from panasa_model_gateway.errors import GatewayError, GatewayReason
from panasa_model_gateway.tree_ledger import TreeSummary
from panasa_runtime_core.errors import BudgetExceededError

from panasa_providers_postgres.pools import TenantPools, tenant_tx

_EPSILON: Final = Decimal("1e-10")


def _money(value: float) -> Decimal:
    return Decimal(repr(float(value)))


class PgTreeSpendLedger:
    production_ready = True

    def __init__(self, pools: TenantPools, tenant_id: str) -> None:
        self._pools = pools
        self._tenant = tenant_id

    async def open_tree(self, tree_ref: str, cap_usd: float | None) -> None:
        if cap_usd is not None and (not math.isfinite(cap_usd) or cap_usd <= 0):
            raise GatewayError(GatewayReason.REQUEST_INVALID)
        async with tenant_tx(self._pools, self._tenant) as db:
            await db.execute(
                "INSERT INTO panasa.model_trees (tenant_id, tree_ref, cap_usd) VALUES "
                "($1, $2, $3) ON CONFLICT DO NOTHING",
                self._tenant,
                tree_ref,
                None if cap_usd is None else _money(cap_usd),
            )
            stored = await db.fetchrow(
                "SELECT cap_usd FROM panasa.model_trees WHERE tenant_id = $1 AND tree_ref = $2",
                self._tenant,
                tree_ref,
            )
        existing = stored["cap_usd"]
        same = (existing is None and cap_usd is None) or (
            existing is not None
            and cap_usd is not None
            and abs(existing - _money(cap_usd)) <= _EPSILON
        )
        if not same:
            raise GatewayError(GatewayReason.TREE_CAP_CONFLICT)

    async def hold(
        self, attempt_id: str, tree_ref: str, run_ref: str, model_id: str, worst_usd: float
    ) -> None:
        if not math.isfinite(worst_usd) or worst_usd < 0:
            raise BudgetExceededError()
        async with tenant_tx(self._pools, self._tenant) as db:
            tree = await db.fetchrow(
                "SELECT cap_usd FROM panasa.model_trees WHERE tenant_id = $1 AND tree_ref = $2 "
                "FOR UPDATE",
                self._tenant,
                tree_ref,
            )
            if tree is None:
                raise GatewayError(GatewayReason.TREE_UNKNOWN)
            if await db.fetchval(
                "SELECT 1 FROM panasa.model_tree_attempts WHERE tenant_id = $1 AND attempt_id = $2",
                self._tenant,
                attempt_id,
            ):
                return  # idempotent
            if tree["cap_usd"] is not None:
                committed = await db.fetchval(
                    "SELECT COALESCE(SUM(CASE WHEN state = 'settled' THEN actual_usd WHEN state "
                    "IN ('held', 'uncertain') THEN worst_usd ELSE 0 END), 0) FROM "
                    "panasa.model_tree_attempts WHERE tenant_id = $1 AND tree_ref = $2",
                    self._tenant,
                    tree_ref,
                )
                if committed + _money(worst_usd) > tree["cap_usd"] + _EPSILON:
                    raise BudgetExceededError()
            await db.execute(
                "INSERT INTO panasa.model_tree_attempts (tenant_id, attempt_id, tree_ref, "
                "run_ref, model_id, worst_usd, state) VALUES ($1, $2, $3, $4, $5, $6, 'held')",
                self._tenant,
                attempt_id,
                tree_ref,
                run_ref,
                model_id,
                _money(worst_usd),
            )

    async def _transition(
        self, attempt_id: str, to: str, actual: float | None, allowed: tuple[str, ...]
    ) -> bool:
        async with tenant_tx(self._pools, self._tenant) as db:
            updated = await db.fetchval(
                "UPDATE panasa.model_tree_attempts SET state = $3, actual_usd = $4, "
                "updated_at = now() WHERE tenant_id = $1 AND attempt_id = $2 AND "
                "state = ANY($5::text[]) RETURNING 1",
                self._tenant,
                attempt_id,
                to,
                None if actual is None else _money(actual),
                list(allowed),
            )
        return updated is not None

    async def settle(self, attempt_id: str, actual_usd: float) -> bool:
        return await self._transition(attempt_id, "settled", actual_usd, ("held",))

    async def release(self, attempt_id: str) -> bool:
        """Only for a call the provider certainly did not bill."""
        return await self._transition(attempt_id, "released", None, ("held",))

    async def mark_uncertain(self, attempt_id: str) -> bool:
        return await self._transition(attempt_id, "uncertain", None, ("held",))

    async def resolve_uncertain(self, attempt_id: str, actual_usd: float) -> bool:
        """Operator action after checking the provider's billing record."""
        if not math.isfinite(actual_usd) or actual_usd < 0:
            raise ValueError("invalid actual cost")
        return await self._transition(attempt_id, "settled", actual_usd, ("uncertain",))

    async def summary(self, tree_ref: str) -> TreeSummary | None:
        async with tenant_tx(self._pools, self._tenant) as db:
            tree = await db.fetchrow(
                "SELECT cap_usd FROM panasa.model_trees WHERE tenant_id = $1 AND tree_ref = $2",
                self._tenant,
                tree_ref,
            )
            if tree is None:
                return None
            rows = await db.fetch(
                "SELECT run_ref, worst_usd, actual_usd, state FROM panasa.model_tree_attempts "
                "WHERE tenant_id = $1 AND tree_ref = $2",
                self._tenant,
                tree_ref,
            )
        settled = held = uncertain = 0.0
        by_run: dict[str, float] = {}
        for row in rows:
            amount = 0.0
            if row["state"] == "settled":
                amount = float(row["actual_usd"] or 0)
                settled += amount
            elif row["state"] == "held":
                amount = float(row["worst_usd"])
                held += amount
            elif row["state"] == "uncertain":
                amount = float(row["worst_usd"])
                uncertain += amount
            by_run[row["run_ref"]] = by_run.get(row["run_ref"], 0.0) + amount
        return TreeSummary(
            tree_ref=tree_ref,
            cap_usd=None if tree["cap_usd"] is None else float(tree["cap_usd"]),
            settled_usd=settled,
            held_usd=held,
            uncertain_usd=uncertain,
            attempts=len(rows),
            by_run=by_run,
        )


__all__ = ["PgTreeSpendLedger"]
