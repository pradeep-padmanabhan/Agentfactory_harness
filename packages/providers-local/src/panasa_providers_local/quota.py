"""SQLite ``QuotaProvider``: the AUTHORITATIVE agent budget in local modes (correction 2).

Reservations are atomic across processes (``BEGIN IMMEDIATE``) and idempotent per
reservation id; reconciliation counts the full actual cost (overrun reported) exactly once;
a store failure never fails open for the budget. Rate limits (rpm/rpd) are counted per
minute/day window. The local spend total is cumulative (no calendar reset locally).
"""

import time
from collections.abc import Callable

from panasa_runtime_core.contracts import (
    BudgetReservation,
    QuotaDecision,
    QuotaLimits,
    QuotaOutcome,
    ReconcileOutcome,
    SecurityContext,
    UsageRecord,
    reconcile_outcome,
)

from panasa_providers_local.db import LocalDatabase


class SqliteQuotaProvider:
    def __init__(self, db: LocalDatabase, clock: Callable[[], float] = time.time) -> None:
        self._db = db
        self._clock = clock

    @staticmethod
    def _spend(db: object, tenant: str, agent: str) -> tuple[float, float]:
        spent = db.execute(  # type: ignore[attr-defined]
            "SELECT spent_usd FROM spend WHERE tenant_id = ? AND agent_id = ?", (tenant, agent)
        ).fetchone()
        held = db.execute(  # type: ignore[attr-defined]
            "SELECT COALESCE(SUM(reserved_usd), 0) FROM reservations "
            "WHERE tenant_id = ? AND agent_id = ? AND held = 1",
            (tenant, agent),
        ).fetchone()
        return (float(spent[0]) if spent else 0.0), float(held[0])

    async def check(self, security_context: SecurityContext, limits: QuotaLimits) -> QuotaDecision:
        tenant, agent = security_context.tenant_id, security_context.agent_id
        now = self._clock()

        def work() -> QuotaDecision:
            with self._db.transaction() as db:
                spent, _ = self._spend(db, tenant, agent)
                budget = limits.monthly_budget_usd
                if budget is not None and spent >= budget:
                    return QuotaDecision(
                        outcome=QuotaOutcome.BUDGET_EXCEEDED, reason_code="monthly_budget_exceeded"
                    )
                for limit, window in (
                    (limits.rpm, f"m{int(now // 60)}"),
                    (limits.rpd, f"d{int(now // 86400)}"),
                ):
                    if limit is None:
                        continue
                    db.execute(
                        "INSERT INTO requests VALUES (?, ?, ?, 1) ON CONFLICT(window, tenant_id, "
                        "agent_id) DO UPDATE SET count = count + 1",
                        (window, tenant, agent),
                    )
                    count = db.execute(
                        "SELECT count FROM requests WHERE window = ? AND tenant_id = ? "
                        "AND agent_id = ?",
                        (window, tenant, agent),
                    ).fetchone()[0]
                    if count > limit:
                        return QuotaDecision(
                            outcome=QuotaOutcome.RATE_LIMITED, reason_code="rate_limited"
                        )
                return QuotaDecision(outcome=QuotaOutcome.ALLOWED)

        return await self._db.run(work)

    async def record_cost(self, security_context: SecurityContext, cost_usd: float | None) -> None:
        if cost_usd is None:
            return
        tenant, agent = security_context.tenant_id, security_context.agent_id

        def work() -> None:
            with self._db.transaction() as db:
                self._add(db, tenant, agent, cost_usd, 0, 0, 0, 0.0)

        await self._db.run(work)

    @staticmethod
    def _add(
        db: object,
        tenant: str,
        agent: str,
        cost: float,
        tokens_in: int,
        tokens_out: int,
        unpriced: int,
        overrun: float,
    ) -> None:
        db.execute(  # type: ignore[attr-defined]
            "INSERT INTO spend VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(tenant_id, agent_id) "
            "DO UPDATE SET spent_usd = spent_usd + excluded.spent_usd, "
            "input_tokens = input_tokens + excluded.input_tokens, "
            "output_tokens = output_tokens + excluded.output_tokens, "
            "unpriced_calls = unpriced_calls + excluded.unpriced_calls, "
            "overrun_usd = overrun_usd + excluded.overrun_usd",
            (tenant, agent, cost, tokens_in, tokens_out, unpriced, overrun),
        )

    async def reserve(
        self,
        security_context: SecurityContext,
        limits: QuotaLimits,
        *,
        reservation_id: str,
        amount_usd: float,
    ) -> BudgetReservation:
        tenant, agent = security_context.tenant_id, security_context.agent_id

        def work() -> BudgetReservation:
            with self._db.transaction() as db:
                known = db.execute(
                    "SELECT outcome, reason_code, reserved_usd FROM reservations "
                    "WHERE tenant_id = ? AND agent_id = ? AND reservation_id = ?",
                    (tenant, agent, reservation_id),
                ).fetchone()
                if known is not None:  # idempotent
                    return BudgetReservation(
                        reservation_id=reservation_id,
                        outcome=QuotaOutcome(known[0]),
                        reason_code=known[1],
                        reserved_usd=known[2],
                    )
                spent, held = self._spend(db, tenant, agent)
                budget = limits.monthly_budget_usd
                if budget is not None and spent + held + amount_usd > budget:
                    decision = BudgetReservation(
                        reservation_id=reservation_id,
                        outcome=QuotaOutcome.BUDGET_EXCEEDED,
                        reason_code="monthly_budget_exceeded",
                    )
                else:
                    decision = BudgetReservation(
                        reservation_id=reservation_id,
                        outcome=QuotaOutcome.ALLOWED,
                        reserved_usd=amount_usd,
                    )
                db.execute(
                    "INSERT INTO reservations VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                    (
                        tenant,
                        agent,
                        reservation_id,
                        decision.outcome.value,
                        decision.reason_code,
                        decision.reserved_usd,
                        int(decision.outcome is QuotaOutcome.ALLOWED),
                    ),
                )
                return decision

        return await self._db.run(work)

    async def reconcile(
        self, security_context: SecurityContext, *, reservation_id: str, usage: UsageRecord
    ) -> ReconcileOutcome:
        tenant, agent = security_context.tenant_id, security_context.agent_id

        def work() -> ReconcileOutcome:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT reserved_usd, reconciled FROM reservations "
                    "WHERE tenant_id = ? AND agent_id = ? AND reservation_id = ?",
                    (tenant, agent, reservation_id),
                ).fetchone()
                if row is None:
                    raise LookupError("unknown reservation")
                if row[1] is not None:  # idempotent: never counted twice
                    return ReconcileOutcome.model_validate_json(row[1]).model_copy(
                        update={"applied": False}
                    )
                outcome = reconcile_outcome(float(row[0]), usage, applied=True)
                db.execute(
                    "UPDATE reservations SET held = 0, reconciled = ? WHERE tenant_id = ? "
                    "AND agent_id = ? AND reservation_id = ?",
                    (outcome.model_dump_json(), tenant, agent, reservation_id),
                )
                self._add(
                    db,
                    tenant,
                    agent,
                    usage.cost_usd or 0.0,
                    usage.input_tokens,
                    usage.output_tokens,
                    int(usage.cost_usd is None),
                    outcome.overrun_usd,
                )
                return outcome

        return await self._db.run(work)

    async def release(self, security_context: SecurityContext, *, reservation_id: str) -> None:
        tenant, agent = security_context.tenant_id, security_context.agent_id

        def work() -> None:
            with self._db.transaction() as db:
                db.execute(
                    "UPDATE reservations SET held = 0 WHERE tenant_id = ? AND agent_id = ? "
                    "AND reservation_id = ? AND reconciled IS NULL",
                    (tenant, agent, reservation_id),
                )

        await self._db.run(work)

    async def totals(self, tenant_id: str, agent_id: str) -> dict[str, float]:
        def work() -> dict[str, float]:
            with self._db.connect() as db:
                spent, held = self._spend(db, tenant_id, agent_id)
                row = db.execute(
                    "SELECT input_tokens, output_tokens, unpriced_calls, overrun_usd FROM spend "
                    "WHERE tenant_id = ? AND agent_id = ?",
                    (tenant_id, agent_id),
                ).fetchone()
            values = row or (0, 0, 0, 0.0)
            return {
                "spent_usd": spent,
                "held_usd": held,
                "input_tokens": float(values[0]),
                "output_tokens": float(values[1]),
                "unpriced_calls": float(values[2]),
                "overrun_usd": float(values[3]),
            }

        return await self._db.run(work)
