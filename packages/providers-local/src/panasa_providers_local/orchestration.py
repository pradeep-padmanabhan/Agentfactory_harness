"""Local (development and test) DURABLE orchestration stores for the draft.12 graph.

- ``SqliteTreeBudgetLedger``: the run-tree budget. ``reserve`` is atomic and all-or-nothing
  in one ``BEGIN IMMEDIATE`` transaction (concurrent reservations, even from separate
  processes, never over-commit) and idempotent per delegation key; ``reconcile`` charges
  once per key. The arithmetic is Core's (``plan_slices``, ``apply_reservation``,
  ``apply_reconciliation``).
- ``SqliteSpecialistWaitStore``: the runtime-owned WAITING_ON_SPECIALISTS records. Owner
  only (tenant, agent, run; never an operator); settle once, claim once; EXPIRED latched.
- ``SqliteRoundRobinCursor``: per-orchestrator rotation, idempotent per run.

All survive a restart of the runtime process.
"""

from collections.abc import Callable, Sequence
from datetime import datetime

from panasa_runtime_core.contracts import SecurityContext, utc_now
from panasa_runtime_core.contracts.delegation import DelegationUsage, EnvelopeSlice
from panasa_runtime_core.contracts.run_tree import (
    ReconcileState,
    SliceOutcome,
    SliceReconciliation,
    SliceRecord,
    SliceRequest,
    TreeBudget,
    apply_reconciliation,
    apply_reservation,
    apply_resume_clock,
    apply_suspend_clock,
    plan_slices,
)
from panasa_runtime_core.contracts.specialist_wait import (
    SpecialistWait,
    SpecialistWaitStatus,
    ensure_wait_owner,
)
from panasa_runtime_core.errors import AuthorizationError

from panasa_providers_local.db import LocalDatabase

_Clock = Callable[[], datetime]


class SqliteTreeBudgetLedger:
    def __init__(self, db: LocalDatabase) -> None:
        self._db = db

    async def open_tree(self, tenant_id: str, root_run_id: str, budget: TreeBudget) -> None:
        def work() -> None:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT budget FROM run_trees WHERE tenant_id = ? AND root_run_id = ?",
                    (tenant_id, root_run_id),
                ).fetchone()
                if row is None:
                    body = budget.model_dump_json()
                    db.execute(
                        "INSERT INTO run_trees VALUES (?, ?, ?, ?)",
                        (tenant_id, root_run_id, body, body),
                    )
                elif TreeBudget.model_validate_json(row[0]) != budget:
                    raise ValueError("a different budget is already open for this tree")

        await self._db.run(work)

    async def reserve(
        self, tenant_id: str, root_run_id: str, requests: Sequence[SliceRequest], now: datetime
    ) -> SliceOutcome:
        keys = [r.delegation_key for r in requests]

        def work() -> SliceOutcome:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT remaining FROM run_trees WHERE tenant_id = ? AND root_run_id = ?",
                    (tenant_id, root_run_id),
                ).fetchone()
                if row is None:
                    raise LookupError("unknown run tree")
                known = {
                    key: EnvelopeSlice.model_validate_json(body)
                    for key, body in db.execute(
                        "SELECT delegation_key, slice FROM run_tree_slices WHERE tenant_id = ? "
                        "AND root_run_id = ?",
                        (tenant_id, root_run_id),
                    ).fetchall()
                    if key in keys
                }
                if len(known) == len(keys):
                    return SliceOutcome(slices=tuple(known[k] for k in keys))
                if known:
                    raise ValueError(
                        "a batch is either wholly new or a wholly repeated reservation"
                    )
                remaining = TreeBudget.model_validate_json(row[0])
                outcome = plan_slices(remaining, requests, now)
                if outcome.refused is not None:
                    return outcome
                for key, piece in zip(keys, outcome.slices, strict=True):
                    db.execute(
                        "INSERT INTO run_tree_slices VALUES (?, ?, ?, ?, NULL)",
                        (tenant_id, root_run_id, key, piece.model_dump_json()),
                    )
                db.execute(
                    "UPDATE run_trees SET remaining = ? WHERE tenant_id = ? AND root_run_id = ?",
                    (
                        apply_reservation(remaining, outcome.slices).model_dump_json(),
                        tenant_id,
                        root_run_id,
                    ),
                )
                return outcome

        return await self._db.run(work)

    async def reconcile(
        self, tenant_id: str, root_run_id: str, delegation_key: str, usage: DelegationUsage
    ) -> SliceReconciliation:
        def work() -> SliceReconciliation:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT slice, reconciled FROM run_tree_slices WHERE tenant_id = ? AND "
                    "root_run_id = ? AND delegation_key = ?",
                    (tenant_id, root_run_id, delegation_key),
                ).fetchone()
                if row is None:
                    raise LookupError("unknown delegation")
                if row[1] is not None:
                    done = SliceReconciliation.model_validate_json(row[1])
                    return done.model_copy(update={"state": ReconcileState.ALREADY_APPLIED})
                tree = db.execute(
                    "SELECT remaining FROM run_trees WHERE tenant_id = ? AND root_run_id = ?",
                    (tenant_id, root_run_id),
                ).fetchone()
                remaining, over = apply_reconciliation(
                    TreeBudget.model_validate_json(tree[0]),
                    EnvelopeSlice.model_validate_json(row[0]),
                    usage,
                )
                result = SliceReconciliation(
                    state=ReconcileState.APPLIED, charged=usage, over_slice=over
                )
                db.execute(
                    "UPDATE run_trees SET remaining = ? WHERE tenant_id = ? AND root_run_id = ?",
                    (remaining.model_dump_json(), tenant_id, root_run_id),
                )
                db.execute(
                    "UPDATE run_tree_slices SET reconciled = ? WHERE tenant_id = ? AND "
                    "root_run_id = ? AND delegation_key = ?",
                    (result.model_dump_json(), tenant_id, root_run_id, delegation_key),
                )
                return result

        return await self._db.run(work)

    async def remaining(self, tenant_id: str, root_run_id: str) -> TreeBudget:
        def work() -> TreeBudget:
            with self._db.connect() as db:
                row = db.execute(
                    "SELECT remaining FROM run_trees WHERE tenant_id = ? AND root_run_id = ?",
                    (tenant_id, root_run_id),
                ).fetchone()
            if row is None:
                raise LookupError("unknown run tree")
            return TreeBudget.model_validate_json(row[0])

        return await self._db.run(work)

    async def lookup_slice(
        self, tenant_id: str, root_run_id: str, delegation_key: str
    ) -> SliceRecord | None:
        def work() -> SliceRecord | None:
            with self._db.connect() as db:
                row = db.execute(
                    "SELECT slice, reconciled FROM run_tree_slices WHERE tenant_id = ? AND "
                    "root_run_id = ? AND delegation_key = ?",
                    (tenant_id, root_run_id, delegation_key),
                ).fetchone()
            if row is None:
                return None
            return SliceRecord(
                slice=EnvelopeSlice.model_validate_json(row[0]),
                reconciliation=None
                if row[1] is None
                else SliceReconciliation.model_validate_json(row[1]),
            )

        return await self._db.run(work)

    async def _clock(
        self,
        tenant_id: str,
        root_run_id: str,
        change: Callable[[TreeBudget], TreeBudget],
    ) -> TreeBudget:
        def work() -> TreeBudget:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT remaining FROM run_trees WHERE tenant_id = ? AND root_run_id = ?",
                    (tenant_id, root_run_id),
                ).fetchone()
                if row is None:
                    raise LookupError("unknown run tree")
                current = TreeBudget.model_validate_json(row[0])
                updated = change(current)
                if updated != current:
                    db.execute(
                        "UPDATE run_trees SET remaining = ? WHERE tenant_id = ? AND "
                        "root_run_id = ?",
                        (updated.model_dump_json(), tenant_id, root_run_id),
                    )
                return updated

        return await self._db.run(work)

    async def suspend_clock(self, tenant_id: str, root_run_id: str, now: datetime) -> TreeBudget:
        return await self._clock(tenant_id, root_run_id, lambda b: apply_suspend_clock(b, now))

    async def resume_clock(self, tenant_id: str, root_run_id: str, now: datetime) -> TreeBudget:
        return await self._clock(tenant_id, root_run_id, lambda b: apply_resume_clock(b, now))


class SqliteSpecialistWaitStore:
    def __init__(self, db: LocalDatabase, clock: _Clock = utc_now) -> None:
        self._db = db
        self._clock = clock

    async def open_wait(self, wait: SpecialistWait, security_context: SecurityContext) -> None:
        ensure_wait_owner(wait, security_context, wait.run_id)
        now = self._clock()

        def work() -> None:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT body FROM specialist_waits WHERE wait_id = ?", (wait.wait_id,)
                ).fetchone()
                if row is not None:
                    if SpecialistWait.model_validate_json(row[0]) != wait:
                        raise ValueError("a different wait already uses this id")
                    return
                for (body,) in db.execute(
                    "SELECT body FROM specialist_waits WHERE tenant_id = ? AND agent_id = ? "
                    "AND run_id = ?",
                    (wait.tenant_id, wait.agent_id, wait.run_id),
                ).fetchall():
                    other = SpecialistWait.model_validate_json(body)
                    if other.effective_status(now) is SpecialistWaitStatus.OPEN:
                        raise ValueError("this run already has an open specialist wait")
                db.execute(
                    "INSERT INTO specialist_waits VALUES (?, ?, ?, ?, ?)",
                    (
                        wait.wait_id,
                        wait.tenant_id,
                        wait.agent_id,
                        wait.run_id,
                        wait.model_dump_json(),
                    ),
                )

        await self._db.run(work)

    async def run_id_of(self, wait_id: str, tenant_id: str, agent_id: str) -> str | None:
        """The parent run a wait belongs to, for this tenant/agent only."""

        def work() -> str | None:
            with self._db.connect() as db:
                row = db.execute(
                    "SELECT run_id FROM specialist_waits WHERE wait_id = ? AND tenant_id = ? "
                    "AND agent_id = ?",
                    (wait_id, tenant_id, agent_id),
                ).fetchone()
            return None if row is None else str(row[0])

        return await self._db.run(work)

    def _owned(self, db: object, wait_id: str, run_id: str, sc: SecurityContext) -> SpecialistWait:
        row = db.execute(  # type: ignore[attr-defined]
            "SELECT body FROM specialist_waits WHERE wait_id = ?", (wait_id,)
        ).fetchone()
        if row is None:
            raise LookupError("unknown wait")
        wait = SpecialistWait.model_validate_json(row[0])
        try:
            ensure_wait_owner(wait, sc, run_id)
        except AuthorizationError:
            raise LookupError("unknown wait") from None  # no existence oracle
        status = wait.effective_status(self._clock())
        if status is not wait.status:  # latch EXPIRED
            wait = wait.model_copy(update={"status": status})
            db.execute(  # type: ignore[attr-defined]
                "UPDATE specialist_waits SET body = ? WHERE wait_id = ?",
                (wait.model_dump_json(), wait_id),
            )
        return wait

    async def get_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> SpecialistWait:
        def work() -> SpecialistWait:
            with self._db.transaction() as db:
                return self._owned(db, wait_id, run_id, security_context)

        return await self._db.run(work)

    async def _transition(
        self,
        wait_id: str,
        run_id: str,
        sc: SecurityContext,
        allowed: Callable[[SpecialistWait], bool],
        update: Callable[[], dict[str, object]],
    ) -> bool:
        def work() -> bool:
            with self._db.transaction() as db:
                wait = self._owned(db, wait_id, run_id, sc)
                if not allowed(wait):
                    return False
                changed = SpecialistWait.model_validate({**wait.model_dump(), **update()})
                db.execute(
                    "UPDATE specialist_waits SET body = ? WHERE wait_id = ?",
                    (changed.model_dump_json(), wait_id),
                )
                return True

        return await self._db.run(work)

    async def settle_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        return await self._transition(
            wait_id,
            run_id,
            security_context,
            lambda w: w.status is SpecialistWaitStatus.OPEN,
            lambda: {"status": SpecialistWaitStatus.SETTLED, "settled_at": self._clock()},
        )

    async def claim_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        return await self._transition(
            wait_id,
            run_id,
            security_context,
            lambda w: w.status is SpecialistWaitStatus.SETTLED and not w.claimed,
            lambda: {"claimed": True},
        )

    async def cancel_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        return await self._transition(
            wait_id,
            run_id,
            security_context,
            lambda w: w.status is SpecialistWaitStatus.OPEN,
            lambda: {"status": SpecialistWaitStatus.CANCELLED},
        )


class SqliteRoundRobinCursor:
    def __init__(self, db: LocalDatabase) -> None:
        self._db = db

    async def advance(self, tenant_id: str, agent_id: str, run_id: str, size: int) -> int:
        if size < 1:
            raise ValueError("size must be positive")

        def work() -> int:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT position FROM round_robin_runs WHERE tenant_id = ? AND agent_id = ? "
                    "AND run_id = ?",
                    (tenant_id, agent_id, run_id),
                ).fetchone()
                if row is not None:
                    return int(row[0]) % size
                cursor = db.execute(
                    "SELECT next FROM round_robin_cursors WHERE tenant_id = ? AND agent_id = ?",
                    (tenant_id, agent_id),
                ).fetchone()
                position = int(cursor[0]) if cursor is not None else 0
                db.execute(
                    "INSERT OR REPLACE INTO round_robin_cursors VALUES (?, ?, ?)",
                    (tenant_id, agent_id, position + 1),
                )
                db.execute(
                    "INSERT INTO round_robin_runs VALUES (?, ?, ?, ?)",
                    (tenant_id, agent_id, run_id, position),
                )
                return position % size

        return await self._db.run(work)


__all__ = ["SqliteRoundRobinCursor", "SqliteSpecialistWaitStore", "SqliteTreeBudgetLedger"]
