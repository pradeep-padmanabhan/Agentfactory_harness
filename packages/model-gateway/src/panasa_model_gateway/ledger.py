"""Local spend ledger (Phase 5 §3.5, correction 2): an ADDITIONAL local testing limit.

The Harness quota stays authoritative for the agent's budget. This ledger only caps what a
developer can spend against the shared allocation (``PANASA_MODEL_BUDGET_USD``) and per
run (``PANASA_MODEL_RUN_BUDGET_USD``). It never feeds the Harness quota, so nothing is
charged twice: the Harness reconciles the reply's cost once; the ledger records the same
attempt once (idempotent per attempt id).

Every attempt holds its worst case before the call. Success settles to the actual cost; a
call the provider certainly did not bill is released; an attempt whose billing is uncertain
keeps its worst case (state ``uncertain``) until an operator settles it against the
provider's billing record (correction 6). SQLite (stdlib), one short transaction per
operation (``BEGIN IMMEDIATE``), so concurrent processes cannot overspend.
"""

import asyncio
import contextlib
import math
import sqlite3
import time
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

from panasa_runtime_core.errors import BudgetExceededError, ConfigurationError

_SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    run_id     TEXT NOT NULL,
    model_id   TEXT NOT NULL,
    worst_usd  REAL NOT NULL,
    actual_usd REAL,
    state      TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS attempts_run ON attempts(run_id);
"""


class AttemptState(StrEnum):
    HELD = "held"
    SETTLED = "settled"
    RELEASED = "released"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True, slots=True)
class SpendSummary:
    allocation_usd: float
    run_cap_usd: float
    settled_usd: float
    held_usd: float
    uncertain_usd: float
    by_run: dict[str, float]
    by_model: dict[str, float]
    uncertain_attempts: tuple[str, ...]

    @property
    def committed_usd(self) -> float:
        return self.settled_usd + self.held_usd + self.uncertain_usd

    @property
    def remaining_usd(self) -> float:
        return max(0.0, self.allocation_usd - self.committed_usd)


def _amount(value: float, name: str) -> float:
    if not math.isfinite(value) or value <= 0:
        raise ConfigurationError(f"invalid ledger limit: {name}")
    return value


class SpendLedger:
    def __init__(self, path: str | Path, *, allocation_usd: float, run_cap_usd: float) -> None:
        self._path = str(path)
        self._allocation = _amount(allocation_usd, "allocation")
        self._run_cap = _amount(run_cap_usd, "run_cap")
        if self._run_cap > self._allocation:
            raise ConfigurationError("invalid ledger limit: run cap above allocation")
        with self._db() as db:
            db.executescript(_SCHEMA)

    @property
    def allocation_usd(self) -> float:
        return self._allocation

    @property
    def run_cap_usd(self) -> float:
        return self._run_cap

    @contextlib.contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._path, timeout=10.0, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            yield db
        finally:
            db.close()

    @staticmethod
    def _committed(db: sqlite3.Connection, run_id: str | None = None) -> float:
        query = (
            "SELECT COALESCE(SUM(CASE WHEN state='settled' THEN actual_usd "
            "WHEN state IN ('held','uncertain') THEN worst_usd ELSE 0 END), 0) FROM attempts"
        )
        if run_id is None:
            row = db.execute(query).fetchone()
        else:
            row = db.execute(query + " WHERE run_id = ?", (run_id,)).fetchone()
        return float(row[0])

    # --- synchronous core (each call is one transaction) --------------------------------

    def _hold(self, attempt_id: str, run_id: str, model_id: str, worst_usd: float) -> None:
        if not math.isfinite(worst_usd) or worst_usd < 0:
            raise BudgetExceededError()
        now = time.time()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if db.execute(
                    "SELECT 1 FROM attempts WHERE attempt_id = ?", (attempt_id,)
                ).fetchone():
                    db.execute("COMMIT")
                    return  # idempotent
                if self._committed(db) + worst_usd > self._allocation + 1e-12:
                    raise BudgetExceededError()
                if self._committed(db, run_id) + worst_usd > self._run_cap + 1e-12:
                    raise BudgetExceededError()
                db.execute(
                    "INSERT INTO attempts VALUES (?, ?, ?, ?, NULL, 'held', ?, ?)",
                    (attempt_id, run_id, model_id, worst_usd, now, now),
                )
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def _transition(
        self, attempt_id: str, to: AttemptState, actual: float | None, *, allowed: tuple[str, ...]
    ) -> bool:
        with self._db() as db:
            cursor = db.execute(
                f"UPDATE attempts SET state = ?, actual_usd = ?, updated_at = ? "  # noqa: S608 - only "?" placeholders interpolated; values bound
                f"WHERE attempt_id = ? AND state IN ({','.join('?' * len(allowed))})",
                (to.value, actual, time.time(), attempt_id, *allowed),
            )
            return cursor.rowcount == 1

    def _summary(self) -> SpendSummary:
        with self._db() as db:
            rows = db.execute(
                "SELECT attempt_id, run_id, model_id, worst_usd, actual_usd, state FROM attempts"
            ).fetchall()
        settled = held = uncertain = 0.0
        by_run: dict[str, float] = {}
        by_model: dict[str, float] = {}
        uncertain_ids: list[str] = []
        for attempt_id, run_id, model_id, worst, actual, state in rows:
            amount = 0.0
            if state == AttemptState.SETTLED:
                amount = float(actual or 0.0)
                settled += amount
            elif state == AttemptState.HELD:
                amount = float(worst)
                held += amount
            elif state == AttemptState.UNCERTAIN:
                amount = float(worst)
                uncertain += amount
                uncertain_ids.append(attempt_id)
            by_run[run_id] = by_run.get(run_id, 0.0) + amount
            by_model[model_id] = by_model.get(model_id, 0.0) + amount
        return SpendSummary(
            allocation_usd=self._allocation,
            run_cap_usd=self._run_cap,
            settled_usd=settled,
            held_usd=held,
            uncertain_usd=uncertain,
            by_run=by_run,
            by_model=by_model,
            uncertain_attempts=tuple(sorted(uncertain_ids)),
        )

    # --- async API ----------------------------------------------------------------------

    async def hold(self, attempt_id: str, run_id: str, model_id: str, worst_usd: float) -> None:
        """Refuses (``BudgetExceededError``) before any call if the worst case would exceed
        the allocation or the run cap, counting settled, held and uncertain attempts."""
        await asyncio.to_thread(self._hold, attempt_id, run_id, model_id, worst_usd)

    async def settle(self, attempt_id: str, actual_usd: float) -> bool:
        return await asyncio.to_thread(
            self._transition, attempt_id, AttemptState.SETTLED, actual_usd, allowed=("held",)
        )

    async def release(self, attempt_id: str) -> bool:
        """Only for a call the provider certainly did not bill."""
        return await asyncio.to_thread(
            self._transition, attempt_id, AttemptState.RELEASED, None, allowed=("held",)
        )

    async def mark_uncertain(self, attempt_id: str) -> bool:
        return await asyncio.to_thread(
            self._transition, attempt_id, AttemptState.UNCERTAIN, None, allowed=("held",)
        )

    async def resolve_uncertain(self, attempt_id: str, actual_usd: float) -> bool:
        """Operator action after checking the provider's billing record."""
        if not math.isfinite(actual_usd) or actual_usd < 0:
            raise ValueError("invalid actual cost")
        return await asyncio.to_thread(
            self._transition, attempt_id, AttemptState.SETTLED, actual_usd, allowed=("uncertain",)
        )

    async def summary(self) -> SpendSummary:
        return await asyncio.to_thread(self._summary)
