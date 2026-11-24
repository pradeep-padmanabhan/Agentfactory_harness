"""Run-tree spend ledger (G-O1): one authoritative USD cap for a whole delegation tree.

A run tree is a root orchestrator run plus every specialist run it delegates to. Each run
has its own H-5 ledger reference (``run_ref``); the tree is identified by the ROOT run's
reference (``tree_ref`` = ``root_run_ref``, carried to specialists inside the signed
delegation assertion, never taken from request input).

Rules:

- **Opening.** Only the root opens its tree (``open_tree``), when the tree opens, before
  any delegation, so a specialist that calls a model before the parent does is still
  capped. Opening is idempotent for the same cap; a different cap for an open tree is
  refused (``model_tree_cap_conflict``). The gateway accepts an opening only when
  ``tree_ref`` is the caller's own run reference. ``cap_usd=None`` records the tree with no
  USD cap (accounting only).
- **Every attempt holds before the call.** Parent routing and synthesis calls, specialist
  calls and every retry are separate attempts, each with a unique, persisted attempt id
  and its worst-case cost. A hold is refused (``BudgetExceededError``) when settled + held
  + uncertain + the new worst case would exceed the cap. ``BEGIN IMMEDIATE`` makes the
  check-and-insert atomic across threads and processes, so concurrent parent and
  specialist calls can never commit more than the cap.
- **Unknown tree → refused** (``model_tree_unknown``): a call that names a tree the
  ledger has never opened fails closed instead of running uncapped.
- **Conservative reconciliation.** Success settles to the actual cost. A call the provider
  certainly did not bill is released. An uncertain attempt keeps its worst case until an
  operator settles it. An attempt held by a process that crashed stays held at its worst
  case (never released automatically).
- **No double charge.** This ledger is a LIMIT, not a charge: money is charged once, to
  each agent's own quota, by the Harness. The run's spend-ledger row and its tree row
  describe the same attempt id; neither feeds the agent quota.

``TreeLedger`` is the interface the gateway uses. ``TreeSpendLedger`` (SQLite, stdlib, one
short transaction per operation, shared by every runtime process of one tenant through
``PANASA_TREE_LEDGER_FILE``) is local development only (``production_ready`` False: the
gateway refuses it in production). The production implementation is
``panasa_providers_postgres.PgTreeSpendLedger`` (D16-C).
"""

import asyncio
import contextlib
import math
import sqlite3
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol, runtime_checkable

from panasa_runtime_core.errors import BudgetExceededError

from panasa_model_gateway.errors import GatewayError, GatewayReason

_SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS trees (
    tree_ref  TEXT PRIMARY KEY,
    cap_usd   REAL,
    opened_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tree_attempts (
    attempt_id TEXT PRIMARY KEY,
    tree_ref   TEXT NOT NULL,
    run_ref    TEXT NOT NULL,
    model_id   TEXT NOT NULL,
    worst_usd  REAL NOT NULL,
    actual_usd REAL,
    state      TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS tree_attempts_tree ON tree_attempts(tree_ref);
"""
_EPSILON: Final = 1e-12


@dataclass(frozen=True, slots=True)
class TreeSummary:
    tree_ref: str
    cap_usd: float | None
    settled_usd: float
    held_usd: float
    uncertain_usd: float
    attempts: int
    by_run: dict[str, float]

    @property
    def committed_usd(self) -> float:
        return self.settled_usd + self.held_usd + self.uncertain_usd

    @property
    def remaining_usd(self) -> float | None:
        if self.cap_usd is None:
            return None
        return max(0.0, self.cap_usd - self.committed_usd)


@runtime_checkable
class TreeLedger(Protocol):
    @property
    def production_ready(self) -> bool: ...

    async def open_tree(self, tree_ref: str, cap_usd: float | None) -> None: ...

    async def hold(
        self, attempt_id: str, tree_ref: str, run_ref: str, model_id: str, worst_usd: float
    ) -> None: ...

    async def settle(self, attempt_id: str, actual_usd: float) -> bool: ...

    async def release(self, attempt_id: str) -> bool: ...

    async def mark_uncertain(self, attempt_id: str) -> bool: ...

    async def resolve_uncertain(self, attempt_id: str, actual_usd: float) -> bool: ...

    async def summary(self, tree_ref: str) -> TreeSummary | None: ...


def _committed(db: sqlite3.Connection, tree_ref: str) -> float:
    row = db.execute(
        "SELECT COALESCE(SUM(CASE WHEN state='settled' THEN actual_usd "
        "WHEN state IN ('held','uncertain') THEN worst_usd ELSE 0 END), 0) "
        "FROM tree_attempts WHERE tree_ref = ?",
        (tree_ref,),
    ).fetchone()
    return float(row[0])


class TreeSpendLedger:
    production_ready = False

    def __init__(self, path: str | Path) -> None:
        self._path = str(path)
        with self._db() as db:
            db.executescript(_SCHEMA)

    @contextlib.contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._path, timeout=10.0, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            yield db
        finally:
            db.close()

    # --- synchronous core (each call is one transaction) --------------------------------

    def _open(self, tree_ref: str, cap_usd: float | None) -> None:
        if cap_usd is not None and (not math.isfinite(cap_usd) or cap_usd <= 0):
            raise GatewayError(GatewayReason.REQUEST_INVALID)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT cap_usd FROM trees WHERE tree_ref = ?", (tree_ref,)
                ).fetchone()
                if row is None:
                    db.execute(
                        "INSERT INTO trees VALUES (?, ?, ?)", (tree_ref, cap_usd, time.time())
                    )
                else:
                    stored = row[0]
                    same = (stored is None and cap_usd is None) or (
                        stored is not None
                        and cap_usd is not None
                        and abs(float(stored) - cap_usd) <= _EPSILON
                    )
                    if not same:
                        raise GatewayError(GatewayReason.TREE_CAP_CONFLICT)
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def _hold(
        self, attempt_id: str, tree_ref: str, run_ref: str, model_id: str, worst_usd: float
    ) -> None:
        if not math.isfinite(worst_usd) or worst_usd < 0:
            raise BudgetExceededError()
        now = time.time()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if db.execute(
                    "SELECT 1 FROM tree_attempts WHERE attempt_id = ?", (attempt_id,)
                ).fetchone():
                    db.execute("COMMIT")
                    return  # idempotent
                tree = db.execute(
                    "SELECT cap_usd FROM trees WHERE tree_ref = ?", (tree_ref,)
                ).fetchone()
                if tree is None:
                    raise GatewayError(GatewayReason.TREE_UNKNOWN)
                cap = tree[0]
                if cap is not None and _committed(db, tree_ref) + worst_usd > float(cap) + (
                    _EPSILON
                ):
                    raise BudgetExceededError()
                db.execute(
                    "INSERT INTO tree_attempts VALUES (?, ?, ?, ?, ?, NULL, 'held', ?, ?)",
                    (attempt_id, tree_ref, run_ref, model_id, worst_usd, now, now),
                )
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def _transition(
        self, attempt_id: str, to: str, actual: float | None, *, allowed: tuple[str, ...]
    ) -> bool:
        with self._db() as db:
            cursor = db.execute(
                f"UPDATE tree_attempts SET state = ?, actual_usd = ?, updated_at = ? "  # noqa: S608 - only "?" placeholders interpolated; values bound
                f"WHERE attempt_id = ? AND state IN ({','.join('?' * len(allowed))})",
                (to, actual, time.time(), attempt_id, *allowed),
            )
            return cursor.rowcount == 1

    def _summary(self, tree_ref: str) -> TreeSummary | None:
        with self._db() as db:
            tree = db.execute(
                "SELECT cap_usd FROM trees WHERE tree_ref = ?", (tree_ref,)
            ).fetchone()
            if tree is None:
                return None
            rows = db.execute(
                "SELECT run_ref, worst_usd, actual_usd, state FROM tree_attempts "
                "WHERE tree_ref = ?",
                (tree_ref,),
            ).fetchall()
        settled = held = uncertain = 0.0
        by_run: dict[str, float] = {}
        for run_ref, worst, actual, state in rows:
            amount = 0.0
            if state == "settled":
                amount = float(actual or 0.0)
                settled += amount
            elif state == "held":
                amount = float(worst)
                held += amount
            elif state == "uncertain":
                amount = float(worst)
                uncertain += amount
            by_run[run_ref] = by_run.get(run_ref, 0.0) + amount
        return TreeSummary(
            tree_ref=tree_ref,
            cap_usd=None if tree[0] is None else float(tree[0]),
            settled_usd=settled,
            held_usd=held,
            uncertain_usd=uncertain,
            attempts=len(rows),
            by_run=by_run,
        )

    # --- async API ----------------------------------------------------------------------

    async def open_tree(self, tree_ref: str, cap_usd: float | None) -> None:
        await asyncio.to_thread(self._open, tree_ref, cap_usd)

    async def hold(
        self, attempt_id: str, tree_ref: str, run_ref: str, model_id: str, worst_usd: float
    ) -> None:
        await asyncio.to_thread(self._hold, attempt_id, tree_ref, run_ref, model_id, worst_usd)

    async def settle(self, attempt_id: str, actual_usd: float) -> bool:
        return await asyncio.to_thread(
            self._transition, attempt_id, "settled", actual_usd, allowed=("held",)
        )

    async def release(self, attempt_id: str) -> bool:
        """Only for a call the provider certainly did not bill."""
        return await asyncio.to_thread(
            self._transition, attempt_id, "released", None, allowed=("held",)
        )

    async def mark_uncertain(self, attempt_id: str) -> bool:
        return await asyncio.to_thread(
            self._transition, attempt_id, "uncertain", None, allowed=("held",)
        )

    async def resolve_uncertain(self, attempt_id: str, actual_usd: float) -> bool:
        """Operator action after checking the provider's billing record."""
        if not math.isfinite(actual_usd) or actual_usd < 0:
            raise ValueError("invalid actual cost")
        return await asyncio.to_thread(
            self._transition, attempt_id, "settled", actual_usd, allowed=("uncertain",)
        )

    async def summary(self, tree_ref: str) -> TreeSummary | None:
        return await asyncio.to_thread(self._summary, tree_ref)


__all__ = ["TreeLedger", "TreeSpendLedger", "TreeSummary"]
