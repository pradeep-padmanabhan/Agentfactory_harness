"""SQLite ``HITLProvider`` with a local reviewer API (``decide``) used by the CLI.

CS-1: expiry is evaluated on read with the Core early-expiry margin (``is_expired``) and
latched — once a review reads TIMED_OUT it never reads PENDING or APPROVED again. Only the
first human decision on a still-valid pending review counts. ``claim_resume`` is a single
conditional UPDATE, so exactly one caller (in any process) wins.
"""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from panasa_runtime_core.contracts import (
    HITLRequest,
    PendingReview,
    ReviewDecision,
    ReviewKind,
    ReviewStatus,
    SecurityContext,
    is_expired,
    utc_now,
)

from panasa_providers_local.db import LocalDatabase


@dataclass(frozen=True, slots=True)
class ReviewSummary:
    """What a local reviewer sees: ids, codes and the tool name; never arguments."""

    review_id: str
    run_id: str
    kind: str
    tool_name: str | None
    status: str
    expires_at: str
    claimed: bool
    requested_at: str | None = None
    decided_at: str | None = None


class SqliteHITLProvider:
    def __init__(self, db: LocalDatabase, clock: Callable[[], datetime] = utc_now) -> None:
        self._db = db
        self._clock = clock

    async def request_review(self, request: HITLRequest) -> PendingReview:
        now = self._clock()
        expires = now + timedelta(hours=request.timeout_hours)
        ctx = request.security_context
        review_id = f"TAPR-{uuid.uuid4().hex[:16]}"
        digest = request.tool_call_digest()
        tool = request.tool_call.tool_name if request.tool_call is not None else None

        def work() -> None:
            with self._db.transaction() as db:
                db.execute(
                    "INSERT INTO reviews (review_id, tenant_id, agent_id, run_id, kind, "
                    "tool_name, digest, status, requested_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        review_id,
                        ctx.tenant_id,
                        ctx.agent_id,
                        request.run_id,
                        request.kind.value,
                        tool,
                        digest,
                        ReviewStatus.PENDING.value,
                        now.isoformat(),
                        expires.isoformat(),
                    ),
                )

        await self._db.run(work)
        return PendingReview(
            review_id=review_id,
            kind=request.kind,
            requested_at=now,
            expires_at=expires,
            tool_call_digest=digest,
        )

    def _effective(self, db: object, row: tuple[object, ...]) -> ReviewDecision:
        review_id, kind, digest, status, expires_at, decided_at = row[:6]
        status_value = ReviewStatus(str(status))
        decided = datetime.fromisoformat(str(decided_at)) if decided_at else None
        if status_value in (ReviewStatus.PENDING, ReviewStatus.APPROVED) and not row[6]:
            now = self._clock()
            if is_expired(datetime.fromisoformat(str(expires_at)), now):
                status_value, decided = ReviewStatus.TIMED_OUT, now
                db.execute(  # type: ignore[attr-defined]
                    "UPDATE reviews SET status = ?, decided_at = ? WHERE review_id = ?",
                    (status_value.value, decided.isoformat(), review_id),
                )  # latch: expiry never reverts
        return ReviewDecision(
            review_id=str(review_id),
            kind=ReviewKind(str(kind)),
            status=status_value,
            decided_at=decided,
            tool_call_digest=str(digest) if digest else None,
        )

    _COLUMNS = "review_id, kind, digest, status, expires_at, decided_at, claimed"

    async def get_decision(
        self, review_id: str, security_context: SecurityContext
    ) -> ReviewDecision:
        def work() -> ReviewDecision:
            with self._db.transaction() as db:
                row = db.execute(
                    f"SELECT {self._COLUMNS} FROM reviews WHERE review_id = ? AND tenant_id = ? "  # noqa: S608 - _COLUMNS is a class constant
                    "AND agent_id = ?",
                    (review_id, security_context.tenant_id, security_context.agent_id),
                ).fetchone()
                if row is None:
                    raise LookupError("unknown review")  # same as another tenant's review
                return self._effective(db, tuple(row))

        return await self._db.run(work)

    async def claim_resume(self, review_id: str, security_context: SecurityContext) -> bool:
        def work() -> bool:
            with self._db.transaction() as db:
                row = db.execute(
                    f"SELECT {self._COLUMNS} FROM reviews WHERE review_id = ? AND tenant_id = ? "  # noqa: S608 - _COLUMNS is a class constant
                    "AND agent_id = ?",
                    (review_id, security_context.tenant_id, security_context.agent_id),
                ).fetchone()
                if row is None or row[6]:
                    return False
                decision = self._effective(db, tuple(row))
                if decision.status is ReviewStatus.PENDING:
                    return False
                cursor = db.execute(
                    "UPDATE reviews SET claimed = 1 WHERE review_id = ? AND claimed = 0",
                    (review_id,),
                )
                return cursor.rowcount == 1

        return await self._db.run(work)

    # --- local reviewer API (CLI) ---------------------------------------------------------

    async def decide(
        self, review_id: str, status: ReviewStatus, decided_by: str | None = None
    ) -> bool:
        """Record a human decision. Only the first decision on a pending, unexpired review
        counts; anything else (expired, decided, claimed, unknown) changes nothing.
        ``decided_by`` (draft.16) is accepted for interface parity; the local SQLite store
        does not support business duplicate approvals, which need it."""
        if status not in (ReviewStatus.APPROVED, ReviewStatus.REJECTED):
            raise ValueError("a reviewer can only approve or reject")

        def work() -> bool:
            with self._db.transaction() as db:
                row = db.execute(
                    f"SELECT {self._COLUMNS} FROM reviews WHERE review_id = ?",  # noqa: S608 - _COLUMNS is a class constant
                    (review_id,),
                ).fetchone()
                if row is None or row[6]:
                    return False
                if self._effective(db, tuple(row)).status is not ReviewStatus.PENDING:
                    return False
                cursor = db.execute(
                    "UPDATE reviews SET status = ?, decided_at = ? "
                    "WHERE review_id = ? AND status = 'pending'",
                    (status.value, self._clock().isoformat(), review_id),
                )
                return cursor.rowcount == 1

        return await self._db.run(work)

    async def run_id_of(self, review_id: str, tenant_id: str, agent_id: str) -> str | None:
        """The run a review belongs to, for this tenant/agent only (no existence oracle)."""

        def work() -> str | None:
            with self._db.connect() as db:
                row = db.execute(
                    "SELECT run_id FROM reviews WHERE review_id = ? AND tenant_id = ? "
                    "AND agent_id = ?",
                    (review_id, tenant_id, agent_id),
                ).fetchone()
            return None if row is None else str(row[0])

        return await self._db.run(work)

    async def list_reviews(self, tenant_id: str, agent_id: str) -> list[ReviewSummary]:
        def work() -> list[ReviewSummary]:
            with self._db.transaction() as db:
                rows = db.execute(
                    f"SELECT {self._COLUMNS}, run_id, tool_name, requested_at FROM reviews "  # noqa: S608 - _COLUMNS is a class constant
                    "WHERE tenant_id = ? AND agent_id = ? ORDER BY requested_at",
                    (tenant_id, agent_id),
                ).fetchall()
                return [
                    ReviewSummary(
                        review_id=str(r[0]),
                        run_id=str(r[7]),
                        kind=str(r[1]),
                        tool_name=r[8],
                        status=self._effective(db, tuple(r)).status.value,
                        expires_at=str(r[4]),
                        claimed=bool(r[6]),
                        requested_at=str(r[9]),
                        decided_at=None if r[5] is None else str(r[5]),
                    )
                    for r in rows
                ]

        return await self._db.run(work)
