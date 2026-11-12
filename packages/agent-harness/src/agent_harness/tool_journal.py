"""Write-ahead tool attempts (D16-C recovery review; draft.16 operation journal).

The Harness records an attempt BEFORE it executes a tool call and finishes it afterwards
(``ToolJournal``, a customer adapter; required in PRODUCTION). ``begin`` returns True for
exactly one attempt per (run, call); any other attempt for the same call (a re-entry after
a crash, a racing duplicate) is refused and the call is NOT executed: its earlier outcome
may already have happened outside the platform.

draft.16: a journal that also implements ``OperationJournal`` (Core) gives the Harness owner
leases in database time, durable attempt counts for keyed retries, ownership takeover after
lease expiry (which never resends by itself) and the atomic unknown-outcome record
(plan revision 3, §5). Keyed or natural operations require it (start-up check).

Exactly-once execution of an EXTERNAL tool is never claimed. A runtime can die after the
external effect and before ``finish``; that outcome is unknown, never retried
automatically, and reconciled by a human (the deployment's reconciliation sweep turns
unfinished attempts into reconciliation items).
"""

import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Protocol, runtime_checkable

from panasa_runtime_core.contracts import SecurityContext, ToolCall, ToolOutcome, utc_now
from panasa_runtime_core.contracts.tool_idempotency import (
    AttemptLease,
    ToolFailureClass,
    ToolOperation,
)
from panasa_runtime_core.contracts.tools import tool_call_digest

TOOL_OUTCOME_UNKNOWN = "tool_outcome_unknown"
"""Alert and reason code: an attempt for this call already exists; not executed again."""


@runtime_checkable
class ToolJournal(Protocol):
    async def begin(
        self, security_context: SecurityContext, run_id: str, call: ToolCall, at: datetime
    ) -> bool:
        """True for exactly one attempt per (tenant, agent, run, call)."""
        ...

    async def finish(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        outcome: ToolOutcome,
        at: datetime,
    ) -> None:
        """Idempotent."""
        ...


@dataclass
class _Row:
    state: str
    digest: str = ""
    token: str = ""
    operation_id: str | None = None
    idempotency: str | None = None
    attempts: int = 1
    lease_until: datetime | None = None
    first_attempt_at: datetime | None = None
    last_attempt_at: datetime | None = None
    outcome: str | None = None
    failure_class: str | None = None
    items: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class AttemptRecord:
    """F-3T: what the journal durably knows about one tool call (codes only)."""

    state: str
    """``started`` | ``finished`` | ``unknown``."""
    outcome: str | None
    failure_class: str | None
    """``not_executed`` | ``failed`` | ``unknown`` | None."""


class AttemptView(Protocol):
    """Any journal row seen as codes (``AttemptRecord`` here; ``ToolAttemptRow`` in
    providers-postgres, which never depends on the Harness)."""

    @property
    def state(self) -> str: ...

    @property
    def outcome(self) -> str | None: ...

    @property
    def failure_class(self) -> str | None: ...


@runtime_checkable
class ToolAttemptReader(Protocol):
    """F-3T (optional): read-only view of the journal rows of one run, in the caller's tenant.
    Used only to classify a crashed standard run before any claim; never to execute."""

    async def read_attempts(
        self, security_context: SecurityContext, run_id: str, call_ids: Sequence[str]
    ) -> Mapping[str, AttemptView]:
        """call_id -> record, for the ids that have a row; absent ids have none."""
        ...


class InMemoryToolJournal:
    """TEST ONLY (not durable). ``ToolJournal`` (begin/finish) only."""

    production_ready = False

    def __init__(self, clock: Callable[[], datetime] = utc_now) -> None:
        self.attempts: dict[tuple[str, str, str, str], str] = {}
        self.rows: dict[tuple[str, str, str, str], _Row] = {}
        self.items: list[tuple[str, str, str, str | None]] = []
        """Reconciliation items opened by ``mark_unknown``: (kind, run, call, operation)."""
        self._clock = clock

    @staticmethod
    def _key(sc: SecurityContext, run_id: str, call_id: str) -> tuple[str, str, str, str]:
        return (sc.tenant_id, sc.agent_id, run_id, call_id)

    def _sync(self, key: tuple[str, str, str, str]) -> None:
        row = self.rows[key]
        self.attempts[key] = f"finished:{row.outcome}" if row.state == "finished" else row.state

    def _lease(self, row: _Row, now: datetime) -> AttemptLease:
        if row.lease_until is None or row.first_attempt_at is None:
            raise ValueError("not an operation attempt")
        return AttemptLease(
            owner_nonce=row.token,
            attempt=row.attempts,
            lease_until=row.lease_until,
            db_now=now,
            first_attempt_at=row.first_attempt_at,
            last_attempt_at=row.last_attempt_at,
        )

    async def begin(
        self, security_context: SecurityContext, run_id: str, call: ToolCall, at: datetime
    ) -> bool:
        key = self._key(security_context, run_id, call.call_id)
        if key in self.rows:
            return False
        self.rows[key] = _Row(state="started", digest=tool_call_digest(call))
        self._sync(key)
        return True

    async def read_attempts(
        self, security_context: SecurityContext, run_id: str, call_ids: Sequence[str]
    ) -> dict[str, AttemptRecord]:
        found = {}
        for call_id in call_ids:
            row = self.rows.get(self._key(security_context, run_id, call_id))
            if row is not None:
                found[call_id] = AttemptRecord(row.state, row.outcome, row.failure_class)
        return found

    async def finish(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        outcome: ToolOutcome,
        at: datetime,
    ) -> None:
        key = self._key(security_context, run_id, call_id)
        row = self.rows.get(key)
        if row is not None and row.state == "started":
            row.state, row.outcome = "finished", outcome.value
            self._sync(key)


class InMemoryOperationJournal(InMemoryToolJournal):
    """TEST ONLY (not durable). Also implements ``OperationJournal`` with the same ownership
    rules as the PostgreSQL adapter; ``clock`` stands in for database time."""

    async def begin_operation(
        self,
        security_context: SecurityContext,
        run_id: str,
        call: ToolCall,
        operation: ToolOperation,
        lease_seconds: float,
    ) -> AttemptLease | None:
        key = self._key(security_context, run_id, call.call_id)
        if key in self.rows:
            return None
        now = self._clock()
        row = _Row(
            state="started",
            digest=tool_call_digest(call),
            token=uuid.uuid4().hex,
            operation_id=operation.operation_id,
            idempotency=operation.idempotency.value,
            lease_until=now + timedelta(seconds=lease_seconds),
            first_attempt_at=now,
            last_attempt_at=now,
        )
        self.rows[key] = row
        self._sync(key)
        return self._lease(row, now)

    async def record_attempt(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        lease: AttemptLease,
        attempt: int,
        lease_seconds: float,
    ) -> AttemptLease | None:
        send = attempt == lease.attempt + 1
        if not send and attempt != lease.attempt:
            raise ValueError("attempts are recorded one at a time")
        row = self.rows.get(self._key(security_context, run_id, call_id))
        if (
            row is None
            or row.token != lease.owner_nonce
            or row.state != "started"
            or row.attempts != lease.attempt
            or (send and row.idempotency not in ("keyed", "natural"))
            or row.lease_until is None
            or row.lease_until <= self._clock()  # D-3: an expired lease is lost authority
            or row.items
        ):
            return None
        now = self._clock()
        row.attempts = attempt
        row.lease_until = now + timedelta(seconds=lease_seconds)
        if send:
            row.last_attempt_at = now
        return self._lease(row, now)

    async def takeover(
        self,
        security_context: SecurityContext,
        run_id: str,
        call: ToolCall,
        operation: ToolOperation,
        lease_seconds: float,
    ) -> AttemptLease | None:
        key = self._key(security_context, run_id, call.call_id)
        row = self.rows.get(key)
        now = self._clock()
        if (
            row is None
            or row.state != "started"
            or row.digest != tool_call_digest(call)
            or row.operation_id != operation.operation_id
            or row.idempotency not in ("keyed", "natural")
            or row.lease_until is None
            or row.lease_until >= now
            or row.items
        ):
            return None
        row.token = uuid.uuid4().hex
        row.lease_until = now + timedelta(seconds=lease_seconds)
        return self._lease(row, now)

    async def finish_operation(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        lease: AttemptLease,
        outcome: ToolOutcome,
        failure_class: ToolFailureClass | None,
    ) -> None:
        key = self._key(security_context, run_id, call_id)
        row = self.rows.get(key)
        if row is not None and row.token == lease.owner_nonce and row.state == "started":
            row.state, row.outcome = "finished", outcome.value
            row.failure_class = None if failure_class is None else failure_class.value
            self._sync(key)

    async def mark_unknown(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        lease: AttemptLease,
        reason: str,
    ) -> bool:
        key = self._key(security_context, run_id, call_id)
        row = self.rows.get(key)
        if row is None or row.token != lease.owner_nonce:
            return False
        if row.state == "started":
            row.state, row.failure_class = "unknown", "unknown"
            kind = (
                "tool_outcome_unknown_keyed"
                if row.idempotency in ("keyed", "natural")
                else "tool_outcome_unknown"
            )
            row.items.append(kind)
            self.items.append((kind, run_id, call_id, row.operation_id))
            self._sync(key)
        return row.state == "unknown"

    def sweep(self) -> list[tuple[str, str, str, str | None]]:
        """Test stand-in for the reconciliation sweep with the D-3 fence: every
        ``started`` attempt whose lease has expired becomes ``unknown`` and gets its item,
        so its owner can no longer renew, retry or finish it. Returns the items opened."""
        opened: list[tuple[str, str, str, str | None]] = []
        now = self._clock()
        for key, row in self.rows.items():
            if row.state != "started" or (row.lease_until is not None and row.lease_until >= now):
                continue
            row.state, row.failure_class = "unknown", "unknown"
            kind = (
                "tool_outcome_unknown_keyed"
                if row.idempotency in ("keyed", "natural")
                else "tool_outcome_unknown"
            )
            row.items.append(kind)
            item = (kind, key[2], key[3], row.operation_id)
            self.items.append(item)
            opened.append(item)
            self._sync(key)
        return opened

    def expire_leases(self) -> None:
        """Test helper: every lease has expired (as after a crash or a stall)."""
        for row in self.rows.values():
            if row.lease_until is not None:
                row.lease_until = self._clock() - timedelta(seconds=1)


__all__ = [
    "TOOL_OUTCOME_UNKNOWN",
    "AttemptRecord",
    "AttemptView",
    "InMemoryOperationJournal",
    "InMemoryToolJournal",
    "ToolAttemptReader",
    "ToolJournal",
]
