"""Tool execution journal and reconciliation items (D16-C recovery review; tool idempotency
plan revision 3, §5).

**Write-ahead attempts.** The Harness records an attempt BEFORE it executes a tool call and
finishes it afterwards. ``begin`` / ``begin_operation`` succeed for exactly one caller per
(run, call): a second attempt for the same call (a recovery re-entry, a racing duplicate)
is refused. The winning call's operation token makes its own retry after an ambiguous
commit succeed.

**Owner leases (draft.16).** ``begin_operation`` returns an ``AttemptLease``: proof of
ownership (the claim token) and a lease measured in DATABASE time. Every write that
precedes an external attempt (``record_attempt``) is conditional on the token; a lost
acknowledgement is resolved by reading the row back. ``None`` always means "not owned: do
not execute". ``takeover`` transfers ownership of a keyed/natural attempt whose lease
expired, and only when no reconciliation item is open for it. It sends nothing: lease
expiry never proves that an earlier request stopped.

**Unknown outcomes.** Exactly-once external execution is NOT claimed. An uncertain outcome
is recorded by ``mark_unknown`` in ONE transaction with its reconciliation item and the
item's ``reconciliation.opened`` audit event. If that transaction never commits, the attempt
stays ``started`` and the sweep (``PgReconciliation.detect``) opens the item after the
lease, again with its audit event in the same transaction.

**Fencing (D-3).** An open item always means its attempt can no longer be initiated: the
sweep turns the attempt ``unknown`` in the same transaction that opens the item, T2
requires a LIVE lease and no open item, and T3 requires no open item. A resolution is
refused while the attempt still holds a live lease, so a business claim is never released
while another attempt could still be sent. A request already sent is not cancelled.

**Resolution (F-10).** An operator's resolution and its ``reconciliation.resolved`` audit
event commit in ONE transaction; if the audit append fails, the resolution is not recorded.

Every row is tenant-bound by row-level security through the runtime's own credential.
"""

import hashlib
import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal

from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    SecurityContext,
    ToolCall,
    ToolOutcome,
)
from panasa_runtime_core.contracts.operator_assertion import VerifiedOperator
from panasa_runtime_core.contracts.tool_idempotency import (
    AttemptLease,
    ReconciliationAttemptActiveError,
    ToolFailureClass,
    ToolOperation,
    tool_idempotency_key,
)
from panasa_runtime_core.contracts.tools import tool_call_digest

from panasa_providers_postgres.operator_identity import (
    RUNTIME_RECORDED,
    NotRecordedError,
    Writer,
    consume_nonce,
    identity_attributes,
    named_subject,
    own_commit_or_replay,
    prune_expired_nonces,
    require_current_grant,
    require_separation,
)
from panasa_providers_postgres.pools import TenantPools, retry_ambiguous, retry_exhausted, tenant_tx

Resolution = Literal["executed", "not_executed", "dismissed"]
RESOLUTIONS: Final = ("executed", "not_executed", "dismissed")
LookupStatus = Literal["executed", "not_executed", "unknown"]
KEYED_KIND: Final = "tool_outcome_unknown_keyed"
UNKNOWN_KIND: Final = "tool_outcome_unknown"
_LEASE: Final = (
    "claim_token, attempts, lease_until, clock_timestamp() AS db_now, "
    "first_attempt_at, last_attempt_at"
)
_KEY: Final = "tenant_id = $1 AND agent_id = $2 AND run_id = $3 AND call_id = $4"
_NO_ITEM: Final = (
    "NOT EXISTS (SELECT 1 FROM panasa.reconciliation_items r WHERE "
    "r.tenant_id = tool_attempts.tenant_id AND r.agent_id = tool_attempts.agent_id AND "
    "r.run_id = tool_attempts.run_id AND r.call_id = tool_attempts.call_id)"
)
FENCED_REASON: Final = "reconciliation_opened"
"""``last_failure`` of an attempt fenced by the sweep (D-3)."""


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _item_id(kind: str, run_id: str, key: str) -> str:
    digest = hashlib.sha256(f"{kind}|{run_id}|{key}".encode()).hexdigest()[:24]
    return f"RCN-{digest}"


def _lease(row: Any) -> AttemptLease:
    return AttemptLease(
        owner_nonce=row["claim_token"],
        attempt=row["attempts"],
        lease_until=_utc(row["lease_until"]),
        db_now=_utc(row["db_now"]),
        first_attempt_at=_utc(row["first_attempt_at"]),
        last_attempt_at=None if row["last_attempt_at"] is None else _utc(row["last_attempt_at"]),
    )


def _audit_document(event: AuditEvent, runtime_version: int | None) -> str:
    document = event.model_dump(mode="json")
    if runtime_version is not None:
        document["runtime_version"] = runtime_version
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


async def _append_audit(db: Any, event: AuditEvent, runtime_version: int | None) -> None:
    """Inside the caller's transaction: the event commits with the change it records, or
    neither does (deduplicated by event id on an ambiguous retry)."""
    await db.fetchval(
        "SELECT panasa.append_audit_event($1)", _audit_document(event, runtime_version)
    )


def _item_event(
    *,
    tenant: str,
    agent: str,
    item_id: str,
    kind: str,
    run_id: str,
    operation_id: str | None,
    at: datetime,
) -> AuditEvent:
    attributes: dict[str, str | int | bool | float] = {"kind": kind, "run_id": run_id}
    if operation_id is not None:
        attributes["operation_id"] = operation_id
    return AuditEvent(
        event_id=f"{item_id}.opened",
        timestamp=_utc(at),
        tenant_id=tenant,
        agent_id=agent,
        event_type=AuditEventType.TOOL_FAILED,
        principal_id="system",
        action="reconciliation.opened",
        resource=item_id,
        result=AuditResult.ERROR,
        attributes=attributes,
    )


async def _open_item(
    db: Any,
    *,
    tenant: str,
    agent: str,
    kind: str,
    run_id: str,
    call_id: str | None,
    review_id: str | None,
    tool_name: str | None,
    operation_id: str | None,
    runtime_version: int | None,
) -> tuple[str, datetime] | None:
    """Insert one reconciliation item (idempotent) and, when THIS call inserted it, its
    audit event in the same transaction. Returns ``(item_id, detected_at)`` if inserted."""
    item_id = _item_id(kind, run_id, call_id or review_id or "")
    key = tool_idempotency_key(operation_id) if kind == KEYED_KIND and operation_id else None
    detected_at = await db.fetchval(
        "INSERT INTO panasa.reconciliation_items (tenant_id, agent_id, item_id, kind, run_id, "
        "call_id, review_id, tool_name, detected_at, operation_id, idempotency_key) VALUES "
        "($1, $2, $3, $4, $5, $6, $7, $8, clock_timestamp(), $9, $10) "
        "ON CONFLICT DO NOTHING RETURNING detected_at",
        tenant,
        agent,
        item_id,
        kind,
        run_id,
        call_id,
        review_id,
        tool_name,
        operation_id,
        key,
    )
    if detected_at is None:
        return None
    event = _item_event(
        tenant=tenant,
        agent=agent,
        item_id=item_id,
        kind=kind,
        run_id=run_id,
        operation_id=operation_id,
        at=detected_at,
    )
    await _append_audit(db, event, runtime_version)
    return item_id, _utc(detected_at)


@dataclass(frozen=True, slots=True)
class ReconciliationItem:
    item_id: str
    kind: str
    run_id: str
    call_id: str | None
    review_id: str | None
    tool_name: str | None
    detected_at: datetime
    resolution: str | None
    resolved_by: str | None
    resolved_at: datetime | None
    operation_id: str | None = None
    idempotency_key: str | None = None
    lookup_status: str | None = None
    lookup_evidence: str | None = None

    def summary(self) -> dict[str, Any]:
        """Ids and codes only: never tool arguments or results."""
        return {
            "item_id": self.item_id,
            "kind": self.kind,
            "run_id": self.run_id,
            "call_id": self.call_id,
            "review_id": self.review_id,
            "tool_name": self.tool_name,
            "detected_at": self.detected_at.isoformat(),
            "resolution": self.resolution,
            "resolved_by": self.resolved_by,
            "resolved_at": None if self.resolved_at is None else self.resolved_at.isoformat(),
            "operation_id": self.operation_id,
            "idempotency_key": self.idempotency_key,
            "lookup_status": self.lookup_status,
            "lookup_evidence": self.lookup_evidence,
        }


@dataclass(frozen=True, slots=True)
class ToolAttemptRow:
    """F-3T: one journal row as codes (structurally the Harness's ``AttemptRecord``; this
    package never depends on the Harness)."""

    state: str
    outcome: str | None
    failure_class: str | None


class PgToolJournal:
    """``ToolJournal`` (legacy ``begin``/``finish``) and ``OperationJournal`` (T1-T5)."""

    production_ready = True

    def __init__(self, pools: TenantPools, *, runtime_version: int | None = None) -> None:
        self._pools = pools
        self._version = runtime_version

    # --- F-3T: read-only classification of a crashed run's in-flight step ----------------

    async def read_attempts(
        self, security_context: SecurityContext, run_id: str, call_ids: Sequence[str]
    ) -> dict[str, ToolAttemptRow]:
        """``agent_harness.tool_journal.ToolAttemptReader``: state, outcome and failure class
        of the given calls, in the caller's tenant (RLS) and agent. Codes only; no token."""
        if not call_ids:
            return {}
        async with tenant_tx(self._pools, security_context.tenant_id) as db:
            rows = await db.fetch(
                "SELECT call_id, state, outcome, failure_class FROM panasa.tool_attempts "
                "WHERE tenant_id = $1 AND agent_id = $2 AND run_id = $3 AND call_id = ANY($4)",
                security_context.tenant_id,
                security_context.agent_id,
                run_id,
                list(call_ids),
            )
        return {
            str(r["call_id"]): ToolAttemptRow(
                str(r["state"]),
                None if r["outcome"] is None else str(r["outcome"]),
                None if r["failure_class"] is None else str(r["failure_class"]),
            )
            for r in rows
        }

    # --- legacy NONE path (0009, unchanged) ---------------------------------------------

    async def begin(
        self, security_context: SecurityContext, run_id: str, call: ToolCall, at: datetime
    ) -> bool:
        """True for exactly one attempt per (run, call); False for any other attempt."""
        tenant, agent = security_context.tenant_id, security_context.agent_id
        token = uuid.uuid4().hex

        async def begin_once() -> bool:
            async with tenant_tx(self._pools, tenant) as db:
                inserted = await db.fetchval(
                    "INSERT INTO panasa.tool_attempts (tenant_id, agent_id, run_id, call_id, "
                    "tool_name, call_digest, claim_token, state, started_at, initiated_by, "
                    "initiated_subject, initiated_subject_source, agent_version) VALUES ($1, "
                    "$2, $3, $4, $5, $6, $7, 'started', $8, $9, $10, $11, $12) "
                    "ON CONFLICT DO NOTHING RETURNING 1",
                    tenant,
                    agent,
                    run_id,
                    call.call_id,
                    call.tool_name,
                    tool_call_digest(call),
                    token,
                    _utc(at),
                    security_context.principal_id,
                    *named_subject(security_context),
                    self._version,  # ACT-1: the version this attempt ran under (0020)
                )
                if inserted is not None:
                    return True
                owner = await db.fetchval(
                    f"SELECT claim_token FROM panasa.tool_attempts WHERE {_KEY}",  # noqa: S608 - _KEY/_LEASE are module constants; values bound
                    tenant,
                    agent,
                    run_id,
                    call.call_id,
                )
                return bool(owner == token)  # only this call's own ambiguous retry

        return await retry_ambiguous(begin_once)

    async def finish(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        outcome: ToolOutcome,
        at: datetime,
    ) -> None:
        """Idempotent: a finished attempt is never changed again."""
        tenant, agent = security_context.tenant_id, security_context.agent_id

        async def finish_once() -> None:
            async with tenant_tx(self._pools, tenant, critical=True) as db:
                await db.execute(
                    "UPDATE panasa.tool_attempts SET state = 'finished', outcome = $5, "  # noqa: S608 - _KEY/_LEASE are module constants; values bound
                    f"finished_at = $6 WHERE {_KEY} AND state = 'started'",
                    tenant,
                    agent,
                    run_id,
                    call_id,
                    outcome.value,
                    _utc(at),
                )

        await retry_exhausted(lambda: retry_ambiguous(finish_once))

    # --- OperationJournal (draft.16) -----------------------------------------------------

    async def _read_lease(
        self, db: Any, key: tuple[str, str, str, str], token: str
    ) -> AttemptLease | None:
        row = await db.fetchrow(
            f"SELECT {_LEASE}, state FROM panasa.tool_attempts WHERE {_KEY}",  # noqa: S608 - _KEY/_LEASE are module constants; values bound
            *key,
        )
        if row is None or row["claim_token"] != token or row["state"] != "started":
            return None
        return _lease(row)

    async def begin_operation(
        self,
        security_context: SecurityContext,
        run_id: str,
        call: ToolCall,
        operation: ToolOperation,
        lease_seconds: float,
    ) -> AttemptLease | None:
        """T1. Attempt 1 is recorded as sent; the lease is database time + lease_seconds."""
        if operation.attempt != 1:
            raise ValueError("an operation begins with attempt 1")
        tenant, agent = security_context.tenant_id, security_context.agent_id
        key = (tenant, agent, run_id, call.call_id)
        token = uuid.uuid4().hex

        async def once() -> AttemptLease | None:
            async with tenant_tx(self._pools, tenant) as db:
                row = await db.fetchrow(
                    "INSERT INTO panasa.tool_attempts (tenant_id, agent_id, run_id, call_id, "  # noqa: S608 - _KEY/_LEASE are module constants; values bound
                    "tool_name, call_digest, claim_token, state, started_at, operation_id, "
                    "idempotency, capability_id, capability_version, attempts, lease_until, "
                    "first_attempt_at, last_attempt_at, initiated_by, initiated_subject, "
                    "initiated_subject_source, agent_version) VALUES ($1, $2, $3, $4, $5, $6, "
                    "$7, 'started', clock_timestamp(), $8, $9, $10, $11, 1, clock_timestamp() "
                    "+ make_interval(secs => $12), clock_timestamp(), clock_timestamp(), $13, "
                    f"$14, $15, $16) ON CONFLICT DO NOTHING RETURNING {_LEASE}",
                    *key,
                    call.tool_name,
                    tool_call_digest(call),
                    token,
                    operation.operation_id,
                    operation.idempotency.value,
                    operation.capability_id,
                    operation.capability_version,
                    float(lease_seconds),
                    security_context.principal_id,  # D-1: who started the work
                    *named_subject(security_context),  # E-1: who it was for (not verified)
                    self._version,  # ACT-1: the version this attempt ran under (0020)
                )
                if row is not None:
                    return _lease(row)
                return await self._read_lease(db, key, token)

        return await retry_ambiguous(once)

    async def record_attempt(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        lease: AttemptLease,
        attempt: int,
        lease_seconds: float,
    ) -> AttemptLease | None:
        """T2. ``attempt == lease.attempt + 1``: the next attempt is recorded as sent
        (keyed/natural only). ``attempt == lease.attempt``: the lease is renewed only."""
        send = attempt == lease.attempt + 1
        if not send and attempt != lease.attempt:
            raise ValueError("attempts are recorded one at a time")
        tenant, agent = security_context.tenant_id, security_context.agent_id
        key = (tenant, agent, run_id, call_id)
        token = lease.owner_nonce

        async def once() -> AttemptLease | None:
            async with tenant_tx(self._pools, tenant, critical=True) as db:
                row = await db.fetchrow(
                    "UPDATE panasa.tool_attempts SET attempts = $6, "  # noqa: S608 - _KEY/_LEASE are module constants; values bound
                    "lease_until = clock_timestamp() + make_interval(secs => $7), "
                    "last_attempt_at = CASE WHEN $8 THEN clock_timestamp() "
                    f"ELSE last_attempt_at END WHERE {_KEY} AND claim_token = $5 AND "
                    "state = 'started' AND attempts = $9 AND operation_id IS NOT NULL AND "
                    "(NOT $8 OR idempotency IN ('keyed', 'natural')) AND "
                    # D-3 fence: an expired lease is lost authority (the owner may only
                    # finish or mark unknown), and an open item always stops new attempts.
                    f"lease_until > clock_timestamp() AND {_NO_ITEM} RETURNING {_LEASE}",
                    *key,
                    token,
                    attempt,
                    float(lease_seconds),
                    send,
                    lease.attempt,
                )
                if row is not None:
                    return _lease(row)
                current = await self._read_lease(db, key, token)
                if (
                    current is not None
                    and current.attempt == attempt
                    and current.lease_until > current.db_now  # D-3: never a stale lease
                ):
                    return current  # this call's own committed write (ambiguous retry)
                return None

        return await retry_exhausted(lambda: retry_ambiguous(once))

    async def takeover(
        self,
        security_context: SecurityContext,
        run_id: str,
        call: ToolCall,
        operation: ToolOperation,
        lease_seconds: float,
    ) -> AttemptLease | None:
        """T3. Ownership only; the attempt count is NOT incremented and nothing is sent."""
        tenant, agent = security_context.tenant_id, security_context.agent_id
        key = (tenant, agent, run_id, call.call_id)
        token = uuid.uuid4().hex

        async def once() -> AttemptLease | None:
            async with tenant_tx(self._pools, tenant) as db:
                row = await db.fetchrow(
                    "UPDATE panasa.tool_attempts SET claim_token = $5, "  # noqa: S608 - _KEY/_LEASE are module constants; values bound
                    "lease_until = clock_timestamp() + make_interval(secs => $8) "
                    f"WHERE {_KEY} AND state = 'started' AND call_digest = $6 AND "
                    "operation_id = $7 AND idempotency IN ('keyed', 'natural') AND "
                    f"lease_until < clock_timestamp() AND {_NO_ITEM} RETURNING {_LEASE}",
                    *key,
                    token,
                    tool_call_digest(call),
                    operation.operation_id,
                    float(lease_seconds),
                )
                if row is not None:
                    return _lease(row)
                return await self._read_lease(db, key, token)

        return await retry_ambiguous(once)

    async def finish_operation(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        lease: AttemptLease,
        outcome: ToolOutcome,
        failure_class: ToolFailureClass | None,
    ) -> None:
        """T4. Owner token required; idempotent."""
        tenant, agent = security_context.tenant_id, security_context.agent_id

        async def once() -> None:
            async with tenant_tx(self._pools, tenant, critical=True) as db:
                await db.execute(
                    "UPDATE panasa.tool_attempts SET state = 'finished', outcome = $6, "  # noqa: S608 - _KEY/_LEASE are module constants; values bound
                    "failure_class = $7, finished_at = clock_timestamp() "
                    f"WHERE {_KEY} AND claim_token = $5 AND state = 'started'",
                    tenant,
                    agent,
                    run_id,
                    call_id,
                    lease.owner_nonce,
                    outcome.value,
                    None if failure_class is None else failure_class.value,
                )

        await retry_exhausted(lambda: retry_ambiguous(once))

    async def mark_unknown(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        lease: AttemptLease,
        reason: str,
    ) -> bool:
        """T5. One transaction: ``unknown`` + reconciliation item + its audit event."""
        tenant, agent = security_context.tenant_id, security_context.agent_id
        key = (tenant, agent, run_id, call_id)

        async def once() -> bool:
            async with tenant_tx(self._pools, tenant, critical=True) as db:
                row = await db.fetchrow(
                    "UPDATE panasa.tool_attempts SET state = 'unknown', last_failure = $6, "  # noqa: S608 - _KEY/_LEASE are module constants; values bound
                    f"failure_class = 'unknown' WHERE {_KEY} AND claim_token = $5 AND "
                    "state = 'started' RETURNING tool_name, operation_id, idempotency",
                    *key,
                    lease.owner_nonce,
                    reason,
                )
                if row is None:
                    row = await db.fetchrow(
                        "SELECT tool_name, operation_id, idempotency, state, claim_token "  # noqa: S608 - _KEY/_LEASE are module constants; values bound
                        f"FROM panasa.tool_attempts WHERE {_KEY}",
                        *key,
                    )
                    if (
                        row is None
                        or row["state"] != "unknown"
                        or row["claim_token"] != lease.owner_nonce
                    ):
                        return False  # not ours: never mark another owner's attempt
                keyed = row["idempotency"] in ("keyed", "natural")
                await _open_item(
                    db,
                    tenant=tenant,
                    agent=agent,
                    kind=KEYED_KIND if keyed else UNKNOWN_KIND,
                    run_id=run_id,
                    call_id=call_id,
                    review_id=None,
                    tool_name=row["tool_name"],
                    operation_id=row["operation_id"],
                    runtime_version=self._version,
                )
                await db.execute(
                    "UPDATE panasa.business_operations SET state = 'unknown', "
                    "settled_at = clock_timestamp() WHERE tenant_id = $1 AND agent_id = $2 "
                    "AND run_id = $3 AND call_id = $4 AND state = 'claimed'",
                    *key,
                )
                return True

        return await retry_exhausted(lambda: retry_ambiguous(once))


class PgReconciliation:
    """Detection (the sweep), lookup recording and audited human resolution."""

    production_ready = True

    def __init__(
        self,
        pools: TenantPools,
        tenant_id: str,
        agent_id: str,
        *,
        runtime_version: int | None = None,
        writer: Writer = "runtime",
    ) -> None:
        self._pools = pools
        self._tenant = tenant_id
        self._agent = agent_id
        self._version = runtime_version
        self._writer: Writer = writer  # D-B: "decider" = the Decision Authority's login

    async def detect(self, started_before: datetime, now: datetime) -> list[ReconciliationItem]:
        """Open an item (idempotently, audited in the same transaction) for every attempt
        that started before ``started_before``, never finished and whose owner lease (if
        any) has expired, and every APPROVED review claimed before it whose call never
        reached an attempt. Returns the items opened by THIS call.

        D-3 fence: in the SAME transaction each such attempt becomes ``unknown`` (as T5
        would) and its business claim ``unknown``. The conditional UPDATE takes the row
        lock, so it serialises with the owner's T2: either the owner renewed first (the
        lease is live again and the attempt is not touched) or the fence committed first
        and every later renewal, retry, takeover or finish of that attempt is refused. A
        request the owner already sent is not cancelled; its outcome stays unknown."""
        opened: list[ReconciliationItem] = []
        async with tenant_tx(self._pools, self._tenant) as db:
            attempts = await db.fetch(
                "UPDATE panasa.tool_attempts SET state = 'unknown', failure_class = 'unknown', "
                "last_failure = $4 WHERE tenant_id = $1 AND agent_id = $2 AND "
                "state = 'started' AND started_at < $3 AND "
                "(lease_until IS NULL OR lease_until < clock_timestamp()) "
                "RETURNING run_id, call_id, tool_name, operation_id, idempotency",
                self._tenant,
                self._agent,
                _utc(started_before),
                FENCED_REASON,
            )
            for r in attempts:
                await db.execute(
                    "UPDATE panasa.business_operations SET state = 'unknown', "
                    "settled_at = clock_timestamp() WHERE tenant_id = $1 AND agent_id = $2 "
                    "AND run_id = $3 AND call_id = $4 AND state = 'claimed'",
                    self._tenant,
                    self._agent,
                    r["run_id"],
                    r["call_id"],
                )
            claims = await db.fetch(
                "SELECT r.review_id, r.run_id, r.tool_name FROM panasa.reviews r WHERE "
                "r.tenant_id = $1 AND r.agent_id = $2 AND r.claimed AND r.status = 'approved' "
                "AND r.claimed_at < $3 AND NOT EXISTS (SELECT 1 FROM panasa.tool_attempts a "
                "WHERE a.tenant_id = r.tenant_id AND a.agent_id = r.agent_id AND "
                "a.run_id = r.run_id AND a.call_digest = r.digest)",
                self._tenant,
                self._agent,
                _utc(started_before),
            )
            candidates: list[tuple[str, str, str | None, str | None, str | None, str | None]] = [
                (
                    KEYED_KIND if r["idempotency"] in ("keyed", "natural") else UNKNOWN_KIND,
                    r["run_id"],
                    r["call_id"],
                    None,
                    r["tool_name"],
                    r["operation_id"],
                )
                for r in attempts
            ] + [
                (
                    "approved_resume_interrupted",
                    r["run_id"],
                    None,
                    r["review_id"],
                    r["tool_name"],
                    None,
                )
                for r in claims
            ]
            for kind, run_id, call_id, review_id, tool, operation_id in candidates:
                done = await _open_item(
                    db,
                    tenant=self._tenant,
                    agent=self._agent,
                    kind=kind,
                    run_id=run_id,
                    call_id=call_id,
                    review_id=review_id,
                    tool_name=tool,
                    operation_id=operation_id,
                    runtime_version=self._version,
                )
                if done is not None:
                    item_id, detected_at = done
                    key = (
                        tool_idempotency_key(operation_id)
                        if kind == KEYED_KIND and operation_id
                        else None
                    )
                    opened.append(
                        ReconciliationItem(
                            item_id,
                            kind,
                            run_id,
                            call_id,
                            review_id,
                            tool,
                            detected_at,
                            None,
                            None,
                            None,
                            operation_id,
                            key,
                        )
                    )
        del now  # detection uses database time; kept for interface compatibility
        return opened

    async def stale_started(self, started_before: datetime) -> list[dict[str, Any]]:
        """D16F F7.2 (P0-2): attempts the sweep would fence (``started`` before
        ``started_before``, lease expired, no item), keyed operations only, with the DIGEST
        of their owner token (never the token): what the run's saved execution evidence must
        match before ``settle_from_evidence`` may settle one. Ids and counters only."""
        async with tenant_tx(self._pools, self._tenant, critical=True) as db:
            rows = await db.fetch(
                "SELECT run_id, call_id, tool_name, operation_id, attempts, "  # noqa: S608 - _NO_ITEM is a module constant
                "left(encode(sha256(convert_to(claim_token, 'UTF8')), 'hex'), 32) AS claim_digest "
                "FROM panasa.tool_attempts WHERE tenant_id = $1 AND agent_id = $2 AND "
                "state = 'started' AND started_at < $3 AND operation_id IS NOT NULL AND "
                f"(lease_until IS NULL OR lease_until < clock_timestamp()) AND {_NO_ITEM} "
                "ORDER BY started_at",
                self._tenant,
                self._agent,
                _utc(started_before),
            )
        return [
            {
                "run_id": str(r["run_id"]),
                "call_id": str(r["call_id"]),
                "tool_name": r["tool_name"],
                "operation_id": r["operation_id"],
                "attempts": int(r["attempts"]),
                "claim_digest": r["claim_digest"],
            }
            for r in rows
        ]

    async def settle_from_evidence(
        self,
        run_id: str,
        call_id: str,
        *,
        operation_id: str,
        attempt: int,
        claim_digest: str,
        outcome: ToolOutcome,
        failure_class: ToolFailureClass | None,
        event: AuditEvent,
    ) -> bool:
        """D16F F7.2 (P0-2): settle a ``started`` attempt whose owner's finish write was lost,
        ONLY when the run's saved execution evidence proves THE EXACT attempt (same
        operation, same attempt number, same owner token digest) and its definite outcome.
        One transaction: the attempt ``finished``, its business claim settled, and the
        mandatory ``tool.outcome_reconciled`` event. Anything not matching exactly (another
        owner, another attempt, a live lease, an open item) is left untouched for the fence:
        ``False``. Never executes anything."""
        if event.tenant_id != self._tenant:
            return False
        from panasa_providers_postgres.audit_stores import audit_document

        document = audit_document(event, self._version)

        async def once() -> bool:
            async with tenant_tx(self._pools, self._tenant, critical=True) as db:
                row = await db.fetchrow(
                    "UPDATE panasa.tool_attempts SET state = 'finished', outcome = $5, "  # noqa: S608 - _KEY/_NO_ITEM are module constants; values bound
                    "failure_class = $6, finished_at = clock_timestamp() "
                    f"WHERE {_KEY} AND state = 'started' AND operation_id = $7 AND attempts = $8 "
                    "AND left(encode(sha256(convert_to(claim_token, 'UTF8')), 'hex'), 32) = $9 "
                    f"AND (lease_until IS NULL OR lease_until < clock_timestamp()) AND {_NO_ITEM} "
                    "RETURNING 1",
                    self._tenant,
                    self._agent,
                    run_id,
                    call_id,
                    outcome.value,
                    None if failure_class is None else failure_class.value,
                    operation_id,
                    attempt,
                    claim_digest,
                )
                if row is None:
                    return False
                await db.execute(
                    "UPDATE panasa.business_operations SET state = $5, "
                    "settled_at = clock_timestamp() WHERE tenant_id = $1 AND agent_id = $2 "
                    "AND run_id = $3 AND call_id = $4 AND state = 'claimed'",
                    self._tenant,
                    self._agent,
                    run_id,
                    call_id,
                    "executed" if outcome is ToolOutcome.SUCCESS else "not_executed",
                )
                await db.fetchval("SELECT panasa.append_audit_event($1)", document)
                return True

        return await retry_exhausted(lambda: retry_ambiguous(once))

    async def prune_operator_nonces(self) -> int:
        """Retention of this runtime's long-expired operator-assertion nonces (0013), only
        while the RUNTIME records this tenant's decisions. From ``authority_enabled`` the
        Decision Authority prunes them (its own login), and after the global contract the
        runtime holds no DELETE privilege at all: it never attempts one."""
        async with tenant_tx(self._pools, self._tenant) as db:
            row = await db.fetchrow(
                "SELECT panasa.decision_enforcement_state($1) AS state, has_table_privilege("
                "'panasa.operator_assertion_nonces', 'DELETE') AS may_delete",
                self._tenant,
            )
        # a tenant registered after the contract is runtime_recorded, but the runtime still
        # holds no DELETE: retention there belongs to the Decision Authority alone
        if row is None or row["state"] != RUNTIME_RECORDED or not row["may_delete"]:
            return 0
        return await prune_expired_nonces(self._pools, self._tenant, self._agent)

    async def items(self) -> list[ReconciliationItem]:
        async with tenant_tx(self._pools, self._tenant) as db:
            rows = await db.fetch(
                "SELECT item_id, kind, run_id, call_id, review_id, tool_name, detected_at, "
                "resolution, resolved_by, resolved_at, operation_id, idempotency_key, "
                "lookup_status, lookup_evidence FROM panasa.reconciliation_items WHERE "
                "tenant_id = $1 AND agent_id = $2 ORDER BY detected_at, item_id",
                self._tenant,
                self._agent,
            )
        return [ReconciliationItem(*r.values()) for r in rows]

    async def record_lookup(
        self, item_id: str, status: LookupStatus, evidence_code: str, at: datetime
    ) -> bool:
        """Record a lookup result on an OPEN item, audited in the same transaction. Never
        closes the item (N1) and never changes the attempt."""
        if status not in ("executed", "not_executed", "unknown"):
            raise ValueError("unknown lookup status")
        async with tenant_tx(self._pools, self._tenant) as db:
            updated = await db.fetchval(
                "UPDATE panasa.reconciliation_items SET lookup_status = $4, "
                "lookup_evidence = $5, lookup_at = clock_timestamp() WHERE tenant_id = $1 AND "
                "agent_id = $2 AND item_id = $3 AND resolution IS NULL RETURNING run_id",
                self._tenant,
                self._agent,
                item_id,
                status,
                evidence_code,
            )
            if updated is None:
                return False
            event = AuditEvent(
                event_id=uuid.uuid4().hex,
                timestamp=_utc(at),
                tenant_id=self._tenant,
                agent_id=self._agent,
                event_type=AuditEventType.TOOL_FAILED,
                principal_id="system",
                action="tool.reconciliation_lookup",
                resource=item_id,
                result=AuditResult.ERROR,
                attributes={
                    "run_id": updated,
                    "lookup_status": status,
                    "evidence_code": evidence_code,
                },
            )
            await _append_audit(db, event, self._version)
        return True

    async def _fence_for_resolution(self, db: Any, item_id: str) -> None:
        """D-3: before a resolution can release a business claim, no attempt of the item's
        call may still be initiated. Locks the attempt row (same order as T2 and the sweep:
        attempt, then item). A live owner lease refuses the resolution
        (``ReconciliationAttemptActiveError``); an attempt still ``started`` with an expired
        lease (an item opened before the fence existed) is fenced here, in this
        transaction."""
        attempt = await db.fetchrow(
            "SELECT a.state, a.lease_until > clock_timestamp() AS live FROM "
            "panasa.tool_attempts a JOIN panasa.reconciliation_items r ON "
            "r.tenant_id = a.tenant_id AND r.agent_id = a.agent_id AND r.run_id = a.run_id "
            "AND r.call_id = a.call_id WHERE r.tenant_id = $1 AND r.agent_id = $2 AND "
            "r.item_id = $3 AND r.resolution IS NULL FOR UPDATE OF a",
            self._tenant,
            self._agent,
            item_id,
        )
        if attempt is None or attempt["state"] != "started":
            return
        if attempt["live"]:
            raise ReconciliationAttemptActiveError()
        await db.execute(
            "UPDATE panasa.tool_attempts a SET state = 'unknown', failure_class = 'unknown', "
            "last_failure = $4 FROM panasa.reconciliation_items r WHERE r.tenant_id = $1 AND "
            "r.agent_id = $2 AND r.item_id = $3 AND a.tenant_id = r.tenant_id AND "
            "a.agent_id = r.agent_id AND a.run_id = r.run_id AND a.call_id = r.call_id AND "
            "a.state = 'started'",
            self._tenant,
            self._agent,
            item_id,
            FENCED_REASON,
        )

    async def _initiator(self, db: Any, item_id: str) -> tuple[str | None, str | None]:
        """Who started the work the item is about (migration 0012): the tool attempt's
        initiator, or the requester of the interrupted review (None: not recorded), and the
        end-user subject that caller named (E-1, migration 0014; not verified)."""
        row = await db.fetchrow(
            "SELECT a.initiated_by AS attempt_by, v.requested_by AS review_by, "
            "a.initiated_subject AS attempt_subject, v.requested_subject AS review_subject "
            "FROM "
            "panasa.reconciliation_items r LEFT JOIN panasa.tool_attempts a ON "
            "a.tenant_id = r.tenant_id AND a.agent_id = r.agent_id AND a.run_id = r.run_id "
            "AND a.call_id = r.call_id LEFT JOIN panasa.reviews v ON v.tenant_id = r.tenant_id "
            "AND v.agent_id = r.agent_id AND v.review_id = r.review_id WHERE "
            "r.tenant_id = $1 AND r.agent_id = $2 AND r.item_id = $3",
            self._tenant,
            self._agent,
            item_id,
        )
        if row is None:
            return None, None
        if row["attempt_by"] is not None:
            return str(row["attempt_by"]), row["attempt_subject"]
        if row["review_by"] is not None:
            return str(row["review_by"]), row["review_subject"]
        return None, None

    async def resolve(
        self,
        item_id: str,
        resolution: Resolution,
        operator: VerifiedOperator,
        at: datetime,
        *,
        version: int,
    ) -> bool:
        """Record a VERIFIED human's resolution once (D-1). In ONE transaction: replay
        check, the D-3 fence, separation of duties against the recorded initiator, the
        subject's CURRENT grant for this agent and version, single use of the assertion
        nonce, the resolution (``resolved_by`` = the verified subject), the business claim
        and the ``reconciliation.resolved`` audit event (F-10: if the audit append fails,
        nothing is recorded and the error propagates). False: unknown item or already
        resolved (nothing recorded). ``ReconciliationAttemptActiveError``: the attempt still
        holds a live lease (D-3). ``OperatorAssertionError``: refused (nothing recorded).
        A resolution is never changed afterwards (append-only)."""
        if resolution not in RESOLUTIONS:
            raise ValueError("unknown resolution")

        async def once() -> bool:
            async with tenant_tx(self._pools, self._tenant) as db:
                if await own_commit_or_replay(db, self._tenant, operator):
                    return True
                await consume_nonce(db, self._tenant, self._agent, operator, writer=self._writer)
                await self._fence_for_resolution(db, item_id)
                pending = await db.fetchval(
                    "SELECT 1 FROM panasa.reconciliation_items WHERE tenant_id = $1 AND "
                    "agent_id = $2 AND item_id = $3 AND resolution IS NULL FOR UPDATE",
                    self._tenant,
                    self._agent,
                    item_id,
                )
                if pending is None:
                    raise NotRecordedError()
                initiator, named = await self._initiator(db, item_id)
                require_separation(initiator, operator, named)
                await require_current_grant(db, self._tenant, self._agent, version, operator)
                row = await db.fetchrow(
                    "UPDATE panasa.reconciliation_items SET resolution = $4, resolved_by = $5, "
                    "resolved_at = clock_timestamp() WHERE tenant_id = $1 AND agent_id = $2 "
                    "AND item_id = $3 AND resolution IS NULL RETURNING kind, run_id, call_id, "
                    "operation_id",
                    self._tenant,
                    self._agent,
                    item_id,
                    resolution,
                    operator.subject,
                )
                if row["call_id"] is not None:
                    settled = "not_executed" if resolution == "not_executed" else "executed"
                    await db.execute(
                        "UPDATE panasa.business_operations SET state = $5, "
                        "settled_at = clock_timestamp() WHERE tenant_id = $1 AND agent_id = $2 "
                        "AND run_id = $3 AND call_id = $4 AND state IN ('claimed', 'unknown')",
                        self._tenant,
                        self._agent,
                        row["run_id"],
                        row["call_id"],
                        settled,
                    )
                attributes: dict[str, str | int | bool | float] = {
                    "kind": row["kind"],
                    "run_id": row["run_id"],
                    "resolution": resolution,
                    **identity_attributes(operator),
                }
                if row["operation_id"] is not None:
                    attributes["operation_id"] = row["operation_id"]
                event = AuditEvent(
                    event_id=f"{item_id}.resolved",
                    timestamp=_utc(at),
                    tenant_id=self._tenant,
                    agent_id=self._agent,
                    event_type=AuditEventType.TOOL_FAILED,
                    principal_id=operator.subject,
                    action="reconciliation.resolved",
                    resource=item_id,
                    result=AuditResult.SUCCESS,
                    attributes=attributes,
                )
                await _append_audit(db, event, self._version)
            return True

        try:
            return await retry_ambiguous(once)
        except NotRecordedError:
            return False


__all__ = [
    "FENCED_REASON",
    "KEYED_KIND",
    "RESOLUTIONS",
    "UNKNOWN_KIND",
    "LookupStatus",
    "PgReconciliation",
    "PgToolJournal",
    "ReconciliationItem",
    "Resolution",
    "ToolAttemptRow",
]
