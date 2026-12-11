"""PostgreSQL durable runtime stores (D16-C C1): state and payloads, HITL, quota, memory.

Same semantics as the local SQLite providers, which are the specification:

* ``PgStateProvider``: compare-and-set checkpoints (``SELECT … FOR UPDATE``); create races
  have a single winner (primary key).
* ``PgHITLProvider``: expiry evaluated on read with the Core early margin and LATCHED;
  first human decision on a valid pending review only; ``claim_resume`` single winner.
* ``PgQuotaProvider``: the authoritative budget; reservations atomic (tenant/agent spend row
  locked) and idempotent per reservation id; reconciliation counts the full cost once.
* ``PgMemoryProvider``: partitioned by tenant, agent and subject; session-filtered; expired
  items never returned.

Another tenant's or agent's data is refused exactly like an unknown id (no oracle). Every
transaction runs on the requesting tenant's OWN pool (``TenantPools``)."""

import hashlib
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Final

from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    BudgetReservation,
    Checkpoint,
    CheckpointCommitment,
    CheckpointCommitmentError,
    CheckpointConflictError,
    CommitmentState,
    HITLRequest,
    MemoryItem,
    MemoryKind,
    MemoryQuery,
    MemoryResult,
    MemoryWrite,
    PendingReview,
    QuotaDecision,
    QuotaLimits,
    QuotaOutcome,
    ReconcileOutcome,
    ReviewDecision,
    ReviewKind,
    ReviewStatus,
    SecurityContext,
    UsageRecord,
    is_expired,
    reconcile_outcome,
    utc_now,
)
from panasa_runtime_core.contracts.operator_assertion import VerifiedOperator

from panasa_providers_postgres import tool_journal as _journal
from panasa_providers_postgres.decision_evidence import EvidenceTrust, require_resume_evidence
from panasa_providers_postgres.operator_identity import (
    NotRecordedError,
    Writer,
    consume_nonce,
    identity_attributes,
    named_subject,
    own_commit_or_replay,
    require_current_grant,
    require_separation,
)
from panasa_providers_postgres.pools import (
    TenantPools,
    UnknownTenantError,
    retry_ambiguous,
    retry_exhausted,
    tenant_tx,
)


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


# --- state -------------------------------------------------------------------------------


class PgStateProvider:
    def __init__(self, pools: TenantPools, *, runtime_version: int | None = None) -> None:
        self._pools = pools
        self._version = runtime_version
        """Stored next to audit events committed by ``finalize`` (same as ``PgAuditSink``)."""

    async def save(self, checkpoint: Checkpoint, expected_sequence: int | None) -> None:
        """Compare-and-set on the sequence: exactly one winner among concurrent writers,
        even of identical checkpoints. Each call carries its own write token, so only
        THIS call's retry after an ambiguous commit recognises its committed write."""
        token = uuid.uuid4().hex
        await retry_ambiguous(lambda: self._save(checkpoint, expected_sequence, token))

    async def finalize(
        self,
        checkpoint: Checkpoint,
        expected_sequence: int,
        events: Sequence[AuditEvent],
        payload: bytes | None = None,
    ) -> None:
        """D16F F7.2 (``RunFinalizer``): the final checkpoint and its mandatory audit events
        in ONE transaction on the critical reserve. An ambiguous commit is reconciled through
        the write token first (``_written_by`` recognises this call's own committed write,
        audit included, and nothing is repeated); the events are also deduplicated by
        ``event_id`` in the database. ``PoolExhaustedError`` raised before the transaction
        started is retried a bounded number of times (nothing executed)."""
        from panasa_providers_postgres.audit_stores import audit_document

        if any(e.tenant_id != checkpoint.tenant_id for e in events):
            raise CheckpointConflictError()  # never another tenant's chain (fail closed)
        token = uuid.uuid4().hex
        documents = tuple(audit_document(e, self._version) for e in events)
        await retry_exhausted(
            lambda: retry_ambiguous(
                lambda: self._save(
                    checkpoint,
                    expected_sequence,
                    token,
                    audit=documents,
                    payload=payload,
                    critical=True,
                )
            )
        )

    @staticmethod
    async def _written_by(
        db: Any, key: tuple[str, str, str], checkpoint: Checkpoint, token: str
    ) -> bool:
        stored = await db.fetchrow(
            "SELECT sequence, write_token FROM panasa.checkpoints WHERE tenant_id = $1 "
            "AND agent_id = $2 AND run_id = $3",
            *key,
        )
        return (
            stored is not None
            and stored["sequence"] == checkpoint.sequence
            and stored["write_token"] == token
        )

    async def _save(
        self,
        checkpoint: Checkpoint,
        expected_sequence: int | None,
        token: str,
        *,
        audit: tuple[str, ...] = (),
        payload: bytes | None = None,
        critical: bool = False,
    ) -> None:
        key = (checkpoint.tenant_id, checkpoint.agent_id, checkpoint.run_id)
        try:
            async with tenant_tx(self._pools, checkpoint.tenant_id, critical=critical) as db:
                if payload is not None:  # same transaction as the checkpoint that names it
                    await db.execute(
                        "INSERT INTO panasa.checkpoint_payloads (tenant_id, agent_id, ref, body) "
                        "VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, agent_id, ref) "
                        "DO UPDATE SET body = excluded.body",
                        checkpoint.tenant_id,
                        checkpoint.agent_id,
                        checkpoint.payload_ref,
                        payload,
                    )
                if expected_sequence is None:
                    if checkpoint.sequence != 0:
                        raise CheckpointConflictError()
                    inserted = await db.fetchval(
                        "INSERT INTO panasa.checkpoints (tenant_id, agent_id, run_id, sequence, "
                        "created_at, body, write_token) VALUES ($1, $2, $3, 0, $4, $5::jsonb, $6) "
                        "ON CONFLICT DO NOTHING RETURNING 1",
                        *key,
                        _utc(checkpoint.created_at),
                        checkpoint.model_dump_json(),
                        token,
                    )
                    if inserted is None:
                        if await self._written_by(db, key, checkpoint, token):
                            return  # this call's own committed write (ambiguous retry)
                        raise CheckpointConflictError()
                    for document in audit:  # same transaction as the checkpoint
                        await db.fetchval("SELECT panasa.append_audit_event($1)", document)
                    return
                row = await db.fetchrow(
                    "SELECT sequence FROM panasa.checkpoints WHERE tenant_id = $1 AND "
                    "agent_id = $2 AND run_id = $3 FOR UPDATE",
                    *key,
                )
                if (
                    row is None
                    or row["sequence"] != expected_sequence
                    or checkpoint.sequence != expected_sequence + 1
                ):
                    if await self._written_by(db, key, checkpoint, token):
                        return  # this call's own committed write (ambiguous retry)
                    raise CheckpointConflictError()
                await db.execute(
                    "UPDATE panasa.checkpoints SET sequence = $4, created_at = $5, "
                    "body = $6::jsonb, write_token = $7 WHERE tenant_id = $1 AND agent_id = $2 "
                    "AND run_id = $3",
                    *key,
                    checkpoint.sequence,
                    _utc(checkpoint.created_at),
                    checkpoint.model_dump_json(),
                    token,
                )
                for document in audit:  # same transaction: committed with the checkpoint
                    await db.fetchval("SELECT panasa.append_audit_event($1)", document)
        except UnknownTenantError:
            raise CheckpointConflictError() from None

    async def load(self, run_id: str, security_context: SecurityContext) -> Checkpoint:
        try:
            async with tenant_tx(self._pools, security_context.tenant_id) as db:
                body = await db.fetchval(
                    "SELECT body::text FROM panasa.checkpoints WHERE tenant_id = $1 AND "
                    "agent_id = $2 AND run_id = $3",
                    security_context.tenant_id,
                    security_context.agent_id,
                    run_id,
                )
        except UnknownTenantError:
            body = None
        if body is None:
            raise LookupError("unknown checkpoint")
        return Checkpoint.model_validate_json(body)

    async def run_ids(self, tenant_id: str, agent_id: str, saved_before: datetime) -> list[str]:
        """Recovery sweep: ids only; the Harness ``recover`` decides."""
        async with tenant_tx(self._pools, tenant_id) as db:
            rows = await db.fetch(
                "SELECT run_id FROM panasa.checkpoints WHERE tenant_id = $1 AND agent_id = $2 "
                "AND created_at < $3 ORDER BY run_id",
                tenant_id,
                agent_id,
                _utc(saved_before),
            )
        return [str(r["run_id"]) for r in rows]

    async def run_states(
        self,
        tenant_id: str,
        agent_id: str,
        *,
        saved_before: datetime | None = None,
        agent_version: str | None = None,
        unfinalized_only: bool = False,
        limit: int = 500,
        critical: bool = False,
    ) -> list[dict[str, Any]]:
        """D16F F7.2: the latest durable state of each run, codes only (operator visibility
        and the terminal-state sweep): run id, sequence, last save, execution status, the
        pending pause kind and whether the run's final state and audit were committed
        (``finalized``). Never message content: only fixed JSON paths are read."""
        clauses = ["c.tenant_id = $1", "c.agent_id = $2"]
        args: list[Any] = [tenant_id, agent_id]
        if saved_before is not None:
            args.append(_utc(saved_before))
            clauses.append(f"c.created_at < ${len(args)}")
        if agent_version is not None:
            args.append(agent_version)
            clauses.append(f"c.body ->> 'agent_version' = ${len(args)}")
        args.append(max(1, min(limit, 5000)))
        query = (
            "SELECT run_id, sequence, created_at, status, pending_kind, finalized FROM ("  # noqa: S608 - fixed clauses; every value is a bound parameter
            "SELECT c.run_id, c.sequence, c.created_at, "
            "j.doc #>> '{execution,status}' AS status, "
            "j.doc #>> '{pending,kind}' AS pending_kind, "
            "coalesce(jsonb_exists(j.doc -> 'data', 'finalized'), false) AS finalized "
            "FROM panasa.checkpoints c "
            "LEFT JOIN panasa.checkpoint_payloads p ON p.tenant_id = c.tenant_id "
            "AND p.agent_id = c.agent_id AND p.ref = c.body ->> 'payload_ref' "
            "LEFT JOIN LATERAL (SELECT convert_from(p.body, 'UTF8')::jsonb AS doc) j ON true "
            f"WHERE {' AND '.join(clauses)}) s "
            + ("WHERE NOT finalized " if unfinalized_only else "")
            + f"ORDER BY created_at DESC LIMIT ${len(args)}"
        )
        async with tenant_tx(self._pools, tenant_id, critical=critical) as db:
            rows = await db.fetch(query, *args)
        return [
            {
                "run_id": str(r["run_id"]),
                "sequence": int(r["sequence"]),
                "saved_at": _utc(r["created_at"]).isoformat(),
                "status": r["status"],
                "pending_kind": r["pending_kind"],
                "finalized": bool(r["finalized"]),
            }
            for r in rows
        ]


class PgPayloadStore:
    def __init__(self, pools: TenantPools) -> None:
        self._pools = pools

    async def put(
        self, security_context: SecurityContext, run_id: str, sequence: int, payload: bytes
    ) -> str:
        # P2-R1 D-F03-2: content-addressed, so a retried save with different bytes never
        # needs to rewrite a stored payload (0029 makes stored payload rows append-only).
        ref = f"payloads/{run_id}/{sequence}/{hashlib.sha256(payload).hexdigest()[:32]}"
        try:
            async with tenant_tx(self._pools, security_context.tenant_id) as db:
                await db.execute(
                    "INSERT INTO panasa.checkpoint_payloads (tenant_id, agent_id, ref, body) "
                    "VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, agent_id, ref) "
                    "DO UPDATE SET body = excluded.body",
                    security_context.tenant_id,
                    security_context.agent_id,
                    ref,
                    payload,
                )
        except UnknownTenantError:
            raise LookupError("payload reference owned by another tenant or agent") from None
        return ref

    async def get(self, security_context: SecurityContext, payload_ref: str) -> bytes:
        try:
            async with tenant_tx(self._pools, security_context.tenant_id) as db:
                body = await db.fetchval(
                    "SELECT body FROM panasa.checkpoint_payloads WHERE tenant_id = $1 AND "
                    "agent_id = $2 AND ref = $3",
                    security_context.tenant_id,
                    security_context.agent_id,
                    payload_ref,
                )
        except UnknownTenantError:
            body = None
        if body is None:
            raise LookupError("unknown payload")
        return bytes(body)


# --- HITL --------------------------------------------------------------------------------

_REVIEW_COLUMNS = (
    "review_id, kind, digest, status, expires_at, decided_at, claimed, claim_token, decision_token"
)


@dataclass(frozen=True, slots=True)
class ReviewSummary:
    """What a reviewer sees: ids, codes and the tool name; never arguments."""

    review_id: str
    run_id: str
    kind: str
    tool_name: str | None
    status: str
    expires_at: str
    claimed: bool
    requested_at: str | None = None
    decided_at: str | None = None


COMMITMENT_MISMATCH: Final = "PD004"
"""SQLSTATE of gated migration 0030's commitment refusal (checkpoint_commitment_mismatch)."""
COMMITMENT_MIGRATION: Final = (30, "checkpoint_approval_commitment")


class PgHITLProvider:
    """``tenant_id``/``agent_id``/``version``: the runtime this provider serves. With a
    ``version`` every review it creates is stamped with it and every read, claim, decision
    and listing sees only that version's reviews (one runtime process per pinned version)."""

    def __init__(
        self,
        pools: TenantPools,
        tenant_id: str,
        agent_id: str,
        clock: Callable[[], datetime] = utc_now,
        *,
        version: int | None = None,
        writer: Writer = "runtime",
        evidence_trust: EvidenceTrust | None = None,
    ) -> None:
        self._pools = pools
        self._tenant = tenant_id
        self._agent = agent_id
        self._clock = clock
        self._version = version
        self._writer: Writer = writer  # D-B: "decider" = the Decision Authority's login
        self._evidence_trust = evidence_trust
        self._commitments = False
        """P2-R1 D-F25-2: when set (always, by the runtime composition root), an approved
        review is resumed only with valid operator-signed decision evidence. ``None`` is the
        low-level store primitive used by store-level tests and by the Decision Authority
        (which decides but never claims); no runtime composition builds it without trust."""

    def _scope(self, first_free: int) -> tuple[str, list[Any]]:
        if self._version is None:
            return "", []
        return f" AND agent_version = ${first_free}", [self._version]

    async def request_review(self, request: HITLRequest) -> PendingReview:
        now = self._clock()
        expires = now + timedelta(hours=request.timeout_hours)
        ctx = request.security_context
        review_id = f"TAPR-{uuid.uuid4().hex[:16]}"
        digest = request.tool_call_digest()
        tool = request.tool_call.tool_name if request.tool_call is not None else None

        async def request_once() -> PendingReview:
            async with tenant_tx(self._pools, ctx.tenant_id) as db:
                # One open review per (run, kind, operation): a retried request after an
                # ambiguous commit returns the review that was committed.
                existing = await db.fetchrow(
                    "SELECT review_id, requested_at, expires_at FROM panasa.reviews WHERE "
                    "tenant_id = $1 AND agent_id = $2 AND run_id = $3 AND kind = $4 AND "
                    "digest IS NOT DISTINCT FROM $5 AND status = 'pending' AND NOT claimed",
                    ctx.tenant_id,
                    ctx.agent_id,
                    request.run_id,
                    request.kind.value,
                    digest,
                )
                if existing is not None:
                    return PendingReview(
                        review_id=str(existing["review_id"]),
                        kind=request.kind,
                        requested_at=existing["requested_at"],
                        expires_at=existing["expires_at"],
                        tool_call_digest=digest,
                    )
                await self._insert_review(db, request, review_id, digest, tool, now, expires)
            return PendingReview(
                review_id=review_id,
                kind=request.kind,
                requested_at=now,
                expires_at=expires,
                tool_call_digest=digest,
            )

        return await retry_ambiguous(request_once)

    async def _insert_review(
        self,
        db: Any,
        request: HITLRequest,
        review_id: str,
        digest: str | None,
        tool: str | None,
        now: datetime,
        expires: datetime,
    ) -> None:
        ctx = request.security_context
        await db.execute(
            "INSERT INTO panasa.reviews (tenant_id, agent_id, review_id, run_id, kind, "
            "tool_name, digest, status, requested_at, expires_at, agent_version, "
            "requested_by, requested_subject, requested_subject_source) VALUES ($1, $2, $3, "
            "$4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
            ctx.tenant_id,
            ctx.agent_id,
            review_id,
            request.run_id,
            request.kind.value,
            tool,
            digest,
            ReviewStatus.PENDING.value,
            _utc(now),
            _utc(expires),
            self._version,
            ctx.principal_id,  # D-1: the authenticated requester, never a body field
            *named_subject(ctx),  # E-1: the end user the caller named (not verified)
        )

    async def _effective(self, db: Any, tenant: str, agent: str, row: Any) -> ReviewDecision:
        status = ReviewStatus(str(row["status"]))
        decided = row["decided_at"]
        if status in (ReviewStatus.PENDING, ReviewStatus.APPROVED) and not row["claimed"]:
            now = self._clock()
            if is_expired(row["expires_at"], now):
                status, decided = ReviewStatus.TIMED_OUT, now
                await db.execute(  # latch: expiry never reverts
                    "UPDATE panasa.reviews SET status = $4, decided_at = $5 WHERE tenant_id = $1 "
                    "AND agent_id = $2 AND review_id = $3",
                    tenant,
                    agent,
                    row["review_id"],
                    status.value,
                    _utc(decided),
                )
        return ReviewDecision(
            review_id=str(row["review_id"]),
            kind=ReviewKind(str(row["kind"])),
            status=status,
            decided_at=decided,
            tool_call_digest=row["digest"],
        )

    async def _locked(self, db: Any, tenant: str, agent: str, review_id: str) -> Any:
        scope, extra = self._scope(4)
        return await db.fetchrow(
            f"SELECT {_REVIEW_COLUMNS} FROM panasa.reviews WHERE tenant_id = $1 AND "  # noqa: S608 - _REVIEW_COLUMNS constant; {scope} is fixed SQL + $n
            f"agent_id = $2 AND review_id = $3{scope} FOR UPDATE",
            tenant,
            agent,
            review_id,
            *extra,
        )

    async def get_decision(
        self, review_id: str, security_context: SecurityContext
    ) -> ReviewDecision:
        tenant, agent = security_context.tenant_id, security_context.agent_id
        try:
            async with tenant_tx(self._pools, tenant) as db:
                row = await self._locked(db, tenant, agent, review_id)
                if row is None:
                    raise LookupError("unknown review")
                return await self._effective(db, tenant, agent, row)
        except UnknownTenantError:
            raise LookupError("unknown review") from None

    async def claim_resume(self, review_id: str, security_context: SecurityContext) -> bool:
        """Single use. The winning call records its operation token, so ITS retry after an
        ambiguous commit recognises the committed claim; any other caller is refused."""
        tenant, agent = security_context.tenant_id, security_context.agent_id
        token = uuid.uuid4().hex

        async def claim_once() -> bool:
            async with tenant_tx(self._pools, tenant) as db:
                row = await self._locked(db, tenant, agent, review_id)
                if row is None:
                    return False
                if row["claimed"]:
                    return bool(row["claim_token"] == token)
                status = (await self._effective(db, tenant, agent, row)).status
                if status is ReviewStatus.PENDING:
                    return False
                if status is ReviewStatus.APPROVED and self._evidence_trust is not None:
                    # P2-R1 D-F25-2: in the claim's own transaction, before the claim; a
                    # refusal rolls back and takes nothing. Rejected/timed-out reviews need no
                    # evidence: nothing executes on them.
                    await require_resume_evidence(
                        db, tenant, agent, review_id, self._evidence_trust
                    )
                claimed = await db.fetchval(
                    "UPDATE panasa.reviews SET claimed = true, claim_token = $4, "
                    "claimed_at = now() WHERE "
                    "tenant_id = $1 AND agent_id = $2 AND review_id = $3 AND NOT claimed "
                    "RETURNING 1",
                    tenant,
                    agent,
                    review_id,
                    token,
                )
                return claimed is not None

        try:
            return await retry_ambiguous(claim_once)
        except UnknownTenantError:
            return False
        except Exception as error:
            if getattr(error, "sqlstate", None) == COMMITMENT_MISMATCH:
                raise CheckpointCommitmentError() from None  # 0030: claim not taken
            raise

    # --- P2-R1 SEC-F03 Gap 2: approval-bound checkpoint commitments (gated 0030) ----------

    async def _commitments_enforced(self, db: Any) -> bool:
        """True once gated migration 0030 is applied to this database (then the database
        refuses to claim or decide any review without a matching commitment). Cached once
        true: a migration is never un-applied."""
        if self._commitments:
            return True
        found = await db.fetchval(
            "SELECT 1 FROM panasa.schema_migrations WHERE version = $1 AND name = $2",
            COMMITMENT_MIGRATION[0],
            COMMITMENT_MIGRATION[1],
        )
        self._commitments = found is not None
        return self._commitments

    async def commit_checkpoint(
        self,
        review_id: str,
        security_context: SecurityContext,
        commitment: CheckpointCommitment,
    ) -> None:
        """Ask the database to record the review's commitment. The database computes the
        payload digest itself from the stored rows and refuses (PD004) a mismatch, a second
        different commitment, or a review that is no longer pending and unclaimed."""
        tenant, agent = security_context.tenant_id, security_context.agent_id

        async def once() -> None:
            async with tenant_tx(self._pools, tenant) as db:
                if not await self._commitments_enforced(db):
                    return  # 0030 not applied: nothing records or enforces commitments
                await db.execute(
                    "SELECT panasa.commit_review_checkpoint($1, $2, $3, $4, $5)",
                    agent,
                    review_id,
                    commitment.run_id,
                    commitment.sequence,
                    commitment.payload_digest,
                )

        try:
            await retry_ambiguous(once)
        except UnknownTenantError:
            raise CheckpointCommitmentError() from None
        except Exception as error:
            if getattr(error, "sqlstate", None) == COMMITMENT_MISMATCH:
                raise CheckpointCommitmentError() from None
            raise

    async def commitment_state(
        self, review_id: str, security_context: SecurityContext
    ) -> CommitmentState:
        tenant, agent = security_context.tenant_id, security_context.agent_id
        try:
            async with tenant_tx(self._pools, tenant) as db:
                if not await self._commitments_enforced(db):
                    return CommitmentState(enforced=False)
                scope, extra = self._scope(4)
                row = await db.fetchrow(
                    "SELECT run_id, checkpoint_sequence, checkpoint_digest FROM panasa.reviews "  # noqa: S608 - {scope} is fixed SQL + $n
                    f"WHERE tenant_id = $1 AND agent_id = $2 AND review_id = $3{scope}",
                    tenant,
                    agent,
                    review_id,
                    *extra,
                )
        except UnknownTenantError:
            raise LookupError("unknown review") from None
        if row is None:
            raise LookupError("unknown review")
        if row["checkpoint_digest"] is None:
            return CommitmentState(enforced=True)
        return CommitmentState(
            enforced=True,
            commitment=CheckpointCommitment(
                run_id=str(row["run_id"]),
                sequence=int(row["checkpoint_sequence"]),
                payload_digest=str(row["checkpoint_digest"]),
            ),
        )

    async def decide(
        self, review_id: str, status: ReviewStatus, decided_by: str | None = None
    ) -> bool:
        """The reviewer API of THIS runtime: only the first decision on a pending, unexpired
        review counts; anything else changes nothing. ``decided_by`` (draft.16): the
        deciding operator principal, recorded with the decision."""
        if status not in (ReviewStatus.APPROVED, ReviewStatus.REJECTED):
            raise ValueError("a reviewer can only approve or reject")
        token = uuid.uuid4().hex

        async def decide_once() -> bool:
            async with tenant_tx(self._pools, self._tenant) as db:
                row = await self._locked(db, self._tenant, self._agent, review_id)
                if row is None:
                    return False
                if row["decision_token"] is not None:  # decided: by THIS call only counts
                    return bool(row["decision_token"] == token)
                if row["claimed"]:
                    return False
                effective = await self._effective(db, self._tenant, self._agent, row)
                if effective.status is not ReviewStatus.PENDING:
                    return False
                updated = await db.fetchval(
                    "UPDATE panasa.reviews SET status = $4, decided_at = $5, decision_token = $6, "
                    "decided_by = $7 WHERE tenant_id = $1 AND agent_id = $2 AND review_id = $3 "
                    "AND status = 'pending' RETURNING 1",
                    self._tenant,
                    self._agent,
                    review_id,
                    status.value,
                    _utc(self._clock()),
                    token,
                    decided_by,
                )
                return updated is not None

        return await retry_ambiguous(decide_once)

    async def decide_verified(
        self, review_id: str, status: ReviewStatus, operator: VerifiedOperator, version: int
    ) -> bool:
        """D16-C D-1: the ONLY decision path an operator route uses. In ONE transaction:
        replay check, the review still pending, separation of duties against the recorded
        requester, the verified subject's CURRENT grant for this agent and version, single
        use of the assertion nonce, the decision (``decided_by`` = the verified subject) and
        its audit event. Any refusal (``OperatorAssertionError``) records nothing. False:
        unknown, claimed or already decided (nothing recorded). A lost acknowledgement is
        retried once and recognised by the request token."""
        if status not in (ReviewStatus.APPROVED, ReviewStatus.REJECTED):
            raise ValueError("a reviewer can only approve or reject")
        token = operator.request_token

        async def once() -> bool:
            async with tenant_tx(self._pools, self._tenant) as db:
                if await own_commit_or_replay(db, self._tenant, operator):
                    return True
                await consume_nonce(db, self._tenant, self._agent, operator, writer=self._writer)
                row = await self._locked(db, self._tenant, self._agent, review_id)
                if row is None or row["decision_token"] is not None or row["claimed"]:
                    raise NotRecordedError()
                effective = await self._effective(db, self._tenant, self._agent, row)
                if effective.status is not ReviewStatus.PENDING:
                    raise NotRecordedError()
                detail = await db.fetchrow(
                    "SELECT run_id, tool_name, requested_by, requested_subject FROM "
                    "panasa.reviews WHERE tenant_id = $1 AND agent_id = $2 AND review_id = $3",
                    self._tenant,
                    self._agent,
                    review_id,
                )
                require_separation(detail["requested_by"], operator, detail["requested_subject"])
                await require_current_grant(db, self._tenant, self._agent, version, operator)
                decided_at = _utc(self._clock())
                updated = await db.fetchval(
                    "UPDATE panasa.reviews SET status = $4, decided_at = $5, decision_token = $6, "
                    "decided_by = $7 WHERE tenant_id = $1 AND agent_id = $2 AND review_id = $3 "
                    "AND status = 'pending' RETURNING 1",
                    self._tenant,
                    self._agent,
                    review_id,
                    status.value,
                    decided_at,
                    token,
                    operator.subject,
                )
                if updated is None:
                    raise NotRecordedError()  # roll the nonce back: nothing recorded
                approved = status is ReviewStatus.APPROVED
                attributes: dict[str, str | int | bool | float] = {
                    "run_id": detail["run_id"],
                    "decision": status.value,
                    **identity_attributes(operator),
                }
                if detail["tool_name"] is not None:
                    attributes["tool_name"] = detail["tool_name"]
                await _journal._append_audit(
                    db,
                    AuditEvent(
                        event_id=f"{review_id}.decided",
                        timestamp=decided_at,
                        tenant_id=self._tenant,
                        agent_id=self._agent,
                        event_type=AuditEventType.HUMAN_APPROVAL_GRANTED
                        if approved
                        else AuditEventType.HUMAN_APPROVAL_REJECTED,
                        principal_id=operator.subject,
                        action="review.decided",
                        resource=review_id,
                        result=AuditResult.SUCCESS,
                        attributes=attributes,
                    ),
                    self._version,
                )
                return True

        try:
            return await retry_ambiguous(once)
        except NotRecordedError:
            return False
        except Exception as error:
            if getattr(error, "sqlstate", None) == COMMITMENT_MISMATCH:
                # 0030: the run's stored checkpoint is not the one the review committed to
                raise CheckpointCommitmentError() from None
            raise

    async def list_reviews(self, tenant_id: str, agent_id: str) -> list[ReviewSummary]:
        scope, extra = self._scope(3)
        async with tenant_tx(self._pools, tenant_id) as db:
            rows = await db.fetch(
                f"SELECT {_REVIEW_COLUMNS}, run_id, tool_name, requested_at FROM panasa.reviews "  # noqa: S608 - _REVIEW_COLUMNS constant; {scope} is fixed SQL + $n
                f"WHERE tenant_id = $1 AND agent_id = $2{scope} ORDER BY requested_at FOR UPDATE",
                tenant_id,
                agent_id,
                *extra,
            )
            out = []
            for row in rows:
                effective = await self._effective(db, tenant_id, agent_id, row)
                out.append(
                    ReviewSummary(
                        review_id=str(row["review_id"]),
                        run_id=str(row["run_id"]),
                        kind=str(row["kind"]),
                        tool_name=row["tool_name"],
                        status=effective.status.value,
                        expires_at=row["expires_at"].isoformat(),
                        claimed=bool(row["claimed"]),
                        requested_at=row["requested_at"].isoformat(),
                        decided_at=None
                        if effective.decided_at is None
                        else effective.decided_at.isoformat(),
                    )
                )
            return out

    async def run_id_of(self, review_id: str, tenant_id: str, agent_id: str) -> str | None:
        try:
            async with tenant_tx(self._pools, tenant_id) as db:
                scope, extra = self._scope(4)
                run_id = await db.fetchval(
                    "SELECT run_id FROM panasa.reviews WHERE tenant_id = $1 AND agent_id = $2 "  # noqa: S608 - _REVIEW_COLUMNS constant; {scope} is fixed SQL + $n
                    f"AND review_id = $3{scope}",
                    tenant_id,
                    agent_id,
                    review_id,
                    *extra,
                )
        except UnknownTenantError:
            return None
        return None if run_id is None else str(run_id)


# --- quota -------------------------------------------------------------------------------


def _d(value: float | None) -> Decimal | None:
    return None if value is None else Decimal(repr(float(value)))


class PgQuotaProvider:
    """Authoritative budget. The tenant/agent spend row is created on first use and LOCKED
    by every check, reservation and reconciliation, so concurrent reservations across
    processes never over-commit."""

    def __init__(self, pools: TenantPools, clock: Callable[[], float] = time.time) -> None:
        self._pools = pools
        self._clock = clock

    @staticmethod
    async def _lock_spend(db: Any, tenant: str, agent: str) -> tuple[float, float]:
        await db.execute(
            "INSERT INTO panasa.quota_spend (tenant_id, agent_id) VALUES ($1, $2) "
            "ON CONFLICT DO NOTHING",
            tenant,
            agent,
        )
        spent = await db.fetchval(
            "SELECT spent_usd FROM panasa.quota_spend WHERE tenant_id = $1 AND agent_id = $2 "
            "FOR UPDATE",
            tenant,
            agent,
        )
        held = await db.fetchval(
            "SELECT COALESCE(SUM(reserved_usd), 0) FROM panasa.quota_reservations WHERE "
            "tenant_id = $1 AND agent_id = $2 AND held",
            tenant,
            agent,
        )
        return float(spent), float(held)

    async def check(self, security_context: SecurityContext, limits: QuotaLimits) -> QuotaDecision:
        tenant, agent = security_context.tenant_id, security_context.agent_id
        now = self._clock()
        async with tenant_tx(self._pools, tenant) as db:
            spent, _ = await self._lock_spend(db, tenant, agent)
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
                count = await db.fetchval(
                    "INSERT INTO panasa.quota_requests (tenant_id, agent_id, time_window, count) "
                    "VALUES ($1, $2, $3, 1) ON CONFLICT (tenant_id, agent_id, time_window) "
                    "DO UPDATE SET count = panasa.quota_requests.count + 1 RETURNING count",
                    tenant,
                    agent,
                    window,
                )
                if count > limit:
                    return QuotaDecision(
                        outcome=QuotaOutcome.RATE_LIMITED, reason_code="rate_limited"
                    )
            return QuotaDecision(outcome=QuotaOutcome.ALLOWED)

    @staticmethod
    async def _add(
        db: Any,
        tenant: str,
        agent: str,
        cost: float,
        tokens_in: int,
        tokens_out: int,
        unpriced: int,
        overrun: float,
    ) -> None:
        await db.execute(
            "UPDATE panasa.quota_spend SET spent_usd = spent_usd + $3, "
            "input_tokens = input_tokens + $4, output_tokens = output_tokens + $5, "
            "unpriced_calls = unpriced_calls + $6, overrun_usd = overrun_usd + $7 "
            "WHERE tenant_id = $1 AND agent_id = $2",
            tenant,
            agent,
            _d(cost),
            tokens_in,
            tokens_out,
            unpriced,
            _d(overrun),
        )

    async def record_cost(self, security_context: SecurityContext, cost_usd: float | None) -> None:
        if cost_usd is None:
            return
        tenant, agent = security_context.tenant_id, security_context.agent_id
        async with tenant_tx(self._pools, tenant) as db:
            await self._lock_spend(db, tenant, agent)
            await self._add(db, tenant, agent, cost_usd, 0, 0, 0, 0.0)

    async def reserve(
        self,
        security_context: SecurityContext,
        limits: QuotaLimits,
        *,
        reservation_id: str,
        amount_usd: float,
    ) -> BudgetReservation:
        return await retry_ambiguous(
            lambda: self._reserve(security_context, limits, reservation_id, amount_usd)
        )

    async def _reserve(
        self,
        security_context: SecurityContext,
        limits: QuotaLimits,
        reservation_id: str,
        amount_usd: float,
    ) -> BudgetReservation:
        """Keyed by ``reservation_id``: a retry returns the committed decision."""
        tenant, agent = security_context.tenant_id, security_context.agent_id
        async with tenant_tx(self._pools, tenant) as db:
            spent, held = await self._lock_spend(db, tenant, agent)
            known = await db.fetchrow(
                "SELECT outcome, reason_code, reserved_usd FROM panasa.quota_reservations "
                "WHERE tenant_id = $1 AND agent_id = $2 AND reservation_id = $3",
                tenant,
                agent,
                reservation_id,
            )
            if known is not None:  # idempotent
                return BudgetReservation(
                    reservation_id=reservation_id,
                    outcome=QuotaOutcome(known["outcome"]),
                    reason_code=known["reason_code"],
                    reserved_usd=float(known["reserved_usd"] or 0),
                )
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
            await db.execute(
                "INSERT INTO panasa.quota_reservations (tenant_id, agent_id, reservation_id, "
                "outcome, reason_code, reserved_usd, held) VALUES ($1, $2, $3, $4, $5, $6, $7)",
                tenant,
                agent,
                reservation_id,
                decision.outcome.value,
                decision.reason_code,
                _d(decision.reserved_usd),
                decision.outcome is QuotaOutcome.ALLOWED,
            )
            return decision

    async def reconcile(
        self, security_context: SecurityContext, *, reservation_id: str, usage: UsageRecord
    ) -> ReconcileOutcome:
        first = await retry_ambiguous(
            lambda: self._reconcile(security_context, reservation_id, usage)
        )
        return first

    async def _reconcile(
        self, security_context: SecurityContext, reservation_id: str, usage: UsageRecord
    ) -> ReconcileOutcome:
        """Keyed by ``reservation_id``: usage is counted once (a retry reads it back)."""
        tenant, agent = security_context.tenant_id, security_context.agent_id
        async with tenant_tx(self._pools, tenant) as db:
            await self._lock_spend(db, tenant, agent)
            row = await db.fetchrow(
                "SELECT reserved_usd, reconciled::text AS reconciled FROM "
                "panasa.quota_reservations WHERE tenant_id = $1 AND agent_id = $2 AND "
                "reservation_id = $3 FOR UPDATE",
                tenant,
                agent,
                reservation_id,
            )
            if row is None:
                raise LookupError("unknown reservation")
            if row["reconciled"] is not None:  # idempotent: never counted twice
                return ReconcileOutcome.model_validate_json(row["reconciled"]).model_copy(
                    update={"applied": False}
                )
            reserved = 0.0 if row["reserved_usd"] is None else float(row["reserved_usd"])
            outcome = reconcile_outcome(reserved, usage, applied=True)
            await db.execute(
                "UPDATE panasa.quota_reservations SET held = false, reconciled = $4::jsonb "
                "WHERE tenant_id = $1 AND agent_id = $2 AND reservation_id = $3",
                tenant,
                agent,
                reservation_id,
                outcome.model_dump_json(),
            )
            await self._add(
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

    async def release(self, security_context: SecurityContext, *, reservation_id: str) -> None:
        tenant, agent = security_context.tenant_id, security_context.agent_id
        async with tenant_tx(self._pools, tenant) as db:
            await db.execute(
                "UPDATE panasa.quota_reservations SET held = false WHERE tenant_id = $1 AND "
                "agent_id = $2 AND reservation_id = $3 AND reconciled IS NULL",
                tenant,
                agent,
                reservation_id,
            )

    async def totals(self, tenant_id: str, agent_id: str) -> dict[str, float]:
        async with tenant_tx(self._pools, tenant_id) as db:
            row = await db.fetchrow(
                "SELECT spent_usd, input_tokens, output_tokens, unpriced_calls, overrun_usd FROM "
                "panasa.quota_spend WHERE tenant_id = $1 AND agent_id = $2",
                tenant_id,
                agent_id,
            )
            held = await db.fetchval(
                "SELECT COALESCE(SUM(reserved_usd), 0) FROM panasa.quota_reservations WHERE "
                "tenant_id = $1 AND agent_id = $2 AND held",
                tenant_id,
                agent_id,
            )
        values = row or {
            "spent_usd": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "unpriced_calls": 0,
            "overrun_usd": 0,
        }
        return {
            "spent_usd": float(values["spent_usd"]),
            "held_usd": float(held),
            "input_tokens": float(values["input_tokens"]),
            "output_tokens": float(values["output_tokens"]),
            "unpriced_calls": float(values["unpriced_calls"]),
            "overrun_usd": float(values["overrun_usd"]),
        }


# --- memory ------------------------------------------------------------------------------


class PgMemoryProvider:
    def __init__(self, pools: TenantPools, clock: Callable[[], datetime] = utc_now) -> None:
        self._pools = pools
        self._clock = clock

    async def search(self, query: MemoryQuery) -> MemoryResult:
        scope = query.scope
        sql = (
            "SELECT memory_id, kind, session_id, content, created_at, expires_at FROM "
            "panasa.memory_items WHERE tenant_id = $1 AND agent_id = $2 AND subject_id = $3 "
            "AND kind = $4 AND (expires_at IS NULL OR expires_at > $5)"
        )
        params: list[Any] = [
            scope.tenant_id,
            scope.agent_id,
            scope.subject_id,
            query.kind.value,
            _utc(self._clock()),
        ]
        if query.kind is MemoryKind.SESSION:
            sql += " AND session_id = $6 ORDER BY seq DESC LIMIT $7"
            params += [query.session_id, query.limit]
        else:
            sql += " ORDER BY seq DESC LIMIT $6"
            params.append(query.limit)
        try:
            async with tenant_tx(self._pools, scope.tenant_id) as db:
                rows = await db.fetch(sql, *params)
        except UnknownTenantError:
            rows = []
        items = [
            MemoryItem(
                memory_id=r["memory_id"],
                kind=MemoryKind(r["kind"]),
                session_id=r["session_id"],
                content=r["content"],
                created_at=r["created_at"],
                expires_at=r["expires_at"],
            )
            for r in rows
        ]
        return MemoryResult(items=tuple(reversed(items)))

    async def save(self, item: MemoryWrite) -> None:
        scope = item.scope
        now = self._clock()
        expires = now + timedelta(days=item.ttl_days) if item.ttl_days else None
        async with tenant_tx(self._pools, scope.tenant_id) as db:
            await db.execute(
                "INSERT INTO panasa.memory_items (tenant_id, agent_id, subject_id, memory_id, "
                "kind, session_id, content, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, "
                "$6, $7, $8, $9)",
                scope.tenant_id,
                scope.agent_id,
                scope.subject_id,
                f"m-{uuid.uuid4().hex[:16]}",
                item.kind.value,
                item.session_id,
                item.content,
                _utc(now),
                None if expires is None else _utc(expires),
            )

    async def purge_expired(self, tenant_id: str) -> int:
        """Retention job: delete expired items of one tenant."""
        async with tenant_tx(self._pools, tenant_id) as db:
            result = await db.execute(
                "DELETE FROM panasa.memory_items WHERE tenant_id = $1 AND expires_at <= $2",
                tenant_id,
                _utc(self._clock()),
            )
        return int(result.split()[-1])


__all__ = [
    "PgHITLProvider",
    "PgMemoryProvider",
    "PgPayloadStore",
    "PgQuotaProvider",
    "PgStateProvider",
    "ReviewSummary",
]
