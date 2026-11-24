"""Verified operator decisions inside ONE runtime transaction (D16-C D-1, migration 0012).

Each helper runs on the caller's open transaction, so the single-use nonce, the grant and
separation-of-duties checks, the decision itself and its audit event commit together or
not at all:

* ``own_commit_or_replay`` (FIRST, read-only): this request's own earlier commit (a lost
  acknowledgement) is recognised by its request token; any other committed use of the
  nonce is a replay and is refused before anything else happens.
* ``consume_nonce`` (SECOND) first checks, under the serialising locks of migration
  0016, that this tenant's decisions are still recorded by the runtime (else
  ``DecisionAuthorityRequiredError``) and that the signing key is registered and ACTIVE in
  the authoritative key-status registry (K-2a; unknown or revoked: refused, whatever the
  cached trust document says). Then concurrent requests presenting the same assertion serialise
  on the nonce's primary key; every one but the first is a replay. It also records the
  signed assertion as permanent decision EVIDENCE (migration 0014; append-only, database
  time), so every decision can be re-verified later with public keys only
  (``decision_evidence``). An operator without its assertion is refused.
* ``require_current_grant``: the verified subject holds a review grant for this agent and
  version NOW (a revoked grant refuses), read through the runtime's read-only column grant.
* ``require_separation``: the subject is not the recorded initiator; an unknown initiator
  cannot prove separation and is refused. E-1: nor is it the end-user subject the caller
  NAMED (a delegated subject). That name is not verified identity: it only ever refuses
  more, and its absence refuses nothing.

Every refusal raises ``OperatorAssertionError`` and every "nothing to record" outcome
raises ``NotRecordedError``; both roll the transaction back, so nothing is recorded and the
nonce stays unused (the same assertion may be retried before it expires). A nonce is only
ever consumed together with a recorded decision.
"""

import asyncio
import random
from typing import Any, Final, Literal

import asyncpg
from panasa_runtime_core.contracts.operator_assertion import (
    AssertionRefusal,
    DecisionAuthorityRequiredError,
    OperatorAssertionError,
    VerifiedOperator,
)
from panasa_runtime_core.contracts.security import SecurityContext, SubjectSource

from panasa_providers_postgres.pools import TenantPools, tenant_tx


async def own_commit_or_replay(db: Any, tenant: str, operator: VerifiedOperator) -> bool:
    """True: this request already committed (the caller returns its committed result)."""
    token = await db.fetchval(
        "SELECT request_token FROM panasa.operator_assertion_nonces WHERE tenant_id = $1 AND "
        "issuer = $2 AND nonce = $3",
        tenant,
        operator.issuer,
        operator.nonce,
    )
    if token is None:
        return False
    if token == operator.request_token:
        return True
    raise OperatorAssertionError(AssertionRefusal.REPLAYED)


async def require_current_grant(
    db: Any, tenant: str, agent: str, version: int, operator: VerifiedOperator
) -> None:
    held = await db.fetchval(
        "SELECT 1 FROM panasa.review_grants WHERE tenant_id = $1 AND user_id = $2 AND "
        "agent_id = $3 AND version IN (0, $4)",
        tenant,
        operator.subject,
        agent,
        version,
    )
    if held is None:
        raise OperatorAssertionError(AssertionRefusal.NOT_AUTHORISED)


def require_separation(
    initiator: str | None, operator: VerifiedOperator, named_subject: str | None = None
) -> None:
    if initiator is None or operator.subject in (initiator, named_subject):
        raise OperatorAssertionError(AssertionRefusal.SELF_APPROVAL)


def named_subject(ctx: SecurityContext) -> tuple[str | None, str | None]:
    """E-1: the end-user subject a request named and its source, for recording beside the
    authenticated principal. Never verified identity; used only to refuse more."""
    subject = ctx.subject
    if subject.source is SubjectSource.NONE or subject.subject_id is None:
        return None, None
    return subject.subject_id, subject.source.value


Writer = Literal["runtime", "decider"]


class TenantNotEnabledError(Exception):
    """D16-C D-B: the Decision Authority records nothing for a tenant still in
    ``runtime_recorded`` (the database refuses independently, PD002)."""


async def consume_nonce(
    db: Any, tenant: str, agent: str, operator: VerifiedOperator, *, writer: Writer = "runtime"
) -> None:
    if not operator.assertion:
        raise OperatorAssertionError(AssertionRefusal.REQUIRED)  # no evidence, no decision
    state = await db.fetchval("SELECT panasa.decision_enforcement_state($1)", tenant)
    if writer == "runtime" and state != RUNTIME_RECORDED:
        raise DecisionAuthorityRequiredError()
    if writer == "decider" and state == RUNTIME_RECORDED:
        raise TenantNotEnabledError()
    await require_active_key(db, operator)
    inserted = await db.fetchval(
        "INSERT INTO panasa.operator_assertion_nonces (tenant_id, issuer, nonce, agent_id, "
        "subject, action, resource, expires_at, request_token) VALUES ($1, $2, $3, $4, $5, "
        "$6, $7, $8, $9) ON CONFLICT DO NOTHING RETURNING 1",
        tenant,
        operator.issuer,
        operator.nonce,
        agent,
        operator.subject,
        operator.action.value,
        operator.resource,
        operator.expires_at,
        operator.request_token,
    )
    if inserted is None:
        raise OperatorAssertionError(AssertionRefusal.REPLAYED)
    recorded = await db.fetchval(
        "INSERT INTO panasa.operator_decision_evidence (tenant_id, agent_id, issuer, nonce, "
        "action, resource, subject, decision, key_id, assertion) VALUES ($1, $2, $3, $4, $5, "
        "$6, $7, $8, $9, $10) ON CONFLICT DO NOTHING RETURNING 1",
        tenant,
        agent,
        operator.issuer,
        operator.nonce,
        operator.action.value,
        operator.resource,
        operator.subject,
        operator.decision,
        operator.key_id,
        operator.assertion,
    )
    if recorded is None:
        # this resource already carries a recorded decision (or, after its nonce was
        # pruned, this very assertion): nothing new can be recorded for it
        if await db.fetchval(
            "SELECT 1 FROM panasa.operator_decision_evidence WHERE tenant_id = $1 AND "
            "issuer = $2 AND nonce = $3",
            tenant,
            operator.issuer,
            operator.nonce,
        ):
            raise OperatorAssertionError(AssertionRefusal.REPLAYED)
        raise NotRecordedError()


RUNTIME_RECORDED: Final = "runtime_recorded"


async def require_active_key(db: Any, operator: VerifiedOperator) -> None:
    """K-2a: the AUTHORITATIVE status of the assertion's signing key, read in the
    decision's transaction under a shared lock that a revocation waits for. Unknown or
    revoked: refused. A database error propagates: nothing is recorded (fail closed)."""
    status = await db.fetchval(
        "SELECT panasa.signing_key_status($1, $2)", operator.issuer, operator.key_id
    )
    if status != "active":
        raise OperatorAssertionError(AssertionRefusal.INVALID)


class NotRecordedError(Exception):
    """Nothing to record (unknown, claimed or already decided): roll back the nonce."""


NONCE_RETENTION_GRACE: Final = "1 hour"
"""Mirrors migration 0013's restrictive policy (the database enforces it either way)."""
PRUNE_BATCH: Final = 500
PRUNE_MAX_BATCHES: Final = 20
DEADLOCK_RETRIES: Final = 3


async def prune_expired_nonces(
    pools: TenantPools,
    tenant: str,
    agent: str | None,
    *,
    batch: int = PRUNE_BATCH,
    max_batches: int = PRUNE_MAX_BATCHES,
) -> int:
    """Delete the tenant's nonces (one agent's, or with ``agent=None`` every agent's: the
    Decision Authority's tenant-wide retention) whose assertion expired more than an
    hour ago, in short transactions of at most ``batch`` rows. The runtime holds no UPDATE
    privilege (so no ``FOR UPDATE SKIP LOCKED``): concurrent sweepers that pick the same row
    serialise on its row lock, and the later one finds it gone; ``RETURNING`` counts only
    real deletions, so nothing is counted twice. Stops when a batch finds fewer than
    ``batch`` candidates. Returns the number deleted. Migration 0013's restrictive policy
    refuses anything younger even if this query were wrong.

    Concurrent sweepers can still lock overlapping rows in different orders and deadlock
    (seen 2026-11-03 with six sweeper processes): candidates are taken in one consistent
    order (``issuer, nonce``), and a deadlock victim's batch, rolled back whole by the
    server, is retried in a FRESH transaction after a short jittered pause, at most
    ``DEADLOCK_RETRIES`` times; deleting what is still there is idempotent. The order is
    best-effort only: without ``FOR UPDATE`` (which needs an UPDATE privilege the runtime
    must not hold) PostgreSQL does not promise to lock a ``DELETE ... USING`` join's rows in
    candidate order, so correctness rests on the retry and on idempotence, not on the order."""
    if not 1 <= batch <= 5000 or not 1 <= max_batches <= 1000:
        raise ValueError("prune bounds")
    deleted = 0
    for _ in range(max_batches):
        for attempt in range(DEADLOCK_RETRIES + 1):
            try:
                async with tenant_tx(pools, tenant) as db:
                    row = await db.fetchrow(
                        "WITH doomed AS (SELECT issuer, nonce FROM "  # noqa: S608 - NONCE_RETENTION_GRACE is a module constant
                        "panasa.operator_assertion_nonces WHERE tenant_id = $1 "
                        "AND ($2::text IS NULL OR agent_id = $2) AND expires_at < "
                        "clock_timestamp() - "
                        f"interval '{NONCE_RETENTION_GRACE}' ORDER BY issuer, nonce LIMIT $3), "
                        "gone AS (DELETE FROM panasa.operator_assertion_nonces n USING doomed d "
                        "WHERE n.tenant_id = $1 AND n.issuer = d.issuer AND n.nonce = d.nonce "
                        "RETURNING 1) SELECT (SELECT count(*) FROM doomed) AS found, "
                        "(SELECT count(*) FROM gone) AS removed",
                        tenant,
                        agent,
                        batch,
                    )
                break
            except asyncpg.DeadlockDetectedError:
                if attempt == DEADLOCK_RETRIES:
                    raise
                # the victim's transaction is gone; the next attempt opens a fresh one after
                # a short jittered pause, so the two sweepers do not collide again at once
                await asyncio.sleep(random.uniform(0.01, 0.05) * (attempt + 1))  # noqa: S311 - retry jitter only, not security
        deleted += int(row["removed"])
        if int(row["found"]) < batch:
            break
    return deleted


def identity_attributes(operator: VerifiedOperator) -> dict[str, str | int | bool | float]:
    """Audit attributes that tie a decision to the verified assertion (never the nonce)."""
    return {"issuer": operator.issuer, "key_id": operator.key_id}


__all__ = [
    "NotRecordedError",
    "TenantNotEnabledError",
    "Writer",
    "consume_nonce",
    "identity_attributes",
    "named_subject",
    "own_commit_or_replay",
    "prune_expired_nonces",
    "require_active_key",
    "require_current_grant",
    "require_separation",
]
