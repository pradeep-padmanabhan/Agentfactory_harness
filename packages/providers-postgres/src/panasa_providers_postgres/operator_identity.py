"""Verified operator decisions inside ONE runtime transaction (D16-C D-1, migration 0012).

Each helper runs on the caller's open transaction, so the single-use nonce, the grant and
separation-of-duties checks, the decision itself and its audit event commit together or
not at all:

* ``own_commit_or_replay`` (FIRST, read-only): this request's own earlier commit (a lost
  acknowledgement) is recognised by its request token; any other committed use of the
  nonce is a replay and is refused before anything else happens.
* ``consume_nonce`` (SECOND): concurrent requests presenting the same assertion serialise
  on the nonce's primary key; every one but the first is a replay.
* ``require_current_grant``: the verified subject holds a review grant for this agent and
  version NOW (a revoked grant refuses), read through the runtime's read-only column grant.
* ``require_separation``: the subject is not the recorded initiator; an unknown initiator
  cannot prove separation and is refused.

Every refusal raises ``OperatorAssertionError`` and every "nothing to record" outcome
raises ``NotRecordedError``; both roll the transaction back, so nothing is recorded and the
nonce stays unused (the same assertion may be retried before it expires). A nonce is only
ever consumed together with a recorded decision.
"""

from typing import Any

from panasa_runtime_core.contracts.operator_assertion import (
    AssertionRefusal,
    OperatorAssertionError,
    VerifiedOperator,
)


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


def require_separation(initiator: str | None, operator: VerifiedOperator) -> None:
    if initiator is None or initiator == operator.subject:
        raise OperatorAssertionError(AssertionRefusal.SELF_APPROVAL)


async def consume_nonce(db: Any, tenant: str, agent: str, operator: VerifiedOperator) -> None:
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


class NotRecordedError(Exception):
    """Nothing to record (unknown, claimed or already decided): roll back the nonce."""


def identity_attributes(operator: VerifiedOperator) -> dict[str, str | int | bool | float]:
    """Audit attributes that tie a decision to the verified assertion (never the nonce)."""
    return {"issuer": operator.issuer, "key_id": operator.key_id}


__all__ = [
    "NotRecordedError",
    "consume_nonce",
    "identity_attributes",
    "own_commit_or_replay",
    "require_current_grant",
    "require_separation",
]
