"""Verified operators and review grants for store-level tests (D16-C D-1).

The store receives an ALREADY-VERIFIED operator (signature, issuer, audience, lifetime and
bindings are checked by the runtime before the store is called; see ``runtime``). Grants
are written exactly as in production: by the tenant's FACTORY role, and read by the
runtime role through migration 0012's read-only column grant."""

import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from panasa_runtime_core.contracts.operator_assertion import OperatorAction, VerifiedOperator

from panasa_providers_postgres.pools import tenant_tx
from tests.assertion_signing import ISSUER, KID, sign
from tests.conftest import ProvisionedDatabase
from tests.test_runtime_stores import tenant_pools


def operator(
    subject: str,
    resource: str,
    decision: str,
    *,
    action: OperatorAction = OperatorAction.RECONCILIATION_RESOLVE,
    nonce: str | None = None,
    request_token: str | None = None,
    issuer: str = ISSUER,
    tenant: str = "tenant-test",
    agent: str = "agent-a",
    version: int = 1,
    run: str | None = None,
    tool: str | None = None,
    kid: str = KID,
) -> VerifiedOperator:
    """An operator as the runtime hands it to the store, with its signed assertion (the
    store records it as evidence). Bindings default to placeholders: the store does not
    re-check them; the detective verifier does, so its tests pass the real ones."""
    nonce = nonce or secrets.token_urlsafe(24)
    return VerifiedOperator(
        subject=subject,
        issuer=issuer,
        nonce=nonce,
        action=action,
        resource=resource,
        decision=decision,
        expires_at=datetime.now(UTC) + timedelta(seconds=60),
        key_id=kid,
        request_token=request_token or uuid.uuid4().hex,
        assertion=sign(
            subject=subject,
            action=action,
            resource=resource,
            decision=decision,
            nonce=nonce,
            tenant=tenant,
            agent=agent,
            version=version,
            run=run,
            tool=tool,
            issuer=issuer,
            kid=kid,
        ),
    )


async def grant(
    database: ProvisionedDatabase, tenant: str, user: str, agent: str, version: int = 0
) -> None:
    pools = tenant_pools(database, "factory")
    try:
        async with tenant_tx(pools, tenant) as db:
            await db.execute(
                "INSERT INTO panasa.review_grants (tenant_id, user_id, agent_id, version, "
                "granted_by, granted_at) VALUES ($1, $2, $3, $4, 'admin-grantor', 'now') "
                "ON CONFLICT DO NOTHING",
                tenant,
                user,
                agent,
                version,
            )
    finally:
        await pools.close()


async def revoke(database: ProvisionedDatabase, tenant: str, user: str) -> None:
    pools = tenant_pools(database, "factory")
    try:
        async with tenant_tx(pools, tenant) as db:
            await db.execute(
                "DELETE FROM panasa.review_grants WHERE tenant_id = $1 AND user_id = $2",
                tenant,
                user,
            )
    finally:
        await pools.close()


def as_json(op: VerifiedOperator) -> dict[str, Any]:
    return {
        "subject": op.subject,
        "issuer": op.issuer,
        "nonce": op.nonce,
        "action": op.action.value,
        "resource": op.resource,
        "decision": op.decision,
        "expires_at": op.expires_at.isoformat(),
        "key_id": op.key_id,
        "assertion": op.assertion,
    }


def from_json(raw: dict[str, Any]) -> VerifiedOperator:
    """A worker process's OWN request (fresh request token) for the given assertion."""
    return VerifiedOperator(
        subject=raw["subject"],
        issuer=raw["issuer"],
        nonce=raw["nonce"],
        action=OperatorAction(raw["action"]),
        resource=raw["resource"],
        decision=raw["decision"],
        expires_at=datetime.fromisoformat(raw["expires_at"]),
        key_id=raw["key_id"],
        request_token=uuid.uuid4().hex,
        assertion=raw["assertion"],
    )
