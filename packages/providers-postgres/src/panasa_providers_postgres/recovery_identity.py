"""F3T-D2 recovery identities (0024) and the K2-F1 trust version floor (0025), both GATED
migrations approved for LOCAL use on disposable databases only (D16-C, 2026-11-12).

Every call goes through the migration's SECURITY DEFINER functions in a tenant transaction:
this package never touches the tables directly, and no application role can.

* ``PgRecoveryIdentityStore``: written once at run start, read (unexpired only) by the
  recovery principal, retired when the run terminates. Identifiers only, never a token.
* ``PgTrustFloorStore``: the durable, monotonic floor under the operator-assertion trust
  document version; raise-only for workloads.

Structurally these satisfy ``agent_harness.standard_recovery.RecoveryIdentityStore`` and
``panasa_decision_authority.trust_floor.FloorStore``; this package depends on neither."""

from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal

from panasa_runtime_core.contracts import SecurityContext
from panasa_runtime_core.contracts.delegation import InitiatorAuthority

from panasa_providers_postgres.pools import TenantPools, retry_ambiguous, tenant_tx

DEFAULT_TTL_SECONDS: Final = 6 * 3600
"""A recovery identity outlives any recoverable crash of a run (lease + sweep interval) with a
wide margin, and never a day (the table's own CHECK)."""

FloorResult = Literal["raised", "unchanged", "below_floor", "conflict"]


@dataclass(frozen=True, slots=True)
class StoredRecoveryIdentity:
    initiator: InitiatorAuthority
    agent_version: int
    definition_hash: str
    scope_digest: str
    expires_at: datetime


class PgRecoveryIdentityStore:
    def __init__(self, pools: TenantPools, *, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> None:
        if not 60 <= ttl_seconds <= 86400:
            raise ValueError("recovery identity lifetime out of range")
        self._pools = pools
        self._ttl = ttl_seconds

    async def record(
        self,
        security_context: SecurityContext,
        run_id: str,
        *,
        initiator: InitiatorAuthority,
        agent_version: int,
        definition_hash: str,
        scope_digest: str,
    ) -> bool:
        """True: recorded (or the identical record already exists). False: a different
        record exists for this run; it is never overwritten."""

        async def once() -> bool:
            async with tenant_tx(self._pools, security_context.tenant_id) as db:
                return bool(
                    await db.fetchval(
                        "SELECT panasa.record_recovery_identity($1, $2, $3, $4, $5, $6, $7, "
                        "$8, $9, $10, $11)",
                        security_context.agent_id,
                        run_id,
                        agent_version,
                        definition_hash,
                        initiator.principal_type.value,
                        initiator.principal_id,
                        initiator.subject_id,
                        initiator.subject_source.value,
                        initiator.max_risk,
                        scope_digest,
                        self._ttl,
                    )
                )

        return await retry_ambiguous(once)

    async def read(
        self, security_context: SecurityContext, run_id: str
    ) -> StoredRecoveryIdentity | None:
        """The unexpired record of this tenant's run (expiry enforced by the database)."""
        async with tenant_tx(self._pools, security_context.tenant_id) as db:
            row = await db.fetchrow(
                "SELECT * FROM panasa.recovery_identity($1, $2)",
                security_context.agent_id,
                run_id,
            )
        if row is None:
            return None
        initiator = InitiatorAuthority.model_validate(
            {
                "principal_type": row["principal_type"],
                "principal_id": row["principal_id"],
                "subject_id": row["subject_id"],
                "subject_source": row["subject_source"],
                "max_risk": row["max_risk"],
            }
        )
        return StoredRecoveryIdentity(
            initiator=initiator,
            agent_version=int(row["agent_version"]),
            definition_hash=str(row["definition_hash"]),
            scope_digest=str(row["scope_digest"]),
            expires_at=row["expires_at"],
        )

    async def retire(self, security_context: SecurityContext, run_id: str) -> None:
        async with tenant_tx(self._pools, security_context.tenant_id) as db:
            await db.execute(
                "SELECT panasa.retire_recovery_identity($1, $2)",
                security_context.agent_id,
                run_id,
            )

    async def prune(self, security_context: SecurityContext) -> int:
        async with tenant_tx(self._pools, security_context.tenant_id) as db:
            return int(await db.fetchval("SELECT panasa.prune_recovery_identities()"))


class PgTrustFloorStore:
    def __init__(self, pools: TenantPools) -> None:
        self._pools = pools

    async def read(self, tenant_id: str, environment: str) -> int:
        async with tenant_tx(self._pools, tenant_id) as db:
            return int(await db.fetchval("SELECT panasa.trust_floor($1)", environment))

    async def raise_to(
        self, tenant_id: str, environment: str, version: int, document_digest: str
    ) -> FloorResult:
        async def once() -> FloorResult:
            async with tenant_tx(self._pools, tenant_id) as db:
                result = await db.fetchval(
                    "SELECT panasa.raise_trust_floor($1, $2, $3)",
                    environment,
                    version,
                    document_digest,
                )
            if result not in ("raised", "unchanged", "below_floor", "conflict"):
                raise ValueError("unexpected trust floor result")
            return result  # type: ignore[no-any-return]

        return await retry_ambiguous(once)


__all__ = [
    "DEFAULT_TTL_SECONDS",
    "FloorResult",
    "PgRecoveryIdentityStore",
    "PgTrustFloorStore",
    "StoredRecoveryIdentity",
]
