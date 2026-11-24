"""F3T-D2 recovery identities (0024) and the K2-F1 trust version floor (0025), both GATED
migrations approved for LOCAL use on disposable databases only (D16-C, 2026-11-12; revised
2026-11-13 before any persistent activation).

Every call goes through the migrations' SECURITY DEFINER functions: this package never
touches the tables directly, and no application role can.

* ``PgRecoveryIdentityStore`` (runtime login, tenant transaction): written once at run start
  with the ORIGINAL verified scopes; read (unexpired only) by the recovery principal; retired
  when the run terminates; expired rows pruned in bounded, audited batches.
* ``PgTrustFloorReader`` (runtime or Decision Authority login): READ-ONLY floor state and the
  revoked trust-root key ids of its own tenant.
* ``PgTrustUpdater`` (the separately registered trust-update login, one tenant and
  environment): the ONLY principal that raises the floor, after verifying the document.

Structurally these satisfy the Harness's ``RecoveryIdentityStore`` and the Decision
Authority's ``FloorReader``/``FloorUpdater``; this package depends on neither."""

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal

from panasa_runtime_core.contracts import SecurityContext
from panasa_runtime_core.contracts.delegation import InitiatorAuthority

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.pools import TenantPools, retry_ambiguous, tenant_tx
from panasa_providers_postgres.settings import DatabaseSettings

DEFAULT_TTL_SECONDS: Final = 6 * 3600
"""A recovery identity outlives any recoverable crash of a run (lease + sweep interval) with a
wide margin, and never a day (the table's own CHECK)."""

RaiseResult = Literal[
    "raised",
    "unchanged",
    "below_floor",
    "conflict",
    "root_revoked",
    "not_above_reset",
    "evidence_not_exported",
]
"""``evidence_not_exported`` (K2E2-F3): recovery from a reset waits until the reset's evidence
is acknowledged by the external immutable audit store."""


def scope_digest(scopes: Iterable[str]) -> str:
    """The same digest as the Harness and ``panasa._scope_digest``."""
    return hashlib.sha256("\n".join(sorted(set(scopes))).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class StoredRecoveryIdentity:
    initiator: InitiatorAuthority
    agent_version: int
    definition_hash: str
    original_scopes: frozenset[str]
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
        original_scopes: Iterable[str],
        scope_digest: str,
    ) -> bool:
        """True: recorded (or the identical record already exists). False: a different
        record exists for this run; it is never overwritten. The database checks that the
        digest matches the scopes."""
        scopes = sorted(set(original_scopes))

        async def once() -> bool:
            async with tenant_tx(self._pools, security_context.tenant_id) as db:
                return bool(
                    await db.fetchval(
                        "SELECT panasa.record_recovery_identity($1, $2, $3, $4, $5, $6, $7, "
                        "$8, $9, $10, $11, $12)",
                        security_context.agent_id,
                        run_id,
                        agent_version,
                        definition_hash,
                        initiator.principal_type.value,
                        initiator.principal_id,
                        initiator.subject_id,
                        initiator.subject_source.value,
                        initiator.max_risk,
                        scopes,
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
            original_scopes=frozenset(str(s) for s in row["original_scopes"]),
            scope_digest=str(row["scope_digest"]),
            expires_at=row["expires_at"],
        )

    async def retire(self, security_context: SecurityContext, run_id: str) -> None:
        """Delete on termination, with an audit event in the same transaction (idempotent)."""
        async with tenant_tx(self._pools, security_context.tenant_id) as db:
            await db.fetchval(
                "SELECT panasa.retire_recovery_identity($1, $2)",
                security_context.agent_id,
                run_id,
            )

    async def prune(self, security_context: SecurityContext, *, limit: int = 500) -> int:
        """One bounded batch of EXPIRED rows (audited, committed together)."""
        async with tenant_tx(self._pools, security_context.tenant_id) as db:
            return int(await db.fetchval("SELECT panasa.prune_recovery_identities($1)", limit))

    async def prune_all(self, security_context: SecurityContext, *, limit: int = 500) -> int:
        """Batches until none is left; an interruption loses nothing (each batch commits)."""
        total = 0
        while (removed := await self.prune(security_context, limit=limit)) > 0:
            total += removed
        return total


@dataclass(frozen=True, slots=True)
class FloorState:
    floor_version: int
    document_digest: str | None
    state: str
    """``normal`` | ``awaiting_new_document`` (after an approved reset: accept nothing)."""
    revoked_roots: frozenset[str]


class PgTrustFloorReader:
    """Workloads: read only (no raise, no reset)."""

    def __init__(self, pools: TenantPools) -> None:
        self._pools = pools

    async def state(self, tenant_id: str, environment: str) -> FloorState:
        async with tenant_tx(self._pools, tenant_id) as db:
            row = await db.fetchrow("SELECT * FROM panasa.trust_floor_state($1)", environment)
        if row is None:  # explicit: survives python -O
            raise AssertionError("trust floor query returned no row")
        return FloorState(
            int(row["floor_version"]),
            row["document_digest"],
            str(row["state"]),
            frozenset(row["revoked_roots"]),
        )


class PgTrustUpdater:
    """The trust-update principal's own login (registered by security administration for one
    tenant and environment). It raises only after verifying the signed document."""

    def __init__(self, settings: DatabaseSettings) -> None:
        self._settings = settings

    async def state(self, tenant_id: str, environment: str) -> FloorState:
        connection = await connect(self._settings, application_name="panasa-trust-updater")
        try:
            row = await connection.fetchrow("SELECT * FROM panasa.trust_updater_view()")
        finally:
            await connection.close()
        if row is None:  # explicit: survives python -O
            raise AssertionError("trust floor query returned no row")
        if (row["tenant_id"], row["environment"]) != (tenant_id, environment):
            raise PermissionError("outside the trust-update principal's scope")
        return FloorState(
            int(row["floor_version"]),
            row["document_digest"],
            str(row["state"]),
            frozenset(row["revoked_roots"]),
        )

    async def raise_to(
        self,
        tenant_id: str,
        environment: str,
        version: int,
        document_digest: str,
        root_key_id: str,
    ) -> RaiseResult:
        async def once() -> RaiseResult:
            connection = await connect(self._settings, application_name="panasa-trust-updater")
            try:
                result = await connection.fetchval(
                    "SELECT panasa.raise_trust_floor($1, $2, $3, $4, $5)",
                    tenant_id,
                    environment,
                    version,
                    document_digest,
                    root_key_id,
                )
            finally:
                await connection.close()
            if result not in (
                "raised",
                "unchanged",
                "below_floor",
                "conflict",
                "root_revoked",
                "not_above_reset",
                "evidence_not_exported",
            ):
                raise ValueError("unexpected trust floor result")
            return result  # type: ignore[no-any-return]

        return await retry_ambiguous(once)


__all__ = [
    "DEFAULT_TTL_SECONDS",
    "FloorState",
    "PgRecoveryIdentityStore",
    "PgTrustFloorReader",
    "PgTrustUpdater",
    "RaiseResult",
    "StoredRecoveryIdentity",
    "scope_digest",
]
