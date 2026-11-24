"""Authoritative desired agent versions of a tenant (D16F-F2-R3, D-R3-5, gated migration 0027).

Two principals, each on its own tenant login (row-level security binds every row to it):

* the Factory (publisher): ``publish`` records an immutable pin (definition hash, catalog
  hash, role) with an initial intent; ``change`` updates the intent (``desired``) or the
  approved orchestrator pins with OPTIMISTIC CONCURRENCY: it applies only if the row is still
  at the generation the caller read, advancing it by exactly one, otherwise
  ``StalePublicationError`` and nothing changes. Every publication and change writes an
  append-only event (who, what, why) in the same transaction.
* a tenant runtime (reader): ``desired_versions`` reads the tenant's intent; ``report``
  records what the runtime observed (serving, refused, inactive) for the Factory to read.
  The runtime can never publish, change intent or read the history (grants).

A row is INTENT, never authorisation: the runtime still verifies the published bytes against
the exact pin and the Harness verifies the customer-signed activation."""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final, Literal

from panasa_providers_postgres.pools import TenantPools, tenant_tx

Desired = Literal["active", "inactive"]
Observed = Literal["serving", "refused", "inactive"]
HASH: Final = re.compile(r"^sha256:[0-9a-f]{64}$")
PIN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}@[1-9][0-9]{0,6}$")
_COLUMNS: Final = (
    "tenant_id, agent_id, version, definition_hash, catalog_hash, role, "
    "approved_orchestrators, desired, generation, published_by, changed_by, changed_at"
)


class PublicationError(Exception):
    """A reason code only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class StalePublicationError(PublicationError):
    """The row moved on since the caller read it: nothing was changed."""

    def __init__(self) -> None:
        super().__init__("publication_stale")


class PublicationConflictError(PublicationError):
    """A version is already published with a different pin (pins are immutable)."""

    def __init__(self) -> None:
        super().__init__("publication_conflict")


class PublicationNotFoundError(PublicationError):
    def __init__(self) -> None:
        super().__init__("publication_not_found")


@dataclass(frozen=True, slots=True)
class Publication:
    tenant_id: str
    agent_id: str
    version: int
    definition_hash: str
    catalog_hash: str | None
    role: str
    approved_orchestrators: tuple[str, ...]
    desired: Desired
    generation: int
    published_by: str
    changed_by: str
    changed_at: datetime


@dataclass(frozen=True, slots=True)
class ObservedStatus:
    agent_id: str
    version: int
    generation: int
    state: Observed
    reason: str | None
    instance_id: str | None
    observed_at: datetime


def _row(row: Any) -> Publication:
    return Publication(
        tenant_id=row["tenant_id"],
        agent_id=row["agent_id"],
        version=int(row["version"]),
        definition_hash=row["definition_hash"],
        catalog_hash=row["catalog_hash"],
        role=row["role"],
        approved_orchestrators=tuple(row["approved_orchestrators"]),
        desired=row["desired"],
        generation=int(row["generation"]),
        published_by=row["published_by"],
        changed_by=row["changed_by"],
        changed_at=row["changed_at"],
    )


def _pins(values: Sequence[str]) -> list[str]:
    pins = sorted(set(values))
    if len(pins) > 64 or any(PIN.fullmatch(p) is None for p in pins):
        raise PublicationError("approved_orchestrator_invalid")
    return pins


class PgPublicationStore:
    def __init__(self, pools: TenantPools) -> None:
        self._pools = pools

    # --- Factory (publisher) ------------------------------------------------------------------

    async def publish(
        self,
        tenant_id: str,
        agent_id: str,
        version: int,
        *,
        definition_hash: str,
        catalog_hash: str | None,
        role: str,
        approved_orchestrators: Sequence[str] = (),
        desired: Desired = "active",
        actor: str,
        reason: str,
    ) -> Publication:
        """Record a version's immutable pin. Publishing the SAME pin again returns the
        existing row unchanged (idempotent; change intent with ``change``); a different pin
        for a published version is refused."""
        if not HASH.fullmatch(definition_hash) or (
            catalog_hash is not None and not HASH.fullmatch(catalog_hash)
        ):
            raise PublicationError("hash_invalid")
        if desired not in ("active", "inactive"):
            raise PublicationError("desired_invalid")
        pins = _pins(approved_orchestrators)
        async with tenant_tx(self._pools, tenant_id) as db:
            row = await db.fetchrow(
                f"INSERT INTO panasa.agent_publications ({_COLUMNS.replace(', changed_at', '')})"  # noqa: S608 - _COLUMNS is a module constant; values bound
                " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $9) "
                f"ON CONFLICT (tenant_id, agent_id, version) DO NOTHING RETURNING {_COLUMNS}",
                tenant_id,
                agent_id,
                version,
                definition_hash,
                catalog_hash,
                role,
                pins,
                desired,
                actor,
            )
            if row is None:
                existing = await self._get(db, tenant_id, agent_id, version)
                if existing is None:
                    raise PublicationNotFoundError()
                if (existing.definition_hash, existing.catalog_hash, existing.role) != (
                    definition_hash,
                    catalog_hash,
                    role,
                ):
                    raise PublicationConflictError()
                return existing
            published = _row(row)
            await self._event(db, published, "published", None, desired, actor, reason)
            return published

    async def change(
        self,
        tenant_id: str,
        agent_id: str,
        version: int,
        *,
        expected_generation: int,
        actor: str,
        reason: str,
        desired: Desired | None = None,
        approved_orchestrators: Sequence[str] | None = None,
    ) -> Publication:
        """Change intent (``desired``) and/or the approved orchestrator pins, only if the row
        is still at ``expected_generation``. Raises ``StalePublicationError`` (nothing
        changed) or ``PublicationNotFoundError``."""
        if desired is not None and desired not in ("active", "inactive"):
            raise PublicationError("desired_invalid")
        pins = None if approved_orchestrators is None else _pins(approved_orchestrators)
        async with tenant_tx(self._pools, tenant_id) as db:
            before = await self._get(db, tenant_id, agent_id, version, lock=True)
            if before is None:
                raise PublicationNotFoundError()
            if before.generation != expected_generation:
                raise StalePublicationError()
            new_desired = before.desired if desired is None else desired
            new_pins = list(before.approved_orchestrators) if pins is None else pins
            row = await db.fetchrow(
                "UPDATE panasa.agent_publications SET desired = $5, approved_orchestrators = $6, "  # noqa: S608 - _COLUMNS is a module constant; values bound
                "generation = generation + 1, changed_by = $7 WHERE tenant_id = $1 AND "
                "agent_id = $2 AND version = $3 AND generation = $4 "
                f"RETURNING {_COLUMNS}",
                tenant_id,
                agent_id,
                version,
                expected_generation,
                new_desired,
                new_pins,
                actor,
            )
            if row is None:  # unreachable under the row lock; kept as a fail-safe
                raise StalePublicationError()
            after = _row(row)
            if new_desired != before.desired:
                await self._event(db, after, "desired", before.desired, new_desired, actor, reason)
            if new_pins != list(before.approved_orchestrators):
                await self._event(
                    db,
                    after,
                    "approved_orchestrators",
                    ",".join(before.approved_orchestrators),
                    ",".join(new_pins) or "-",
                    actor,
                    reason,
                )
            return after

    async def get(self, tenant_id: str, agent_id: str, version: int) -> Publication | None:
        async with tenant_tx(self._pools, tenant_id) as db:
            return await self._get(db, tenant_id, agent_id, version)

    async def events(self, tenant_id: str, agent_id: str) -> list[dict[str, Any]]:
        """The Factory's audit history of an agent's publications (oldest first)."""
        async with tenant_tx(self._pools, tenant_id) as db:
            rows = await db.fetch(
                "SELECT version, generation, change, old_value, new_value, actor, reason, at "
                "FROM panasa.agent_publication_events WHERE tenant_id = $1 AND agent_id = $2 "
                "ORDER BY event_id",
                tenant_id,
                agent_id,
            )
        return [dict(r) for r in rows]

    async def observed(self, tenant_id: str, agent_id: str, version: int) -> ObservedStatus | None:
        """What the tenant runtime last reported for a version (read by the Factory)."""
        async with tenant_tx(self._pools, tenant_id) as db:
            row = await db.fetchrow(
                "SELECT agent_id, version, generation, state, reason, instance_id, observed_at "
                "FROM panasa.agent_publication_status WHERE tenant_id = $1 AND agent_id = $2 "
                "AND version = $3",
                tenant_id,
                agent_id,
                version,
            )
        if row is None:
            return None
        return ObservedStatus(
            row["agent_id"],
            int(row["version"]),
            int(row["generation"]),
            row["state"],
            row["reason"],
            row["instance_id"],
            row["observed_at"],
        )

    # --- tenant runtime (reader) --------------------------------------------------------------

    async def desired_versions(self, tenant_id: str) -> list[Publication]:
        """Every published version of the tenant, active and inactive (the runtime serves the
        active ones and retires the rest)."""
        async with tenant_tx(self._pools, tenant_id) as db:
            rows = await db.fetch(
                f"SELECT {_COLUMNS} FROM panasa.agent_publications WHERE tenant_id = $1 "  # noqa: S608 - _COLUMNS is a module constant; values bound
                "ORDER BY agent_id, version",
                tenant_id,
            )
        return [_row(r) for r in rows]

    async def report(
        self,
        tenant_id: str,
        agent_id: str,
        version: int,
        *,
        generation: int,
        state: Observed,
        reason: str | None = None,
        instance_id: str | None = None,
    ) -> None:
        if state not in ("serving", "refused", "inactive"):
            raise PublicationError("state_invalid")
        async with tenant_tx(self._pools, tenant_id) as db:
            await db.execute(
                "INSERT INTO panasa.agent_publication_status (tenant_id, agent_id, version, "
                "generation, state, reason, instance_id) VALUES ($1, $2, $3, $4, $5, $6, $7) "
                "ON CONFLICT (tenant_id, agent_id, version) DO UPDATE SET "
                "generation = excluded.generation, state = excluded.state, "
                "reason = excluded.reason, instance_id = excluded.instance_id, "
                "observed_at = clock_timestamp()",
                tenant_id,
                agent_id,
                version,
                generation,
                state,
                (reason or None) and reason[:256],
                instance_id,
            )

    # --- internals -----------------------------------------------------------------------------

    @staticmethod
    async def _get(
        db: Any, tenant_id: str, agent_id: str, version: int, *, lock: bool = False
    ) -> Publication | None:
        row = await db.fetchrow(
            f"SELECT {_COLUMNS} FROM panasa.agent_publications WHERE tenant_id = $1 AND "  # noqa: S608 - _COLUMNS is a module constant; values bound
            "agent_id = $2 AND version = $3" + (" FOR UPDATE" if lock else ""),
            tenant_id,
            agent_id,
            version,
        )
        return None if row is None else _row(row)

    @staticmethod
    async def _event(
        db: Any,
        publication: Publication,
        change: str,
        old: str | None,
        new: str,
        actor: str,
        reason: str,
    ) -> None:
        await db.execute(
            "INSERT INTO panasa.agent_publication_events (tenant_id, agent_id, version, "
            "generation, change, old_value, new_value, actor, reason) "
            "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            publication.tenant_id,
            publication.agent_id,
            publication.version,
            publication.generation,
            change,
            old,
            new,
            actor,
            reason[:512],
        )


__all__ = [
    "Desired",
    "Observed",
    "ObservedStatus",
    "PgPublicationStore",
    "Publication",
    "PublicationConflictError",
    "PublicationError",
    "PublicationNotFoundError",
    "StalePublicationError",
]
