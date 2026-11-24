"""PostgreSQL delegation and orchestration stores (D16-C C1).

Same semantics as the local stores (the specification):

* ``PgNonceCache``: single-use nonces per tenant (primary-key insert; expired ones purged).
* ``PgDelegationLedger``: delegation idempotency per (tenant, exact audience pin, key);
  concurrent ``begin`` has one NEW winner; ``abandon_stale`` settles once.
* ``PgAgentRegistry``: admin-approved agent versions (exact hash).
* ``PgTreeBudgetLedger``: the shared run-tree budget. The tree row is LOCKED for every
  reservation, reconciliation and clock change, so concurrent reservations from separate
  processes never over-commit; idempotent per delegation key; reconciled once.
* ``PgSpecialistWaitStore``: owner-only waits; settle once, claim once; EXPIRED latched.
* ``PgRoundRobinCursor``: rotation per orchestrator, idempotent per run.

Arithmetic is Core's (``plan_slices``, ``apply_reservation``, ``apply_reconciliation``)."""

import hmac
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

import asyncpg
from panasa_runtime_core.config import AgentDefinitionSource, SpecialistRecord
from panasa_runtime_core.contracts import SecurityContext, utc_now
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.contracts.delegation import (
    DelegationResult,
    DelegationUsage,
    EnvelopeSlice,
    LedgerBegin,
    LedgerOutcome,
)
from panasa_runtime_core.contracts.lineage import SpecialistPin
from panasa_runtime_core.contracts.run_tree import (
    ReconcileState,
    SliceOutcome,
    SliceReconciliation,
    SliceRecord,
    SliceRequest,
    TreeBudget,
    apply_reconciliation,
    apply_reservation,
    apply_resume_clock,
    apply_suspend_clock,
    plan_slices,
)
from panasa_runtime_core.contracts.specialist_wait import (
    SpecialistWait,
    SpecialistWaitStatus,
    ensure_wait_owner,
)
from panasa_runtime_core.errors import AuthorizationError

from panasa_providers_postgres.pools import (
    TenantPools,
    UnknownTenantError,
    retry_ambiguous,
    tenant_tx,
)

_Clock = Callable[[], datetime]


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _pin(audience: SpecialistPin) -> tuple[str, int, str]:
    return (audience.agent_id, audience.version, audience.definition_hash)


# --- delegation --------------------------------------------------------------------------


class PgNonceCache:
    def __init__(self, pools: TenantPools, clock: _Clock = utc_now) -> None:
        self._pools = pools
        self._clock = clock

    async def remember(self, tenant_id: str, nonce: str, until: datetime) -> bool:
        """First use wins. The winning call records its operation token, so ITS retry after
        an ambiguous commit is accepted; every replay (another call) is refused."""
        token = uuid.uuid4().hex

        async def remember_once() -> bool:
            async with tenant_tx(self._pools, tenant_id) as db:
                await db.execute(
                    "DELETE FROM panasa.delegation_nonces WHERE tenant_id = $1 AND "
                    "valid_until < $2",
                    tenant_id,
                    _utc(self._clock()),
                )
                inserted = await db.fetchval(
                    "INSERT INTO panasa.delegation_nonces (tenant_id, nonce, valid_until, "
                    "claim_token) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING 1",
                    tenant_id,
                    nonce,
                    _utc(until),
                    token,
                )
                if inserted is not None:
                    return True
                owner = await db.fetchval(
                    "SELECT claim_token FROM panasa.delegation_nonces WHERE tenant_id = $1 AND "
                    "nonce = $2",
                    tenant_id,
                    nonce,
                )
                return bool(owner == token)

        return await retry_ambiguous(remember_once)


_LEDGER_KEY = (
    "tenant_id = $1 AND agent_id = $2 AND version = $3 AND definition_hash = $4 "
    "AND delegation_key = $5"
)


class PgDelegationLedger:
    def __init__(self, pools: TenantPools, clock: _Clock = utc_now) -> None:
        self._pools = pools
        self._clock = clock

    async def begin(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        request_digest: str,
        origin: str,
    ) -> LedgerBegin:
        key = (tenant_id, *_pin(audience), delegation_key)
        async with tenant_tx(self._pools, tenant_id) as db:
            inserted = await db.fetchval(
                "INSERT INTO panasa.delegation_ledger (tenant_id, agent_id, version, "
                "definition_hash, delegation_key, request_digest, origin, began_at) VALUES "
                "($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING RETURNING 1",
                *key,
                request_digest,
                origin,
                _utc(self._clock()),
            )
            if inserted is not None:
                return LedgerBegin(outcome=LedgerOutcome.NEW)
            row = await db.fetchrow(
                "SELECT request_digest, origin, result::text AS result FROM "  # noqa: S608 - _LEDGER_KEY is a fixed WHERE clause; values bound
                f"panasa.delegation_ledger WHERE {_LEDGER_KEY}",
                *key,
            )
        if (row["request_digest"], row["origin"]) != (request_digest, origin):
            return LedgerBegin(outcome=LedgerOutcome.CONFLICT)
        result = DelegationResult.model_validate_json(row["result"]) if row["result"] else None
        return LedgerBegin(outcome=LedgerOutcome.DUPLICATE, result=result)

    async def record(
        self, tenant_id: str, audience: SpecialistPin, result: DelegationResult
    ) -> None:
        key = (tenant_id, *_pin(audience), result.delegation_key)
        async with tenant_tx(self._pools, tenant_id) as db:
            updated = await db.fetchval(
                f"UPDATE panasa.delegation_ledger SET result = $6::jsonb WHERE {_LEDGER_KEY} "  # noqa: S608 - _LEDGER_KEY is a fixed WHERE clause; values bound
                "RETURNING 1",
                *key,
                result.model_dump_json(),
            )
        if updated is None:
            raise LookupError("unknown delegation")

    async def lookup(
        self, tenant_id: str, audience: SpecialistPin, delegation_key: str, origin: str
    ) -> DelegationResult | None:
        key = (tenant_id, *_pin(audience), delegation_key)
        try:
            async with tenant_tx(self._pools, tenant_id) as db:
                row = await db.fetchrow(
                    "SELECT origin, result::text AS result FROM panasa.delegation_ledger "  # noqa: S608 - _LEDGER_KEY is a fixed WHERE clause; values bound
                    f"WHERE {_LEDGER_KEY}",
                    *key,
                )
        except UnknownTenantError:
            return None
        if row is None or row["origin"] != origin or not row["result"]:
            return None
        return DelegationResult.model_validate_json(row["result"])

    async def abandon_stale(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        origin: str,
        began_before: datetime,
        result: DelegationResult,
    ) -> DelegationResult | None:
        key = (tenant_id, *_pin(audience), delegation_key)
        async with tenant_tx(self._pools, tenant_id) as db:
            row = await db.fetchrow(
                "SELECT origin, began_at, result::text AS result FROM panasa.delegation_ledger "  # noqa: S608 - _LEDGER_KEY is a fixed WHERE clause; values bound
                f"WHERE {_LEDGER_KEY} FOR UPDATE",
                *key,
            )
            if row is None or not hmac.compare_digest(row["origin"], origin):
                return None
            if row["result"]:
                return DelegationResult.model_validate_json(row["result"])
            if row["began_at"] >= _utc(began_before):
                return None  # still inside its lease
            await db.execute(
                f"UPDATE panasa.delegation_ledger SET result = $6::jsonb WHERE {_LEDGER_KEY}",  # noqa: S608 - _LEDGER_KEY is a fixed WHERE clause; values bound
                *key,
                result.model_dump_json(),
            )
            return result


class PgAgentRegistry:
    """Admin-approved agent versions (``SpecialistPinResolver``). ``approve``/``revoke`` need
    the Factory credential; runtimes can only resolve."""

    def __init__(self, pools: TenantPools, definitions: AgentDefinitionSource | None = None):
        self._pools = pools
        self._definitions = definitions

    async def approve(self, tenant_id: str, agent_id: str, version: int) -> SpecialistRecord:
        if self._definitions is None:
            raise RuntimeError("approval needs the definition store")
        artifact = await self._definitions.load(
            AgentIdentity(tenant_id=tenant_id, agent_id=agent_id), version
        )
        record = SpecialistRecord(
            tenant_id=artifact.tenant_id,
            agent_id=artifact.agent_id,
            version=artifact.version,
            definition_hash=artifact.definition_hash,
            approved=True,
        )
        async with tenant_tx(self._pools, tenant_id) as db:
            await db.execute(
                "INSERT INTO panasa.approved_agents (tenant_id, agent_id, version, "
                "definition_hash, approved) VALUES ($1, $2, $3, $4, true) ON CONFLICT "
                "(tenant_id, agent_id, version) DO UPDATE SET definition_hash = "
                "excluded.definition_hash, approved = true",
                record.tenant_id,
                record.agent_id,
                record.version,
                record.definition_hash,
            )
        return record

    async def revoke(self, tenant_id: str, agent_id: str, version: int) -> None:
        async with tenant_tx(self._pools, tenant_id) as db:
            await db.execute(
                "UPDATE panasa.approved_agents SET approved = false WHERE tenant_id = $1 AND "
                "agent_id = $2 AND version = $3",
                tenant_id,
                agent_id,
                version,
            )

    async def resolve_specialist_pin(
        self, tenant_id: str, agent_id: str, version: int
    ) -> SpecialistRecord | None:
        try:
            async with tenant_tx(self._pools, tenant_id) as db:
                row = await db.fetchrow(
                    "SELECT definition_hash, approved FROM panasa.approved_agents WHERE "
                    "tenant_id = $1 AND agent_id = $2 AND version = $3",
                    tenant_id,
                    agent_id,
                    version,
                )
        except UnknownTenantError:
            return None
        if row is None:
            return None
        return SpecialistRecord(
            tenant_id=tenant_id,
            agent_id=agent_id,
            version=version,
            definition_hash=row["definition_hash"],
            approved=bool(row["approved"]),
        )


# --- run-tree budget ---------------------------------------------------------------------


class PgTreeBudgetLedger:
    def __init__(self, pools: TenantPools) -> None:
        self._pools = pools

    @staticmethod
    async def _lock_tree(db: Any, tenant_id: str, root_run_id: str) -> TreeBudget:
        remaining = await db.fetchval(
            "SELECT remaining::text FROM panasa.run_trees WHERE tenant_id = $1 AND "
            "root_run_id = $2 FOR UPDATE",
            tenant_id,
            root_run_id,
        )
        if remaining is None:
            raise LookupError("unknown run tree")
        return TreeBudget.model_validate_json(remaining)

    @staticmethod
    async def _store(db: Any, tenant_id: str, root_run_id: str, budget: TreeBudget) -> None:
        await db.execute(
            "UPDATE panasa.run_trees SET remaining = $3::jsonb WHERE tenant_id = $1 AND "
            "root_run_id = $2",
            tenant_id,
            root_run_id,
            budget.model_dump_json(),
        )

    async def open_tree(self, tenant_id: str, root_run_id: str, budget: TreeBudget) -> None:
        body = budget.model_dump_json()
        async with tenant_tx(self._pools, tenant_id) as db:
            await db.execute(
                "INSERT INTO panasa.run_trees (tenant_id, root_run_id, budget, remaining) "
                "VALUES ($1, $2, $3::jsonb, $3::jsonb) ON CONFLICT DO NOTHING",
                tenant_id,
                root_run_id,
                body,
            )
            existing = await db.fetchval(
                "SELECT budget::text FROM panasa.run_trees WHERE tenant_id = $1 AND "
                "root_run_id = $2",
                tenant_id,
                root_run_id,
            )
        if TreeBudget.model_validate_json(existing) != budget:
            raise ValueError("a different budget is already open for this tree")

    async def reserve(
        self, tenant_id: str, root_run_id: str, requests: Sequence[SliceRequest], now: datetime
    ) -> SliceOutcome:
        keys = [r.delegation_key for r in requests]
        async with tenant_tx(self._pools, tenant_id) as db:
            remaining = await self._lock_tree(db, tenant_id, root_run_id)
            rows = await db.fetch(
                "SELECT delegation_key, slice::text AS slice FROM panasa.run_tree_slices WHERE "
                "tenant_id = $1 AND root_run_id = $2 AND delegation_key = ANY($3::text[])",
                tenant_id,
                root_run_id,
                keys,
            )
            known = {
                r["delegation_key"]: EnvelopeSlice.model_validate_json(r["slice"]) for r in rows
            }
            if len(known) == len(keys):
                return SliceOutcome(slices=tuple(known[k] for k in keys))
            if known:
                raise ValueError("a batch is either wholly new or a wholly repeated reservation")
            outcome = plan_slices(remaining, requests, now)
            if outcome.refused is not None:
                return outcome
            await db.executemany(
                "INSERT INTO panasa.run_tree_slices (tenant_id, root_run_id, delegation_key, "
                "slice) VALUES ($1, $2, $3, $4::jsonb)",
                [
                    (tenant_id, root_run_id, key, piece.model_dump_json())
                    for key, piece in zip(keys, outcome.slices, strict=True)
                ],
            )
            await self._store(
                db, tenant_id, root_run_id, apply_reservation(remaining, outcome.slices)
            )
            return outcome

    async def reconcile(
        self, tenant_id: str, root_run_id: str, delegation_key: str, usage: DelegationUsage
    ) -> SliceReconciliation:
        async with tenant_tx(self._pools, tenant_id) as db:
            remaining = await self._lock_tree(db, tenant_id, root_run_id)
            row = await db.fetchrow(
                "SELECT slice::text AS slice, reconciled::text AS reconciled FROM "
                "panasa.run_tree_slices WHERE tenant_id = $1 AND root_run_id = $2 AND "
                "delegation_key = $3",
                tenant_id,
                root_run_id,
                delegation_key,
            )
            if row is None:
                raise LookupError("unknown delegation")
            if row["reconciled"] is not None:
                done = SliceReconciliation.model_validate_json(row["reconciled"])
                return done.model_copy(update={"state": ReconcileState.ALREADY_APPLIED})
            updated, over = apply_reconciliation(
                remaining, EnvelopeSlice.model_validate_json(row["slice"]), usage
            )
            result = SliceReconciliation(
                state=ReconcileState.APPLIED, charged=usage, over_slice=over
            )
            await self._store(db, tenant_id, root_run_id, updated)
            await db.execute(
                "UPDATE panasa.run_tree_slices SET reconciled = $4::jsonb WHERE tenant_id = $1 "
                "AND root_run_id = $2 AND delegation_key = $3",
                tenant_id,
                root_run_id,
                delegation_key,
                result.model_dump_json(),
            )
            return result

    async def remaining(self, tenant_id: str, root_run_id: str) -> TreeBudget:
        async with tenant_tx(self._pools, tenant_id) as db:
            body = await db.fetchval(
                "SELECT remaining::text FROM panasa.run_trees WHERE tenant_id = $1 AND "
                "root_run_id = $2",
                tenant_id,
                root_run_id,
            )
        if body is None:
            raise LookupError("unknown run tree")
        return TreeBudget.model_validate_json(body)

    async def lookup_slice(
        self, tenant_id: str, root_run_id: str, delegation_key: str
    ) -> SliceRecord | None:
        async with tenant_tx(self._pools, tenant_id) as db:
            row = await db.fetchrow(
                "SELECT slice::text AS slice, reconciled::text AS reconciled FROM "
                "panasa.run_tree_slices WHERE tenant_id = $1 AND root_run_id = $2 AND "
                "delegation_key = $3",
                tenant_id,
                root_run_id,
                delegation_key,
            )
        if row is None:
            return None
        return SliceRecord(
            slice=EnvelopeSlice.model_validate_json(row["slice"]),
            reconciliation=None
            if row["reconciled"] is None
            else SliceReconciliation.model_validate_json(row["reconciled"]),
        )

    async def _clock(
        self, tenant_id: str, root_run_id: str, change: Callable[[TreeBudget], TreeBudget]
    ) -> TreeBudget:
        async with tenant_tx(self._pools, tenant_id) as db:
            current = await self._lock_tree(db, tenant_id, root_run_id)
            updated = change(current)
            if updated != current:
                await self._store(db, tenant_id, root_run_id, updated)
            return updated

    async def suspend_clock(self, tenant_id: str, root_run_id: str, now: datetime) -> TreeBudget:
        return await self._clock(tenant_id, root_run_id, lambda b: apply_suspend_clock(b, now))

    async def resume_clock(self, tenant_id: str, root_run_id: str, now: datetime) -> TreeBudget:
        return await self._clock(tenant_id, root_run_id, lambda b: apply_resume_clock(b, now))


# --- specialist waits --------------------------------------------------------------------


class PgSpecialistWaitStore:
    def __init__(self, pools: TenantPools, clock: _Clock = utc_now) -> None:
        self._pools = pools
        self._clock = clock

    async def open_wait(self, wait: SpecialistWait, security_context: SecurityContext) -> None:
        ensure_wait_owner(wait, security_context, wait.run_id)
        now = self._clock()
        async with tenant_tx(self._pools, wait.tenant_id) as db:
            # Serialise waits of one run: lock any existing rows of the run first.
            rows = await db.fetch(
                "SELECT wait_id, body::text AS body FROM panasa.specialist_waits WHERE "
                "tenant_id = $1 AND agent_id = $2 AND run_id = $3 FOR UPDATE",
                wait.tenant_id,
                wait.agent_id,
                wait.run_id,
            )
            for row in rows:
                other = SpecialistWait.model_validate_json(row["body"])
                if row["wait_id"] == wait.wait_id:
                    if other != wait:
                        raise ValueError("a different wait already uses this id")
                    return
                if other.effective_status(now) is SpecialistWaitStatus.OPEN:
                    raise ValueError("this run already has an open specialist wait")
            try:
                await db.execute(
                    "INSERT INTO panasa.specialist_waits (tenant_id, agent_id, wait_id, run_id, "
                    "body) VALUES ($1, $2, $3, $4, $5::jsonb)",
                    wait.tenant_id,
                    wait.agent_id,
                    wait.wait_id,
                    wait.run_id,
                    wait.model_dump_json(),
                )
            except asyncpg.UniqueViolationError:
                raise ValueError("a different wait already uses this id") from None

    async def run_id_of(self, wait_id: str, tenant_id: str, agent_id: str) -> str | None:
        try:
            async with tenant_tx(self._pools, tenant_id) as db:
                run_id = await db.fetchval(
                    "SELECT run_id FROM panasa.specialist_waits WHERE tenant_id = $1 AND "
                    "agent_id = $2 AND wait_id = $3",
                    tenant_id,
                    agent_id,
                    wait_id,
                )
        except UnknownTenantError:
            return None
        return None if run_id is None else str(run_id)

    async def _owned(
        self, db: Any, wait_id: str, run_id: str, sc: SecurityContext
    ) -> SpecialistWait:
        body = await db.fetchval(
            "SELECT body::text FROM panasa.specialist_waits WHERE tenant_id = $1 AND "
            "wait_id = $2 FOR UPDATE",
            sc.tenant_id,
            wait_id,
        )
        if body is None:
            raise LookupError("unknown wait")
        wait = SpecialistWait.model_validate_json(body)
        try:
            ensure_wait_owner(wait, sc, run_id)
        except AuthorizationError:
            raise LookupError("unknown wait") from None  # no existence oracle
        status = wait.effective_status(self._clock())
        if status is not wait.status:  # latch EXPIRED
            wait = wait.model_copy(update={"status": status})
            await self._save(db, sc.tenant_id, wait_id, wait)
        return wait

    @staticmethod
    async def _save(db: Any, tenant_id: str, wait_id: str, wait: SpecialistWait) -> None:
        await db.execute(
            "UPDATE panasa.specialist_waits SET body = $3::jsonb WHERE tenant_id = $1 AND "
            "wait_id = $2",
            tenant_id,
            wait_id,
            wait.model_dump_json(),
        )

    async def get_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> SpecialistWait:
        try:
            async with tenant_tx(self._pools, security_context.tenant_id) as db:
                return await self._owned(db, wait_id, run_id, security_context)
        except UnknownTenantError:
            raise LookupError("unknown wait") from None

    async def _transition(
        self,
        wait_id: str,
        run_id: str,
        sc: SecurityContext,
        allowed: Callable[[SpecialistWait], bool],
        update: Callable[[], dict[str, object]],
    ) -> bool:
        try:
            async with tenant_tx(self._pools, sc.tenant_id) as db:
                wait = await self._owned(db, wait_id, run_id, sc)
                if not allowed(wait):
                    return False
                changed = SpecialistWait.model_validate({**wait.model_dump(), **update()})
                await self._save(db, sc.tenant_id, wait_id, changed)
                return True
        except UnknownTenantError:
            raise LookupError("unknown wait") from None

    async def settle_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        return await self._transition(
            wait_id,
            run_id,
            security_context,
            lambda w: w.status is SpecialistWaitStatus.OPEN,
            lambda: {"status": SpecialistWaitStatus.SETTLED, "settled_at": self._clock()},
        )

    async def claim_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        return await self._transition(
            wait_id,
            run_id,
            security_context,
            lambda w: w.status is SpecialistWaitStatus.SETTLED and not w.claimed,
            lambda: {"claimed": True},
        )

    async def cancel_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        return await self._transition(
            wait_id,
            run_id,
            security_context,
            lambda w: w.status is SpecialistWaitStatus.OPEN,
            lambda: {"status": SpecialistWaitStatus.CANCELLED},
        )


class PgRoundRobinCursor:
    def __init__(self, pools: TenantPools) -> None:
        self._pools = pools

    async def advance(self, tenant_id: str, agent_id: str, run_id: str, size: int) -> int:
        if size < 1:
            raise ValueError("size must be positive")
        async with tenant_tx(self._pools, tenant_id) as db:
            await db.execute(
                "INSERT INTO panasa.round_robin_cursors (tenant_id, agent_id, next_position) "
                "VALUES ($1, $2, 0) ON CONFLICT DO NOTHING",
                tenant_id,
                agent_id,
            )
            position = await db.fetchval(
                "SELECT next_position FROM panasa.round_robin_cursors WHERE tenant_id = $1 AND "
                "agent_id = $2 FOR UPDATE",
                tenant_id,
                agent_id,
            )
            known = await db.fetchval(
                "SELECT position FROM panasa.round_robin_runs WHERE tenant_id = $1 AND "
                "agent_id = $2 AND run_id = $3",
                tenant_id,
                agent_id,
                run_id,
            )
            if known is not None:
                return int(known) % size
            await db.execute(
                "UPDATE panasa.round_robin_cursors SET next_position = $3 WHERE tenant_id = $1 "
                "AND agent_id = $2",
                tenant_id,
                agent_id,
                int(position) + 1,
            )
            await db.execute(
                "INSERT INTO panasa.round_robin_runs (tenant_id, agent_id, run_id, position) "
                "VALUES ($1, $2, $3, $4)",
                tenant_id,
                agent_id,
                run_id,
                int(position),
            )
            return int(position) % size


__all__ = [
    "PgAgentRegistry",
    "PgDelegationLedger",
    "PgNonceCache",
    "PgRoundRobinCursor",
    "PgSpecialistWaitStore",
    "PgTreeBudgetLedger",
]
