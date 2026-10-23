"""Tool execution journal and reconciliation items (D16-C recovery review).

**Write-ahead attempts.** The Harness records an attempt BEFORE it executes a tool call and
finishes it afterwards. ``begin`` succeeds for exactly one caller per (run, call): a second
attempt for the same call (a recovery re-entry, a racing duplicate) is refused, so a tool is
never executed twice by the platform. The winning call's operation token makes its own
retry after an ambiguous commit succeed.

**Unknown outcomes.** A runtime can die after the external effect happened and before the
attempt was finished. That outcome is UNKNOWN: exactly-once external execution is NOT
claimed. The reconciliation sweep turns such attempts (and approved reviews whose resume
claim never reached the tool) into reconciliation items for a human to resolve; nothing
is executed again automatically.

Every row is tenant-bound by row-level security through the runtime's own credential.
"""

import hashlib
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal

from panasa_runtime_core.contracts import SecurityContext, ToolCall, ToolOutcome
from panasa_runtime_core.contracts.tools import tool_call_digest

from panasa_providers_postgres.pools import TenantPools, retry_ambiguous, tenant_tx

Resolution = Literal["executed", "not_executed", "dismissed"]
RESOLUTIONS: Final = ("executed", "not_executed", "dismissed")


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _item_id(kind: str, run_id: str, key: str) -> str:
    digest = hashlib.sha256(f"{kind}|{run_id}|{key}".encode()).hexdigest()[:24]
    return f"RCN-{digest}"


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
        }


class PgToolJournal:
    production_ready = True

    def __init__(self, pools: TenantPools) -> None:
        self._pools = pools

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
                    "tool_name, call_digest, claim_token, state, started_at) VALUES "
                    "($1, $2, $3, $4, $5, $6, $7, 'started', $8) ON CONFLICT DO NOTHING "
                    "RETURNING 1",
                    tenant,
                    agent,
                    run_id,
                    call.call_id,
                    call.tool_name,
                    tool_call_digest(call),
                    token,
                    _utc(at),
                )
                if inserted is not None:
                    return True
                owner = await db.fetchval(
                    "SELECT claim_token FROM panasa.tool_attempts WHERE tenant_id = $1 AND "
                    "agent_id = $2 AND run_id = $3 AND call_id = $4",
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
            async with tenant_tx(self._pools, tenant) as db:
                await db.execute(
                    "UPDATE panasa.tool_attempts SET state = 'finished', outcome = $5, "
                    "finished_at = $6 WHERE tenant_id = $1 AND agent_id = $2 AND run_id = $3 "
                    "AND call_id = $4 AND state = 'started'",
                    tenant,
                    agent,
                    run_id,
                    call_id,
                    outcome.value,
                    _utc(at),
                )

        await retry_ambiguous(finish_once)


class PgReconciliation:
    """Detection (the sweep) and human resolution of unknown outcomes."""

    production_ready = True

    def __init__(self, pools: TenantPools, tenant_id: str, agent_id: str) -> None:
        self._pools = pools
        self._tenant = tenant_id
        self._agent = agent_id

    async def detect(self, started_before: datetime, now: datetime) -> list[ReconciliationItem]:
        """Open an item (idempotently) for every attempt that started before
        ``started_before`` and never finished, and every APPROVED review claimed before it
        whose call never reached an attempt. Returns the items opened by THIS call."""
        opened: list[ReconciliationItem] = []
        async with tenant_tx(self._pools, self._tenant) as db:
            attempts = await db.fetch(
                "SELECT run_id, call_id, tool_name FROM panasa.tool_attempts WHERE "
                "tenant_id = $1 AND agent_id = $2 AND state = 'started' AND started_at < $3",
                self._tenant,
                self._agent,
                _utc(started_before),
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
            candidates = [
                ("tool_outcome_unknown", r["run_id"], r["call_id"], None, r["tool_name"])
                for r in attempts
            ] + [
                ("approved_resume_interrupted", r["run_id"], None, r["review_id"], r["tool_name"])
                for r in claims
            ]
            for kind, run_id, call_id, review_id, tool in candidates:
                item_id = _item_id(kind, run_id, call_id or review_id or "")
                inserted = await db.fetchval(
                    "INSERT INTO panasa.reconciliation_items (tenant_id, agent_id, item_id, "
                    "kind, run_id, call_id, review_id, tool_name, detected_at) VALUES "
                    "($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING RETURNING 1",
                    self._tenant,
                    self._agent,
                    item_id,
                    kind,
                    run_id,
                    call_id,
                    review_id,
                    tool,
                    _utc(now),
                )
                if inserted is not None:
                    opened.append(
                        ReconciliationItem(
                            item_id, kind, run_id, call_id, review_id, tool, now, None, None, None
                        )
                    )
        return opened

    async def items(self) -> list[ReconciliationItem]:
        async with tenant_tx(self._pools, self._tenant) as db:
            rows = await db.fetch(
                "SELECT item_id, kind, run_id, call_id, review_id, tool_name, detected_at, "
                "resolution, resolved_by, resolved_at FROM panasa.reconciliation_items WHERE "
                "tenant_id = $1 AND agent_id = $2 ORDER BY detected_at, item_id",
                self._tenant,
                self._agent,
            )
        return [ReconciliationItem(*r.values()) for r in rows]

    async def resolve(
        self, item_id: str, resolution: Resolution, resolved_by: str, at: datetime
    ) -> bool:
        """Record a human's resolution once. False: unknown, or already resolved."""
        if resolution not in RESOLUTIONS:
            raise ValueError("unknown resolution")
        async with tenant_tx(self._pools, self._tenant) as db:
            updated = await db.fetchval(
                "UPDATE panasa.reconciliation_items SET resolution = $4, resolved_by = $5, "
                "resolved_at = $6 WHERE tenant_id = $1 AND agent_id = $2 AND item_id = $3 AND "
                "resolution IS NULL RETURNING 1",
                self._tenant,
                self._agent,
                item_id,
                resolution,
                resolved_by,
                _utc(at),
            )
        return updated is not None


__all__ = [
    "RESOLUTIONS",
    "PgReconciliation",
    "PgToolJournal",
    "ReconciliationItem",
    "Resolution",
]
