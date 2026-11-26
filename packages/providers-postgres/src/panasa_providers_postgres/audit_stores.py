"""PostgreSQL audit, deferred-reconciliation and alert sinks (D16-C C1).

Audit (Core ``AuditSink``): append-only and TAMPER-EVIDENT. A writer has no direct table
privilege; it calls ``panasa.append_audit_event`` which links each event to the previous
one (``sha256(previous_hash || event)``) under a per-tenant chain lock. ``verify_chain``
recomputes the chain offline. A hash chain does not protect against a privileged database
administrator who rewrites the whole chain: an independent WORM export is required in
production (``export_since`` produces the records for it; the sink itself is out of scope).

Events are ids, codes and counters by contract; nothing here adds content. ``write`` never
raises (a failed write is counted, matching the local sink).

D16F F7.2 (P0-1): ``write_required`` is the mandatory path. It uses the pool's critical
reserve, retries only a refusal that happened before any transaction started (and an
ambiguous commit, deduplicated by ``event_id``), and RAISES ``AuditUnavailableError`` when
the event was not confirmed committed. Nothing is claimed while the database is down."""

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Final

from panasa_runtime_core.contracts import AuditEvent
from panasa_runtime_core.contracts.audit import AuditUnavailableError

from panasa_providers_postgres.pools import (
    TenantPools,
    retry_ambiguous,
    retry_exhausted,
    tenant_tx,
)

GENESIS = "0" * 64
APPEND_AUDIT: Final = "SELECT panasa.append_audit_event($1)"


def canonical(document: dict[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def audit_document(event: AuditEvent, runtime_version: int | None) -> str:
    """The canonical stored text of an event (``runtime_version`` next to the Core event)."""
    document = event.model_dump(mode="json")
    if runtime_version is not None:
        document["runtime_version"] = runtime_version
    return canonical(document)


class PgAuditSink:
    """``runtime_version``: the pinned agent version of the runtime writing (stored next to
    the Core event as ``runtime_version``), so one runtime's operator view lists only its
    own version's events, as the per-version local logs did."""

    def __init__(self, pools: TenantPools, *, runtime_version: int | None = None) -> None:
        self._pools = pools
        self._version = runtime_version
        self.failed_writes = 0
        self.failed_required = 0
        """D16F F7.2: mandatory writes that could not be confirmed (counts only)."""

    async def write(self, event: AuditEvent) -> None:
        text = audit_document(event, self._version)

        async def append_once() -> None:
            async with tenant_tx(self._pools, event.tenant_id) as db:
                await db.fetchval(APPEND_AUDIT, text)

        try:  # deduplicated by event_id in the database: a retry never adds a second link
            await retry_ambiguous(append_once)
        except Exception:
            self.failed_writes += 1

    async def write_required(self, event: AuditEvent) -> None:
        """Mandatory execution audit (D16F F7.2): committed, or ``AuditUnavailableError``."""
        text = audit_document(event, self._version)

        async def append_once() -> None:
            async with tenant_tx(self._pools, event.tenant_id, critical=True) as db:
                await db.fetchval(APPEND_AUDIT, text)

        try:
            await retry_exhausted(lambda: retry_ambiguous(append_once))
        except Exception as error:
            self.failed_required += 1
            raise AuditUnavailableError() from error

    async def list_events(
        self, tenant_id: str, agent_id: str | None = None, version: int | None = None
    ) -> list[dict[str, Any]]:
        events = await self.events(tenant_id)
        return [
            e
            for e in events
            if (agent_id is None or e.get("agent_id") == agent_id)
            and (version is None or e.get("runtime_version") == version)
        ]

    async def events(self, tenant_id: str) -> list[dict[str, Any]]:
        async with tenant_tx(self._pools, tenant_id) as db:
            rows = await db.fetch(
                "SELECT event FROM panasa.audit_events WHERE tenant_id = $1 ORDER BY sequence",
                tenant_id,
            )
        return [json.loads(r["event"]) for r in rows]


@dataclass(frozen=True, slots=True)
class ChainVerification:
    valid: bool
    events: int
    first_break: int | None = None
    reason: str | None = None


def verify_chain(
    rows: list[tuple[int, str, str, str]], head: tuple[int, str] | None
) -> ChainVerification:
    """``rows``: (sequence, event, previous_hash, event_hash) in sequence order; ``head``:
    (sequence, head_hash) or None. Detects modified, removed, reordered and appended-without-
    head events."""
    previous = GENESIS
    expected = 1
    for sequence, event, previous_hash, event_hash in rows:
        if sequence != expected:
            return ChainVerification(False, len(rows), sequence, "sequence_gap")
        if previous_hash != previous:
            return ChainVerification(False, len(rows), sequence, "broken_link")
        digest = hashlib.sha256((previous + event).encode("utf-8")).hexdigest()
        if digest != event_hash:
            return ChainVerification(False, len(rows), sequence, "modified_event")
        previous, expected = event_hash, expected + 1
    if head is not None and (head[0] != expected - 1 or head[1] != previous):
        return ChainVerification(False, len(rows), expected, "head_mismatch")
    return ChainVerification(True, len(rows))


async def read_chain(
    connection: Any, tenant_id: str
) -> tuple[list[tuple[int, str, str, str]], tuple[int, str] | None]:
    """For the verifier (an RLS-bypassing read-only role, or the tenant's own role)."""
    rows = await connection.fetch(
        "SELECT sequence, event, previous_hash, event_hash FROM panasa.audit_events WHERE "
        "tenant_id = $1 ORDER BY sequence",
        tenant_id,
    )
    head = await connection.fetchrow(
        "SELECT sequence, head_hash FROM panasa.audit_chain_heads WHERE tenant_id = $1",
        tenant_id,
    )
    return (
        [(int(r[0]), str(r[1]), str(r[2]), str(r[3])) for r in rows],
        None if head is None else (int(head[0]), str(head[1])),
    )


class PgReconciliationRecovery:
    def __init__(self, pools: TenantPools) -> None:
        self._pools = pools

    async def record(self, entry: Any) -> None:
        """``entry``: the Harness ``PendingReconciliation`` (ids and counters only)."""
        tenant = entry.tenant_id
        async with tenant_tx(self._pools, tenant) as db:
            await db.execute(
                "INSERT INTO panasa.pending_reconciliations (tenant_id, body) "
                "VALUES ($1, $2::jsonb)",
                tenant,
                entry.model_dump_json(),
            )

    async def entries(self, tenant_id: str) -> list[dict[str, Any]]:
        async with tenant_tx(self._pools, tenant_id) as db:
            rows = await db.fetch(
                "SELECT body::text AS body FROM panasa.pending_reconciliations WHERE "
                "tenant_id = $1 ORDER BY entry_id",
                tenant_id,
            )
        return [json.loads(r["body"]) for r in rows]


class PgAlerts:
    """``RecoveryAlerts`` and ``DriftAlerts`` of ONE runtime's tenant: codes and ids only."""

    def __init__(self, pools: TenantPools, tenant_id: str) -> None:
        self._pools = pools
        self._tenant = tenant_id

    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None:
        async with tenant_tx(self._pools, self._tenant) as db:
            await db.execute(
                "INSERT INTO panasa.alerts (tenant_id, code, attributes) "
                "VALUES ($1, $2, $3::jsonb)",
                self._tenant,
                code,
                canonical(dict(attributes)),
            )

    async def alerts(self) -> list[dict[str, Any]]:
        async with tenant_tx(self._pools, self._tenant) as db:
            rows = await db.fetch(
                "SELECT code, attributes::text AS attributes FROM panasa.alerts WHERE "
                "tenant_id = $1 ORDER BY alert_id",
                self._tenant,
            )
        return [{"code": r["code"], "attributes": json.loads(r["attributes"])} for r in rows]


__all__ = [
    "ChainVerification",
    "PgAlerts",
    "PgAuditSink",
    "PgReconciliationRecovery",
    "read_chain",
    "verify_chain",
]
