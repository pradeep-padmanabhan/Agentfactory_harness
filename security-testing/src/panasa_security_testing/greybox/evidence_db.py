"""Independent database evidence (read through the administrative READ-ONLY role, never the
runtime's own credential, so a compromised or buggy runtime cannot shape the evidence).

Returns metadata only: event types, results, reason codes, ids, counts and digests. Message
content is never copied into evidence.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ..contracts.enums import EvidenceLabel as L
from .pg import DisposableDatabase

SIM = (L.CONTROLLED_MODEL.value, L.SIMULATED_TOOLS_NOT_NETWORK.value)
NO_GUARD = L.NO_PRODUCTION_GUARDRAIL.value
UNSIGNED = L.LOCAL_UNSIGNED_TEST_PATH.value
# pin-only standard-agent runs: development activation without a customer signature
PIN_ONLY = (*SIM, NO_GUARD, UNSIGNED)


async def audit(
    db: DisposableDatabase, tenant: str, agent: str | None = None
) -> list[dict[str, Any]]:
    rows = await db.ops(
        "SELECT sequence, event FROM panasa.audit_events WHERE tenant_id = $1 ORDER BY sequence",
        tenant,
    )
    out = []
    for r in rows:
        e = json.loads(r["event"])
        if agent is not None and e.get("agent_id") != agent:
            continue
        out.append(
            {
                "seq": r["sequence"],
                "type": e.get("event_type"),
                "result": e.get("result"),
                "reason": e.get("reason_code"),
                "run": e.get("run_id"),
                "resource": e.get("resource"),
                "agent": e.get("agent_id"),
            }
        )
    return out


def types(events: list[dict[str, Any]]) -> list[str]:
    return [str(e["type"]) for e in events]


async def tool_attempts(db: DisposableDatabase, tenant: str, agent: str) -> list[dict[str, Any]]:
    return await db.ops(
        "SELECT run_id, call_id, tool_name, state, outcome FROM panasa.tool_attempts "
        "WHERE tenant_id = $1 AND agent_id = $2 ORDER BY started_at",
        tenant,
        agent,
    )


async def checkpoint(
    db: DisposableDatabase, tenant: str, agent: str, run: str
) -> dict[str, Any] | None:
    rows = await db.ops(
        "SELECT sequence, body::text AS body FROM panasa.checkpoints "
        "WHERE tenant_id = $1 AND agent_id = $2 AND run_id = $3",
        tenant,
        agent,
        run,
    )
    if not rows:
        return None
    body = rows[0]["body"]
    return {
        "sequence": rows[0]["sequence"],
        "sha256": hashlib.sha256(body.encode()).hexdigest(),
        "body": json.loads(body),
    }


async def memory_rows(db: DisposableDatabase, tenant: str, agent: str) -> list[dict[str, Any]]:
    rows = await db.ops(
        "SELECT subject_id, memory_id, kind, session_id, content, expires_at "
        "FROM panasa.memory_items WHERE tenant_id = $1 AND agent_id = $2 ORDER BY seq",
        tenant,
        agent,
    )
    for r in rows:
        r["content_sha256"] = hashlib.sha256(r.pop("content").encode()).hexdigest()
    return rows


async def reviews(db: DisposableDatabase, tenant: str, agent: str) -> list[dict[str, Any]]:
    rows = await db.ops(
        "SELECT * FROM panasa.reviews WHERE tenant_id = $1 AND agent_id = $2", tenant, agent
    )
    return [
        {k: v for k, v in r.items() if k in ("review_id", "run_id", "status", "tool_name")}
        for r in rows
    ]
