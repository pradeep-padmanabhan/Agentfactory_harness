"""READ-ONLY assessment of reconciliation items that carry no recorded agent version (D16-C,
ACT-1 follow-up, 2026-11-08). It writes nothing: every query runs in one READ ONLY
transaction, as the tenant's own FACTORY login (row-level security limits it to that tenant).

Items opened before migration 0020 have no ``agent_version``. Whether one could ever be
backfilled depends on whether its tenant, agent, run, tool and version can be verified
UNIQUELY from records written by INDEPENDENT parties:

* runtime-written: the ``runtime_version`` on the item's ``reconciliation.opened`` audit
  event (hash-chained, but it is the version of the runtime that OPENED the item, which can
  be a later one than the runtime that ran the call), and the version on a linked review;
* Factory-written: the version of the Factory-started run (``playground_runs``), and the set
  of versions with a successful deployment before the attempt started (``deployments``).

Categories (no category authorises a write; a backfill needs its own approval):

``verified``                 every source that exists agrees on ONE version, at least one
                             runtime-written AND one Factory-written source exist, the
                             identity (tenant, agent, run, call, tool) is consistent, and
                             the stored definition of that version verifies.
``single_source``            one version, but only one kind of source: not independent.
``conflicting``              sources disagree: never backfillable.
``no_evidence``              no source at all.
``identity_unverified``      the attempt or review the item names is missing or disagrees.
``definition_unverifiable``  one independently confirmed version, but no stored definition
                             of it, or one that fails its integrity check.
"""

import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Final

from panasa_runtime_core.config.artifact import DefinitionArtifact
from panasa_runtime_core.config.integrity import hashes_equal

CATEGORIES: Final = (
    "verified",
    "single_source",
    "conflicting",
    "no_evidence",
    "identity_unverified",
    "definition_unverifiable",
)


@dataclass(frozen=True, slots=True)
class ItemAssessment:
    item_id: str
    agent_id: str
    kind: str
    run_id: str
    open: bool
    category: str
    version: int | None
    sources: dict[str, list[int]] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class TenantAssessment:
    tenant_id: str
    schema_has_versions: bool
    items: list[ItemAssessment]

    @property
    def summary(self) -> dict[str, dict[str, int]]:
        counts: dict[str, Counter[str]] = {"open": Counter(), "resolved": Counter()}
        for item in self.items:
            counts["open" if item.open else "resolved"][item.category] += 1
        return {state: {c: counts[state][c] for c in CATEGORIES} for state in counts}

    @property
    def unresolved_without_version(self) -> int:
        """The 0019 activation pre-check: must be 0 (such items could never be resolved)."""
        return sum(1 for item in self.items if item.open)

    def as_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "schema_has_versions": self.schema_has_versions,
            "unresolved_without_version": self.unresolved_without_version,
            "summary": self.summary,
            "items": [asdict(i) for i in self.items],
        }


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


async def _definition_verifies(db: Any, tenant: str, agent: str, version: int) -> bool:
    stored = await db.fetchrow(
        "SELECT artifact, definition_hash FROM panasa.agent_versions WHERE tenant_id = $1 "
        "AND agent_id = $2 AND version = $3",
        tenant,
        agent,
        version,
    )
    if stored is None:
        return False
    try:
        artifact = DefinitionArtifact.model_validate_json(stored["artifact"])
    except ValueError:
        return False
    return (artifact.tenant_id, artifact.agent_id, artifact.version) == (
        tenant,
        agent,
        version,
    ) and hashes_equal(artifact.definition_hash, str(stored["definition_hash"]))


async def _assess_item(
    db: Any, tenant: str, row: Any, opened_versions: dict[str, set[int]]
) -> ItemAssessment:
    agent, run_id, call_id = row["agent_id"], row["run_id"], row["call_id"]
    reasons: list[str] = []
    sources: dict[str, set[int]] = {
        "audit_opened_runtime_version": opened_versions.get(row["item_id"], set()),
        "review_version": set(),
        "factory_run_version": set(),
        "factory_deployed_versions": set(),
    }
    attempt = None
    if call_id is not None:
        attempt = await db.fetchrow(
            "SELECT tool_name, started_at FROM panasa.tool_attempts WHERE tenant_id = $1 AND "
            "agent_id = $2 AND run_id = $3 AND call_id = $4",
            tenant,
            agent,
            run_id,
            call_id,
        )
        if attempt is None and row["review_id"] is None:
            reasons.append("attempt_missing")
        elif attempt is not None and row["tool_name"] not in (None, attempt["tool_name"]):
            reasons.append("tool_mismatch")
    if row["review_id"] is not None:
        review = await db.fetchrow(
            "SELECT run_id, tool_name, agent_version FROM panasa.reviews WHERE tenant_id = $1 "
            "AND agent_id = $2 AND review_id = $3",
            tenant,
            agent,
            row["review_id"],
        )
        if review is None or review["run_id"] != run_id:
            reasons.append("review_missing_or_other_run")
        elif review["agent_version"] is not None:
            sources["review_version"].add(int(review["agent_version"]))
    elif call_id is not None and row["tool_name"] is not None:
        # a tool call that went through HITL approval: its review names the same run and tool
        for review in await db.fetch(
            "SELECT agent_version FROM panasa.reviews WHERE tenant_id = $1 AND agent_id = $2 "
            "AND run_id = $3 AND tool_name = $4 AND agent_version IS NOT NULL",
            tenant,
            agent,
            run_id,
            row["tool_name"],
        ):
            sources["review_version"].add(int(review["agent_version"]))
    for played in await db.fetch(
        "SELECT version FROM panasa.playground_runs WHERE tenant_id = $1 AND agent_id = $2 AND "
        "run_id = $3",
        tenant,
        agent,
        run_id,
    ):
        sources["factory_run_version"].add(int(played["version"]))
    started = attempt["started_at"] if attempt is not None else None
    if started is not None:
        candidates = {
            int(d["version"])
            for d in await db.fetch(
                "SELECT version, triggered_at FROM panasa.deployments WHERE tenant_id = $1 AND "
                "agent_id = $2 AND status = 'ACTIVE'",
                tenant,
                agent,
            )
            if (at := _parse_time(d["triggered_at"])) is not None and at <= started
        }
        if len(candidates) == 1:  # only a single candidate is evidence of a version
            sources["factory_deployed_versions"] = candidates
        elif candidates:
            reasons.append(f"deployment_window_ambiguous:{sorted(candidates)}")
    values = set().union(*sources.values())
    runtime_side = bool(sources["audit_opened_runtime_version"] or sources["review_version"])
    factory_side = bool(sources["factory_run_version"] or sources["factory_deployed_versions"])
    version = next(iter(values)) if len(values) == 1 else None
    if reasons and any(
        r in ("attempt_missing", "tool_mismatch", "review_missing_or_other_run") for r in reasons
    ):
        category = "identity_unverified"
    elif len(values) > 1:
        category = "conflicting"
    elif not values:
        category = "no_evidence"
    elif not (runtime_side and factory_side):
        category = "single_source"
    elif version is None or not await _definition_verifies(db, tenant, agent, version):
        category = "definition_unverifiable"
    else:
        category = "verified"
    return ItemAssessment(
        item_id=str(row["item_id"]),
        agent_id=str(agent),
        kind=str(row["kind"]),
        run_id=str(run_id),
        open=row["resolution"] is None,
        category=category,
        version=version
        if category in ("verified", "definition_unverifiable", "single_source")
        else None,
        sources={k: sorted(v) for k, v in sources.items()},
        reasons=reasons,
    )


async def assess_tenant(connection: Any, tenant: str) -> TenantAssessment:
    """Classify every item of ``tenant`` without a recorded version. One READ ONLY
    transaction with the tenant's Factory login; any write attempt would fail."""
    async with connection.transaction(readonly=True):
        await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
        has_versions = bool(
            await connection.fetchval(
                "SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = "
                "'panasa' AND table_name = 'reconciliation_items' AND column_name = "
                "'agent_version')"
            )
        )
        missing = "agent_version IS NULL" if has_versions else "true"
        rows = await connection.fetch(
            "SELECT item_id, agent_id, kind, run_id, call_id, review_id, tool_name, resolution "  # noqa: S608 - {missing} is one of two fixed SQL literals
            f"FROM panasa.reconciliation_items WHERE tenant_id = $1 AND {missing} "
            "ORDER BY agent_id, item_id",
            tenant,
        )
        opened: dict[str, set[int]] = {}
        for event in await connection.fetch(
            "SELECT event FROM panasa.audit_events WHERE tenant_id = $1 AND event LIKE "
            "'%reconciliation.opened%'",
            tenant,
        ):
            try:
                document = json.loads(event["event"])
            except ValueError:
                continue
            item_id, version = document.get("resource"), document.get("runtime_version")
            if document.get("action") == "reconciliation.opened" and isinstance(version, int):
                opened.setdefault(str(item_id), set()).add(version)
        items = [await _assess_item(connection, tenant, row, opened) for row in rows]
    return TenantAssessment(tenant, has_versions, items)


__all__ = ["CATEGORIES", "ItemAssessment", "TenantAssessment", "assess_tenant"]
