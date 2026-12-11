"""READ-ONLY pre-upgrade readiness for P2-R1 SEC-F03 (Gap 1).

Checkpoints written before D-F03-1 carry no payload MAC. After the upgrade they are refused
on every load path with ``checkpoint_integrity_unverified_legacy`` (no fallback accepts them
and nothing back-signs them), so a run that is paused or in flight at upgrade time does not
survive it: it goes to reconciliation. This report counts, per agent, the tenant's runs whose
latest checkpoint has no MAC and that are NOT finalised, so operators can drain them (let
paused runs finish) before upgrading, or accept that they go to reconciliation.

It writes nothing: one ``READ ONLY`` transaction, as the tenant's own RUNTIME login (row-level
security limits it to that tenant; the Factory login has no access to checkpoints). Only fixed
JSON paths are read (status, pause kind, finalised flag): never message content.
"""

from dataclasses import asdict, dataclass, field
from typing import Any, Final

READY: Final = "ready"
NOT_READY: Final = "drain_required"

_QUERY: Final = (
    "SELECT c.agent_id, "
    "j.doc #>> '{execution,status}' AS status, "
    "j.doc #>> '{pending,kind}' AS pending_kind, "
    "count(*) AS runs "
    "FROM panasa.checkpoints c "
    "LEFT JOIN panasa.checkpoint_payloads p ON p.tenant_id = c.tenant_id "
    "AND p.agent_id = c.agent_id AND p.ref = c.body ->> 'payload_ref' "
    "LEFT JOIN LATERAL (SELECT convert_from(p.body, 'UTF8')::jsonb AS doc) j ON true "
    "WHERE c.tenant_id = $1 AND c.body ->> 'payload_mac' IS NULL "
    "AND NOT coalesce(jsonb_exists(j.doc -> 'data', 'finalized'), false) "
    "GROUP BY 1, 2, 3 ORDER BY 1, 2, 3"
)


@dataclass(frozen=True, slots=True)
class LegacyCheckpointGroup:
    agent_id: str
    status: str | None
    pending_kind: str | None
    runs: int


@dataclass(frozen=True, slots=True)
class CheckpointReadiness:
    tenant_id: str
    groups: list[LegacyCheckpointGroup] = field(default_factory=list)

    @property
    def unverified_legacy_runs(self) -> int:
        return sum(group.runs for group in self.groups)

    @property
    def paused_for_review(self) -> int:
        return sum(
            group.runs
            for group in self.groups
            if group.pending_kind in ("tool_approval", "conversation_review")
        )

    @property
    def verdict(self) -> str:
        return READY if self.unverified_legacy_runs == 0 else NOT_READY

    def as_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "verdict": self.verdict,
            "unverified_legacy_runs": self.unverified_legacy_runs,
            "paused_for_review": self.paused_for_review,
            "groups": [asdict(group) for group in self.groups],
        }


async def assess_checkpoints(connection: Any, tenant_id: str) -> CheckpointReadiness:
    """Count the tenant's non-finalised runs whose checkpoint carries no MAC. Read-only."""
    async with connection.transaction(readonly=True):
        await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant_id)
        rows = await connection.fetch(_QUERY, tenant_id)
    return CheckpointReadiness(
        tenant_id,
        [
            LegacyCheckpointGroup(
                agent_id=str(row["agent_id"]),
                status=row["status"],
                pending_kind=row["pending_kind"],
                runs=int(row["runs"]),
            )
            for row in rows
        ],
    )


__all__ = ["CheckpointReadiness", "LegacyCheckpointGroup", "assess_checkpoints"]
