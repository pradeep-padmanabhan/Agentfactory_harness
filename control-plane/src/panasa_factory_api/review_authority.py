"""Human-review approval authority (D16-C review, decision 3).

Tenant-wide administrative VISIBILITY of reviews is allowed (every read role lists them).
Approval AUTHORITY is explicit and narrow:

1. **Grant:** a tenant admin grants a reviewer the right to decide reviews of ONE agent,
   for one version or every version (``version=None``). Nobody can grant themselves
   (also enforced by the database), and no Factory role implies a grant.
2. **Bound to the review:** a decision is accepted only for the reviewer's tenant, an agent
   and version the grant covers, by a reviewer who is NOT the run's requester, and it is
   sent to the runtime bound to the review's run, agent version and operation; the runtime
   refuses a decision whose binding does not match the stored review.

Specialist acceptance restrictions and signed-definition controls are unchanged: a grant
authorises deciding a review, never widening what a specialist accepts or executes.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from panasa_factory_api.agents import now_iso
from panasa_factory_api.pgdb import PgBridge


@dataclass(frozen=True, slots=True)
class ReviewGrant:
    agent_id: str
    version: int | None  # None: every version of the agent

    def covers(self, agent_id: str, version: int) -> bool:
        return self.agent_id == agent_id and self.version in (None, version)

    def as_dict(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id, "version": self.version}


def parse_grants(raw: Any) -> list[ReviewGrant] | None:
    """``None`` if the body is not a list of ``{agent_id, version?}`` objects."""
    if not isinstance(raw, list) or len(raw) > 200:
        return None
    grants = []
    for item in raw:
        if not isinstance(item, Mapping) or set(item) - {"agent_id", "version"}:
            return None
        agent, version = item.get("agent_id"), item.get("version")
        if not isinstance(agent, str) or not agent or len(agent) > 128:
            return None
        if version is not None and (
            isinstance(version, bool) or not isinstance(version, int) or version < 1
        ):
            return None
        grants.append(ReviewGrant(agent, version))
    return sorted(set(grants), key=lambda g: (g.agent_id, g.version or 0))


class ReviewAuthority:
    def __init__(self, db: PgBridge) -> None:
        self._db = db

    def grants(self, tenant_id: str, user_id: str) -> list[ReviewGrant]:
        with self._db.connect(tenant_id) as db:
            rows = db.execute(
                "SELECT agent_id, version FROM review_grants WHERE tenant_id = ? AND "
                "user_id = ? ORDER BY agent_id, version",
                (tenant_id, user_id),
            ).fetchall()
        return [ReviewGrant(r[0], int(r[1]) or None) for r in rows]

    def replace(
        self, tenant_id: str, user_id: str, grants: Iterable[ReviewGrant], granted_by: str
    ) -> None:
        """All of a reviewer's grants, replaced atomically."""
        with self._db.transaction(tenant_id) as db:
            db.execute(
                "DELETE FROM review_grants WHERE tenant_id = ? AND user_id = ?",
                (tenant_id, user_id),
            )
            db.executemany(
                "INSERT INTO review_grants VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (tenant_id, user_id, g.agent_id, g.version or 0, granted_by, now_iso())
                    for g in grants
                ],
            )

    def authorised(self, tenant_id: str, user_id: str, agent_id: str, version: int) -> bool:
        return any(g.covers(agent_id, version) for g in self.grants(tenant_id, user_id))


__all__ = ["ReviewAuthority", "ReviewGrant", "parse_grants"]
