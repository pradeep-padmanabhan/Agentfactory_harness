"""draft.12 orchestration state contracts.

``RoundRobinCursor``: the durable, per-orchestrator rotation behind the ``round_robin``
strategy. A position is assigned ONCE per run (idempotent by ``run_id``) and the selected
specialist is checkpointed, so a resume or a crash recovery never advances it again.
"""

from typing import Protocol, runtime_checkable


@runtime_checkable
class RoundRobinCursor(Protocol):
    async def advance(self, tenant_id: str, agent_id: str, run_id: str, size: int) -> int:
        """ATOMICALLY assign the next position in ``0..size-1`` for (tenant, orchestrator)
        to ``run_id`` and advance the cursor (durable). The same run always gets its
        original position back (idempotent); concurrent new runs get distinct consecutive
        positions; cursors of other tenants or agents are independent."""
        ...


__all__ = ["RoundRobinCursor"]
