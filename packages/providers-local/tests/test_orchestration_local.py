"""draft.12 durable local orchestration stores pass the Core contract kit and survive a
restart. No AWS environment, credentials or network."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from panasa_runtime_core.testing import delegation_kit as kit

from panasa_providers_local.db import LocalDatabase
from panasa_providers_local.orchestration import (
    SqliteRoundRobinCursor,
    SqliteSpecialistWaitStore,
    SqliteTreeBudgetLedger,
)

NOW = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)


def _make(kind: str, path: Path) -> Any:
    db = LocalDatabase(path)
    return {
        "tree": lambda: SqliteTreeBudgetLedger(db),
        "wait": lambda: SqliteSpecialistWaitStore(db, clock=lambda: NOW),
        "cursor": lambda: SqliteRoundRobinCursor(db),
    }[kind]()


@pytest.mark.parametrize(
    ("kind", "check"),
    [(k, c) for k, c in kit.ALL_ASYNC_CHECKS if k in ("tree", "wait", "cursor")],
    ids=[c.__name__ for k, c in kit.ALL_ASYNC_CHECKS if k in ("tree", "wait", "cursor")],
)
async def test_sqlite_stores_pass_the_kit(kind: str, check: Any, tmp_path: Path) -> None:
    await check(_make(kind, tmp_path / "db.sqlite"), NOW)


async def test_tree_and_cursor_survive_a_restart(tmp_path: Path) -> None:
    from datetime import timedelta

    from panasa_runtime_core.contracts.delegation import DelegationUsage
    from panasa_runtime_core.contracts.run_tree import SliceRequest, TreeBudget

    path = tmp_path / "db.sqlite"
    tree = SqliteTreeBudgetLedger(LocalDatabase(path))
    budget = TreeBudget(
        steps=10,
        tokens=100,
        cost_usd=1.0,
        deadline=NOW + timedelta(minutes=5),
        max_parallel=4,
        max_depth=2,
    )
    await tree.open_tree("tenant-a", "run-root", budget)
    key = "dk1-" + "a" * 64
    first = await tree.reserve(
        "tenant-a", "run-root", [SliceRequest(delegation_key=key, agent_id="s")], NOW
    )
    restarted = SqliteTreeBudgetLedger(LocalDatabase(path))
    again = await restarted.reserve(
        "tenant-a", "run-root", [SliceRequest(delegation_key=key, agent_id="s")], NOW
    )
    assert again.slices == first.slices  # the write-ahead reservation is durable
    await restarted.reconcile("tenant-a", "run-root", key, DelegationUsage(steps=3))
    replay = await SqliteTreeBudgetLedger(LocalDatabase(path)).reconcile(
        "tenant-a", "run-root", key, DelegationUsage(steps=3)
    )
    assert replay.state.value == "already_applied"
    assert (await restarted.remaining("tenant-a", "run-root")).steps == 7
    cursor = SqliteRoundRobinCursor(LocalDatabase(path))
    assert [await cursor.advance("tenant-a", "orch", f"run-{i}", 3) for i in range(3)] == [0, 1, 2]
    reopened = SqliteRoundRobinCursor(LocalDatabase(path))
    assert await reopened.advance("tenant-a", "orch", "run-1", 3) == 1  # never re-advanced
    assert await reopened.advance("tenant-a", "orch", "run-9", 3) == 0
