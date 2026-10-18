"""G-O1 with REAL PROCESSES (LOCAL_MOCK, both engines): the parent and every specialist
runtime hold each model attempt against ONE run-tree ledger file before the call."""

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.cluster import ORCHESTRATOR, Cluster, specialist_definition


@pytest.fixture(params=["local", "langgraph"])
def cluster(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Cluster]:
    c = Cluster(tmp_path, engine=request.param)
    yield c
    c.stop_all()
    assert not c.egress_attempts(), c.egress_attempts()


def _tree(cluster: Cluster) -> tuple[float | None, list[tuple[str, str, float | None]]]:
    with sqlite3.connect(cluster.root / "tree_spend.sqlite") as db:
        [(tree_ref, cap)] = db.execute("SELECT tree_ref, cap_usd FROM trees").fetchall()
        rows = db.execute(
            "SELECT run_ref, state, actual_usd FROM tree_attempts WHERE tree_ref = ?",
            (tree_ref,),
        ).fetchall()
    return cap, rows


def _start(cluster: Cluster, **orchestration: object) -> None:
    cluster.deploy_orchestra(
        [specialist_definition("orders-local"), specialist_definition("billing-local")],
        strategy="parallel",
        aggregation={"mode": "summarize"},
        **orchestration,
    )
    for agent in ("orders-local", "billing-local", ORCHESTRATOR):
        cluster.start(agent)


def test_parent_summary_and_specialists_charge_one_tree(cluster: Cluster) -> None:
    _start(cluster, limits={"tree_cost_budget_usd": 1.0})
    status, reply = cluster.chat(ORCHESTRATOR, "What is the status of order 42?")
    assert status == 200 and reply["status"] == "completed"
    cap, rows = _tree(cluster)
    assert cap == 1.0
    assert len(rows) == 3  # two specialist calls + the parent's summarisation call
    assert {state for _, state, _ in rows} == {"settled"}
    assert len({run_ref for run_ref, _, _ in rows}) == 3  # three runs, one tree
    assert sum(actual or 0 for _, _, actual in rows) <= 1.0


def test_the_gateway_refuses_specialists_once_the_tree_cap_is_reached(cluster: Cluster) -> None:
    # Below one call's worst case: the Harness envelope admits a first call (usage 0), so
    # this proves the shared gateway ledger refuses on its own, before any model call.
    _start(cluster, limits={"tree_cost_budget_usd": 0.001})
    status, reply = cluster.chat(ORCHESTRATOR, "What is the status of order 42?")
    assert status == 200 and reply["status"] == "failed", reply
    assert reply["error_code"] == "budget_exceeded"
    assert reply["usage"]["cost_usd"] == 0
    cap, rows = _tree(cluster)
    assert cap == 0.001
    assert rows == []  # nothing was ever held, so nothing was ever sent
    for sid in ("orders-local", "billing-local"):
        assert cluster.types(sid, "agent.delegation.completed")  # reported, never hung
    assert "mock answer" not in str(reply)
