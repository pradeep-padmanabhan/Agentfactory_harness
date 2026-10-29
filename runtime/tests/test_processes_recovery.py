"""REAL PROCESSES: crash recovery, specialist failure, and specialist HITL across restarts
(O8), on the local engine and on LangGraph. Crashes are real (``os._exit`` through the
development-only fault injection, or a hard kill); recovery uses the runtime's own sweep."""

import contextlib
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from tests.cluster import ORCHESTRATOR, Cluster, specialist_definition

TRANSFER = '#tool wire_transfer {"amount": 10}'
LEASE_WAIT = 5.0 + 30.0 + 20.0  # run timeout + fixed recovery margin + sweep slack


def wait_for(condition: Callable[[], bool], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.5)
    return condition()


@pytest.fixture(params=["local", "langgraph"])
def cluster(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Cluster]:
    c = Cluster(tmp_path, engine=request.param)
    yield c
    c.stop_all()
    assert not c.egress_attempts(), c.egress_attempts()


def test_parent_crash_after_a_delegation_is_recovered_without_re_execution(
    cluster: Cluster,
) -> None:
    cluster.deploy_orchestra(
        [specialist_definition("orders-local"), specialist_definition("billing-local")]
    )
    cluster.start("orders-local")
    cluster.start("billing-local")
    cluster.start(ORCHESTRATOR, PANASA_FAULT_INJECTION="exit_after_delegations:1")
    with contextlib.suppress(Exception):  # the parent dies mid-request
        cluster.chat(ORCHESTRATOR, "What is the status of order 42?")
    assert cluster.wait_exit(ORCHESTRATOR) == 86  # a real hard exit
    assert [cluster.invoked("orders-local"), cluster.invoked("billing-local")] == [1, 0]
    cluster.start(ORCHESTRATOR)  # a NEW parent process, no fault, same durable data
    assert wait_for(
        lambda: bool(cluster.types(ORCHESTRATOR, "agent.orchestration.recovered")), LEASE_WAIT
    ), cluster.log(ORCHESTRATOR)
    assert wait_for(lambda: cluster.invoked("billing-local") == 1, 30)
    assert cluster.invoked("orders-local") == 1  # never re-executed after the crash
    finished = [
        e
        for e in cluster.audit(ORCHESTRATOR)
        if e["event_type"] == "agent.invoked" and e["attributes"].get("status") == "completed"
    ]
    assert finished  # the recovered run completed


def test_a_factory_users_run_is_recovered_by_the_recovery_principal(cluster: Cluster) -> None:
    """Step 4: a run started by a VERIFIED Factory user (not the local developer) is bound
    to that user's subject. After a hard parent crash, the runtime's least-privilege
    recovery principal continues it as that same subject; nothing is re-executed."""
    cluster.deploy_orchestra(
        [specialist_definition("orders-local"), specialist_definition("billing-local")]
    )
    cluster.start("orders-local")
    cluster.start("billing-local")
    cluster.start(ORCHESTRATOR, PANASA_FAULT_INJECTION="exit_after_delegations:1")
    with contextlib.suppress(Exception):
        cluster.user_chat(ORCHESTRATOR, "What is the status of order 42?", "usr-alice")
    assert cluster.wait_exit(ORCHESTRATOR) == 86
    cluster.start(ORCHESTRATOR)
    assert wait_for(
        lambda: bool(cluster.types(ORCHESTRATOR, "agent.orchestration.recovered")), LEASE_WAIT
    ), cluster.log(ORCHESTRATOR)
    assert wait_for(lambda: cluster.invoked("billing-local") == 1, 30)
    assert cluster.invoked("orders-local") == 1
    recovered = next(
        e for e in cluster.audit(ORCHESTRATOR) if e["event_type"] == "agent.orchestration.recovered"
    )
    assert recovered["attributes"]["recovered_by"] == f"recovery:{ORCHESTRATOR}"
    assert recovered["principal_id"] == "usr-alice"  # the run's own initiator, unchanged


def test_a_specialist_dying_mid_run_is_reported_never_hung(cluster: Cluster) -> None:
    cluster.deploy_orchestra([specialist_definition("orders-local")])
    cluster.start("orders-local", PANASA_FAULT_INJECTION="exit_on_model_call:1")
    cluster.start(ORCHESTRATOR)
    status, reply = cluster.chat(ORCHESTRATOR, "What is the status of order 42?")
    assert status == 200 and reply["status"] == "completed"
    assert "specialist_unavailable" in reply["response"]  # typed, reported, not dropped
    assert cluster.wait_exit("orders-local") == 86
    cluster.start("orders-local")  # restarted: the interrupted work is never re-run
    assert cluster.invoked("orders-local") == 0


def test_specialist_hitl_survives_restarts_of_both_runtimes(cluster: Cluster) -> None:
    cluster.deploy_orchestra(
        [specialist_definition("payer-local", accept_risk="HIGH")],
        grants={"payer-local": {"max_risk": "HIGH"}},
    )
    cluster.start("payer-local")
    cluster.start(ORCHESTRATOR)
    status, paused = cluster.chat(ORCHESTRATOR, TRANSFER)
    assert status == 202 and paused["approval_review_id"].startswith("SWAIT-")
    cluster.kill(ORCHESTRATOR)  # both runtimes crash while the human decides
    cluster.kill("payer-local")
    cluster.start("payer-local")
    cluster.start(ORCHESTRATOR)
    wait_id = paused["approval_review_id"]
    early, body = cluster.resume(ORCHESTRATOR, wait_id)
    assert early == 409 and body["detail"] == "specialists_pending"
    _, reviews = cluster.operator("payer-local", "GET", "/operator/reviews")
    [review] = [r for r in reviews["items"] if r["status"] == "pending"]
    assert review["tool_name"] == "wire_transfer"
    # D-1: refused on the SQLite development store (proven recorded on PostgreSQL)
    assert cluster.decide("payer-local", review["review_id"]) == 503
    cluster.decide_in_dev_store("payer-local", review["review_id"])
    status, done = cluster.resume(ORCHESTRATOR, wait_id)
    assert status == 200 and done["status"] == "completed", done
    assert done["run_id"] == paused["run_id"]
    assert cluster.resume(ORCHESTRATOR, wait_id)[0] == 409  # resumed exactly once
    assert cluster.types("payer-local", "tool.invoked") == ["tool.invoked"]  # once, approved
