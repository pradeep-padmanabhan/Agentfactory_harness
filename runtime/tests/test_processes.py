"""REAL PROCESSES (LOCAL_MOCK): one runtime process per pinned agent version, loopback HTTP
only, hard kills for crashes. Every process runs the egress guard; no AWS environment."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from panasa_providers_local.runner import example_definition

from tests.cluster import ORCHESTRATOR, TENANT, Cluster, specialist_definition

TRANSFER = '#tool wire_transfer {"amount": 10}'


@pytest.fixture(params=["local", "langgraph"])
def cluster(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Cluster]:
    c = Cluster(tmp_path, engine=request.param)
    yield c
    c.stop_all()
    assert not c.egress_attempts(), c.egress_attempts()


def test_single_agent_hitl_survives_a_hard_runtime_crash(cluster: Cluster) -> None:
    cluster.deploy_standard(example_definition(TENANT, "agent-local"))
    cluster.start("agent-local")
    status, paused = cluster.chat("agent-local", TRANSFER)
    assert status == 202 and paused["hitl_pending"]
    cluster.kill("agent-local")  # crash while the run waits for a human
    cluster.start("agent-local")  # a NEW process over the same durable data
    review = paused["approval_review_id"]
    # D-1: the SQLite development store never records an operator decision (no atomic
    # nonce + decision + audit); the verified, recorded path is proven on PostgreSQL
    # (test_processes_pg_stores). The human's approval is set up directly in the store.
    assert cluster.decide("agent-local", review) == 503
    cluster.decide_in_dev_store("agent-local", review)
    status, done = cluster.resume("agent-local", review)
    assert status == 200 and done["status"] == "completed"
    assert done["run_id"] == paused["run_id"]
    cluster.kill("agent-local")
    cluster.start("agent-local")
    assert cluster.resume("agent-local", review)[0] == 409  # never resumed twice
    assert cluster.types("agent-local", "tool.invoked") == ["tool.invoked"]  # exactly once


def test_orchestrator_and_specialists_run_as_separate_processes(cluster: Cluster) -> None:
    cluster.deploy_orchestra(
        [specialist_definition("orders-local"), specialist_definition("billing-local")]
    )
    cluster.start("orders-local")
    cluster.start("billing-local")
    cluster.start(ORCHESTRATOR)
    status, reply = cluster.chat(ORCHESTRATOR, "What is the status of order 42?")
    assert status == 200 and reply["status"] == "completed"
    assert reply["response"].count("mock answer") == 2
    assert [cluster.invoked("orders-local"), cluster.invoked("billing-local")] == [1, 1]
    for sid in ("orders-local", "billing-local"):
        assert cluster.types(sid, "agent.delegation") == [
            "agent.delegation.received",
            "agent.delegation.completed",
        ]
        received = next(
            e for e in cluster.audit(sid) if e["event_type"] == "agent.delegation.received"
        )
        assert received["attributes"]["root_run_id"] == reply["run_id"]
    assert cluster.types(ORCHESTRATOR, "agent.activation_recorded")  # test activation audited


def test_h6_orchestrator_process_refuses_without_the_test_activation(cluster: Cluster) -> None:
    cluster.deploy_orchestra([specialist_definition("orders-local")])
    popen = cluster.spawn(ORCHESTRATOR, PANASA_ORCHESTRATOR_TEST_ACTIVATION="")
    assert popen.wait(timeout=90) == 3
    assert "orchestrator_test_activation_not_enabled" in cluster.log(ORCHESTRATOR)


def test_a_specialist_refuses_an_unsigned_or_foreign_delegation(cluster: Cluster) -> None:
    cluster.deploy_orchestra([specialist_definition("orders-local")])
    proc = cluster.start("orders-local")
    status, _ = cluster.request(proc.url, "POST", "/delegations", {"operation": "delegate"})
    assert status == 400
    # The agent API key is not a delegation credential.
    status, _ = cluster.request(
        proc.url, "POST", "/delegations", {"x": 1}, cluster.token("orders-local")
    )
    assert status == 400
    assert cluster.invoked("orders-local") == 0
