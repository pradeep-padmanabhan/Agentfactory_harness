"""H6-NP (D16-E §4.2) restricted orchestrator acceptance scenario, LOCAL rehearsal.

One named test window: ONE pinned orchestrator and TWO pinned synthetic specialists, each a
REAL runtime process (``python -m panasa_runtime_api``), invoked through the runtime HTTP
API only, with every durable store (audit, checkpoints, HITL, delegation nonces/ledger,
specialist waits, the G-O1 ``PgTreeSpendLedger``) on a DISPOSABLE PostgreSQL database
provisioned per test (``tests.pg_support``). Both engines.

The eight H6-NP properties are asserted as named steps ``p1_`` … ``p8_``; properties that
are proven more deeply elsewhere are referenced from the traceability table in
``docs/architecture/evidence/d16e/h6np/H6NP_RUNBOOK.md``. Nothing here lifts H-6: the
orchestrator runs ONLY through ``start_orchestrator_test_runtime`` (the controlled test
switch), outside production. No AWS, no network beyond loopback (the egress guard file is
asserted empty), synthetic data only.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import pytest
from panasa_providers_postgres.audit_stores import read_chain, verify_chain
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.coordination_stores import PgAgentRegistry
from panasa_providers_postgres.pools import StaticTenantPools

from tests.cluster import ORCHESTRATOR, TENANT, Cluster, specialist_definition
from tests.pg_support import PgCluster, PgWorld, admin_settings

ORDERS: Final = "orders-local"  # specialist 1: MEDIUM ceiling (no HIGH-risk tool exposed)
PAYER: Final = "payer-local"  # specialist 2: HIGH accepted + HIGH grant (specialist HITL)
SPECIALISTS: Final = (ORDERS, PAYER)
OTHER_TENANT: Final = "tenant-h6np-other"
QUESTION: Final = "H6NP-synthetic order 7781: what is its status?"
TRANSFER: Final = '#tool wire_transfer {"amount": 10}'
WINDOW_ENV: Final = {"RUNTIME_ENVIRONMENT": "test"}  # the H6-NP window runs as TEST
LIMITS: Final = {
    "tree_cost_budget_usd": 1.0,
    "max_delegation_depth": 1,
    "max_total_steps": 20,
    "tree_timeout_seconds": 120,
}


@pytest.fixture(params=["local", "langgraph"])
def cluster(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[PgCluster]:
    world = PgWorld(tmp_path / "db")
    asyncio.run(world.create())
    c = PgCluster(tmp_path / "cluster", world, engine=request.param)
    try:
        yield c
    finally:
        c.stop_all()
        asyncio.run(world.drop())
    assert not c.egress_attempts(), c.egress_attempts()
    assert c.no_local_database(), sorted(str(p) for p in c.root.rglob("*.sqlite"))


# --- helpers ----------------------------------------------------------------------------


def _q(cluster: PgCluster, sql: str, *args: object) -> list[dict[str, Any]]:
    return asyncio.run(cluster.world.query(sql, *args))


def _revoke_pin(cluster: PgCluster, agent_id: str, version: int) -> None:
    """The Factory (deployer) withdraws a pin approval with its OWN credential."""

    async def revoke() -> None:
        pools = StaticTenantPools({TENANT: cluster.world.settings("factory")}, application_name="t")
        try:
            await PgAgentRegistry(pools).revoke(TENANT, agent_id, version)
        finally:
            await pools.close()

    asyncio.run(revoke())


def _chain_valid(cluster: PgCluster) -> bool:
    async def check() -> bool:
        ops = await connect(
            admin_settings("panasa_ops", cluster.world.name), application_name="test"
        )
        try:
            rows, head = await read_chain(ops, TENANT)
        finally:
            await ops.close()
        return bool(rows) and verify_chain(rows, head).valid

    return asyncio.run(check())


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _foreign_tenant_token(cluster: PgCluster, agent_id: str) -> str:
    """A Factory principal token correctly signed with the runtime's own key file but
    claiming ANOTHER tenant: the strongest cross-tenant credential a caller could hold."""
    key_file = cluster.data(agent_id) / "factory_principal_key"
    if not key_file.exists():
        key_file.write_text(secrets.token_urlsafe(32), encoding="utf-8")
    now = int(time.time())
    claims = {
        "t": OTHER_TENANT,
        "a": agent_id,
        "u": "usr-other-tenant",
        "s": [],
        "iat": now,
        "exp": now + 60,
        "n": secrets.token_urlsafe(16),
    }
    payload = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    key = key_file.read_text(encoding="utf-8").strip().encode()
    signature = hmac.new(key, f"fp1.{payload}".encode(), hashlib.sha256).digest()
    return f"fp1.{payload}.{_b64(signature)}"


def _events(cluster: PgCluster, agent_id: str, event_type: str) -> list[dict[str, Any]]:
    return [e for e in cluster.audit(agent_id) if e["event_type"] == event_type]


def _for_run(events: list[dict[str, Any]], root_run_id: str) -> list[dict[str, Any]]:
    return [e for e in events if e["attributes"].get("root_run_id") == root_run_id]


def _deploy_window(cluster: PgCluster) -> None:
    """The window's synthetic definitions (mirrored as JSON in the runbook folder)."""
    cluster.deploy_orchestra(
        [specialist_definition(ORDERS), specialist_definition(PAYER, accept_risk="HIGH")],
        grants={PAYER: {"max_risk": "HIGH"}},
        strategy="parallel",
        aggregation={"mode": "summarize"},
        limits=LIMITS,
    )
    cluster.approve_orchestra()


# --- the eight properties ---------------------------------------------------------------


def p1_activation_only_under_the_controlled_test_switch(cluster: PgCluster) -> None:
    # refused without the switch (H-6 default): exit code 3, typed reason, never ready
    popen = cluster.spawn(ORCHESTRATOR, PANASA_ORCHESTRATOR_TEST_ACTIVATION="", **WINDOW_ENV)
    assert popen.wait(timeout=90) == 3, "P1: started without the test switch"
    assert "orchestrator_test_activation_not_enabled" in cluster.log(ORCHESTRATOR)
    # refused with the switch in PRODUCTION (the process never becomes ready)
    popen = cluster.spawn(ORCHESTRATOR, RUNTIME_ENVIRONMENT="production")
    assert popen.wait(timeout=90) != 0, "P1: PRODUCTION accepted the test switch"
    assert "forbidden_in_production" in cluster.log(ORCHESTRATOR)
    assert not _events(cluster, ORCHESTRATOR, "agent.activation_recorded")
    # (an UNPINNED orchestrator is refused: tests/test_h6np_guard.py)
    for agent in (*SPECIALISTS, ORCHESTRATOR):
        cluster.start(agent, **WINDOW_ENV)
    [activation] = _events(cluster, ORCHESTRATOR, "agent.activation_recorded")
    assert activation["attributes"]["reason_code"] == "orchestrator_test_activation"
    assert activation["attributes"]["environment"] == "test"
    assert activation["resource"] == f"definition:{cluster.artifacts[ORCHESTRATOR].version}"


def p2_delegation_to_both_specialists(cluster: PgCluster) -> dict[str, Any]:
    status, reply = cluster.chat(ORCHESTRATOR, QUESTION)
    assert status == 200 and reply["status"] == "completed", reply
    run_id = reply["run_id"]
    [routed] = [
        e
        for e in _events(cluster, ORCHESTRATOR, "agent.orchestration.routed")
        if e["attributes"]["run_id"] == run_id
    ]
    assert set(routed["attributes"]["selected_agents"].split(",")) == set(SPECIALISTS)
    completed = _for_run(_events(cluster, ORCHESTRATOR, "agent.delegation.completed"), run_id)
    assert sorted(e["attributes"]["specialist_agent"] for e in completed) == sorted(SPECIALISTS)
    assert {e["attributes"]["specialist_version"] for e in completed} == {1}  # exact pins
    for sid in SPECIALISTS:
        assert len(_for_run(_events(cluster, sid, "agent.delegation.received"), run_id)) == 1
    return reply


def p3_tenant_isolation(cluster: PgCluster, root_run_id: str) -> None:
    url = cluster.procs[ORCHESTRATOR].url
    body = {"message": QUESTION, "session_id": "s-other"}
    # another tenant's (correctly signed) principal cannot invoke the orchestrator ...
    foreign = _foreign_tenant_token(cluster, ORCHESTRATOR)
    assert cluster.request(url, "POST", "/chat", body, foreign)[0] == 401
    # ... nor a specialist directly
    foreign = _foreign_tenant_token(cluster, PAYER)
    assert cluster.request(cluster.procs[PAYER].url, "POST", "/chat", body, foreign)[0] == 401
    # one agent's credential is never valid for another agent (no lateral movement)
    assert cluster.request(url, "POST", "/chat", body, cluster.token(PAYER))[0] == 401
    spec_url = cluster.procs[ORDERS].url
    assert cluster.request(spec_url, "POST", "/chat", body, cluster.token(ORCHESTRATOR))[0] == 401
    # runs are visible only to the owning agent's operator credential
    for path in ("/operator/runs", f"/operator/runs/{root_run_id}"):
        status, _ = cluster.request(url, "GET", path, None, cluster.operator_token(PAYER))
        assert status in (401, 403), f"P3: {path} readable with a foreign operator token"
        assert cluster.request(url, "GET", path, None, None)[0] == 401
    # the foreign-tenant attempts never reached execution: no new run, no new delegation
    rows = _q(
        cluster,
        "SELECT count(*) AS n FROM panasa.audit_events WHERE tenant_id = $1",
        OTHER_TENANT,
    )
    assert int(rows[0]["n"]) == 0


def p4_tool_authorization(cluster: PgCluster) -> dict[str, Any]:
    status, paused = cluster.chat(ORCHESTRATOR, TRANSFER, session="s-transfer")
    assert status == 202 and paused["approval_review_id"].startswith("SWAIT-"), paused
    run_id = paused["run_id"]
    # the MEDIUM-ceiling specialist never had the HIGH-risk tool exposed (no widening):
    # its run completed with no tool execution and no approval request
    assert not _events(cluster, ORDERS, "tool.invoked")
    assert not _events(cluster, ORDERS, "human.approval.requested")
    done = _for_run(_events(cluster, ORDERS, "agent.delegation.completed"), run_id)
    assert [e["attributes"]["status"] for e in done] == ["completed"]
    # the HIGH-risk tool needs the SPECIALIST's own human approval; nothing ran yet
    [requested] = _events(cluster, PAYER, "human.approval.requested")
    assert requested["attributes"]["tool_name"] == "wire_transfer"
    assert not _events(cluster, PAYER, "tool.invoked")
    # the parent cannot finish the tree while the specialist waits
    early = cluster.resume(ORCHESTRATOR, paused["approval_review_id"])
    assert early == (409, {"detail": "specialists_pending"})
    return paused


def p5_revocation_between_steps(cluster: PgCluster, paused: dict[str, Any]) -> str:
    _, listing = cluster.operator(PAYER, "GET", "/operator/reviews")
    [review] = [r for r in listing["items"] if r["status"] == "pending"]
    review_id = review["review_id"]
    # a reviewer whose grant is revoked between the pause and the decision is refused
    asyncio.run(cluster.world.grant_reviewer("rev-revoked", PAYER))
    asyncio.run(cluster.world.revoke_reviewer("rev-revoked"))
    # Cluster.decide_detail: the base path, WITHOUT PgCluster's automatic grant
    status, detail = Cluster.decide_detail(cluster, PAYER, review_id, "approved", "rev-revoked")
    assert (status, detail) == (403, {"detail": "reviewer_not_authorised"})
    assert not _events(cluster, PAYER, "tool.invoked")
    assert cluster.resume(ORCHESTRATOR, paused["approval_review_id"])[0] == 409
    return review_id


def p7_checkpoint_and_recovery(
    cluster: PgCluster, paused: dict[str, Any], review_id: str
) -> dict[str, Any]:
    # both runtimes crash while the human decides; durable checkpoints survive
    cluster.kill(ORCHESTRATOR)
    cluster.kill(PAYER)
    cluster.start(PAYER, **WINDOW_ENV)
    cluster.start(ORCHESTRATOR, **WINDOW_ENV)
    wait_id = paused["approval_review_id"]
    assert cluster.resume(ORCHESTRATOR, wait_id) == (409, {"detail": "specialists_pending"})
    assert cluster.decide(PAYER, review_id) == 200  # a currently-granted reviewer
    status, done = cluster.resume(ORCHESTRATOR, wait_id)
    assert status == 200 and done["status"] == "completed", done
    assert done["run_id"] == paused["run_id"]
    assert cluster.resume(ORCHESTRATOR, wait_id)[0] == 409  # resumed exactly once
    assert cluster.types(PAYER, "tool.invoked") == ["tool.invoked"]  # once, approved
    # a specialist that dies mid-run is settled once, reported, never re-executed
    before = cluster.invoked(ORDERS)
    cluster.kill(ORDERS)
    cluster.start(ORDERS, PANASA_FAULT_INJECTION="exit_on_model_call:1", **WINDOW_ENV)
    status, reply = cluster.chat(ORCHESTRATOR, QUESTION, session="s-crash")
    assert status == 200 and reply["status"] == "completed", reply
    assert cluster.wait_exit(ORDERS) == 86  # a real hard exit
    outcome = _for_run(
        _events(cluster, ORCHESTRATOR, "agent.delegation.completed"), reply["run_id"]
    )
    by_agent = {e["attributes"]["specialist_agent"]: e for e in outcome}
    assert by_agent[ORDERS]["result"] != "success", by_agent[ORDERS]
    cluster.start(ORDERS, **WINDOW_ENV)  # automatic recovery stays OFF for standard runs
    time.sleep(3)  # several recovery-sweep intervals (PANASA_RECOVERY_INTERVAL_SECONDS=1)
    assert cluster.invoked(ORDERS) == before  # the interrupted work is never re-run
    assert not _events(cluster, ORDERS, "agent.orchestration.recovered")
    return done


def p5b_revoked_pin_refused_on_the_next_run(cluster: PgCluster) -> None:
    received = len(_events(cluster, PAYER, "agent.delegation.received"))
    _revoke_pin(cluster, PAYER, cluster.artifacts[PAYER].version)
    status, reply = cluster.chat(ORCHESTRATOR, QUESTION, session="s-revoked")
    assert status == 200, reply
    run_id = reply["run_id"]
    [denied] = _for_run(_events(cluster, ORCHESTRATOR, "agent.delegation.denied"), run_id)
    assert denied["result"] == "denied"
    assert denied["attributes"]["specialist_agent"] == PAYER
    assert denied["attributes"]["reason_code"] == "pin_mismatch"
    # the still-approved specialist is unaffected
    done = _for_run(_events(cluster, ORCHESTRATOR, "agent.delegation.completed"), run_id)
    assert [e["attributes"]["specialist_agent"] for e in done] == [ORDERS]
    # refused BEFORE sending: the revoked specialist never received the delegation
    assert len(_events(cluster, PAYER, "agent.delegation.received")) == received


def p6_budget_and_execution_limits(cluster: PgCluster) -> None:
    attempts = _q(
        cluster,
        "SELECT tree_ref, run_ref, state, actual_usd FROM panasa.model_tree_attempts "
        "WHERE tenant_id = $1",
        TENANT,
    )
    trees = _q(
        cluster, "SELECT tree_ref, cap_usd FROM panasa.model_trees WHERE tenant_id = $1", TENANT
    )
    assert trees and {float(t["cap_usd"]) for t in trees} == {LIMITS["tree_cost_budget_usd"]}
    assert attempts and {a["state"] for a in attempts} == {"settled"}  # PgTreeSpendLedger
    per_tree: dict[str, float] = {}
    runs_per_tree: dict[str, set[str]] = {}
    for a in attempts:
        per_tree[a["tree_ref"]] = per_tree.get(a["tree_ref"], 0.0) + float(a["actual_usd"] or 0)
        runs_per_tree.setdefault(a["tree_ref"], set()).add(a["run_ref"])
    assert all(spend <= LIMITS["tree_cost_budget_usd"] for spend in per_tree.values())
    # the first (question) tree: two specialists + the parent's summary charge ONE tree
    assert max(len(r) for r in runs_per_tree.values()) == 3
    # delegation depth is carried and never exceeds the configured maximum
    for sid in SPECIALISTS:
        for e in _events(cluster, sid, "agent.delegation.received"):
            assert e["attributes"]["depth"] <= LIMITS["max_delegation_depth"]
    # (cap refusal before any model call, step budget and tree deadline: see the runbook
    # traceability table; they need a different window definition)


def p8_audit_and_observability(cluster: PgCluster, root_run_id: str) -> None:
    parent = _for_run(_events(cluster, ORCHESTRATOR, "agent.delegation.completed"), root_run_id)
    for sid in SPECIALISTS:
        [received] = _for_run(_events(cluster, sid, "agent.delegation.received"), root_run_id)
        [child_done] = _for_run(_events(cluster, sid, "agent.delegation.completed"), root_run_id)
        [mine] = [e for e in parent if e["attributes"]["specialist_agent"] == sid]
        # parent and child agree on the delegation key, the root run and the child run
        assert received["attributes"]["delegation_key"] == mine["attributes"]["delegation_key"]
        assert received["attributes"]["parent_run_id"] == root_run_id
        assert received["attributes"]["issuer_agent"] == ORCHESTRATOR
        child_run = child_done["attributes"]["child_run_id"]
        assert mine["attributes"]["child_run_id"] == child_run
        invoked = [
            e
            for e in _events(cluster, sid, "agent.invoked")
            if e["attributes"]["run_id"] == child_run
        ]
        assert invoked and invoked[0]["principal_id"] == f"agent:{ORCHESTRATOR}@v1"
        # the specialist's operator run view carries the lineage, ids only
        status, run = cluster.operator(sid, "GET", f"/operator/runs/{child_run}")
        assert status == 200 and run["lineage"]["root_run_id"] == root_run_id
    # no prompts, payloads, tool arguments or model output in any audit event
    everything = json.dumps([e for a in (*SPECIALISTS, ORCHESTRATOR) for e in cluster.audit(a)])
    for forbidden in ("H6NP-synthetic", "mock answer", "amount", "synthetic test assistant"):
        assert forbidden not in everything, f"P8: audit carries content ({forbidden!r})"
    assert _chain_valid(cluster)  # the tenant's hash-chained audit verifies


def test_h6np_restricted_orchestrator_window(cluster: PgCluster) -> None:
    """The whole H6-NP window, in the order of the runbook (§ Steps)."""
    _deploy_window(cluster)
    p1_activation_only_under_the_controlled_test_switch(cluster)
    reply = p2_delegation_to_both_specialists(cluster)
    p3_tenant_isolation(cluster, reply["run_id"])
    paused = p4_tool_authorization(cluster)
    review_id = p5_revocation_between_steps(cluster, paused)
    p7_checkpoint_and_recovery(cluster, paused, review_id)
    p6_budget_and_execution_limits(cluster)
    p8_audit_and_observability(cluster, reply["run_id"])
    p5b_revoked_pin_refused_on_the_next_run(cluster)
