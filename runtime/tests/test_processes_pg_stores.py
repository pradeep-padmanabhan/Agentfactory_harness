"""D16-C C4 (partial): REAL runtime processes, BOTH engines, with EVERY durable store on
PostgreSQL through the tenant's own runtime login role: checkpoints, HITL, quota, memory,
audit (hash-chained), delegation nonces and ledger, run-tree budgets, specialist waits,
round-robin cursors and the Model Gateway's G-O1 tree ledger. No SQLite or JSONL store is
created by any process (asserted).

Still local: authentication, guardrails, tools, keys and the loopback delegation
transport (C4 and the production-readiness list)."""

import asyncio
import contextlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_local.runner import example_definition
from panasa_providers_postgres.audit_stores import read_chain, verify_chain
from panasa_providers_postgres.connection import connect
from panasa_runtime_core.contracts.operator_assertion import HEADER, OperatorAction

from tests.cluster import ORCHESTRATOR, TENANT, specialist_definition
from tests.pg_support import PgCluster, PgWorld, admin_settings, compose_isolation
from tests.test_processes_recovery import LEASE_WAIT, wait_for

TRANSFER = '#tool wire_transfer {"amount": 10}'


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


def _query(cluster: PgCluster, sql: str, *args: object) -> list[dict[str, object]]:
    return asyncio.run(cluster.world.query(sql, *args))


def test_hitl_exactly_once_across_a_crash_on_postgres(cluster: PgCluster) -> None:
    cluster.deploy_standard(example_definition(TENANT, "agent-local"))
    cluster.start("agent-local")
    status, paused = cluster.chat("agent-local", TRANSFER)
    assert status == 202 and paused["hitl_pending"], (paused, cluster.log("agent-local"))
    cluster.kill("agent-local")
    cluster.start("agent-local")
    review = paused["approval_review_id"]
    assert cluster.decide("agent-local", review) == 200
    status, done = cluster.resume("agent-local", review)
    assert status == 200 and done["status"] == "completed", done
    assert done["run_id"] == paused["run_id"]
    cluster.kill("agent-local")
    cluster.start("agent-local")
    assert cluster.resume("agent-local", review)[0] == 409
    assert cluster.types("agent-local", "tool.invoked") == ["tool.invoked"]
    rows = _query(cluster, "SELECT claimed FROM panasa.reviews WHERE review_id = $1", review)
    assert rows == [{"claimed": True}]
    assert _chain_valid(cluster)


def test_d1_verified_operator_identity_through_real_processes(cluster: PgCluster) -> None:
    """D16-C D-1 end to end: a real runtime process on real PostgreSQL. Only a VERIFIED,
    currently-granted human who did not start the run can decide, once per assertion; the
    verified subject is what is recorded and audited."""
    agent = "agent-local"
    cluster.deploy_standard(example_definition(TENANT, agent))
    cluster.start(agent)
    url = cluster.procs[agent].url

    def paused_review(user: str | None = None) -> tuple[str, str]:
        status, paused = (
            cluster.user_chat(agent, TRANSFER, user) if user else cluster.chat(agent, TRANSFER)
        )
        assert status == 202, paused
        return paused["approval_review_id"], paused["run_id"]

    def send(review: str, run: str, subject: str) -> tuple[int, Any]:
        assertion = cluster.assertion(
            agent,
            subject,
            OperatorAction.HITL_DECIDE,
            review,
            "approved",
            run_id=run,
            tool_name="wire_transfer",
        )
        return send_assertion(review, run, assertion)

    def send_assertion(review: str, run: str, assertion: str) -> tuple[int, Any]:
        body = {
            "decision": "approved",
            "run_id": run,
            "agent_version": 1,
            "tool_name": "wire_transfer",
        }
        return cluster.request(
            url,
            "POST",
            f"/operator/reviews/{review}/decision",
            body,
            cluster.operator_token(agent),
            {HEADER: assertion},
        )

    # an unauthorised reviewer (no grant) is refused; nothing is recorded
    review, run = paused_review()
    assert send(review, run, "reviewer-nogrant") == (403, {"detail": "reviewer_not_authorised"})
    # a revoked grant is refused
    asyncio.run(cluster.world.grant_reviewer("reviewer-revoked", agent))
    asyncio.run(cluster.world.revoke_reviewer("reviewer-revoked"))
    assert send(review, run, "reviewer-revoked") == (403, {"detail": "reviewer_not_authorised"})
    # a granted reviewer decides; the verified subject is recorded and audited
    asyncio.run(cluster.world.grant_reviewer("reviewer-1", agent))
    assertion = cluster.assertion(
        agent,
        "reviewer-1",
        OperatorAction.HITL_DECIDE,
        review,
        "approved",
        run_id=run,
        tool_name="wire_transfer",
    )
    assert send_assertion(review, run, assertion)[0] == 200
    # replaying the same assertion (another request) is refused after the commit
    assert send_assertion(review, run, assertion) == (
        401,
        {"detail": "identity_assertion_replayed"},
    )
    rows = _query(cluster, "SELECT decided_by FROM panasa.reviews WHERE review_id = $1", review)
    assert rows == [{"decided_by": "reviewer-1"}]
    decided = [e for e in cluster.audit(agent) if e["action"] == "review.decided"]
    assert [(e["resource"], e["principal_id"]) for e in decided] == [(review, "reviewer-1")]
    nonces = _query(cluster, "SELECT subject FROM panasa.operator_assertion_nonces")
    assert nonces == [{"subject": "reviewer-1"}]
    # separation of duties: the user who started a run never decides its review
    own_review, own_run = paused_review("usr-self")
    asyncio.run(cluster.world.grant_reviewer("usr-self", agent))
    assert send(own_review, own_run, "usr-self") == (403, {"detail": "self_approval_refused"})
    # a missing assertion: the operator token alone is never enough
    body = {
        "decision": "approved",
        "run_id": own_run,
        "agent_version": 1,
        "tool_name": "wire_transfer",
        "reviewer_id": "reviewer-1",
    }
    assert cluster.request(
        url, "POST", f"/operator/reviews/{own_review}/decision", body, cluster.operator_token(agent)
    ) == (401, {"detail": "identity_assertion_required"})
    assert _chain_valid(cluster)


def _orchestra(cluster: PgCluster, **orchestration: object) -> None:
    cluster.deploy_orchestra(
        [specialist_definition("orders-local"), specialist_definition("billing-local")],
        **orchestration,
    )
    cluster.approve_orchestra()


def test_orchestrator_specialists_and_one_postgres_tree(cluster: PgCluster) -> None:
    _orchestra(
        cluster,
        strategy="parallel",
        aggregation={"mode": "summarize"},
        limits={"tree_cost_budget_usd": 1.0},
    )
    for agent in ("orders-local", "billing-local", ORCHESTRATOR):
        cluster.start(agent)
    status, reply = cluster.chat(ORCHESTRATOR, "What is the status of order 42?")
    assert status == 200 and reply["status"] == "completed", (reply, cluster.log(ORCHESTRATOR))
    attempts = _query(
        cluster,
        "SELECT run_ref, state, actual_usd FROM panasa.model_tree_attempts WHERE tenant_id = $1",
        TENANT,
    )
    assert len(attempts) == 3 and {a["state"] for a in attempts} == {"settled"}
    assert len({a["run_ref"] for a in attempts}) == 3  # three runs, one tree
    assert sum(float(str(a["actual_usd"])) for a in attempts) <= 1.0
    ledger = _query(
        cluster,
        "SELECT agent_id, result IS NOT NULL AS done FROM panasa.delegation_ledger WHERE "
        "tenant_id = $1 ORDER BY agent_id",
        TENANT,
    )
    assert ledger == [
        {"agent_id": "billing-local", "done": True},
        {"agent_id": "orders-local", "done": True},
    ]
    nonces = _query(
        cluster, "SELECT count(*) AS n FROM panasa.delegation_nonces WHERE tenant_id = $1", TENANT
    )
    assert int(str(nonces[0]["n"])) >= 2  # every delegation's nonce is durably single-use
    assert _chain_valid(cluster)


def test_the_postgres_tree_cap_refuses_before_any_model_call(cluster: PgCluster) -> None:
    _orchestra(
        cluster,
        strategy="parallel",
        aggregation={"mode": "summarize"},
        limits={"tree_cost_budget_usd": 0.001},
    )
    for agent in ("orders-local", "billing-local", ORCHESTRATOR):
        cluster.start(agent)
    status, reply = cluster.chat(ORCHESTRATOR, "What is the status of order 42?")
    assert status == 200 and reply["status"] == "failed", reply
    assert reply["error_code"] == "budget_exceeded"
    attempts = _query(cluster, "SELECT count(*) AS n FROM panasa.model_tree_attempts")
    assert int(str(attempts[0]["n"])) == 0  # nothing held, so nothing sent


def test_parent_crash_is_recovered_without_re_execution_on_postgres(cluster: PgCluster) -> None:
    _orchestra(cluster)
    cluster.start("orders-local")
    cluster.start("billing-local")
    cluster.start(ORCHESTRATOR, PANASA_FAULT_INJECTION="exit_after_delegations:1")
    with contextlib.suppress(Exception):
        cluster.chat(ORCHESTRATOR, "What is the status of order 42?")
    assert cluster.wait_exit(ORCHESTRATOR) == 86
    assert [cluster.invoked("orders-local"), cluster.invoked("billing-local")] == [1, 0]
    cluster.start(ORCHESTRATOR)
    assert wait_for(
        lambda: bool(cluster.types(ORCHESTRATOR, "agent.orchestration.recovered")), LEASE_WAIT
    ), cluster.log(ORCHESTRATOR)
    assert wait_for(lambda: cluster.invoked("billing-local") == 1, 30)
    assert cluster.invoked("orders-local") == 1  # never re-executed


def test_specialist_hitl_survives_restarts_on_postgres(cluster: PgCluster) -> None:
    cluster.deploy_orchestra(
        [specialist_definition("payer-local", accept_risk="HIGH")],
        grants={"payer-local": {"max_risk": "HIGH"}},
    )
    cluster.approve_orchestra()
    cluster.start("payer-local")
    cluster.start(ORCHESTRATOR)
    status, paused = cluster.chat(ORCHESTRATOR, TRANSFER)
    assert status == 202 and paused["approval_review_id"].startswith("SWAIT-"), paused
    cluster.kill(ORCHESTRATOR)
    cluster.kill("payer-local")
    cluster.start("payer-local")
    cluster.start(ORCHESTRATOR)
    wait_id = paused["approval_review_id"]
    assert cluster.resume(ORCHESTRATOR, wait_id)[0] == 409
    _, reviews = cluster.operator("payer-local", "GET", "/operator/reviews")
    [review] = [r for r in reviews["items"] if r["status"] == "pending"]
    assert cluster.decide("payer-local", review["review_id"]) == 200
    status, done = cluster.resume(ORCHESTRATOR, wait_id)
    assert status == 200 and done["status"] == "completed", done
    assert cluster.resume(ORCHESTRATOR, wait_id)[0] == 409
    assert cluster.types("payer-local", "tool.invoked") == ["tool.invoked"]


def _restart_database() -> None:
    """Restart THIS test run's disposable PostgreSQL container (every pooled connection dies)
    and wait until it is healthy again. P2-R1: only through the isolation guard, which refuses
    the persistent project and anything not owned by the run, before any Docker command."""
    guard = compose_isolation()
    for args in (
        ("restart", "postgres"),
        ("up", "-d", "--wait", "--no-build", "--pull", "never", "postgres"),
    ):
        done = guard.compose_run(args, timeout=300)
        assert done.returncode == 0, done.stderr.decode(errors="replace")[-2000:]


def test_a_database_restart_mid_review_loses_nothing_and_executes_once(
    cluster: PgCluster,
) -> None:
    """D16-C C4: the database restarts while a run waits for a human. The running runtime
    (never restarted) reconnects on its own, the pending review survives, the decision and
    resume work, the tool runs exactly once, and new chats are served."""
    cluster.deploy_standard(example_definition(TENANT, "agent-local"))
    cluster.start("agent-local")
    status, paused = cluster.chat("agent-local", TRANSFER)
    assert status == 202 and paused["hitl_pending"], paused
    review = paused["approval_review_id"]

    _restart_database()

    assert cluster.decide("agent-local", review) == 200, cluster.log("agent-local")
    status, done = cluster.resume("agent-local", review)
    assert status == 200 and done["status"] == "completed", done
    assert done["run_id"] == paused["run_id"]
    assert cluster.resume("agent-local", review)[0] == 409  # never twice
    assert cluster.types("agent-local", "tool.invoked") == ["tool.invoked"]
    status, answer = cluster.chat("agent-local", "What is the status of order 42?", "s-2")
    assert status == 200 and answer["status"] == "completed", answer
    assert _chain_valid(cluster)


LOOKUP = '#tool lookup {"q": "order 42"}'


def _reconciliations(cluster: PgCluster, agent: str) -> list[dict[str, object]]:
    status, body = cluster.operator(agent, "GET", "/operator/reconciliations")
    assert status == 200, body
    return list(body["items"])


def test_a_crash_after_a_tool_ran_is_reconciled_and_never_re_executed(
    cluster: PgCluster,
) -> None:
    """D16-C recovery review: the runtime dies after the tool's external effect and before
    anything recorded its completion. Nothing executes it again; the sweep opens a
    reconciliation item; a human records the outcome (audited)."""
    cluster.deploy_standard(example_definition(TENANT, "agent-local"))
    cluster.start("agent-local", PANASA_FAULT_INJECTION="exit_after_tool:1")
    with contextlib.suppress(Exception):
        cluster.chat("agent-local", LOOKUP)
    assert cluster.wait_exit("agent-local") == 86  # crashed right after the tool returned
    started = _query(
        cluster,
        "SELECT state, tool_name FROM panasa.tool_attempts WHERE tenant_id = $1",
        TENANT,
    )
    assert started == [{"state": "started", "tool_name": "lookup"}]  # written ahead
    cluster.start("agent-local")
    assert wait_for(lambda: bool(_reconciliations(cluster, "agent-local")), LEASE_WAIT)
    [item] = _reconciliations(cluster, "agent-local")
    assert item["kind"] == "tool_outcome_unknown" and item["tool_name"] == "lookup"
    assert item["resolution"] is None
    assert cluster.types("agent-local", "tool.invoked") == []  # never executed again
    assert cluster.resolve("agent-local", item["item_id"], "executed")[0] == 200
    assert cluster.resolve("agent-local", item["item_id"], "executed")[0] == 409  # once
    [resolved] = _reconciliations(cluster, "agent-local")
    assert resolved["resolution"] == "executed" and resolved["resolved_by"] == "reviewer-1"
    actions = [
        e["action"] for e in cluster.audit("agent-local") if e["event_type"] == "tool.failed"
    ]
    assert actions.count("reconciliation.opened") == 1
    assert actions.count("reconciliation.resolved") == 1
    assert _chain_valid(cluster)


def test_a_crash_after_the_approval_claim_is_reconciled_never_executed(
    cluster: PgCluster,
) -> None:
    """D16-C recovery review: the approval is consumed (claimed) and the runtime dies
    before the run continues. The review cannot be resumed again (single use) and the tool
    is never run; the sweep opens a reconciliation item for a human."""
    cluster.deploy_standard(example_definition(TENANT, "agent-local"))
    cluster.start("agent-local")
    status, paused = cluster.chat("agent-local", TRANSFER)
    assert status == 202 and paused["hitl_pending"], paused
    review = paused["approval_review_id"]
    assert cluster.decide("agent-local", review) == 200
    cluster.kill("agent-local")
    cluster.start("agent-local", PANASA_FAULT_INJECTION="exit_after_claim:1")
    with contextlib.suppress(Exception):
        cluster.resume("agent-local", review)
    assert cluster.wait_exit("agent-local") == 86  # crashed right after the claim
    cluster.start("agent-local")
    assert cluster.resume("agent-local", review)[0] == 409  # consumed: never twice
    assert wait_for(lambda: bool(_reconciliations(cluster, "agent-local")), LEASE_WAIT)
    [item] = _reconciliations(cluster, "agent-local")
    assert item["kind"] == "approved_resume_interrupted" and item["review_id"] == review
    assert cluster.types("agent-local", "tool.invoked") == []
    attempts = _query(cluster, "SELECT count(*) AS n FROM panasa.tool_attempts")
    assert attempts == [{"n": 0}]
