"""F3T-E1 (D16-C, 2026-11-13): automatic recovery of crashed STANDARD runs in REAL runtime
processes, LOCAL ONLY: development, PostgreSQL, a positively DISPOSABLE database with gated
migration 0024 activated, ``PANASA_RECOVER_STANDARD_RUNS=true``. Both engines.

The tool is the local keyed fake whose EXTERNAL system state lives in a file, so it survives a
runtime crash exactly like a real API: "no external effect executes twice" is checked against
what the external system actually received and applied.

Cases: a crash before the external effect (A: continued, applied once); a confirmed
successful effect (B: never re-executed, left to reconciliation); a confirmed failed effect
(C: the recorded rejection replayed, never resent); an unknown outcome (D: never resent,
reconciled); a missing principal-status service (refused, nothing sent); a crash DURING
recovery (recovered again later, applied once); duplicate recovery by two runtimes (exactly
one winner); terminal runs (never recovered). And the start-up refusals that need a real
database: a persistent (unmarked) database and a database without 0024."""

import asyncio
import contextlib
import os
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_local.auth_context import LOCAL_PRINCIPAL
from panasa_providers_local.standard_recovery import write_principal_status

from tests.pg_support import PgCluster, PgWorld, admin_settings
from tests.test_processes_pg_stores import _reconciliations
from tests.test_processes_recovery import LEASE_WAIT, wait_for
from tests.test_processes_tool_idempotency import AGENT, PAY, external, pay_definition

ON = {"PANASA_RECOVER_STANDARD_RUNS": "true"}
ACTIVE = {LOCAL_PRINCIPAL: {"active": True, "may_invoke": True, "scopes": []}}


@pytest.fixture(params=["local", "langgraph"])
def cluster(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[PgCluster]:
    world = PgWorld(tmp_path / "db", activate=frozenset({"run_recovery_identities"}))
    asyncio.run(world.create())
    c = PgCluster(tmp_path / "cluster", world, engine=request.param)
    try:
        yield c
    finally:
        c.stop_all()
        _keep_logs(c, request.node.name)
        asyncio.run(world.drop())
    assert not c.egress_attempts(), c.egress_attempts()


def _keep_logs(cluster: PgCluster, test: str) -> None:
    """P5 (2026-11-13): with ``PANASA_TEST_EVIDENCE_DIR`` set, keep EVERY runtime process log
    of this test in full (the first failure was diagnosed from a truncated tail only)."""
    target = os.environ.get("PANASA_TEST_EVIDENCE_DIR", "")
    if not target:
        return
    destination = Path(target) / test.replace("[", "_").replace("]", "")
    destination.mkdir(parents=True, exist_ok=True)
    for log in cluster.root.glob("*.log"):
        shutil.copy(log, destination / log.name)


def deploy(cluster: PgCluster, *, status: bool = True, keyed: bool = True) -> None:
    cluster.deploy_standard(pay_definition(keyed=keyed))
    if status:
        write_principal_status(cluster.data(AGENT), ACTIVE)


def start(cluster: PgCluster, script: str = "", **extra: str) -> None:
    cluster.start(
        AGENT,
        PANASA_LOCAL_EXTERNAL_SYSTEM="1",
        PANASA_LOCAL_EXTERNAL_SCRIPT=script,
        **ON,
        **extra,
    )


def crash(cluster: PgCluster, fault: str, script: str = "") -> None:
    start(cluster, script, PANASA_FAULT_INJECTION=fault)
    with contextlib.suppress(Exception):
        cluster.chat(AGENT, PAY)
    assert cluster.wait_exit(AGENT) == 86, cluster.log(AGENT)


def recovered(cluster: PgCluster, phase: str | None = None) -> list[dict[str, Any]]:
    events = [
        e for e in cluster.audit(AGENT) if "run.recovered" in (e.get("event_type"), e.get("action"))
    ]
    if phase is None:
        return events
    return [e for e in events if e.get("attributes", {}).get("recovery_phase") == phase]


def identities(cluster: PgCluster) -> int:
    rows = asyncio.run(
        cluster.world.query("SELECT count(*) AS n FROM panasa.run_recovery_identities")
    )
    return int(rows[0]["n"])


# --- A: a crash before the external effect -------------------------------------------------


def test_a_crash_before_the_effect_is_recovered_and_applied_exactly_once(
    cluster: PgCluster,
) -> None:
    deploy(cluster)
    crash(cluster, "exit_before_begin:1")
    assert external(cluster)["received"] == []  # nothing was sent before the crash
    start(cluster)
    assert wait_for(lambda: bool(recovered(cluster, "completed")), LEASE_WAIT), cluster.log(AGENT)
    state = external(cluster)
    assert len(state["received"]) == 1 and len(state["effects"]) == 1  # exactly once
    [done] = recovered(cluster, "completed")
    assert done["attributes"]["recovery_case"] == "A"
    assert done["principal_id"] == LOCAL_PRINCIPAL  # continued as the ORIGINAL initiator
    assert wait_for(lambda: identities(cluster) == 0, 30)  # retired at termination


# --- B: a confirmed successful effect ------------------------------------------------------


def test_a_confirmed_success_is_never_re_executed(cluster: PgCluster) -> None:
    deploy(cluster)
    crash(cluster, "exit_after_finish:1")
    assert len(external(cluster)["effects"]) == 1
    start(cluster)
    assert wait_for(lambda: bool(recovered(cluster, "refused")), LEASE_WAIT), cluster.log(AGENT)
    [refused] = recovered(cluster, "refused")[:1]
    assert refused["attributes"]["recovery_case"] == "B"
    assert recovered(cluster, "completed") == []
    state = external(cluster)
    assert len(state["received"]) == 1 and len(state["effects"]) == 1  # never resent


# --- C: a confirmed failed effect ----------------------------------------------------------


def test_a_confirmed_failure_is_replayed_never_resent(cluster: PgCluster) -> None:
    deploy(cluster)
    crash(cluster, "exit_after_finish:1", script="reject")
    assert len(external(cluster)["received"]) == 1 and external(cluster)["effects"] == []
    start(cluster)
    assert wait_for(lambda: bool(recovered(cluster, "completed")), LEASE_WAIT), cluster.log(AGENT)
    [done] = recovered(cluster, "completed")
    assert done["attributes"]["recovery_case"] == "C"
    state = external(cluster)
    assert len(state["received"]) == 1 and state["effects"] == []  # replayed, not resent


# --- D: an unknown outcome -----------------------------------------------------------------


def test_an_unknown_outcome_is_never_resent_and_goes_to_reconciliation(
    cluster: PgCluster,
) -> None:
    deploy(cluster)
    crash(cluster, "exit_after_tool:1")
    start(cluster)
    assert wait_for(lambda: bool(_reconciliations(cluster, AGENT)), LEASE_WAIT), cluster.log(AGENT)
    assert recovered(cluster, "completed") == []
    assert any(e["attributes"]["recovery_case"] == "D" for e in recovered(cluster, "refused"))
    state = external(cluster)
    assert len(state["received"]) == 1 and len(state["effects"]) == 1  # never resent


# --- the principal-status service ----------------------------------------------------------


def test_a_missing_principal_status_service_refuses_and_sends_nothing(
    cluster: PgCluster,
) -> None:
    deploy(cluster, status=False)  # no principal_status.json: the service is unavailable
    crash(cluster, "exit_before_begin:1")
    start(cluster)
    assert wait_for(lambda: bool(recovered(cluster, "refused")), LEASE_WAIT), cluster.log(AGENT)
    reasons = {e["attributes"]["reason_code"] for e in recovered(cluster, "refused")}
    assert reasons == {"principal_inactive"}
    assert recovered(cluster, "completed") == []
    assert external(cluster)["received"] == []


def test_a_revoked_principal_is_refused(cluster: PgCluster) -> None:
    deploy(cluster)
    crash(cluster, "exit_before_begin:1")
    write_principal_status(
        cluster.data(AGENT), {LOCAL_PRINCIPAL: {"active": False, "may_invoke": True}}
    )
    start(cluster)
    assert wait_for(lambda: bool(recovered(cluster, "refused")), LEASE_WAIT), cluster.log(AGENT)
    assert recovered(cluster, "completed") == []
    assert external(cluster)["received"] == []


def test_a_revocation_after_the_recovery_check_stops_the_tool_call(cluster: PgCluster) -> None:
    """P5 (deterministic): the principal is authorised at the recovery check and revoked
    immediately afterwards; the recovered run's tool-time revalidation (F3T-D3) refuses, so
    the external system receives NOTHING."""
    deploy(cluster)
    crash(cluster, "exit_before_begin:1")
    start(cluster, PANASA_FAULT_INJECTION="revoke_principal_after:1")
    assert wait_for(
        lambda: any(
            e.get("attributes", {}).get("reason_code") == "recovery_principal_inactive"
            for e in cluster.audit(AGENT)
        ),
        LEASE_WAIT,
    ), cluster.log(AGENT)
    wait_for(lambda: False, 5)  # further sweeps
    assert external(cluster)["received"] == []
    # the recovered run failed closed: audited as ERROR with its outcome, never as a success
    completed = recovered(cluster, "completed")
    assert completed and all(e["result"] == "error" for e in completed), completed
    assert all(e["attributes"]["run_status"] == "failed" for e in completed)


def test_a_transient_start_up_check_failure_is_retried(cluster: PgCluster) -> None:
    """P5: the start-up database check survives two transient failures (retried)."""
    deploy(cluster)
    start(cluster, PANASA_FAULT_INJECTION="fail_recovery_precheck:2")
    status, body = cluster.chat(AGENT, PAY)
    assert status == 200 and body["status"] == "completed", (body, cluster.log(AGENT))


def test_a_persistent_start_up_check_failure_is_refused_with_its_class(cluster: PgCluster) -> None:
    """P5: three failures refuse start-up with a DISTINCT code naming the exception class,
    never the misleading "not disposable" of the first run."""
    deploy(cluster)
    popen = cluster.spawn(
        AGENT,
        PANASA_LOCAL_EXTERNAL_SYSTEM="1",
        PANASA_FAULT_INJECTION="fail_recovery_precheck:3",
        **ON,
    )
    assert popen.wait(timeout=90) != 0
    log = cluster.log(AGENT)
    assert "standard_run_recovery_store_unverifiable:ConnectionError" in log
    assert "standard_run_recovery_store_not_disposable" not in log


# --- a crash DURING recovery ---------------------------------------------------------------


def test_a_crash_during_recovery_is_recovered_again_and_applied_once(
    cluster: PgCluster,
) -> None:
    deploy(cluster)
    crash(cluster, "exit_on_model_call:1")
    # the recovering process itself dies before the tool's write-ahead record
    start(cluster, PANASA_FAULT_INJECTION="exit_before_begin:1")
    assert cluster.wait_exit(AGENT, timeout=LEASE_WAIT + 30) == 86, cluster.log(AGENT)
    assert external(cluster)["received"] == []
    start(cluster)
    assert wait_for(lambda: bool(recovered(cluster, "completed")), LEASE_WAIT), cluster.log(AGENT)
    state = external(cluster)
    assert len(state["received"]) == 1 and len(state["effects"]) == 1
    assert len(recovered(cluster, "completed")) == 1


# --- duplicate recovery attempts -----------------------------------------------------------


def test_two_runtimes_recovering_the_same_run_have_exactly_one_winner(
    cluster: PgCluster,
) -> None:
    from tests.cluster import free_port

    deploy(cluster)
    crash(cluster, "exit_before_begin:1")
    second = cluster.spawn(
        AGENT,
        PANASA_LOCAL_EXTERNAL_SYSTEM="1",
        PANASA_RUNTIME_PORT=str(free_port()),
        **ON,
    )
    try:
        start(cluster)
        assert wait_for(lambda: bool(recovered(cluster, "completed")), LEASE_WAIT), cluster.log(
            AGENT
        )
        wait_for(lambda: False, 5)  # further sweeps of BOTH runtimes
    finally:
        second.kill()
        second.wait(timeout=30)
    assert len(recovered(cluster, "completed")) == 1
    state = external(cluster)
    assert len(state["received"]) == 1 and len(state["effects"]) == 1


# --- terminal runs -------------------------------------------------------------------------


def test_a_terminal_run_is_never_recovered(cluster: PgCluster) -> None:
    deploy(cluster)
    start(cluster)
    status, body = cluster.chat(AGENT, PAY)
    assert status == 200 and body["status"] == "completed", (body, cluster.log(AGENT))
    cluster.kill(AGENT)
    start(cluster)
    wait_for(lambda: False, LEASE_WAIT)  # well past the lease, many sweeps
    assert recovered(cluster) == []
    assert len(external(cluster)["effects"]) == 1
    assert identities(cluster) == 0


# --- start-up refusals against a real database ---------------------------------------------


def _start_refused(cluster: PgCluster) -> str:
    deploy(cluster)
    popen = cluster.spawn(AGENT, PANASA_LOCAL_EXTERNAL_SYSTEM="1", **ON)
    assert popen.wait(timeout=90) != 0
    return cluster.log(AGENT)


def test_a_persistent_unmarked_database_is_refused(cluster: PgCluster) -> None:
    async def unmark() -> None:
        from panasa_providers_postgres.connection import connect

        admin = await connect(admin_settings("postgres", "panasa"), application_name="test")
        try:  # what a persistent development database looks like: no test-harness marker
            await admin.execute(f'COMMENT ON DATABASE "{cluster.world.name}" IS NULL')
        finally:
            await admin.close()

    asyncio.run(unmark())
    try:
        assert "standard_run_recovery_store_not_disposable" in _start_refused(cluster)
    finally:
        asyncio.run(_remark(cluster))


async def _remark(cluster: PgCluster) -> None:
    from panasa_providers_postgres.connection import connect
    from panasa_providers_postgres.disposable import mark_disposable

    admin = await connect(admin_settings("postgres", "panasa"), application_name="test")
    try:  # restored so the fixture's own cleanup still identifies it as disposable
        await mark_disposable(admin, cluster.world.name, "runtime")
    finally:
        await admin.close()


def test_a_database_without_0024_is_refused(tmp_path: Path) -> None:
    world = PgWorld(tmp_path / "db")  # routine migrations only: 0024 not activated
    asyncio.run(world.create())
    c = PgCluster(tmp_path / "cluster", world)
    try:
        assert "standard_run_recovery_schema_not_activated" in _start_refused(c)
    finally:
        c.stop_all()
        asyncio.run(world.drop())
