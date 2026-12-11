"""D16F F7.2 on the runtime: correlation, interruption-aware resume and cancellation, operator
visibility of unresolved runs, terminal-state reconciliation and evidence-based journal
settlement.

The PostgreSQL tests compose the REAL runtime in-process on an isolated disposable database
(real migrations, the tenant's own runtime login, the real asyncpg pool): no production
component is replaced. Lease expiry and staleness are produced by moving the stored database
times back with the bootstrap role (time travel only; nothing else is written)."""

import contextlib
import json
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from agent_harness.execution import FINALIZED_DATA_KEY, TOOL_ATTEMPTS_DATA_KEY
from agent_harness.key_ring import SecretStoreKeyRing
from panasa_providers_local.auth_context import local_recovery_context, local_token
from panasa_providers_local.keys import LocalKeyFile
from panasa_providers_local.runner import write_example
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.pools import PoolExhaustedError
from panasa_runtime_core.contracts import utc_now
from panasa_runtime_core.contracts.checkpoint_integrity import (
    HmacCheckpointSealer,
    payload_digest,
)
from panasa_runtime_core.contracts.execution import ExecutionStatus
from panasa_runtime_core.framework import run_state_from_payload, run_state_payload

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import OPERATOR_TOKEN_FILE, compose_runtime
from tests.asgi import call
from tests.conftest import local_env
from tests.pg_support import PgWorld, admin_settings

LOOKUP = '#tool lookup {"q": "order 42"}'
OPERATOR = "operator-token-for-tests"


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "local"
    write_example(data, data / "catalog.json")
    (data / OPERATOR_TOKEN_FILE).write_text(OPERATOR, encoding="utf-8")
    return data


async def _composed(data: Path, **env: str) -> tuple[Any, Any, str]:
    composition = await compose_runtime(local_env(data, **env))
    return composition, create_app(composition), local_token(data / "developer_token")


def _raising(error: BaseException) -> Any:
    async def fail(*_: Any, **__: Any) -> Any:
        raise error

    return fail


# --- correlation (P1-6) -------------------------------------------------------------------


async def test_a_valid_correlation_id_is_used_and_echoed(data_dir: Path) -> None:
    composition, app, token = await _composed(data_dir)
    headers: dict[str, str] = {}
    status, body = await call(
        app,
        "POST",
        "/chat",
        body={"message": LOOKUP, "session_id": "s-1"},
        token=token,
        headers={"X-Correlation-ID": "cor-client-0001"},
        response_headers=headers,
    )
    assert status == 200 and headers["x-correlation-id"] == "cor-client-0001"
    events = [
        e
        for e in composition.providers.audit.events()
        if e.get("attributes", {}).get("run_id") == body["run_id"]
    ]
    assert events and {e["request_id"] for e in events} == {"cor-client-0001"}
    tool = [e for e in events if e["event_type"] == "tool.invoked"]
    assert tool and tool[0]["attributes"]["tool_call_id"] and tool[0]["attributes"]["run_id"]


@pytest.mark.parametrize("value", ["bad id", "x" * 80, "short", "naïve-0001"])
async def test_an_invalid_correlation_id_is_replaced_never_echoed(
    data_dir: Path, value: str
) -> None:
    _, app, token = await _composed(data_dir)
    headers: dict[str, str] = {}
    status, _ = await call(
        app,
        "POST",
        "/chat",
        body={"message": "hello", "session_id": "s-1"},
        token=token,
        headers={"X-Correlation-ID": value},
        response_headers=headers,
    )
    assert status == 200
    assert headers["x-correlation-id"] != value and headers["x-correlation-id"].startswith("cor-")


# --- P0-3: resume and cancel never answer 500 on a store failure ---------------------------


@pytest.mark.parametrize(
    ("error", "detail", "hint"),
    [
        (PoolExhaustedError("connection_budget_exhausted"), "runtime_busy", True),
        (ConnectionError("db down"), "dependency_unavailable", False),
    ],
)
async def test_a_resume_lookup_failure_is_retry_safe_backpressure(
    data_dir: Path, error: BaseException, detail: str, hint: bool
) -> None:
    composition, app, token = await _composed(data_dir)
    composition.providers.hitl.run_id_of = _raising(error)
    headers: dict[str, str] = {}
    status, body = await call(
        app, "POST", "/approvals/rev-1/resume", token=token, response_headers=headers
    )
    assert (status, body["detail"], body["retry_safe"]) == (503, detail, True)
    assert ("retry-after" in headers) is hint


async def test_a_raw_store_failure_inside_resume_is_never_a_500(data_dir: Path) -> None:
    composition, app, token = await _composed(data_dir)

    async def run_of(*_: Any) -> str:
        return "run-0123456789abcdef"

    composition.providers.hitl.run_id_of = run_of
    composition.providers.state.load = _raising(ConnectionError("lost"))
    status, body = await call(app, "POST", "/approvals/rev-1/resume", token=token)
    assert status == 503 and body["retry_safe"] is True  # before the claim: safe to retry


# --- PostgreSQL: atomic finalisation, visibility, terminal sweep, evidence settlement -----


@pytest.fixture
async def world(tmp_path: Path) -> AsyncIterator[PgWorld]:
    w = PgWorld(tmp_path / "db")
    await w.create()
    try:
        yield w
    finally:
        await w.drop()


async def _pg(world: PgWorld, data: Path) -> tuple[Any, Any, str]:
    return await _composed(data, **world.env())


async def _bootstrap(world: PgWorld, sql: str, *args: Any) -> None:
    """Time travel only (the bootstrap role moves stored database times back)."""
    admin = await connect(admin_settings("postgres", world.name), application_name="test")
    try:
        await admin.execute(sql, *args)
    finally:
        await admin.close()


async def _latest(composition: Any, run_id: str) -> Any:
    context = local_recovery_context(composition.tenant_id, composition.agent_id)
    checkpoint = await composition.providers.state.load(run_id, context)
    payload = await composition.providers.payloads.get(context, checkpoint.payload_ref)
    return checkpoint, run_state_from_payload(payload)


async def _crashed(composition: Any, data: Path, checkpoint: Any, crashed: Any) -> None:
    """Store ``crashed`` as a new run exactly as the runtime itself would have written it
    before dying: payload plus a checkpoint sealed with the runtime's own subject key ring
    (P2-R1 D-F03-1). An unsealed checkpoint is a pre-P2R1 one, refused as legacy."""
    run_id = crashed.execution.run_id
    context = local_recovery_context(composition.tenant_id, composition.agent_id)
    payload = run_state_payload(crashed)
    ref = await composition.providers.payloads.put(context, run_id, 0, payload)
    ring = SecretStoreKeyRing(
        LocalKeyFile(data / "subject_keys.json"), retention=timedelta(days=30)
    )
    await ring.refresh()
    sealed = HmacCheckpointSealer(ring).seal(
        checkpoint.model_copy(update={"run_id": run_id, "sequence": 0, "payload_ref": ref}),
        payload_digest(payload),
    )
    await composition.providers.state.save(sealed, None)


async def test_a_completed_run_is_finalized_with_its_audit_in_one_commit(
    world: PgWorld, data_dir: Path
) -> None:
    composition, app, token = await _pg(world, data_dir)
    try:
        status, body = await call(
            app, "POST", "/chat", body={"message": LOOKUP, "session_id": "s-1"}, token=token
        )
        assert status == 200
        run_id = body["run_id"]
        _, state = await _latest(composition, run_id)
        assert state.data[FINALIZED_DATA_KEY]["status"] == "completed"
        evidence = state.data[TOOL_ATTEMPTS_DATA_KEY]
        assert len(evidence) == 1 and next(iter(evidence.values()))["outcome"] == "success"
        rows = await world.query(
            "SELECT event::jsonb AS e FROM panasa.audit_events WHERE "
            "event::jsonb ->> 'event_id' = $1",
            state.data[FINALIZED_DATA_KEY]["event_id"],
        )
        assert len(rows) == 1
        [states] = [
            s for s in await composition.providers.stores.run_states() if s["run_id"] == run_id
        ]
        assert states["finalized"] is True
    finally:
        await composition.aclose()


async def test_an_unaudited_run_stays_visible_and_is_settled_by_the_terminal_sweep(
    world: PgWorld, data_dir: Path
) -> None:
    """A RUNNING run whose process died (no audit at all) is listed for the operator as
    unresolved, then settled exactly once as ``run_abandoned`` with its final event."""
    composition, app, token = await _pg(world, data_dir)
    try:
        status, body = await call(
            app, "POST", "/chat", body={"message": "hello", "session_id": "s-1"}, token=token
        )
        assert status == 200
        # Simulate a crashed run: copy the finished run's state as a NEW RUNNING run whose
        # process is gone (never finalised, no audit event).
        checkpoint, state = await _latest(composition, body["run_id"])
        crashed_id = "run-" + "c" * 32
        execution = state.execution.model_copy(
            update={"run_id": crashed_id, "status": ExecutionStatus.RUNNING}
        )
        data = {k: v for k, v in state.data.items() if k != FINALIZED_DATA_KEY}
        crashed = state.model_copy(update={"execution": execution, "data": data, "sequence": 0})
        await _crashed(composition, data_dir, checkpoint, crashed)
        await _bootstrap(
            world,
            "UPDATE panasa.checkpoints SET created_at = now() - interval '2 hours', "
            "body = jsonb_set(body, '{created_at}', to_jsonb(now() - interval '2 hours')) "
            "WHERE run_id = $1",
            crashed_id,
        )
        status, runs = await call(app, "GET", f"/operator/runs/{crashed_id}", token=OPERATOR)
        assert status == 200
        assert runs["unresolved"] is True and runs["audited"] is False
        assert runs["state_status"] == "running"
        assert await composition.terminal_sweep() == [crashed_id]
        assert await composition.terminal_sweep() == []  # exactly once
        _, settled = await _latest(composition, crashed_id)
        assert settled.execution.status.value == "failed"
        assert settled.data[FINALIZED_DATA_KEY]["status"] == "failed"
        rows = await world.query(
            "SELECT event::jsonb AS e FROM panasa.audit_events WHERE "
            "event::jsonb ->> 'event_id' = $1",
            settled.data[FINALIZED_DATA_KEY]["event_id"],
        )
        assert [json.loads(r["e"])["attributes"]["reason_code"] for r in rows] == ["run_abandoned"]
        status, after = await call(app, "GET", f"/operator/runs/{crashed_id}", token=OPERATOR)
        assert after["unresolved"] is False and after["finalized"] is True
    finally:
        await composition.aclose()


async def test_a_lost_finish_write_is_settled_from_evidence_without_a_human_item(
    world: PgWorld, data_dir: Path
) -> None:
    """F7.1 finding 4: the tool returned, its finish write failed (pool pressure); the run
    completed. The sweep settles the attempt from the run's saved evidence: no false
    reconciliation item, the attempt ``finished`` with the recorded outcome."""
    composition, app, token = await _pg(world, data_dir)
    try:
        journal = composition.providers.stores.tool_journal
        journal.finish_operation = _raising(PoolExhaustedError("critical_connections_exhausted"))
        status, body = await call(
            app, "POST", "/chat", body={"message": LOOKUP, "session_id": "s-1"}, token=token
        )
        assert status == 200
        rows = await world.query(
            "SELECT state FROM panasa.tool_attempts WHERE run_id = $1", body["run_id"]
        )
        assert [r["state"] for r in rows] == ["started"]  # the finish write was lost
        await _bootstrap(
            world,
            "UPDATE panasa.tool_attempts SET lease_until = now() - interval '1 hour', "
            "started_at = now() - interval '2 hours' WHERE run_id = $1",
            body["run_id"],
        )
        reconciliation = composition.providers.stores.reconciliation
        settled = await composition._settle_from_evidence(
            reconciliation, utc_now() + timedelta(hours=1)
        )
        assert settled == 1
        rows = await world.query(
            "SELECT state, outcome FROM panasa.tool_attempts WHERE run_id = $1", body["run_id"]
        )
        assert [(r["state"], r["outcome"]) for r in rows] == [("finished", "success")]
        opened = await reconciliation.detect(utc_now() + timedelta(hours=1), utc_now())
        assert [i for i in opened if i.run_id == body["run_id"]] == []
        reconciled = await world.query(
            "SELECT count(*) AS n FROM panasa.audit_events WHERE event::jsonb ->> 'event_type' = "
            "'tool.outcome_reconciled' AND event::jsonb -> 'attributes' ->> 'run_id' = $1",
            body["run_id"],
        )
        assert reconciled[0]["n"] == 1
    finally:
        await composition.aclose()


async def test_mismatched_evidence_is_fenced_as_before(world: PgWorld, data_dir: Path) -> None:
    composition, app, token = await _pg(world, data_dir)
    try:
        journal = composition.providers.stores.tool_journal
        journal.finish_operation = _raising(PoolExhaustedError("critical_connections_exhausted"))
        status, body = await call(
            app, "POST", "/chat", body={"message": LOOKUP, "session_id": "s-1"}, token=token
        )
        assert status == 200
        # another owner took the attempt over meanwhile (its token differs from the evidence)
        await _bootstrap(
            world,
            "UPDATE panasa.tool_attempts SET claim_token = 'another-owner', lease_until = now() "
            "- interval '1 hour', started_at = now() - interval '2 hours' WHERE run_id = $1",
            body["run_id"],
        )
        reconciliation = composition.providers.stores.reconciliation
        assert (
            await composition._settle_from_evidence(reconciliation, utc_now() + timedelta(hours=1))
            == 0
        )
        opened = await reconciliation.detect(utc_now() + timedelta(hours=1), utc_now())
        assert [i.run_id for i in opened] == [body["run_id"]]
    finally:
        await composition.aclose()


# --- D16F F7 closure: expired paused executions (real PostgreSQL) --------------------------

TRANSFER = '#tool wire_transfer {"amount": 10}'


async def test_an_expired_review_is_settled_by_the_terminal_sweep_and_never_resumed(
    world: PgWorld, data_dir: Path
) -> None:
    """A run paused on a real HITL review whose deadline passed (expiry evaluated by the
    PostgreSQL HITL store) is settled exactly once by the existing terminal sweep:
    ``failed`` / ``review_expired`` with its final event committed atomically; the late
    resume is refused and nothing executes. An unexpired pause is never touched."""
    composition, app, token = await _pg(world, data_dir)
    try:
        status, paused = await call(
            app, "POST", "/chat", body={"message": TRANSFER, "session_id": "s-x"}, token=token
        )
        assert status == 202 and paused["hitl_pending"] is True
        run_id, review = paused["run_id"], paused["approval_review_id"]
        await _bootstrap(
            world,
            "UPDATE panasa.checkpoints SET created_at = now() - interval '2 hours', "
            "body = jsonb_set(body, '{created_at}', to_jsonb(now() - interval '2 hours')) "
            "WHERE run_id = $1",
            run_id,
        )
        assert await composition.terminal_sweep() == []  # paused, review not expired
        await _bootstrap(
            world,
            "UPDATE panasa.reviews SET requested_at = now() - interval '26 hours', "
            "expires_at = now() - interval '1 hour' WHERE review_id = $1",
            review,
        )
        assert await composition.terminal_sweep() == [run_id]
        assert await composition.terminal_sweep() == []  # exactly once
        _, settled = await _latest(composition, run_id)
        assert settled.execution.status.value == "failed" and settled.pending is None
        rows = await world.query(
            "SELECT event::jsonb AS e FROM panasa.audit_events WHERE "
            "event::jsonb ->> 'event_id' = $1",
            settled.data[FINALIZED_DATA_KEY]["event_id"],
        )
        [event] = [json.loads(r["e"]) for r in rows]
        assert event["attributes"]["reason_code"] == "review_expired"
        assert event["attributes"]["pause_kind"] == "tool_approval"
        claimed = await world.query(
            "SELECT claimed FROM panasa.reviews WHERE review_id = $1", review
        )
        assert claimed == [{"claimed": True}]  # no late resume can take it
        status, late = await call(app, "POST", f"/approvals/{review}/resume", token=token)
        assert status == 409, late
        journal = await world.query(
            "SELECT count(*) AS n FROM panasa.tool_attempts WHERE run_id = $1", run_id
        )
        assert journal == [{"n": 0}]  # the approval-gated tool never started
        status, view = await call(app, "GET", f"/operator/runs/{run_id}", token=OPERATOR)
        assert status == 200 and view["finalized"] is True and view["unresolved"] is False
    finally:
        await composition.aclose()


# --- D16F F7 closure (section 4): complete database outage of the tenant database ----------


async def _database_available(world: PgWorld, available: bool) -> None:
    """A REAL outage of the disposable database only (never the shared cluster): new
    connections are refused and every existing session is ended."""
    admin = await connect(admin_settings("postgres", "postgres"), application_name="test")
    try:
        await admin.execute(
            f'ALTER DATABASE "{world.name}" ALLOW_CONNECTIONS {"true" if available else "false"}'
        )
        if not available:
            await admin.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = $1 AND pid <> pg_backend_pid()",
                world.name,
            )
    finally:
        await admin.close()


async def test_an_unsealed_legacy_abandoned_run_stays_visible_and_is_never_settled(
    world: PgWorld, data_dir: Path
) -> None:
    """P2-R1 Gap 1: a RUNNING run whose checkpoint predates D-F03-1 (no seal) is never
    silently trusted. The terminal sweep refuses to settle it (nothing is written); the run
    stays visible to the operator as unresolved, and the read-only readiness report lists it
    for draining before the upgrade."""
    composition, app, token = await _pg(world, data_dir)
    try:
        status, body = await call(
            app, "POST", "/chat", body={"message": "hello", "session_id": "s-1"}, token=token
        )
        assert status == 200
        checkpoint, state = await _latest(composition, body["run_id"])
        legacy_id = "run-" + "e" * 32
        execution = state.execution.model_copy(
            update={"run_id": legacy_id, "status": ExecutionStatus.RUNNING}
        )
        data = {k: v for k, v in state.data.items() if k != FINALIZED_DATA_KEY}
        legacy = state.model_copy(update={"execution": execution, "data": data, "sequence": 0})
        context = local_recovery_context(composition.tenant_id, composition.agent_id)
        ref = await composition.providers.payloads.put(
            context, legacy_id, 0, run_state_payload(legacy)
        )
        unsealed = checkpoint.model_copy(
            update={
                "run_id": legacy_id,
                "sequence": 0,
                "payload_ref": ref,
                "payload_digest": None,
                "payload_mac": None,
                "payload_key_version": None,
            }
        )
        await composition.providers.state.save(unsealed, None)
        await _bootstrap(
            world,
            "UPDATE panasa.checkpoints SET created_at = now() - interval '2 hours', "
            "body = jsonb_set(body, '{created_at}', to_jsonb(now() - interval '2 hours')) "
            "WHERE run_id = $1",
            legacy_id,
        )
        assert await composition.terminal_sweep() == []
        rows = await world.query(
            "SELECT sequence FROM panasa.checkpoints WHERE run_id = $1", legacy_id
        )
        assert [r["sequence"] for r in rows] == [0]  # nothing written for it
        status, view = await call(app, "GET", f"/operator/runs/{legacy_id}", token=OPERATOR)
        assert status == 200
        assert view["unresolved"] is True and view["state_status"] == "running"
    finally:
        await composition.aclose()


async def test_after_a_complete_outage_admitted_runs_are_found_and_nothing_is_resent(
    world: PgWorld, data_dir: Path
) -> None:
    """While the tenant database is unavailable no request answers 500 and nothing is claimed
    to be persisted; when it returns, the admitted (crashed) run is discoverable and settled
    with its final event, and the uncertain tool attempt is resolved from evidence, never
    sent again."""
    composition, app, token = await _pg(world, data_dir)
    try:
        # 1. an uncertain external operation: the tool ran, its finish write was lost
        journal = composition.providers.stores.tool_journal
        real_finish = journal.finish_operation
        journal.finish_operation = _raising(PoolExhaustedError("critical_connections_exhausted"))
        status, body = await call(
            app, "POST", "/chat", body={"message": LOOKUP, "session_id": "s-1"}, token=token
        )
        assert status == 200
        journal.finish_operation = real_finish
        tool_run = body["run_id"]
        # 2. an admitted run whose process died (RUNNING, never finalised)
        checkpoint, state = await _latest(composition, tool_run)
        crashed_id = "run-" + "d" * 32
        execution = state.execution.model_copy(
            update={"run_id": crashed_id, "status": ExecutionStatus.RUNNING}
        )
        data = {k: v for k, v in state.data.items() if k != FINALIZED_DATA_KEY}
        crashed = state.model_copy(update={"execution": execution, "data": data, "sequence": 0})
        await _crashed(composition, data_dir, checkpoint, crashed)
        # 3. complete outage of the tenant database
        await _database_available(world, False)
        try:
            status, refused = await call(
                app, "POST", "/chat", body={"message": "hello", "session_id": "s-2"}, token=token
            )
            assert status == 503, refused  # controlled refusal, never 500
            status, _ = await call(app, "GET", f"/operator/runs/{crashed_id}", token=OPERATOR)
            assert status != 500
            # the sweep cannot read state: it settles nothing and retries later
            with contextlib.suppress(OSError):
                assert await composition.terminal_sweep() == []
        finally:
            await _database_available(world, True)
        # 4. availability returns: the admitted run is discoverable, then settled once
        await _bootstrap(
            world,
            "UPDATE panasa.checkpoints SET created_at = now() - interval '2 hours', "
            "body = jsonb_set(body, '{created_at}', to_jsonb(now() - interval '2 hours')) "
            "WHERE run_id = $1",
            crashed_id,
        )
        view: dict[str, Any] = {}
        for _ in range(5):  # broken pooled connections are replaced on use
            status, view = await call(app, "GET", f"/operator/runs/{crashed_id}", token=OPERATOR)
            if status == 200:
                break
        assert status == 200 and view["unresolved"] is True
        assert await composition.terminal_sweep() == [crashed_id]
        assert await composition.terminal_sweep() == []
        # 5. the uncertain operation is resolved from evidence, never re-sent
        await _bootstrap(
            world,
            "UPDATE panasa.tool_attempts SET lease_until = now() - interval '1 hour', "
            "started_at = now() - interval '2 hours' WHERE run_id = $1",
            tool_run,
        )
        settled = await composition._settle_from_evidence(
            composition.providers.stores.reconciliation, utc_now() + timedelta(hours=1)
        )
        assert settled == 1
        attempts = await world.query(
            "SELECT state, attempts FROM panasa.tool_attempts WHERE run_id = $1", tool_run
        )
        assert [(r["state"], r["attempts"]) for r in attempts] == [("finished", 1)]
        invoked = await world.query(
            "SELECT count(*) AS n FROM panasa.audit_events WHERE event::jsonb ->> 'event_type' = "
            "'tool.invoked' AND event::jsonb -> 'attributes' ->> 'run_id' = $1",
            tool_run,
        )
        assert invoked[0]["n"] == 1  # one send, ever
    finally:
        await composition.aclose()
