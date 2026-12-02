"""D16F F7.2 (P1-5, P0-1) on the REAL database: the critical-write reserve inside the one
bounded tenant budget, the mandatory audit path, and the atomic commit of a run's final
checkpoint with its mandatory audit event.

No production component is replaced: real tenant logins, the real asyncpg pool, real
migrations. Faults are real (connections held, a backend terminated mid-transaction, a lost
commit acknowledgement simulated exactly as ``test_ambiguous_commit`` does)."""

import asyncio
import dataclasses
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import asyncpg
import pytest
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    Checkpoint,
    utc_now,
)
from panasa_runtime_core.contracts.audit import (
    AuditUnavailableError,
    RequiredAuditSink,
)
from panasa_runtime_core.contracts.state import CheckpointConflictError, RunFinalizer
from panasa_runtime_core.testing.builders import make_ctx

from panasa_providers_postgres import pools as pools_module
from panasa_providers_postgres.audit_stores import PgAuditSink, read_chain, verify_chain
from panasa_providers_postgres.pools import (
    PoolExhaustedError,
    ResolvedTenantPools,
    SingleTenantPools,
    retry_exhausted,
    tenant_tx,
)
from panasa_providers_postgres.runtime_stores import PgStateProvider
from tests.conftest import ProvisionedDatabase
from tests.test_runtime_stores import tenant_pools

TENANT = "tenant-f72-reserve"
CTX = make_ctx(tenant_id="tenant-f72-final")
_CLEANUP_TIMEOUT = 10.0
"""Test cleanup and verification reads only (B7, AR-20261202-B7-TEST-01); never a timeout of
the behaviour under test."""


async def _reserved_pools(
    database: ProvisionedDatabase,
    *,
    max_size: int = 3,
    reserved: int = 1,
    wait: float = 0.3,
    critical_wait: float = 0.5,
    min_size: int = 1,
) -> SingleTenantPools:
    return SingleTenantPools(
        TENANT,
        await database.tenant_settings(TENANT, "runtime"),
        application_name="test-f72-reserve",
        min_size=min_size,
        max_size=max_size,
        acquire_timeout=wait,
        reserved_connections=reserved,
        critical_acquire_timeout=critical_wait,
    )


async def _sessions(database: ProvisionedDatabase, tenant: str) -> int:
    credential = await database.tenant(tenant, "runtime")
    ops = await database.connection("panasa_ops")
    try:
        return int(
            await ops.fetchval(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND usename = $2",
                database.name,
                credential.role,
            )
        )
    finally:
        await ops.close()


# --- the reserve ---------------------------------------------------------------------------


async def test_normal_admissions_can_never_take_the_reserve(
    database: ProvisionedDatabase,
) -> None:
    pools = await _reserved_pools(database, max_size=3, reserved=1)
    try:
        pool = await pools.pool(TENANT)
        first, second = await pool.acquire(), await pool.acquire()  # the normal share (2)
        with pytest.raises(PoolExhaustedError, match=r"^connection_budget_exhausted$"):
            async with tenant_tx(pools, TENANT):
                pass  # a third normal admission is refused although one connection is free
        async with tenant_tx(pools, TENANT, critical=True) as db:  # the reserve serves it
            assert await db.fetchval("SELECT current_setting('app.tenant_id')") == TENANT
        assert await _sessions(database, TENANT) == 3  # never more than the one budget
        stats = pools.stats()[TENANT]
        assert stats["exhausted"] == 1 and stats["critical_exhausted"] == 0
        assert stats["reserved"] == 1 and stats["max"] == 3
        await pool.release(first)
        async with tenant_tx(pools, TENANT) as db:  # a released normal slot is reusable
            assert await db.fetchval("SELECT 1") == 1
        await pool.release(second)
    finally:
        await pools.close()


async def test_a_full_reserve_refuses_critical_writers_with_its_own_code(
    database: ProvisionedDatabase,
) -> None:
    pools = await _reserved_pools(database, max_size=2, reserved=1, critical_wait=0.2)
    try:
        pool = await pools.pool(TENANT)
        held = [await pool.acquire(), await pool.acquire(critical=True)]
        with pytest.raises(PoolExhaustedError, match=r"^critical_connections_exhausted$"):
            async with tenant_tx(pools, TENANT, critical=True):
                pass
        assert pools.stats()[TENANT]["critical_exhausted"] == 1
        for connection in held:
            await pool.release(connection)
    finally:
        await pools.close()


async def test_a_critical_writer_released_never_frees_a_normal_slot(
    database: ProvisionedDatabase,
) -> None:
    """A critical connection returned to the pool must not grow the normal share."""
    pools = await _reserved_pools(database, max_size=3, reserved=1)
    try:
        pool = await pools.pool(TENANT)
        for _ in range(5):
            async with tenant_tx(pools, TENANT, critical=True):
                pass
        first, second = await pool.acquire(), await pool.acquire()
        with pytest.raises(PoolExhaustedError):
            await pool.acquire()  # still only two normal connections
        await pool.release(first)
        await pool.release(second)
    finally:
        await pools.close()


def test_the_reserve_must_leave_a_normal_connection_and_needs_a_budget() -> None:
    async def resolve(tenant: str) -> None:
        return None

    with pytest.raises(ValueError, match="normal connection"):
        ResolvedTenantPools(
            resolve, application_name="t", max_size=2, acquire_timeout=1.0, reserved_connections=2
        )
    with pytest.raises(ValueError, match="budget"):
        ResolvedTenantPools(resolve, application_name="t", max_size=4, reserved_connections=1)
    with pytest.raises(ValueError, match="critical_acquire_timeout"):
        ResolvedTenantPools(
            resolve,
            application_name="t",
            max_size=4,
            acquire_timeout=1.0,
            reserved_connections=1,
            critical_acquire_timeout=0,
        )


async def test_retry_exhausted_retries_only_a_refusal_before_the_transaction() -> None:
    calls: list[str] = []

    async def refused_twice() -> str:
        calls.append("x")
        if len(calls) < 3:
            raise PoolExhaustedError("cluster_connections_exhausted")  # immediate refusal
        return "done"

    assert await retry_exhausted(refused_twice, delays=(0.0,)) == "done"
    assert len(calls) == 3

    waited: list[str] = []

    async def timed_out() -> None:
        waited.append("w")
        raise PoolExhaustedError("critical_connections_exhausted")  # already waited

    with pytest.raises(PoolExhaustedError):
        await retry_exhausted(timed_out, delays=(0.0,))
    assert waited == ["w"]  # never a second full wait: the total stays one timeout

    async def other_failure() -> None:
        calls.append("y")
        raise asyncpg.exceptions.UniqueViolationError("never retried")

    with pytest.raises(asyncpg.exceptions.UniqueViolationError):
        await retry_exhausted(other_failure, delays=(0.0,))
    assert calls.count("y") == 1  # anything that may have executed is never repeated


# --- mandatory audit -----------------------------------------------------------------------


def _event(event_id: str, tenant: str = TENANT) -> AuditEvent:
    return AuditEvent(
        event_id=event_id,
        timestamp=utc_now(),
        tenant_id=tenant,
        agent_id="agent-f72",
        event_type=AuditEventType.AGENT_INVOKED,
        principal_id="usr-f72",
        action="agent.run",
        resource="run:run-f72",
        result=AuditResult.SUCCESS,
        attributes={"run_id": "run-f72", "status": "completed"},
    )


async def _audit_count(pools: Any, tenant: str, event_id: str) -> int:
    async with tenant_tx(pools, tenant) as db:
        return int(
            await db.fetchval(
                "SELECT count(*) FROM panasa.audit_events WHERE event::jsonb ->> 'event_id' = $1",
                event_id,
            )
        )


async def test_mandatory_audit_is_committed_while_normal_admissions_are_refused(
    database: ProvisionedDatabase,
) -> None:
    """F7.1 finding 3: the run's audit write used to compete with admissions and be lost."""
    pools = await _reserved_pools(database, max_size=3, reserved=1)
    try:
        pool = await pools.pool(TENANT)
        held = [await pool.acquire(), await pool.acquire()]  # every normal connection busy
        sink = PgAuditSink(pools)
        assert isinstance(sink, RequiredAuditSink)
        await sink.write(_event("evt-f72-best-effort"))  # best effort: lost, counted
        assert sink.failed_writes == 1
        await sink.write_required(_event("evt-f72-mandatory"))  # mandatory: committed
        assert sink.failed_required == 0
        for connection in held:
            await pool.release(connection)
        assert await _audit_count(pools, TENANT, "evt-f72-mandatory") == 1
        assert await _audit_count(pools, TENANT, "evt-f72-best-effort") == 0
    finally:
        await pools.close()


async def test_mandatory_audit_raises_when_it_cannot_be_committed(
    database: ProvisionedDatabase,
) -> None:
    # Setup (B7, AR-20261202-B7-TEST-01): BOTH connections of the budget are opened when the
    # pool is created (min_size=2, not timed), so the 0.1 s critical wait governs only the
    # behaviour under test, the refused mandatory audit write, and not the opening of the
    # reserve connection during setup (which failed under host load). Budget, reserve,
    # timeouts and assertions are unchanged.
    # Cleanup and the final read (same approval) do not run under the 0.3 s budget either:
    # asyncpg's release resets the connection within the acquire timeout, which under host
    # load could expire after every assertion had passed. Held connections are released with
    # a cleanup timeout, and "nothing claimed" is read on a separate verification pool.
    pools = await _reserved_pools(database, max_size=2, reserved=1, critical_wait=0.1, min_size=2)
    try:
        pool = await pools.pool(TENANT)
        held = [await pool.acquire(), await pool.acquire(critical=True)]  # reserve full too
        try:
            sink = PgAuditSink(pools)
            with pytest.raises(AuditUnavailableError) as raised:
                await sink.write_required(_event("evt-f72-lost"))
            assert str(raised.value) == "audit_unavailable"  # a code only
            assert sink.failed_required == 1
        finally:
            for connection in held:
                await pool.release(connection, timeout=_CLEANUP_TIMEOUT)
    finally:
        await pools.close()
    verify = await _reserved_pools(database, max_size=1, reserved=0, wait=_CLEANUP_TIMEOUT)
    try:
        assert await _audit_count(verify, TENANT, "evt-f72-lost") == 0  # nothing claimed
    finally:
        await verify.close()


async def test_mandatory_audit_raises_when_the_database_is_unreachable(
    database: ProvisionedDatabase,
) -> None:
    """Complete database unavailability (a port nothing listens on): no persistence is
    claimed; the failure is typed, never swallowed."""
    settings = await database.tenant_settings(TENANT, "runtime")
    unreachable = SingleTenantPools(
        TENANT,
        dataclasses.replace(settings, port=1),
        application_name="test-f72-down",
        max_size=2,
        acquire_timeout=0.3,
        reserved_connections=1,
    )
    try:
        sink = PgAuditSink(unreachable)
        with pytest.raises(AuditUnavailableError):
            await sink.write_required(_event("evt-f72-down"))
        await sink.write(_event("evt-f72-down-best-effort"))  # best effort never raises
        assert sink.failed_writes == 1
    finally:
        await unreachable.close()


# --- atomic final checkpoint + mandatory audit -------------------------------------------


@pytest.fixture
async def pools(database: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    p = tenant_pools(database)
    yield p
    await p.close()


def _checkpoint(run: str, sequence: int) -> Checkpoint:
    return Checkpoint(
        run_id=run,
        tenant_id=CTX.tenant_id,
        agent_id=CTX.agent_id,
        agent_version="1",
        definition_hash="sha256:" + "0" * 64,
        schema_version=1,
        created_at=utc_now(),
        payload_ref=f"payloads/{run}/{sequence}",
        sequence=sequence,
    )


def _final_event(run: str) -> AuditEvent:
    return AuditEvent(
        event_id=f"agent-invoked-final-{run}",
        timestamp=utc_now(),
        tenant_id=CTX.tenant_id,
        agent_id=CTX.agent_id,
        event_type=AuditEventType.AGENT_INVOKED,
        principal_id="usr-1",
        action="agent.run",
        resource=f"run:{run}",
        result=AuditResult.SUCCESS,
        attributes={"run_id": run, "status": "completed"},
    )


async def test_finalize_commits_the_checkpoint_and_its_audit_together(
    pools: ResolvedTenantPools,
) -> None:
    state = PgStateProvider(pools)
    assert isinstance(state, RunFinalizer)
    await state.save(_checkpoint("run-f72-a", 0), None)
    await state.finalize(_checkpoint("run-f72-a", 1), 0, [_final_event("run-f72-a")])
    assert (await state.load("run-f72-a", CTX)).sequence == 1
    assert await _audit_count(pools, CTX.tenant_id, "agent-invoked-final-run-f72-a") == 1


async def test_a_conflicting_finalize_commits_neither(pools: ResolvedTenantPools) -> None:
    state = PgStateProvider(pools)
    await state.save(_checkpoint("run-f72-b", 0), None)
    await state.save(_checkpoint("run-f72-b", 1), 0)  # another writer moved the run on
    with pytest.raises(CheckpointConflictError):
        await state.finalize(_checkpoint("run-f72-b", 1), 0, [_final_event("run-f72-b")])
    assert await _audit_count(pools, CTX.tenant_id, "agent-invoked-final-run-f72-b") == 0


async def test_finalize_refuses_an_event_of_another_tenant(pools: ResolvedTenantPools) -> None:
    state = PgStateProvider(pools)
    await state.save(_checkpoint("run-f72-c", 0), None)
    foreign = _final_event("run-f72-c").model_copy(update={"tenant_id": "tenant-other"})
    with pytest.raises(CheckpointConflictError):
        await state.finalize(_checkpoint("run-f72-c", 1), 0, [foreign])
    assert (await state.load("run-f72-c", CTX)).sequence == 0


async def test_a_backend_terminated_inside_finalize_leaves_neither_committed(
    pools: ResolvedTenantPools, database: ProvisionedDatabase, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The connection dies after the checkpoint UPDATE and before COMMIT: the checkpoint and
    the audit event are both absent (one transaction), and the failure is not swallowed."""
    state = PgStateProvider(pools)
    await state.save(_checkpoint("run-f72-d", 0), None)
    original = pools_module.scoped
    armed = {"on": True}

    @asynccontextmanager
    async def dying(pool: Any, scope: Any) -> AsyncIterator[Any]:
        async with original(pool, scope) as connection:
            yield connection
            if armed["on"]:
                armed["on"] = False
                pid = await connection.fetchval("SELECT pg_backend_pid()")
                ops = await database.connection("panasa_ops")
                try:
                    await ops.execute("SELECT pg_terminate_backend($1)", pid)
                finally:
                    await ops.close()

    monkeypatch.setattr(pools_module, "scoped", dying)
    with pytest.raises((OSError, asyncpg.PostgresError, asyncpg.InterfaceError)):
        # the retry after the lost connection sees no committed write of THIS call and the
        # stored sequence unchanged; it applies the same compare-and-set once more only if
        # nothing was committed (the write token proves it)
        await _finalize_without_retry(state, "run-f72-d")
    monkeypatch.setattr(pools_module, "scoped", original)
    assert (await state.load("run-f72-d", CTX)).sequence == 0
    assert await _audit_count(pools, CTX.tenant_id, "agent-invoked-final-run-f72-d") == 0


async def _finalize_without_retry(state: PgStateProvider, run: str) -> None:
    """The single transaction ``finalize`` runs (no retry wrapper), to observe the outcome of
    one terminated attempt."""
    from panasa_providers_postgres.audit_stores import audit_document

    await state._save(
        _checkpoint(run, 1),
        0,
        "token-dying",
        audit=(audit_document(_final_event(run), None),),
        critical=True,
    )


async def test_a_lost_commit_acknowledgement_is_reconciled_not_repeated(
    pools: ResolvedTenantPools, database: ProvisionedDatabase, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The server committed the final checkpoint and its audit, the client lost the ack: the
    retry recognises THIS call's committed write (write token) before repeating anything, so
    neither the checkpoint nor the audit chain gets a second entry."""
    state = PgStateProvider(pools)
    await state.save(_checkpoint("run-f72-e", 0), None)
    original = pools_module.scoped
    lost = {"remaining": 1}

    @asynccontextmanager
    async def lossy(pool: Any, scope: Any) -> AsyncIterator[Any]:
        async with original(pool, scope) as connection:
            yield connection
        if lost["remaining"]:
            lost["remaining"] = 0
            raise asyncpg.ConnectionDoesNotExistError("acknowledgement lost after commit")

    monkeypatch.setattr(pools_module, "scoped", lossy)
    await state.finalize(_checkpoint("run-f72-e", 1), 0, [_final_event("run-f72-e")])
    monkeypatch.setattr(pools_module, "scoped", original)
    assert lost["remaining"] == 0
    assert (await state.load("run-f72-e", CTX)).sequence == 1
    assert await _audit_count(pools, CTX.tenant_id, "agent-invoked-final-run-f72-e") == 1
    ops = await database.connection("panasa_ops")
    try:
        rows, head = await read_chain(ops, CTX.tenant_id)
    finally:
        await ops.close()
    assert verify_chain(rows, head).valid
    with pytest.raises(CheckpointConflictError):  # a genuinely stale finaliser is refused
        await state.finalize(_checkpoint("run-f72-e", 1), 0, [_final_event("run-f72-e")])


async def test_finalize_uses_the_reserve_when_admissions_are_exhausted(
    database: ProvisionedDatabase,
) -> None:
    pools = await _reserved_pools(database, max_size=3, reserved=1)
    tenant_ctx = make_ctx(tenant_id=TENANT)
    try:
        state = PgStateProvider(pools)
        checkpoint0 = _checkpoint("run-f72-r", 0).model_copy(update={"tenant_id": TENANT})
        await state.save(checkpoint0, None)
        pool = await pools.pool(TENANT)
        held = [await pool.acquire(), await pool.acquire()]
        with pytest.raises(PoolExhaustedError):
            await state.save(
                _checkpoint("run-f72-r", 1).model_copy(update={"tenant_id": TENANT}), 0
            )
        event = _final_event("run-f72-r").model_copy(update={"tenant_id": TENANT})
        await state.finalize(
            _checkpoint("run-f72-r", 1).model_copy(update={"tenant_id": TENANT}), 0, [event]
        )
        for connection in held:
            await pool.release(connection)
        assert (await state.load("run-f72-r", tenant_ctx)).sequence == 1
        assert await _audit_count(pools, TENANT, "agent-invoked-final-run-f72-r") == 1
    finally:
        await pools.close()


async def test_run_states_lists_codes_only_and_flags_unfinalized_runs(
    pools: ResolvedTenantPools,
) -> None:
    from panasa_providers_postgres.runtime_stores import PgPayloadStore

    state, payloads = PgStateProvider(pools), PgPayloadStore(pools)
    body = b'{"execution":{"status":"completed"},"data":{"messages":["SECRET-CONTENT"]}}'
    final = b'{"execution":{"status":"completed"},"data":{"finalized":{"event_id":"e"}}}'
    ref0 = await payloads.put(CTX, "run-f72-s", 0, body)
    await state.save(_checkpoint("run-f72-s", 0).model_copy(update={"payload_ref": ref0}), None)
    ref1 = await payloads.put(CTX, "run-f72-t", 0, final)
    await state.save(_checkpoint("run-f72-t", 0).model_copy(update={"payload_ref": ref1}), None)
    rows = {r["run_id"]: r for r in await state.run_states(CTX.tenant_id, CTX.agent_id)}
    assert rows["run-f72-s"]["status"] == "completed" and not rows["run-f72-s"]["finalized"]
    assert rows["run-f72-t"]["finalized"] is True
    assert "SECRET-CONTENT" not in repr(rows)
    unfinalized = await state.run_states(CTX.tenant_id, CTX.agent_id, unfinalized_only=True)
    assert "run-f72-t" not in {r["run_id"] for r in unfinalized}
    assert set(rows["run-f72-s"]) == {
        "run_id",
        "sequence",
        "saved_at",
        "status",
        "pending_kind",
        "finalized",
    }
    # another tenant sees none of them (row-level security on the tenant's own login)
    other = make_ctx(tenant_id="tenant-f72-other")
    assert await state.run_states(other.tenant_id, other.agent_id) == []


async def test_concurrent_finalizers_have_exactly_one_winner(pools: ResolvedTenantPools) -> None:
    state = PgStateProvider(pools)
    await state.save(_checkpoint("run-f72-w", 0), None)
    results = await asyncio.gather(
        *(
            state.finalize(_checkpoint("run-f72-w", 1), 0, [_final_event("run-f72-w")])
            for _ in range(4)
        ),
        return_exceptions=True,
    )
    assert sum(r is None for r in results) == 1
    assert all(isinstance(r, CheckpointConflictError) for r in results if r is not None)
    assert await _audit_count(pools, CTX.tenant_id, "agent-invoked-final-run-f72-w") == 1


async def test_cluster_wide_exhaustion_refuses_a_critical_writer_with_its_own_counters() -> None:
    """Cluster-wide exhaustion (the SERVER refuses new connections) is distinct from a full
    budget: a critical writer is refused before any transaction, counted as both."""
    from panasa_providers_postgres.pools import _BudgetedPool
    from tests.test_pool_cluster_exhaustion import _RefusingPool

    refusing = _RefusingPool(asyncpg.exceptions.TooManyConnectionsError("too many clients"))
    pool = _BudgetedPool(refusing, timeout=0.2, reserved=1, critical_timeout=0.2)
    with pytest.raises(PoolExhaustedError, match=r"^cluster_connections_exhausted$"):
        await pool.acquire(critical=True)
    assert pool.cluster_exhausted == 1 and pool.critical_exhausted == 1 and pool.exhausted == 0
    with pytest.raises(PoolExhaustedError, match=r"^cluster_connections_exhausted$"):
        await pool.acquire()
    assert pool.cluster_exhausted == 2 and pool.exhausted == 0
