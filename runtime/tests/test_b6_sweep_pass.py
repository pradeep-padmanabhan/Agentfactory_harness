"""B6 (2026-11-29): the recovery / terminal-state race, deterministically.

Root cause (``docs/architecture/evidence/d16f/b6_recovery_diagnosis/ROOT_CAUSE.md``): each sweep
stage read the clock itself, so the terminal stage's cutoff was later than the recovery
stage's by the length of the stages in between. A crashed run whose last checkpoint fell in
that gap was settled ``failed`` / ``run_abandoned`` without ever being offered to recovery.

Every test here crashes a REAL runtime process (fault injection, ``os._exit``) on a real,
positively disposable PostgreSQL database with gated migration 0024 activated, so the run,
its recovery identity, its tool journal and the external system state are exactly what a
crash leaves. The sweeps are then driven IN-PROCESS by a runtime composed on the same database
with no background loop and a CONTROLLED clock (``HarnessRuntime.now`` per instance), and the
crashed run's ``created_at`` is placed at an exact offset from the lease cutoff by moving the
stored time with the bootstrap role (time travel only). No timing race is involved."""

import asyncio
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from agent_harness.execution import STANDARD_RECOVERY_MARGIN
from agent_harness.runtime import HarnessRuntime
from panasa_providers_local.auth_context import LOCAL_PRINCIPAL
from panasa_providers_local.standard_recovery import write_principal_status
from panasa_runtime_core.contracts import utc_now

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import compose_runtime
from tests.pg_support import PgCluster, PgWorld
from tests.test_f72_runtime_integrity import _bootstrap
from tests.test_processes_standard_recovery import ON, crash, deploy, recovered
from tests.test_processes_tool_idempotency import AGENT, external

_CLOCKS: dict[int, Callable[[], datetime]] = {}


@pytest.fixture(autouse=True)
def _controlled_clock(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """``HarnessRuntime`` has ``__slots__``: the class method is replaced, and each runtime
    instance registered in ``_CLOCKS`` reads its own clock (others keep the real one)."""
    original = HarnessRuntime.now

    def now(self: HarnessRuntime) -> datetime:
        clock = _CLOCKS.get(id(self))
        return clock() if clock is not None else original(self)

    monkeypatch.setattr(HarnessRuntime, "now", now)
    yield
    _CLOCKS.clear()


@pytest.fixture
def cluster(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[PgCluster]:
    engine = getattr(request, "param", "local")
    world = PgWorld(tmp_path / "db", activate=frozenset({"run_recovery_identities"}))
    asyncio.run(world.create())
    c = PgCluster(tmp_path / "cluster", world, engine=engine)
    try:
        yield c
    finally:
        c.stop_all()
        asyncio.run(world.drop())
    assert not c.egress_attempts(), c.egress_attempts()


BOTH = pytest.mark.parametrize("cluster", ["local", "langgraph"], indirect=True)


# --- helpers ------------------------------------------------------------------------------


async def _compose(cluster: PgCluster) -> Any:
    """A runtime on the crashed runtime's database and data, with NO background loop."""
    return await compose_runtime(cluster.env(AGENT, PANASA_LOCAL_EXTERNAL_SYSTEM="1", **ON))


def _at(composition: Any, clock: Callable[[], datetime]) -> None:
    _CLOCKS[id(composition.runtime)] = clock


def _lease(composition: Any) -> timedelta:
    return timedelta(seconds=composition.loop.settings.timeout_seconds) + STANDARD_RECOVERY_MARGIN


async def _crashed_run(world: PgWorld) -> tuple[str, int]:
    [row] = await world.query("SELECT run_id, sequence FROM panasa.checkpoints")
    return str(row["run_id"]), int(row["sequence"])


async def _place(world: PgWorld, run_id: str, at: datetime) -> None:
    """Time travel only: the run's last save is moved to ``at`` (column and body)."""
    await _bootstrap(
        world,
        "UPDATE panasa.checkpoints SET created_at = $2, "
        "body = jsonb_set(body, '{created_at}', to_jsonb($3::text)) WHERE run_id = $1",
        run_id,
        at,
        at.isoformat(),
    )


async def _sequence(world: PgWorld, run_id: str) -> int:
    [row] = await world.query("SELECT sequence FROM panasa.checkpoints WHERE run_id = $1", run_id)
    return int(row["sequence"])


def _abandoned(cluster: PgCluster) -> list[dict[str, Any]]:
    return [
        e
        for e in cluster.audit(AGENT)
        if e.get("attributes", {}).get("reason_code") == "run_abandoned"
    ]


def _applied_exactly_once(cluster: PgCluster) -> None:
    state = external(cluster)
    assert len(state["received"]) == 1 and len(state["effects"]) == 1


def _recovered_once_never_abandoned(cluster: PgCluster) -> None:
    [done] = recovered(cluster, "completed")
    assert done["attributes"]["recovery_case"] == "A"
    assert done["principal_id"] == LOCAL_PRINCIPAL
    assert _abandoned(cluster) == []
    _applied_exactly_once(cluster)


def _crash_before_effect(cluster: PgCluster) -> None:
    deploy(cluster)
    crash(cluster, "exit_before_begin:1")
    assert external(cluster)["received"] == []


# --- the cutoff boundary -----------------------------------------------------------------


@pytest.mark.parametrize("offset_ms", [-1, 0, 1])
def test_a_save_just_before_at_or_after_the_cutoff_is_recovered_never_abandoned(
    cluster: PgCluster, offset_ms: int
) -> None:
    """Strictly older than the cutoff: recovered in THIS pass. Exactly at or just after it:
    untouched by every stage of this pass (not recovered, not settled), then recovered by
    the next pass. Never ``run_abandoned``."""
    _crash_before_effect(cluster)

    async def scenario() -> None:
        c = await _compose(cluster)
        try:
            run_id, sequence = await _crashed_run(cluster.world)
            t = utc_now()
            await _place(cluster.world, run_id, t - _lease(c) + timedelta(milliseconds=offset_ms))
            _at(c, lambda: t)
            await c.sweep_pass()
            if offset_ms < 0:
                assert c.recovered == [run_id]
                return
            assert c.recovered == [] and c.settled == []
            assert await _sequence(cluster.world, run_id) == sequence  # untouched
            _at(c, lambda: t + timedelta(seconds=2))
            await c.sweep_pass()
            assert c.recovered == [run_id] and c.settled == []
        finally:
            await c.aclose()

    asyncio.run(scenario())
    _recovered_once_never_abandoned(cluster)


# --- slow stages between recovery and terminal --------------------------------------------


@BOTH
def test_slow_stages_never_let_the_terminal_stage_overtake_recovery(cluster: PgCluster) -> None:
    """The exact B6 failure: the run becomes stale DURING the pass (every clock read is
    400 ms later than the previous one, i.e. the stages are slow). Before the fix the
    terminal stage read a later instant than recovery and settled the run as abandoned. With
    one instant per pass it is untouched in this pass and recovered in the next."""
    _crash_before_effect(cluster)

    async def scenario() -> None:
        c = await _compose(cluster)
        try:
            run_id, sequence = await _crashed_run(cluster.world)
            t = utc_now()
            await _place(cluster.world, run_id, t - _lease(c) + timedelta(milliseconds=200))
            ticks = iter(range(1_000_000))
            _at(c, lambda: t + timedelta(milliseconds=400 * next(ticks)))
            await c.sweep_pass()
            assert c.settled == [] and c.recovered == []
            assert await _sequence(cluster.world, run_id) == sequence
            await c.sweep_pass()  # the next pass reads a later instant: recovered
            assert c.recovered == [run_id] and c.settled == []
        finally:
            await c.aclose()

    asyncio.run(scenario())
    _recovered_once_never_abandoned(cluster)


# --- a recovery stage that cannot decide --------------------------------------------------


def test_a_transient_identity_read_failure_defers_the_run_never_settles_it(
    cluster: PgCluster,
) -> None:
    """Recovery cannot read the run's recovery identity this pass ("the next sweep tries
    again"): the run is excluded from this pass's terminal stage and recovered next pass."""
    _crash_before_effect(cluster)

    async def scenario() -> None:
        c = await _compose(cluster)
        try:
            run_id, _ = await _crashed_run(cluster.world)
            t = utc_now()
            await _place(cluster.world, run_id, t - _lease(c) - timedelta(seconds=5))
            _at(c, lambda: t)
            store = c.providers.recovery_identities
            real_read = store.read
            calls = {"n": 0}

            async def flaky_read(*args: Any, **kwargs: Any) -> Any:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise ConnectionError("identity store briefly unreachable")
                return await real_read(*args, **kwargs)

            store.read = flaky_read
            await c.sweep_pass()
            assert c.recovered == [] and c.settled == []  # deferred, not abandoned
            await c.sweep_pass()
            assert c.recovered == [run_id] and c.settled == []
        finally:
            await c.aclose()

    asyncio.run(scenario())
    _recovered_once_never_abandoned(cluster)


def test_a_failed_recovery_stage_skips_the_terminal_stage_of_that_pass(cluster: PgCluster) -> None:
    """The recovery stage fails as a whole (the candidate listing raises): the terminal
    stage does not run in that pass; the next pass recovers the run."""
    _crash_before_effect(cluster)

    async def scenario() -> None:
        c = await _compose(cluster)
        try:
            run_id, _ = await _crashed_run(cluster.world)
            t = utc_now()
            await _place(cluster.world, run_id, t - _lease(c) - timedelta(seconds=5))
            _at(c, lambda: t)
            state = c.providers.state
            real_run_ids = state.run_ids
            calls = {"n": 0}

            async def failing_once(*args: Any, **kwargs: Any) -> Any:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise OSError("database briefly unavailable")
                return await real_run_ids(*args, **kwargs)

            state.run_ids = failing_once
            errors = c.sweep_errors
            await c.sweep_pass()
            assert c.sweep_errors == errors + 1
            assert c.recovered == [] and c.settled == []
            await c.sweep_pass()
            assert c.recovered == [run_id] and c.settled == []
        finally:
            await c.aclose()

    asyncio.run(scenario())
    _recovered_once_never_abandoned(cluster)


# --- two runtime instances ------------------------------------------------------------------


@BOTH
def test_concurrent_passes_of_two_runtimes_have_exactly_one_outcome(cluster: PgCluster) -> None:
    """Two runtime instances (own pools, own clocks 300 ms apart) sweep the same stale run
    concurrently: the checkpoint compare-and-set gives exactly one recovery, the external
    system receives the call once, and neither instance settles the run as abandoned."""
    _crash_before_effect(cluster)

    async def scenario() -> None:
        a = await _compose(cluster)
        b = await _compose(cluster)
        try:
            run_id, _ = await _crashed_run(cluster.world)
            t = utc_now()
            await _place(cluster.world, run_id, t - _lease(a) - timedelta(seconds=1))
            _at(a, lambda: t)
            _at(b, lambda: t + timedelta(milliseconds=300))
            await asyncio.gather(a.sweep_pass(), b.sweep_pass())
            assert sorted(a.recovered + b.recovered) == [run_id]
            assert a.settled == [] and b.settled == []
            await asyncio.gather(a.sweep_pass(), b.sweep_pass())  # nothing left to do
            assert sorted(a.recovered + b.recovered) == [run_id]
            assert a.settled == [] and b.settled == []
        finally:
            await a.aclose()
            await b.aclose()

    asyncio.run(scenario())
    _recovered_once_never_abandoned(cluster)


def test_ownership_moves_to_another_runtime_during_a_slow_recovery(cluster: PgCluster) -> None:
    """Runtime A is slow to reach its recovery claim; runtime B claims and recovers the run
    meanwhile. A's late claim loses the compare-and-set (refused, nothing sent) and A's
    terminal stage does not settle B's freshly claimed run."""
    _crash_before_effect(cluster)

    async def scenario() -> None:
        a = await _compose(cluster)
        b = await _compose(cluster)
        try:
            run_id, _ = await _crashed_run(cluster.world)
            t = utc_now()
            await _place(cluster.world, run_id, t - _lease(a) - timedelta(seconds=1))
            _at(a, lambda: t)
            _at(b, lambda: t)
            b_done = asyncio.Event()
            real_recover = a.loop.recover

            async def slow_recover(*args: Any, **kwargs: Any) -> Any:
                await b_done.wait()  # B has claimed and finished first
                return await real_recover(*args, **kwargs)

            a.loop.recover = slow_recover

            async def b_pass() -> None:
                await b.sweep_pass()
                b_done.set()

            await asyncio.gather(a.sweep_pass(), b_pass())
            assert b.recovered == [run_id] and a.recovered == []
            assert a.settled == [] and b.settled == []
        finally:
            await a.aclose()
            await b.aclose()

    asyncio.run(scenario())
    _recovered_once_never_abandoned(cluster)


# --- genuinely unrecoverable runs are still terminalised ---------------------------------


def test_a_run_without_a_recovery_identity_is_still_terminalised(cluster: PgCluster) -> None:
    """A run that can never be recovered automatically (its recovery identity is gone) is
    settled ``run_abandoned`` exactly once, with its final audit event; nothing is sent."""
    _crash_before_effect(cluster)

    async def scenario() -> None:
        c = await _compose(cluster)
        try:
            run_id, _ = await _crashed_run(cluster.world)
            await _bootstrap(cluster.world, "DELETE FROM panasa.run_recovery_identities")
            t = utc_now()
            await _place(cluster.world, run_id, t - _lease(c) - timedelta(seconds=1))
            _at(c, lambda: t)
            await c.sweep_pass()
            assert c.settled == [run_id] and c.recovered == []
            await c.sweep_pass()
            assert c.settled == [run_id]  # exactly once
        finally:
            await c.aclose()

    asyncio.run(scenario())
    assert len(_abandoned(cluster)) == 1
    assert recovered(cluster) == []
    assert external(cluster)["received"] == []


def test_a_refused_recovery_is_audited_before_the_run_is_terminalised(cluster: PgCluster) -> None:
    """Recovery refuses (the initiator was revoked) and audits the refusal; the SAME pass then
    settles the run, so the refusal event always precedes the final ``run_abandoned``."""
    _crash_before_effect(cluster)
    write_principal_status(
        cluster.data(AGENT), {LOCAL_PRINCIPAL: {"active": False, "may_invoke": True}}
    )

    async def scenario() -> None:
        c = await _compose(cluster)
        try:
            run_id, _ = await _crashed_run(cluster.world)
            t = utc_now()
            await _place(cluster.world, run_id, t - _lease(c) - timedelta(seconds=1))
            _at(c, lambda: t)
            await c.sweep_pass()
            assert c.recovered == [] and c.settled == [run_id]
        finally:
            await c.aclose()

    asyncio.run(scenario())
    events = cluster.audit(AGENT)
    refused = [i for i, e in enumerate(events) if e in recovered(cluster, "refused")]
    abandoned = [i for i, e in enumerate(events) if e in _abandoned(cluster)]
    assert len(refused) == 1 and len(abandoned) == 1 and refused[0] < abandoned[0]
    assert events[refused[0]]["attributes"]["reason_code"] == "principal_inactive"
    assert recovered(cluster, "completed") == []
    assert external(cluster)["received"] == []


def test_an_uncertain_tool_outcome_is_never_resent_and_goes_to_reconciliation(
    cluster: PgCluster,
) -> None:
    """Case D (the process died after the tool ran, before anything recorded the outcome):
    recovery refuses it, reconciliation opens an item, the call is never re-sent, and the run
    is terminalised once."""
    deploy(cluster)
    crash(cluster, "exit_after_tool:1")

    async def scenario() -> None:
        c = await _compose(cluster)
        try:
            run_id, _ = await _crashed_run(cluster.world)
            t = utc_now()
            await _place(cluster.world, run_id, t - _lease(c) - timedelta(seconds=1))
            await _bootstrap(
                cluster.world,
                "UPDATE panasa.tool_attempts SET lease_until = $2, started_at = $2 "
                "WHERE run_id = $1",
                run_id,
                t - _lease(c) - timedelta(seconds=1),
            )
            _at(c, lambda: t)
            await c.sweep_pass()
            assert c.recovered == [] and c.settled == [run_id]
            items = await c.providers.stores.reconciliation.items()
            assert [i.run_id for i in items] == [run_id]
        finally:
            await c.aclose()

    asyncio.run(scenario())
    assert any(e["attributes"]["recovery_case"] == "D" for e in recovered(cluster, "refused"))
    assert recovered(cluster, "completed") == []
    state = external(cluster)
    assert len(state["received"]) == 1 and len(state["effects"]) == 1  # never resent


# --- the background loop -----------------------------------------------------------------


async def test_the_background_loop_runs_single_instant_passes() -> None:
    """The lifespan loop calls ``sweep_pass`` (one instant, recovery before terminal), never
    the stages separately."""
    calls: list[str] = []

    class Fake:
        orchestrator = None
        providers = type("P", (), {"stores": type("S", (), {"reconciliation": object()})()})()

        async def sweep_pass(self) -> None:
            calls.append("pass")

        async def recovery_sweep(self, **_: Any) -> None:
            calls.append("recovery")

        async def reconciliation_sweep(self, **_: Any) -> None:
            calls.append("reconciliation")

        async def terminal_sweep(self, **_: Any) -> None:
            calls.append("terminal")

        async def aclose(self) -> None:
            return None

    app = create_app(Fake(), recovery_interval=0.01)  # type: ignore[arg-type]
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.1)
    assert calls and set(calls) == {"pass"}
