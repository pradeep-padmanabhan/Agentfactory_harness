"""D16-C C1d review (decision 1): the synchronous Factory bridge meets the production
requirements it is approved under, proven on the REAL PostgreSQL container.

- No blocking database work on the server event loop (refused, and measured).
- Check-and-write atomicity across SEPARATE OS PROCESSES (Factory replicas): enforced by
  the database (transaction-scoped advisory lock + row state), not by any process lock.
- Server-enforced bounds: statement time, lock waits, idle open transactions.
- Bounded connection-pool waits.
- Latency percentiles and event-loop lag (opt-in benchmark, ``PANASA_BENCH_OUT``)."""

import asyncio
import json
import multiprocessing
import os
import statistics
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.connection import SessionLimits
from panasa_providers_postgres.pools import ResolvedTenantPools

from panasa_factory_api import offload
from panasa_factory_api.accounts import Principal
from panasa_factory_api.local_auth import Role
from panasa_factory_api.pgdb import BlockingDatabaseCallError, PgBridge
from tests.conftest import Factory, factory_env, make_factory, wizard_body
from tests.pg import compose_isolation

TENANT = "tenant-a"


def _bridge(
    f: Factory,
    *,
    max_size: int = 4,
    acquire: float = 10.0,
    write_wait: float = 30.0,
    **limits: int,
) -> PgBridge:
    settings = f.services.settings.database

    async def resolve(tenant: str) -> Any:
        return settings.factory_settings(tenant)

    return PgBridge(
        lambda: ResolvedTenantPools(
            resolve,
            application_name="panasa-factory-test",
            max_size=max_size,
            limits=SessionLimits(**limits),
        ),
        acquire_timeout_seconds=acquire,
        write_wait_seconds=write_wait,
    )


async def _validated_agent(f: Factory) -> str:
    status, created = await f.call("dev", "POST", "/api/v1/agents", wizard_body())
    assert status == 201, created
    agent = str(created["agent_id"])
    assert (await f.call("dev", "POST", f"/api/v1/agents/{agent}/generate-iac"))[0] == 200
    return agent


# --- the event loop -------------------------------------------------------------------


async def test_database_calls_on_a_running_event_loop_are_refused(factory: Factory) -> None:
    with pytest.raises(BlockingDatabaseCallError), factory.services.db.connect(TENANT):
        pass

    def from_a_worker() -> int:
        with factory.services.db.connect(TENANT) as db:
            return int(db.execute("SELECT 1").fetchone()[0])

    assert await asyncio.to_thread(from_a_worker) == 1


async def test_a_slow_service_call_does_not_stall_the_event_loop(factory: Factory) -> None:
    agent = await _validated_agent(factory)
    real = factory.services.agents.detail

    def slow(tenant: str, agent_id: str) -> Any:
        time.sleep(0.6)  # e.g. a slow query: it must run off the loop
        return real(tenant, agent_id)

    factory.services.agents.detail = slow  # type: ignore[method-assign]
    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        deadline = time.monotonic() + 0.5
        while time.monotonic() < deadline:
            await asyncio.sleep(0.01)
            ticks += 1

    (status, _), _ = await asyncio.gather(
        factory.call("dev", "GET", f"/api/v1/agents/{agent}"), ticker()
    )
    assert status == 200
    assert ticks >= 20, ticks  # a loop blocked for 0.6 s would tick at most once


# --- atomicity across processes -------------------------------------------------------


def _claim_in_child(env: dict[str, str], agent: str, barrier: Any, results: Any) -> None:
    from panasa_factory_api.app import build_services
    from panasa_factory_api.errors import ApiError

    services = build_services(env)
    who = Principal("usr-dev", TENANT, "dev@tenant-a.test", Role.DEVELOPER)
    barrier.wait()
    try:
        response, _ = services.deployer._claim(who, agent)
        results.append(("won", response["deployment_id"]))
    except ApiError as error:
        results.append(("refused", str(error.detail)))
    finally:
        services.close()


async def test_deploy_claims_from_separate_processes_have_exactly_one_winner(
    tmp_path: Path,
) -> None:
    """Four Factory replicas (separate OS processes, separate pools) race the same claim.
    Only the database can serialise them."""
    f = await make_factory(tmp_path)
    agent = await _validated_agent(f)
    env = factory_env(tmp_path, **f.services.database.env())  # type: ignore[attr-defined]
    context = multiprocessing.get_context("spawn")
    with context.Manager() as manager:
        barrier, results = manager.Barrier(4), manager.list()
        children = [
            context.Process(target=_claim_in_child, args=(env, agent, barrier, results))
            for _ in range(4)
        ]
        for child in children:
            child.start()
        for child in children:
            child.join(timeout=120)
        outcome = list(results)
    assert all(c.exitcode == 0 for c in children), [c.exitcode for c in children]
    assert sorted(kind for kind, _ in outcome) == ["refused", "refused", "refused", "won"], outcome
    assert all("deployment_in_progress" in detail for kind, detail in outcome if kind == "refused")
    rows = await f.services.database.query(  # type: ignore[attr-defined]
        "SELECT count(*) AS n FROM panasa.deployments WHERE tenant_id = $1 AND agent_id = $2",
        TENANT,
        agent,
    )
    assert rows == [{"n": 1}]


# --- server-enforced bounds -----------------------------------------------------------


def _hold(bridge: PgBridge, held: threading.Event, release: threading.Event) -> None:
    with bridge.transaction(TENANT) as db:  # holds the tenant's write lock
        db.execute("SELECT 1")
        held.set()
        release.wait(10)


async def test_a_waiting_writer_is_cancelled_by_the_server_lock_timeout(factory: Factory) -> None:
    holder = await asyncio.to_thread(_bridge, factory)
    waiter = await asyncio.to_thread(_bridge, factory, lock_timeout_ms=300)
    held, release = threading.Event(), threading.Event()
    thread = threading.Thread(target=_hold, args=(holder, held, release))
    thread.start()
    try:
        assert await asyncio.to_thread(held.wait, 10)

        def write() -> float:
            started = time.monotonic()
            try:
                with waiter.transaction(TENANT):
                    pass
            except Exception as error:
                assert type(error).__name__ == "LockNotAvailableError", error
                return time.monotonic() - started
            raise AssertionError("the second writer got the lock while it was held")

        assert await asyncio.to_thread(write) < 3.0
    finally:
        release.set()
        thread.join()
        await asyncio.to_thread(holder.close)
        await asyncio.to_thread(waiter.close)


async def test_an_idle_open_transaction_is_ended_by_the_server_and_releases_the_lock(
    factory: Factory,
) -> None:
    stuck = await asyncio.to_thread(_bridge, factory, idle_in_transaction_timeout_ms=1000)
    other = await asyncio.to_thread(_bridge, factory)

    def abandon() -> str:
        try:
            with stuck.transaction(TENANT) as db:
                db.execute("SELECT 1")
                time.sleep(2.5)  # a stuck client: idle inside an open transaction
                db.execute("SELECT 1")
        except Exception as error:
            return type(error).__name__
        return "no error"

    try:
        abandoned = asyncio.create_task(asyncio.to_thread(abandon))
        await asyncio.sleep(1.8)

        def write() -> bool:
            with other.transaction(TENANT) as db:  # the lock was released by the server
                db.execute("SELECT 1")
            return True

        assert await asyncio.to_thread(write)
        assert await abandoned != "no error"
    finally:
        await asyncio.to_thread(stuck.close)
        await asyncio.to_thread(other.close)


async def test_a_runaway_statement_is_cancelled_by_the_server(factory: Factory) -> None:
    bridge = await asyncio.to_thread(_bridge, factory, statement_timeout_ms=300)

    def sleep() -> str:
        try:
            with bridge.connect(TENANT) as db:
                db.execute("SELECT pg_sleep(5)")
        except Exception as error:
            return type(error).__name__
        return "no error"

    try:
        started = time.monotonic()
        assert await asyncio.to_thread(sleep) == "QueryCanceledError"
        assert time.monotonic() - started < 3.0
    finally:
        await asyncio.to_thread(bridge.close)


async def test_pool_exhaustion_is_a_bounded_wait(factory: Factory) -> None:
    bridge = await asyncio.to_thread(_bridge, factory, max_size=2, acquire=0.5)
    held, release = threading.Event(), threading.Event()
    holders = []

    def occupy(ready: threading.Event) -> None:
        with bridge.connect(TENANT):
            ready.set()
            release.wait(10)

    try:
        for _ in range(2):
            ready = threading.Event()
            thread = threading.Thread(target=occupy, args=(ready,))
            thread.start()
            holders.append(thread)
            assert await asyncio.to_thread(ready.wait, 10)

        def third() -> tuple[str, float]:
            started = time.monotonic()
            try:
                with bridge.connect(TENANT):
                    return "acquired", time.monotonic() - started
            except TimeoutError:
                return "timeout", time.monotonic() - started

        kind, waited = await asyncio.to_thread(third)
        assert kind == "timeout" and waited < 3.0
    finally:
        release.set()
        held.set()
        for thread in holders:
            thread.join()
        await asyncio.to_thread(bridge.close)


# --- decision 2 acceptance: saturation, fairness, cancellation, role timeouts ----------


def _slow_detail(f: Factory, seconds: float) -> None:
    real = f.services.agents.detail

    def slow(tenant: str, agent_id: str) -> Any:
        time.sleep(seconds)
        return real(tenant, agent_id)

    f.services.agents.detail = slow  # type: ignore[method-assign]


async def test_a_tenant_flood_is_bounded_and_other_tenants_are_unaffected(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent = await _validated_agent(factory)
    monkeypatch.setattr(offload, "ADMISSION", offload.Admission(2, 0.5))
    _slow_detail(factory, 1.0)

    async def other_tenant() -> tuple[int, float]:
        await asyncio.sleep(0.2)  # tenant A's slots are full by now
        started = time.perf_counter()
        status, _ = await factory.call("dev_b", "GET", "/api/v1/agents")
        return status, time.perf_counter() - started

    started = time.perf_counter()
    *flood, (b_status, b_seconds) = await asyncio.gather(
        *(factory.call("dev", "GET", f"/api/v1/agents/{agent}") for _ in range(8)),
        other_tenant(),
    )
    statuses = sorted(status for status, _ in flood)
    assert statuses.count(200) >= 2 and 503 in statuses, statuses
    assert all(body == {"detail": "tenant_busy"} for status, body in flood if status == 503)
    assert time.perf_counter() - started < 5.0  # every waiter was bounded
    assert b_status == 200 and b_seconds < 0.5, b_seconds  # tenant B never waited for A


async def test_a_tenants_write_queue_wait_is_bounded(factory: Factory) -> None:
    bridge = await asyncio.to_thread(_bridge, factory, write_wait=0.5)
    held, release = threading.Event(), threading.Event()
    thread = threading.Thread(target=_hold, args=(bridge, held, release))
    thread.start()
    try:
        assert await asyncio.to_thread(held.wait, 10)

        def queued() -> tuple[str, float]:
            started = time.monotonic()
            try:
                with bridge.transaction(TENANT):
                    return "written", time.monotonic() - started
            except TimeoutError:
                return "timeout", time.monotonic() - started

        kind, waited = await asyncio.to_thread(queued)
        assert kind == "timeout" and waited < 2.0
    finally:
        release.set()
        thread.join()
        await asyncio.to_thread(bridge.close)


async def test_a_cancelled_request_releases_its_slot_only_when_its_work_ends(
    factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent = await _validated_agent(factory)
    monkeypatch.setattr(offload, "ADMISSION", offload.Admission(1, 5.0))
    _slow_detail(factory, 0.8)
    first = asyncio.create_task(factory.call("dev", "GET", f"/api/v1/agents/{agent}"))
    await asyncio.sleep(0.2)
    first.cancel()  # the client goes away while its work runs
    with pytest.raises(asyncio.CancelledError):
        await first
    assert offload.in_flight(TENANT) == 1  # still running on its worker: slot held
    started = time.perf_counter()
    status, _ = await factory.call("dev", "GET", f"/api/v1/agents/{agent}")
    waited = time.perf_counter() - started
    assert status == 200
    assert waited >= 0.4, waited  # it waited for the cancelled work, no over-admission
    assert offload.in_flight(TENANT) == 0


async def test_factory_sessions_never_loosen_the_factory_role_timeouts(factory: Factory) -> None:
    def effective() -> dict[str, str]:
        with factory.services.db.connect(TENANT) as db:
            return {
                name: str(db.execute("SELECT current_setting(?)", (name,)).fetchone()[0])
                for name in ("statement_timeout", "idle_in_transaction_session_timeout")
            }

    def seconds(value: str) -> float:
        return (
            float(value.removesuffix("ms")) / 1000
            if value.endswith("ms")
            else float(value.removesuffix("s").removesuffix("min"))
            * (60 if value.endswith("min") else 1)
        )

    from panasa_providers_postgres.tenancy import LIMIT_SECONDS

    found = await asyncio.to_thread(effective)
    for name, value in found.items():
        assert 0 < seconds(value) <= LIMIT_SECONDS["factory"][name], (name, value)


# --- latency (opt-in benchmark) ---------------------------------------------------------


def _pct(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)

    def at(q: float) -> float:
        return round(ordered[min(len(ordered) - 1, int(q * len(ordered)))] * 1000, 2)

    return {
        "n": len(ordered),
        "p50_ms": at(0.5),
        "p95_ms": at(0.95),
        "p99_ms": at(0.99),
        "max_ms": round(ordered[-1] * 1000, 2),
        "mean_ms": round(statistics.fmean(ordered) * 1000, 2),
    }


async def _run_levels(
    samples: dict[str, list[float]], lag: list[float], one: Any, results: dict[str, Any]
) -> None:
    for concurrency in (1, 8, 16):
        for values in samples.values():
            values.clear()
        lag.clear()
        limiter = asyncio.Semaphore(concurrency)
        started = time.perf_counter()
        # every request finishes (no request left holding a pooled connection)
        await asyncio.gather(*(one(i, limiter) for i in range(400)), return_exceptions=True)
        elapsed = time.perf_counter() - started
        results[f"concurrency_{concurrency}"] = {
            "requests": 400,
            "throughput_rps": round(400 / elapsed, 1),
            **{kind: _pct(values) for kind, values in samples.items()},
            "event_loop_lag": _pct(lag),
        }


@pytest.mark.skipif(not os.environ.get("PANASA_BENCH_OUT"), reason="opt-in benchmark")
async def test_factory_api_latency_and_event_loop_lag(factory: Factory) -> None:
    agents = [await _validated_agent(factory) for _ in range(5)]
    configurations = {}
    for agent in agents:
        _, detail = await factory.call("dev", "GET", f"/api/v1/agents/{agent}")
        configurations[agent] = detail["configuration"]
    samples: dict[str, list[float]] = {"list": [], "detail": [], "update": [], "versions": []}
    failures: list[tuple[str, int]] = []
    lag: list[float] = []
    stop = False

    async def monitor() -> None:
        while not stop:
            started = time.perf_counter()
            await asyncio.sleep(0.005)
            lag.append(max(0.0, time.perf_counter() - started - 0.005))

    async def one(index: int, limiter: asyncio.Semaphore) -> None:
        agent = agents[index % len(agents)]
        kind = ("list", "detail", "versions", "update")[index % 4]
        path = {"list": "/api/v1/agents", "detail": f"/api/v1/agents/{agent}"}.get(
            kind, f"/api/v1/agents/{agent}/versions"
        )
        async with limiter:
            started = time.perf_counter()
            if kind == "update":  # a new immutable version (write transaction)
                body = {
                    "configuration": {**configurations[agent], "temperature": (index % 9) / 10},
                    "change_description": f"benchmark change {index}",
                }
                status, _ = await factory.call("dev", "PUT", f"/api/v1/agents/{agent}", body)
            else:
                status, _ = await factory.call("dev", "GET", path)
            samples[kind].append(time.perf_counter() - started)
            if status != 200:
                failures.append((kind, status))

    watcher = asyncio.create_task(monitor())
    results: dict[str, Any] = {}
    try:
        await _run_levels(samples, lag, one, results)
    finally:
        stop = True
        await watcher
    assert not failures, failures[:5]
    report = Path(os.environ["PANASA_BENCH_OUT"])

    await asyncio.to_thread(
        report.write_text,
        json.dumps(
            {
                "note": "in-process ASGI calls, local Docker PostgreSQL, one Factory process, "
                "pool max 8; synthetic agents; no network hop or TLS",
                **results,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


async def test_concurrent_updates_from_two_replicas_never_lose_or_duplicate_a_version(
    tmp_path: Path,
) -> None:
    """D16-C C4: two Factory replicas (separate bridges and pools over one database) apply
    20 configuration updates to the same agent at once. Every update gets its own new
    version, numbered without gaps or duplicates, and none is lost."""
    first = await make_factory(tmp_path)
    agent = await _validated_agent(first)
    second = await make_factory(tmp_path)  # same root: the same database, a second replica
    _, detail = await first.call("dev", "GET", f"/api/v1/agents/{agent}")
    configuration = detail["configuration"]

    async def update(replica: Factory, index: int) -> int:
        body = {
            # every update must differ from every other: an identical configuration saved
            # straight after its twin is a correct no-op (FC-7) and would create no version
            "configuration": {**configuration, "temperature": round(0.01 + index * 0.04, 2)},
            "change_description": f"replica change {index}",
        }
        status, result = await replica.call("dev", "PUT", f"/api/v1/agents/{agent}", body)
        assert status == 200, result
        return int(result["version"])

    created = await asyncio.gather(*(update(first if i % 2 else second, i) for i in range(20)))
    assert sorted(created) == list(range(2, 22))  # v1 existed; 20 new, unique, gap-free
    _, versions = await second.call("dev", "GET", f"/api/v1/agents/{agent}/versions")
    numbers = sorted(v["version"] for v in versions["items"])
    assert numbers == list(range(1, 22))
    notes = {v["change_description"] for v in versions["items"]}
    assert {f"replica change {i}" for i in range(20)} <= notes  # nothing lost
    _, final = await first.call("dev", "GET", f"/api/v1/agents/{agent}")
    assert final["agent"]["current_version"] == 21


async def test_the_factory_keeps_working_across_a_database_restart(factory: Factory) -> None:
    """D16-C C4: the database restarts under a running Factory (never restarted). Every
    pooled connection dies; requests afterwards succeed and durable state is intact."""
    agent = await _validated_agent(factory)

    def restart() -> None:
        # P2-R1: only this run's disposable stack, through the isolation guard
        guard = compose_isolation()
        for args in (
            ("restart", "postgres"),
            ("up", "-d", "--wait", "--no-build", "--pull", "never", "postgres"),
        ):
            done = guard.compose_run(args, timeout=300)
            assert done.returncode == 0, done.stderr.decode(errors="replace")[-2000:]

    await asyncio.to_thread(restart)
    for _ in range(3):  # reads and a write, each on a connection opened after the restart
        status, detail = await factory.call("dev", "GET", f"/api/v1/agents/{agent}")
        assert status == 200 and detail["agent"]["agent_id"] == agent
    _, configuration = await factory.call("dev", "GET", f"/api/v1/agents/{agent}")
    body = {
        "configuration": {**configuration["configuration"], "temperature": 0.4},
        "change_description": "after the restart",
    }
    status, updated = await factory.call("dev", "PUT", f"/api/v1/agents/{agent}", body)
    assert status == 200 and updated["version"] == 2
