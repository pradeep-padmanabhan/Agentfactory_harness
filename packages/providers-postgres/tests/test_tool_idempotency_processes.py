"""Tool idempotency races between separate OS PROCESSES on the real database (plan
revision 3, §5.3, S1): every process holds its own connection and tenant credential and
starts at the same instant. Exactly one may own an attempt, take over an expired one, or
claim a business reference."""

import asyncio
import json
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from panasa_runtime_core.contracts.tool_idempotency import (
    ToolIdempotency,
    ToolOperation,
    business_reference,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.business_operations import PgBusinessOperations
from panasa_providers_postgres.pools import tenant_tx
from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
from tests.conftest import ProvisionedDatabase
from tests.test_runtime_stores import tenant_pools

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tenant-race"
PROCESSES = 6


async def _race(
    database: ProvisionedDatabase,
    kinds: list[str] | None = None,
    start_at: float | None = None,
    **request: Any,
) -> list[bool]:
    """``kinds``: one operation per process (default: ``request["kind"]`` everywhere)."""
    settings = await database.tenant_settings(TENANT, "runtime")
    payload = {
        "settings": {k: v for k, v in asdict(settings).items() if k != "password_file"},
        "tenant": TENANT,
        "start_at": start_at if start_at is not None else time.time() + 4.0,
        **request,
    }
    count = len(kinds) if kinds is not None else PROCESSES

    started: list[float] = []

    def run_all() -> list[bool]:
        procs = [
            subprocess.Popen(
                [sys.executable, "-m", "tests.journal_worker"],
                cwd=ROOT,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(count)
        ]
        for index, proc in enumerate(procs):  # every process gets its request FIRST
            own = dict(payload)
            if own.pop("distinct_calls", False):
                own["call_id"] = f"{own['call_id']}-{index}"
            if kinds is not None:
                own["kind"] = kinds[index]
            assert proc.stdin is not None
            proc.stdin.write(json.dumps(own))
            proc.stdin.close()
        results = []
        for proc in procs:  # then all start together at ``start_at``
            assert proc.stdout is not None and proc.stderr is not None
            proc.wait(timeout=120)
            out, err = proc.stdout.read(), proc.stderr.read()
            assert proc.returncode == 0, err
            results.append(bool(json.loads(out.strip().splitlines()[-1])["won"]))
            started.append(json.loads(out.strip().splitlines()[-1])["at"])
        return results

    results = await asyncio.to_thread(run_all)
    assert max(started) - min(started) < 1.0, started  # the operations really overlapped
    return results


async def test_processes_racing_to_begin_one_attempt_have_exactly_one_owner(
    database: ProvisionedDatabase,
) -> None:
    results = await _race(database, kind="begin", run_id="run-p1", call_id="c-p1")
    assert sum(results) == 1


async def test_processes_racing_to_take_over_an_expired_attempt_have_one_winner(
    database: ProvisionedDatabase,
) -> None:
    pools = tenant_pools(database)
    try:
        sc = make_ctx(tenant_id=TENANT)
        call = make_call("c-p2", "pay", amount="10")
        op_id = tool_operation_id(TENANT, sc.agent_id, "run-p2", call)
        operation = ToolOperation(
            operation_id=op_id,
            idempotency_key=tool_idempotency_key(op_id),
            idempotency=ToolIdempotency.KEYED,
            attempt=1,
        )
        assert await PgToolJournal(pools).begin_operation(sc, "run-p2", call, operation, 0.1)
    finally:
        await pools.close()
    await asyncio.sleep(0.3)
    results = await _race(database, kind="takeover", run_id="run-p2", call_id="c-p2")
    assert sum(results) == 1


async def test_processes_racing_for_one_business_reference_have_one_claimant(
    database: ProvisionedDatabase,
) -> None:
    reference = business_reference(TENANT, "", "transfer", "arguments", ["inv-race"])
    results = await _race(
        database,
        kind="claim",
        run_id="run-p3",
        call_id="c-p3",
        reference=reference,
        distinct_calls=True,
    )
    assert sum(results) == 1


# --- D-3: the stalled owner against the sweep, takeovers and resolution -------------------

ROUNDS = 4


async def _attempt_state(database: ProvisionedDatabase, run: str) -> tuple[Any, int, str]:
    pools = tenant_pools(database)
    try:
        async with tenant_tx(pools, TENANT) as db:
            row = await db.fetchrow(
                "SELECT state, attempts FROM panasa.tool_attempts WHERE run_id = $1", run
            )
            items = await db.fetchval(
                "SELECT count(*) FROM panasa.reconciliation_items WHERE run_id = $1", run
            )
            business = await db.fetchval(
                "SELECT state FROM panasa.business_operations WHERE run_id = $1", run
            )
    finally:
        await pools.close()
    assert row is not None
    return (row["state"], row["attempts"]), int(items), str(business)


async def _stalled_owner(database: ProvisionedDatabase, run: str, expires_at: float) -> Any:
    """A claimed business reference and attempt 1 of a keyed operation whose lease expires
    at ``expires_at`` (epoch seconds). Returns the owner's lease."""
    pools = tenant_pools(database)
    try:
        sc = make_ctx(tenant_id=TENANT)
        call = make_call(f"c-{run}", "pay", amount="10")
        reference = business_reference(TENANT, "", "transfer", "arguments", [run])
        claim = await PgBusinessOperations(pools).claim(
            sc,
            reference=reference,
            scope_agent="",
            operation_class="transfer",
            run_id=run,
            call_id=call.call_id,
            window_s=3600,
        )
        assert claim == "claimed"
        op_id = tool_operation_id(TENANT, sc.agent_id, run, call)
        operation = ToolOperation(
            operation_id=op_id,
            idempotency_key=tool_idempotency_key(op_id),
            idempotency=ToolIdempotency.KEYED,
            attempt=1,
        )
        lease_s = expires_at - time.time()
        lease = await PgToolJournal(pools).begin_operation(sc, run, call, operation, lease_s)
        assert lease is not None
        return lease
    finally:
        await pools.close()


async def test_d3_a_stalled_owner_racing_the_sweep_and_takeovers_never_double_sends(
    database: ProvisionedDatabase,
) -> None:
    """Each round, five processes start at the instant the owner's lease expires (jittered
    either side): the owner records its next attempt, two sweeps open reconciliation, two
    processes take over. At most ONE may win, and the database agrees with the winner:
    an open item always means the attempt is fenced (unknown, nothing new recorded)."""
    seen: list[str] = []
    for index, jitter in enumerate((-0.2, -0.05, 0.05, 0.2)[:ROUNDS]):
        run = f"run-d3r{index}"
        start_at = time.time() + 4.0
        lease = await _stalled_owner(database, run, start_at + jitter)
        kinds = ["renew_send", "detect", "detect", "takeover", "takeover"]
        results = await _race(
            database,
            kinds=kinds,
            start_at=start_at,
            run_id=run,
            call_id=f"c-{run}",
            lease=lease.model_dump(mode="json"),
        )
        winners = [k for k, won in zip(kinds, results, strict=True) if won]
        assert len(winners) <= 1, winners
        (state, attempts), item_count, business = await _attempt_state(database, run)
        if winners == ["renew_send"]:
            assert (state, attempts, item_count, business) == ("started", 2, 0, "claimed")
        elif winners == ["detect"]:
            assert (state, attempts, item_count, business) == ("unknown", 1, 1, "unknown")
        elif winners == ["takeover"]:
            assert (state, attempts, item_count) == ("started", 1, 0)
        else:  # nobody: the owner was just too late and the others just too early
            assert (state, attempts, item_count) == ("started", 1, 0)
        seen.append(winners[0] if winners else "none")
    print(f"d3 race winners per round: {seen}")


async def test_d3_resolution_racing_the_stalled_owner_and_takeovers(
    database: ProvisionedDatabase,
) -> None:
    """After the sweep opened the item: two operators resolve ``not_executed`` while the
    stalled owner tries to send and two processes try to take over. Exactly one
    resolution is recorded, no attempt is initiated, and the claim is released once."""
    run = "run-d3res"
    lease = await _stalled_owner(database, run, time.time() + 0.1)
    await asyncio.sleep(0.3)
    pools = tenant_pools(database)
    try:
        opened = await PgReconciliation(pools, TENANT, make_ctx(tenant_id=TENANT).agent_id).detect(
            datetime.fromtimestamp(time.time() + 3600, UTC), datetime.now(UTC)
        )
    finally:
        await pools.close()
    [item] = [i for i in opened if i.run_id == run]
    kinds = ["resolve", "resolve", "renew_send", "takeover", "takeover"]
    results = await _race(
        database,
        kinds=kinds,
        run_id=run,
        call_id=f"c-{run}",
        item_id=item.item_id,
        lease=lease.model_dump(mode="json"),
    )
    assert [k for k, won in zip(kinds, results, strict=True) if won] == ["resolve"]
    (state, attempts), item_count, business = await _attempt_state(database, run)
    assert (state, attempts, item_count, business) == ("unknown", 1, 1, "not_executed")
