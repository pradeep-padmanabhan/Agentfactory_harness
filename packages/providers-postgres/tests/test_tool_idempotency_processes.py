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

from panasa_providers_postgres.tool_journal import PgToolJournal
from tests.conftest import ProvisionedDatabase
from tests.test_runtime_stores import tenant_pools

ROOT = Path(__file__).resolve().parents[1]
TENANT = "tenant-race"
PROCESSES = 6


async def _race(database: ProvisionedDatabase, **request: Any) -> list[bool]:
    settings = await database.tenant_settings(TENANT, "runtime")
    payload = {
        "settings": {k: v for k, v in asdict(settings).items() if k != "password_file"},
        "tenant": TENANT,
        "start_at": time.time() + 4.0,
        **request,
    }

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
            for _ in range(PROCESSES)
        ]
        for index, proc in enumerate(procs):  # every process gets its request FIRST
            own = dict(payload)
            if own.pop("distinct_calls", False):
                own["call_id"] = f"{own['call_id']}-{index}"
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
