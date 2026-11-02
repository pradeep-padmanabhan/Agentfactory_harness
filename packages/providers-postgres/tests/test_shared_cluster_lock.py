"""One test runner at a time on the shared local PostgreSQL cluster
(``shared_cluster_lock``). This test session already holds the lock (its ``database``
fixture claimed it), or, under the gate runner, the GATE holds it and admitted this session
by its token. Either way a second process is exactly the overlapping runner of 2026-10-29.
Re-acquisition after a lost connection is tested on a separate, test-only lock key, so it
never disturbs a real gate's lock."""

import asyncio
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.shared_cluster_lock import (
    APP_PREFIX,
    KEY_ENV,
    TOKEN_ENV,
    hold_for_gate,
)
from tests.conftest import ProvisionedDatabase, role_settings

PACKAGE = Path(__file__).resolve().parents[1]
CLAIM = (
    "from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster\n"
    "from tests.conftest import role_settings\n"
    "claim_shared_cluster(role_settings('postgres', 'panasa'))\n"
    "print('admitted')\n"
)


def _holder_token() -> str:
    """The holder this session runs under: its gate's token, or the session itself."""
    return os.environ.get(TOKEN_ENV) or str(os.getpid())


def _other_runner(token: str | None) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != TOKEN_ENV}
    if token is not None:
        env[TOKEN_ENV] = token
    return subprocess.run(
        [sys.executable, "-c", CLAIM],
        cwd=PACKAGE,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_a_second_runner_is_refused_and_told_who_holds_the_cluster(
    database: ProvisionedDatabase,
) -> None:
    result = _other_runner(None)
    assert result.returncode != 0
    assert "SharedClusterBusyError" in result.stderr
    assert f"{APP_PREFIX}{_holder_token()}" in result.stderr  # names the real holder
    assert "admitted" not in result.stdout


def test_a_child_of_the_holder_is_admitted_only_with_its_token(
    database: ProvisionedDatabase,
) -> None:
    """A gate runner exports its token to the test processes it starts; here the holder
    is this session, whose token is its process id."""
    admitted = _other_runner(_holder_token())
    assert admitted.returncode == 0, admitted.stderr
    assert "admitted" in admitted.stdout
    refused = _other_runner("someoneelse")
    assert refused.returncode != 0 and "SharedClusterBusyError" in refused.stderr


def test_a_second_gate_cannot_take_the_cluster(database: ProvisionedDatabase) -> None:
    from panasa_providers_postgres.shared_cluster_lock import SharedClusterBusyError

    with pytest.raises(SharedClusterBusyError):
        hold_for_gate(role_settings("postgres", "panasa"), "secondgate")
    with pytest.raises(ValueError):
        hold_for_gate(role_settings("postgres", "panasa"), "not a token")


HOLDER = (
    "import sys, time\n"
    "from panasa_providers_postgres.shared_cluster_lock import hold_for_gate, lost_reason\n"
    "from tests.conftest import role_settings\n"
    "hold_for_gate(role_settings('postgres', 'panasa'), sys.argv[1])\n"
    "print('held', flush=True)\n"
    "for _ in range(60):\n"
    "    time.sleep(0.5)\n"
    "    if lost_reason():\n"
    "        print('lost:', lost_reason(), flush=True)\n"
    "        sys.exit(4)\n"
)


async def _backends(key: int) -> list[Any]:
    admin = await connect(role_settings("postgres", "panasa"), application_name="lock-test")
    try:
        return list(
            await admin.fetch(
                "SELECT a.pid, a.application_name FROM pg_locks l JOIN pg_stat_activity a "
                "ON a.pid = l.pid WHERE l.locktype = 'advisory' AND l.granted AND "
                "l.objsubid = 1 AND l.classid::bigint * 4294967296 + l.objid::bigint = $1",
                key,
            )
        )
    finally:
        await admin.close()


async def _terminate(pid: int) -> None:
    admin = await connect(role_settings("postgres", "panasa"), application_name="lock-test")
    try:
        await admin.execute("SELECT pg_terminate_backend($1)", pid)
    finally:
        await admin.close()


def _start_holder(key: int, token: str) -> subprocess.Popen[str]:
    process = subprocess.Popen(
        [sys.executable, "-c", HOLDER, token],
        cwd=PACKAGE,
        env={**os.environ, KEY_ENV: str(key)},
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None and process.stdout.readline().strip() == "held"
    return process


async def test_a_lost_lock_connection_is_re_acquired(database: ProvisionedDatabase) -> None:
    """A test that restarts the server drops the holder's connection: the holder takes the
    lock again instead of letting enforcement lapse."""
    key, token = secrets.randbits(62), "relock" + secrets.token_hex(4)
    process = _start_holder(key, token)
    try:
        [first] = await _backends(key)
        await _terminate(first["pid"])
        for _ in range(40):
            await asyncio.sleep(0.25)
            again = await _backends(key)
            if again and again[0]["pid"] != first["pid"]:
                break
        assert [b["application_name"] for b in again] == [f"{APP_PREFIX}{token}"]
        assert again[0]["pid"] != first["pid"]
        assert process.poll() is None  # still holding, nothing recorded as lost
    finally:
        process.kill()
        process.wait()


async def test_a_lock_taken_by_another_runner_meanwhile_is_reported_lost(
    database: ProvisionedDatabase,
) -> None:
    key, token = secrets.randbits(62), "lost" + secrets.token_hex(4)
    process = _start_holder(key, token)
    rival = await connect(role_settings("postgres", "panasa"), application_name="rival")
    try:
        [first] = await _backends(key)
        await _terminate(first["pid"])
        for _ in range(40):  # the rival takes the lock in the gap
            if await rival.fetchval("SELECT pg_try_advisory_lock($1)", key):
                break
            await asyncio.sleep(0.05)
        out, _ = await asyncio.to_thread(process.communicate, timeout=60)
        assert process.returncode == 4 and "taken by another runner" in out
    finally:
        await rival.close()
        if process.poll() is None:
            process.kill()
            process.wait()
