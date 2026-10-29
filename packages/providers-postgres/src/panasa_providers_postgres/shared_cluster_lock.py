"""TEST SUPPORT: one test runner at a time on the SHARED local PostgreSQL cluster.

Test suites share cluster-wide objects: tenant login roles (for example the runtime suite's
``tenant-local`` roles) are provisioned and dropped by every suite, in separate databases of
one cluster. Two runners at once break each other. On 2026-10-29 a gate that was believed
stopped kept running and overlapped the next one; runtime tests failed with
``permission denied for schema panasa`` (``D16C_TOOL_IDEMPOTENCY_REMEDIATION.md`` §9.4).

The first time a process touches the shared cluster (``claim_shared_cluster``), it takes a
SESSION-level advisory lock on a dedicated connection and holds it until the process
exits. The server releases the lock when that connection closes, so a killed or orphaned
runner never leaves it behind. Another process that finds it held fails immediately, naming
the holder.

A full-gate runner holds the lock for the WHOLE gate (``hold_for_gate``) and exports
``PANASA_SHARED_CLUSTER_LOCK_TOKEN``. Its own child test processes (one package at a time)
are admitted by that token; any other runner, a second gate or a stray test run, is
refused for the entire gate.

Never used in production code."""

import asyncio
import os
import threading
from concurrent.futures import Future
from typing import Final

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.settings import DatabaseSettings

LOCK_KEY: Final = 0x50414E4153415445 & 0x7FFF_FFFF_FFFF_FFFF  # "PANASATE"
TOKEN_ENV: Final = "PANASA_SHARED_CLUSTER_LOCK_TOKEN"
APP_PREFIX: Final = "panasa-cluster-lock:"
_HOLDER = (
    "SELECT a.pid, a.application_name, a.backend_start, a.client_addr FROM pg_locks l "
    "JOIN pg_stat_activity a ON a.pid = l.pid WHERE l.locktype = 'advisory' AND l.granted "
    "AND l.objsubid = 1 AND l.classid::bigint * 4294967296 + l.objid::bigint = $1"
)


class SharedClusterBusyError(RuntimeError):
    """Another runner holds the shared test cluster."""


_guard = threading.Lock()
_state: dict[str, str | bool] = {}


def claim_shared_cluster(settings: DatabaseSettings) -> None:
    """Idempotent per process. ``settings``: a role that may read ``pg_stat_activity`` of
    other sessions (the local superuser), on the cluster's maintenance database."""
    with _guard:
        if _state.get("held"):
            return
        if "refused" in _state:
            raise SharedClusterBusyError(str(_state["refused"]))
        token = os.environ.get(TOKEN_ENV)
        refusal = _start_holder(settings, f"{APP_PREFIX}{os.getpid()}", inherit=token)
        if refusal is not None:
            _state["refused"] = refusal
            raise SharedClusterBusyError(refusal)
        _state["held"] = True


def hold_for_gate(settings: DatabaseSettings, token: str) -> None:
    """For the gate runner: hold the lock for this process's lifetime, under ``token``."""
    if not token.isalnum() or len(token) > 40:
        raise ValueError("token")
    refusal = _start_holder(settings, f"{APP_PREFIX}{token}", inherit=None)
    if refusal is not None:
        raise SharedClusterBusyError(refusal)


def _start_holder(settings: DatabaseSettings, name: str, inherit: str | None) -> str | None:
    ready: Future[str | None] = Future()
    threading.Thread(
        target=lambda: asyncio.run(_hold(settings, name, inherit, ready)),
        name="panasa-shared-cluster-lock",
        daemon=True,  # the lock lives exactly as long as this process
    ).start()
    return ready.result(timeout=60)


async def _hold(
    settings: DatabaseSettings, name: str, inherit: str | None, ready: Future[str | None]
) -> None:
    try:
        connection = await connect(settings, application_name=name)
    except BaseException as error:  # reported to the claiming thread
        ready.set_exception(error)
        return
    try:
        if await connection.fetchval("SELECT pg_try_advisory_lock($1)", LOCK_KEY):
            ready.set_result(None)
            await asyncio.Event().wait()  # held until the process exits
            return
        holder = await connection.fetchrow(_HOLDER, LOCK_KEY)
        if (
            inherit is not None
            and holder is not None
            and holder["application_name"] == f"{APP_PREFIX}{inherit}"
        ):
            ready.set_result(None)  # a child of the gate that holds the lock
            return
        ready.set_result(
            "the shared test PostgreSQL cluster is in use by another test runner "
            f"(holder: {dict(holder) if holder is not None else 'unknown'}); "
            "wait for it to finish or stop it. Only one runner may use it at a time."
        )
    finally:
        if not ready.done():
            ready.set_result("shared cluster lock could not be determined")
        await connection.close()


__all__ = [
    "APP_PREFIX",
    "LOCK_KEY",
    "TOKEN_ENV",
    "SharedClusterBusyError",
    "claim_shared_cluster",
    "hold_for_gate",
]
