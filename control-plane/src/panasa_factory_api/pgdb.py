"""The Factory's PostgreSQL store (D16-C C1d).

The Factory control plane is synchronous code (services called from routes and from the
deployment worker threads, Core's synchronous projection resolvers). It reaches PostgreSQL
through this bridge: ``asyncpg`` runs on ONE dedicated event-loop thread and each call is
submitted to it, so no second (synchronous) driver is needed.

Isolation and atomicity:

* ``connect(tenant)`` / ``transaction(tenant)`` run on the TENANT's own pool, which logs in
  with that tenant's Factory role (``TenantPools``): row-level security binds every row to
  the authenticated tenant, exactly as for the runtimes. There is no cross-tenant handle.
* every Factory write transaction first takes a per-tenant transaction-scoped advisory lock,
  so check-then-write sequences (cycle checks, deploy claims, decision claims) are as atomic
  as SQLite's ``BEGIN IMMEDIATE`` was, across threads AND processes (all Factory invariants
  are within one tenant).

Event loops and bounds:

* the bridge REFUSES to run on any thread that is running an event loop
  (``BlockingDatabaseCallError``): async routes and services hand synchronous work to a
  worker thread (``asyncio.to_thread``), so the server loop never waits on the database.
  The refusal turns any missed call site into a test failure instead of a latency stall.
* writers of one tenant queue on an in-process gate BEFORE taking a pooled connection
  (bounded, ``WRITE_WAIT_SECONDS``), so a burst of writes never exhausts the pool for
  reads; correctness never depends on it (the advisory lock is the authority).
* waiting for a pooled connection is bounded (``ACQUIRE_TIMEOUT_SECONDS``); statements,
  lock waits (including the advisory lock) and idle open transactions are cancelled by the
  server (``SessionLimits``).

SQL is written with ``?`` placeholders (unchanged service code); the bridge numbers them.
Rows support index access and iteration like ``sqlite3`` rows.
"""

import asyncio
import contextlib
import hashlib
import re
import threading
from collections.abc import Awaitable, Coroutine, Iterator, Sequence
from concurrent.futures import Future
from contextlib import contextmanager
from typing import Any, Final, TypeVar

from panasa_providers_postgres.connection import SET_CONTEXT, TenantScope

T = TypeVar("T")
ACQUIRE_TIMEOUT_SECONDS: Final = 10.0
WRITE_WAIT_SECONDS: Final = 30.0


class BlockingDatabaseCallError(RuntimeError):
    """A synchronous database call was made on a running event loop."""


_PLACEHOLDER: Final = re.compile(r"\?")
_STATUS_COUNT: Final = re.compile(r"(\d+)$")


def numbered(sql: str) -> str:
    """``?`` → ``$1, $2 …`` (the Factory's SQL has no ``?`` inside string literals)."""
    counter = iter(range(1, 10_000))
    return _PLACEHOLDER.sub(lambda _: f"${next(counter)}", sql)


def _lock_key(tenant_id: str) -> int:
    digest = hashlib.sha256(b"panasa-factory:" + tenant_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


class Cursor:
    def __init__(self, rows: Sequence[Any], rowcount: int) -> None:
        self._rows = list(rows)
        self.rowcount = rowcount

    def fetchone(self) -> Any:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[Any]:
        return list(self._rows)

    def __iter__(self) -> Iterator[Any]:
        return iter(self._rows)


class Connection:
    """A synchronous view of ONE asyncpg connection inside ONE tenant transaction."""

    def __init__(self, bridge: "PgBridge", connection: Any) -> None:
        self._bridge = bridge
        self._connection = connection

    def execute(self, sql: str, params: Sequence[Any] = ()) -> Cursor:
        statement = numbered(sql)
        returns_rows = statement.lstrip().upper().startswith(("SELECT", "WITH")) or (
            " RETURNING " in statement.upper()
        )
        if returns_rows:
            rows = self._bridge.run(self._connection.fetch(statement, *params))
            return Cursor(rows, len(rows))
        status = self._bridge.run(self._connection.execute(statement, *params))
        match = _STATUS_COUNT.search(str(status))
        return Cursor([], int(match.group(1)) if match else 0)

    def executemany(self, sql: str, rows: Sequence[Sequence[Any]]) -> None:
        if rows:
            self._bridge.run(self._connection.executemany(numbered(sql), list(rows)))


class PgBridge:
    """``pools``: a ``TenantPools`` resolving each tenant to its Factory credential. The
    pools and every coroutine live on the bridge's own event-loop thread."""

    def __init__(
        self,
        pools_factory: Any,
        *,
        acquire_timeout_seconds: float = ACQUIRE_TIMEOUT_SECONDS,
        write_wait_seconds: float = WRITE_WAIT_SECONDS,
    ) -> None:
        self._acquire_timeout = acquire_timeout_seconds
        self._write_wait = write_wait_seconds
        self._gates: dict[str, threading.Lock] = {}
        self._gates_lock = threading.Lock()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever, name="panasa-factory-db", daemon=True
        )
        self._thread.start()
        self.pools = pools_factory()

    # --- running coroutines on the bridge loop ------------------------------------------

    def run(self, coroutine: Coroutine[Any, Any, T] | Awaitable[T]) -> T:
        refusal = None
        if threading.current_thread() is self._thread:
            refusal = "synchronous database call from the database thread"
        else:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                pass  # a worker thread: allowed
            else:
                refusal = "synchronous database call on a running event loop; use asyncio.to_thread"
        if refusal is not None:
            if isinstance(coroutine, Coroutine):
                coroutine.close()  # never started: no "never awaited" leak
            raise BlockingDatabaseCallError(refusal)
        future: Future[T] = asyncio.run_coroutine_threadsafe(_wrap(coroutine), self._loop)
        return future.result()

    async def run_async(self, coroutine: Coroutine[Any, Any, T]) -> T:
        """Await bridge-loop work from another event loop (async routes)."""
        return await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(coroutine, self._loop))

    # --- tenant-bound connections --------------------------------------------------------

    def _gate(self, tenant_id: str) -> threading.Lock:
        with self._gates_lock:
            return self._gates.setdefault(tenant_id, threading.Lock())

    @contextmanager
    def _session(self, tenant_id: str, *, write: bool) -> Iterator[Connection]:
        if not write:
            with self._pooled(tenant_id, write=False) as connection:
                yield connection
            return
        # A writer waits for this replica's tenant gate BEFORE taking a pooled connection,
        # so queued writers never hold connections that reads need. The database advisory
        # lock below remains the authority across replicas and processes.
        gate = self._gate(tenant_id)
        if not gate.acquire(timeout=self._write_wait):
            raise TimeoutError("tenant write queue wait exceeded")
        try:
            with self._pooled(tenant_id, write=True) as connection:
                yield connection
        finally:
            gate.release()

    @contextmanager
    def _pooled(self, tenant_id: str, *, write: bool) -> Iterator[Connection]:
        pool = self.run(self.pools.pool(tenant_id))
        connection = self.run(pool.acquire(timeout=self._acquire_timeout))
        try:
            transaction = connection.transaction()
            self.run(transaction.start())
            try:
                self.run(connection.execute(SET_CONTEXT, TenantScope(tenant_id).tenant_id, [], []))
                if write:
                    self.run(
                        connection.execute("SELECT pg_advisory_xact_lock($1)", _lock_key(tenant_id))
                    )
                yield Connection(self, connection)
            except BaseException:
                # the connection may already be gone (e.g. the server ended an idle
                # transaction): never let the rollback mask the original error
                with contextlib.suppress(Exception):
                    self.run(transaction.rollback())
                raise
            self.run(transaction.commit())
        finally:
            with contextlib.suppress(Exception):  # a broken connection is discarded
                self.run(pool.release(connection))

    @contextmanager
    def connect(self, tenant_id: str) -> Iterator[Connection]:
        with self._session(tenant_id, write=False) as connection:
            yield connection

    @contextmanager
    def transaction(self, tenant_id: str) -> Iterator[Connection]:
        """Serialised per tenant (see the module docstring)."""
        with self._session(tenant_id, write=True) as connection:
            yield connection

    def close(self) -> None:
        if self._loop.is_closed():
            return
        try:
            self.run(self.pools.close())
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(timeout=10)
            self._loop.close()


async def _wrap[R](awaitable: Awaitable[R]) -> R:
    return await awaitable


__all__ = [
    "ACQUIRE_TIMEOUT_SECONDS",
    "BlockingDatabaseCallError",
    "Connection",
    "Cursor",
    "PgBridge",
    "numbered",
]
