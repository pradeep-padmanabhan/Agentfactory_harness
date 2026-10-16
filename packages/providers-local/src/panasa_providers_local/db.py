"""One local SQLite database (stdlib) shared by the local providers.

Every operation opens a short-lived connection in a worker thread; writes that must be
atomic run in ``BEGIN IMMEDIATE`` transactions, so separate CLI processes (``run``,
``review approve``, ``resume``) see one consistent store.
"""

import asyncio
import contextlib
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Final, TypeVar

T = TypeVar("T")

_SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS checkpoints (
    run_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    sequence INTEGER NOT NULL, body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payloads (
    ref TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, body BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
    review_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    run_id TEXT NOT NULL, kind TEXT NOT NULL, tool_name TEXT, digest TEXT,
    status TEXT NOT NULL, requested_at TEXT NOT NULL, expires_at TEXT NOT NULL,
    decided_at TEXT, claimed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS reservations (
    tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, reservation_id TEXT NOT NULL,
    outcome TEXT NOT NULL, reason_code TEXT, reserved_usd REAL NOT NULL,
    held INTEGER NOT NULL, reconciled TEXT,
    PRIMARY KEY (tenant_id, agent_id, reservation_id)
);
CREATE TABLE IF NOT EXISTS spend (
    tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, spent_usd REAL NOT NULL,
    input_tokens INTEGER NOT NULL, output_tokens INTEGER NOT NULL,
    unpriced_calls INTEGER NOT NULL, overrun_usd REAL NOT NULL,
    PRIMARY KEY (tenant_id, agent_id)
);
CREATE TABLE IF NOT EXISTS memory (
    memory_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    subject_id TEXT NOT NULL, kind TEXT NOT NULL, session_id TEXT NOT NULL,
    content TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT, seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    window TEXT NOT NULL, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    count INTEGER NOT NULL, PRIMARY KEY (window, tenant_id, agent_id)
);
CREATE TABLE IF NOT EXISTS delegation_nonces (
    tenant_id TEXT NOT NULL, nonce TEXT NOT NULL, until TEXT NOT NULL,
    PRIMARY KEY (tenant_id, nonce)
);
CREATE TABLE IF NOT EXISTS delegation_ledger (
    tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, version INTEGER NOT NULL,
    definition_hash TEXT NOT NULL, delegation_key TEXT NOT NULL,
    request_digest TEXT NOT NULL, origin TEXT NOT NULL, result TEXT,
    PRIMARY KEY (tenant_id, agent_id, version, definition_hash, delegation_key)
);
CREATE TABLE IF NOT EXISTS delegation_began (
    tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, version INTEGER NOT NULL,
    definition_hash TEXT NOT NULL, delegation_key TEXT NOT NULL, began_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, version, definition_hash, delegation_key)
);
CREATE TABLE IF NOT EXISTS run_trees (
    tenant_id TEXT NOT NULL, root_run_id TEXT NOT NULL, budget TEXT NOT NULL,
    remaining TEXT NOT NULL, PRIMARY KEY (tenant_id, root_run_id)
);
CREATE TABLE IF NOT EXISTS run_tree_slices (
    tenant_id TEXT NOT NULL, root_run_id TEXT NOT NULL, delegation_key TEXT NOT NULL,
    slice TEXT NOT NULL, reconciled TEXT,
    PRIMARY KEY (tenant_id, root_run_id, delegation_key)
);
CREATE TABLE IF NOT EXISTS specialist_waits (
    wait_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    run_id TEXT NOT NULL, body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS round_robin_cursors (
    tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, next INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, agent_id)
);
CREATE TABLE IF NOT EXISTS round_robin_runs (
    tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, run_id TEXT NOT NULL,
    position INTEGER NOT NULL, PRIMARY KEY (tenant_id, agent_id, run_id)
);
CREATE TABLE IF NOT EXISTS approved_agents (
    tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, version INTEGER NOT NULL,
    definition_hash TEXT NOT NULL, approved INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, version)
);
"""


class LocalDatabase:
    def __init__(self, path: str | Path) -> None:
        self._path = str(path)
        Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript(_SCHEMA)

    @property
    def path(self) -> str:
        return self._path

    @contextlib.contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._path, timeout=10.0, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            yield db
        finally:
            db.close()

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    async def run(self, work: Callable[[], T]) -> T:
        return await asyncio.to_thread(work)
