"""Factory control-plane store (SQLite, local). Every tenant-owned row carries
``tenant_id`` and every query that can return tenant data filters on it.

Write transactions use ``BEGIN IMMEDIATE`` so check-then-write sequences (cycle checks,
deploy claims, decision claims) are atomic, also across processes."""

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL, description TEXT NOT NULL, business_purpose TEXT NOT NULL,
    role TEXT NOT NULL, status TEXT NOT NULL,
    current_version INTEGER NOT NULL, live_version INTEGER,
    tags TEXT NOT NULL,
    created_by TEXT NOT NULL, created_at TEXT NOT NULL,
    updated_by TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS agents_by_tenant ON agents (tenant_id, created_at);
CREATE TABLE IF NOT EXISTS agent_versions (
    tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, version INTEGER NOT NULL,
    identity TEXT NOT NULL, configuration TEXT NOT NULL,
    artifact TEXT NOT NULL, definition_hash TEXT NOT NULL, config_hash TEXT NOT NULL,
    change_description TEXT NOT NULL, changed_by TEXT NOT NULL, created_at TEXT NOT NULL,
    version_status TEXT NOT NULL, validation TEXT, validated_hash TEXT,
    deployment_result TEXT, rolled_back_from_version INTEGER,
    PRIMARY KEY (agent_id, version)
);
CREATE TABLE IF NOT EXISTS specialist_pins (
    tenant_id TEXT NOT NULL, orchestrator_id TEXT NOT NULL, orchestrator_version INTEGER NOT NULL,
    specialist_id TEXT NOT NULL, specialist_version INTEGER NOT NULL,
    definition_hash TEXT NOT NULL, position INTEGER NOT NULL,
    PRIMARY KEY (orchestrator_id, orchestrator_version, specialist_id)
);
CREATE TABLE IF NOT EXISTS connector_operations (
    scope TEXT NOT NULL, connector_id TEXT NOT NULL, operation TEXT NOT NULL,
    name TEXT NOT NULL, description TEXT NOT NULL, executor_type TEXT NOT NULL,
    executor_ref TEXT NOT NULL, input_schema TEXT NOT NULL, risk TEXT NOT NULL,
    status TEXT NOT NULL, reviewed_by TEXT NOT NULL, reviewed_at TEXT NOT NULL,
    PRIMARY KEY (scope, connector_id, operation)
);
CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    version INTEGER NOT NULL, status TEXT NOT NULL, record TEXT NOT NULL,
    triggered_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS deployments_by_agent ON deployments (tenant_id, agent_id);
CREATE TABLE IF NOT EXISTS runtimes (
    tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, version INTEGER NOT NULL,
    port INTEGER NOT NULL, data_dir TEXT NOT NULL, status TEXT NOT NULL, pid INTEGER,
    PRIMARY KEY (agent_id, version)
);
CREATE TABLE IF NOT EXISTS hitl_decisions (
    tenant_id TEXT NOT NULL, review_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    version INTEGER NOT NULL, decided_by TEXT NOT NULL, status TEXT NOT NULL,
    reason TEXT, decided_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, review_id)
);
"""


class FactoryDatabase:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.RLock()
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._path, isolation_level=None, timeout=30)
        try:
            db.execute("PRAGMA foreign_keys = ON")
            yield db
        finally:
            db.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """``BEGIN IMMEDIATE``: one writer at a time, across threads and processes."""
        with self._lock, self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")
