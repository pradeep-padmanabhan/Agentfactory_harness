"""Local JSONL sinks: audit events, deferred reconciliations and operational alerts.

Audit events are ids, codes and counters by contract (Core ``AuditEvent``); nothing here
adds content. ``AuditSink.write`` never raises (a failed write is counted, not propagated).

P2-R1 D-F02-1 (A6): ``JsonlAuditSink.write_required`` is the ``RequiredAuditSink`` capability
for local development: it returns only after the line is appended, flushed and ``fsync``-ed,
deduplicated by ``event_id``, and raises ``AuditUnavailableError`` otherwise. Mandatory events
therefore never fall back to best effort, even locally.
"""

import json
import os
import threading
from pathlib import Path
from typing import Any

from agent_harness.controls import PendingReconciliation
from panasa_runtime_core.contracts import AuditEvent
from panasa_runtime_core.contracts.audit import AuditUnavailableError


class _JsonlFile:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, document: dict[str, Any], *, durable: bool = False) -> None:
        line = json.dumps(document, sort_keys=True, separators=(",", ":"))
        with self._lock, self._path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            if durable:  # P2-R1 D-F02-1: confirmed only once on disk
                handle.flush()
                os.fsync(handle.fileno())

    def read(self) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        with self._path.open(encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]


class JsonlAuditSink:
    def __init__(self, path: Path) -> None:
        self._file = _JsonlFile(path)
        self.failed_writes = 0
        self._committed: set[str] | None = None  # event ids confirmed on disk (lazy)

    async def write(self, event: AuditEvent) -> None:
        try:
            self._file.append(event.model_dump(mode="json"))
        except Exception:
            self.failed_writes += 1

    async def write_required(self, event: AuditEvent) -> None:
        try:
            if self._committed is None:
                self._committed = {str(e.get("event_id")) for e in self._file.read()}
            if event.event_id in self._committed:
                return  # already durably recorded: a retry never adds a second line
            self._file.append(event.model_dump(mode="json"), durable=True)
            self._committed.add(event.event_id)
        except Exception:
            self.failed_writes += 1
            raise AuditUnavailableError("audit_unavailable") from None

    def events(self) -> list[dict[str, Any]]:
        return self._file.read()


class JsonlReconciliationRecovery:
    def __init__(self, path: Path) -> None:
        self._file = _JsonlFile(path)

    async def record(self, entry: PendingReconciliation) -> None:
        self._file.append(entry.model_dump(mode="json"))

    def entries(self) -> list[dict[str, Any]]:
        return self._file.read()


class JsonlAlerts:
    """``RecoveryAlerts`` and ``DriftAlerts``: codes and ids only."""

    def __init__(self, path: Path) -> None:
        self._file = _JsonlFile(path)

    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None:
        self._file.append({"code": code, "attributes": dict(attributes)})

    def alerts(self) -> list[dict[str, Any]]:
        return self._file.read()
