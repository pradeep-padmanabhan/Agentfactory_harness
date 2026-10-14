"""Local JSONL sinks: audit events, deferred reconciliations and operational alerts.

Audit events are ids, codes and counters by contract (Core ``AuditEvent``); nothing here
adds content. ``AuditSink.write`` never raises (a failed write is counted, not propagated).
"""

import json
import threading
from pathlib import Path
from typing import Any

from agent_harness.controls import PendingReconciliation
from panasa_runtime_core.contracts import AuditEvent


class _JsonlFile:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, document: dict[str, Any]) -> None:
        line = json.dumps(document, sort_keys=True, separators=(",", ":"))
        with self._lock, self._path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def read(self) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        with self._path.open(encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]


class JsonlAuditSink:
    def __init__(self, path: Path) -> None:
        self._file = _JsonlFile(path)
        self.failed_writes = 0

    async def write(self, event: AuditEvent) -> None:
        try:
            self._file.append(event.model_dump(mode="json"))
        except Exception:
            self.failed_writes += 1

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
