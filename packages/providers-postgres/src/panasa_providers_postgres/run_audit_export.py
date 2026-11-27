"""D16F F7 closure (AR-1124-14, section 3): export of committed run-audit evidence
(``panasa.audit_events``) to the CUSTOMER's immutable evidence store, one tenant per exporter.

Reuse (no new service or orchestration platform): the destination contract and its write-once
semantics are ``trust_audit_export.ImmutableAuditStore`` (production: the customer's
``panasa_providers_aws.trust_audit_s3.S3ObjectLockAuditStore``; local: ``LocalObjectLockStore``);
the independent reconciliation and custody check is the existing
``trust_audit_s3.TrustAuditVerifier`` in the logging account. A pass is one call to
``RunAuditExporter.run_once`` (or ``drain``), scheduled by the customer's existing scheduled
task mechanism (the same one that runs the trust-audit exporter and the verifier).

Rules:

* **Read-only.** The exporter's tenant login (gated migration 0028, ``tenancy.provision(...,
  "exporter")``) can only SELECT its own tenant's audit chain. Nothing here writes to the
  database; execution and mandatory audit records are never modified.
* **Committed records, in order, never skipped.** Each tenant's chain is appended under the
  chain-head row lock (``panasa.append_audit_event``), so sequences commit in order and
  without gaps. The exporter nevertheless exports strictly ``cursor + 1, cursor + 2, ...`` and
  STOPS at the first missing sequence (``sequence_gap``) or broken link (``chain_broken``); it
  never moves past a record it has not delivered.
* **Deterministic evidence identity.** ``panasa-trust-audit/<tenant>/run-audit.<environment>/
  <sequence:12>-<event_hash>.json``; the body is the committed event text; the chain rule is
  ``event_hash = sha256(previous_hash || event)`` (the trust-audit rule, genesis 64 zeros).
* **Delivered means verified.** Write once (never overwrite), read back: digest, COMPLIANCE
  lock and retention must match before the durable progress advances. Progress is never
  advanced on an unverified write and never moves backwards.
* **Idempotent; no exactly-once claim.** A pass interrupted after a write but before its
  progress was saved, or a concurrent exporter instance that won the write, leaves an object
  that the next pass finds already present with the same digest: it is counted
  (``already_present``) and progress advances. A different object for a key is a conflict:
  never overwritten, delivery stops.
* **Progress is checked, not trusted.** The saved cursor's object must be in the store with
  its digest before the pass continues (``progress_not_in_store`` otherwise).
* **Monitoring.** Each pass reports the export lag (age of the oldest committed record not yet
  delivered) and failures through an optional metrics callback (the customer publishes them to
  the evidence-monitoring namespace).

Errors are reason codes; event bodies are never logged."""

import asyncio
import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final, Protocol

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.trust_audit_export import (
    DEFAULT_RETENTION,
    STORE_ALERTS,
    ImmutableAuditStore,
    StoredObject,
)

RUN_AUDIT_GENESIS: Final = "0" * 64
KEY_PREFIX: Final = "panasa-trust-audit/"
STREAM: Final = "run-audit."
TENANT: Final = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
ENVIRONMENT: Final = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
TRANSIENT_ALERTS: Final = frozenset(
    {"source_unavailable", "destination_unavailable", "progress_unavailable"}
)
MIN_RETENTION_MARGIN: Final = timedelta(days=1)


def chain_digest(previous_hash: str, event: str) -> str:
    """``panasa.append_audit_event``'s rule (= ``trust_audit_export.chain_digest``)."""
    return hashlib.sha256((previous_hash + event).encode("utf-8")).hexdigest()


def stream(environment: str) -> str:
    if not ENVIRONMENT.fullmatch(environment):
        raise ValueError("environment_invalid")
    return f"{STREAM}{environment}"


def run_audit_key(tenant_id: str, environment: str, sequence: int, event_hash: str) -> str:
    if not TENANT.fullmatch(tenant_id):
        raise ValueError("tenant_invalid")
    return f"{KEY_PREFIX}{tenant_id}/{stream(environment)}/{sequence:012d}-{event_hash}.json"


@dataclass(frozen=True, slots=True)
class AuditRecord:
    sequence: int
    event: str
    previous_hash: str
    event_hash: str
    recorded_at: datetime


class RunAuditSource(Protocol):
    async def records_after(self, sequence: int, limit: int) -> list[AuditRecord]: ...

    async def record(self, sequence: int) -> AuditRecord | None: ...


class PgRunAuditSource:
    """The tenant's EXPORTER login (read-only on its own tenant's audit chain, 0028). Each read
    names the tenant in ``app.tenant_id`` inside its own transaction, as RLS requires."""

    def __init__(self, settings: DatabaseSettings, tenant_id: str) -> None:
        if not TENANT.fullmatch(tenant_id):
            raise ValueError("tenant_invalid")
        self._settings = settings
        self.tenant_id = tenant_id

    async def _fetch(self, sql: str, *args: Any) -> list[Any]:
        connection = await connect(self._settings, application_name="panasa-run-audit-exporter")
        try:
            async with connection.transaction(readonly=True):
                await connection.execute(
                    "SELECT set_config('app.tenant_id', $1, true)", self.tenant_id
                )
                return list(await connection.fetch(sql, *args))
        finally:
            await connection.close()

    @staticmethod
    def _record(row: Any) -> AuditRecord:
        return AuditRecord(
            int(row["sequence"]),
            str(row["event"]),
            str(row["previous_hash"]),
            str(row["event_hash"]),
            row["recorded_at"],
        )

    async def records_after(self, sequence: int, limit: int) -> list[AuditRecord]:
        rows = await self._fetch(
            "SELECT sequence, event, previous_hash, event_hash, recorded_at "
            "FROM panasa.audit_events WHERE tenant_id = $1 AND sequence > $2 "
            "ORDER BY sequence LIMIT $3",
            self.tenant_id,
            sequence,
            max(1, min(limit, 5000)),
        )
        return [self._record(r) for r in rows]

    async def record(self, sequence: int) -> AuditRecord | None:
        rows = await self._fetch(
            "SELECT sequence, event, previous_hash, event_hash, recorded_at "
            "FROM panasa.audit_events WHERE tenant_id = $1 AND sequence = $2",
            self.tenant_id,
            sequence,
        )
        return self._record(rows[0]) if rows else None


class ExportProgress(Protocol):
    def load(self, tenant_id: str, environment: str) -> tuple[int, str] | None: ...

    def save(self, tenant_id: str, environment: str, sequence: int, event_hash: str) -> None:
        """Monotonic: a lower sequence than the saved one is ignored."""
        ...


class FileExportProgress:
    """Durable progress in the exporter's own writable state (one small JSON file per tenant
    and environment, replaced atomically). Losing it is safe: the next pass re-verifies from
    the beginning and finds every delivered object already present."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, tenant_id: str, environment: str) -> Path:
        return self.root / f"{tenant_id}__{stream(environment)}.json"

    def load(self, tenant_id: str, environment: str) -> tuple[int, str] | None:
        path = self._path(tenant_id, environment)
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return int(data["sequence"]), str(data["event_hash"])

    def save(self, tenant_id: str, environment: str, sequence: int, event_hash: str) -> None:
        current = self.load(tenant_id, environment)
        if current is not None and current[0] >= sequence:
            return
        path = self._path(tenant_id, environment)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps({"sequence": sequence, "event_hash": event_hash}), encoding="utf-8"
        )
        os.replace(temporary, path)


Metrics = Callable[[str, str, float], None]
"""``(tenant_id, metric_name, value)``: ``ExportLagSeconds`` and ``ExportFailures``."""


@dataclass
class RunAuditExportReport:
    tenant_id: str
    environment: str
    delivered: list[int] = field(default_factory=list)
    already_present: list[int] = field(default_factory=list)
    cursor: int = 0
    lag_seconds: float | None = None
    stopped_at: int | None = None
    alert: str | None = None


class RunAuditExporter:
    def __init__(
        self,
        source: RunAuditSource,
        store: ImmutableAuditStore,
        progress: ExportProgress,
        *,
        tenant_id: str,
        environment: str,
        retention: timedelta = DEFAULT_RETENTION,
        clock: Callable[[], datetime] | None = None,
        metrics: Metrics | None = None,
    ) -> None:
        stream(environment)  # validates
        if not TENANT.fullmatch(tenant_id):
            raise ValueError("tenant_invalid")
        self._source = source
        self._store = store
        self._progress = progress
        self.tenant_id = tenant_id
        self.environment = environment
        self._retention = retention
        self._clock = clock or (lambda: datetime.now(UTC))
        self._metrics = metrics

    def _key(self, record: AuditRecord) -> str:
        return run_audit_key(self.tenant_id, self.environment, record.sequence, record.event_hash)

    async def _head(self, key: str) -> StoredObject | None:
        return await asyncio.to_thread(self._store.head, key)

    def _acceptable(self, stored: StoredObject | None, digest: str) -> str | None:
        if stored is None:
            return "readback_failed"
        if stored.digest != digest:
            return "destination_conflict"
        if (
            stored.mode != "COMPLIANCE"
            or stored.retain_until < self._clock() + MIN_RETENTION_MARGIN
        ):
            return "retention_insufficient"
        return None

    async def run_once(self, limit: int = 500) -> RunAuditExportReport:
        report = RunAuditExportReport(self.tenant_id, self.environment)
        try:
            saved = self._progress.load(self.tenant_id, self.environment)
        except Exception:
            return self._finish(report, None, "progress_unavailable", None)
        cursor, previous = saved if saved is not None else (0, RUN_AUDIT_GENESIS)
        report.cursor = cursor
        if saved is not None:
            # the saved progress must be backed by its verified object in the store
            try:
                at_cursor = await self._head(
                    run_audit_key(self.tenant_id, self.environment, cursor, previous)
                )
            except Exception as exc:
                return self._finish(report, cursor, self._store_alert(exc), None)
            if self._acceptable(at_cursor, previous) is not None:
                return self._finish(report, cursor, "progress_not_in_store", None)
        try:
            records = await self._source.records_after(cursor, limit)
        except Exception:
            return self._finish(report, cursor + 1, "source_unavailable", None)
        oldest_undelivered: datetime | None = None
        for record in records:
            expected = report.cursor + 1
            if record.sequence != expected:
                oldest_undelivered = oldest_undelivered or record.recorded_at
                return self._finish(report, expected, "sequence_gap", oldest_undelivered)
            if record.previous_hash != previous or (
                chain_digest(record.previous_hash, record.event) != record.event_hash
            ):
                return self._finish(report, expected, "chain_broken", record.recorded_at)
            key = self._key(record)
            body = record.event.encode("utf-8")
            try:
                existing = await self._head(key)
                fresh = False
                if existing is None:
                    try:
                        await asyncio.to_thread(
                            self._store.put,
                            key,
                            body,
                            record.event_hash,
                            self._clock() + self._retention,
                            prev_digest=record.previous_hash,
                        )
                        fresh = True
                    except FileExistsError:
                        pass  # another exporter instance won the write: verify it below
                    existing = await self._head(key)
            except Exception as exc:
                return self._finish(report, expected, self._store_alert(exc), record.recorded_at)
            problem = self._acceptable(existing, record.event_hash)
            if problem is not None:
                return self._finish(report, expected, problem, record.recorded_at)
            try:
                self._progress.save(
                    self.tenant_id, self.environment, record.sequence, record.event_hash
                )
            except Exception:
                return self._finish(report, expected, "progress_unavailable", record.recorded_at)
            (report.delivered if fresh else report.already_present).append(record.sequence)
            report.cursor = record.sequence
            previous = record.event_hash
        if len(records) >= limit:
            # more committed records than one pass handles: lag is the next one's age
            following = await self._safe_next(report.cursor)
            oldest_undelivered = following.recorded_at if following is not None else None
        return self._finish(report, None, None, oldest_undelivered)

    async def _safe_next(self, cursor: int) -> AuditRecord | None:
        try:
            return await self._source.record(cursor + 1)
        except Exception:
            return None

    @staticmethod
    def _store_alert(exc: BaseException) -> str:
        alert = getattr(exc, "alert", None)
        return alert if alert in STORE_ALERTS else "destination_unavailable"

    def _finish(
        self,
        report: RunAuditExportReport,
        stopped_at: int | None,
        alert: str | None,
        oldest_undelivered: datetime | None,
    ) -> RunAuditExportReport:
        report.stopped_at = stopped_at
        report.alert = alert
        report.lag_seconds = (
            max(0.0, (self._clock() - oldest_undelivered).total_seconds())
            if oldest_undelivered is not None
            else 0.0
        )
        if self._metrics is not None:
            try:
                self._metrics(self.tenant_id, "ExportLagSeconds", report.lag_seconds)
                self._metrics(self.tenant_id, "ExportFailures", 1.0 if alert else 0.0)
            except Exception:  # noqa: S110 - monitoring never changes the export outcome
                pass
        return report


async def drain(
    exporter: RunAuditExporter,
    *,
    max_passes: int = 10,
    initial_backoff: float = 1.0,
    max_backoff: float = 60.0,
    sleep: Callable[[float], Any] = asyncio.sleep,
) -> RunAuditExportReport:
    """Passes until caught up, an integrity alert stops delivery (a person is needed), or
    ``max_passes``. Transient alerts back off exponentially; progress resets the backoff."""
    total = RunAuditExportReport(exporter.tenant_id, exporter.environment)
    backoff = initial_backoff
    for _ in range(max_passes):
        report = await exporter.run_once()
        total.delivered += report.delivered
        total.already_present += report.already_present
        total.cursor, total.alert, total.stopped_at = report.cursor, report.alert, report.stopped_at
        total.lag_seconds = report.lag_seconds
        progressed = bool(report.delivered or report.already_present)
        if report.alert is None and not progressed:
            return total
        if report.alert is not None and report.alert not in TRANSIENT_ALERTS:
            return total
        if report.alert is not None and not progressed:
            await sleep(backoff)
            backoff = min(backoff * 2, max_backoff)
        else:
            backoff = initial_backoff
    return total


async def acknowledged(source: RunAuditSource, up_to: int) -> list[tuple[int, str]]:
    """The database's committed records ``(sequence, event_hash)`` up to the reconciliation
    watermark, read by the read-only exporter login: the input for the independent verifier
    (``TrustAuditVerifier.verify(tenant, "run-audit.<env>", acknowledged)``), which reports
    every committed record missing from, altered in or conflicting in the store."""
    out: list[tuple[int, str]] = []
    cursor = 0
    while cursor < up_to:
        batch = await source.records_after(cursor, min(5000, up_to - cursor))
        if not batch:
            break
        out += [(r.sequence, r.event_hash) for r in batch if r.sequence <= up_to]
        cursor = batch[-1].sequence
    return out


__all__ = [
    "RUN_AUDIT_GENESIS",
    "AuditRecord",
    "ExportProgress",
    "FileExportProgress",
    "PgRunAuditSource",
    "RunAuditExportReport",
    "RunAuditExporter",
    "RunAuditSource",
    "acknowledged",
    "chain_digest",
    "drain",
    "run_audit_key",
    "stream",
]
