"""K2E2-F3 (D16-C, 2026-11-13): export of the emergency-reset evidence (gated migration 0025's
``trust_audit_outbox``) to a CUSTOMER-OWNED immutable store, designed and tested LOCALLY only.

Flow (one exporter login, registered by customer provisioning; it can only read pending outbox
rows and acknowledge them):

1. read pending rows in ``seq`` order;
2. re-verify the hash chain before delivering anything: ``digest = sha256(prev_digest + body)``
   and ``prev_digest`` equals the digest of the previous row of the same tenant/environment
   (exported or pending). A row changed inside the database, even by a superuser who disabled
   the triggers, breaks the chain and STOPS delivery with an alert;
3. write the row write-once under a deterministic key with a compliance-mode retention date;
4. read it back (``head``): digest and retention must match;
5. acknowledge with the exact digest and the store's receipt.

Delivery is idempotent: a rerun after an interruption between 3 and 5 finds the object
already present with the same digest and only acknowledges it. A different object under the
same key is a conflict: never overwritten, never acknowledged, alerted. Delivery stops at the
first failure, so nothing is acknowledged out of order.

Failure policy (enforced by the DATABASE, not by this module): a reset cannot be approved until
its request is acknowledged, and the floor cannot leave the post-reset state until the approval
and revocations are acknowledged. An exporter outage therefore stops a security reset; it never
lets an unverified one proceed.

``ImmutableAuditStore`` is the destination contract. In production it is S3 Object Lock in
COMPLIANCE mode in a separate, customer-owned logging account:
``panasa_providers_aws.trust_audit_s3.S3ObjectLockAuditStore`` (K2E2-F3a, 2026-11-13; tested
against in-process emulation only, never against AWS). ``LocalObjectLockStore`` is the local,
filesystem stand-in with the same write-once and retention semantics.

Store calls are blocking (boto3) and run off the event loop. A store exception may carry an
``alert`` attribute (one of ``STORE_ALERTS``) naming a misconfiguration; anything else is
``destination_unavailable``. ``drain`` repeats passes with backoff for TRANSIENT alerts only;
integrity alerts stop at once and need a person (the durable state is the outbox itself, so a
restarted exporter resumes from the first unacknowledged row)."""

import asyncio
import hashlib
import json
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final, Protocol

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.settings import DatabaseSettings

DEFAULT_RETENTION: Final = timedelta(days=7 * 365)
# Alerts a store may raise to name a destination misconfiguration (never an integrity verdict).
STORE_ALERTS: Final = frozenset({"destination_misconfigured", "destination_unavailable"})
# Alerts that a later pass can clear by itself; every other alert needs a person.
TRANSIENT_ALERTS: Final = frozenset(
    {"outbox_unavailable", "destination_unavailable", "acknowledgement_failed"}
)


@dataclass(frozen=True, slots=True)
class OutboxRow:
    seq: int
    tenant_id: str
    environment: str
    action: str
    request_id: str | None
    body: str
    prev_digest: str | None
    digest: str


@dataclass(frozen=True, slots=True)
class StoredObject:
    digest: str
    retain_until: datetime
    mode: str
    receipt: str


class ImmutableAuditStore(Protocol):
    def put(
        self,
        key: str,
        body: bytes,
        digest: str,
        retain_until: datetime,
        *,
        prev_digest: str | None = None,
    ) -> StoredObject:
        """Write once. Raises ``FileExistsError`` if the key exists (never overwrites).
        ``prev_digest`` is stored with the object so an independent verifier can re-check the
        chain from the destination alone."""
        ...

    def head(self, key: str) -> StoredObject | None: ...


class LocalObjectLockStore:
    """LOCAL/TEST ONLY: the semantics of S3 Object Lock in compliance mode on a directory.
    An object can never be overwritten or deleted before its retention date; ``delete`` and an
    overwrite raise ``PermissionError``. No AWS access."""

    production_ready = False

    def __init__(self, root: Path, clock: Callable[[], datetime] | None = None) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self._clock = clock or (lambda: datetime.now(UTC))
        self.down = False
        # S3 writes are atomic; this stand-in writes two files, so writes and read-backs are
        # serialised to give concurrent exporters the same view S3 would (D16F F7 closure)
        self._atomic = threading.Lock()

    def _paths(self, key: str) -> tuple[Path, Path]:
        safe = key.replace("/", "__")
        return self.root / f"{safe}.json", self.root / f"{safe}.lock.json"

    def put(
        self,
        key: str,
        body: bytes,
        digest: str,
        retain_until: datetime,
        *,
        prev_digest: str | None = None,
    ) -> StoredObject:
        if self.down:
            raise ConnectionError("audit store unavailable")
        with self._atomic:
            return self._put(key, body, digest, retain_until, prev_digest)

    def _put(
        self,
        key: str,
        body: bytes,
        digest: str,
        retain_until: datetime,
        prev_digest: str | None,
    ) -> StoredObject:
        data, lock = self._paths(key)
        if data.exists():
            raise FileExistsError(key)
        data.write_bytes(body)
        receipt = f"v-{hashlib.sha256(body).hexdigest()[:16]}"
        lock.write_text(
            json.dumps(
                {
                    "digest": digest,
                    "prev_digest": prev_digest,
                    "body_sha256": hashlib.sha256(body).hexdigest(),
                    "retain_until": retain_until.isoformat(),
                    "mode": "COMPLIANCE",
                    "receipt": receipt,
                }
            ),
            encoding="utf-8",
        )
        return StoredObject(digest, retain_until, "COMPLIANCE", receipt)

    def head(self, key: str) -> StoredObject | None:
        if self.down:
            raise ConnectionError("audit store unavailable")
        with self._atomic:
            return self._head(key)

    def _head(self, key: str) -> StoredObject | None:
        data, lock = self._paths(key)
        if not data.exists() or not lock.exists():
            return None
        meta = json.loads(lock.read_text(encoding="utf-8"))
        intact = hashlib.sha256(data.read_bytes()).hexdigest() == meta["body_sha256"]
        return StoredObject(
            meta["digest"] if intact else "tampered",
            datetime.fromisoformat(meta["retain_until"]),
            meta["mode"],
            meta["receipt"],
        )

    def delete(self, key: str) -> None:
        data, lock = self._paths(key)
        meta = json.loads(lock.read_text(encoding="utf-8"))
        if datetime.fromisoformat(meta["retain_until"]) > self._clock():
            raise PermissionError("object is under compliance-mode retention")
        data.unlink()
        lock.unlink()


class PgTrustAuditOutbox:
    """The exporter's own login: pending rows and acknowledgement only."""

    def __init__(self, settings: DatabaseSettings) -> None:
        self._settings = settings

    async def pending(self, limit: int = 500) -> list[OutboxRow]:
        connection = await connect(self._settings, application_name="panasa-audit-exporter")
        try:
            rows = await connection.fetch("SELECT * FROM panasa.trust_audit_pending($1)", limit)
        finally:
            await connection.close()
        return [
            OutboxRow(
                int(r["seq"]),
                str(r["tenant_id"]),
                str(r["environment"]),
                str(r["action"]),
                r["request_id"],
                str(r["body"]),
                r["prev_digest"],
                str(r["digest"]),
            )
            for r in rows
        ]

    async def acknowledge(self, seq: int, digest: str, receipt: str) -> bool:
        connection = await connect(self._settings, application_name="panasa-audit-exporter")
        try:
            return bool(
                await connection.fetchval(
                    "SELECT panasa.acknowledge_trust_audit($1, $2, $3)", seq, digest, receipt
                )
            )
        finally:
            await connection.close()


def object_key(row: OutboxRow) -> str:
    return f"panasa-trust-audit/{row.tenant_id}/{row.environment}/{row.seq:012d}-{row.digest}.json"


def chain_digest(prev_digest: str | None, body: str) -> str:
    return hashlib.sha256(((prev_digest or "") + body).encode("utf-8")).hexdigest()


@dataclass
class ExportReport:
    delivered: list[int] = field(default_factory=list)
    acknowledged_existing: list[int] = field(default_factory=list)
    stopped_at: int | None = None
    alert: str | None = None


class TrustAuditExporter:
    """One pass: deliver and acknowledge pending rows in order; stop at the first failure.

    ``last_digests`` is the exporter's durable view of the last DELIVERED digest per
    tenant/environment, used to verify continuity; on first run it starts empty and the chain
    is verified from the first pending row (whose ``prev_digest`` must then be the digest of
    the last acknowledged row, which the store already holds under its key)."""

    def __init__(
        self,
        outbox: Any,
        store: ImmutableAuditStore,
        *,
        retention: timedelta = DEFAULT_RETENTION,
        clock: Callable[[], datetime] | None = None,
        last_digests: dict[tuple[str, str], str] | None = None,
    ) -> None:
        self._outbox = outbox
        self._store = store
        self._retention = retention
        self._clock = clock or (lambda: datetime.now(UTC))
        self.last_digests = dict(last_digests or {})
        self.alerts: list[str] = []

    async def run_once(self, limit: int = 500) -> ExportReport:
        report = ExportReport()
        try:
            rows = await self._outbox.pending(limit)
        except Exception:
            report.alert = "outbox_unavailable"
            self.alerts.append(report.alert)
            return report
        for row in rows:
            scope = (row.tenant_id, row.environment)
            expected_prev = self.last_digests.get(scope, row.prev_digest)
            if chain_digest(row.prev_digest, row.body) != row.digest or (
                row.prev_digest != expected_prev
            ):
                return self._stop(report, row, "chain_broken")
            key = object_key(row)
            required = self._clock() + self._retention
            try:
                existing = await asyncio.to_thread(self._store.head, key)
                if existing is None:
                    stored = await asyncio.to_thread(
                        self._store.put,
                        key,
                        row.body.encode("utf-8"),
                        row.digest,
                        required,
                        prev_digest=row.prev_digest,
                    )
                    verified = await asyncio.to_thread(self._store.head, key)
                    if verified is None or verified.digest != row.digest:
                        return self._stop(report, row, "readback_failed")
                    stored = verified
                    fresh = True
                else:
                    stored, fresh = existing, False
            except FileExistsError:
                return self._stop(report, row, "destination_conflict")
            except Exception as exc:
                alert = getattr(exc, "alert", None)
                return self._stop(
                    report, row, alert if alert in STORE_ALERTS else "destination_unavailable"
                )
            if stored.digest != row.digest:
                return self._stop(report, row, "destination_conflict")
            if stored.mode != "COMPLIANCE" or stored.retain_until < self._clock() + timedelta(
                days=1
            ):
                return self._stop(report, row, "retention_insufficient")
            try:
                await self._outbox.acknowledge(row.seq, row.digest, stored.receipt)
            except Exception:
                return self._stop(report, row, "acknowledgement_failed")
            self.last_digests[scope] = row.digest
            (report.delivered if fresh else report.acknowledged_existing).append(row.seq)
        return report

    def _stop(self, report: ExportReport, row: OutboxRow, code: str) -> ExportReport:
        report.stopped_at = row.seq
        report.alert = code
        self.alerts.append(code)
        return report


async def drain(
    exporter: TrustAuditExporter,
    *,
    max_passes: int = 10,
    initial_backoff: float = 1.0,
    max_backoff: float = 60.0,
    sleep: Callable[[float], Any] = asyncio.sleep,
) -> ExportReport:
    """Run passes until nothing is pending, an integrity alert stops delivery, or ``max_passes``
    is reached. Transient alerts back off exponentially; progress resets the backoff. Returns a
    report of everything delivered across passes and the last alert (``None`` when drained)."""
    total = ExportReport()
    backoff = initial_backoff
    for _ in range(max_passes):
        report = await exporter.run_once()
        total.delivered += report.delivered
        total.acknowledged_existing += report.acknowledged_existing
        total.alert, total.stopped_at = report.alert, report.stopped_at
        progressed = bool(report.delivered or report.acknowledged_existing)
        if report.alert is None and not progressed:
            return total  # drained
        if report.alert is not None and report.alert not in TRANSIENT_ALERTS:
            return total  # integrity or misconfiguration: a person decides
        if report.alert is not None:
            await sleep(backoff)
            backoff = initial_backoff if progressed else min(backoff * 2, max_backoff)
    return total


__all__ = [
    "DEFAULT_RETENTION",
    "STORE_ALERTS",
    "TRANSIENT_ALERTS",
    "ExportReport",
    "ImmutableAuditStore",
    "LocalObjectLockStore",
    "OutboxRow",
    "PgTrustAuditOutbox",
    "StoredObject",
    "TrustAuditExporter",
    "chain_digest",
    "drain",
    "object_key",
]
