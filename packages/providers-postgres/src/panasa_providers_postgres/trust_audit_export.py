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
COMPLIANCE mode in a separate, customer-owned logging account (``PutObject`` with
``ObjectLockMode=COMPLIANCE`` and ``ObjectLockRetainUntilDate``; ``HeadObject`` for the
read-back). No such adapter exists in this repository; ``LocalObjectLockStore`` is the local,
filesystem stand-in with the same write-once and retention semantics."""

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final, Protocol

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.settings import DatabaseSettings

DEFAULT_RETENTION: Final = timedelta(days=7 * 365)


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
    def put(self, key: str, body: bytes, digest: str, retain_until: datetime) -> StoredObject:
        """Write once. Raises ``FileExistsError`` if the key exists (never overwrites)."""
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

    def _paths(self, key: str) -> tuple[Path, Path]:
        safe = key.replace("/", "__")
        return self.root / f"{safe}.json", self.root / f"{safe}.lock.json"

    def put(self, key: str, body: bytes, digest: str, retain_until: datetime) -> StoredObject:
        if self.down:
            raise ConnectionError("audit store unavailable")
        data, lock = self._paths(key)
        if data.exists():
            raise FileExistsError(key)
        data.write_bytes(body)
        receipt = f"v-{hashlib.sha256(body).hexdigest()[:16]}"
        lock.write_text(
            json.dumps(
                {
                    "digest": digest,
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
                existing = self._store.head(key)
                if existing is None:
                    stored = self._store.put(key, row.body.encode("utf-8"), row.digest, required)
                    verified = self._store.head(key)
                    if verified is None or verified.digest != row.digest:
                        return self._stop(report, row, "readback_failed")
                    stored = verified
                    fresh = True
                else:
                    stored, fresh = existing, False
            except FileExistsError:
                return self._stop(report, row, "destination_conflict")
            except Exception:
                return self._stop(report, row, "destination_unavailable")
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


__all__ = [
    "DEFAULT_RETENTION",
    "ExportReport",
    "ImmutableAuditStore",
    "LocalObjectLockStore",
    "OutboxRow",
    "PgTrustAuditOutbox",
    "StoredObject",
    "TrustAuditExporter",
    "chain_digest",
    "object_key",
]
