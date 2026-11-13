"""K2E2-F3 (D16-C, 2026-11-13): the emergency-reset audit export, LOCALLY: a real DISPOSABLE
database with gated 0025, the exporter's own registered login, and ``LocalObjectLockStore``
(write-once, compliance retention) standing in for a customer-owned S3 Object Lock bucket. No
AWS access and no external upload.

Proven: idempotent delivery with read-back and acknowledgement; recovery after an exporter
interruption without duplicates; an unavailable destination blocks the reset (the database's
failure policy); a conflicting object and a database row tampered with by a superuser are
detected and never acknowledged; insufficient retention is refused; order is preserved."""

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.trust_audit_export import (
    LocalObjectLockStore,
    PgTrustAuditOutbox,
    StoredObject,
    TrustAuditExporter,
    object_key,
)
from tests.conftest import ProvisionedDatabase, create_database, drop_database
from tests.test_recovery_identity_and_floor import (
    APPROVE,
    GATES,
    REQUEST,
    Logins,
    admin,
    as_settings,
    exporter,
    superuser,
)

World = tuple[ProvisionedDatabase, Logins]


@pytest.fixture(scope="module")
async def world() -> AsyncIterator[World]:
    db = await create_database()
    migrator = await db.connection("panasa_migrator")
    try:
        assert await migrate(migrator, activate=GATES) == [24, 25]
    finally:
        await migrator.close()
    logins = Logins(db)
    try:
        yield db, logins
    finally:
        await drop_database(db)
        await logins.drop()


async def pending_count(world: World) -> int:
    connection = await world[0].connection("postgres")
    try:
        return int(
            await connection.fetchval(
                "SELECT count(*) FROM panasa.trust_audit_outbox WHERE acknowledged_at IS NULL"
            )
        )
    finally:
        await connection.close()


async def drain(world: World, tmp_path: Path) -> tuple[Any, LocalObjectLockStore]:
    """Acknowledge everything already pending (earlier tests) into a scratch store."""
    outbox = PgTrustAuditOutbox(await exporter(world))
    store = LocalObjectLockStore(tmp_path / "drain")
    while await pending_count(world):
        report = await TrustAuditExporter(outbox, store).run_once()
        assert report.alert is None, report
    return outbox, store


async def reset_request(world: World, tenant: str) -> tuple[str, Any]:
    first, second = await admin(world, tenant), await admin(world, tenant)
    request = await as_settings(
        first, REQUEST, tenant, 0, "operational", [], "export drill: operational reset"
    )
    return str(request), second


def objects(store: LocalObjectLockStore) -> list[Path]:
    return sorted(p for p in store.root.glob("*.json") if not p.name.endswith(".lock.json"))


async def test_delivery_is_verified_acknowledged_and_unblocks_the_reset(
    world: World, tmp_path: Path
) -> None:
    outbox, _ = await drain(world, tmp_path)
    store = LocalObjectLockStore(tmp_path / "s3")
    request, approver = await reset_request(world, "tenant-exp-1")
    with pytest.raises(asyncpg.RaiseError, match="evidence_not_exported"):
        await as_settings(approver, APPROVE, request)
    exporter_ = TrustAuditExporter(outbox, store)
    report = await exporter_.run_once()
    assert report.alert is None and report.delivered
    assert len(objects(store)) == len(report.delivered)
    body = json.loads(objects(store)[-1].read_text(encoding="utf-8"))
    assert body["action"] == "reset_requested" and body["request_id"] == request
    await as_settings(approver, APPROVE, request)  # the evidence left the database first
    again = await exporter_.run_once()  # the approval's own events
    assert again.alert is None and again.delivered
    assert (await exporter_.run_once()).delivered == []  # idempotent: nothing left


async def test_an_interrupted_export_resumes_without_duplicates(
    world: World, tmp_path: Path
) -> None:
    outbox, _ = await drain(world, tmp_path)
    store = LocalObjectLockStore(tmp_path / "s3")
    await reset_request(world, "tenant-exp-2")

    class Interrupted:
        """The exporter dies after writing, before acknowledging."""

        async def pending(self, limit: int = 500) -> Any:
            return await outbox.pending(limit)

        async def acknowledge(self, *args: Any) -> bool:
            raise ConnectionError("exporter interrupted")

    first = await TrustAuditExporter(Interrupted(), store).run_once()
    assert first.alert == "acknowledgement_failed"
    written = objects(store)
    assert len(written) == 1  # stopped at the first failure: order preserved
    resumed = await TrustAuditExporter(outbox, store).run_once()
    assert resumed.alert is None
    assert resumed.acknowledged_existing == [first.stopped_at]  # recognised, not rewritten
    assert len(objects(store)) == len(written) + len(resumed.delivered)
    assert await pending_count(world) == 0


async def test_an_unavailable_destination_blocks_the_security_reset(
    world: World, tmp_path: Path
) -> None:
    outbox, _ = await drain(world, tmp_path)
    store = LocalObjectLockStore(tmp_path / "s3")
    store.down = True
    request, approver = await reset_request(world, "tenant-exp-3")
    report = await TrustAuditExporter(outbox, store).run_once()
    assert report.alert == "destination_unavailable" and report.delivered == []
    with pytest.raises(asyncpg.RaiseError, match="evidence_not_exported"):
        await as_settings(approver, APPROVE, request)  # fail closed: never unverified
    store.down = False
    assert (await TrustAuditExporter(outbox, store).run_once()).alert is None
    await as_settings(approver, APPROVE, request)


async def test_a_conflicting_object_is_never_overwritten_or_acknowledged(
    world: World, tmp_path: Path
) -> None:
    outbox, _ = await drain(world, tmp_path)
    store = LocalObjectLockStore(tmp_path / "s3")
    await reset_request(world, "tenant-exp-4")
    [row, *_] = await outbox.pending()
    store.put(object_key(row), b"something else", "f" * 64, datetime.now(UTC) + timedelta(days=9))
    report = await TrustAuditExporter(outbox, store).run_once()
    assert report.alert == "destination_conflict" and report.stopped_at == row.seq
    assert await pending_count(world) >= 1  # nothing acknowledged
    with pytest.raises(PermissionError):  # and the store refuses removal under retention
        store.delete(object_key(row))


async def test_a_row_tampered_with_in_the_database_breaks_the_chain(
    world: World, tmp_path: Path
) -> None:
    outbox, _ = await drain(world, tmp_path)
    store = LocalObjectLockStore(tmp_path / "s3")
    await reset_request(world, "tenant-exp-5")
    row = next(r for r in await outbox.pending() if r.action == "reset_requested")
    # a SUPERUSER disables the guard and rewrites the pending evidence (possible: not
    # superuser-proof); the exporter's chain check refuses to deliver or acknowledge it
    await superuser(
        world[0],
        "ALTER TABLE panasa.trust_audit_outbox DISABLE TRIGGER outbox_guard; "
        "UPDATE panasa.trust_audit_outbox SET body = replace(body, 'export drill', "
        f"'rewritten') WHERE seq = {row.seq}; "
        "ALTER TABLE panasa.trust_audit_outbox ENABLE TRIGGER outbox_guard",
    )
    exporter_ = TrustAuditExporter(outbox, store)
    report = await exporter_.run_once()
    assert report.alert == "chain_broken" and report.stopped_at == row.seq
    assert exporter_.alerts == ["chain_broken"]
    assert store.head(object_key(row)) is None  # the tampered row was never delivered
    assert row.seq not in report.delivered and all(s < row.seq for s in report.delivered)
    await superuser(  # restore the evidence so later tests start from an intact chain
        world[0],
        "ALTER TABLE panasa.trust_audit_outbox DISABLE TRIGGER outbox_guard; "
        "UPDATE panasa.trust_audit_outbox SET body = replace(body, 'rewritten', "
        f"'export drill') WHERE seq = {row.seq}; "
        "ALTER TABLE panasa.trust_audit_outbox ENABLE TRIGGER outbox_guard",
    )


async def test_insufficient_retention_is_refused(world: World, tmp_path: Path) -> None:
    outbox, _ = await drain(world, tmp_path)
    inner = LocalObjectLockStore(tmp_path / "s3")

    class Governance:
        """A destination that silently applies GOVERNANCE mode with a short retention."""

        def put(self, key: str, body: bytes, digest: str, retain_until: datetime) -> Any:
            return inner.put(key, body, digest, datetime.now(UTC) + timedelta(hours=1))

        def head(self, key: str) -> StoredObject | None:
            found = inner.head(key)
            if found is None:
                return None
            return StoredObject(found.digest, found.retain_until, "GOVERNANCE", found.receipt)

    await reset_request(world, "tenant-exp-6")
    report = await TrustAuditExporter(outbox, Governance()).run_once()
    assert report.alert == "retention_insufficient"
    assert await pending_count(world) >= 1


async def test_an_unavailable_outbox_is_reported_not_skipped(tmp_path: Path) -> None:
    class Down:
        async def pending(self, limit: int = 500) -> Any:
            raise ConnectionError("database unavailable")

        async def acknowledge(self, *args: Any) -> bool:
            raise AssertionError("never reached")

    report = await TrustAuditExporter(Down(), LocalObjectLockStore(tmp_path)).run_once()
    assert report.alert == "outbox_unavailable" and report.delivered == []
