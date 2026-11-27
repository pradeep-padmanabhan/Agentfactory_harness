"""D16F F7 closure (AR-1124-14, section 3): the run-audit exporter on REAL PostgreSQL
(disposable database, gated migration 0028 activated there only) with the local Object Lock
store. The exporter reads through each tenant's provisioned exporter login; the runtime login
writes the committed audit chain through ``panasa.append_audit_event``. No persistent database
is touched; no AWS call."""

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import pytest

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.run_audit_export import (
    RUN_AUDIT_GENESIS,
    AuditRecord,
    FileExportProgress,
    PgRunAuditSource,
    RunAuditExporter,
    acknowledged,
    chain_digest,
    drain,
    run_audit_key,
)
from panasa_providers_postgres.trust_audit_export import LocalObjectLockStore
from tests.conftest import LOCAL, ProvisionedDatabase, create_database, drop_database, role_settings
from tests.test_f72_migration_0028 import _drop_exporter_logins

GATE: Final = "audit_evidence_export"
TENANT: Final = "tenant-runaudit-a"
OTHER: Final = "tenant-runaudit-b"
ENVIRONMENT: Final = "production"


@pytest.fixture
async def db() -> AsyncIterator[ProvisionedDatabase]:
    database = await create_database()
    admin = await connect(role_settings("postgres", "postgres"), application_name="test-admin")
    try:
        await admin.execute((LOCAL / "postgres" / "add_audit_exporter_role.sql").read_text("utf-8"))
    finally:
        await admin.close()
    boot = await connect(role_settings("postgres", database.name), application_name="test")
    try:
        await boot.execute(
            (LOCAL / "postgres" / "provision_audit_exporter_database.sql").read_text("utf-8")
        )
    finally:
        await boot.close()
    migrator = await database.connection("panasa_migrator")
    try:
        assert await migrate(migrator, activate={GATE}) == [28]
    finally:
        await migrator.close()
    try:
        yield database
    finally:
        await drop_database(database)
        await _drop_exporter_logins()


async def _commit(db: ProvisionedDatabase, tenant: str, count: int, start: int = 0) -> None:
    connection = await db.tenant_connection(tenant, "runtime")
    try:
        for i in range(start, start + count):
            async with connection.transaction():
                await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
                document = json.dumps(
                    {
                        "event_id": f"{tenant}-ev-{i}",
                        "tenant_id": tenant,
                        "agent_id": "agent-x",
                        "event_type": "agent.invoked",
                    },
                    sort_keys=True,
                )
                await connection.fetchval("SELECT panasa.append_audit_event($1)", document)
    finally:
        await connection.close()


async def _source(db: ProvisionedDatabase, tenant: str) -> PgRunAuditSource:
    return PgRunAuditSource(await db.tenant_settings(tenant, "exporter"), tenant)


def _exporter(
    source: Any, store: Any, progress: Any, tenant: str = TENANT, **kw: Any
) -> RunAuditExporter:
    return RunAuditExporter(
        source,
        store,
        progress,
        tenant_id=tenant,
        environment=ENVIRONMENT,
        retention=timedelta(days=30),
        **kw,
    )


def _objects(store: LocalObjectLockStore) -> list[str]:
    return sorted(p.name for p in store.root.glob("*.json") if not p.name.endswith(".lock.json"))


async def _audit_snapshot(db: ProvisionedDatabase) -> list[Any]:
    ops = await db.connection("postgres")
    try:
        return [
            tuple(r)
            for r in await ops.fetch(
                "SELECT tenant_id, sequence, event_hash FROM panasa.audit_events ORDER BY 1, 2"
            )
        ]
    finally:
        await ops.close()


# --- export --------------------------------------------------------------------------------


async def test_committed_records_are_exported_once_in_order_and_never_modified(
    db: ProvisionedDatabase, tmp_path: Path
) -> None:
    await _commit(db, TENANT, 5)
    before = await _audit_snapshot(db)
    store = LocalObjectLockStore(tmp_path / "store")
    progress = FileExportProgress(tmp_path / "progress")
    exporter = _exporter(await _source(db, TENANT), store, progress)
    report = await exporter.run_once()
    assert report.alert is None and report.delivered == [1, 2, 3, 4, 5] and report.cursor == 5
    assert len(_objects(store)) == 5
    # deterministic identity: the key carries sequence and committed hash; the chain verifies
    records = await (await _source(db, TENANT)).records_after(0, 10)
    previous = RUN_AUDIT_GENESIS
    for record in records:
        key = run_audit_key(TENANT, ENVIRONMENT, record.sequence, record.event_hash)
        stored = store.head(key)
        assert stored is not None and stored.digest == record.event_hash
        assert chain_digest(previous, record.event) == record.event_hash
        previous = record.event_hash
    again = await exporter.run_once()
    assert again.delivered == [] and again.already_present == [] and again.alert is None
    await _commit(db, TENANT, 2, start=5)
    more = await exporter.run_once()
    assert more.delivered == [6, 7]  # incremental
    after = await _audit_snapshot(db)
    assert after[: len(before)] == before  # the exporter never modified the audit chain


async def test_an_export_interrupted_by_the_store_resumes_without_duplicates(
    db: ProvisionedDatabase, tmp_path: Path
) -> None:
    await _commit(db, TENANT, 6)
    store = LocalObjectLockStore(tmp_path / "store")
    real_put = store.put
    calls = {"n": 0}

    def flaky_put(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 3:
            store.down = True
            raise ConnectionError("store unavailable")
        return real_put(*args, **kwargs)

    store.put = flaky_put  # type: ignore[method-assign]
    progress = FileExportProgress(tmp_path / "progress")
    exporter = _exporter(await _source(db, TENANT), store, progress)
    first = await exporter.run_once()
    assert first.alert == "destination_unavailable" and first.delivered == [1, 2]
    assert first.stopped_at == 3 and progress.load(TENANT, ENVIRONMENT)[0] == 2  # type: ignore[index]
    store.down = False
    second = await exporter.run_once()
    assert second.alert is None and second.delivered == [3, 4, 5, 6]
    assert len(_objects(store)) == 6


async def test_a_crash_after_the_write_before_the_progress_save_is_recognised_idempotently(
    db: ProvisionedDatabase, tmp_path: Path
) -> None:
    await _commit(db, TENANT, 3)
    store = LocalObjectLockStore(tmp_path / "store")
    progress = FileExportProgress(tmp_path / "progress")
    real_save = progress.save
    failed = {"done": False}

    def crash_once(tenant: str, environment: str, sequence: int, digest: str) -> None:
        if sequence == 2 and not failed["done"]:
            failed["done"] = True
            raise OSError("process ended")
        real_save(tenant, environment, sequence, digest)

    progress.save = crash_once  # type: ignore[method-assign]
    exporter = _exporter(await _source(db, TENANT), store, progress)
    first = await exporter.run_once()
    assert first.alert == "progress_unavailable" and first.delivered == [1]
    second = await exporter.run_once()
    assert second.already_present == [2] and second.delivered == [3] and second.alert is None
    assert len(_objects(store)) == 3


async def test_concurrent_exporter_instances_store_each_record_exactly_once(
    db: ProvisionedDatabase, tmp_path: Path
) -> None:
    """Two instances (the exporter login's provisioned connection limit) export the same
    tenant at once: one object per record, never two writers for one record. A third
    concurrent instance is refused by the connection limit and stops harmlessly."""
    await _commit(db, TENANT, 8)
    store = LocalObjectLockStore(tmp_path / "store")
    exporters = [
        _exporter(await _source(db, TENANT), store, FileExportProgress(tmp_path / f"p{i}"))
        for i in range(2)
    ]
    reports = await asyncio.gather(*(e.run_once() for e in exporters))
    assert all(r.alert is None and r.cursor == 8 for r in reports), [
        (r.alert, r.cursor, r.stopped_at) for r in reports
    ]
    assert len(_objects(store)) == 8  # one object per record, whoever wrote it
    delivered = sorted(s for r in reports for s in r.delivered)
    assert delivered == list(range(1, 9))  # each record written by exactly one instance
    assert sorted(s for r in reports for s in r.already_present + r.delivered) == sorted(
        list(range(1, 9)) * 2
    )


async def test_an_instance_beyond_the_connection_limit_stops_without_harm(
    db: ProvisionedDatabase, tmp_path: Path
) -> None:
    await _commit(db, TENANT, 2)
    settings = await db.tenant_settings(TENANT, "exporter")
    held = [await connect(settings, application_name="holder") for _ in range(2)]
    try:
        store = LocalObjectLockStore(tmp_path / "store")
        report = await _exporter(
            await _source(db, TENANT), store, FileExportProgress(tmp_path / "p")
        ).run_once()
        assert report.alert == "source_unavailable" and report.delivered == []
        assert _objects(store) == []
    finally:
        for connection in held:
            await connection.close()


async def test_each_exporter_reads_and_writes_only_its_own_tenant(
    db: ProvisionedDatabase, tmp_path: Path
) -> None:
    await _commit(db, TENANT, 3)
    await _commit(db, OTHER, 4)
    store = LocalObjectLockStore(tmp_path / "store")
    a = await _exporter(
        await _source(db, TENANT), store, FileExportProgress(tmp_path / "a")
    ).run_once()
    assert a.delivered == [1, 2, 3]
    assert all(f"panasa-trust-audit__{TENANT}__" in name for name in _objects(store))
    # the exporter login of tenant A cannot read tenant B even when it asks for B
    foreign = PgRunAuditSource(await db.tenant_settings(TENANT, "exporter"), OTHER)
    assert await foreign.records_after(0, 10) == []
    b = await _exporter(
        await _source(db, OTHER), store, FileExportProgress(tmp_path / "b"), tenant=OTHER
    ).run_once()
    assert b.delivered == [1, 2, 3, 4]
    assert len(_objects(store)) == 7


async def test_progress_not_backed_by_the_store_stops_the_export(
    db: ProvisionedDatabase, tmp_path: Path
) -> None:
    await _commit(db, TENANT, 3)
    store = LocalObjectLockStore(tmp_path / "store")
    progress = FileExportProgress(tmp_path / "progress")
    progress.save(TENANT, ENVIRONMENT, 2, "f" * 64)  # claims records the store never received
    report = await _exporter(await _source(db, TENANT), store, progress).run_once()
    assert report.alert == "progress_not_in_store" and report.delivered == []


async def test_the_lag_and_failures_are_published(db: ProvisionedDatabase, tmp_path: Path) -> None:
    await _commit(db, TENANT, 3)
    published: list[tuple[str, str, float]] = []
    later = datetime.now(UTC) + timedelta(minutes=10)
    store = LocalObjectLockStore(tmp_path / "store")
    store.down = True
    exporter = _exporter(
        await _source(db, TENANT),
        store,
        FileExportProgress(tmp_path / "progress"),
        clock=lambda: later,
        metrics=lambda *m: published.append(m),
    )
    report = await exporter.run_once()
    assert report.alert == "destination_unavailable"
    lag = dict((name, value) for _, name, value in published)
    assert lag["ExportFailures"] == 1.0 and lag["ExportLagSeconds"] >= 590
    store.down = False
    published.clear()
    caught_up = await drain(exporter, sleep=lambda _s: asyncio.sleep(0))
    assert caught_up.alert is None and caught_up.delivered == [1, 2, 3]
    assert dict((n, v) for _, n, v in published)["ExportLagSeconds"] == 0.0


async def test_reconciliation_input_is_the_committed_chain(db: ProvisionedDatabase) -> None:
    await _commit(db, TENANT, 4)
    source = await _source(db, TENANT)
    records = await source.records_after(0, 10)
    assert await acknowledged(source, 3) == [(r.sequence, r.event_hash) for r in records[:3]]


# --- integrity stops (in-memory sources: the database itself never produces these) ---------


class _Fixed:
    def __init__(self, records: list[AuditRecord]) -> None:
        self._records = records

    async def records_after(self, sequence: int, limit: int) -> list[AuditRecord]:
        return [r for r in self._records if r.sequence > sequence][:limit]

    async def record(self, sequence: int) -> AuditRecord | None:
        return next((r for r in self._records if r.sequence == sequence), None)


def _chain(count: int) -> list[AuditRecord]:
    out, previous = [], RUN_AUDIT_GENESIS
    for i in range(1, count + 1):
        event = json.dumps({"event_id": f"e{i}"})
        digest = chain_digest(previous, event)
        out.append(AuditRecord(i, event, previous, digest, datetime.now(UTC)))
        previous = digest
    return out


async def test_a_missing_sequence_is_never_skipped(tmp_path: Path) -> None:
    records = [r for r in _chain(5) if r.sequence != 3]
    store = LocalObjectLockStore(tmp_path / "store")
    progress = FileExportProgress(tmp_path / "progress")
    report = await _exporter(_Fixed(records), store, progress).run_once()
    assert report.alert == "sequence_gap" and report.stopped_at == 3 and report.delivered == [1, 2]
    assert len(_objects(store)) == 2 and progress.load(TENANT, ENVIRONMENT)[0] == 2  # type: ignore[index]


async def test_a_broken_chain_stops_delivery(tmp_path: Path) -> None:
    records = _chain(4)
    tampered = records[2]
    records[2] = AuditRecord(
        3, tampered.event + " ", tampered.previous_hash, tampered.event_hash, tampered.recorded_at
    )
    report = await _exporter(
        _Fixed(records), LocalObjectLockStore(tmp_path / "s"), FileExportProgress(tmp_path / "p")
    ).run_once()
    assert report.alert == "chain_broken" and report.delivered == [1, 2]


async def test_a_conflicting_object_is_never_accepted(tmp_path: Path) -> None:
    records = _chain(2)
    store = LocalObjectLockStore(tmp_path / "store")
    key = run_audit_key(TENANT, ENVIRONMENT, 1, records[0].event_hash)
    store.put(key, b"something else", "0" * 64, datetime.now(UTC) + timedelta(days=30))
    report = await _exporter(_Fixed(records), store, FileExportProgress(tmp_path / "p")).run_once()
    assert report.alert == "destination_conflict" and report.delivered == []
