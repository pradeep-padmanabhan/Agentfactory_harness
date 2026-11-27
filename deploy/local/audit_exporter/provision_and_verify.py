"""D16F F7 closure (section 4): executable provisioning and verification procedure for the audit
evidence exporter's DATABASE side, on a DISPOSABLE local database only.

What it does, in the order an operator would in an approved environment:

1. cluster bootstrap (idempotent): the NOLOGIN group ``panasa_audit_exporter``
   (``deploy/local/postgres/add_audit_exporter_role.sql``), run from the ``postgres``
   maintenance database — never from a persistent database;
2. a NEW disposable database with routine migrations and two tenants (runtime logins), via the
   load fixture's ``pg-create`` path (it refuses ``panasa`` and ``panasa_devact_*``);
3. gated migration 0028 activated on THAT database only (``migrate(activate={...})``);
4. the per-database CONNECT grant (``provision_audit_exporter_database.sql``);
5. each tenant's exporter login through the production path ``tenancy.provision(..,
   "exporter")`` (own login, group, connection and session limits, registered binding);
6. audit events written through each tenant's runtime login (``panasa.append_audit_event``);
7. verification with the exporter logins: own-tenant read, no foreign rows (RLS), no write,
   no other table, exact privilege inventory of the group, chain continuity; index usability
   of the exporter read (primary key) and the run-state sweep (0028 ``checkpoints_saved_at``);
8. missing-record and duplicate-export reconciliation (``reconcile``) against a simulated
   export listing: a clean listing reports nothing; a missing record, a harmless duplicate, a
   conflicting duplicate and an unknown object are each reported; then the PRODUCT exporter
   (``panasa_providers_postgres.run_audit_export``) delivers every committed record once into
   a local Object Lock store, and a rerun delivers nothing;
9. the database and the exporter logins are dropped (``--keep`` keeps them for inspection).

It never applies 0028 to a persistent database, creates no IAM role, calls no AWS API and
applies no Terraform. Usage (local cluster, ``PANASA_PG_PORT``):

    python deploy/local/audit_exporter/provision_and_verify.py --out <evidence-dir>
    python deploy/local/audit_exporter/provision_and_verify.py --self-test
"""

from __future__ import annotations

import argparse
import asyncio
import itertools
import json
import shutil
import sys
import tempfile
import unittest
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

HERE: Final = Path(__file__).resolve().parent
LOCAL: Final = HERE.parent
sys.path.insert(0, str(LOCAL / "load"))

GATE: Final = "audit_evidence_export"
EVENTS_PER_TENANT: Final = 5
EXPECTED_GROUP_PRIVILEGES: Final = {
    ("audit_chain_heads", "SELECT"),
    ("audit_events", "SELECT"),
    ("schema_migrations", "SELECT"),
}


# --- reconciliation (pure; also used by an exporter's scheduled verifier) --------------------


@dataclass(frozen=True)
class DbRecord:
    sequence: int
    event_hash: str
    previous_hash: str


@dataclass(frozen=True)
class ExportedObject:
    sequence: int
    event_hash: str


@dataclass
class Reconciliation:
    missing: list[int] = field(default_factory=list)
    """In the database up to the reconciled watermark, never exported (export lag or loss)."""
    harmless_duplicates: list[int] = field(default_factory=list)
    """Exported more than once with the SAME hash (an idempotent re-delivery): counted only."""
    conflicting_duplicates: list[int] = field(default_factory=list)
    """Exported more than once with DIFFERENT hashes: integrity alert, never overwritten."""
    unknown: list[int] = field(default_factory=list)
    """Exported but absent from the database, or with another hash: integrity alert."""
    chain_breaks: list[int] = field(default_factory=list)
    """Database rows whose ``previous_hash`` does not link to the row before."""

    @property
    def clean(self) -> bool:
        return not (
            self.missing
            or self.conflicting_duplicates
            or self.unknown
            or self.chain_breaks
        )

    def summary(self) -> dict[str, Any]:
        return {
            "clean": self.clean,
            "missing": self.missing,
            "harmless_duplicates": self.harmless_duplicates,
            "conflicting_duplicates": self.conflicting_duplicates,
            "unknown": self.unknown,
            "chain_breaks": self.chain_breaks,
        }


def reconcile(
    records: list[DbRecord],
    exported: list[ExportedObject],
    *,
    watermark: int | None = None,
) -> Reconciliation:
    """Compare one tenant's audit chain with the export listing. Records above ``watermark``
    (still inside the allowed export lag) are not reported missing. Hash values only; no
    event content is read."""
    result = Reconciliation()
    by_seq = {r.sequence: r for r in records}
    ordered = sorted(records, key=lambda r: r.sequence)
    for before, after in itertools.pairwise(ordered):
        if (
            after.sequence != before.sequence + 1
            or after.previous_hash != before.event_hash
        ):
            result.chain_breaks.append(after.sequence)
    hashes: dict[int, set[str]] = {}
    counts = Counter(o.sequence for o in exported)
    for obj in exported:
        hashes.setdefault(obj.sequence, set()).add(obj.event_hash)
    for sequence, seen in sorted(hashes.items()):
        record = by_seq.get(sequence)
        if len(seen) > 1:
            result.conflicting_duplicates.append(sequence)
        elif record is None or record.event_hash not in seen:
            result.unknown.append(sequence)
        elif counts[sequence] > 1:
            result.harmless_duplicates.append(sequence)
    limit = watermark if watermark is not None else max(by_seq, default=0)
    result.missing = [s for s in sorted(by_seq) if s <= limit and s not in hashes]
    return result


# --- the procedure ------------------------------------------------------------------------


async def _verify_exporter(
    settings: Any, own: str, other: str, connect: Any
) -> dict[str, Any]:
    import asyncpg

    connection = await connect(settings, application_name="f7-exporter-verify")
    checks: dict[str, Any] = {}
    try:
        async with connection.transaction():  # the exporter names its own tenant
            await connection.execute(
                "SELECT set_config('app.tenant_id', $1, true)", own
            )
            rows = await connection.fetch(
                "SELECT sequence, event_hash, previous_hash FROM panasa.audit_events "
                "ORDER BY sequence"
            )
            checks["own_rows_visible"] = len(rows)
            checks["own_head_visible"] = await connection.fetchval(
                "SELECT count(*) FROM panasa.audit_chain_heads"
            )
        async with connection.transaction():  # claiming another tenant only narrows
            await connection.execute(
                "SELECT set_config('app.tenant_id', $1, true)", other
            )
            checks["foreign_rows_visible"] = await connection.fetchval(
                "SELECT count(*) FROM panasa.audit_events"
            )
            checks["foreign_head_visible"] = await connection.fetchval(
                "SELECT count(*) FROM panasa.audit_chain_heads"
            )
        checks["rows_visible_without_tenant_setting"] = await connection.fetchval(
            "SELECT count(*) FROM panasa.audit_events"
        )
        refused: dict[str, bool] = {}
        for label, sql in {
            "insert": "INSERT INTO panasa.audit_events (tenant_id, sequence, event, "
            "previous_hash, event_hash) VALUES ('x', 999, '{}', 'a', 'b')",
            "update": "UPDATE panasa.audit_events SET event = event",
            "delete": "DELETE FROM panasa.audit_events",
            "append_function": "SELECT panasa.append_audit_event('{}')",
            "checkpoints": "SELECT count(*) FROM panasa.checkpoints",
            "reviews": "SELECT count(*) FROM panasa.reviews",
        }.items():
            try:
                await connection.execute(sql)
                refused[label] = False
            except asyncpg.PostgresError:
                refused[label] = True
        checks["refused"] = refused
        records = [
            DbRecord(int(r["sequence"]), r["event_hash"], r["previous_hash"])
            for r in rows
        ]
    finally:
        await connection.close()
    checks["records"] = records
    return checks


async def run(out: Path, *, keep: bool) -> dict[str, Any]:
    import local_tenant as lt  # the load fixture's disposable-database helpers
    from panasa_providers_postgres.connection import connect
    from panasa_providers_postgres.migrations import migrate
    from panasa_providers_postgres.settings import DatabaseSettings
    from panasa_providers_postgres.tenancy import provision

    out.mkdir(parents=True, exist_ok=True)
    # tenant passwords live in a private temporary directory, never in the evidence folder
    secrets_dir = Path(tempfile.mkdtemp(prefix="f7-exporter-"))
    report: dict[str, Any] = {"steps": {}}
    admin = await connect(
        lt._admin("postgres", "postgres"), application_name="f7-exporter"
    )
    try:
        await admin.execute(
            (LOCAL / "postgres" / "add_audit_exporter_role.sql").read_text("utf-8")
        )
    finally:
        await admin.close()
    report["steps"]["1_cluster_group"] = "ok (idempotent, maintenance database)"
    created = await lt._pg_create(secrets_dir, 2)
    record = json.loads((secrets_dir / "pg.json").read_text(encoding="utf-8"))
    name = record["database"]
    lt._check_disposable(name)
    report["database"] = name
    report["steps"]["2_disposable_database"] = {"tenants": created["tenants"]}
    exporter_roles: list[str] = []
    try:
        migrator = await connect(
            lt._admin("panasa_migrator", name), application_name="f7-exp"
        )
        try:
            applied = await migrate(migrator, activate={GATE})
        finally:
            await migrator.close()
        report["steps"]["3_migration_0028"] = {"applied": applied}
        boot = await connect(
            lt._admin("postgres", name), application_name="f7-exporter"
        )
        try:
            await boot.execute(
                (
                    LOCAL / "postgres" / "provision_audit_exporter_database.sql"
                ).read_text("utf-8")
            )
        finally:
            await boot.close()
        report["steps"]["4_database_connect"] = "ok"
        tenants = record["tenants"]
        exporters: dict[str, Any] = {}
        prov = await connect(
            lt._admin("panasa_provisioner", name), application_name="f7-exp"
        )
        try:
            for entry in tenants:
                credential = await provision(prov, entry["tenant_id"], "exporter")
                exporter_roles.append(credential.role)
                exporters[entry["tenant_id"]] = DatabaseSettings(
                    host="127.0.0.1",
                    port=lt.PG_PORT,
                    database=name,
                    user=credential.role,
                    password=credential.password,
                    sslmode="disable",
                )
        finally:
            await prov.close()
        report["steps"]["5_exporter_logins"] = {"provisioned": len(exporter_roles)}
        for entry in tenants:
            runtime = DatabaseSettings(
                host="127.0.0.1",
                port=lt.PG_PORT,
                database=name,
                user=entry["runtime_role"],
                password=Path(entry["password_file"])
                .read_text(encoding="utf-8")
                .strip(),
                sslmode="disable",
            )
            connection = await connect(runtime, application_name="f7-exporter-seed")
            try:
                for i in range(EVENTS_PER_TENANT):
                    async with connection.transaction():
                        await connection.execute(
                            "SELECT set_config('app.tenant_id', $1, true)",
                            entry["tenant_id"],
                        )
                        document = json.dumps(
                            {
                                "event_id": f"f7-exporter-{entry['tenant_id']}-{i}",
                                "tenant_id": entry["tenant_id"],
                                "agent_id": "agent-x",
                                "event_type": "agent.invoked",
                            },
                            sort_keys=True,
                        )
                        await connection.fetchval(
                            "SELECT panasa.append_audit_event($1)", document
                        )
            finally:
                await connection.close()
        report["steps"]["6_events_written"] = EVENTS_PER_TENANT * len(tenants)
        group = await connect(
            lt._admin("postgres", name), application_name="f7-exporter"
        )
        try:
            rows = await group.fetch(
                "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                "WHERE grantee = 'panasa_audit_exporter'"
            )
        finally:
            await group.close()
        privileges = {(r["table_name"], r["privilege_type"]) for r in rows}
        verification: dict[str, Any] = {
            "group_privileges_exact": privileges == EXPECTED_GROUP_PRIVILEGES,
            "group_privileges": sorted(f"{t}:{p}" for t, p in privileges),
            "tenants": {},
        }
        reconciliations: dict[str, Any] = {}
        for own, other in ((tenants[0], tenants[1]), (tenants[1], tenants[0])):
            checks = await _verify_exporter(
                exporters[own["tenant_id"]],
                own["tenant_id"],
                other["tenant_id"],
                connect,
            )
            records: list[DbRecord] = checks.pop("records")
            verification["tenants"][own["tenant_id"]] = checks
            clean = reconcile(
                records, [ExportedObject(r.sequence, r.event_hash) for r in records]
            )
            faulty_listing = [
                ExportedObject(r.sequence, r.event_hash) for r in records[1:]
            ]
            faulty_listing.append(
                ExportedObject(records[1].sequence, records[1].event_hash)
            )
            faulty_listing.append(ExportedObject(records[2].sequence, "0" * 64))
            faulty_listing.append(ExportedObject(records[-1].sequence + 100, "f" * 64))
            faulty = reconcile(records, faulty_listing)
            reconciliations[own["tenant_id"]] = {
                "clean_listing": clean.summary(),
                "faulty_listing": faulty.summary(),
            }
        verification["index_plans"] = await _index_plans(lt, connect, name, tenants[0])
        report["steps"]["7_verification"] = verification
        report["steps"]["8_reconciliation"] = reconciliations
        report["steps"]["8b_product_exporter"] = await _product_export(
            exporters, tenants, secrets_dir
        )
        report["passed"] = _passed(verification, reconciliations) and _exported(
            report["steps"]["8b_product_exporter"], verification["index_plans"]
        )
    finally:
        if not keep:
            await lt._pg_drop(record)
            admin = await connect(
                lt._admin("postgres", "postgres"), application_name="f7-exp"
            )
            try:
                for role in exporter_roles:
                    if not role.startswith("pt_") or not role.endswith("_exporter"):
                        raise SystemExit("refused: unexpected role name")
                    await admin.execute(f"DROP ROLE IF EXISTS {role}")
            finally:
                await admin.close()
            report["steps"]["9_cleanup"] = {
                "dropped_database": name,
                "dropped_exporters": len(exporter_roles),
            }
        shutil.rmtree(secrets_dir, ignore_errors=True)
    (out / "summary.json").write_text(
        json.dumps(report, indent=2, sort_keys=True), "utf-8"
    )
    return report


async def _index_plans(
    lt: Any, connect: Any, name: str, tenant: dict[str, Any]
) -> dict[str, Any]:
    """Index USABILITY on the 0028 database (sequential scans disabled so the planner shows
    whether a usable index exists): the exporter's read uses the audit chain's primary key,
    the run-state sweep uses 0028's ``checkpoints_saved_at``. Volume performance is
    baseline-gated (approved environment), not measured here."""
    admin = await connect(
        lt._admin("postgres", name), application_name="f7-exporter-plan"
    )

    def indexes(node: Any) -> set[str]:
        found = {node["Index Name"]} if "Index Name" in node else set()
        for child in node.get("Plans", []):
            found |= indexes(child)
        return found

    try:
        await admin.execute("SET enable_seqscan = off")
        exporter_plan = await admin.fetchval(
            "EXPLAIN (FORMAT JSON) SELECT sequence, event, previous_hash, event_hash, "
            "recorded_at FROM panasa.audit_events WHERE tenant_id = $1 AND sequence > $2 "
            "ORDER BY sequence LIMIT 500",
            tenant["tenant_id"],
            0,
        )
        sweep_plan = await admin.fetchval(
            "EXPLAIN (FORMAT JSON) SELECT run_id FROM panasa.checkpoints WHERE tenant_id = $1 "
            "AND agent_id = $2 AND created_at < now() ORDER BY created_at DESC LIMIT 500",
            tenant["tenant_id"],
            "agent-x",
        )
    finally:
        await admin.close()
    exporter_indexes = indexes(json.loads(exporter_plan)[0]["Plan"])
    sweep_indexes = indexes(json.loads(sweep_plan)[0]["Plan"])
    return {
        "exporter_read_indexes": sorted(exporter_indexes),
        "sweep_indexes": sorted(sweep_indexes),
        "exporter_uses_primary_key": "audit_events_pkey" in exporter_indexes,
        "sweep_uses_checkpoints_saved_at": "checkpoints_saved_at" in sweep_indexes,
    }


async def _product_export(
    exporters: dict[str, Any], tenants: list[dict[str, Any]], work: Path
) -> dict[str, Any]:
    """The product exporter (``run_audit_export``) through each tenant's exporter login into a
    local Object Lock store: every committed record delivered once, a rerun delivers nothing."""
    from panasa_providers_postgres.run_audit_export import (
        FileExportProgress,
        PgRunAuditSource,
        RunAuditExporter,
    )
    from panasa_providers_postgres.trust_audit_export import LocalObjectLockStore

    store = LocalObjectLockStore(work / "store")
    out: dict[str, Any] = {}
    for entry in tenants:
        tenant = entry["tenant_id"]
        exporter = RunAuditExporter(
            PgRunAuditSource(exporters[tenant], tenant),
            store,
            FileExportProgress(work / "progress"),
            tenant_id=tenant,
            environment="local",
        )
        first = await exporter.run_once()
        again = await exporter.run_once()
        out[tenant] = {
            "delivered": len(first.delivered),
            "alert": first.alert,
            "rerun_delivered": len(again.delivered),
            "rerun_alert": again.alert,
        }
    return out


def _exported(product: dict[str, Any], plans: dict[str, Any]) -> bool:
    if not (
        plans["exporter_uses_primary_key"] and plans["sweep_uses_checkpoints_saved_at"]
    ):
        return False
    return all(
        r["delivered"] == EVENTS_PER_TENANT
        and r["alert"] is None
        and r["rerun_delivered"] == 0
        and r["rerun_alert"] is None
        for r in product.values()
    )


def _passed(verification: dict[str, Any], reconciliations: dict[str, Any]) -> bool:
    if not verification["group_privileges_exact"]:
        return False
    for checks in verification["tenants"].values():
        if (
            checks["own_rows_visible"] != EVENTS_PER_TENANT
            or checks["own_head_visible"] != 1
        ):
            return False
        if (
            checks["foreign_rows_visible"]
            or checks["foreign_head_visible"]
            or checks["rows_visible_without_tenant_setting"]
        ):
            return False
        if not all(checks["refused"].values()):
            return False
    for result in reconciliations.values():
        clean, faulty = result["clean_listing"], result["faulty_listing"]
        if not clean["clean"] or faulty["clean"]:
            return False
        if not (
            faulty["missing"]
            and faulty["harmless_duplicates"]
            and faulty["conflicting_duplicates"]
            and faulty["unknown"]
        ):
            return False
    return True


# --- self-test (pure reconciliation) --------------------------------------------------------


class _ReconcileTests(unittest.TestCase):
    def _chain(self, n: int) -> list[DbRecord]:
        out, prev = [], "genesis"
        for i in range(1, n + 1):
            h = f"h{i}"
            out.append(DbRecord(i, h, prev))
            prev = h
        return out

    def test_clean(self) -> None:
        chain = self._chain(4)
        self.assertTrue(
            reconcile(
                chain, [ExportedObject(r.sequence, r.event_hash) for r in chain]
            ).clean
        )

    def test_missing_respects_the_watermark(self) -> None:
        chain = self._chain(4)
        exported = [ExportedObject(1, "h1"), ExportedObject(2, "h2")]
        self.assertEqual(reconcile(chain, exported).missing, [3, 4])
        self.assertEqual(reconcile(chain, exported, watermark=2).missing, [])

    def test_duplicates_and_unknown(self) -> None:
        chain = self._chain(3)
        exported = [
            ExportedObject(1, "h1"),
            ExportedObject(1, "h1"),
            ExportedObject(2, "h2"),
            ExportedObject(2, "x"),
            ExportedObject(3, "other"),
            ExportedObject(9, "h9"),
        ]
        result = reconcile(chain, exported)
        self.assertEqual(result.harmless_duplicates, [1])
        self.assertEqual(result.conflicting_duplicates, [2])
        self.assertEqual(result.unknown, [3, 9])
        self.assertFalse(result.clean)

    def test_chain_break(self) -> None:
        chain = self._chain(3)
        broken = [chain[0], DbRecord(2, "h2", "tampered"), chain[2]]
        self.assertEqual(reconcile(broken, []).chain_breaks, [2])


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--out", type=Path)
    parser.add_argument(
        "--keep", action="store_true", help="keep the disposable database"
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        result = unittest.main(argv=["self-test"], exit=False, verbosity=2).result
        return 0 if result.wasSuccessful() else 1
    if args.out is None:
        parser.error("--out is required")
    report = asyncio.run(run(args.out, keep=args.keep))
    print(
        json.dumps({"passed": report.get("passed"), "database": report.get("database")})
    )
    return 0 if report.get("passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
