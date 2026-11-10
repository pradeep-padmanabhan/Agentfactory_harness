"""Compatibility and recovery rehearsal for migration 0021 (D16-C Decision 2, 2026-11-09).
DISPOSABLE DATABASES ONLY; both are dropped at the end. LOCAL ONLY.

    cd packages/providers-postgres
    .venv/Scripts/python.exe ../../deploy/local/recovery_rehearsal_0021.py <evidence-dir>

1. Builds an activated database at the full schema of this release (0001-0021, 0019
   activated) through the real ``panasa-db`` CLI, with a tenant, its logins and its work.
2. Takes a ``pg_dump`` backup, restores it into a second disposable database (database-level
   grants re-provisioned first, finding F-1) and compares: ledger, every record, the complete
   privilege inventory of every principal (``tests.privilege_inventory``).
3. Checks the release floor on the restored database: this release (d1ba603 and later)
   starts and its migration job applies nothing; b015097, f6512d6 and b2accf0 refuse to start.
   Runtime decision privileges stay revoked. The emergency privilege restore is not run."""

import asyncio
import json
import os
import secrets
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PACKAGE = Path.cwd()
sys.path.insert(0, str(PACKAGE))

from panasa_runtime_core.contracts import HITLRequest, ReviewKind  # noqa: E402
from panasa_runtime_core.testing.builders import make_call, make_ctx  # noqa: E402
from tests.conftest import (  # noqa: E402
    SECRETS,
    ProvisionedDatabase,
    create_database,
    drop_database,
    role_settings,
    security_admin,
)
from tests.privilege_inventory import diff, inventory  # noqa: E402
from tests.test_decision_authority_contract import _fingerprint, _runtime_privileges  # noqa: E402
from tests.test_runtime_stores import tenant_pools  # noqa: E402

from panasa_providers_postgres.migrations import bundled, migrate, verify_schema  # noqa: E402
from panasa_providers_postgres.pools import tenant_tx  # noqa: E402
from panasa_providers_postgres.runtime_stores import PgHITLProvider  # noqa: E402
from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster  # noqa: E402

CONTAINER = "panasa-local-postgres-1"
TENANT = "tenant-rr-" + secrets.token_hex(3)
CONTRACT = "decision_authority_contract"


def _docker(*args: str) -> None:
    password = (SECRETS / "pg_bootstrap").read_text(encoding="utf-8").strip()
    subprocess.run(
        ["docker", "exec", "-e", "PGPASSWORD", CONTAINER, *args],  # by name: never on argv
        env={**os.environ, "PGPASSWORD": password},
        check=True,
        capture_output=True,
    )


async def _build(database: ProvisionedDatabase) -> dict[str, Any]:
    migrator = await database.connection("panasa_migrator")
    try:
        routine = await migrate(migrator)  # 0001-0018, 0020, 0021 (0019 gated)
    finally:
        await migrator.close()
    for workload in ("runtime", "factory", "decider"):
        await database.tenant(TENANT, workload)  # type: ignore[arg-type]
    pools = tenant_pools(database)
    try:
        review = await PgHITLProvider(pools, TENANT, "agent-a", version=1).request_review(
            HITLRequest(
                security_context=make_ctx(tenant_id=TENANT),
                run_id="run-" + secrets.token_hex(4),
                kind=ReviewKind.TOOL_APPROVAL,
                trigger_code="tool_approval",
                tool_call=make_call("c-" + secrets.token_hex(4), "pay"),
            )
        )
    finally:
        await pools.close()
    await security_admin(database, "SELECT panasa.register_signing_key('i', 'oa-rr')")
    for state in ("authority_enabled", "authority_enforced"):
        await security_admin(
            database,
            "SELECT panasa.set_decision_enforcement($1, $2, 'recovery rehearsal cut-over')",
            TENANT,
            state,
        )
    decider = tenant_pools(database, "decider")
    try:
        async with tenant_tx(decider, TENANT) as db:
            await db.fetchval("SELECT panasa.decision_authority_heartbeat()")
    finally:
        await decider.close()
    migrator = await database.connection("panasa_migrator")
    try:
        activated = await migrate(migrator, activate={CONTRACT})
    finally:
        await migrator.close()
    return {"routine_applied": routine, "activated": activated, "pending_review": review.review_id}


async def _state(database: ProvisionedDatabase, principals: dict[str, str]) -> dict[str, Any]:
    admin = await database.connection("postgres")
    try:
        ledger = [
            [int(r["version"]), str(r["name"]), str(r["sha256"])]
            for r in await admin.fetch(
                "SELECT version, name, sha256 FROM panasa.schema_migrations ORDER BY version"
            )
        ]
        privileges = await inventory(admin, principals)
    finally:
        await admin.close()
    return {
        "ledger": ledger,
        "records": await _fingerprint(database),
        "runtime_privileges": sorted(await _runtime_privileges(database)),
        "inventory": privileges,
    }


async def main(evidence: Path) -> None:
    claim_shared_cluster(role_settings("postgres", "panasa"))
    source = await create_database(migrated=False)
    restored = ProvisionedDatabase("panasa_rr_restore_" + secrets.token_hex(4))
    report: dict[str, Any] = {"started_at": datetime.now(UTC).isoformat()}
    try:
        report["build"] = await _build(source)
        principals = {
            f"tenant {w} login": (await source.tenant(TENANT, w)).role  # type: ignore[arg-type]
            for w in ("runtime", "factory", "decider")
        }
        principals.update(
            {
                "migrator": "panasa_migrator",
                "security administration login": "panasa_secadmin_login",
                "operations": "panasa_ops",
                "provisioner": "panasa_provisioner",
            }
        )
        before = await _state(source, principals)
        dump = f"/tmp/{source.name}.dump"
        _docker(
            "pg_dump", "-h", "127.0.0.1", "-U", "postgres", "-Fc", "-d", source.name, "-f", dump
        )
        _docker(
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-c",
            f'CREATE DATABASE "{restored.name}"',
        )
        provisioning = (
            PACKAGE.parents[1]
            / "deploy"
            / "local"
            / "postgres"
            / "initdb"
            / "20_provision_database.sql"
        ).read_text("utf-8")
        grants = provisioning[
            provisioning.index("DO $provision$") : provisioning.index("$provision$;") + 12
        ]
        _docker(
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            "postgres",
            "-d",
            restored.name,
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            grants,
        )
        _docker(
            "pg_restore",
            "-h",
            "127.0.0.1",
            "-U",
            "postgres",
            "-d",
            restored.name,
            "--exit-on-error",
            dump,
        )
        after = await _state(restored, principals)
        report["identical_after_recovery"] = {
            "ledger": before["ledger"] == after["ledger"],
            "records": before["records"] == after["records"],
            "runtime_privileges": before["runtime_privileges"] == after["runtime_privileges"],
            "complete_privilege_inventory": before["inventory"] == after["inventory"],
        }
        report["inventory_differences_after_recovery"] = diff(
            before["inventory"], after["inventory"]
        )
        if not all(report["identical_after_recovery"].values()):
            evidence.mkdir(parents=True, exist_ok=True)
            (evidence / "recovery_rehearsal_0021_FAILED.json").write_text(
                json.dumps(report, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8"
            )
        assert all(report["identical_after_recovery"].values()), report
        floor: dict[str, Any] = {}
        migrator = await restored.connection("panasa_migrator")
        try:
            for name, release in (
                ("b015097 (0001-0018)", [m for m in bundled() if m.version < 19]),
                ("f6512d6 (0001-0019)", [m for m in bundled() if m.version < 20]),
                ("b2accf0 (0001-0020)", [m for m in bundled() if m.version < 21]),
            ):
                try:
                    await verify_schema(migrator, release)
                    floor[name] = "STARTED (unexpected)"
                except Exception as refused:
                    floor[name] = f"refused: {refused}"
            floor["d1ba603+ (this release) migrate"] = await migrate(migrator)
            floor["d1ba603+ (this release) verify_schema"] = await verify_schema(migrator)
        finally:
            await migrator.close()
        assert all(v.startswith("refused") for k, v in floor.items() if "(0001" in k), floor
        assert floor["d1ba603+ (this release) migrate"] == []
        report["release_floor_on_restored_database"] = floor
        report["runtime_privileges_after_recovery"] = after["runtime_privileges"]
        report["ledger"] = after["ledger"]
        report["emergency_privilege_restore_executed"] = False
    finally:
        await drop_database(source)
        await drop_database(restored)
    report["finished_at"] = datetime.now(UTC).isoformat()
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "recovery_rehearsal_0021.json").write_text(
        json.dumps(report, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {k: v for k, v in report.items() if k != "runtime_privileges_after_recovery"},
            indent=2,
            default=str,
        )[:3000]
    )


if __name__ == "__main__":
    asyncio.run(main(Path(sys.argv[1])))
