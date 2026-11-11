"""E-1 (D16-C, 2026-11-10): validate the PROPOSED maintenance-database hardening
(``postgres/harden_maintenance_databases.sql``) on a DISPOSABLE cluster. LOCAL ONLY.

    cd packages/providers-postgres
    .venv/Scripts/python.exe ../../deploy/local/e1_maintenance_hardening.py

The disposable cluster is a separate compose project (``panasa-e1``): the same pinned image,
init scripts and secrets as the local cluster, its own data volume, port 55499. It is removed
(``down -v``) at the end. The persistent local cluster is not touched.

Steps: build an application database exactly as the platform does (provision, migrate, the
tenant's runtime, Factory, decider and relay logins); record which roles can connect to
``postgres``, ``template1`` and the application database; apply the hardening; record again;
then verify every administrative and migration operation: superuser access, CREATE DATABASE
from template1, provisioning, a full migration, tenant provisioning, tenant schema checks,
operations access, pg_dump and pg_restore, and a cluster restart with a healthy health check.

Evidence: ``docs/architecture/evidence/d16c_db/e1_maintenance/hardening.json``."""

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
REPO = PACKAGE.parents[1]
sys.path.insert(0, str(PACKAGE))

import asyncpg  # noqa: E402
from panasa_providers_postgres.connection import connect  # noqa: E402
from panasa_providers_postgres.migrations import migrate, verify_schema  # noqa: E402
from panasa_providers_postgres.settings import DatabaseSettings  # noqa: E402
from panasa_providers_postgres.tenancy import provision  # noqa: E402

LOCAL = REPO / "deploy" / "local"
SECRETS = LOCAL / "secrets"
PROJECT = "panasa-e1"
PORT = 55499
CONTAINER = f"{PROJECT}-postgres-1"
TENANT = "tenant-e1"
EVIDENCE = REPO / "docs" / "architecture" / "evidence" / "d16c_db" / "e1_maintenance"
ADMIN = {
    "postgres": "pg_bootstrap",
    "panasa_migrator": "pg_migrator",
    "panasa_provisioner": "pg_provisioner",
    "panasa_ops": "pg_ops",
    "panasa_secadmin_login": "pg_secadmin",
}


def compose(*args: str) -> None:
    subprocess.run(
        ["docker", "compose", "-p", PROJECT, "-f", str(LOCAL / "compose.yaml"), *args],
        check=True,
        capture_output=True,
        env={**os.environ, "PANASA_PG_PORT": str(PORT)},
        timeout=300,
    )


def docker(*args: str) -> str:
    password = (SECRETS / "pg_bootstrap").read_text(encoding="utf-8").strip()
    # The password reaches the container through the ENVIRONMENT (``-e NAME`` only), never
    # on a command line, so it cannot appear in an error message or a process listing.
    done = subprocess.run(
        ["docker", "exec", "-e", "PGPASSWORD", CONTAINER, *args],
        capture_output=True,
        text=True,
        env={**os.environ, "PGPASSWORD": password},
    )
    if done.returncode != 0:
        raise RuntimeError(f"{args[0]} failed: {done.stderr.strip()[:2000]}")
    return done.stdout


def settings(user: str, database: str, password: str | None = None) -> DatabaseSettings:
    secret = password or (SECRETS / ADMIN[user]).read_text(encoding="utf-8").strip()
    return DatabaseSettings(
        host="127.0.0.1", port=PORT, database=database, user=user, password=secret, sslmode="disable"
    )


async def can_connect(config: DatabaseSettings) -> str:
    try:
        conn = await connect(config, application_name="e1")
    except asyncpg.InsufficientPrivilegeError:
        return "refused"
    except asyncpg.InvalidAuthorizationSpecificationError:
        return "refused"
    try:
        allowed = await conn.fetchval(
            "SELECT has_database_privilege(current_user, current_database(), 'TEMPORARY')"
        )
        temp = "allowed" if allowed else "refused"
        return f"connect allowed, temporary {temp}"
    finally:
        await conn.close()


async def superuser(database: str, sql: str) -> Any:
    conn = await connect(settings("postgres", database), application_name="e1")
    try:
        return await conn.fetch(sql)
    finally:
        await conn.close()


async def build_database(
    name: str, logins: dict[str, DatabaseSettings], tenant: str = TENANT
) -> list[int]:
    await superuser("panasa", f'CREATE DATABASE "{name}"')  # from template1
    boot = await connect(settings("postgres", name), application_name="e1")
    try:
        await boot.execute((LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_text("utf-8"))
    finally:
        await boot.close()
    migrator = await connect(settings("panasa_migrator", name), application_name="e1")
    try:
        applied = await migrate(migrator)
        await verify_schema(migrator)
    finally:
        await migrator.close()
    provisioner = await connect(settings("panasa_provisioner", name), application_name="e1")
    try:
        for workload in ("runtime", "factory", "decider", "relay"):
            password = secrets.token_urlsafe(32)
            credential = await provision(provisioner, tenant, workload, password=password)  # type: ignore[arg-type]
            logins[f"tenant {workload} login"] = settings(credential.role, name, password)
    finally:
        await provisioner.close()
    return applied


async def access_matrix(logins: dict[str, DatabaseSettings], app: str) -> dict[str, dict[str, str]]:
    principals: dict[str, DatabaseSettings] = {
        "migrator": settings("panasa_migrator", "postgres"),
        "provisioner": settings("panasa_provisioner", "postgres"),
        "operations": settings("panasa_ops", "postgres"),
        "security administration": settings("panasa_secadmin_login", "postgres"),
        **logins,
    }
    matrix: dict[str, dict[str, str]] = {}
    for label, config in principals.items():
        matrix[label] = {}
        for database in ("postgres", "template1", app):
            matrix[label][database] = await can_connect(
                DatabaseSettings(
                    host=config.host,
                    port=config.port,
                    database=database,
                    user=config.user,
                    password=config.password,
                    sslmode="disable",
                )
            )
    return matrix


async def main() -> None:
    evidence: dict[str, Any] = {"started_at": datetime.now(UTC).isoformat(), "cluster": PROJECT}
    compose("up", "-d", "--wait", "postgres")
    try:
        logins: dict[str, DatabaseSettings] = {}
        app = "panasa_e1_app"
        evidence["application_database_migrations_applied"] = await build_database(app, logins)
        acl = "SELECT datname, coalesce(datacl::text, 'NULL (PostgreSQL default)') AS acl FROM pg_database WHERE datname IN ('postgres', 'template1', 'panasa', 'panasa_e1_app') ORDER BY 1"
        evidence["database_acls_before"] = {r["datname"]: r["acl"] for r in await superuser("postgres", acl)}
        evidence["access_before"] = await access_matrix(logins, app)
        # 2026-11-11: initdb/30_harden_maintenance_databases.sql hardens a NEW cluster at
        # bootstrap; recorded (not asserted) so the same script also validates older images
        evidence["hardened_at_bootstrap"] = all(
            row["postgres"] == "refused" and row["template1"] == "refused"
            for row in evidence["access_before"].values()
        )

        hardening = (LOCAL / "postgres" / "harden_maintenance_databases.sql").read_text("utf-8")
        boot = await connect(settings("postgres", "postgres"), application_name="e1")
        try:
            await boot.execute(hardening)
        finally:
            await boot.close()
        evidence["database_acls_after"] = {r["datname"]: r["acl"] for r in await superuser("postgres", acl)}
        after = await access_matrix(logins, app)
        evidence["access_after"] = after
        for label, row in after.items():
            assert row["postgres"] == "refused" and row["template1"] == "refused", (label, row)
        for label in ("migrator", "operations", "security administration", *logins):
            assert after[label][app].startswith("connect allowed"), (label, after[label])

        checks: dict[str, Any] = {}
        checks["superuser on postgres and template1"] = [
            await can_connect(settings("postgres", "postgres")),
            await can_connect(settings("postgres", "template1")),
        ]
        new_logins: dict[str, DatabaseSettings] = {}
        # another tenant: provisioning an existing tenant login rotates its password
        applied = await build_database("panasa_e1_new", new_logins, "tenant-e1-second")
        checks["create database from template1, provision, full migration, tenant logins"] = (
            f"ok: applied {applied[0]}..{applied[-1]} ({len(applied)} migrations)"
        )
        acl_new = await superuser("postgres", "SELECT coalesce(datacl::text, 'NULL') AS acl FROM pg_database WHERE datname = 'panasa_e1_new'")
        checks["new database ACL after provisioning (no PUBLIC entry)"] = acl_new[0]["acl"]
        assert not any(e.startswith("=") for e in acl_new[0]["acl"].strip("{}").split(","))
        schema: dict[str, str] = {}
        for label, config in new_logins.items():
            if label.endswith("relay login"):
                continue  # the relay holds no schema-ledger privilege beyond SELECT; checked below
            conn = await connect(config, application_name="e1")
            try:
                schema[label] = f"schema {await verify_schema(conn)}"
            finally:
                await conn.close()
        relay = await connect(new_logins["tenant relay login"], application_name="e1")
        try:
            schema["tenant relay login"] = f"ledger readable: max {await relay.fetchval('SELECT max(version) FROM panasa.schema_migrations')}"
        finally:
            await relay.close()
        checks["tenant logins on the new database"] = schema
        ops = await connect(settings("panasa_ops", app), application_name="e1")
        try:
            checks["operations on the application database"] = f"ok ({await ops.fetchval('SELECT count(*) FROM pg_stat_activity')} sessions visible)"
        finally:
            await ops.close()
        docker("pg_dump", "-h", "127.0.0.1", "-U", "postgres", "-Fc", "-d", app, "-f", "/tmp/e1.dump")
        await superuser("panasa", 'CREATE DATABASE "panasa_e1_restore"')
        # F-1: pg_dump carries no database-level grants; provision them, then restore the
        # objects (the full provisioning file would pre-create the dumped extensions)
        provisioning = (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_text("utf-8")
        grants = provisioning[provisioning.index("DO $provision$") : provisioning.index("$provision$;") + 12]
        boot = await connect(settings("postgres", "panasa_e1_restore"), application_name="e1")
        try:
            await boot.execute(grants)
        finally:
            await boot.close()
        docker("pg_restore", "-h", "127.0.0.1", "-U", "postgres", "-d", "panasa_e1_restore", "--exit-on-error", "/tmp/e1.dump")
        ledgers = []
        for database in (app, "panasa_e1_restore"):
            rows = await superuser(database, "SELECT version, sha256 FROM panasa.schema_migrations ORDER BY version")
            ledgers.append([(int(r["version"]), str(r["sha256"])) for r in rows])
        assert ledgers[0] == ledgers[1]
        checks["pg_dump and pg_restore (superuser)"] = f"ok: ledger identical ({len(ledgers[0])} migrations)"
        compose("restart", "postgres")
        compose("up", "-d", "--wait", "postgres")
        checks["cluster restart and health check"] = "healthy"
        still = await access_matrix(logins, app)
        evidence["access_after_restart"] = still
        evidence["access_differences_after_restart"] = {
            label: {db: [after[label][db], still[label][db]] for db in row if row[db] != after[label][db]}
            for label, row in still.items()
            if row != after[label]
        }
        assert still == after, evidence["access_differences_after_restart"]
        checks["hardening persists across restart"] = True
        evidence["operations_after_hardening"] = checks
        evidence["result"] = "PASS: no administrative or migration operation needs PUBLIC on postgres or template1"
    finally:
        compose("down", "-v")
        evidence["disposable_cluster_removed"] = True
        evidence["finished_at"] = datetime.now(UTC).isoformat()
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / os.environ.get("E1_EVIDENCE", "hardening.json")).write_text(
            json.dumps(evidence, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8"
        )
    print(json.dumps({k: v for k, v in evidence.items() if k not in ("access_before",)}, indent=1, default=str)[:6000])


if __name__ == "__main__":
    asyncio.run(main())
