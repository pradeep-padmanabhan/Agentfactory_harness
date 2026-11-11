"""E-1 on the PERSISTENT local cluster (D16-C, approved 2026-11-11). LOCAL ONLY.

    cd packages/providers-postgres
    .venv/Scripts/python.exe ../../deploy/local/e1_persistent_apply.py

Applies ``postgres/harden_maintenance_databases.sql`` (validated on a disposable cluster by
``e1_maintenance_hardening.py``) through local PEER authentication (no password used).

Before and after: the EFFECTIVE database rights (CONNECT, CREATE, TEMPORARY, as PostgreSQL
decides them, so including every inherited grant and PUBLIC) of every role of the cluster on
every database, and every database ACL. The only permitted change: non-superuser roles lose
CONNECT/TEMPORARY on ``postgres`` and ``template1``. Anything else stops the procedure
(after the change it is reported and the reversal printed, not run).

Then: authorised roles still reach the application databases (migrator schema check,
provisioner, operations, security administration, every dev-activation tenant login), and
the hardening survives a container restart with a healthy health check.

Evidence: ``docs/architecture/evidence/d16c_db/e1_maintenance/persistent_apply.json``."""

import asyncio
import hashlib
import json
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
from panasa_providers_postgres.migrations import verify_schema  # noqa: E402
from panasa_providers_postgres.settings import DatabaseSettings  # noqa: E402

LOCAL = REPO / "deploy" / "local"
SECRETS = LOCAL / "secrets"
CONTAINER = "panasa-local-postgres-1"
MAINTENANCE = ("postgres", "template1")
APPLICATION = ("panasa", "panasa_devact_0019")
DEVACT = ("devact-tenant-a", "devact-tenant-b")
EVIDENCE = REPO / "docs" / "architecture" / "evidence" / "d16c_db" / "e1_maintenance"
ADMIN = {
    "panasa_migrator": "pg_migrator",
    "panasa_provisioner": "pg_provisioner",
    "panasa_ops": "pg_ops",
    "panasa_secadmin_login": "pg_secadmin",
}


def peer_psql(sql: str, database: str = "panasa") -> str:
    done = subprocess.run(
        ["docker", "exec", "-i", "-u", "postgres", CONTAINER, "psql", "-X", "-q", "-At",
         "-v", "ON_ERROR_STOP=1", "-d", database],
        input=sql, capture_output=True, text=True, timeout=120,
    )
    if done.returncode != 0:
        raise RuntimeError("peer psql failed: " + done.stderr.strip()[:300])
    return done.stdout


def inventory() -> dict[str, Any]:
    rows = peer_psql(
        "SELECT r.rolname || '|' || d.datname || '|' || concat_ws(',', "
        "CASE WHEN has_database_privilege(r.oid, d.oid, 'CONNECT') THEN 'CONNECT' END, "
        "CASE WHEN has_database_privilege(r.oid, d.oid, 'CREATE') THEN 'CREATE' END, "
        "CASE WHEN has_database_privilege(r.oid, d.oid, 'TEMPORARY') THEN 'TEMPORARY' END) "
        "FROM pg_roles r CROSS JOIN pg_database d "
        "WHERE r.rolname !~ '^pg_' AND d.datallowconn ORDER BY 1"
    ).splitlines()
    effective: dict[str, dict[str, str]] = {}
    for line in rows:
        role, database, rights = line.split("|")
        effective.setdefault(role, {})[database] = rights
    acls = dict(
        line.split("|", 1)
        for line in peer_psql(
            "SELECT datname || '|' || coalesce(datacl::text, 'NULL (default: PUBLIC=Tc)') "
            "FROM pg_database ORDER BY 1"
        ).splitlines()
    )
    superusers = peer_psql("SELECT rolname FROM pg_roles WHERE rolsuper ORDER BY 1").split()
    return {"effective": effective, "database_acls": acls, "superusers": superusers}


def unexpected(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    problems = []
    for role, databases in after["effective"].items():
        for database, rights in databases.items():
            was = before["effective"].get(role, {}).get(database)
            if was == rights:
                continue
            allowed = (
                database in MAINTENANCE
                and role not in after["superusers"]
                and set(filter(None, rights.split(","))) <= set(filter(None, (was or "").split(",")))
                and "CONNECT" not in rights
            )
            if not allowed:
                problems.append(f"{role} on {database}: {was!r} -> {rights!r}")
    for database in set(before["database_acls"]) | set(after["database_acls"]):
        if database not in MAINTENANCE and before["database_acls"].get(database) != after["database_acls"].get(database):
            problems.append(f"ACL of {database} changed")
    return problems


def password(name: str) -> str:
    return (SECRETS / name).read_text(encoding="utf-8").strip()


def settings(user: str, secret: str, database: str) -> DatabaseSettings:
    return DatabaseSettings(host="127.0.0.1", port=55432, database=database, user=user,
                            password=secret, sslmode="disable")


async def reach(user: str, secret: str, database: str) -> str:
    for attempt in range(1, 6):  # a just-restarted server may need a moment to accept
        try:
            conn = await connect(settings(user, secret, database), application_name="e1")
            break
        except asyncpg.InsufficientPrivilegeError:
            return "refused (no CONNECT)"
        except (TimeoutError, OSError, asyncpg.CannotConnectNowError):
            if attempt == 5:
                raise
            await asyncio.sleep(3)
    try:
        return "connected"
    finally:
        await conn.close()


def health() -> str:
    return subprocess.run(["docker", "inspect", "--format", "{{.State.Health.Status}}", CONTAINER],
                          capture_output=True, text=True, timeout=30).stdout.strip()


async def access_checks() -> dict[str, Any]:
    seed = password("pg_provisioner")
    checks: dict[str, Any] = {}
    for user, name in ADMIN.items():
        checks[user] = {db: await reach(user, password(name), db) for db in (*MAINTENANCE, *APPLICATION)}
    for tenant in DEVACT:
        for workload in ("runtime", "factory", "decider"):
            role = f"pt_{hashlib.sha256(tenant.encode()).hexdigest()[:20]}_{workload}"
            secret = hashlib.sha256(f"{seed}:{role}".encode()).hexdigest()[:48]
            checks[f"{tenant} {workload}"] = {
                db: await reach(role, secret, db) for db in (*MAINTENANCE, "panasa_devact_0019")
            }
    migrator = await connect(settings("panasa_migrator", password("pg_migrator"), "panasa_devact_0019"),
                             application_name="e1")
    try:
        checks["migrator schema check on panasa_devact_0019"] = f"schema {await verify_schema(migrator)}"
    finally:
        await migrator.close()
    checks["superuser (bootstrap, password) on postgres"] = await reach("postgres", password("pg_bootstrap"), "postgres")
    return checks


def save(evidence: dict[str, Any]) -> None:
    """Written after every stage, so an interruption never loses what was observed (run 1 of
    2026-11-11 lost its before-inventory by crashing before a single final write)."""
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "persistent_apply.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


async def main() -> None:
    evidence: dict[str, Any] = {"started_at": datetime.now(UTC).isoformat(), "cluster": CONTAINER}
    assert peer_psql("SELECT current_user").strip() == "postgres"
    before = inventory()
    evidence["inventory_before"] = before
    evidence["already_hardened"] = all(
        "CONNECT" not in before["effective"].get("panasa_ops", {}).get(db, "") for db in MAINTENANCE
    )
    evidence["access_before"] = await access_checks()
    save(evidence)

    peer_psql((LOCAL / "postgres" / "harden_maintenance_databases.sql").read_text("utf-8"), "postgres")
    after = inventory()
    evidence["inventory_after"] = after
    problems = unexpected(before, after)
    evidence["unexpected_changes"] = problems
    evidence["changed"] = {
        role: {db: [before["effective"][role][db], rights] for db, rights in dbs.items()
               if before["effective"].get(role, {}).get(db) != rights}
        for role, dbs in after["effective"].items()
        if any(before["effective"].get(role, {}).get(db) != r for db, r in dbs.items())
    }
    save(evidence)
    if problems:
        evidence["STOPPED"] = "unexpected privilege change; reversal (NOT run): GRANT CONNECT, TEMPORARY ON DATABASE postgres, template1 TO PUBLIC"
    else:
        access = await access_checks()
        evidence["access_after"] = access
        save(evidence)
        for label, dbs in access.items():
            if not isinstance(dbs, dict):
                continue
            for db in MAINTENANCE:
                assert dbs[db].startswith("refused"), (label, dbs)
            for db, result in dbs.items():
                if db not in MAINTENANCE:
                    assert result == "connected", (label, db, result)
        subprocess.run(["docker", "restart", CONTAINER], check=True, capture_output=True, timeout=120)
        for _ in range(60):
            if health() == "healthy":
                break
            await asyncio.sleep(2)
        evidence["health_after_restart"] = health()
        evidence["inventory_identical_after_restart"] = inventory() == after
        evidence["access_identical_after_restart"] = await access_checks() == access
        evidence["result"] = (
            "PASS" if evidence["health_after_restart"] == "healthy"
            and evidence["inventory_identical_after_restart"]
            and evidence["access_identical_after_restart"] else "FAIL"
        )
    evidence["finished_at"] = datetime.now(UTC).isoformat()
    save(evidence)
    print(json.dumps({k: v for k, v in evidence.items() if not k.startswith("inventory_") and k != "access_before"}, indent=1)[:5000])
    assert not problems and evidence.get("result") == "PASS"


if __name__ == "__main__":
    asyncio.run(main())
