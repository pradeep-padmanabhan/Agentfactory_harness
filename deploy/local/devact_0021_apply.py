"""Apply migration 0021 to the designated isolated PERSISTENT development database
``panasa_devact_0019`` (D16-C D1, approved 2026-11-10). LOCAL ONLY. Runs once.

    cd packages/providers-postgres
    .venv/Scripts/python.exe ../../deploy/local/devact_0021_apply.py

Before: (1) only the two development tenants' data is present; (2) both tenants have no
unresolved review or reconciliation item (the read-only preflight); (3) the only pending
migration is 0021, its checksum is the release's, every applied checksum matches; (4) a
backup is taken AND verified by restoring it into a disposable database and comparing
ledger, records and the complete privilege inventory. Apply: ``panasa-db migrate`` (the
routine run of this release: exactly [21]). After: migration history, the privilege diff
(runtime decision privileges still revoked), tenant isolation, service start-up checks, and
fail-closed behaviour (no customer trust or signed records exist: the Decision Authority
refuses to start without trust; no decision can be authorised). Writes nothing else: no
approvals, no reviews, no keys. The M1 rollback and the emergency script are NOT run.

Evidence: ``docs/architecture/evidence/d16c_db/devact_0021/apply.json``."""

import asyncio
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PACKAGE = Path.cwd()
REPO = PACKAGE.parents[1]
sys.path.insert(0, str(PACKAGE))

import asyncpg  # noqa: E402
from panasa_providers_postgres.connection import connect  # noqa: E402
from panasa_providers_postgres.migrations import bundled, verify_schema  # noqa: E402
from panasa_providers_postgres.settings import DatabaseSettings  # noqa: E402
from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster  # noqa: E402
from panasa_providers_postgres.tenancy import role_name  # noqa: E402

from tests.conftest import SECRETS, ProvisionedDatabase, drop_database, role_settings  # noqa: E402
from tests.privilege_inventory import diff, inventory  # noqa: E402
from tests.test_decision_authority_contract import (  # noqa: E402
    _fingerprint,
    _runtime_privileges,
    forbidden,
)

DB = "panasa_devact_0019"
TENANTS = ("devact-tenant-a", "devact-tenant-b")
CONTAINER = "panasa-local-postgres-1"
STATE = REPO / "deploy" / "local" / "devact_0019"
EVIDENCE = REPO / "docs" / "architecture" / "evidence" / "d16c_db" / "devact_0021"
DA_PYTHON = REPO / "decision-authority" / ".venv" / "Scripts" / "python.exe"
SEED = (SECRETS / "pg_provisioner").read_text(encoding="utf-8").strip()


def password(role: str) -> str:
    return hashlib.sha256(f"{SEED}:{role}".encode()).hexdigest()[:48]


def login(tenant: str, workload: str, database: str = DB) -> DatabaseSettings:
    role = role_name(tenant, workload)  # type: ignore[arg-type]
    return role_settings("postgres", database).with_user(role, password(role))


def docker(*args: str) -> None:
    pw = (SECRETS / "pg_bootstrap").read_text(encoding="utf-8").strip()
    subprocess.run(
        ["docker", "exec", "-e", "PGPASSWORD", CONTAINER, *args],  # by name: never on argv
        env={**os.environ, "PGPASSWORD": pw},
        check=True,
        capture_output=True,
    )


def cli(user: str, secret: Path, *args: str) -> dict[str, Any]:
    done = subprocess.run(
        [sys.executable, "-m", "panasa_providers_postgres.cli", *args],
        env={
            **{k: v for k, v in os.environ.items() if not k.startswith("PANASA_DB_")},
            "PANASA_DB_HOST": "127.0.0.1",
            "PANASA_DB_PORT": "55432",
            "PANASA_DB_NAME": DB,
            "PANASA_DB_USER": user,
            "PANASA_DB_PASSWORD_FILE": str(secret),
            "PANASA_DB_SSLMODE": "disable",
        },
        capture_output=True,
        text=True,
        timeout=120,
    )
    return {
        "command": "panasa-db " + " ".join(args),
        "exit": done.returncode,
        "stdout": done.stdout.strip().splitlines(),
        "stderr": done.stderr.strip().splitlines(),
    }


def preflight(tenant: str) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as folder:
        secret = Path(folder) / "decider"
        role = role_name(tenant, "decider")
        secret.write_text(password(role), encoding="utf-8")
        done = subprocess.run(
            [str(DA_PYTHON), "-m", "panasa_decision_authority.version_preflight", "--tenant", tenant],
            env={
                **{k: v for k, v in os.environ.items() if not k.startswith("PANASA_DB_")},
                "PANASA_DB_HOST": "127.0.0.1",
                "PANASA_DB_PORT": "55432",
                "PANASA_DB_NAME": DB,
                "PANASA_DB_USER": role,
                "PANASA_DB_PASSWORD_FILE": str(secret),
                "PANASA_DB_SSLMODE": "disable",
            },
            capture_output=True,
            text=True,
            timeout=120,
        )
    assert done.returncode in (0, 6), done.stderr
    report = json.loads(done.stdout)
    return {"exit": done.returncode, **report}


async def superuser(database: str, sql: str, *args: Any) -> list[Any]:
    conn = await connect(role_settings("postgres", database), application_name="devact-0021")
    try:
        async with conn.transaction(readonly=True):
            return list(await conn.fetch(sql, *args))
    finally:
        await conn.close()


async def ledger(database: str) -> list[list[Any]]:
    rows = await superuser(
        database, "SELECT version, name, sha256 FROM panasa.schema_migrations ORDER BY version"
    )
    return [[int(r["version"]), str(r["name"]), str(r["sha256"])] for r in rows]


def principals() -> dict[str, str]:
    found = {
        f"{t} {w} login": role_name(t, w)  # type: ignore[arg-type]
        for t in TENANTS
        for w in ("runtime", "factory", "decider")
    }
    found.update(
        {
            "migrator": "panasa_migrator",
            "security administration login": "panasa_secadmin_login",
            "operations": "panasa_ops",
            "provisioner": "panasa_provisioner",
        }
    )
    return found


async def state(database: ProvisionedDatabase) -> dict[str, Any]:
    conn = await connect(role_settings("postgres", database.name), application_name="t")
    try:
        privileges = await inventory(conn, principals())
    finally:
        await conn.close()
    return {
        "ledger": await ledger(database.name),
        "records": await _fingerprint(database),
        "inventory": privileges,
    }


async def main() -> None:
    claim_shared_cluster(role_settings("postgres", "panasa"))
    evidence: dict[str, Any] = {"database": DB, "started_at": datetime.now(UTC).isoformat()}
    source = ProvisionedDatabase(DB)

    # (1) only the designated development data is present
    tenants_seen = await superuser(
        DB,
        "SELECT DISTINCT tenant_id FROM (SELECT tenant_id FROM panasa.tenant_roles "
        "UNION SELECT tenant_id FROM panasa.reviews UNION SELECT tenant_id FROM "
        "panasa.reconciliation_items UNION SELECT tenant_id FROM panasa.agent_versions "
        "UNION SELECT tenant_id FROM panasa.audit_events UNION SELECT tenant_id FROM "
        "panasa.decision_enforcement) t ORDER BY 1",
    )
    seen = [str(r["tenant_id"]) for r in tenants_seen]
    assert set(seen) <= set(TENANTS), seen
    evidence["precheck_only_development_tenants"] = {"database": DB, "tenants_present": seen}

    # (2) no unresolved work (read-only preflight, the tenant's decider login)
    pre = {t: preflight(t) for t in TENANTS}
    for tenant, report in pre.items():
        assert report["summary"]["unresolved_reviews"] == 0, (tenant, report["summary"])
        assert report["summary"]["unresolved_items"] == 0, (tenant, report["summary"])
    evidence["precheck_no_unresolved_work"] = {
        t: {"summary": r["summary"], "configuration_gaps": r["configuration_gaps"]}
        for t, r in pre.items()
    }

    # (3) checksum and compatibility: exactly 0021 pending; every applied checksum matches
    applied = await ledger(DB)
    release = {m.version: m for m in bundled()}
    pending = sorted(set(release) - {v for v, _, _ in applied})
    assert pending == [21], pending
    mismatched = [v for v, n, h in applied if (release[v].name, release[v].sha256) != (n, h)]
    assert mismatched == [], mismatched
    file_sha = hashlib.sha256(
        (PACKAGE / "src" / "panasa_providers_postgres" / "migrations" / "0021_activation_records.sql")
        .read_text(encoding="utf-8")
        .replace("\r\n", "\n")
        .encode("utf-8")
    ).hexdigest()
    assert file_sha == release[21].sha256
    migrator = await connect(role_settings("panasa_migrator", DB), application_name="t")
    try:
        try:
            await verify_schema(migrator)
            before_start = "STARTED (unexpected)"
        except Exception as refused:
            before_start = f"refused: {refused}"
        previous = await verify_schema(migrator, [m for m in bundled() if m.version < 21])
    finally:
        await migrator.close()
    evidence["precheck_checksum_and_compatibility"] = {
        "pending": pending,
        "0021_sha256": release[21].sha256,
        "0021_file_sha256": file_sha,
        "applied_checksums_match_release": True,
        "this_release_before_0021": before_start,
        "b2accf0_release_before_0021": f"starts (schema {previous})",
    }

    # (4) backup, verified by a disposable restore
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / ".gitignore").write_text("*\n", encoding="utf-8")
    dump_inside = f"/tmp/{DB}_before_0021.dump"  # noqa: S108 - inside the local container
    docker("pg_dump", "-h", "127.0.0.1", "-U", "postgres", "-Fc", "-d", DB, "-f", dump_inside)
    target = STATE / "snapshots" / f"{DB}_before_0021.dump"
    target.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["docker", "cp", f"{CONTAINER}:{dump_inside}", str(target)], check=True)
    restored = ProvisionedDatabase("panasa_devact_verify_" + secrets.token_hex(3))
    before = await state(source)
    try:
        docker("psql", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres", "-c",
               f'CREATE DATABASE "{restored.name}"')
        provisioning = (REPO / "deploy" / "local" / "postgres" / "initdb"
                        / "20_provision_database.sql").read_text("utf-8")
        grants = provisioning[
            provisioning.index("DO $provision$") : provisioning.index("$provision$;") + 12
        ]
        docker("psql", "-h", "127.0.0.1", "-U", "postgres", "-d", restored.name,
               "-v", "ON_ERROR_STOP=1", "-c", grants)
        docker("pg_restore", "-h", "127.0.0.1", "-U", "postgres", "-d", restored.name,
               "--exit-on-error", dump_inside)
        copy = await state(restored)
    finally:
        await drop_database(restored)
    verified = {k: before[k] == copy[k] for k in ("ledger", "records", "inventory")}
    assert all(verified.values()), verified
    evidence["backup"] = {
        "file": str(target.relative_to(REPO)),
        "bytes": target.stat().st_size,
        "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "verified_by_restore": verified,
        "verification_database_dropped": True,
    }

    # apply: the routine migration run of this release
    runtime_before = await _runtime_privileges(source)
    applied_now = cli("panasa_migrator", SECRETS / "pg_migrator", "migrate")
    assert applied_now["exit"] == 0 and applied_now["stdout"][0].startswith("applied=[21]"), applied_now
    evidence["apply"] = applied_now

    # after: history, privileges, isolation, start-up, fail-closed
    after = await state(source)
    evidence["migration_history"] = after["ledger"]
    assert [v for v, _, _ in after["ledger"]] == list(range(1, 22))
    assert after["ledger"][20][2] == release[21].sha256
    runtime_after = await _runtime_privileges(source)
    assert runtime_after == runtime_before and not forbidden(runtime_after)
    assert after["records"] == before["records"]
    evidence["privileges"] = {
        "diff": diff(before["inventory"], after["inventory"]),
        "runtime_privileges_unchanged": True,
        "runtime_decision_privileges_held": sorted(forbidden(runtime_after)),
        "records_unchanged": True,
    }
    isolation: dict[str, Any] = {}
    for tenant in TENANTS:
        other = next(t for t in TENANTS if t != tenant)
        conn = await connect(login(tenant, "factory"), application_name="t")
        try:
            async with conn.transaction(readonly=True):
                await conn.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
                foreign = await conn.fetchval(
                    "SELECT (SELECT count(*) FROM panasa.activation_records WHERE tenant_id <> $1)"
                    " + (SELECT count(*) FROM panasa.reviews WHERE tenant_id <> $1)",
                    tenant,
                )
            try:
                async with conn.transaction():
                    await conn.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
                    await conn.execute(
                        "INSERT INTO panasa.activation_records (tenant_id, agent_id, version, "
                        "environment, record_digest, signed_record) VALUES ($1, 'agent-a', 1, "
                        "'development', $2, '{}')",
                        other,
                        "0" * 64,
                    )
                cross_write = "ACCEPTED (unexpected)"
            except asyncpg.InsufficientPrivilegeError:
                cross_write = "refused"
        finally:
            await conn.close()
        assert foreign == 0 and cross_write == "refused"
        isolation[tenant] = {"other_tenant_rows_visible": foreign, "write_for_other_tenant": cross_write}
    evidence["tenant_isolation"] = isolation
    startup: dict[str, Any] = {}
    for tenant in TENANTS:
        for workload in ("runtime", "factory"):
            conn = await connect(login(tenant, workload), application_name="t")
            try:
                startup[f"{tenant} {workload}: schema check"] = (
                    f"ok (schema {await verify_schema(conn)})"
                )
            finally:
                await conn.close()
    with tempfile.TemporaryDirectory() as folder:
        files = {}
        for name in ("trust", "cert", "key", "ca"):
            files[name] = Path(folder) / name
            files[name].write_text("x", encoding="utf-8")
        done = subprocess.run(
            [str(DA_PYTHON), "-m", "panasa_decision_authority"],
            env={
                **{k: v for k, v in os.environ.items() if not k.startswith(("PANASA_DA_", "PANASA_DB_"))},
                "PANASA_DA_TENANT": TENANTS[0],
                "PANASA_DA_PORT": "1",
                "PANASA_DA_TRUST_FILE": str(files["trust"]),
                "PANASA_DA_TLS_CERT": str(files["cert"]),
                "PANASA_DA_TLS_KEY": str(files["key"]),
                "PANASA_DA_CLIENT_CA": str(files["ca"]),
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
    assert done.returncode == 3, done.stderr
    startup["decision authority without customer trust"] = (
        f"refused to start (exit 3): {done.stderr.strip()}"
    )
    evidence["service_startup"] = startup
    post = {t: preflight(t) for t in TENANTS}
    for tenant, report in post.items():
        assert report["ready"] is False and report["schema"]["migration_0021_applied"] is True
    records = await superuser(DB, "SELECT count(*) AS n FROM panasa.activation_records")
    evidence["fail_closed"] = {
        "signed_records_present": int(records[0]["n"]),
        "preflight_after": {
            t: {
                "ready": r["ready"],
                "configuration_gaps": r["configuration_gaps"],
                "summary": r["summary"],
            }
            for t, r in post.items()
        },
        "meaning": "no customer trust and no signed records: the Decision Authority refuses to "
        "start without trust, and with trust any decision is 409 *_version_unauthorised",
    }
    evidence["not_run"] = ["M1 rollback (F-4)", "emergency privilege restore"]
    evidence["finished_at"] = datetime.now(UTC).isoformat()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "apply.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8"
    )
    print(json.dumps({k: v for k, v in evidence.items() if k not in ("privileges",)},
                     indent=1, default=str)[:4000])


if __name__ == "__main__":
    asyncio.run(main())
