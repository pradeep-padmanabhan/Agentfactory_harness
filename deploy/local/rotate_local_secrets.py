"""Rotate the LOCAL development database credentials (D16-C, 2026-11-11). LOCAL ONLY.

    cd packages/providers-postgres
    .venv/Scripts/python.exe ../../deploy/local/rotate_local_secrets.py

Why: the local bootstrap (superuser) password was printed in a terminal by an earlier script
that passed it on a command line. A superuser can set any role's password, so EVERY local
credential is treated as exposed: the five administrative logins and every tenant login
(``pt_<digest>_<workload>``), whose local passwords are DERIVED from the provisioner secret
(``sha256(seed:role)[:48]``, as the test suites and dev-activation scripts derive them).

How (no secret ever on a command line, in a log or in SQL as plaintext):

* Recovery path, verified FIRST and used for every change: local PEER authentication inside
  the container (``docker exec -u postgres psql``), which needs no password at all.
* New values are generated in memory. Each role receives a SCRAM-SHA-256 VERIFIER computed
  here (RFC 5802/7677, PostgreSQL's format); the SQL sent on psql's STDIN therefore contains
  verifiers, never plaintext, even if the server logged a statement.
* The secret files are rewritten IN PLACE (same inode: the compose secret bind mounts, and
  so the health check, see the new bootstrap value at once).

Verification: each administrative login and every persistent dev-activation tenant login
authenticates with its NEW password over TCP and is REFUSED with its OLD one; the container
health check passes, also after a restart. Customer, shared and production credentials are
not touched (none exist in this environment).

Evidence (no secret values): ``docs/architecture/evidence/d16c_db/secret_rotation/rotation.json``."""

import asyncio
import base64
import hashlib
import hmac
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
from panasa_providers_postgres.settings import DatabaseSettings  # noqa: E402

LOCAL = REPO / "deploy" / "local"
SECRETS = LOCAL / "secrets"
CONTAINER = "panasa-local-postgres-1"
PORT = int(os.environ.get("PANASA_PG_PORT", "55432"))
ADMIN = {
    "pg_bootstrap": "postgres",
    "pg_migrator": "panasa_migrator",
    "pg_provisioner": "panasa_provisioner",
    "pg_ops": "panasa_ops",
    "pg_secadmin": "panasa_secadmin_login",
}
TENANT_PATTERN = r"^pt_[0-9a-f]{20}_(factory|runtime|decider|relay)$"
DEVACT = ("devact-tenant-a", "devact-tenant-b")
EVIDENCE = REPO / "docs" / "architecture" / "evidence" / "d16c_db" / "secret_rotation"


def derived(seed: str, role: str) -> str:
    return hashlib.sha256(f"{seed}:{role}".encode()).hexdigest()[:48]


def scram_verifier(password: str, iterations: int = 4096) -> str:
    """PostgreSQL's stored SCRAM-SHA-256 verifier. The password is URL-safe ASCII, for which
    SASLprep is the identity."""
    salt = secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b64 = base64.b64encode
    return (
        f"SCRAM-SHA-256${iterations}:{b64(salt).decode()}"
        f"${b64(stored_key).decode()}:{b64(server_key).decode()}"
    )


def peer_psql(sql: str) -> str:
    """Superuser over local PEER authentication: no password anywhere. SQL on stdin."""
    done = subprocess.run(
        ["docker", "exec", "-i", "-u", "postgres", CONTAINER, "psql", "-X", "-q", "-At",
         "-v", "ON_ERROR_STOP=1", "-d", "panasa"],
        input=sql,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if done.returncode != 0:
        # never echo the statement (it carries verifiers); the error class is enough
        raise RuntimeError("peer psql failed: " + done.stderr.strip().splitlines()[0][:200])
    return done.stdout


def settings(user: str, password: str, database: str = "panasa") -> DatabaseSettings:
    return DatabaseSettings(
        host="127.0.0.1", port=PORT, database=database, user=user, password=password,
        sslmode="disable",
    )


async def authenticates(user: str, password: str, database: str = "panasa") -> bool:
    try:
        conn = await connect(settings(user, password, database), application_name="rotation")
    except (asyncpg.InvalidPasswordError, asyncpg.InvalidAuthorizationSpecificationError):
        return False
    await conn.close()
    return True


def role_for(tenant: str, workload: str) -> str:
    digest = hashlib.sha256(tenant.encode("utf-8")).hexdigest()[:20]
    return f"pt_{digest}_{workload}"


def health() -> str:
    done = subprocess.run(
        ["docker", "inspect", "--format", "{{.State.Health.Status}}", CONTAINER],
        capture_output=True, text=True, timeout=30,
    )
    return done.stdout.strip()


def run_healthcheck() -> bool:
    """The compose health check's own command, inside the container (reads the MOUNTED
    bootstrap secret, so it proves the container sees the new value)."""
    done = subprocess.run(
        ["docker", "exec", CONTAINER, "sh", "-c",
         'PGPASSWORD="$(cat /run/secrets/pg_bootstrap)" psql -h 127.0.0.1 -U postgres -d panasa '
         "-tAc \"SELECT 1 FROM pg_roles WHERE rolname = 'panasa_ops'\" | grep -q 1"],
        capture_output=True, text=True, timeout=60,
    )
    return done.returncode == 0


async def main() -> None:
    evidence: dict[str, Any] = {"started_at": datetime.now(UTC).isoformat(), "cluster": CONTAINER}

    # 0. recovery path, independent of every password
    assert peer_psql("SELECT current_user").strip() == "postgres"
    evidence["recovery_path"] = "local peer authentication as OS user postgres (no password): verified"

    # 1. the current state: old credentials authenticate
    old = {name: (SECRETS / name).read_text(encoding="utf-8").strip() for name in ADMIN}
    evidence["before"] = {
        ADMIN[n]: await authenticates(ADMIN[n], old[n]) for n in ADMIN
    }
    assert all(evidence["before"].values()), evidence["before"]
    tenants = [r for r in peer_psql(
        f"SELECT rolname FROM pg_roles WHERE rolcanlogin AND rolname ~ '{TENANT_PATTERN}' ORDER BY 1"
    ).split()]
    devact = [role_for(t, w) for t in DEVACT for w in ("runtime", "factory", "decider")]
    evidence["devact_before"] = {
        r: await authenticates(r, derived(old["pg_provisioner"], r), "panasa_devact_0019")
        for r in devact
    }

    # 2. new values, in memory only; verifiers for every login
    new = {name: secrets.token_urlsafe(32) for name in ADMIN}
    statements = [f"ALTER ROLE {ADMIN[n]} PASSWORD '{scram_verifier(new[n])}';" for n in ADMIN]
    statements += [
        f"ALTER ROLE {role} PASSWORD '{scram_verifier(derived(new['pg_provisioner'], role))}';"
        for role in tenants
    ]
    peer_psql("BEGIN;\n" + "\n".join(statements) + "\nCOMMIT;\n")
    evidence["rotated"] = {
        "administrative_logins": sorted(ADMIN.values()),
        "tenant_logins": len(tenants),
        "method": "SCRAM-SHA-256 verifiers over peer-authenticated psql stdin, one transaction",
    }

    # 3. the secret files, rewritten in place (same inode, so the bind mounts follow)
    for name, value in new.items():
        path = SECRETS / name
        inode = path.stat().st_ino
        with path.open("r+", encoding="ascii") as handle:
            handle.seek(0)
            handle.write(value)
            handle.truncate()
            handle.flush()
            os.fsync(handle.fileno())
        assert path.stat().st_ino == inode
    evidence["secret_files"] = {
        "rewritten_in_place": sorted(new),
        "location": "deploy/local/secrets (git-ignored)",
    }

    # 4. verification: new authenticates, old refused
    evidence["after_new_credentials"] = {
        ADMIN[n]: await authenticates(ADMIN[n], new[n]) for n in ADMIN
    }
    evidence["after_old_credentials"] = {
        ADMIN[n]: await authenticates(ADMIN[n], old[n]) for n in ADMIN
    }
    evidence["devact_after_new"] = {
        r: await authenticates(r, derived(new["pg_provisioner"], r), "panasa_devact_0019")
        for r in devact
    }
    evidence["devact_after_old"] = {
        r: await authenticates(r, derived(old["pg_provisioner"], r), "panasa_devact_0019")
        for r in devact
    }
    sample = tenants[:: max(1, len(tenants) // 10)]
    evidence["tenant_sample_old_refused"] = {
        r: not await authenticates(r, derived(old["pg_provisioner"], r)) for r in sample
    }
    evidence["container_health_check_with_mounted_secret"] = run_healthcheck()
    subprocess.run(["docker", "restart", CONTAINER], check=True, capture_output=True, timeout=120)
    for _ in range(60):
        if health() == "healthy":
            break
        await asyncio.sleep(2)
    evidence["health_after_restart"] = health()
    evidence["after_restart_new_bootstrap"] = await authenticates("postgres", new["pg_bootstrap"])
    ok = (
        all(evidence["after_new_credentials"].values())
        and not any(evidence["after_old_credentials"].values())
        and all(evidence["devact_after_new"].values())
        and not any(evidence["devact_after_old"].values())
        and all(evidence["tenant_sample_old_refused"].values())
        and evidence["container_health_check_with_mounted_secret"]
        and evidence["health_after_restart"] == "healthy"
        and evidence["after_restart_new_bootstrap"]
    )
    evidence["result"] = "PASS" if ok else "FAIL"
    evidence["secret_values_recorded"] = False
    evidence["finished_at"] = datetime.now(UTC).isoformat()
    del old, new
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "rotation.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({k: v for k, v in evidence.items() if k != "tenant_sample_old_refused"}, indent=1))
    assert ok


if __name__ == "__main__":
    asyncio.run(main())
