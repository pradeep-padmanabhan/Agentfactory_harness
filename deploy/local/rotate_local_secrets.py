"""Rotate the LOCAL development database credentials. LOCAL ONLY.

History: D16-C (2026-11-11) first version. D16F B7-C (2026-11-30) made it safe to rehearse
and to interrupt.

    cd packages/providers-postgres
    .venv/Scripts/python.exe ../../deploy/local/rotate_local_secrets.py            # dry run
    .venv/Scripts/python.exe ../../deploy/local/rotate_local_secrets.py --execute \
        --approval-ref <architecture approval id>                               # rotate
    .venv/Scripts/python.exe ../../deploy/local/rotate_local_secrets.py --recover  # resume

The DEFAULT IS A DRY RUN: it inventories the scope and changes nothing. Rotating the
persistent cluster (``panasa-local-postgres-1``) needs ``--execute`` AND ``--approval-ref``.
Fault injection (``--fail-at``) is refused against the persistent cluster.

Scope: the five administrative logins, and EVERY tenant login
``pt_<digest>_(factory|runtime|decider|relay|exporter)``. Locally, tenant passwords are
DERIVED from the provisioner secret (``sha256(seed:role)[:48]``, as the test suites and
dev-activation scripts derive them), so a new provisioner secret means new tenant passwords.
Other login roles are reported, never changed.

How (no secret ever on a command line, in a log, in output, or in SQL as plaintext):

1. Recovery path first: local PEER authentication inside the container (``docker exec -u
   postgres psql``), which needs no password at all.
2. New values are generated in memory and STAGED to ``<secrets>/.rotation-pending/``
   (owner-only, fsynced) BEFORE the database changes. An interruption at any point can then
   be resolved by ``--recover``.
3. One transaction over peer-authenticated psql STDIN sets SCRAM-SHA-256 VERIFIERS (computed
   here) for every login in scope. It commits all or nothing.
4. The secret files are rewritten IN PLACE (same inode: the compose secret bind mounts, and
   so the health check, see the new value at once).
5. Every existing session of a rotated role is TERMINATED. A password change alone does
   not end sessions opened with the old credential.
6. The staging directory is removed. Then verification: new credentials authenticate, old
   ones are refused, no session of a rotated role survives, the role attributes, memberships,
   database privileges and schema are unchanged, the health check passes (also after a
   restart).

``--recover`` decides from the database itself:
- the STAGED bootstrap value authenticates, so the transaction committed: finish steps 4-6;
- the CURRENT file's value authenticates, so it never committed: discard the staging,
  nothing changed;
- neither: stop, and use the peer path (step 1) manually.

Evidence (no secret values): ``--evidence <file>`` (default
``docs/architecture/evidence/d16c_db/secret_rotation/rotation.json``).
"""

import argparse
import asyncio
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PACKAGE = Path.cwd()
REPO = PACKAGE.parents[1]
sys.path.insert(0, str(PACKAGE))

import asyncpg  # noqa: E402
from panasa_providers_postgres.connection import connect  # noqa: E402
from panasa_providers_postgres.redaction import register_secret, scrub_text  # noqa: E402
from panasa_providers_postgres.settings import DatabaseSettings  # noqa: E402
from panasa_providers_postgres.tenancy import scram_verifier  # noqa: E402

LOCAL = REPO / "deploy" / "local"
PERSISTENT_CONTAINER = "panasa-local-postgres-1"
ADMIN = {
    "pg_bootstrap": "postgres",
    "pg_migrator": "panasa_migrator",
    "pg_provisioner": "panasa_provisioner",
    "pg_ops": "panasa_ops",
    "pg_secadmin": "panasa_secadmin_login",
}
TENANT = re.compile(r"^pt_[0-9a-f]{20}_(factory|runtime|decider|relay|exporter)$")
DEVACT_TENANTS = ("devact-tenant-a", "devact-tenant-b")
PENDING = ".rotation-pending"
STAGES = ("after_pending", "in_transaction", "after_commit", "mid_files", "after_files")


@dataclass(frozen=True)
class Target:
    container: str
    port: int
    secrets: Path
    evidence: Path
    devact_database: str | None
    restart: bool
    fail_at: str | None


class InjectedInterruption(Exception):
    """Raised only by ``--fail-at`` (rehearsal): simulates a crash at a named stage."""


def derived(seed: str, role: str) -> str:
    return hashlib.sha256(f"{seed}:{role}".encode()).hexdigest()[:48]


def peer_psql(t: Target, sql: str, database: str = "panasa") -> str:
    """Superuser over local PEER authentication: no password anywhere. SQL on stdin."""
    done = subprocess.run(  # noqa: S603 - fixed argv; SQL on stdin
        ["docker", "exec", "-i", "-u", "postgres", t.container, "psql", "-X", "-q", "-At",
         "-v", "ON_ERROR_STOP=1", "-d", database],
        input=sql,
        capture_output=True,
        text=True,
        timeout=600,
    )  # fmt: skip
    if done.returncode != 0:
        # never echo the statement (it carries verifiers); a scrubbed error class is enough
        first = (done.stderr.strip().splitlines() or ["(no message)"])[0]
        raise RuntimeError("peer psql failed: " + scrub_text(first)[:200])
    return done.stdout


def settings(t: Target, user: str, password: str, database: str = "panasa") -> DatabaseSettings:
    return DatabaseSettings(
        host="127.0.0.1", port=t.port, database=database, user=user, password=password,
        sslmode="disable",
    )  # fmt: skip


async def authenticates(t: Target, user: str, password: str, database: str = "panasa") -> bool:
    try:
        conn = await connect(settings(t, user, password, database), application_name="rotation")
    except (asyncpg.InvalidPasswordError, asyncpg.InvalidAuthorizationSpecificationError):
        return False
    except asyncpg.InsufficientPrivilegeError:  # 42501 CONNECT refused: AFTER authentication
        return True
    await conn.close()
    return True


def role_for(tenant: str, workload: str) -> str:
    digest = hashlib.sha256(tenant.encode("utf-8")).hexdigest()[:20]
    return f"pt_{digest}_{workload}"


def health(t: Target) -> str:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["docker", "inspect", "--format", "{{.State.Health.Status}}", t.container],
        capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    return done.stdout.strip()


def run_healthcheck(t: Target) -> bool:
    """The compose health check's own command, inside the container (reads the MOUNTED
    bootstrap secret, so it proves the container sees the new value)."""
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["docker", "exec", t.container, "sh", "-c",
         'PGPASSWORD="$(cat /run/secrets/pg_bootstrap)" psql -h 127.0.0.1 -U postgres -d panasa '
         "-tAc \"SELECT 1 FROM pg_roles WHERE rolname = 'panasa_ops'\" | grep -q 1"],
        capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    return done.returncode == 0


def check_fail(t: Target, stage: str) -> None:
    if t.fail_at == stage:
        raise InjectedInterruption(stage)


# --- inventory and catalog snapshots (names, counts and digests only) ----------------------


def logins(t: Target) -> list[str]:
    return peer_psql(t, "SELECT rolname FROM pg_roles WHERE rolcanlogin ORDER BY 1").split()


def inventory(t: Target) -> dict[str, Any]:
    names = logins(t)
    admin = sorted(n for n in names if n in ADMIN.values())
    tenants = sorted(n for n in names if TENANT.fullmatch(n))
    other = sorted(n for n in names if n not in admin and n not in tenants)
    by_workload: dict[str, int] = {}
    for role in tenants:
        workload = role.rsplit("_", 1)[1]
        by_workload[workload] = by_workload.get(workload, 0) + 1
    sessions = peer_psql(
        t,
        "SELECT CASE WHEN usename ~ '^pt_' THEN 'tenant' ELSE usename END, "
        "coalesce(nullif(application_name, ''), '-'), count(*) FROM pg_stat_activity "
        "WHERE usename IS NOT NULL AND pid <> pg_backend_pid() GROUP BY 1, 2 ORDER BY 1, 2",
    )
    return {
        "administrative_logins": admin,
        "administrative_logins_missing": sorted(set(ADMIN.values()) - set(admin)),
        "tenant_logins": len(tenants),
        "tenant_logins_by_workload": dict(sorted(by_workload.items())),
        "other_logins_not_rotated": other,
        "active_sessions": [line.split("|") for line in sessions.splitlines() if line],
        "secret_files": sorted(ADMIN),
        "_tenants": tenants,
    }


def databases(t: Target) -> list[str]:
    return peer_psql(
        t, "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY 1"
    ).split()


def catalog_snapshot(t: Target) -> dict[str, Any]:
    """Digests of everything a rotation must NOT change: role attributes (except the password),
    memberships, database privileges, and per database the schema and its privileges."""
    roles = peer_psql(
        t,
        "SELECT md5(coalesce(string_agg(concat_ws('|', rolname, rolsuper, rolinherit, "
        "rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit, "
        "rolvaliduntil, array_to_string(rolconfig, ',')), E'\\n' ORDER BY rolname), '')) "
        "FROM pg_roles",
    ).strip()
    members = peer_psql(
        t,
        "SELECT md5(coalesce(string_agg(concat_ws('|', roleid::regrole, member::regrole, "
        "admin_option, inherit_option, set_option), E'\\n' ORDER BY 1), '')) "
        "FROM pg_auth_members",
    ).strip()
    datacl = peer_psql(
        t,
        "SELECT md5(coalesce(string_agg(concat_ws('|', datname, datacl::text), E'\\n' "
        "ORDER BY datname), '')) FROM pg_database",
    ).strip()
    schema: dict[str, str] = {}
    for database in databases(t):
        schema[database] = peer_psql(
            t,
            "SELECT md5(coalesce((SELECT string_agg(concat_ws('|', nspname, nspacl::text), "
            "E'\\n' ORDER BY nspname) FROM pg_namespace), '') || coalesce((SELECT "
            "string_agg(concat_ws('|', n.nspname, c.relname, c.relkind, c.relacl::text, "
            "c.relrowsecurity, c.relforcerowsecurity), E'\\n' ORDER BY n.nspname, c.relname) "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace), '') || "
            "coalesce((SELECT string_agg(concat_ws('|', a.attrelid::regclass, a.attname, "
            "a.atttypid, a.attacl::text), E'\\n' ORDER BY a.attrelid::regclass::text, a.attnum) "
            "FROM pg_attribute a WHERE a.attnum > 0 AND NOT a.attisdropped), '') || "
            "coalesce((SELECT string_agg(concat_ws('|', polrelid::regclass, polname, polcmd, "
            "polroles::text, pg_get_expr(polqual, polrelid), "
            "pg_get_expr(polwithcheck, polrelid)), E'\\n' ORDER BY 1, 2) FROM pg_policy), ''))",
            database,
        ).strip()
    return {"roles": roles, "memberships": members, "database_privileges": datacl, "schema": schema}


def verifier_digests(t: Target) -> dict[str, str]:
    """Per-login digest of the stored verifier, IN MEMORY ONLY: shows which verifiers
    changed, never what they are. Never written to evidence."""
    rows = peer_psql(
        t,
        "SELECT rolname, md5(coalesce(rolpassword, '')) FROM pg_authid WHERE rolcanlogin "
        "ORDER BY 1",
    )
    return dict(line.split("|", 1) for line in rows.splitlines() if line)


# --- secret files and staging ----------------------------------------------------------


def read_files(t: Target) -> dict[str, str]:
    return {name: (t.secrets / name).read_text(encoding="utf-8").strip() for name in ADMIN}


def write_in_place(path: Path, value: str) -> None:
    inode = path.stat().st_ino
    with path.open("r+", encoding="ascii") as handle:
        handle.seek(0)
        handle.write(value)
        handle.truncate()
        handle.flush()
        os.fsync(handle.fileno())
    if path.stat().st_ino != inode:
        raise RuntimeError(f"{path.name}: inode changed")


def pending_dir(t: Target) -> Path:
    return t.secrets / PENDING


def write_pending(t: Target, values: dict[str, str]) -> None:
    folder = pending_dir(t)
    folder.mkdir(mode=0o700)
    for name, value in values.items():
        path = folder / name
        with path.open("x", encoding="ascii") as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o600)
    (folder / "STAGED").write_text(datetime.now(UTC).isoformat(), encoding="ascii")


def read_pending(t: Target) -> dict[str, str] | None:
    folder = pending_dir(t)
    if not folder.is_dir():
        return None
    if not (folder / "STAGED").is_file() or not all((folder / n).is_file() for n in ADMIN):
        raise RuntimeError("incomplete staging directory: inspect it, then resolve manually")
    return {name: (folder / name).read_text(encoding="ascii").strip() for name in ADMIN}


def clear_pending(t: Target) -> None:
    folder = pending_dir(t)
    for path in folder.iterdir():
        path.unlink()
    folder.rmdir()


def terminate_sessions(t: Target, roles: list[str]) -> int:
    safe = [r for r in roles if r in ADMIN.values() or TENANT.fullmatch(r)]
    if not safe:
        return 0
    array = "ARRAY[" + ",".join(f"'{r}'" for r in safe) + "]::name[]"
    ended = peer_psql(
        t,
        "SELECT count(*) FILTER (WHERE pg_terminate_backend(pid)) FROM pg_stat_activity "
        f"WHERE usename = ANY({array}) AND pid <> pg_backend_pid()",
    )
    return int(ended.strip() or 0)


def database_now(t: Target) -> str:
    return peer_psql(t, "SELECT clock_timestamp()").strip()


def remaining_sessions(t: Target, roles: list[str], started_before: str) -> int:
    """Sessions of rotated roles that began BEFORE the termination step, i.e. sessions that
    could have been opened with an old credential. Sessions opened afterwards (the container
    health check, a service reconnecting) can only have used a NEW credential."""
    safe = [r for r in roles if r in ADMIN.values() or TENANT.fullmatch(r)]
    if not safe or not re.fullmatch(r"[0-9: .+-]{19,40}", started_before):
        return 0 if not safe else -1
    array = "ARRAY[" + ",".join(f"'{r}'" for r in safe) + "]::name[]"
    return int(
        peer_psql(
            t,
            f"SELECT count(*) FROM pg_stat_activity WHERE usename = ANY({array}) "
            f"AND pid <> pg_backend_pid() AND backend_start <= '{started_before}'::timestamptz",
        ).strip()
        or 0
    )


# --- the rotation -----------------------------------------------------------------------


def statements(new: dict[str, str], tenants: list[str]) -> list[str]:
    out = [f"ALTER ROLE {ADMIN[n]} PASSWORD '{scram_verifier(new[n])}';" for n in ADMIN]
    out += [
        f"ALTER ROLE {role} PASSWORD '{scram_verifier(derived(new['pg_provisioner'], role))}';"
        for role in tenants
    ]
    return out


async def complete(t: Target, new: dict[str, str], rotated: list[str], ev: dict[str, Any]) -> None:
    """Steps 4-6 (idempotent): files from the staged values, sessions ended, staging cleared."""
    for index, name in enumerate(ADMIN):
        write_in_place(t.secrets / name, new[name])
        if index == 0:
            check_fail(t, "mid_files")
    check_fail(t, "after_files")
    ev["secret_files_rewritten_in_place"] = sorted(ADMIN)
    ev["termination_instant"] = database_now(t)
    ev["sessions_terminated"] = terminate_sessions(t, rotated)
    clear_pending(t)
    ev["staging_cleared"] = not pending_dir(t).exists()


async def verify(
    t: Target, new: dict[str, str], old: dict[str, str] | None, rotated: list[str],
    ev: dict[str, Any],
) -> bool:  # fmt: skip
    ev["after_new_credentials"] = {ADMIN[n]: await authenticates(t, ADMIN[n], new[n]) for n in ADMIN}
    checks = [all(ev["after_new_credentials"].values())]
    if old is not None:
        ev["after_old_credentials"] = {
            ADMIN[n]: await authenticates(t, ADMIN[n], old[n]) for n in ADMIN
        }
        checks.append(not any(ev["after_old_credentials"].values()))
    tenants = [r for r in rotated if TENANT.fullmatch(r)]
    sample = tenants[:: max(1, len(tenants) // 10)]
    ev["tenant_sample_size"] = len(sample)
    ev["tenant_sample_new_authenticates"] = all(
        [await authenticates(t, r, derived(new["pg_provisioner"], r)) for r in sample]
    )
    checks.append(ev["tenant_sample_new_authenticates"])
    if old is not None:
        ev["tenant_sample_old_refused"] = not any(
            [await authenticates(t, r, derived(old["pg_provisioner"], r)) for r in sample]
        )
        checks.append(ev["tenant_sample_old_refused"])
    if t.devact_database and t.devact_database in databases(t):
        devact = [role_for(x, w) for x in DEVACT_TENANTS for w in ("runtime", "factory", "decider")]
        ev["devact_new_authenticates"] = all(
            [await authenticates(t, r, derived(new["pg_provisioner"], r), t.devact_database)
             for r in devact]
        )  # fmt: skip
        checks.append(ev["devact_new_authenticates"])
    ev["old_sessions_of_rotated_roles_remaining"] = remaining_sessions(
        t, rotated, ev["termination_instant"]
    )
    checks.append(ev["old_sessions_of_rotated_roles_remaining"] == 0)
    ev["container_health_check_with_mounted_secret"] = run_healthcheck(t)
    checks.append(ev["container_health_check_with_mounted_secret"])
    if t.restart:
        subprocess.run(["docker", "restart", t.container], check=True, capture_output=True,
                       timeout=180)  # fmt: skip
        for _ in range(90):
            if health(t) == "healthy":
                break
            await asyncio.sleep(2)
        ev["health_after_restart"] = health(t)
        ev["after_restart_new_bootstrap"] = await authenticates(t, "postgres", new["pg_bootstrap"])
        checks += [ev["health_after_restart"] == "healthy", ev["after_restart_new_bootstrap"]]
    return all(checks)


async def rotate(t: Target, ev: dict[str, Any]) -> bool:
    if peer_psql(t, "SELECT current_user").strip() != "postgres":
        raise RuntimeError("peer recovery path unavailable")
    ev["recovery_path"] = "local peer authentication as OS user postgres: verified"
    if pending_dir(t).exists():
        raise RuntimeError("a staged rotation exists: run --recover first")
    old = read_files(t)
    for value in old.values():
        register_secret(value)
    ev["before_old_credentials"] = {
        ADMIN[n]: await authenticates(t, ADMIN[n], old[n]) for n in ADMIN
    }
    if not all(ev["before_old_credentials"].values()):
        raise RuntimeError("an administrative login does not authenticate before rotation")
    scope = inventory(t)
    tenants = scope.pop("_tenants")
    ev["scope"] = scope
    rotated = sorted(ADMIN.values()) + tenants
    snapshot = catalog_snapshot(t)
    verifiers = verifier_digests(t)
    new = {name: secrets.token_urlsafe(32) for name in ADMIN}
    for value in new.values():
        register_secret(value)
    write_pending(t, new)
    check_fail(t, "after_pending")
    sql = statements(new, tenants)
    if t.fail_at == "in_transaction":  # an error inside the transaction: it must roll back
        sql.append("SELECT panasa_rotation_injected_failure();")
    peer_psql(t, "BEGIN;\n" + "\n".join(sql) + "\nCOMMIT;\n")
    ev["committed"] = {"administrative_logins": len(ADMIN), "tenant_logins": len(tenants),
                       "method": "SCRAM-SHA-256 verifiers, peer psql stdin, one transaction"}  # fmt: skip
    check_fail(t, "after_commit")
    await complete(t, new, rotated, ev)
    changed = {r for r, d in verifier_digests(t).items() if verifiers.get(r) != d}
    ev["verifiers_changed_exactly_in_scope"] = changed == set(rotated)
    ev["catalog_unchanged"] = catalog_snapshot(t) == snapshot
    ok = await verify(t, new, old, rotated, ev)
    return ok and ev["verifiers_changed_exactly_in_scope"] and ev["catalog_unchanged"]


async def recover(t: Target, ev: dict[str, Any]) -> bool:
    staged = read_pending(t)
    if staged is None:
        ev["recovery"] = "nothing staged: no rotation in progress"
        return True
    for value in staged.values():
        register_secret(value)
    current = read_files(t)
    for value in current.values():
        register_secret(value)
    tenants = [n for n in logins(t) if TENANT.fullmatch(n)]
    rotated = sorted(ADMIN.values()) + tenants
    if await authenticates(t, "postgres", staged["pg_bootstrap"]):
        ev["recovery"] = "the transaction had committed: completing files, sessions, staging"
        await complete(t, staged, rotated, ev)
        return await verify(t, staged, None, rotated, ev)
    if await authenticates(t, "postgres", current["pg_bootstrap"]):
        clear_pending(t)
        ev["recovery"] = "the transaction never committed: staging discarded, nothing changed"
        ev["current_credentials_authenticate"] = {
            ADMIN[n]: await authenticates(t, ADMIN[n], current[n]) for n in ADMIN
        }
        return all(ev["current_credentials_authenticate"].values())
    ev["recovery"] = "neither credential set authenticates: resolve over the peer path"
    return False


async def dry_run(t: Target, ev: dict[str, Any]) -> bool:
    ev["recovery_path_ok"] = peer_psql(t, "SELECT current_user").strip() == "postgres"
    ev["staged_rotation_present"] = pending_dir(t).exists()
    current = read_files(t)
    for value in current.values():
        register_secret(value)
    ev["current_credentials_authenticate"] = {
        ADMIN[n]: await authenticates(t, ADMIN[n], current[n]) for n in ADMIN
    }
    scope = inventory(t)
    scope.pop("_tenants")
    ev["scope"] = scope
    ev["catalog_digests"] = catalog_snapshot(t)
    return ev["recovery_path_ok"] and all(ev["current_credentials_authenticate"].values())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--execute", action="store_true", help="rotate (default: dry run)")
    parser.add_argument("--recover", action="store_true", help="resolve a staged rotation")
    parser.add_argument("--approval-ref", help="required to rotate the persistent cluster")
    parser.add_argument("--container", default=PERSISTENT_CONTAINER)
    parser.add_argument("--port", type=int, default=int(os.environ.get("PANASA_PG_PORT", "55432")))
    parser.add_argument("--secrets-dir", type=Path, default=LOCAL / "secrets")
    parser.add_argument("--devact-database", default="panasa_devact_0019")
    parser.add_argument("--no-restart", action="store_true")
    parser.add_argument("--fail-at", choices=STAGES, help="rehearsal only: simulate a crash")
    parser.add_argument(
        "--evidence", type=Path,
        default=REPO / "docs/architecture/evidence/d16c_db/secret_rotation/rotation.json",
    )  # fmt: skip
    args = parser.parse_args()
    persistent = args.container == PERSISTENT_CONTAINER
    if args.fail_at and persistent:
        parser.error("--fail-at is refused against the persistent cluster")
    if args.execute and persistent and not args.approval_ref:
        parser.error("rotating the persistent cluster needs --approval-ref")
    if args.execute and args.recover:
        parser.error("--execute and --recover are exclusive")
    t = Target(
        container=args.container, port=args.port, secrets=args.secrets_dir.resolve(),
        evidence=args.evidence, devact_database=args.devact_database or None,
        restart=not args.no_restart, fail_at=args.fail_at,
    )  # fmt: skip
    mode = "execute" if args.execute else "recover" if args.recover else "dry-run"
    ev: dict[str, Any] = {
        "mode": mode, "cluster": t.container, "persistent_cluster": persistent,
        "approval_ref": args.approval_ref, "fail_at": t.fail_at,
        "started_at": datetime.now(UTC).isoformat(),
    }  # fmt: skip
    ok = False
    try:
        if mode == "execute":
            ok = asyncio.run(rotate(t, ev))
        elif mode == "recover":
            ok = asyncio.run(recover(t, ev))
        else:
            ok = asyncio.run(dry_run(t, ev))
    except InjectedInterruption as stage:
        ev["interrupted_at"] = str(stage)
    except Exception as failed:  # noqa: BLE001 - recorded, scrubbed, exit non-zero
        ev["error"] = scrub_text(f"{type(failed).__name__}: {failed}")[:300]
    ev["result"] = "PASS" if ok else ("INTERRUPTED" if "interrupted_at" in ev else "FAIL")
    ev["secret_values_recorded"] = False
    ev["finished_at"] = datetime.now(UTC).isoformat()
    text = scrub_text(json.dumps(ev, indent=2, sort_keys=True)) + "\n"
    t.evidence.parent.mkdir(parents=True, exist_ok=True)
    t.evidence.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if ok else (3 if "interrupted_at" in ev else 1)


if __name__ == "__main__":
    sys.exit(main())
