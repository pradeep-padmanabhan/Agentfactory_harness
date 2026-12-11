"""``panasa-db``: the one-shot migration job and schema checks.

Reads ``PANASA_DB_*`` (see ``settings``); run ``migrate`` with the MIGRATION role only.
Output is ids and versions only; never connection strings or secrets.
"""

import argparse
import asyncio
import contextlib
import os
import sys
from pathlib import Path

import asyncpg

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import (
    GATED,
    MigrationError,
    bundled,
    migrate,
    verify_schema,
)
from panasa_providers_postgres.settings import DatabaseSettings, DatabaseSettingsError
from panasa_providers_postgres.tenancy import Workload, provision


async def _provision(tenant: str, credentials_dir: Path) -> int:
    """Tenant onboarding (run with the PROVISIONER role): creates and binds the tenant's
    runtime and Factory roles and writes their passwords to ``<dir>/<tenant>/{runtime,factory}``
    (owner-only files). In a VPC the same values go to the secret manager instead."""
    connection = await connect(DatabaseSettings.from_env(), application_name="panasa-db-tenant")
    try:
        folder = credentials_dir / tenant
        folder.mkdir(parents=True, exist_ok=True)
        workloads: tuple[Workload, ...] = ("runtime", "factory")
        for workload in workloads:
            path = folder / workload
            existing = path.read_text(encoding="utf-8").strip() if path.is_file() else None
            credential = await provision(connection, tenant, workload, password=existing)
            path.write_text(credential.password, encoding="utf-8")
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
            print(f"tenant={tenant} workload={workload} role={credential.role}")
    finally:
        await connection.close()
    return 0


async def _run(command: str, activate: tuple[str, ...] = ()) -> int:
    settings = DatabaseSettings.from_env()
    connection = await connect(settings, application_name=f"panasa-db-{command}")
    try:
        if command == "migrate":
            applied = await migrate(connection, activate=activate)
            version = await verify_schema(connection)
            print(f"applied={applied} schema_version={version:04d}")
            await _report_gates(connection)
        elif command == "verify":
            version = await verify_schema(connection)
            print(f"schema_version={version:04d} ok")
            await _report_gates(connection)
        else:
            rows = await connection.fetch(
                "SELECT version, name, applied_at FROM panasa.schema_migrations ORDER BY version"
            )
            for row in rows:
                print(f"{row['version']:04d} {row['name']} {row['applied_at'].isoformat()}")
            print(f"release_version={len(bundled()):04d}")
    finally:
        await connection.close()
    return 0


async def _report_gates(connection: asyncpg.Connection) -> None:
    rows = await connection.fetch("SELECT version FROM panasa.schema_migrations")
    applied = {int(row["version"]) for row in rows}
    for number, (name, _) in sorted(GATED.items()):
        state = "activated" if number in applied else "NOT activated"
        print(f"gated {number:04d}_{name}: {state}")


SECURITY_COMMANDS = (
    "register-key",
    "revoke-key",
    "set-enforcement",
    "security-status",
    "readiness",
)
NOT_READY = 4  # readiness: some tenant has no valid Decision Authority path
UNRESOLVED_WITHOUT_VERSION = 5  # backfill-assess: open items no one can ever resolve
DRAIN_REQUIRED = 6  # checkpoint-readiness: unfinished runs without a payload MAC (Gap 1)


async def _security(command: str, args: argparse.Namespace) -> int:
    """Security administration (D16-C D-B / K-2a): run as the SECURITY-ADMINISTRATION login
    (``PANASA_DB_USER=panasa_secadmin_login``), never a service. Each command calls exactly
    one ``panasa`` function; the database records who did it and refuses anything else."""
    connection = await connect(DatabaseSettings.from_env(), application_name="panasa-db-security")
    connection.add_log_listener(lambda _c, message: print(f"database: {message}"))
    try:
        if command == "register-key":
            await connection.execute(
                "SELECT panasa.register_signing_key($1, $2)", args.issuer, args.kid
            )
            print(f"registered issuer={args.issuer} kid={args.kid}")
        elif command == "revoke-key":
            await connection.execute(
                "SELECT panasa.revoke_signing_key($1, $2, $3)", args.issuer, args.kid, args.reason
            )
            print(f"revoked issuer={args.issuer} kid={args.kid}")
        elif command == "set-enforcement":
            await connection.execute(
                "SELECT panasa.set_decision_enforcement($1, $2, $3)",
                args.tenant,
                args.state,
                args.reason,
            )
            print(f"tenant={args.tenant} enforcement={args.state}")
        elif command == "readiness":
            return await _readiness(connection)
        else:
            for row in await connection.fetch(
                "SELECT issuer, key_id, status FROM panasa.operator_signing_keys ORDER BY 1, 2"
            ):
                print(f"key issuer={row['issuer']} kid={row['key_id']} status={row['status']}")
            for row in await connection.fetch(
                "SELECT tenant_id, state FROM panasa.decision_enforcement ORDER BY 1"
            ):
                print(f"tenant={row['tenant_id']} enforcement={row['state']}")
    finally:
        await connection.close()
    return 0


async def _readiness(connection: asyncpg.Connection) -> int:
    """The global contract's precondition (migration 0018's ``decision_authority_readiness``,
    the SAME function 0019 checks), per tenant, from database facts and database time only.
    Exit 0 only when every tenant is ready AND an operator signing key is active; otherwise
    ``NOT_READY``. Read-only: it never applies anything."""
    rows = await connection.fetch(
        "SELECT tenant_id, enforcement, decider_login_usable, heartbeat_age, ready, reason "
        "FROM panasa.decision_authority_readiness()"
    )
    for row in rows:
        age = row["heartbeat_age"]
        seconds = "none" if age is None else str(int(age.total_seconds()))
        verdict = "ready" if row["ready"] else f"NOT READY ({row['reason']})"
        print(
            f"tenant={row['tenant_id']} enforcement={row['enforcement']} "
            f"decider_login_usable={str(row['decider_login_usable']).lower()} "
            f"heartbeat_age_s={seconds} {verdict}"
        )
    active_key = await connection.fetchval(
        "SELECT EXISTS (SELECT 1 FROM panasa.operator_signing_keys WHERE status = 'active')"
    )
    print(f"active_signing_key={str(active_key).lower()}")
    # exactly the migration's precondition: every tenant ready (vacuously, with none yet)
    # and an active signing key
    ready = all(r["ready"] for r in rows) and bool(active_key)
    print(f"tenants={len(rows)} not_ready={sum(not r['ready'] for r in rows)}")
    print("contract_precondition=" + ("met" if ready else "NOT MET"))
    return 0 if ready else NOT_READY


async def _backfill_assess(tenant: str) -> int:
    """READ-ONLY classification of the tenant's reconciliation items without a recorded
    agent version (``backfill_assessment``), as JSON. Run with the tenant's FACTORY login.
    Writes nothing. Exit ``UNRESOLVED_WITHOUT_VERSION`` when any such item is still open:
    the 0019 activation pre-check."""
    import json

    from panasa_providers_postgres.backfill_assessment import assess_tenant

    connection = await connect(DatabaseSettings.from_env(), application_name="panasa-db-assess")
    try:
        report = await assess_tenant(connection, tenant)
    finally:
        await connection.close()
    print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    return UNRESOLVED_WITHOUT_VERSION if report.unresolved_without_version else 0


async def _checkpoint_readiness(tenant: str) -> int:
    """P2-R1 SEC-F03 Gap 1, READ-ONLY: the tenant's unfinished runs whose checkpoint carries
    no payload MAC (refused after the upgrade as ``checkpoint_integrity_unverified_legacy``),
    as JSON. Run with the tenant's RUNTIME login. Writes nothing. Exit ``DRAIN_REQUIRED``
    while any such run exists."""
    import json

    from panasa_providers_postgres.checkpoint_readiness import assess_checkpoints

    connection = await connect(DatabaseSettings.from_env(), application_name="panasa-db-ckpt")
    try:
        report = await assess_checkpoints(connection, tenant)
    finally:
        await connection.close()
    print(json.dumps(report.as_dict(), indent=2, sort_keys=True))
    return DRAIN_REQUIRED if report.unverified_legacy_runs else 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="panasa-db")
    parser.add_argument(
        "command",
        choices=(
            "migrate",
            "verify",
            "status",
            "provision-tenant",
            "backfill-assess",
            "checkpoint-readiness",
            *SECURITY_COMMANDS,
        ),
    )
    parser.add_argument(
        "--activate",
        action="append",
        default=[],
        metavar="NAME",
        help="migrate: also apply this GATED migration (e.g. decision_authority_contract); "
        "never implied by a routine run",
    )
    parser.add_argument(
        "--tenant", help="provision-tenant / backfill-assess / checkpoint-readiness: the tenant id"
    )
    parser.add_argument("--credentials-dir", type=Path, help="provision-tenant: output folder")
    parser.add_argument("--issuer", help="register-key / revoke-key: the key's issuer")
    parser.add_argument("--kid", help="register-key / revoke-key: the key id")
    parser.add_argument("--reason", help="revoke-key / set-enforcement: why (10-500 chars)")
    parser.add_argument(
        "--state",
        choices=("authority_enabled", "authority_enforced", "runtime_recorded"),
        help="set-enforcement: the target state",
    )
    args = parser.parse_args()
    try:
        if args.command == "provision-tenant":
            if not args.tenant or args.credentials_dir is None:
                parser.error("provision-tenant needs --tenant and --credentials-dir")
            code = asyncio.run(_provision(args.tenant, args.credentials_dir))
        elif args.command == "backfill-assess":
            if not args.tenant:
                parser.error("backfill-assess needs --tenant")
            code = asyncio.run(_backfill_assess(args.tenant))
        elif args.command == "checkpoint-readiness":
            if not args.tenant:
                parser.error("checkpoint-readiness needs --tenant")
            code = asyncio.run(_checkpoint_readiness(args.tenant))
        elif args.command in SECURITY_COMMANDS:
            needed = {
                "register-key": ("issuer", "kid"),
                "revoke-key": ("issuer", "kid", "reason"),
                "set-enforcement": ("tenant", "state", "reason"),
                "security-status": (),
                "readiness": (),
            }[args.command]
            missing = [f"--{name}" for name in needed if not getattr(args, name)]
            if missing:
                parser.error(f"{args.command} needs {' '.join(missing)}")
            code = asyncio.run(_security(args.command, args))
        else:
            if args.activate and args.command != "migrate":
                parser.error("--activate is only for migrate")
            code = asyncio.run(_run(args.command, tuple(args.activate)))
    except asyncpg.PostgresError as error:  # a refusal by the database, shown as such
        print(f"refused: {error}", file=sys.stderr)
        code = 3
    except (DatabaseSettingsError, MigrationError) as error:
        print(f"error: {error}", file=sys.stderr)
        code = 2
    sys.exit(code)


if __name__ == "__main__":
    main()
