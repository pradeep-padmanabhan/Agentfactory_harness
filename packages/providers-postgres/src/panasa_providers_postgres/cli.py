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

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import MigrationError, bundled, migrate, verify_schema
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


async def _run(command: str) -> int:
    settings = DatabaseSettings.from_env()
    connection = await connect(settings, application_name=f"panasa-db-{command}")
    try:
        if command == "migrate":
            applied = await migrate(connection)
            version = await verify_schema(connection)
            print(f"applied={applied} schema_version={version:04d}")
        elif command == "verify":
            print(f"schema_version={await verify_schema(connection):04d} ok")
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


def main() -> None:
    parser = argparse.ArgumentParser(prog="panasa-db")
    parser.add_argument("command", choices=("migrate", "verify", "status", "provision-tenant"))
    parser.add_argument("--tenant", help="provision-tenant: the tenant id")
    parser.add_argument("--credentials-dir", type=Path, help="provision-tenant: output folder")
    args = parser.parse_args()
    try:
        if args.command == "provision-tenant":
            if not args.tenant or args.credentials_dir is None:
                parser.error("provision-tenant needs --tenant and --credentials-dir")
            code = asyncio.run(_provision(args.tenant, args.credentials_dir))
        else:
            code = asyncio.run(_run(args.command))
    except (DatabaseSettingsError, MigrationError) as error:
        print(f"error: {error}", file=sys.stderr)
        code = 2
    sys.exit(code)


if __name__ == "__main__":
    main()
