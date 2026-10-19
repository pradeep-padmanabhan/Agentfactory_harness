"""``panasa-db``: the one-shot migration job and schema checks.

Reads ``PANASA_DB_*`` (see ``settings``); run ``migrate`` with the MIGRATION role only.
Output is ids and versions only; never connection strings or secrets.
"""

import argparse
import asyncio
import sys

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import MigrationError, bundled, migrate, verify_schema
from panasa_providers_postgres.settings import DatabaseSettings, DatabaseSettingsError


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
    parser.add_argument("command", choices=("migrate", "verify", "status"))
    args = parser.parse_args()
    try:
        code = asyncio.run(_run(args.command))
    except (DatabaseSettingsError, MigrationError) as error:
        print(f"error: {error}", file=sys.stderr)
        code = 2
    sys.exit(code)


if __name__ == "__main__":
    main()
