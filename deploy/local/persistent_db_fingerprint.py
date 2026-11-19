"""READ-ONLY fingerprint of the local persistent PostgreSQL databases (evidence tool).

Lists every non-template database in the local container and, for each, the applied
migration count and highest version, the number of user tables, the total row count and a
SHA-256 over every user table's rows (tables and rows in a fixed order). Nothing is written.
Used before and after a gate to show the persistent development databases are unchanged.

    python deploy/local/persistent_db_fingerprint.py [container]   (default panasa-local-postgres-1)
"""

import hashlib
import subprocess
import sys

CONTAINER = sys.argv[1] if len(sys.argv) > 1 else "panasa-local-postgres-1"


def psql(database: str, sql: str) -> list[str]:
    result = subprocess.run(  # noqa: S603 - fixed argv, read-only query
        ["docker", "exec", "-u", "postgres", CONTAINER, "psql", "-At", "-d", database, "-c", sql],
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )
    return [line for line in result.stdout.splitlines() if line != ""]


def main() -> int:
    databases = psql(
        "postgres", "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY 1"
    )
    print(f"databases: {databases}")
    for database in databases:
        if database == "postgres":
            continue
        tables = psql(
            database,
            "SELECT quote_ident(table_schema) || '.' || quote_ident(table_name) FROM "
            "information_schema.tables WHERE table_type = 'BASE TABLE' AND table_schema NOT IN "
            "('pg_catalog', 'information_schema') ORDER BY 1",
        )
        digest = hashlib.sha256()
        rows = 0
        for table in tables:
            lines = psql(database, f"SELECT t::text FROM {table} t ORDER BY 1")
            rows += len(lines)
            digest.update(table.encode() + b"\0")
            for line in lines:
                digest.update(line.encode() + b"\n")
        migrations = "0 (last=None)"
        if any(t.endswith(".schema_migrations") for t in tables):
            table = next(t for t in tables if t.endswith(".schema_migrations"))
            count, last = psql(database, f"SELECT count(*), max(version) FROM {table}")[0].split("|")
            migrations = f"{count} (last={last or None})"
        print(
            f"{database}: migrations={migrations} tables={len(tables)} rows={rows} "
            f"fingerprint={digest.hexdigest()}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
