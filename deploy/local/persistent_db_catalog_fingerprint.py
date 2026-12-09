"""READ-ONLY catalog fingerprint of a local PostgreSQL container (evidence tool, P2-R1).

Complements ``persistent_db_fingerprint.py`` (data) with the parts it does not cover:

* ``roles``: ``pg_dumpall --roles-only --no-role-passwords`` (roles, attributes, memberships,
  role settings);
* ``credentials``: SHA-256 over the stored password verifiers (``pg_authid.rolpassword``,
  ordered by role). Only the digest is printed, never a verifier. An unchanged digest means
  no password was changed;
* per database ``schema``: ``pg_dump --schema-only`` (tables, functions, triggers, policies,
  grants/ACLs, default privileges), with the dump header comments removed;
* per database ``privileges``: the ``GRANT``/``REVOKE``/``ALTER DEFAULT PRIVILEGES`` lines of
  that dump alone, so a privilege change is distinguishable from another schema change.

Same mechanism as the data fingerprint: ``docker exec -u postgres <container>`` over the local
peer-authenticated socket. It only runs ``pg_dump``, ``pg_dumpall`` and ``SELECT``; nothing is
written and no credential file is read.

    python deploy/local/persistent_db_catalog_fingerprint.py [container]
"""

import hashlib
import subprocess
import sys

CONTAINER = sys.argv[1] if len(sys.argv) > 1 else "panasa-local-postgres-1"


def run(*argv: str) -> str:
    result = subprocess.run(  # noqa: S603 - fixed argv, read-only tools
        ["docker", "exec", "-u", "postgres", CONTAINER, *argv],
        capture_output=True,
        text=True,
        check=True,
        timeout=600,
    )
    return result.stdout


def stable(dump: str) -> list[str]:
    """Drop comment and blank lines (the header carries tool versions and timestamps) and
    the random per-run ``\\restrict`` / ``\\unrestrict`` key lines of recent pg_dump."""
    return [
        line
        for line in dump.splitlines()
        if line
        and not line.startswith("--")
        and not line.startswith(("\\restrict", "\\unrestrict"))
    ]


def digest(lines: list[str]) -> str:
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def main() -> int:
    roles = stable(run("pg_dumpall", "--roles-only", "--no-role-passwords"))
    print(f"roles: lines={len(roles)} sha256={digest(roles)}")
    verifiers = run(
        "psql",
        "-At",
        "-d",
        "postgres",
        "-c",
        "SELECT rolname || ':' || coalesce(rolpassword, '') FROM pg_authid ORDER BY rolname",
    ).splitlines()
    print(f"credentials: roles={len(verifiers)} sha256={digest(verifiers)}")
    members = run(
        "psql",
        "-At",
        "-d",
        "postgres",
        "-c",
        "SELECT r.rolname || '>' || m.rolname || ':' || a.admin_option || a.inherit_option "
        "|| a.set_option FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid "
        "JOIN pg_roles m ON m.oid = a.member ORDER BY 1",
    ).splitlines()
    print(f"memberships: count={len(members)} sha256={digest(members)}")
    databases = run(
        "psql",
        "-At",
        "-d",
        "postgres",
        "-c",
        "SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY 1",
    ).split()
    for database in databases:
        schema = stable(run("pg_dump", "--schema-only", "-d", database))
        privileges = [
            line
            for line in schema
            if line.startswith(("GRANT ", "REVOKE ", "ALTER DEFAULT PRIVILEGES"))
        ]
        datacl = run(
            "psql",
            "-At",
            "-d",
            "postgres",
            "-c",
            f"SELECT coalesce(datacl::text, '') FROM pg_database WHERE datname = '{database}'",
        ).strip()
        print(
            f"{database}: schema lines={len(schema)} sha256={digest(schema)} "
            f"privileges lines={len(privileges)} sha256={digest(privileges)} "
            f"datacl sha256={hashlib.sha256(datacl.encode()).hexdigest()}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
