"""READ-ONLY: are the roles, memberships and privileges reviewed before the B7 rotation unchanged?

Recomputes the rotation script's own catalog digests (``rotate_local_secrets.catalog_snapshot``,
same SQL) on the current cluster, with ONE difference for the cluster-wide role and membership
digests: tenant logins that are not in the pre-rotation inventory
(``../role_inventory_before_rotation.txt``) are excluded. Those are test tenants that gate runs
created after the rotation. Every other digest is compared unfiltered. The baseline is
``../rotation_execution/dry_run_before.json``.

Prints digests, counts and PASS/FAIL only; never a value, a hash of a value, or a role name.

    (from packages/providers-postgres) .venv/Scripts/python.exe -I <this file>
"""

import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
B7 = HERE.parent
CONTAINER = "panasa-local-postgres-1"
TENANT = re.compile(r"pt_[0-9a-f]{20}_[a-z_]+")


def psql(sql: str, database: str = "panasa") -> str:
    done = subprocess.run(  # noqa: S603, S607 - fixed argv; SQL on stdin
        ["docker", "exec", "-i", "-u", "postgres", CONTAINER, "psql", "-X", "-q", "-At",
         "-v", "ON_ERROR_STOP=1", "-d", database],
        input=sql, capture_output=True, text=True, timeout=600, check=True,
    )  # fmt: skip
    return done.stdout.strip()


def main() -> int:
    baseline = json.loads((B7 / "rotation_execution/dry_run_before.json").read_text())["catalog_digests"]
    pre = {
        line.strip()
        for line in (B7 / "role_inventory_before_rotation.txt").read_text().splitlines()
        if TENANT.fullmatch(line.strip())
    }
    now = {r for r in psql("SELECT rolname FROM pg_roles ORDER BY 1").split() if TENANT.fullmatch(r)}
    added = sorted(now - pre)
    missing = pre - now
    excluded = ",".join(f"'{r}'" for r in added) or "''"  # names match the strict pattern above

    roles = psql(
        "SELECT md5(coalesce(string_agg(concat_ws('|', rolname, rolsuper, rolinherit, "
        "rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit, "
        "rolvaliduntil, array_to_string(rolconfig, ',')), E'\\n' ORDER BY rolname), '')) "
        f"FROM pg_roles WHERE rolname NOT IN ({excluded})"
    )
    members = psql(
        "SELECT md5(coalesce(string_agg(concat_ws('|', roleid::regrole, member::regrole, "
        "admin_option, inherit_option, set_option), E'\\n' ORDER BY 1), '')) "
        f"FROM pg_auth_members WHERE roleid::regrole::text NOT IN ({excluded}) "
        f"AND member::regrole::text NOT IN ({excluded})"
    )
    datacl = psql(
        "SELECT md5(coalesce(string_agg(concat_ws('|', datname, datacl::text), E'\\n' "
        "ORDER BY datname), '')) FROM pg_database"
    )
    added_grants = psql(
        "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member "
        f"WHERE r.rolname IN ({excluded})"
    )

    rows = [
        ("pre-rotation tenant logins", str(len(pre)), ""),
        ("pre-rotation tenant logins missing now", str(len(missing)), "PASS" if not missing else "FAIL"),
        ("tenant logins added after the rotation (excluded below)", str(len(added)), ""),
        ("memberships of the added logins (excluded below)", added_grants, ""),
    ]
    results = [not missing]
    for name, current, base in [
        ("roles (existing roles)", roles, baseline["roles"]),
        ("memberships (existing roles)", members, baseline["memberships"]),
        ("database privileges", datacl, baseline["database_privileges"]),
    ]:
        ok = current == base
        results.append(ok)
        rows.append((name, f"{current} vs baseline {base}", "PASS" if ok else "FAIL"))
    for name in ("panasa", "panasa_devact_0019"):
        ok = baseline["schema"].get(name) is not None
        current = ""
        if ok:
            current = psql(  # same SQL as rotate_local_secrets.catalog_snapshot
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
                name,
            )
            ok = current == baseline["schema"][name]
        results.append(ok)
        rows.append((f"schema and object privileges: {name}", f"{current} vs baseline {baseline['schema'].get(name)}", "PASS" if ok else "FAIL"))
    for name, value, verdict in rows:
        print(f"{name}: {value} {verdict}".rstrip())
    print("RESULT:", "PASS" if all(results) else "FAIL")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
