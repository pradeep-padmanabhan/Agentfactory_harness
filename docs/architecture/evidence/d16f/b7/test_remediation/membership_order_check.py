"""READ-ONLY: is the membership digest difference only a change of physical row ORDER?

The rotation script's membership digest aggregates ``pg_auth_members`` with ``ORDER BY 1``. In
an aggregate that is a constant, so rows are taken in physical (heap) order. Re-provisioning
an existing test tenant rewrites its membership rows at the end of the heap, which changes the
digest although no membership changed.

This script takes the current membership rows (excluding the tenant logins created after the
rotation, exactly as ``catalog_unchanged_check.py`` does), finds the rows of pre-rotation roles
written after the rotation, and puts those rows back, as a block in either internal order, at
every possible earlier position. If one arrangement reproduces the pre-rotation baseline
digest, the membership SET is identical to the baseline and only the order differs.

Prints counts, positions and digests only.

    (from packages/providers-postgres) .venv/Scripts/python.exe -I <this file>
"""

import hashlib
import itertools
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
B7 = HERE.parent
TENANT = re.compile(r"pt_[0-9a-f]{20}_[a-z_]+")


def psql(sql: str) -> str:
    done = subprocess.run(  # noqa: S603, S607 - fixed argv; SQL on stdin
        ["docker", "exec", "-i", "-u", "postgres", "panasa-local-postgres-1", "psql", "-X",
         "-q", "-At", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-d", "panasa"],
        input=sql, capture_output=True, text=True, timeout=600, check=True,
    )  # fmt: skip
    return done.stdout.rstrip("\n")


def main() -> int:
    baseline = json.loads((B7 / "rotation_execution/dry_run_before.json").read_text())
    target = baseline["catalog_digests"]["memberships"]
    pre = {
        line.strip()
        for line in (B7 / "role_inventory_before_rotation.txt").read_text().splitlines()
        if TENANT.fullmatch(line.strip())
    }
    now = {r for r in psql("SELECT rolname FROM pg_roles").split() if TENANT.fullmatch(r)}
    added = sorted(now - pre)
    excluded = ",".join(f"'{r}'" for r in added) or "''"
    rows = [
        line.split("\t")
        for line in psql(
            "SELECT concat_ws('|', roleid::regrole, member::regrole, admin_option, "
            "inherit_option, set_option), xmin::text::bigint, "
            f"(roleid::regrole::text IN ({excluded}) OR member::regrole::text IN ({excluded})) "
            "FROM pg_auth_members"  # no ORDER BY: heap order, as the digest aggregate sees it
        ).splitlines()
    ]
    floor = min(int(x) for _, x, new in rows if new == "t")
    kept = [(text, int(x)) for text, x, new in rows if new == "f"]
    current = hashlib.md5("\n".join(t for t, _ in kept).encode()).hexdigest()  # noqa: S324
    moved = [t for t, x in kept if x >= floor]
    others = [t for t, x in kept if x < floor]
    print(f"membership rows of pre-rotation roles: {len(kept)}")
    print(f"current digest (heap order): {current}; baseline: {target}")
    print(f"rows of pre-rotation roles written after the rotation: {len(moved)}")
    found = None
    if current == target:
        found = ("none", -1)
    else:
        for block in itertools.permutations(moved):
            for i in range(len(others) + 1):
                text = "\n".join([*others[:i], *block, *others[i:]])
                if hashlib.md5(text.encode()).hexdigest() == target:  # noqa: S324
                    found = (block, i)
                    break
            if found:
                break
    if found:
        print(f"baseline digest reproduced by restoring those rows at position {found[1]} "
              "(same rows, original order): membership SET unchanged")
        print("RESULT: PASS")
        return 0
    print("baseline digest NOT reproduced by any reordering of the rewritten rows")
    print("RESULT: FAIL")
    return 1


if __name__ == "__main__":
    sys.exit(main())
