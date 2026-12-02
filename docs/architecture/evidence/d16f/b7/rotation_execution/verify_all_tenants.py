"""READ-ONLY supplementary verification after the B7 rotation (AR-20261201-B7-ROTATION-01).

Authenticates EVERY ``pt_*`` tenant login of the local cluster with its new locally derived
credential (derived in memory from the rotated ``pg_provisioner`` file), using the rotation
script's own ``derived`` and ``authenticates`` functions. Also reports which workloads the
script's built-in sample (``tenants[:: len // 10]``) covered.

Prints counts and workload names only: never a value, never a role name.

    .venv/Scripts/python.exe -I <this file> [--port 55532]
"""

import asyncio
import re
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[6]
sys.path.insert(0, str(REPO / "deploy/local"))

import rotate_local_secrets as rot  # noqa: E402

WORKLOAD = re.compile(r"pt_[0-9a-f]{20}_(\w+)")


async def main() -> int:
    port = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else 55532
    t = rot.Target(
        container=rot.PERSISTENT_CONTAINER, port=port, secrets=rot.LOCAL / "secrets",
        evidence=Path(__file__).parent, devact_database=None, restart=False, fail_at=None,
    )  # fmt: skip
    seed = (t.secrets / "pg_provisioner").read_text().strip()
    logins = rot.peer_psql(t, "SELECT rolname FROM pg_roles WHERE rolcanlogin ORDER BY 1").split()
    tenants = [r for r in logins if rot.TENANT.fullmatch(r)]
    sample = tenants[:: max(1, len(tenants) // 10)]

    gate = asyncio.Semaphore(8)

    async def check(role: str) -> tuple[str, bool]:
        async with gate:
            return role, await rot.authenticates(t, role, rot.derived(seed, role))

    results = await asyncio.gather(*(check(r) for r in tenants))
    ok = Counter(WORKLOAD.fullmatch(r).group(1) for r, good in results if good)
    bad = Counter(WORKLOAD.fullmatch(r).group(1) for r, good in results if not good)
    print(f"tenant logins: {len(tenants)}")
    print(f"new credential authenticates: {sum(ok.values())} {dict(sorted(ok.items()))}")
    print(f"new credential refused: {sum(bad.values())} {dict(sorted(bad.items()))}")
    covered = Counter(WORKLOAD.fullmatch(r).group(1) for r in sample)
    print(f"script sample: {len(sample)} logins, workloads {dict(sorted(covered.items()))}")
    print("RESULT:", "PASS" if not bad and tenants else "FAIL")
    return 0 if not bad and tenants else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
