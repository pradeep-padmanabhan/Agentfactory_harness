"""D16F F6 (AR-1123-9): PostgreSQL connection-capacity measurement and model (evidence tool).

READ-ONLY. Nothing is written to any database. Runs against the local container now; the same
procedure (census + saturation probe) is what an APPROVED test environment run will use before
any instance sizing is chosen. Local numbers are local only and decide nothing.

    python deploy/local/capacity/pg_capacity.py census   [--container NAME]
    python deploy/local/capacity/pg_capacity.py model    --max-connections N [options]
    python deploy/local/capacity/pg_capacity.py saturate --clients N [--seconds S]

census   : max_connections, superuser_reserved_connections, reserved_connections, and a live
           census of connections by (application_name, user, backend type).
model    : the connection budget per tenant from the code's pool defaults, the platform's fixed
           consumers and the reserve, and the number of tenants that fit (worst case: a rolling
           deployment doubles the tenant runtime's tasks).
saturate : opens N concurrent clients running only ``SELECT 1`` (pgbench, no initialisation, no
           writes) for S seconds and reports whether the server admitted them all; the peak is
           read from pg_stat_activity while it runs.
"""

import argparse
import json
import subprocess
import sys
import threading
import time
from typing import Any

# Pool budgets in the code (D16F F5 report §5); each is overridable per environment.
DEFAULTS: dict[str, int] = {
    "runtime_budget": 10,  # PANASA_TENANT_DB_MAX_CONNECTIONS (tenant runtime, all agents)
    "deploy_tasks": 2,  # ECS deployment_maximum_percent = 200 during a rolling deployment
    "factory_pool": 8,  # PANASA_DB_POOL_MAX_SIZE, per tenant the Factory touches
    "decision_authority_pool": 10,  # SingleTenantPools default, per instance (per tenant)
}


def psql(container: str, sql: str) -> list[str]:
    result = subprocess.run(  # noqa: S603 - fixed argv, read-only query
        ["docker", "exec", "-u", "postgres", container, "psql", "-At", "-d", "postgres",
         "-c", sql],  # fmt: skip
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return [line for line in result.stdout.splitlines() if line]


def census(container: str) -> dict[str, Any]:
    settings = {
        name: int(psql(container, f"SHOW {name}")[0])
        for name in ("max_connections", "superuser_reserved_connections", "reserved_connections")
    }
    rows = psql(
        container,
        "SELECT a || '|' || u || '|' || b || '|' || count(*) FROM (SELECT "
        "coalesce(nullif(application_name, ''), '-') AS a, coalesce(usename, '-') AS u, "
        "backend_type AS b FROM pg_stat_activity) s GROUP BY a, u, b ORDER BY a, u, b",
    )
    by = []
    for row in rows:
        app, user, kind, n = row.rsplit("|", 3)
        by.append({"application": app, "user": user, "backend_type": kind, "count": int(n)})
    client = sum(r["count"] for r in by if r["backend_type"] == "client backend")
    return {
        **settings,
        "usable_for_ordinary_roles": settings["max_connections"]
        - settings["superuser_reserved_connections"]
        - settings["reserved_connections"],
        "client_connections_now": client,
        "by_application": by,
    }


def model(args: argparse.Namespace) -> dict[str, Any]:
    steady = args.runtime_budget + args.factory_pool + args.decision_authority_pool
    worst = (
        args.runtime_budget * args.deploy_tasks + args.factory_pool + args.decision_authority_pool
    )
    usable = (
        args.max_connections
        - args.superuser_reserved
        - args.reserved
        - args.platform_fixed
        - args.operator_reserve
    )
    return {
        "inputs": vars(args) | {"command": None},
        "per_tenant_steady": steady,
        "per_tenant_worst_case": worst,
        "usable_after_reserves": usable,
        "tenants_steady": max(usable, 0) // steady,
        "tenants_worst_case": max(usable, 0) // worst,
        "note": "estimate only; size from MEASURED numbers in an approved environment",
    }


def saturate(container: str, clients: int, seconds: int) -> dict[str, Any]:
    peak = {"value": 0}
    stop = threading.Event()

    def watch() -> None:
        while not stop.is_set():
            try:
                n = int(
                    psql(
                        container,
                        "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'pgbench'",
                    )[0]
                )
                peak["value"] = max(peak["value"], n)
            except Exception:  # noqa: S110 - the probe itself may be refused at saturation
                pass
            time.sleep(0.5)

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    script = "SELECT 1;"
    result = subprocess.run(  # noqa: S603 - fixed argv; SELECT 1 only, no initialisation
        [
            "docker", "exec", "-u", "postgres", container, "sh", "-c",
            (f"printf '{script}\\n' > /tmp/select1.sql && pgbench -n -f /tmp/select1.sql "
            f"-c {int(clients)} -j 4 -T {int(seconds)} postgres"),
        ],  # fmt: skip
        capture_output=True,
        text=True,
        check=False,
        timeout=seconds + 120,
    )
    stop.set()
    watcher.join(timeout=5)
    out = (result.stdout + result.stderr).splitlines()
    return {
        "clients_requested": clients,
        "seconds": seconds,
        "pgbench_exit": result.returncode,
        "peak_pgbench_connections_seen": peak["value"],
        "refused": any(
            "too many clients" in line or "remaining connection slots" in line for line in out
        ),
        "pgbench_summary": [
            line for line in out if "tps" in line or "number of" in line or "error" in line.lower()
        ][:12],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("census")
    c.add_argument("--container", default="panasa-local-postgres-1")
    m = sub.add_parser("model")
    m.add_argument("--max-connections", type=int, required=True)
    m.add_argument("--superuser-reserved", type=int, default=3)
    m.add_argument("--reserved", type=int, default=0, help="reserved_connections / RDS reserve")
    m.add_argument(
        "--platform-fixed", type=int, default=0, help="relay, migration, backup, audit, operations"
    )
    m.add_argument("--operator-reserve", type=int, default=10)
    for key, value in DEFAULTS.items():
        m.add_argument(f"--{key.replace('_', '-')}", type=int, default=value)
    s = sub.add_parser("saturate")
    s.add_argument("--clients", type=int, required=True)
    s.add_argument("--seconds", type=int, default=10)
    s.add_argument("--container", default="panasa-local-postgres-1")
    args = parser.parse_args()
    if args.command == "census":
        report = census(args.container)
    elif args.command == "model":
        report = model(args)
    else:
        report = saturate(args.container, args.clients, args.seconds)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
