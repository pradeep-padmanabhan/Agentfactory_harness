"""D16F F7 W7: workload load driver for tenant runtimes (asyncio + httpx, stdlib otherwise).

Drives the agent API of one or more tenant runtimes (``PANASA_RUNTIME_MODE=tenant-host``) and
records per-request latency, status codes (with ``runtime_busy`` and ``Retry-After``), usage
reported by the runtime (tokens, cost, stage timings: numbers only), and optional samples of
``GET /control/resources`` (pool open/idle/in-use/waiting/exhausted, in-flight, busy
rejections), of ``pg_stat_activity`` (read-only ``psql`` through ``docker exec``, like
``deploy/local/capacity/pg_capacity.py``) and of process resident memory/CPU. Writes JSON.

The same script is meant to run unchanged in an APPROVED environment; locally it targets the
fixture started by ``local_tenant.py`` (deterministic LOCAL_MOCK model). Local numbers decide
nothing (``docs/architecture/D16F_PERFORMANCE_TEST_PLAN.md``).

    python deploy/local/load/run_load.py --manifest M --scenario steady \
        --concurrency 8 --duration 30 --warmup 5 --out DIR [--sample-resources]
    python deploy/local/load/run_load.py --self-test

Credentials are read from FILES named in the manifest (agent tokens, the tenant control
token); they never appear in arguments, output or logs. Request bodies are synthetic; the
results record no request or response content.

Scenarios: steady, burst, orchestrator (loopback targets only: H-6 is open), tenants,
saturation, rag, tool, checkpoint, audit, recovery.
"""

import argparse
import asyncio
import contextlib
import json
import math
import os
import platform
import subprocess
import sys
import time
import unittest
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlparse

SCENARIOS: Final[dict[str, dict[str, Any]]] = {
    "steady": {"kind": "standard", "message": "What is the status of order 42?"},
    "burst": {"kind": "standard", "message": "What is the status of order 42?", "shape": "burst"},
    "orchestrator": {"kind": "orchestrator", "message": "Route this synthetic request."},
    "tenants": {"kind": "standard", "message": "What is the status of order 42?"},
    "saturation": {"kind": "standard", "message": "What is the status of order 42?"},
    "rag": {"kind": "rag", "message": "How long do I have to request a refund?"},
    "tool": {"kind": "standard", "message": '#tool lookup {"q": "order 42"}'},
    "checkpoint": {"kind": "standard", "message": '#tool wire_transfer {"amount": 10}'},
    "audit": {"kind": "standard", "message": "What is the status of order 42?"},
    "recovery": {"kind": "standard", "message": "What is the status of order 42?"},
}
OK_STATUSES: Final = frozenset({200, 202})
LOOPBACK: Final = frozenset({"127.0.0.1", "::1", "localhost"})
PROTECTED_DBS: Final = ("postgres", "panasa")


# --- pure helpers (covered by --self-test) ------------------------------------------------------


def percentile(values: list[float], pct: float) -> float | None:
    """Nearest-rank percentile (``pct`` in (0, 100]); ``None`` for no values."""
    if not values:
        return None
    if not 0 < pct <= 100:
        raise ValueError("pct must be in (0, 100]")
    ordered = sorted(values)
    rank = math.ceil(pct / 100 * len(ordered))
    return ordered[max(rank, 1) - 1]


def histogram(statuses: list[str | int]) -> dict[str, int]:
    return dict(sorted(Counter(str(s) for s in statuses).items()))


def latency_summary(latencies_ms: list[float]) -> dict[str, float | None]:
    return {
        "count": len(latencies_ms),
        "min_ms": round(min(latencies_ms), 2) if latencies_ms else None,
        "p50_ms": _r(percentile(latencies_ms, 50)),
        "p95_ms": _r(percentile(latencies_ms, 95)),
        "p99_ms": _r(percentile(latencies_ms, 99)),
        "max_ms": round(max(latencies_ms), 2) if latencies_ms else None,
        "mean_ms": round(sum(latencies_ms) / len(latencies_ms), 2) if latencies_ms else None,
    }


def _r(value: float | None) -> float | None:
    return None if value is None else round(value, 2)


def outage_window(records: list[tuple[float, bool]]) -> dict[str, Any]:
    """From time-ordered ``(start_time, ok)``: the longest run of failures that has a success
    before it, as ``(first failure -> next success)`` seconds; ``None`` if never recovered."""
    longest: dict[str, Any] = {"failures": 0, "seconds": 0.0, "recovered": True}
    seen_ok = False
    first_fail: float | None = None
    count = 0
    for start, ok in sorted(records):
        if ok:
            if first_fail is not None and seen_ok:
                span = start - first_fail
                if span > longest["seconds"]:
                    longest = {"failures": count, "seconds": round(span, 3), "recovered": True}
            first_fail, count, seen_ok = None, 0, True
        elif seen_ok:
            if first_fail is None:
                first_fail = start
            count += 1
    if first_fail is not None:
        longest = {"failures": count, "seconds": None, "recovered": False}
    return longest


@dataclass
class Config:
    scenario: str
    concurrency: int = 4
    duration: float = 20.0
    requests: int | None = None
    warmup: float = 3.0
    timeout: float = 30.0
    burst_size: int = 64
    bursts: int = 5
    burst_interval: float = 2.0
    sample_interval: float = 1.0
    allow_remote: bool = False
    respect_retry_after: bool = False
    """A well-behaved caller: after a refusal carrying ``Retry-After`` the worker waits that
    long (capped at 30 s) before its next request. Off: refusals are retried at once."""

    def validate(self) -> list[str]:
        problems = []
        if self.scenario not in SCENARIOS:
            problems.append("unknown_scenario")
        if not 1 <= self.concurrency <= 4096:
            problems.append("concurrency_out_of_range")
        if self.requests is None and not 0 < self.duration <= 24 * 3600:
            problems.append("duration_out_of_range")
        if self.requests is not None and not 1 <= self.requests <= 10_000_000:
            problems.append("requests_out_of_range")
        if self.warmup < 0 or self.timeout <= 0 or self.sample_interval <= 0:
            problems.append("timing_invalid")
        if not 1 <= self.burst_size <= 10_000 or self.bursts < 1 or self.burst_interval < 0:
            problems.append("burst_invalid")
        return problems


def check_targets(cfg: Config, targets: list["Target"]) -> list[str]:
    problems = []
    if not targets:
        problems.append(f"no_{SCENARIOS[cfg.scenario]['kind']}_agent_in_manifest")
    remote = [t for t in targets if urlparse(t.base_url).hostname not in LOOPBACK]
    if cfg.scenario == "orchestrator" and remote:
        problems.append("orchestrator_load_is_local_only_while_h6_is_open")
    elif remote and not cfg.allow_remote:
        problems.append("non_loopback_target_requires_allow_remote")
    return problems


# --- targets ------------------------------------------------------------------------------


@dataclass
class Target:
    tenant_id: str
    agent_id: str
    base_url: str
    path_prefix: str
    token_file: str
    kind: str
    token: str = field(default="", repr=False)

    @property
    def chat_url(self) -> str:
        return self.base_url + self.path_prefix + "/chat"


def load_targets(manifest: dict[str, Any], kind: str, scenario: str) -> list[Target]:
    targets = []
    tenants = manifest["tenants"]
    for tenant in tenants:
        for agent in tenant["agents"]:
            if agent.get("kind", "standard") == kind:
                targets.append(
                    Target(
                        tenant["tenant_id"],
                        agent["agent_id"],
                        tenant["base_url"],
                        agent["path_prefix"],
                        agent["token_file"],
                        kind,
                    )
                )
    if scenario not in ("tenants", "saturation", "audit"):
        # single-tenant scenarios use the first tenant only
        first = manifest["tenants"][0]["tenant_id"] if manifest["tenants"] else None
        targets = [t for t in targets if t.tenant_id == first]
    return targets


def _read_secret(path: str) -> str:
    return Path(path).read_text(encoding="utf-8").strip()


# --- request loop -------------------------------------------------------------------------


@dataclass
class Sample:
    t: float
    tenant: str
    agent: str
    status: str
    latency_ms: float
    retry_after: str | None = None
    detail: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    cost_usd: float | None = None
    stage_ms: dict[str, float] | None = None
    warmup: bool = False


async def one_request(client: Any, target: Target, message: str, t0: float, warmup: bool) -> Sample:
    body = {"message": message, "session_id": "load-" + uuid.uuid4().hex[:20]}
    start = time.perf_counter()
    try:
        resp = await client.post(
            target.chat_url, json=body, headers={"authorization": f"Bearer {target.token}"}
        )
        latency = (time.perf_counter() - start) * 1000
        sample = Sample(
            start - t0,
            target.tenant_id,
            target.agent_id,
            str(resp.status_code),
            latency,
            resp.headers.get("retry-after"),
            warmup=warmup,
        )
        with contextlib.suppress(ValueError):
            data = resp.json()
            if resp.status_code in OK_STATUSES and isinstance(data, dict):
                usage = data.get("usage") or {}
                sample.input_tokens = usage.get("input_tokens")
                sample.output_tokens = usage.get("output_tokens")
                sample.cost_usd = usage.get("cost_usd")
                sample.stage_ms = {
                    k: float(v)
                    for k, v in (data.get("stage_ms") or {}).items()
                    if isinstance(v, int | float)
                }
            elif isinstance(data, dict) and isinstance(data.get("detail"), str):
                sample.detail = data["detail"][:64]  # fixed error codes, never content
        return sample
    except Exception as error:  # transport errors are part of the result
        latency = (time.perf_counter() - start) * 1000
        return Sample(
            start - t0,
            target.tenant_id,
            target.agent_id,
            "exc:" + type(error).__name__,
            latency,
            warmup=warmup,
        )


async def closed_loop(
    client: Any, cfg: Config, targets: list[Target], message: str, t0: float
) -> list[Sample]:
    samples: list[Sample] = []
    end = t0 + cfg.warmup + cfg.duration
    budget = {"left": cfg.requests}

    async def worker(index: int) -> None:
        n = index
        while True:
            now = time.perf_counter()
            if budget["left"] is not None:
                if budget["left"] <= 0:
                    return
                budget["left"] -= 1
            elif now >= end:
                return
            warm = budget["left"] is None and now < t0 + cfg.warmup
            target = targets[n % len(targets)]
            n += cfg.concurrency
            sample = await one_request(client, target, message, t0, warm)
            samples.append(sample)
            if cfg.respect_retry_after and sample.retry_after:
                with contextlib.suppress(ValueError):
                    await asyncio.sleep(min(float(sample.retry_after), 30.0))

    await asyncio.gather(*(worker(i) for i in range(cfg.concurrency)))
    return samples


async def burst_loop(
    client: Any, cfg: Config, targets: list[Target], message: str, t0: float
) -> list[Sample]:
    samples: list[Sample] = []
    for b in range(cfg.bursts):
        batch = [
            one_request(client, targets[i % len(targets)], message, t0, False)
            for i in range(cfg.burst_size)
        ]
        samples.extend(await asyncio.gather(*batch))
        if b + 1 < cfg.bursts:
            await asyncio.sleep(cfg.burst_interval)
    return samples


# --- samplers (all optional, all read-only) -------------------------------------------------


def _psql(container: str, database: str, sql: str) -> list[str]:
    result = subprocess.run(  # noqa: S603 - fixed argv, read-only query
        ["docker", "exec", "-u", "postgres", container, "psql", "-At", "-d", database, "-c", sql],  # noqa: S607 - docker CLI from PATH (local tool)
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return [line for line in result.stdout.splitlines() if line]


def pg_snapshot(container: str, database: str | None) -> dict[str, Any]:
    where = f"WHERE datname = '{database}'" if database else ""
    rows = _psql(
        container,
        "postgres",
        "SELECT a || '|' || count(*) FROM (SELECT coalesce(nullif(application_name, ''), '-') AS a "  # noqa: S608 - the filter is a fixed clause, no caller input
        f"FROM pg_stat_activity {where}) s GROUP BY a ORDER BY a",
    )
    by_app = {r.rsplit("|", 1)[0]: int(r.rsplit("|", 1)[1]) for r in rows}
    waiting = int(
        _psql(container, "postgres", "SELECT count(*) FROM pg_locks WHERE NOT granted")[0]
    )
    total = int(
        _psql(
            container,
            "postgres",
            "SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'client backend'",
        )[0]
    )
    return {"client_backends_total": total, "by_application": by_app, "ungranted_locks": waiting}


def process_snapshot(pid: int) -> dict[str, Any] | None:
    """Resident memory and CPU seconds of one process (stdlib only)."""
    proc = Path(f"/proc/{pid}")
    if proc.is_dir():  # Linux
        rss = next(
            (
                int(line.split()[1]) * 1024
                for line in (proc / "status").read_text().splitlines()
                if line.startswith("VmRSS:")
            ),
            None,
        )
        stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        ticks = os.sysconf("SC_CLK_TCK")
        return {"rss_bytes": rss, "cpu_seconds": (int(stat[11]) + int(stat[12])) / ticks}
    if platform.system() == "Windows":
        result = subprocess.run(  # noqa: S603 - fixed argv; the pid is an int
            [  # noqa: S607 - Windows PowerShell from PATH (local tool)
                "powershell",
                "-NoProfile",
                "-Command",
                f"$p = Get-Process -Id {int(pid)} -ErrorAction SilentlyContinue; "
                "if ($p) { '{0} {1}' -f $p.WorkingSet64, $p.CPU }",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        parts = result.stdout.split()
        if len(parts) == 2:
            return {"rss_bytes": int(parts[0]), "cpu_seconds": float(parts[1])}
    return None


async def sampler(
    stop: asyncio.Event,
    cfg: Config,
    client: Any,
    manifest: dict[str, Any],
    args: argparse.Namespace,
    t0: float,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    controls = {
        t["tenant_id"]: _read_secret(t["control_token_file"])
        for t in manifest["tenants"]
        if args.sample_resources
    }
    pids = {
        t["tenant_id"]: t.get("serving_pid") or t["pid"]
        for t in manifest["tenants"]
        if t.get("pid")
    }
    while not stop.is_set():
        snap: dict[str, Any] = {"t": round(time.perf_counter() - t0, 3)}
        if args.sample_resources:
            res = {}
            for tenant in manifest["tenants"]:
                with contextlib.suppress(Exception):
                    r = await client.get(
                        tenant["base_url"] + "/control/resources",
                        headers={"authorization": f"Bearer {controls[tenant['tenant_id']]}"},
                    )
                    if r.status_code == 200:
                        res[tenant["tenant_id"]] = r.json()
            snap["resources"] = res
        if args.pg_container:
            with contextlib.suppress(Exception):
                snap["pg"] = await asyncio.to_thread(
                    pg_snapshot, args.pg_container, manifest.get("database")
                )
        if args.sample_processes:
            procs = {}
            for tenant_id, pid in pids.items():
                with contextlib.suppress(Exception):
                    procs[tenant_id] = await asyncio.to_thread(process_snapshot, pid)
            snap["processes"] = procs
        out.append(snap)
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(stop.wait(), cfg.sample_interval)
    return out


def summarise_samples(snaps: list[dict[str, Any]]) -> dict[str, Any]:
    peak: dict[str, Any] = {}
    for snap in snaps:
        for tenant, res in (snap.get("resources") or {}).items():
            p = peak.setdefault(
                tenant,
                {
                    "inflight": 0,
                    "rejected_busy": 0,
                    "db_open": 0,
                    "db_in_use": 0,
                    "db_waiting": 0,
                    "db_exhausted": 0,
                },
            )
            p["inflight"] = max(p["inflight"], res.get("inflight", 0))
            p["rejected_busy"] = max(p["rejected_busy"], res.get("rejected_busy", 0))
            db = res.get("database") or {}
            for key in ("open", "in_use", "waiting", "exhausted"):
                p["db_" + key] = max(p["db_" + key], db.get(key, 0) or 0)
    pg_peak = max((s["pg"]["client_backends_total"] for s in snaps if "pg" in s), default=None)
    pg_apps: dict[str, int] = {}
    locks = 0
    for snap in snaps:
        if "pg" in snap:
            locks = max(locks, snap["pg"]["ungranted_locks"])
            for app, n in snap["pg"]["by_application"].items():
                pg_apps[app] = max(pg_apps.get(app, 0), n)
    procs: dict[str, Any] = {}
    for tenant in {k for s in snaps for k in (s.get("processes") or {})}:
        series = [
            (s["t"], s["processes"][tenant])
            for s in snaps
            if (s.get("processes") or {}).get(tenant)
        ]
        if series:
            rss = [p["rss_bytes"] for _, p in series if p.get("rss_bytes")]
            cpu = [p["cpu_seconds"] for _, p in series]
            span = series[-1][0] - series[0][0]
            procs[tenant] = {
                "rss_mib_max": round(max(rss) / 2**20, 1) if rss else None,
                "rss_mib_first": round(rss[0] / 2**20, 1) if rss else None,
                "cpu_seconds_used": round(cpu[-1] - cpu[0], 2),
                "cpu_utilisation_one_core": round((cpu[-1] - cpu[0]) / span, 3) if span else None,
            }
    return {
        "resources_peak": peak,
        "pg_client_backends_peak": pg_peak,
        "pg_by_application_peak": pg_apps,
        "pg_ungranted_locks_peak": locks,
        "processes": procs,
    }


def audit_count(manifest: dict[str, Any], container: str | None) -> int | None:
    """Audit events written so far: JSONL lines (SQLite fixture) or ``panasa.audit_events``
    rows in the manifest's DISPOSABLE database (read-only)."""
    database = manifest.get("database")
    if database:
        if container is None or database in PROTECTED_DBS or database.startswith("panasa_devact"):
            return None
        return int(_psql(container, database, "SELECT count(*) FROM panasa.audit_events")[0])
    total = 0
    for tenant in manifest["tenants"]:
        for agent in tenant["agents"]:
            path = Path(agent.get("data_dir", "")) / "audit.jsonl"
            if path.is_file():
                with path.open("rb") as handle:
                    total += sum(1 for _ in handle)
    return total


def pg_saturation(container: str, clients: int, seconds: int) -> dict[str, Any]:
    """Background connection pressure: pgbench ``SELECT 1`` on the maintenance database."""
    result = subprocess.run(  # noqa: S603 - fixed argv; counts are ints
        [  # noqa: S607 - docker CLI from PATH (local tool)
            "docker",
            "exec",
            "-u",
            "postgres",
            container,
            "sh",
            "-c",
            "printf 'SELECT 1;\\n' > /tmp/f7_select1.sql && pgbench -n -f /tmp/f7_select1.sql "
            f"-c {int(clients)} -j 4 -T {int(seconds)} postgres",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=seconds + 120,
    )
    out = (result.stdout + result.stderr).splitlines()
    return {
        "clients": clients,
        "seconds": seconds,
        "exit": result.returncode,
        "refused": any("too many clients" in x or "remaining connection slots" in x for x in out),
        "summary": [x for x in out if "tps" in x or "number of" in x][:6],
    }


# --- run ---------------------------------------------------------------------------------


def summarise(samples: list[Sample], elapsed: float) -> dict[str, Any]:
    measured = [s for s in samples if not s.warmup]
    ok = [s for s in measured if s.status.isdigit() and int(s.status) in OK_STATUSES]
    busy = [s for s in measured if s.detail == "runtime_busy"]
    per_target: dict[str, Any] = {}
    for key in sorted({f"{s.tenant}/{s.agent}" for s in measured}):
        group = [s for s in measured if f"{s.tenant}/{s.agent}" == key]
        good = [s.latency_ms for s in group if s.status.isdigit() and int(s.status) in OK_STATUSES]
        per_target[key] = {
            "requests": len(group),
            "ok": len(good),
            "statuses": histogram([s.status for s in group]),
            "ok_latency": latency_summary(good),
        }
    stages: dict[str, list[float]] = {}
    for s in ok:
        for name, value in (s.stage_ms or {}).items():
            stages.setdefault(name, []).append(value)
    return {
        "measured_seconds": round(elapsed, 3),
        "requests": len(measured),
        "warmup_requests": len(samples) - len(measured),
        "throughput_rps": round(len(measured) / elapsed, 2) if elapsed else None,
        "success_rps": round(len(ok) / elapsed, 2) if elapsed else None,
        "error_rate": round(1 - len(ok) / len(measured), 4) if measured else None,
        "statuses": histogram([s.status for s in measured]),
        "busy": {
            "count": len(busy),
            "with_retry_after": sum(1 for s in busy if s.retry_after),
            "statuses": histogram([s.status for s in busy]),
        },
        "latency_ok": latency_summary([s.latency_ms for s in ok]),
        "latency_all": latency_summary([s.latency_ms for s in measured]),
        "tokens": {
            "input": sum(s.input_tokens or 0 for s in ok),
            "output": sum(s.output_tokens or 0 for s in ok),
            "cost_usd_mock": round(sum(s.cost_usd or 0 for s in ok), 6),
        },
        "stage_ms_p95": {k: _r(percentile(v, 95)) for k, v in sorted(stages.items())},
        "per_target": per_target,
    }


async def run(cfg: Config, args: argparse.Namespace, manifest: dict[str, Any]) -> dict[str, Any]:
    import httpx  # runtime dependency already; imported late so --self-test needs none

    spec = SCENARIOS[cfg.scenario]
    targets = load_targets(manifest, spec["kind"], cfg.scenario)
    if args.tenant:  # e.g. a noisy-neighbour run drives one tenant from a second driver
        targets = [t for t in targets if t.tenant_id in set(args.tenant)]
    problems = check_targets(cfg, targets)
    if problems:
        return {"refused": problems}
    for t in targets:
        t.token = _read_secret(t.token_file)
    limits = httpx.Limits(
        max_connections=cfg.concurrency + 32, max_keepalive_connections=cfg.concurrency + 32
    )
    audit_before = audit_count(manifest, args.pg_container) if cfg.scenario == "audit" else None
    async with httpx.AsyncClient(timeout=cfg.timeout, limits=limits, trust_env=False) as client:
        t0 = time.perf_counter()
        stop = asyncio.Event()
        sampling = asyncio.create_task(sampler(stop, cfg, client, manifest, args, t0))
        background = None
        if cfg.scenario == "saturation" and args.pg_container and args.saturate_clients:
            background = asyncio.create_task(
                asyncio.to_thread(
                    pg_saturation,
                    args.pg_container,
                    args.saturate_clients,
                    int(cfg.warmup + cfg.duration),
                )
            )
        if spec.get("shape") == "burst":
            samples = await burst_loop(client, cfg, targets, spec["message"], t0)
            measured_from = t0
        else:
            samples = await closed_loop(client, cfg, targets, spec["message"], t0)
            measured_from = t0 + (cfg.warmup if cfg.requests is None else 0)
        elapsed = time.perf_counter() - measured_from
        wall = time.perf_counter() - t0
        stop.set()
        snaps = await sampling
        saturation = await background if background else None
    report: dict[str, Any] = {
        "scenario": cfg.scenario,
        "config": asdict(cfg),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "store": sorted({t.get("store", "?") for t in manifest["tenants"]}),
            "tenants": len({t.tenant_id for t in targets}),
            "targets": len(targets),
        },
        "summary": summarise(samples, elapsed),
        "samples_summary": summarise_samples(snaps),
    }
    if saturation is not None:
        report["background_pg_saturation"] = saturation
    if cfg.scenario == "audit":
        after = audit_count(manifest, args.pg_container)
        if audit_before is not None and after is not None:
            written = after - audit_before  # warm-up traffic included: rate over wall time
            ok_all = [s for s in samples if s.status in ("200", "202")]
            report["audit"] = {
                "events_written": written,
                "wall_seconds": round(wall, 3),
                "events_per_second": round(written / wall, 2),
                "events_per_ok_request": round(written / max(1, len(ok_all)), 2),
            }
    if cfg.scenario == "recovery":
        report["recovery"] = outage_window(
            [(s.t, s.status.isdigit() and int(s.status) in OK_STATUSES) for s in samples]
        )
    if args.raw:
        report["raw_samples"] = [asdict(s) for s in samples]
        report["raw_resource_samples"] = snaps
    return report


# --- self-test -----------------------------------------------------------------------------


class SelfTest(unittest.TestCase):
    def test_percentile_nearest_rank(self) -> None:
        values = [float(v) for v in range(1, 101)]
        self.assertEqual(percentile(values, 50), 50.0)
        self.assertEqual(percentile(values, 95), 95.0)
        self.assertEqual(percentile(values, 99), 99.0)
        self.assertEqual(percentile(values, 100), 100.0)
        self.assertEqual(percentile([7.0], 99), 7.0)
        self.assertIsNone(percentile([], 50))
        self.assertEqual(percentile([3.0, 1.0, 2.0], 50), 2.0)
        with self.assertRaises(ValueError):
            percentile(values, 0)

    def test_histogram(self) -> None:
        self.assertEqual(
            histogram([200, "200", 429, "exc:ReadTimeout"]),
            {"200": 2, "429": 1, "exc:ReadTimeout": 1},
        )
        self.assertEqual(histogram([]), {})

    def test_config_validation(self) -> None:
        self.assertEqual(Config("steady").validate(), [])
        self.assertIn("unknown_scenario", Config("nope").validate())
        self.assertIn("concurrency_out_of_range", Config("steady", concurrency=0).validate())
        self.assertIn("duration_out_of_range", Config("steady", duration=0).validate())
        self.assertEqual(Config("steady", duration=0, requests=10).validate(), [])
        self.assertIn("burst_invalid", Config("burst", burst_size=0).validate())
        self.assertIn("timing_invalid", Config("steady", warmup=-1).validate())

    def test_targets_are_loopback_unless_allowed_and_orchestrator_always(self) -> None:
        local = Target("t", "a", "http://127.0.0.1:1", "/agents/a/v1", "f", "standard")
        remote = Target("t", "a", "https://runtime.example.internal", "/x", "f", "standard")
        self.assertEqual(check_targets(Config("steady"), [local]), [])
        self.assertIn(
            "non_loopback_target_requires_allow_remote", check_targets(Config("steady"), [remote])
        )
        self.assertEqual(check_targets(Config("steady", allow_remote=True), [remote]), [])
        self.assertIn(
            "orchestrator_load_is_local_only_while_h6_is_open",
            check_targets(Config("orchestrator", allow_remote=True), [remote]),
        )
        self.assertIn("no_rag_agent_in_manifest", check_targets(Config("rag"), []))

    def test_outage_window(self) -> None:
        self.assertEqual(outage_window([(0, True), (1, True)])["seconds"], 0.0)
        w = outage_window([(0, True), (1, False), (1.5, False), (4, True), (5, True)])
        self.assertEqual(w, {"failures": 2, "seconds": 3.0, "recovered": True})
        self.assertFalse(outage_window([(0, True), (1, False)])["recovered"])
        # failures before the first success are start-up, not an outage
        self.assertEqual(outage_window([(0, False), (1, True)])["failures"], 0)

    def test_summary_counts_busy_with_retry_after(self) -> None:
        s = [
            Sample(0, "t", "a", "200", 10.0),
            Sample(0, "t", "a", "429", 1.0, "1", "runtime_busy"),
            Sample(0, "t", "a", "200", 30.0, warmup=True),
        ]
        out = summarise(s, 2.0)
        self.assertEqual(out["requests"], 2)
        self.assertEqual(out["busy"], {"count": 1, "with_retry_after": 1, "statuses": {"429": 1}})
        self.assertEqual(out["error_rate"], 0.5)
        self.assertEqual(out["latency_ok"]["p50_ms"], 10.0)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--manifest")
    parser.add_argument("--scenario", choices=sorted(SCENARIOS))
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--duration", type=float, default=20.0)
    parser.add_argument("--requests", type=int)
    parser.add_argument("--warmup", type=float, default=3.0)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--burst-size", type=int, default=64)
    parser.add_argument("--bursts", type=int, default=5)
    parser.add_argument("--burst-interval", type=float, default=2.0)
    parser.add_argument("--sample-interval", type=float, default=1.0)
    parser.add_argument(
        "--sample-resources",
        action="store_true",
        help="poll GET /control/resources (control token FILE from manifest)",
    )
    parser.add_argument("--sample-processes", action="store_true")
    parser.add_argument("--pg-container", help="read-only pg_stat_activity sampling")
    parser.add_argument("--saturate-clients", type=int, default=0)
    parser.add_argument("--tenant", action="append", help="only these tenant ids (repeatable)")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="APPROVED environments only: permit non-loopback targets",
    )
    parser.add_argument("--respect-retry-after", action="store_true")
    parser.add_argument("--raw", action="store_true", help="include per-request samples")
    parser.add_argument("--label", default="")
    parser.add_argument("--out", help="directory for the JSON result")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if not args.manifest or not args.scenario:
        parser.error("--manifest and --scenario are required (or --self-test)")
    cfg = Config(
        args.scenario,
        args.concurrency,
        args.duration,
        args.requests,
        args.warmup,
        args.timeout,
        args.burst_size,
        args.bursts,
        args.burst_interval,
        args.sample_interval,
        args.allow_remote,
        args.respect_retry_after,
    )
    problems = cfg.validate()
    if problems:
        print(json.dumps({"refused": problems}))
        return 2
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    report = asyncio.run(run(cfg, args, manifest))
    report["label"] = args.label
    text = json.dumps(report, indent=2)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        name = f"{args.scenario}{('-' + args.label) if args.label else ''}.json"
        (out / name).write_text(text + "\n", encoding="utf-8")
    brief = {k: report.get(k) for k in ("scenario", "label", "refused")}
    if "summary" in report:
        s = report["summary"]
        brief.update({k: s[k] for k in ("requests", "throughput_rps", "error_rate", "statuses")})
        brief["latency_ok"] = s["latency_ok"]
        brief["busy"] = s["busy"]
        brief["samples"] = report["samples_summary"]
        for extra in ("audit", "recovery", "background_pg_saturation"):
            if extra in report:
                brief[extra] = report[extra]
    print(json.dumps(brief, indent=2))
    return 2 if "refused" in report else 0


if __name__ == "__main__":
    sys.exit(main())
