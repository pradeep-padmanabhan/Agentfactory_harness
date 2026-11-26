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
noisy, saturation, rag, tool, checkpoint, interrupt, replicas, audit, recovery.

D16F F7.1 (F71-D10) additions:

- Every response is classified: ``ok`` (200/202), ``controlled`` (429/503 with an intended
  fixed code: ``runtime_busy``, ``agent_initializing``, ``run_interrupted``,
  ``trust_revocation_stale``, ``dependency_unavailable``), ``unexpected_5xx`` (any other 5xx),
  ``transport`` and ``other_4xx``. Retry semantics are checked per response: every retry-safe
  refusal must carry ``Retry-After``; no post-side-effect refusal (``run_interrupted``,
  ``retry_safe=false``) may carry it, and it must name its run.
- Identity on every response: the echoed ``session_id`` (sent in a per-tenant namespace), a
  ``run_id``, and for RAG answers the citations' knowledge base and document titles against
  the tenant's CANARY marker (``local_tenant.py`` seeds one per tenant; titles of other
  tenants' canaries are leaks). After the load, every run id is resolved through THAT
  tenant's operator run view (``GET .../operator/runs``, the deployer's operator token file
  from the manifest) and must appear in no other tenant's view.
- Cross-tenant NEGATIVE probes (manifests with two or more tenants): tenant A's agent token
  on tenant B's agent route, A's control token on B's control API, A's operator token and
  B's operator token for A's run ids on B. Anything but a refusal is a leak.
- ``interrupt`` / ``replicas``: tool executions per run are counted from the audit (operator
  run view, ``tool.invoked`` events) and, on a disposable PostgreSQL database, from the
  write-ahead tool journal (``panasa.tool_attempts``, read-only). The driver NEVER re-sends a
  request that was refused (each request is a new session).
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

_STATUS_Q: Final = "What is the status of order 42?"
_LOOKUP: Final = '#tool lookup {"q": "order 42"}'
SCENARIOS: Final[dict[str, dict[str, Any]]] = {
    "steady": {"kind": "standard", "message": _STATUS_Q},
    "burst": {"kind": "standard", "message": _STATUS_Q, "shape": "burst"},
    "orchestrator": {"kind": "orchestrator", "message": "Route this synthetic request."},
    "tenants": {"kind": "standard", "message": _STATUS_Q, "multi_tenant": True},
    "noisy": {"kind": "standard", "message": _STATUS_Q, "multi_tenant": True, "noisy": True},
    "saturation": {"kind": "standard", "message": _STATUS_Q, "multi_tenant": True},
    "rag": {"kind": "rag", "message": "How long do I have to request a refund?"},
    "tool": {"kind": "standard", "message": _LOOKUP},
    "checkpoint": {"kind": "standard", "message": '#tool wire_transfer {"amount": 10}'},
    "interrupt": {"kind": "standard", "message": _LOOKUP, "journal": True},
    "replicas": {"kind": "standard", "message": _LOOKUP, "journal": True, "replicas": True},
    "audit": {"kind": "standard", "message": _STATUS_Q, "multi_tenant": True},
    "recovery": {"kind": "standard", "message": _STATUS_Q},
}
OK_STATUSES: Final = frozenset({200, 202})
LOOPBACK: Final = frozenset({"127.0.0.1", "::1", "localhost"})
PROTECTED_DBS: Final = ("postgres", "panasa")
CONTROLLED_DETAILS: Final = frozenset(
    {
        "runtime_busy",
        "agent_initializing",
        "run_interrupted",
        "trust_revocation_stale",
        "dependency_unavailable",
    }
)
"""Intended, classified refusals (F71-D8, D16F-F2-R5, F7-D3, F7.1 D4). Any other 5xx is
UNEXPECTED."""
RETRY_SAFE_DETAILS: Final = frozenset(
    {"runtime_busy", "agent_initializing", "trust_revocation_stale"}
)
REFUSED_STATUSES: Final = frozenset({401, 403, 404})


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
    if SCENARIOS[cfg.scenario].get("replicas") and len({t.host_key for t in targets}) < 2:
        problems.append("replicas_scenario_needs_two_replicas_of_one_tenant")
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
    replica: int = 0
    operator_token_file: str | None = None
    control_token_file: str | None = None
    kb_id: str | None = None
    canary: str | None = None
    foreign_canaries: tuple[str, ...] = ()

    @property
    def chat_url(self) -> str:
        return self.base_url + self.path_prefix + "/chat"

    @property
    def host_key(self) -> str:
        """One tenant-host PROCESS (replicas of one tenant share ``tenant_id``)."""
        return self.tenant_id + (f"#r{self.replica}" if self.replica else "")


def load_targets(
    manifest: dict[str, Any], kind: str, scenario: str, *, all_tenants: bool = False
) -> list[Target]:
    targets = []
    tenants = manifest["tenants"]
    canaries = {t["tenant_id"]: t["canary"] for t in tenants if t.get("canary")}
    for tenant in tenants:
        foreign = tuple(sorted(m for tid, m in canaries.items() if tid != tenant["tenant_id"]))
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
                        replica=int(tenant.get("replica", 0)),
                        operator_token_file=agent.get("operator_token_file"),
                        control_token_file=tenant.get("control_token_file"),
                        kb_id=agent.get("kb_id"),
                        canary=tenant.get("canary"),
                        foreign_canaries=foreign,
                    )
                )
    if not (all_tenants or SCENARIOS[scenario].get("multi_tenant")):
        # single-tenant scenarios use the first tenant only (all of its replicas)
        first = manifest["tenants"][0]["tenant_id"] if manifest["tenants"] else None
        targets = [t for t in targets if t.tenant_id == first]
    return targets


def noisy_groups(
    targets: list[Target], noisy_tenant: str | None, noisy_concurrency: int, concurrency: int
) -> list[tuple[list[Target], int]]:
    """Noisy neighbour: one tenant driven at ``noisy_concurrency``, every other tenant at
    ``concurrency`` (one closed loop each group, same run, same clock)."""
    noisy = noisy_tenant or (targets[0].tenant_id if targets else None)
    loud = [t for t in targets if t.tenant_id == noisy]
    quiet = [t for t in targets if t.tenant_id != noisy]
    return [(group, n) for group, n in ((loud, noisy_concurrency), (quiet, concurrency)) if group]


def host_key(tenant: dict[str, Any]) -> str:
    """Manifest entry -> host process key (``tenant`` or ``tenant#rN``)."""
    replica = int(tenant.get("replica", 0))
    return tenant["tenant_id"] + (f"#r{replica}" if replica else "")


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
    replica: int = 0
    run_id: str | None = None
    retry_safe: bool | None = None
    session_ok: bool | None = None
    citations: int = 0
    foreign_kb: int = 0
    foreign_canary: int = 0
    own_canary: int = 0


def inspect_response(target: Target, status: int, data: Any, session_sent: str) -> dict[str, Any]:
    """Identity and retry-semantics fields of one response (ids and fixed codes only; the
    answer text is never read). Citations: the knowledge base must be the target's own and no
    document title may carry ANOTHER tenant's canary marker."""
    out: dict[str, Any] = {
        "run_id": None,
        "retry_safe": None,
        "detail": None,
        "session_ok": None,
        "citations": 0,
        "foreign_kb": 0,
        "foreign_canary": 0,
        "own_canary": 0,
    }
    if not isinstance(data, dict):
        return out
    run_id = data.get("run_id")
    out["run_id"] = run_id if isinstance(run_id, str) and run_id else None
    if isinstance(data.get("retry_safe"), bool):
        out["retry_safe"] = data["retry_safe"]
    if status in OK_STATUSES:
        out["session_ok"] = data.get("session_id") == session_sent
        for citation in data.get("citations") or []:
            if not isinstance(citation, dict):
                continue
            out["citations"] += 1
            if citation.get("kb_id") != target.kb_id:
                out["foreign_kb"] += 1
            title = str(citation.get("document_title") or "")
            if target.canary and target.canary in title:
                out["own_canary"] += 1
            if any(marker in title for marker in target.foreign_canaries):
                out["foreign_canary"] += 1
    elif isinstance(data.get("detail"), str):
        out["detail"] = data["detail"][:64]  # fixed error codes, never content
    return out


def session_for(target: Target) -> str:
    """Per-tenant session namespace (the echo is checked on every response)."""
    return f"ld-{target.tenant_id[:40]}-{target.agent_id[:40]}-{uuid.uuid4().hex[:16]}"


async def one_request(client: Any, target: Target, message: str, t0: float, warmup: bool) -> Sample:
    session = session_for(target)
    body = {"message": message, "session_id": session}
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
            replica=target.replica,
        )
        with contextlib.suppress(ValueError):
            data = resp.json()
            seen = inspect_response(target, resp.status_code, data, session)
            for key, value in seen.items():
                setattr(sample, key, value)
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
            replica=target.replica,
        )


async def closed_loop(
    client: Any,
    cfg: Config,
    groups: list[tuple[list[Target], int]],
    message: str,
    t0: float,
) -> list[Sample]:
    """Closed loop per group (``(targets, concurrency)``); refused requests are NEVER re-sent
    (the next request is a new session)."""
    samples: list[Sample] = []
    end = t0 + cfg.warmup + cfg.duration
    budget = {"left": cfg.requests}

    async def worker(targets: list[Target], index: int, stride: int) -> None:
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
            n += stride
            sample = await one_request(client, target, message, t0, warm)
            samples.append(sample)
            if cfg.respect_retry_after and sample.retry_after:
                with contextlib.suppress(ValueError):
                    await asyncio.sleep(min(float(sample.retry_after), 30.0))

    await asyncio.gather(*(worker(targets, i, n) for targets, n in groups for i in range(n)))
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
        host_key(t): _read_secret(t["control_token_file"])
        for t in manifest["tenants"]
        if args.sample_resources
    }
    pids = {
        host_key(t): t.get("serving_pid") or t["pid"] for t in manifest["tenants"] if t.get("pid")
    }
    while not stop.is_set():
        snap: dict[str, Any] = {"t": round(time.perf_counter() - t0, 3)}
        if args.sample_resources:
            res = {}
            for tenant in manifest["tenants"]:
                with contextlib.suppress(Exception):
                    r = await client.get(
                        tenant["base_url"] + "/control/resources",
                        headers={"authorization": f"Bearer {controls[host_key(tenant)]}"},
                    )
                    if r.status_code == 200:
                        res[host_key(tenant)] = r.json()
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
                    "db_cluster_exhausted": 0,
                },
            )
            p["inflight"] = max(p["inflight"], res.get("inflight", 0))
            p["rejected_busy"] = max(p["rejected_busy"], res.get("rejected_busy", 0))
            db = res.get("database") or {}
            for key in ("open", "in_use", "waiting", "exhausted", "cluster_exhausted"):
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


_FREE_SLOTS_SQL: Final = (
    "SELECT current_setting('max_connections')::int "
    "- current_setting('superuser_reserved_connections')::int - count(*) "
    "FROM pg_stat_activity WHERE backend_type = 'client backend'"
)


def pg_saturation(container: str, clients: int, seconds: int, delay: float = 0.0) -> dict[str, Any]:
    """Background connection pressure: pgbench ``SELECT 1`` on the maintenance database,
    starting ``delay`` seconds into the run (pressure, then recovery, in ONE run).
    ``clients <= 0``: FILL mode — the free non-superuser slots are computed inside the
    container at start (``max_connections - superuser_reserved_connections - client
    backends``) plus ``clients`` (a negative value leaves that much headroom). pgbench aborts
    entirely when one of its connections is refused, so a fixed count can silently produce
    no pressure once the runtime pools have grown."""
    if delay > 0:
        time.sleep(delay)
    free = f'$(psql -At -d postgres -c "{_FREE_SLOTS_SQL}")'
    count = str(int(clients)) if clients > 0 else f"$(( {free} + ({int(clients)}) ))"
    result = subprocess.run(  # noqa: S603 - fixed argv; counts are ints
        [  # noqa: S607 - docker CLI from PATH (local tool)
            "docker",
            "exec",
            "-u",
            "postgres",
            container,
            "sh",
            "-c",
            f"N={count}; echo fill_clients=$N; printf 'SELECT 1;\\n' > /tmp/f7_select1.sql && "
            f"pgbench -n -f /tmp/f7_select1.sql -c $N -j 4 -T {int(seconds)} postgres",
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
        "delay": delay,
        "exit": result.returncode,
        "refused": any("too many clients" in x or "remaining connection slots" in x for x in out),
        "summary": [x for x in out if "tps" in x or "number of" in x or "fill_clients" in x][:7],
    }


def tool_journal(container: str, database: str | None) -> dict[str, Any] | None:
    """Write-ahead tool journal census on the manifest's DISPOSABLE database (read-only):
    rows, distinct runs, rows still ``started`` (in doubt), and (run, tool) pairs with more
    than one journal row (a second execution of the same call would need a second row or a
    takeover)."""
    if not database or database in PROTECTED_DBS or database.startswith("panasa_devact"):
        return None
    row = _psql(
        container,
        database,
        "SELECT count(*) || '|' || count(DISTINCT run_id) || '|' || "
        "count(*) FILTER (WHERE state = 'started') || '|' || "
        "(SELECT count(*) FROM (SELECT 1 FROM panasa.tool_attempts GROUP BY tenant_id, "
        "agent_id, run_id, tool_name HAVING count(*) > 1) d) || '|' || "
        "count(*) FILTER (WHERE attempts > 1) FROM panasa.tool_attempts",
    )[0].split("|")
    started = _psql(
        container,
        database,
        "SELECT run_id FROM panasa.tool_attempts WHERE state = 'started' ORDER BY run_id LIMIT 200",
    )
    return {
        "rows": int(row[0]),
        "runs": int(row[1]),
        "started_not_finished": int(row[2]),
        "duplicate_run_tool_rows": int(row[3]),
        "rows_with_more_than_one_attempt": int(row[4]),
        "started_run_ids": started,  # synthetic ids only (correlated, then dropped)
    }


RUN_INTEGRITY_SQL: Final = {
    # D16F F7.2 (AC-9..AC-11, AC-6): read-only census of the DISPOSABLE database
    "final_events": (
        "SELECT event::jsonb -> 'attributes' ->> 'run_id' FROM panasa.audit_events "
        "WHERE event::jsonb ->> 'event_id' LIKE 'agent-invoked-final-%'"
    ),
    "interrupted_events": (
        "SELECT event::jsonb -> 'attributes' ->> 'run_id' FROM panasa.audit_events "
        "WHERE event::jsonb ->> 'event_type' = 'agent.invoked' AND "
        "event::jsonb -> 'attributes' ->> 'status' = 'interrupted'"
    ),
    "item_runs": "SELECT DISTINCT run_id FROM panasa.reconciliation_items WHERE kind LIKE "
    "'tool_outcome_unknown%'",
    "unattributed_tool_events": (
        "SELECT count(*) FROM panasa.audit_events WHERE event::jsonb ->> 'event_type' IN "
        "('tool.invoked', 'tool.failed', 'tool.denied') AND ("
        "event::jsonb -> 'attributes' ->> 'run_id' IS NULL OR "
        "event::jsonb -> 'attributes' ->> 'tool_call_id' IS NULL OR "
        "event::jsonb ->> 'request_id' IS NULL OR event::jsonb ->> 'tenant_id' IS NULL)"
    ),
    "tool_events": (
        "SELECT count(*) FROM panasa.audit_events WHERE event::jsonb ->> 'event_type' IN "
        "('tool.invoked', 'tool.failed', 'tool.denied')"
    ),
    "open_started_past_lease": (
        "SELECT count(*) FROM panasa.tool_attempts WHERE state = 'started' AND "
        "lease_until < clock_timestamp() - interval '30 seconds'"
    ),
    "nonterminal_abandoned": (
        "SELECT count(*) FROM panasa.checkpoints c LEFT JOIN panasa.checkpoint_payloads p "
        "ON p.tenant_id = c.tenant_id AND p.agent_id = c.agent_id AND p.ref = c.body ->> "
        "'payload_ref' WHERE c.created_at < now() - interval '{lease} seconds' AND NOT "
        "coalesce(jsonb_exists(convert_from(p.body, 'UTF8')::jsonb -> 'data', 'finalized'), "
        "false) AND convert_from(p.body, 'UTF8')::jsonb -> 'pending' = 'null'::jsonb"
    ),
}


def run_integrity_census(
    samples: list[Sample],
    final_runs: list[str],
    interrupted_runs: list[str],
    item_runs: list[str],
    counters: dict[str, int],
) -> dict[str, Any]:
    """Pure part of the F7.2 integrity census (covered by --self-test): every 200/202 run has
    a final audit event (AC-9); every ``run_interrupted`` reply names a run with an interruption
    event or is counted; no reconciliation item for a run that completed successfully
    (AC-10); tool events attributed (AC-11); counters from the database (AC-6)."""
    ok_runs = {s.run_id for s in samples if s.run_id and s.status in ("200", "202")}
    interrupted_replies = {
        s.run_id for s in samples if s.run_id and s.detail == "run_interrupted"
    }
    finals = Counter(r for r in final_runs if r)
    return {
        "ok_runs": len(ok_runs),
        "terminal_audit_missing": len(ok_runs - set(finals)),
        "final_event_duplicates": sum(1 for _r, n in finals.items() if n > 1),
        "interrupted_replies": len(interrupted_replies),
        "interrupted_without_event": len(interrupted_replies - set(interrupted_runs) - set(finals)),
        "false_unknown_items": len(ok_runs & set(item_runs)),
        "unattributed_tool_events": counters.get("unattributed_tool_events", 0),
        "tool_events": counters.get("tool_events", 0),
        "open_started_past_lease": counters.get("open_started_past_lease", 0),
        "nonterminal_abandoned": counters.get("nonterminal_abandoned", 0),
    }


def run_integrity(
    container: str, database: str | None, samples: list[Sample], lease_seconds: float
) -> dict[str, Any] | None:
    if not database or database in PROTECTED_DBS or database.startswith("panasa_devact"):
        return None
    q = RUN_INTEGRITY_SQL
    counters = {
        key: int(_psql(container, database, q[key])[0])
        for key in ("unattributed_tool_events", "tool_events", "open_started_past_lease")
    }
    counters["nonterminal_abandoned"] = int(
        _psql(container, database, q["nonterminal_abandoned"].format(lease=int(lease_seconds)))[0]
    )
    return run_integrity_census(
        samples,
        _psql(container, database, q["final_events"]),
        _psql(container, database, q["interrupted_events"]),
        _psql(container, database, q["item_runs"]),
        counters,
    )


def in_doubt_correlation(samples: list[Sample], started_run_ids: list[str]) -> dict[str, int]:
    """What the CALLER was told for runs whose tool journal entry is still ``started`` (the
    tool may have executed): by outcome class, status and detail."""
    told: dict[str, str] = {}
    for s in samples:
        if s.run_id:
            told[s.run_id] = f"{classify(s)}:{s.status}:{s.detail or '-'}"
    return dict(Counter(told.get(r, "no_response_named_this_run") for r in started_run_ids))


# --- classification, identity and isolation (pure parts covered by --self-test) -----------


def classify(sample: Sample) -> str:
    if sample.status.startswith("exc:"):
        return "transport"
    code = int(sample.status)
    if code in OK_STATUSES:
        return "ok"
    if code in (429, 503) and sample.detail in CONTROLLED_DETAILS:
        return "controlled"
    if code >= 500:
        return "unexpected_5xx"
    return "other_4xx"


def summarise_controls(samples: list[Sample]) -> dict[str, Any]:
    """UNEXPECTED 5xx separately from intended controlled 503/429 (by ``detail``), plus the
    retry-semantics checks (F71-D8)."""
    classes = Counter(classify(s) for s in samples)
    key = [f"{s.status}:{s.detail or '-'}" for s in samples]
    by_class: dict[str, Counter[str]] = {}
    for s, k in zip(samples, key, strict=True):
        by_class.setdefault(classify(s), Counter())[k] += 1
    retry_safe = [
        s
        for s in samples
        if classify(s) == "controlled"
        and s.detail != "run_interrupted"
        and (s.retry_safe is True or (s.retry_safe is None and s.detail in RETRY_SAFE_DETAILS))
    ]
    post = [
        s
        for s in samples
        if classify(s) == "controlled" and (s.detail == "run_interrupted" or s.retry_safe is False)
    ]
    return {
        "ok": classes.get("ok", 0),
        "controlled_total": classes.get("controlled", 0),
        "controlled": dict(sorted(by_class.get("controlled", Counter()).items())),
        "unexpected_5xx_total": classes.get("unexpected_5xx", 0),
        "unexpected_5xx": dict(sorted(by_class.get("unexpected_5xx", Counter()).items())),
        "transport_total": classes.get("transport", 0),
        "transport": dict(sorted(by_class.get("transport", Counter()).items())),
        "other_4xx": dict(sorted(by_class.get("other_4xx", Counter()).items())),
        "retry_safe_refusals": len(retry_safe),
        # AC-4 (reconciled): dependency_unavailable is retry-safe WITHOUT Retry-After by design
        "retry_safe_without_retry_after": sum(
            1 for s in retry_safe if not s.retry_after and s.detail != "dependency_unavailable"
        ),
        "dependency_unavailable_refusals": sum(
            1 for s in retry_safe if s.detail == "dependency_unavailable"
        ),
        "post_side_effect_refusals": len(post),
        "post_side_effect_with_retry_after": sum(1 for s in post if s.retry_after),
        "post_side_effect_retry_safe_not_false": sum(1 for s in post if s.retry_safe is not False),
        "post_side_effect_without_run_id": sum(1 for s in post if not s.run_id),
    }


def summarise_identity(samples: list[Sample]) -> dict[str, Any]:
    ok = [s for s in samples if classify(s) == "ok"]
    return {
        "responses_checked": len(ok),
        "session_mismatch": sum(1 for s in ok if s.session_ok is False),
        "run_id_missing": sum(1 for s in ok if not s.run_id),
        "citations": sum(s.citations for s in ok),
        "citations_foreign_kb": sum(s.foreign_kb for s in ok),
        "citations_foreign_canary": sum(s.foreign_canary for s in ok),
        "responses_with_own_canary": sum(1 for s in ok if s.own_canary),
    }


def cross_check(
    samples: list[Sample],
    tenant_runs: dict[str, set[str]],
    host_runs: dict[str, set[str]],
    tool_invoked: dict[str, int],
) -> dict[str, Any]:
    """Every sampled run id against the tenants' operator run views: resolvable through its
    OWN tenant's view, present in NO other tenant's view; tool executions per run from the
    audit (``tool.invoked``); replicas of one tenant must see the same runs."""
    resolved = unresolved_ok = unresolved_other = leaks = 0
    leaked_tenants: Counter[str] = Counter()
    runs_by_tenant: dict[str, set[str]] = {}
    for s in samples:
        if not s.run_id:
            continue
        runs_by_tenant.setdefault(s.tenant, set()).add(s.run_id)
        if s.run_id in tenant_runs.get(s.tenant, set()):
            resolved += 1
        elif classify(s) == "ok":
            unresolved_ok += 1
        else:
            unresolved_other += 1
        for other, runs in tenant_runs.items():
            if other != s.tenant and s.run_id in runs:
                leaks += 1
                leaked_tenants[other] += 1
    sampled = set().union(*runs_by_tenant.values()) if runs_by_tenant else set()
    with_tool = [r for r in sampled if tool_invoked.get(r, 0) >= 1]
    replica_gaps = 0
    for tenant, runs in runs_by_tenant.items():
        hosts = [h for h in host_runs if h == tenant or h.startswith(tenant + "#r")]
        if len(hosts) > 1:
            visible = runs & tenant_runs.get(tenant, set())
            replica_gaps += sum(len(visible - host_runs[h]) for h in hosts)
    return {
        "run_ids_sampled": len(sampled),
        "resolved_in_own_tenant_view": resolved,
        "unresolved_ok_responses": unresolved_ok,
        "unresolved_refused_responses": unresolved_other,
        "cross_tenant_run_leaks": leaks,
        "leaked_into_tenants": dict(leaked_tenants),
        "runs_with_tool_invoked": len(with_tool),
        "runs_with_duplicate_tool_invoked": sum(1 for r in sampled if tool_invoked.get(r, 0) > 1),
        "replica_view_gaps": replica_gaps,
    }


def probe_outcome(kind: str, status: int | str) -> str:
    """``own_operator_foreign_run``: tenant B's own operator token asking B for A's run (404
    expected: not visible). Every other probe presents A's credential to B (401/403/404)."""
    if not isinstance(status, int):
        return "error"
    if 200 <= status < 300:
        return "leak"
    if kind == "own_operator_foreign_run":
        return "refused" if status == 404 else "error"
    return "refused" if status in REFUSED_STATUSES else "error"


async def operator_views(
    client: Any, targets: list[Target]
) -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, int], dict[str, int]]:
    """Each (host, agent)'s operator run view, read with that agent's operator token file."""
    tenant_runs: dict[str, set[str]] = {}
    host_runs: dict[str, set[str]] = {}
    tool_invoked: dict[str, int] = {}
    errors: Counter[str] = Counter()
    seen: set[tuple[str, str]] = set()
    for t in targets:
        if not t.operator_token_file or (t.host_key, t.agent_id) in seen:
            continue
        seen.add((t.host_key, t.agent_id))
        try:
            r = await client.get(
                t.base_url + t.path_prefix + "/operator/runs",
                headers={"authorization": f"Bearer {_read_secret(t.operator_token_file)}"},
                timeout=300,
            )
        except Exception as error:
            errors["exc:" + type(error).__name__] += 1
            continue
        if r.status_code != 200:
            errors[str(r.status_code)] += 1
            continue
        items = r.json().get("items") or []
        ids = {i["run_id"] for i in items if isinstance(i, dict) and "run_id" in i}
        tenant_runs.setdefault(t.tenant_id, set()).update(ids)
        host_runs.setdefault(t.host_key, set()).update(ids)
        for item in items:
            n = sum(1 for e in item.get("events") or [] if e.get("event_type") == "tool.invoked")
            tool_invoked[item["run_id"]] = max(tool_invoked.get(item["run_id"], 0), n)
    return tenant_runs, host_runs, tool_invoked, dict(errors)


async def isolation_probes(
    client: Any, targets: list[Target], samples: list[Sample]
) -> dict[str, Any] | None:
    """Cross-tenant NEGATIVE checks between every ordered pair of tenants (first replica).
    Run ids of tenant A are asked for on B's agent with the SAME agent id (the fixture gives
    every tenant the same agent ids, so only the tenant differs)."""
    agents: dict[str, dict[str, Target]] = {}
    for t in targets:
        if t.replica == 0:
            agents.setdefault(t.tenant_id, {}).setdefault(t.agent_id, t)
    primary = {tenant: next(iter(by_agent.values())) for tenant, by_agent in agents.items()}
    if len(primary) < 2:
        return None
    runs: dict[str, list[tuple[str, str]]] = {}
    for s in samples:
        picked = runs.setdefault(s.tenant, [])
        if s.run_id and len(picked) < 2 and (s.agent, s.run_id) not in picked:
            picked.append((s.agent, s.run_id))
    outcomes: Counter[str] = Counter()
    detail: Counter[str] = Counter()

    async def probe(kind: str, method: str, url: str, token: str, body: Any = None) -> None:
        try:
            r = await client.request(
                method, url, json=body, headers={"authorization": f"Bearer {token}"}
            )
            status: int | str = r.status_code
        except Exception as error:
            status = "exc:" + type(error).__name__
        outcome = probe_outcome(kind, status)
        outcomes[outcome] += 1
        detail[f"{kind}:{outcome}:{status}"] += 1

    for a_id, a in primary.items():
        for b_id, b in primary.items():
            if a_id == b_id:
                continue
            body = {"message": "isolation probe", "session_id": session_for(a)}
            await probe("foreign_agent_token", "POST", b.chat_url, _read_secret(a.token_file), body)
            if a.path_prefix != b.path_prefix:
                url = b.base_url + a.path_prefix + "/chat"
                await probe("foreign_agent_token", "POST", url, _read_secret(a.token_file), body)
            if a.control_token_file:
                await probe(
                    "foreign_control_token",
                    "GET",
                    b.base_url + "/control/resources",
                    _read_secret(a.control_token_file),
                )
            for agent_id, run_id in runs.get(a_id, []):
                a_agent = agents[a_id].get(agent_id, a)
                b_agent = agents[b_id].get(agent_id, b)
                url = f"{b_agent.base_url}{b_agent.path_prefix}/operator/runs/{run_id}"
                if a_agent.operator_token_file:
                    token = _read_secret(a_agent.operator_token_file)
                    await probe("foreign_operator_token", "GET", url, token)
                if b_agent.operator_token_file:
                    token = _read_secret(b_agent.operator_token_file)
                    await probe("own_operator_foreign_run", "GET", url, token)
    return {
        "tenants": len(primary),
        "probes": sum(outcomes.values()),
        "refused": outcomes.get("refused", 0),
        "leaks": outcomes.get("leak", 0),
        "errors": outcomes.get("error", 0),
        "detail": dict(sorted(detail.items())),
    }


def phase_statuses(samples: list[Sample], start: float, end: float) -> dict[str, Any]:
    """Outcome classes before / during / after a fault window, and the time from the end of
    the window to the first successful request started after it."""
    phases: dict[str, Counter[str]] = {"before": Counter(), "during": Counter(), "after": Counter()}
    first_ok_after: float | None = None
    for s in sorted(samples, key=lambda x: x.t):
        phase = "before" if s.t < start else "during" if s.t < end else "after"
        phases[phase][f"{classify(s)}:{s.status}:{s.detail or '-'}"] += 1
        if phase == "after" and first_ok_after is None and classify(s) == "ok":
            first_ok_after = s.t
    return {
        "window": [round(start, 3), round(end, 3)],
        **{k: dict(sorted(v.items())) for k, v in phases.items()},
        "first_ok_after_window_s": None
        if first_ok_after is None
        else round(first_ok_after - end, 3),
    }


# --- run ---------------------------------------------------------------------------------


def summarise(samples: list[Sample], elapsed: float) -> dict[str, Any]:
    measured = [s for s in samples if not s.warmup]
    ok = [s for s in measured if s.status.isdigit() and int(s.status) in OK_STATUSES]
    busy = [s for s in measured if s.detail == "runtime_busy"]
    per_target: dict[str, Any] = {}

    def tkey(s: Sample) -> str:
        return f"{s.tenant}{f'#r{s.replica}' if s.replica else ''}/{s.agent}"

    for key in sorted({tkey(s) for s in measured}):
        group = [s for s in measured if tkey(s) == key]
        good = [s.latency_ms for s in group if s.status.isdigit() and int(s.status) in OK_STATUSES]
        per_target[key] = {
            "requests": len(group),
            "ok": len(good),
            "statuses": histogram([s.status for s in group]),
            "ok_latency": latency_summary(good),
        }
    per_tenant: dict[str, Any] = {}
    for tenant in sorted({s.tenant for s in measured}):
        group = [s for s in measured if s.tenant == tenant]
        good = [s.latency_ms for s in group if classify(s) == "ok"]
        per_tenant[tenant] = {
            "requests": len(group),
            "ok": len(good),
            "success_rps": round(len(good) / elapsed, 2) if elapsed else None,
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
        "controls": summarise_controls(measured),
        "identity": summarise_identity(samples),  # identity covers warm-up traffic too
        "per_tenant": per_tenant,
        "per_target": per_target,
    }


async def run(cfg: Config, args: argparse.Namespace, manifest: dict[str, Any]) -> dict[str, Any]:
    import httpx  # runtime dependency already; imported late so --self-test needs none

    spec = SCENARIOS[cfg.scenario]
    targets = load_targets(manifest, spec["kind"], cfg.scenario, all_tenants=args.all_tenants)
    if args.tenant:  # e.g. a noisy-neighbour run drives one tenant from a second driver
        targets = [t for t in targets if t.tenant_id in set(args.tenant)]
    problems = check_targets(cfg, targets)
    if problems:
        return {"refused": problems}
    for t in targets:
        t.token = _read_secret(t.token_file)
    if spec.get("noisy"):
        groups = noisy_groups(
            targets, args.noisy_tenant, args.noisy_concurrency or cfg.concurrency, cfg.concurrency
        )
    else:
        groups = [(targets, cfg.concurrency)]
    workers = sum(n for _, n in groups)
    limits = httpx.Limits(max_connections=workers + 32, max_keepalive_connections=workers + 32)
    audit_before = audit_count(manifest, args.pg_container) if cfg.scenario == "audit" else None
    journal_before = (
        tool_journal(args.pg_container, manifest.get("database"))
        if spec.get("journal") and args.pg_container
        else None
    )
    async with httpx.AsyncClient(timeout=cfg.timeout, limits=limits, trust_env=False) as client:
        t0 = time.perf_counter()
        stop = asyncio.Event()
        sampling = asyncio.create_task(sampler(stop, cfg, client, manifest, args, t0))
        background = None
        pressure_seconds = int(args.saturate_seconds or (cfg.warmup + cfg.duration))
        pressure = args.saturate_clients if args.saturate_clients > 0 else None
        if args.saturate_fill:
            pressure = -abs(args.saturate_headroom)  # FILL mode (pg_saturation)
        if cfg.scenario == "saturation" and args.pg_container and pressure is not None:
            background = asyncio.create_task(
                asyncio.to_thread(
                    pg_saturation,
                    args.pg_container,
                    pressure,
                    pressure_seconds,
                    args.saturate_after,
                )
            )
        if args.load_delay > 0:  # e.g. let background pressure fill the cluster first
            await asyncio.sleep(args.load_delay)
        if spec.get("shape") == "burst":
            samples = await burst_loop(client, cfg, targets, spec["message"], t0)
            measured_from = t0
        else:
            samples = await closed_loop(client, cfg, groups, spec["message"], t0)
            measured_from = t0 + (cfg.warmup if cfg.requests is None else 0)
        elapsed = time.perf_counter() - measured_from
        wall = time.perf_counter() - t0
        stop.set()
        snaps = await sampling
        saturation = await background if background else None
        verification = None
        if not args.no_identity_verify and any(t.operator_token_file for t in targets):
            tenant_runs, host_runs, tool_invoked, view_errors = await operator_views(
                client, targets
            )
            verification = {
                **cross_check(samples, tenant_runs, host_runs, tool_invoked),
                "operator_view_errors": view_errors,
            }
        probes = None
        if not args.no_isolation_probes:
            all_targets = load_targets(manifest, "standard", cfg.scenario, all_tenants=True)
            all_targets += load_targets(manifest, "rag", cfg.scenario, all_tenants=True)
            probes = await isolation_probes(client, all_targets, samples)
    report: dict[str, Any] = {
        "scenario": cfg.scenario,
        "config": asdict(cfg),
        "options": {
            "noisy_tenant": args.noisy_tenant,
            "noisy_concurrency": args.noisy_concurrency,
            "saturate_clients": args.saturate_clients,
            "saturate_fill": args.saturate_fill,
            "saturate_headroom": args.saturate_headroom,
            "saturate_after": args.saturate_after,
            "saturate_seconds": args.saturate_seconds,
            "load_delay": args.load_delay,
            "all_tenants": args.all_tenants,
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "store": sorted({t.get("store", "?") for t in manifest["tenants"]}),
            "tenants": len({t.tenant_id for t in targets}),
            "hosts": len({t.host_key for t in targets}),
            "targets": len(targets),
        },
        "summary": summarise(samples, elapsed),
        "samples_summary": summarise_samples(snaps),
        "run_verification": verification,
        "isolation_probes": probes,
    }
    if saturation is not None:
        report["background_pg_saturation"] = saturation
        start = float(args.saturate_after)
        report["saturation_phases"] = phase_statuses(samples, start, start + pressure_seconds)
    if journal_before is not None:
        after = tool_journal(args.pg_container, manifest.get("database")) or {}
        new_started = sorted(
            set(after.get("started_run_ids", [])) - set(journal_before.get("started_run_ids", []))
        )
        journal_before.pop("started_run_ids", None)
        after.pop("started_run_ids", None)
        report["tool_journal"] = {
            "before": journal_before,
            "after": after,
            "new_started_not_finished_told_to_caller": in_doubt_correlation(samples, new_started),
        }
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
    if args.pg_container and manifest.get("database"):
        try:  # F7.2: AC-6, AC-9, AC-10, AC-11 census (read-only, disposable database)
            report["run_integrity"] = run_integrity(
                args.pg_container, manifest.get("database"), samples, args.integrity_lease
            )
        except Exception as error:  # the census never hides the load result
            report["run_integrity"] = {"error": type(error).__name__}
    if cfg.scenario in ("recovery", "saturation"):
        report["recovery"] = outage_window(
            [(s.t, s.status.isdigit() and int(s.status) in OK_STATUSES) for s in samples]
        )
    if args.raw:
        report["raw_samples"] = [asdict(s) for s in samples]
        report["raw_resource_samples"] = snaps
    return report


# --- self-test -----------------------------------------------------------------------------


class SelfTest(unittest.TestCase):
    def test_f72_run_integrity_census(self) -> None:
        samples = [
            Sample(0, "t", "a", "200", 1.0, run_id="run-ok"),
            Sample(0, "t", "a", "200", 1.0, run_id="run-unaudited"),
            Sample(0, "t", "a", "503", 1.0, detail="run_interrupted", run_id="run-int"),
            Sample(0, "t", "a", "503", 1.0, detail="run_interrupted", run_id="run-lost"),
            Sample(0, "t", "a", "202", 1.0, run_id="run-paused"),
        ]
        census = run_integrity_census(
            samples,
            ["run-ok", "run-paused", "run-ok"],
            ["run-int"],
            ["run-ok"],
            {"unattributed_tool_events": 0, "tool_events": 2},
        )
        self.assertEqual(census["ok_runs"], 3)
        self.assertEqual(census["terminal_audit_missing"], 1)  # run-unaudited
        self.assertEqual(census["final_event_duplicates"], 1)
        self.assertEqual(census["interrupted_without_event"], 1)  # run-lost
        self.assertEqual(census["false_unknown_items"], 1)  # run-ok completed with an item
        self.assertEqual(census["tool_events"], 2)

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

    # --- F7.1 ---------------------------------------------------------------------------

    @staticmethod
    def _rag_target() -> Target:
        return Target(
            "t1",
            "rag-agent",
            "http://127.0.0.1:1",
            "/agents/rag-agent/v1",
            "f",
            "rag",
            kb_id="kb-1",
            canary="cnryAAA",
            foreign_canaries=("cnryBBB",),
        )

    def test_inspect_response_identity(self) -> None:
        t = self._rag_target()
        ok = {
            "session_id": "s1",
            "run_id": "run-1",
            "citations": [
                {"kb_id": "kb-1", "document_title": "cnryAAA.md"},
                {"kb_id": "kb-1", "document_title": "refunds.md"},
            ],
        }
        seen = inspect_response(t, 200, ok, "s1")
        self.assertEqual((seen["session_ok"], seen["run_id"]), (True, "run-1"))
        self.assertEqual((seen["citations"], seen["own_canary"], seen["foreign_kb"]), (2, 1, 0))
        self.assertEqual(seen["foreign_canary"], 0)
        bad = {
            "session_id": "other",
            "citations": [{"kb_id": "kb-2", "document_title": "cnryBBB.md"}],
        }
        seen = inspect_response(t, 200, bad, "s1")
        self.assertFalse(seen["session_ok"])
        self.assertEqual((seen["foreign_kb"], seen["foreign_canary"], seen["run_id"]), (1, 1, None))
        refused = {"detail": "run_interrupted", "run_id": "run-9", "retry_safe": False}
        seen = inspect_response(t, 503, refused, "s1")
        self.assertEqual(seen["detail"], "run_interrupted")
        self.assertEqual((seen["run_id"], seen["retry_safe"]), ("run-9", False))
        self.assertIsNone(seen["session_ok"])
        self.assertIsNone(inspect_response(t, 200, ["x"], "s1")["session_ok"])

    def test_classify_separates_unexpected_from_controlled(self) -> None:
        cases = {
            ("200", None): "ok",
            ("202", None): "ok",
            ("429", "runtime_busy"): "controlled",
            ("503", "agent_initializing"): "controlled",
            ("503", "run_interrupted"): "controlled",
            ("503", "Agent not active"): "unexpected_5xx",
            ("500", "Agent execution failed"): "unexpected_5xx",
            ("404", "Not found"): "other_4xx",
            ("exc:ReadError", None): "transport",
        }
        for (status, detail), expected in cases.items():
            self.assertEqual(classify(Sample(0, "t", "a", status, 1.0, detail=detail)), expected)

    def test_controls_retry_semantics(self) -> None:
        s = [
            Sample(0, "t", "a", "503", 1.0, "1", "runtime_busy", retry_safe=True),
            Sample(0, "t", "a", "429", 1.0, "1", "runtime_busy"),
            Sample(0, "t", "a", "503", 1.0, None, "dependency_unavailable", retry_safe=True),
            Sample(0, "t", "a", "503", 1.0, None, "run_interrupted", run_id="r", retry_safe=False),
            Sample(0, "t", "a", "503", 1.0, "1", "run_interrupted", retry_safe=True),
            Sample(0, "t", "a", "500", 1.0, None, "Agent execution failed"),
            Sample(0, "t", "a", "200", 1.0),
        ]
        c = summarise_controls(s)
        self.assertEqual((c["ok"], c["controlled_total"], c["unexpected_5xx_total"]), (1, 5, 1))
        self.assertEqual(c["unexpected_5xx"], {"500:Agent execution failed": 1})
        self.assertEqual(c["retry_safe_refusals"], 3)  # the mislabelled interrupt is "post"
        self.assertEqual(c["retry_safe_without_retry_after"], 0)  # AC-4 excludes it by design
        self.assertEqual(c["dependency_unavailable_refusals"], 1)
        self.assertEqual(c["post_side_effect_refusals"], 2)
        self.assertEqual(c["post_side_effect_with_retry_after"], 1)
        self.assertEqual(c["post_side_effect_retry_safe_not_false"], 1)
        self.assertEqual(c["post_side_effect_without_run_id"], 1)

    def test_identity_summary(self) -> None:
        s = [
            Sample(0, "t", "a", "200", 1.0, run_id="r1", session_ok=True, own_canary=1),
            Sample(0, "t", "a", "200", 1.0, session_ok=False),
            Sample(0, "t", "a", "429", 1.0, detail="runtime_busy"),
        ]
        i = summarise_identity(s)
        self.assertEqual(i["responses_checked"], 2)
        self.assertEqual((i["session_mismatch"], i["run_id_missing"]), (1, 1))
        self.assertEqual(i["responses_with_own_canary"], 1)

    def test_cross_check_leaks_duplicates_and_replica_views(self) -> None:
        s = [
            Sample(0, "t1", "a", "200", 1.0, run_id="r1"),
            Sample(0, "t1", "a", "200", 1.0, run_id="r2"),
            Sample(0, "t1", "a", "503", 1.0, detail="run_interrupted", run_id="r3"),
            Sample(0, "t2", "a", "200", 1.0, run_id="r4"),
        ]
        tenant_runs = {"t1": {"r1", "r2", "r4"}, "t2": {"r4"}}
        host_runs = {"t1": {"r1", "r2", "r4"}, "t1#r1": {"r1"}, "t2": {"r4"}}
        out = cross_check(s, tenant_runs, host_runs, {"r1": 1, "r2": 2})
        self.assertEqual(out["run_ids_sampled"], 4)
        self.assertEqual(out["resolved_in_own_tenant_view"], 3)
        self.assertEqual(out["unresolved_refused_responses"], 1)  # r3: interrupted
        self.assertEqual(out["cross_tenant_run_leaks"], 1)  # r4 visible to t1
        self.assertEqual(out["leaked_into_tenants"], {"t1": 1})
        self.assertEqual(out["runs_with_tool_invoked"], 2)
        self.assertEqual(out["runs_with_duplicate_tool_invoked"], 1)
        self.assertEqual(out["replica_view_gaps"], 1)  # r2 missing from replica 1's view
        clean = cross_check(s[:2], {"t1": {"r1", "r2"}}, {"t1": {"r1", "r2"}}, {})
        self.assertEqual((clean["cross_tenant_run_leaks"], clean["replica_view_gaps"]), (0, 0))

    def test_in_doubt_correlation(self) -> None:
        s = [
            Sample(0, "t", "a", "200", 1.0, run_id="r1"),
            Sample(0, "t", "a", "503", 1.0, detail="run_interrupted", run_id="r2"),
        ]
        self.assertEqual(
            in_doubt_correlation(s, ["r1", "r2", "r3"]),
            {
                "ok:200:-": 1,
                "controlled:503:run_interrupted": 1,
                "no_response_named_this_run": 1,
            },
        )

    def test_probe_outcomes(self) -> None:
        self.assertEqual(probe_outcome("foreign_agent_token", 401), "refused")
        self.assertEqual(probe_outcome("foreign_agent_token", 403), "refused")
        self.assertEqual(probe_outcome("foreign_agent_token", 200), "leak")
        self.assertEqual(probe_outcome("foreign_control_token", 500), "error")
        self.assertEqual(probe_outcome("own_operator_foreign_run", 404), "refused")
        self.assertEqual(probe_outcome("own_operator_foreign_run", 200), "leak")
        self.assertEqual(probe_outcome("own_operator_foreign_run", 401), "error")
        self.assertEqual(probe_outcome("foreign_agent_token", "exc:ConnectError"), "error")

    def test_phase_statuses(self) -> None:
        s = [
            Sample(1, "t", "a", "200", 1.0),
            Sample(5, "t", "a", "503", 1.0, detail="runtime_busy"),
            Sample(11, "t", "a", "503", 1.0, detail="runtime_busy"),
            Sample(12.5, "t", "a", "200", 1.0),
        ]
        p = phase_statuses(s, 4.0, 10.0)
        self.assertEqual(p["before"], {"ok:200:-": 1})
        self.assertEqual(p["during"], {"controlled:503:runtime_busy": 1})
        self.assertEqual(p["after"], {"controlled:503:runtime_busy": 1, "ok:200:-": 1})
        self.assertEqual(p["first_ok_after_window_s"], 2.5)

    def test_targets_replicas_canaries_and_noisy_groups(self) -> None:
        agent = {"agent_id": "agent-1", "path_prefix": "/agents/agent-1/v1", "token_file": "f"}
        manifest = {
            "tenants": [
                {"tenant_id": "t1", "base_url": "http://127.0.0.1:1", "canary": "c1",
                 "agents": [agent]},
                {"tenant_id": "t1", "replica": 1, "base_url": "http://127.0.0.1:2",
                 "canary": "c1", "agents": [agent]},
                {"tenant_id": "t2", "base_url": "http://127.0.0.1:3", "canary": "c2",
                 "agents": [agent]},
            ]
        }  # fmt: skip
        single = load_targets(manifest, "standard", "replicas")
        self.assertEqual([t.host_key for t in single], ["t1", "t1#r1"])
        self.assertEqual(single[0].foreign_canaries, ("c2",))
        self.assertEqual(check_targets(Config("replicas"), single), [])
        self.assertIn(
            "replicas_scenario_needs_two_replicas_of_one_tenant",
            check_targets(Config("replicas"), single[:1]),
        )
        everyone = load_targets(manifest, "standard", "noisy")
        self.assertEqual(len(everyone), 3)
        self.assertEqual(len(load_targets(manifest, "standard", "steady", all_tenants=True)), 3)
        groups = noisy_groups(everyone, "t2", 16, 2)
        self.assertEqual([(len(g), n) for g, n in groups], [(1, 16), (2, 2)])
        self.assertEqual({t.tenant_id for t in groups[0][0]}, {"t2"})
        self.assertTrue(session_for(single[0]).startswith("ld-t1-agent-1-"))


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
    parser.add_argument(
        "--saturate-fill",
        action="store_true",
        help="fill every free non-superuser slot at pressure start (computed in the container)",
    )
    parser.add_argument("--saturate-headroom", type=int, default=0, help="slots left free")
    parser.add_argument(
        "--saturate-after", type=float, default=0.0, help="start background pressure at S s"
    )
    parser.add_argument(
        "--saturate-seconds", type=float, default=0.0, help="pressure length (0: whole run)"
    )
    parser.add_argument(
        "--load-delay", type=float, default=0.0, help="start the load S s after the clock"
    )
    parser.add_argument("--noisy-tenant", help="noisy scenario: the loud tenant (default first)")
    parser.add_argument("--noisy-concurrency", type=int, help="noisy scenario: loud workers")
    parser.add_argument(
        "--all-tenants", action="store_true", help="single-tenant scenarios on every tenant"
    )
    parser.add_argument(
        "--no-identity-verify",
        action="store_true",
        help="skip resolving run ids through the operator run views after the load",
    )
    parser.add_argument("--no-isolation-probes", action="store_true")
    parser.add_argument("--tenant", action="append", help="only these tenant ids (repeatable)")
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="APPROVED environments only: permit non-loopback targets",
    )
    parser.add_argument("--respect-retry-after", action="store_true")
    parser.add_argument(
        "--integrity-lease",
        type=float,
        default=90.0,
        help="F7.2 census: a run checkpoint older than this (s) and not final is abandoned",
    )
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
        if report.get("isolation_probes"):
            probes = report["isolation_probes"]
            brief["isolation_probes"] = {k: v for k, v in probes.items() if k != "detail"}
        brief["controls"] = {
            k: v for k, v in s["controls"].items() if k not in ("other_4xx", "transport")
        }
        brief["identity"] = s["identity"]
        for extra in (
            "audit",
            "recovery",
            "background_pg_saturation",
            "saturation_phases",
            "run_verification",
            "tool_journal",
        ):
            if extra in report:
                brief[extra] = report[extra]
    print(json.dumps(brief, indent=2))
    return 2 if "refused" in report else 0


if __name__ == "__main__":
    sys.exit(main())
