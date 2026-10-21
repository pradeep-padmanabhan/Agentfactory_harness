"""Runs the D16-C C2 dependency review in the isolated compose project and writes one
evidence file. Host side, standard library only:

    python deploy/local/c2/run_review.py <evidence.json>

Generates throwaway S3 identities (``.run/``, gitignored), starts SeaweedFS and ClamAV on
the internal network, runs ``review.py`` phases in the client container, records resource
use (``docker stats``) and container egress probes, stops ClamAV to prove fail-closed, and
removes everything (``down -v``)."""

import json
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
RUN = HERE / ".run"
COMPOSE = ["docker", "compose", "-f", str(HERE / "compose.yaml")]


def sh(*args: str, check: bool = True, timeout: float = 900) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*COMPOSE, *args], capture_output=True, text=True, check=check, timeout=timeout
    )


def identities() -> None:
    RUN.mkdir(exist_ok=True)
    keys = {
        who: {"access": "AK" + secrets.token_hex(9).upper(), "secret": secrets.token_urlsafe(30)}
        for who in ("admin", "tenant_a", "tenant_b")
    }

    def identity(name: str, actions: list[str]) -> dict[str, Any]:
        k = keys[name]
        return {
            "name": name,
            "credentials": [{"accessKey": k["access"], "secretKey": k["secret"]}],
            "actions": actions,
        }

    config = {
        "identities": [
            identity("admin", ["Admin", "Read", "Write", "List", "Tagging"]),
            identity("tenant_a", ["Read:panasa-docs-a", "Write:panasa-docs-a", "List:panasa-docs-a"]),
            identity("tenant_b", ["Read:panasa-docs-b", "Write:panasa-docs-b", "List:panasa-docs-b"]),
        ]
    }
    (RUN / "keys.json").write_text(json.dumps(keys), encoding="utf-8")
    (RUN / "s3.json").write_text(json.dumps(config), encoding="utf-8")


def wait(service: str, probe: list[str], limit: float) -> float:
    started = time.monotonic()
    while time.monotonic() - started < limit:
        if sh("exec", "-T", service, *probe, check=False).returncode == 0:
            return round(time.monotonic() - started, 1)
        time.sleep(2)
    raise SystemExit(f"{service} did not become ready")


def stats() -> dict[str, Any]:
    ids = sh("ps", "-q").stdout.split()
    if not ids:
        return {}
    out = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{json .}}", *ids],
        capture_output=True, text=True, check=True,
    ).stdout
    rows = [json.loads(line) for line in out.splitlines() if line.strip()]
    return {r["Name"]: {"cpu": r["CPUPerc"], "memory": r["MemUsage"]} for r in rows}


def client(phase: str) -> dict[str, Any]:
    done = sh("run", "--rm", "client", phase, check=False)
    report_file = RUN / f"{phase}.json"
    report = json.loads(report_file.read_text(encoding="utf-8")) if report_file.exists() else {}
    report["client_stdout"] = done.stdout.strip()[-2000:]
    report["client_exit"] = done.returncode
    if done.returncode != 0 and not report.get("checks"):
        report["client_stderr"] = done.stderr.strip()[-4000:]
    return report


def container_egress(service: str) -> str:
    probe = sh("exec", "-T", service, "sh", "-c",
               "wget -q -T 5 -O- https://1.1.1.1 >/dev/null 2>&1 && echo CONNECTED || echo refused",
               check=False)
    return probe.stdout.strip() or probe.stderr.strip()


def main() -> None:
    evidence = Path(sys.argv[1])
    identities()
    sh("down", "-v", check=False)
    result: dict[str, Any] = {"images": {}}
    try:
        t0 = time.monotonic()
        sh("up", "-d", "seaweedfs", "clamav")
        result["seaweedfs_ready_s"] = wait(
            "seaweedfs", ["sh", "-c", "wget -q -O /dev/null http://127.0.0.1:9333/cluster/status"], 180
        )
        result["clamav_ready_s"] = wait("clamav", ["clamdscan", "--ping", "1"], 600)
        result["startup_total_s"] = round(time.monotonic() - t0, 1)
        time.sleep(5)
        result["stats_idle"] = stats()
        result["container_egress"] = {s: container_egress(s) for s in ("seaweedfs", "clamav")}
        result["phases"] = {p: client(p) for p in ("egress", "s3", "clamav")}
        result["stats_after_load"] = stats()
        result["clamd_config"] = sh(
            "exec", "-T", "clamav", "sh", "-c",
            "grep -E '^(AlertExceedsMax|Max|StreamMax|AlertEncrypted)' /etc/clamav/clamd.conf",
            check=False,
        ).stdout.split("\n")
        sh("stop", "clamav")
        result["phases"]["down"] = client("down")
    finally:
        sh("down", "-v", check=False)
    phases = result.get("phases", {})
    result["passed"] = bool(phases) and all(p.get("passed") for p in phases.values()) and all(
        v != "CONNECTED" for v in result.get("container_egress", {}).values()
    )
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("C2 review:", "PASSED" if result["passed"] else "FAILED")
    for name, phase in phases.items():
        print(" ", name, phase.get("client_stdout", ""))


if __name__ == "__main__":
    main()
