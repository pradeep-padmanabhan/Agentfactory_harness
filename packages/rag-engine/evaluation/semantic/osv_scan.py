"""Query OSV (api.osv.dev) for every registry package pinned in uv.lock.

Usage: python -I osv_scan.py <uv.lock> <report.json>
Exit status 1 if any advisory matches a pinned version.
"""

import json
import sys
import tomllib
import urllib.request
from pathlib import Path


def post(url: str, body: object) -> dict[str, object]:
    request = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - fixed host
        result: dict[str, object] = json.load(response)
        return result


def main() -> None:
    lock = tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    pins = sorted(
        {
            (p["name"], p["version"].split("+")[0])
            for p in lock["package"]
            if "registry" in p.get("source", {})
        }
    )
    queries = [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in pins]
    results = post("https://api.osv.dev/v1/querybatch", {"queries": queries})["results"]
    findings = []
    for (name, version), result in zip(pins, results, strict=True):  # type: ignore[arg-type]
        for vuln in result.get("vulns", []):
            detail = urllib.request.urlopen(  # noqa: S310
                f"https://api.osv.dev/v1/vulns/{vuln['id']}", timeout=60
            )
            data = json.load(detail)
            findings.append(
                {
                    "package": name,
                    "version": version,
                    "id": vuln["id"],
                    "aliases": data.get("aliases", []),
                    "summary": data.get("summary", ""),
                    "severity": [s.get("score") for s in data.get("severity", [])],
                    "database_specific": data.get("database_specific", {}).get("severity"),
                }
            )
    report = {"scanned": [f"{n}=={v}" for n, v in pins], "findings": findings}
    Path(sys.argv[2]).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"{len(pins)} packages, {len(findings)} findings")
    for f in findings:
        print(f"  {f['package']}=={f['version']}: {f['id']} {f['aliases']} "
              f"{f['database_specific']} {f['summary']}")
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
