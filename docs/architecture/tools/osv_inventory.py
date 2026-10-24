"""Read-only OSV advisory inventory of one uv.lock (D16-D legacy advisory review).

For every registry package pinned in the lock: every OSV advisory affecting the pinned
version, with aliases, severity, summary, the fixed version(s) and whether the package is
a direct dependency of the project (from the lock's root package). The lock and the
project are never modified.

Usage: python -I osv_inventory.py <uv.lock> <inventory.json>
"""

import json
import sys
import tomllib
import urllib.request
from pathlib import Path


def http_json(url: str, body: object | None = None) -> dict[str, object]:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - fixed host
        result: dict[str, object] = json.load(response)
        return result


def fixed_versions(vuln: dict[str, object], name: str) -> list[str]:
    out = []
    for affected in vuln.get("affected", []):  # type: ignore[attr-defined]
        if affected.get("package", {}).get("name", "").lower().replace("_", "-") != name:
            continue
        for rng in affected.get("ranges", []):
            out += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    return sorted(set(out))


def main() -> None:
    lock = tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    packages = lock["package"]
    roots = [p for p in packages if p.get("source", {}).get("editable") == "." or p.get("source", {}).get("virtual") == "."]
    direct = {d["name"] for r in roots for d in r.get("dependencies", [])}
    dev = {d["name"] for r in roots for g in r.get("dev-dependencies", {}).values() for d in g}
    pins = sorted({(p["name"], p["version"]) for p in packages if "registry" in p.get("source", {})})
    queries = [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in pins]
    results = http_json("https://api.osv.dev/v1/querybatch", {"queries": queries})["results"]
    rows, seen = [], set()
    for (name, version), result in zip(pins, results, strict=True):  # type: ignore[arg-type]
        for ref in result.get("vulns", []):
            vuln = http_json(f"https://api.osv.dev/v1/vulns/{ref['id']}")
            aliases = sorted(vuln.get("aliases", []))  # type: ignore[arg-type]
            key = (name, version, tuple(sorted([ref["id"], *aliases])))
            if key in seen:  # the same advisory under GHSA and PYSEC ids
                continue
            seen.add(key)
            rows.append(
                {
                    "package": name,
                    "version": version,
                    "relation": "direct" if name in direct else "dev" if name in dev else "transitive",
                    "id": ref["id"],
                    "aliases": aliases,
                    "severity": (vuln.get("database_specific") or {}).get("severity"),  # type: ignore[union-attr]
                    "cvss": [s.get("score") for s in vuln.get("severity", [])],  # type: ignore[union-attr]
                    "summary": vuln.get("summary") or str(vuln.get("details", ""))[:160],
                    "fixed": fixed_versions(vuln, name),
                    "published": vuln.get("published"),
                }
            )
    report = {
        "lock": str(Path(sys.argv[1])).replace("\\", "/"),
        "packages_scanned": len(pins),
        "advisory_records": sum(len(r.get("vulns", [])) for r in results),  # type: ignore[union-attr]
        "distinct_advisories": len(rows),
        "advisories": rows,
    }
    Path(sys.argv[2]).write_text(json.dumps(report, indent=1), encoding="utf-8", newline="\n")
    print(report["packages_scanned"], "packages;", report["advisory_records"], "advisory records;",
          report["distinct_advisories"], "distinct advisories")


if __name__ == "__main__":
    main()
