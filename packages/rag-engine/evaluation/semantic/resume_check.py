"""Crash-resume evidence for the evaluation harness.

snapshot <results.json> <snapshot.json>
    Record the SHA-256 of every completed run (canonical JSON) and the list of run keys.
verify <results.json> <snapshot.json> <expected_runs> <report.json>
    After the resumed run: every snapshotted run is still present and byte-identical
    (canonical JSON), no (embedding, reranker, dataset) key appears twice, and the number
    of runs equals the expected matrix size.

Usage: python -I resume_check.py snapshot|verify ...
"""

import hashlib
import json
import sys
from pathlib import Path


def digests(results: Path) -> dict[str, str]:
    data = json.loads(results.read_text(encoding="utf-8"))
    out = {}
    for run in data["runs"]:
        key = f"{run['embedding']}|{run['reranker']}|{run['dataset']}"
        canonical = json.dumps(run, sort_keys=True, separators=(",", ":"))
        out.setdefault(key, [])
        out[key].append(hashlib.sha256(canonical.encode()).hexdigest())  # type: ignore[attr-defined]
    return out  # type: ignore[return-value]


def main() -> None:
    mode = sys.argv[1]
    results = Path(sys.argv[2])
    if mode == "snapshot":
        Path(sys.argv[3]).write_text(json.dumps(digests(results), indent=1), encoding="utf-8")
        print("snapshot of", len(digests(results)), "runs")
        return
    before = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
    after = digests(results)
    expected = int(sys.argv[4])
    report = {
        "runs_before_crash": len(before),
        "runs_after_resume": sum(len(v) for v in after.values()),
        "expected_runs": expected,
        "duplicates": sorted(k for k, v in after.items() if len(v) > 1),
        "lost": sorted(k for k in before if k not in after),
        "changed": sorted(k for k, v in before.items() if k in after and after[k][0] != v[0]),
    }
    report["passed"] = (
        not report["duplicates"]
        and not report["lost"]
        and not report["changed"]
        and report["runs_after_resume"] == expected
    )
    Path(sys.argv[5]).write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps(report))
    sys.exit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
