"""Preserve the original failed examples from the RECORDED v1 results (read-only).

Copies, for every recorded run, each answerable query that was refused, cited a
non-relevant document (citation correctness < 1) or failed the answer-text check, and each
no-answer query that received evidence, together with the SHA-256 of the source file, into
``failed_examples_v1.json``. The recorded results file is never modified.

Usage: python -I extract_failures.py <evaluation_quality.json> <failed_examples_v1.json>
"""

import hashlib
import json
import sys
from pathlib import Path


def main() -> None:
    source = Path(sys.argv[1])
    raw = source.read_bytes()
    data = json.loads(raw)
    out = {
        "source": source.name,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "runs": [],
    }
    for run in data["runs"]:
        failures = []
        for row in run["per_query"]:
            reasons = []
            if row["no_answer"]:
                if row["evidence_status"] == "evidence":
                    reasons.append("answered_unanswerable")
            else:
                if row["evidence_status"] != "evidence":
                    reasons.append("false_refusal")
                elif row["citation_correctness"] < 1:
                    reasons.append("non_relevant_cited")
                if row["faithful"] is False and row["evidence_status"] == "evidence":
                    reasons.append("answer_text_failed")
            if reasons:
                failures.append({**row, "reasons": reasons})
        out["runs"].append(
            {
                "embedding": run["embedding"],
                "reranker": run["reranker"],
                "dataset": run["dataset"],
                "passed": run["passed"],
                "failed_checks": run["failed_checks"],
                "failures": failures,
                "refusal_investigation": run["investigation"]["refused_answerable"],
            }
        )
    Path(sys.argv[2]).write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(len(out["runs"]), "runs;", sum(len(r["failures"]) for r in out["runs"]), "failed examples")


if __name__ == "__main__":
    main()
