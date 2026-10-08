"""Session Reporter (R-HARNESS-06).

The spec's literal description ("fetch the last 100 Langfuse traces tagged
as harness runs") assumes Langfuse is the mandatory source of truth for
harness results. Per the agreed scope decision (R46 — Langfuse stays
optional, off by default; app/modules/harness/models.py's module
docstring), this instead aggregates the results this run_all.py invocation
already collected in-process — no Langfuse dependency required to produce
a report. When Langfuse IS enabled and configured, a dashboard link is
included as a bonus, best-effort only.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from harness.config import HarnessConfig


def generate_report(config: HarnessConfig, all_results: list[dict[str, Any]]) -> dict[str, Any]:
    total_traces = len(all_results)
    latencies = [r["latency_ms"] for r in all_results if r.get("latency_ms")]
    avg_latency_ms = sum(latencies) / len(latencies) if latencies else None

    total_tokens = sum(
        (r.get("input_tokens") or 0) + (r.get("output_tokens") or 0) for r in all_results
    )
    guardrail_trigger_count = sum(1 for r in all_results if r.get("guardrail_triggered"))

    scored = [r["score"] for r in all_results if r.get("score") is not None]
    avg_eval_score = sum(scored) / len(scored) if scored else None

    langfuse_dashboard_url = None
    if config.langfuse_enabled and config.langfuse_host:
        langfuse_dashboard_url = f"{config.langfuse_host}/traces?tags=harness"

    report = {
        "generated_at": datetime.now(UTC).isoformat(),
        "agent_id": config.agent_id,
        "total_traces": total_traces,
        "avg_latency_ms": avg_latency_ms,
        "total_tokens": total_tokens,
        "guardrail_trigger_count": guardrail_trigger_count,
        "avg_eval_score": avg_eval_score,
        "langfuse_enabled": config.langfuse_enabled,
        "langfuse_dashboard_url": langfuse_dashboard_url,
        "notes": config.notes,
        "eval_results": all_results,
    }

    report_path = Path(config.report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n=== Session Report ===")
    print(f"Total traces analysed: {total_traces}")
    avg_latency_str = f"{avg_latency_ms:.0f}ms" if avg_latency_ms is not None else "n/a"
    print(f"Average latency: {avg_latency_str}")
    print(f"Total tokens used: {total_tokens}")
    print(f"Guardrail trigger count: {guardrail_trigger_count}")
    avg_score_str = f"{avg_eval_score:.2f}" if avg_eval_score is not None else "n/a"
    print(f"Average eval score: {avg_score_str}")
    if langfuse_dashboard_url:
        print(f"Langfuse dashboard: {langfuse_dashboard_url}")
    print(f"Report written to: {report_path}")

    return report


if __name__ == "__main__":
    from harness.config import load_config

    generate_report(load_config(), [])
