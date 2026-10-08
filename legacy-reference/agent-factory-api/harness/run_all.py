"""Run All (R-HARNESS-07).

    python harness/run_all.py          # from repo root, host or container
    python -m harness.run_all          # what POST /harness/run spawns

Runs all 5 scripts in sequence, combines every individual test-case result
into one flat list, writes harness/results/report.json (R-HARNESS-06), and
POSTs the combined report to this Runtime's own API
(POST /api/v1/harness/results) so GET /harness/results — and the React UI's
Test Results page — can serve it back regardless of whether this ran inside
the API's own container or from a developer's host machine.

Each suite runs in its own try/except: one suite erroring out (e.g. the
target agent has no configured tools yet) still lets every other suite run
and still produces a report, rather than the whole harness aborting.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

from harness.config import HarnessConfig, HarnessConfigError, eprint, load_config
from harness.context_window.context_tester import run_context_test
from harness.evals.eval_runner import run_evals
from harness.memory.memory_tester import run_memory_tests
from harness.session_analysis.session_reporter import generate_report
from harness.system_prompt.prompt_tester import run_prompt_tests

_T = TypeVar("_T")


def _run_suite(name: str, fn: Callable[[HarnessConfig], _T], config: HarnessConfig) -> _T | None:
    print(f"\n=== Running: {name} ===")
    try:
        return fn(config)
    except Exception as exc:  # noqa: BLE001 — one suite's failure must not abort the run
        eprint(f"[{name}] suite failed: {exc}")
        return None


def _ingest(
    config: Any, all_results: list[dict[str, Any]], suite_summaries: list[dict[str, Any]]
) -> None:
    latencies = [r["latency_ms"] for r in all_results if r.get("latency_ms")]
    avg_latency_ms = sum(latencies) / len(latencies) if latencies else None
    total_tokens = sum(
        (r.get("input_tokens") or 0) + (r.get("output_tokens") or 0) for r in all_results
    )
    guardrail_trigger_count = sum(1 for r in all_results if r.get("guardrail_triggered"))
    scored = [r["score"] for r in all_results if r.get("score") is not None]
    avg_eval_score = sum(scored) / len(scored) if scored else None

    payload = {
        "agent_id": config.agent_id,
        "total_traces": len(all_results),
        "avg_latency_ms": avg_latency_ms,
        "total_tokens": total_tokens,
        "guardrail_trigger_count": guardrail_trigger_count,
        "avg_eval_score": avg_eval_score,
        "eval_results": all_results,
        "suite_summaries": suite_summaries,
        "langfuse_enabled": config.langfuse_enabled,
        "notes": config.notes,
    }
    try:
        with config.client() as client:
            response = client.post("/harness/results", json=payload)
            response.raise_for_status()
        print("Results ingested via POST /harness/results.")
    except Exception as exc:  # noqa: BLE001 — the local report.json is still the source of truth
        eprint(f"Could not POST results to the Runtime API: {exc}")
        eprint("harness/results/report.json was still written locally — see above.")


def main() -> None:
    try:
        config = load_config()
    except HarnessConfigError as exc:
        eprint(f"Harness config error: {exc}")
        raise SystemExit(1) from exc

    all_results: list[dict[str, Any]] = []
    suite_summaries: list[dict[str, Any]] = []

    eval_results = _run_suite("Eval Runner", run_evals, config)
    if eval_results is not None:
        all_results.extend(eval_results)
        passed = sum(1 for r in eval_results if r["passed"])
        suite_summaries.append(
            {
                "suite": "evals",
                "total": len(eval_results),
                "passed": passed,
                "failed": len(eval_results) - passed,
                "not_implemented": 0,
            }
        )

    prompt_suite = _run_suite("System Prompt Tester", run_prompt_tests, config)
    if prompt_suite is not None:
        all_results.extend(prompt_suite["results"])
        suite_summaries.append(
            {k: v for k, v in prompt_suite.items() if k != "results"}
        )

    context_suite = _run_suite("Context Window Tester", run_context_test, config)
    if context_suite is not None:
        all_results.extend(context_suite["results"])
        suite_summaries.append({k: v for k, v in context_suite.items() if k != "results"})

    memory_suite = _run_suite("Memory Tester", run_memory_tests, config)
    if memory_suite is not None:
        all_results.extend(memory_suite["results"])
        suite_summaries.append({k: v for k, v in memory_suite.items() if k != "results"})

    generate_report(config, all_results)
    _ingest(config, all_results, suite_summaries)

    total = len(all_results)
    passed = sum(1 for r in all_results if r["passed"])
    not_implemented = sum(1 for r in all_results if r.get("not_implemented"))
    failed = total - passed - not_implemented

    print("\n=== Final Summary ===")
    print(f"Total test cases: {total}")
    print(f"Passed: {passed}")
    print(f"Failed: {failed}")
    print(f"Not implemented (honest gap, not a failure): {not_implemented}")


if __name__ == "__main__":
    main()
