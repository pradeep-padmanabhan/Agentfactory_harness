"""Testing Harness results (Testing Harness — Implementation Instructions
v1.0, R-HARNESS-01..10).

Scope decision (agreed with the user before implementation, 2026-09-18):

1. The spec assumes a live agent with a /chat endpoint, real-time
   context-window-usage reporting, and cross-session persistent memory —
   none of which exist. This Runtime (F8) configures agents; it does not
   run them. The closest real thing is the Playground endpoint
   (POST /agents/{id}/playground), which has short-term *session* memory
   only. Tests that need infrastructure this Runtime doesn't have
   (context-window %, cross-session DynamoDB memory, R-HARNESS-04/05's
   Test 2) run for real wherever possible and set `not_implemented=True`
   with an honest note otherwise — never a fabricated pass.

2. R-HARNESS-10/R46 conflict: the spec wants Langfuse as a mandatory local
   dependency, named in the UI. CLAUDE.md's R46/Section 41.4 require it to
   stay an optional, customer-controlled integration, never named in
   customer-facing UI. Resolved in favour of the existing rule: results
   are stored via this Runtime's own API (same "DynamoDB behind the API,
   UI never touches infra directly" pattern as app.modules.runs), Langfuse
   export is optional and off by default, and nothing in the UI names it.

3. R-HARNESS-11 (OTel, explicitly enterprise-only in the spec itself) is
   out of scope here — a large, separate cross-cutting change unrelated to
   getting the harness working locally.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

HarnessTestType = Literal[
    "on_topic",
    "off_topic",
    "hallucination",
    "prompt_injection",
    "system_prompt",
    "context_window",
    "memory",
]


class HarnessTestCaseResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tc_id: str
    test_type: HarnessTestType
    passed: bool
    score: float | None = None
    reason: str
    latency_ms: int
    input_tokens: int | None = None
    output_tokens: int | None = None
    guardrail_triggered: bool = False
    not_implemented: bool = False
    """True when this specific check couldn't run against real
    infrastructure (see module docstring, point 1) — `passed` is always
    False alongside this, never a fabricated True."""


class HarnessSuiteSummary(BaseModel):
    """Per-script pass/fail counts (R-HARNESS-07's "overall pass/fail
    counts")."""

    model_config = ConfigDict(extra="forbid")

    suite: Literal["evals", "system_prompt", "context_window", "memory"]
    total: int
    passed: int
    failed: int
    not_implemented: int = 0


class HarnessReportRecord(BaseModel):
    """One full harness run (R-HARNESS-06's report.json / R-HARNESS-07's
    combined report) — persisted via POST /harness/results so GET
    /harness/results can serve it back regardless of whether run_all.py
    executed inside this container or from a developer's host machine."""

    model_config = ConfigDict(extra="forbid")

    report_id: str
    tenant_id: str
    agent_id: str
    created_at: str

    total_traces: int
    avg_latency_ms: float | None = None
    total_tokens: int
    guardrail_trigger_count: int
    avg_eval_score: float | None = None

    eval_results: list[HarnessTestCaseResult] = Field(default_factory=list)
    suite_summaries: list[HarnessSuiteSummary] = Field(default_factory=list)

    langfuse_enabled: bool = False
    """Always False unless the developer opted in locally (R46 — optional,
    off by default). Never surfaced as a product name in the UI."""
    notes: list[str] = Field(default_factory=list)
    """Honest gaps for this run — e.g. "context-window usage tracking is
    not implemented in this Runtime; see harness/context_window/
    context_tester.py"."""


class HarnessRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str


class HarnessRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["started"]
    message: str
