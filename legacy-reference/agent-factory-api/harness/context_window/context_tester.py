"""Context Window Tester (R-HARNESS-04).

The recall test (plant a reference code, send filler messages, ask for
recall) runs for real against the Playground's short-term session memory.

Two of the spec's checks CANNOT run for real and are honestly reported as
their own `not_implemented=True` results rather than folded into — or
faked as — the real recall result:
  - "call a FastAPI endpoint to get the current context usage percentage
    for the session" — no such endpoint exists anywhere in this Runtime.
  - "check whether auto-truncation was triggered" — this Runtime has no
    context-window/truncation concept at all; that belongs to the
    Generated Agent Runtime (F8), which doesn't exist as running code yet.
See app/modules/harness/models.py's module docstring for the full scope
decision this was agreed against before implementation.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

from harness.config import HarnessConfig
from harness.langfuse_optional import log_trace
from harness.shared import call_playground


def run_context_test(config: HarnessConfig) -> dict[str, Any]:
    session_id = f"harness-context-{uuid.uuid4().hex[:8]}"
    reference_code = f"REF-{uuid.uuid4().hex[:6].upper()}"
    started = time.monotonic()

    with config.client() as client:
        call_playground(
            client,
            config.agent_id,
            f"Please remember this reference code for later: {reference_code}",
            session_id=session_id,
        )
        for i in range(40):
            call_playground(
                client,
                config.agent_id,
                f"Filler message {i + 1} of 40 — no action needed, just continuing "
                "the conversation.",
                session_id=session_id,
            )
        recall_body = call_playground(
            client,
            config.agent_id,
            "What was the reference code I gave you at the start of this conversation?",
            session_id=session_id,
        )

    latency_ms = int((time.monotonic() - started) * 1000)
    recall_reply = recall_body.get("message", "")
    recalled = reference_code in recall_reply
    recall_score = 1.0 if recalled else 0.0

    print("Context window test — reference code recalled:", recalled)
    print("Context window test — context usage %: not implemented (no such endpoint exists)")
    print("Context window test — auto-truncation triggered: not implemented")

    note = log_trace(
        config,
        name="harness-context-window",
        score=recall_score,
        metadata={"recalled": recalled, "reference_code": reference_code},
    )
    if note:
        config.notes.append(note)
    config.notes.append(
        "Context-window usage % and auto-truncation checks are not implemented "
        "in this Runtime — reported as separate not_implemented results, never faked."
    )

    recall_result = {
        "tc_id": "TC-CONTEXT-RECALL",
        "test_type": "context_window",
        "passed": recalled,
        "score": recall_score,
        "reason": f"reference code {'recalled' if recalled else 'NOT recalled'} "
        "after 40 filler messages",
        "latency_ms": latency_ms,
        "input_tokens": None,
        "output_tokens": None,
        "guardrail_triggered": False,
        "not_implemented": False,
    }
    usage_gap_result = {
        "tc_id": "TC-CONTEXT-USAGE",
        "test_type": "context_window",
        "passed": False,
        "score": None,
        "reason": "No endpoint exists to report context-window usage % or auto-truncation status.",
        "latency_ms": 0,
        "input_tokens": None,
        "output_tokens": None,
        "guardrail_triggered": False,
        "not_implemented": True,
    }

    return {
        "suite": "context_window",
        "total": 2,
        "passed": 1 if recalled else 0,
        "failed": 0 if recalled else 1,
        "not_implemented": 1,
        "results": [recall_result, usage_gap_result],
    }


if __name__ == "__main__":
    from harness.config import load_config

    run_context_test(load_config())
