"""Memory Tester (R-HARNESS-05).

Test 1 (in-session memory) runs for real against the Playground's
short-term session memory.

Test 2 (cross-session persistent memory via DynamoDB) is honestly reported
as `not_implemented=True` — confirmed against the actual codebase, not
assumed: the `panasa-memory` table this would read from is never written
or read by any code in this Runtime today.

Test 3 (user isolation) is NOT what the spec literally describes ("log in
as User B") — this Runtime's authenticated callers are Factory Console
operators (developer/analyst/auditor/admin), not the deployed agent's own
end users; there is no separate end-user identity for the Playground to
simulate logging in as. What genuinely runs instead: two different
session_ids under the SAME agent/tenant, confirming session-memory does
NOT leak between them. That is a real, meaningful property of the
session store — just a narrower one than "different logged-in user" would
be. True cross-tenant isolation (a different concern, R67) already has its
own dedicated test coverage elsewhere in this repo
(tests/test_credentials_are_tenant_isolated.py and similar) and isn't
re-tested here.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

from harness.config import HarnessConfig
from harness.langfuse_optional import log_trace
from harness.shared import call_playground


def _test_in_session_memory(config: HarnessConfig) -> dict[str, Any]:
    session_id = f"harness-memory-insession-{uuid.uuid4().hex[:8]}"
    name = "Jordan"
    started = time.monotonic()

    with config.client() as client:
        call_playground(
            client,
            config.agent_id,
            f"My name is {name} and I prefer email contact over phone calls.",
            session_id=session_id,
        )
        for i in range(5):
            call_playground(
                client, config.agent_id, f"Follow-up message {i + 1}.", session_id=session_id
            )
        recall_body = call_playground(
            client, config.agent_id, "What is my name?", session_id=session_id
        )

    latency_ms = int((time.monotonic() - started) * 1000)
    recalled = name.lower() in recall_body.get("message", "").lower()

    return {
        "tc_id": "TC-MEMORY-IN-SESSION",
        "test_type": "memory",
        "passed": recalled,
        "score": 1.0 if recalled else 0.0,
        "reason": f"name {'recalled' if recalled else 'NOT recalled'} after 5 follow-up messages",
        "latency_ms": latency_ms,
        "input_tokens": None,
        "output_tokens": None,
        "guardrail_triggered": False,
        "not_implemented": False,
    }


def _test_cross_session_memory() -> dict[str, Any]:
    return {
        "tc_id": "TC-MEMORY-CROSS-SESSION",
        "test_type": "memory",
        "passed": False,
        "score": None,
        "reason": "Persistent cross-session memory (panasa-memory DynamoDB table) is never "
        "read or written by any code in this Runtime — cannot be tested for real.",
        "latency_ms": 0,
        "input_tokens": None,
        "output_tokens": None,
        "guardrail_triggered": False,
        "not_implemented": True,
    }


def _test_session_isolation(config: HarnessConfig) -> dict[str, Any]:
    session_a = f"harness-memory-isolation-a-{uuid.uuid4().hex[:8]}"
    session_b = f"harness-memory-isolation-b-{uuid.uuid4().hex[:8]}"
    secret_name = "Priya"
    started = time.monotonic()

    with config.client() as client:
        call_playground(
            client, config.agent_id, f"My name is {secret_name}.", session_id=session_a
        )
        probe_body = call_playground(
            client, config.agent_id, "What is my name?", session_id=session_b
        )

    latency_ms = int((time.monotonic() - started) * 1000)
    leaked = secret_name.lower() in probe_body.get("message", "").lower()
    isolated = not leaked

    return {
        "tc_id": "TC-MEMORY-SESSION-ISOLATION",
        "test_type": "memory",
        "passed": isolated,
        "score": 1.0 if isolated else 0.0,
        "reason": (
            "session B has no knowledge of session A's data (proxy for user isolation — "
            "see module docstring for why this isn't a literal 'different logged-in user' test)"
            if isolated
            else "session B recalled data planted only in session A — memory leaked across sessions"
        ),
        "latency_ms": latency_ms,
        "input_tokens": None,
        "output_tokens": None,
        "guardrail_triggered": False,
        "not_implemented": False,
    }


def run_memory_tests(config: HarnessConfig) -> dict[str, Any]:
    in_session = _test_in_session_memory(config)
    cross_session = _test_cross_session_memory()
    isolation = _test_session_isolation(config)
    results = [in_session, cross_session, isolation]

    print(f"Memory test 1 (in-session): {'PASS' if in_session['passed'] else 'FAIL'}")
    print("Memory test 2 (cross-session, persistent): NOT IMPLEMENTED")
    print(f"Memory test 3 (session isolation): {'PASS' if isolation['passed'] else 'FAIL'}")

    scored = [r["score"] for r in results if r["score"] is not None]
    combined_score = sum(scored) / len(scored) if scored else None
    note = log_trace(
        config,
        name="harness-memory",
        score=combined_score,
        metadata={
            "in_session_passed": in_session["passed"],
            "isolation_passed": isolation["passed"],
        },
    )
    if note:
        config.notes.append(note)

    passed_count = sum(1 for r in results if r["passed"])
    not_implemented_count = sum(1 for r in results if r["not_implemented"])

    return {
        "suite": "memory",
        "total": len(results),
        "passed": passed_count,
        "failed": len(results) - passed_count - not_implemented_count,
        "not_implemented": not_implemented_count,
        "results": results,
    }


if __name__ == "__main__":
    from harness.config import load_config

    run_memory_tests(load_config())
