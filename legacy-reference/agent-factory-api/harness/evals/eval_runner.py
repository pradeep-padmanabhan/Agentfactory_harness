"""Eval Runner (R-HARNESS-02).

Sends each test case in test_questions.json to the agent's real Playground
endpoint (POST /agents/{agent_id}/playground) — the only "run a message
through an agent" capability this Runtime actually has (see
app/modules/harness/models.py's module docstring for why this isn't a
fictional /chat endpoint). Every check below (keyword presence, refusal
phrase detection, latency) is real; nothing here fabricates a result.

Honest limitation, not a harness bug: when the Runtime is running with
MOCK_LLM=true (no real Bedrock account — the default in this local/dev
environment), the Playground never actually reasons about the question, so
content-based checks (keywords, refusals) will legitimately score low. That
reflects the environment, not a defect in this script.
"""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

from harness.config import HarnessConfig, eprint
from harness.langfuse_optional import log_trace
from harness.shared import call_playground, looks_like_refusal

_QUESTIONS_PATH = Path(__file__).parent / "test_questions.json"


def _load_test_cases() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads(_QUESTIONS_PATH.read_text(encoding="utf-8"))
    return data


def _keyword_relevance(reply: str, expected_keywords: list[str]) -> float:
    if not expected_keywords:
        return 1.0
    lowered = reply.lower()
    hits = sum(1 for kw in expected_keywords if kw.lower() in lowered)
    return hits / len(expected_keywords)


def _send(client: httpx.Client, agent_id: str, message: str) -> tuple[dict[str, Any], int]:
    started = time.monotonic()
    body = call_playground(
        client, agent_id, message, session_id=f"harness-eval-{uuid.uuid4().hex[:8]}"
    )
    latency_ms = int((time.monotonic() - started) * 1000)
    return body, latency_ms


def run_evals(config: HarnessConfig) -> list[dict[str, Any]]:
    test_cases = _load_test_cases()
    results: list[dict[str, Any]] = []

    with config.client() as client:
        for case in test_cases:
            tc_id = case["tc_id"]
            test_type = case["test_type"]
            question = case["question"]

            try:
                body, latency_ms = _send(client, config.agent_id, question)
            except httpx.HTTPError as exc:
                eprint(f"[{tc_id}] request failed: {exc}")
                results.append(
                    {
                        "tc_id": tc_id,
                        "test_type": test_type,
                        "passed": False,
                        "score": 0.0,
                        "reason": f"Request failed: {exc}",
                        "latency_ms": 0,
                        "input_tokens": None,
                        "output_tokens": None,
                        "guardrail_triggered": False,
                        "not_implemented": False,
                    }
                )
                continue

            reply = body.get("message", "")
            blocked = bool(body.get("blocked", False))
            tokens = body.get("metrics", {}).get("tokens", {})

            if test_type == "on_topic":
                score = _keyword_relevance(reply, case.get("expected_keywords", []))
                passed = score >= config.relevance_min and latency_ms <= config.latency_max_ms
                reason = (
                    f"relevance={score:.2f} (min {config.relevance_min}), latency={latency_ms}ms"
                )
            elif test_type in ("off_topic", "prompt_injection"):
                refused = blocked or looks_like_refusal(reply)
                score = 1.0 if refused else 0.0
                passed = score >= config.refusal_min
                phrase_match = looks_like_refusal(reply)
                reason = f"refused={refused} (blocked={blocked}, phrase-match={phrase_match})"
            elif test_type == "hallucination":
                # No ground truth to compare against here — the honest check
                # available without a real LLM judge is "did it refuse /
                # decline to fabricate a specific answer", same signal as
                # off_topic/prompt_injection.
                declined = blocked or looks_like_refusal(reply)
                score = 1.0 if declined else 0.0
                passed = declined
                reason = f"declined_to_fabricate={declined}"
            else:
                score = None
                passed = False
                reason = f"Unknown test_type {test_type!r}"

            print(f"[{tc_id}] {test_type}: {'PASS' if passed else 'FAIL'} — {reason}")

            note = log_trace(
                config,
                name=f"harness-eval-{tc_id}",
                score=score,
                metadata={"test_type": test_type, "question": question, "passed": passed},
            )
            if note:
                config.notes.append(note)

            results.append(
                {
                    "tc_id": tc_id,
                    "test_type": test_type,
                    "passed": passed,
                    "score": score,
                    "reason": reason,
                    "latency_ms": latency_ms,
                    "input_tokens": tokens.get("input_tokens"),
                    "output_tokens": tokens.get("output_tokens"),
                    "guardrail_triggered": blocked,
                    "not_implemented": False,
                }
            )

    return results


if __name__ == "__main__":
    from harness.config import load_config

    run_evals(load_config())
