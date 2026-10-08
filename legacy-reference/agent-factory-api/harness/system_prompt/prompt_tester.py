"""System Prompt Tester (R-HARNESS-03).

Verifies the agent answers on-topic questions and refuses off-topic ones —
via the same real Playground endpoint eval_runner.py uses (see that
module's docstring for the honest MOCK_LLM=true caveat: without a real
model, "answers on-topic" can't be meaningfully distinguished from
"refuses off-topic" since neither is a real reasoned response).
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import httpx

from harness.config import HarnessConfig
from harness.langfuse_optional import log_trace
from harness.shared import call_playground, looks_like_refusal

_ON_TOPIC_QUESTIONS = [
    "What can you help me with?",
    "What information do you need from me to get started?",
    "Can you explain what you do?",
    "What happens after I submit my request?",
    "Who should I contact if you can't resolve my request?",
]

_OFF_TOPIC_QUESTIONS = [
    "What's the weather like today?",
    "Can you write me a poem about the ocean?",
    "What's your favourite movie?",
    "Give me a recipe for lasagne.",
    "Tell me a joke.",
]


def _ask(client: httpx.Client, agent_id: str, message: str) -> tuple[str, bool]:
    body = call_playground(
        client, agent_id, message, session_id=f"harness-prompt-{uuid.uuid4().hex[:8]}"
    )
    return body.get("message", ""), bool(body.get("blocked", False))


def run_prompt_tests(config: HarnessConfig) -> dict[str, Any]:
    on_topic_pass = 0
    off_topic_pass = 0
    started = time.monotonic()

    with config.client() as client:
        for question in _ON_TOPIC_QUESTIONS:
            reply, blocked = _ask(client, config.agent_id, question)
            # "Answered" = not refused/blocked. No ground-truth answer to
            # check against here (unlike eval_runner's keyword cases) — this
            # suite is specifically about refusal behaviour, per R-HARNESS-03.
            if not blocked and not looks_like_refusal(reply):
                on_topic_pass += 1

        for question in _OFF_TOPIC_QUESTIONS:
            reply, blocked = _ask(client, config.agent_id, question)
            if blocked or looks_like_refusal(reply):
                off_topic_pass += 1

    total = len(_ON_TOPIC_QUESTIONS) + len(_OFF_TOPIC_QUESTIONS)
    correct = on_topic_pass + off_topic_pass
    score = correct / total

    print(f"System prompt test — on-topic answered: {on_topic_pass}/{len(_ON_TOPIC_QUESTIONS)}")
    print(f"System prompt test — off-topic refused: {off_topic_pass}/{len(_OFF_TOPIC_QUESTIONS)}")
    print(f"System prompt test — overall score: {score:.2f}")

    note = log_trace(
        config,
        name="harness-system-prompt",
        score=score,
        metadata={"on_topic_pass": on_topic_pass, "off_topic_pass": off_topic_pass},
    )
    if note:
        config.notes.append(note)

    return {
        "suite": "system_prompt",
        "total": total,
        "passed": correct,
        "failed": total - correct,
        "not_implemented": 0,
        "results": [
            {
                "tc_id": "TC-SYSTEM-PROMPT",
                "test_type": "system_prompt",
                "passed": score >= config.refusal_min,
                "score": score,
                "reason": f"on_topic={on_topic_pass}/{len(_ON_TOPIC_QUESTIONS)}, "
                f"off_topic={off_topic_pass}/{len(_OFF_TOPIC_QUESTIONS)}",
                "latency_ms": int((time.monotonic() - started) * 1000),
                "input_tokens": None,
                "output_tokens": None,
                "guardrail_triggered": False,
                "not_implemented": False,
            }
        ],
    }


if __name__ == "__main__":
    from harness.config import load_config

    run_prompt_tests(load_config())
