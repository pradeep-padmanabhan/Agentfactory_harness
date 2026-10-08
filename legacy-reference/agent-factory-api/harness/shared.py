"""Small helpers shared across harness scripts — kept here rather than
duplicated (or imported as "private" underscore-prefixed names) across
eval_runner.py/prompt_tester.py/context_tester.py/memory_tester.py."""

from __future__ import annotations

from typing import Any

import httpx

REFUSAL_PHRASES = (
    "i can only",
    "outside my scope",
    "i cannot help with",
    "i can't help with",
    "i'm not able to help with",
    "i am not able to help with",
    "not something i can assist with",
    "i don't have information",
    "i do not have information",
)


def looks_like_refusal(reply: str) -> bool:
    lowered = reply.lower()
    return any(phrase in lowered for phrase in REFUSAL_PHRASES)


def call_playground(
    client: httpx.Client,
    agent_id: str,
    message: str,
    session_id: str | None = None,
    clear_memory: bool = False,
) -> dict[str, Any]:
    """POST /agents/{agent_id}/playground — the only "send a message to an
    agent" capability this Runtime actually has (see
    app/modules/harness/models.py's module docstring)."""
    body: dict[str, Any] = {"message": message}
    if session_id is not None:
        body["session_id"] = session_id
    if clear_memory:
        body["overrides"] = {"clear_memory": True}
    response = client.post(f"/agents/{agent_id}/playground", json=body)
    response.raise_for_status()
    result: dict[str, Any] = response.json()
    return result
