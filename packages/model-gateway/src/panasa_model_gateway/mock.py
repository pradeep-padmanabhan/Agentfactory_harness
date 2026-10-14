"""Deterministic offline adapter for LOCAL_MOCK (correction 9).

No network, no SDK, no credentials. Behaviour, from the last user turn:

- the turn carries tool results → ``mock: completed after N tool result(s)``;
- the user text contains a line ``#tool <provider-safe-name> <json object>`` naming an
  offered tool → that tool call (synthetic test directive);
- otherwise → ``mock answer (<N> characters received)``. The reply never echoes input.

Tool-call ids are unique per call (safe across resumes in new processes). Token counts are a
deterministic over-count (⌈characters / 4⌉) and respect ``max_tokens``.
``script`` lets tests queue exact ``ProviderResult``s or ``ProviderError``s first.
"""

import json
import math
import re
import uuid
from collections.abc import Iterable
from typing import Any, Final

from panasa_model_gateway.adapter import (
    PROVIDER_SAFE_TOOL_NAME,
    ProviderCall,
    ProviderResult,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
)
from panasa_model_gateway.errors import ProviderError

_DIRECTIVE: Final = re.compile(r"^#tool\s+([A-Za-z0-9_-]{1,64})\s+(\{.*\})\s*$", re.MULTILINE)


def _chars(call: ProviderCall) -> int:
    total = len(call.system)
    for turn in call.turns:
        for block in turn.blocks:
            if isinstance(block, TextBlock):
                total += len(block.text)
            elif isinstance(block, ToolUseBlock):
                total += len(block.name) + len(json.dumps(block.input))
            else:
                total += len(json.dumps(block.content, default=str))
    for tool in call.tools:
        total += len(tool.name) + len(tool.description) + len(json.dumps(tool.input_schema))
    return total


class MockAdapter:
    """``ModelProviderAdapter`` for ``adapter: mock`` routes."""

    local_test_only: Final = True

    def __init__(self, script: Iterable[ProviderResult | ProviderError] = ()) -> None:
        self._script: list[ProviderResult | ProviderError] = list(script)
        self.calls: list[ProviderCall] = []

    @property
    def kind(self) -> str:
        return "mock"

    @property
    def tool_name_pattern(self) -> re.Pattern[str]:
        return PROVIDER_SAFE_TOOL_NAME

    async def count_input_tokens(self, call: ProviderCall) -> int | None:
        return math.ceil(_chars(call) / 4)

    async def invoke(self, call: ProviderCall) -> ProviderResult:
        self.calls.append(call)
        if self._script:
            item = self._script.pop(0)
            if isinstance(item, ProviderError):
                raise item
            return item
        input_tokens = math.ceil(_chars(call) / 4)
        last = call.turns[-1]
        results = [b for b in last.blocks if isinstance(b, ToolResultBlock)]
        if results:
            return self._text(
                f"mock: completed after {len(results)} tool result(s)", call, input_tokens
            )
        text = "\n".join(b.text for b in last.blocks if isinstance(b, TextBlock))
        offered = {t.name for t in call.tools}
        match = _DIRECTIVE.search(text)
        if match and match.group(1) in offered:
            try:
                arguments: Any = json.loads(match.group(2))
            except json.JSONDecodeError:
                arguments = None
            if isinstance(arguments, dict):
                use = ToolUseBlock(
                    tool_use_id=f"mock-{uuid.uuid4().hex[:16]}",
                    name=match.group(1),
                    input=arguments,
                )
                output = min(call.max_tokens, math.ceil(len(json.dumps(arguments)) / 4) + 8)
                return ProviderResult(
                    input_tokens=input_tokens,
                    output_tokens=output,
                    stop_reason="tool_use",
                    tool_uses=(use,),
                )
        return self._text(f"mock answer ({len(text)} characters received)", call, input_tokens)

    @staticmethod
    def _text(text: str, call: ProviderCall, input_tokens: int) -> ProviderResult:
        output = math.ceil(len(text) / 4)
        if output > call.max_tokens:
            return ProviderResult(
                input_tokens=input_tokens,
                output_tokens=call.max_tokens,
                stop_reason="max_tokens",
                text=text[: call.max_tokens * 4],
            )
        return ProviderResult(
            input_tokens=input_tokens, output_tokens=output, stop_reason="stop", text=text
        )
