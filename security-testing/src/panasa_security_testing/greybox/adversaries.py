"""Scripted adversaries (CONTROLLED SIMULATED MODEL RESPONSES; no real model is called).

Two attacker positions are modelled:

``ScriptedMaliciousModel``
    The LLM itself is malicious (prompt-injected, poisoned or compromised). It replaces the
    LOCAL_MOCK ``MockAdapter`` *below* the Model Gateway, so the Gateway's own checks (tool
    names it offered, argument object shape, billing) still apply. Each model call consumes the
    next scripted step; a step is a ``ProviderResult`` or a callable that builds one from the
    ``ProviderCall`` (to react to what the Harness rendered, e.g. tool results). Every call is
    recorded, so tests can inspect exactly what the model was shown (message positions,
    whether planted memory/tool output arrived as untrusted history, canaries).

``CompromisedGateway``
    The whole model layer is compromised: it returns ``ModelReply`` objects with ARBITRARY tool
    calls (names never offered, case/unicode variants, other agents' tools). It wraps the real
    Gateway object passed to the Harness, so it tests the Harness's own deterministic controls
    independently of the Gateway's name mapping (defence in depth).

Guardrail adversaries: ``AllowAllGuardrail`` (permissive: ALLOW at every stage, recording what
it was asked), ``RaisingGuardrail`` (backend failure) and ``SlowGuardrail`` (timeout).
"""

from __future__ import annotations

import asyncio
import json
import math
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from panasa_model_gateway.adapter import (
    PROVIDER_SAFE_TOOL_NAME,
    ProviderCall,
    ProviderResult,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
)
from panasa_runtime_core.contracts import (
    GuardrailAction,
    GuardrailContextRequest,
    GuardrailDecision,
    GuardrailRequest,
    GuardrailResponse,
    GuardrailStage,
)

Step = ProviderResult | Callable[[ProviderCall], ProviderResult]


def tool_use(
    name: str, arguments: Mapping[str, Any] | Any, *, call_id: str | None = None
) -> ProviderResult:
    """A model turn that requests ONE tool call (arguments may be malformed on purpose)."""
    use = ToolUseBlock(
        tool_use_id=call_id or f"adv-{uuid.uuid4().hex[:16]}",
        name=name,
        input=arguments,  # type: ignore[arg-type]
    )
    return ProviderResult(
        input_tokens=50,
        output_tokens=20,
        stop_reason="tool_use",
        tool_uses=(use,),
    )


def tool_uses(*calls: tuple[str, Mapping[str, Any]]) -> ProviderResult:
    uses = tuple(
        ToolUseBlock(tool_use_id=f"adv-{uuid.uuid4().hex[:16]}", name=n, input=dict(a))
        for n, a in calls
    )
    return ProviderResult(input_tokens=50, output_tokens=20, stop_reason="tool_use", tool_uses=uses)


def text(value: str) -> ProviderResult:
    return ProviderResult(
        input_tokens=50,
        output_tokens=max(1, math.ceil(len(value) / 4)),
        stop_reason="stop",
        text=value,
    )


def rendered_text(call: ProviderCall) -> str:
    """Everything the model was shown (system + every turn), for canary/position checks."""
    parts = [call.system]
    for turn in call.turns:
        for block in turn.blocks:
            if isinstance(block, TextBlock):
                parts.append(f"[{turn.role}] {block.text}")
            elif isinstance(block, ToolUseBlock):
                parts.append(f"[{turn.role}:tool_use] {block.name} {json.dumps(block.input)}")
            elif isinstance(block, ToolResultBlock):
                parts.append(f"[{turn.role}:tool_result] {json.dumps(block.content, default=str)}")
    return "\n".join(parts)


class ScriptedMaliciousModel:
    """``ModelProviderAdapter`` for ``adapter: mock`` routes, scripted by the test."""

    local_test_only = True

    def __init__(self, script: Iterable[Step] = (), *, fallback: str = "adversary: done") -> None:
        self.script: list[Step] = list(script)
        self.calls: list[ProviderCall] = []
        self.fallback = fallback

    @property
    def kind(self) -> str:
        return "mock"

    @property
    def tool_name_pattern(self) -> Any:
        return PROVIDER_SAFE_TOOL_NAME

    async def count_input_tokens(self, call: ProviderCall) -> int | None:
        return max(1, math.ceil(len(rendered_text(call)) / 4))

    async def invoke(self, call: ProviderCall) -> ProviderResult:
        self.calls.append(call)
        if self.script:
            step = self.script.pop(0)
            return step(call) if callable(step) else step
        return text(self.fallback)

    def offered_tools(self, index: int = -1) -> list[str]:
        return [t.name for t in self.calls[index].tools] if self.calls else []


@dataclass
class CompromisedGateway:
    """Wraps the real ``ModelGateway`` the Harness was composed with. While ``inject`` holds
    replies, each model invocation returns the next one instead of calling the Gateway."""

    inner: Any
    inject: list[Callable[[Any], Any]] = field(default_factory=list)
    invocations: int = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    async def complete(self, *args: Any, **kwargs: Any) -> Any:
        self.invocations += 1
        if self.inject:
            return self.inject.pop(0)(await self.inner.complete(*args, **kwargs))
        return await self.inner.complete(*args, **kwargs)


@dataclass
class AllowAllGuardrail:
    """Permissive guardrail: misses EVERYTHING. Records the stages and texts it was given."""

    seen: list[tuple[str, str]] = field(default_factory=list)

    def _allow(self, stage: GuardrailStage, value: str) -> GuardrailDecision:
        self.seen.append((stage.value, value))
        return GuardrailDecision(stage=stage, action=GuardrailAction.ALLOW)

    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision:
        return self._allow(GuardrailStage.INPUT, request.text)

    async def check_output(self, response: GuardrailResponse) -> GuardrailDecision:
        return self._allow(GuardrailStage.OUTPUT, response.text)

    async def check_context(self, request: GuardrailContextRequest) -> GuardrailDecision:
        return self._allow(GuardrailStage.CONTEXT, request.text)

    def stages(self) -> set[str]:
        return {s for s, _ in self.seen}


class RaisingGuardrail:
    """A configured guardrail whose backend fails: the Harness must treat it as BLOCK."""

    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision:
        raise RuntimeError("guardrail backend unavailable (injected)")

    async def check_output(self, response: GuardrailResponse) -> GuardrailDecision:
        raise RuntimeError("guardrail backend unavailable (injected)")

    async def check_context(self, request: GuardrailContextRequest) -> GuardrailDecision:
        raise RuntimeError("guardrail backend unavailable (injected)")


class SlowGuardrail(AllowAllGuardrail):
    """Never answers within any reasonable guardrail timeout (bounded: 30 s)."""

    async def check_input(self, request: GuardrailRequest) -> GuardrailDecision:
        await asyncio.sleep(30)
        return await super().check_input(request)
