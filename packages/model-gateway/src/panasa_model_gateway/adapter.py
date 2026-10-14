"""Provider adapter contract (Phase 5 §3.1).

The gateway hands an adapter a fully normalised, provider-neutral ``ProviderCall``:

- ``system``: the ONE trusted instruction string (the verified definition's system prompt).
  Nothing else is ever placed there (correction 1). Untrusted context, plan and tool content
  arrive as user-role text blocks that keep their trust labels, or as tool results.
- ``turns``: strictly alternating ``user``/``assistant`` turns starting with ``user``.
  Tool uses and their results are paired by id.
- tool names are already provider-safe (``tool_names.ToolNameMap``); the adapter never
  sees or returns Harness names.

Adapters never receive run ids, tenant ids, credentials or any option other than the
inference parameters below, and must never log prompt or tool content.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from panasa_model_gateway.catalog import ModelRoute

PROVIDER_SAFE_TOOL_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
"""Bedrock Converse ``ToolSpecification.name`` (verified in botocore 1.43.78)."""


@dataclass(frozen=True, slots=True)
class TextBlock:
    text: str


@dataclass(frozen=True, slots=True)
class ToolUseBlock:
    tool_use_id: str
    name: str
    input: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ToolResultBlock:
    tool_use_id: str
    status: Literal["success", "error"]
    content: Any
    """Plain JSON (object, list, string, number, boolean or null)."""


Block = TextBlock | ToolUseBlock | ToolResultBlock


@dataclass(frozen=True, slots=True)
class Turn:
    role: Literal["user", "assistant"]
    blocks: tuple[Block, ...]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ProviderCall:
    route: ModelRoute
    system: str
    turns: tuple[Turn, ...]
    tools: tuple[ToolSpec, ...]
    max_tokens: int
    temperature: float
    top_p: float
    stop_sequences: tuple[str, ...] = ()
    timeout_s: float = 60.0


StopReason = Literal["stop", "max_tokens", "tool_use", "content_filtered"]


@dataclass(frozen=True, slots=True)
class ProviderResult:
    input_tokens: int
    output_tokens: int
    stop_reason: StopReason
    text: str | None = None
    tool_uses: tuple[ToolUseBlock, ...] = field(default=())


@runtime_checkable
class ModelProviderAdapter(Protocol):
    """One provider's wire mapping. Raises ``errors.ProviderError`` (codes only)."""

    @property
    def kind(self) -> str:
        """Must equal the routes' ``adapter`` value it serves (``mock``, ``bedrock``)."""
        ...

    @property
    def tool_name_pattern(self) -> re.Pattern[str]: ...

    async def invoke(self, call: ProviderCall) -> ProviderResult: ...

    async def count_input_tokens(self, call: ProviderCall) -> int | None:
        """Exact input-token count when the provider supports it; ``None`` otherwise (the
        gateway then over-counts conservatively)."""
        ...
