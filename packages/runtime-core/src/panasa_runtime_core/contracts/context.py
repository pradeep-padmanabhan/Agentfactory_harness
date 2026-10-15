"""Model-context contract with an explicit trust boundary (R65).

Only TRUSTED_SYSTEM content may occupy the system position. User input,
retrieved documents, tool output and history are always untrusted segments.

draft.9 (D9-1..D9-4, total limit):
- ``UNTRUSTED_PLAN`` classifies planner output (advisory, never authority).
- ``ContextRequest`` carries bounded Memory, RAG, tool-history and plan inputs.
- ``ToolTurn`` carries structured assistant tool calls with their results; call/result
  association is validated (one result per call, by call id).
- ``ModelContext`` reports ``dropped`` optional context. Mandatory content — the system
  prompt, the user turn and tool turns — is never dropped: if it alone exceeds the total
  model-context limit, assembly fails safely (``ContextOverflowError``); no compaction is
  approved in this draft.

draft.10 (X10-1, C9-4): the Context capability is ADVISORY (``prepare_context`` returns
``PreparedContext``); only ``assemble_model_context`` builds the trusted model context.
"""

import json
from collections.abc import Sequence
from enum import StrEnum
from typing import Annotated, Final, Protocol, Self, runtime_checkable

from pydantic import Field, NonNegativeInt, PositiveInt, StringConstraints, model_validator

from panasa_runtime_core.contracts.common import CoreModel, ReasonCode
from panasa_runtime_core.contracts.memory import MemoryItem
from panasa_runtime_core.contracts.planning import ExecutionPlan
from panasa_runtime_core.contracts.rag import MAX_TOP_K, RetrievedChunk
from panasa_runtime_core.contracts.requests import AgentRequest
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.contracts.tools import ToolCall, ToolResult, validate_tool_result_pairing
from panasa_runtime_core.errors import ExecutionLimitExceededError

SourceRef = Annotated[str, StringConstraints(min_length=1, max_length=1024)]

DEFAULT_MAX_UNTRUSTED_CHARS: Final = 96_000
DEFAULT_MAX_CONTEXT_CHARS: Final = 400_000
MAX_TOOL_TURNS: Final = 64
MAX_MEMORY_ITEMS: Final = 200
SIZE_LIMIT_REASON: Final = "context_size_limit"


class ContentTrust(StrEnum):
    TRUSTED_SYSTEM = "trusted_system"
    UNTRUSTED_USER = "untrusted_user"
    UNTRUSTED_RETRIEVED = "untrusted_retrieved"
    UNTRUSTED_TOOL = "untrusted_tool"
    UNTRUSTED_HISTORY = "untrusted_history"
    UNTRUSTED_PLAN = "untrusted_plan"
    """draft.9 (D9-1): planner output. Advisory text only; never grants permissions."""
    UNTRUSTED_AGENT = "untrusted_agent"
    """draft.11 (X11-12): a delegated specialist's output. Untrusted model input: passes the
    context guardrail, never the system position, never authority."""


OPTIONAL_TRUST: Final = frozenset(
    {ContentTrust.UNTRUSTED_HISTORY, ContentTrust.UNTRUSTED_RETRIEVED, ContentTrust.UNTRUSTED_PLAN}
)
"""Context that may be dropped (and reported) when limits are reached."""

ASSEMBLABLE_TRUST: Final = OPTIONAL_TRUST | frozenset({ContentTrust.UNTRUSTED_AGENT})
"""draft.11 (X11-12): what ``assemble_model_context`` accepts as optional, untrusted
segments: ``OPTIONAL_TRUST`` plus a delegated specialist's output. A Context provider still
proposes ``OPTIONAL_TRUST`` items only; specialist output reaches a context solely through
the orchestrating Harness."""


class ContextSegment(CoreModel):
    trust: ContentTrust
    content: Annotated[str, StringConstraints(max_length=2_000_000)]
    source_ref: SourceRef | None = None


class ToolTurn(CoreModel):
    """One assistant turn that called tools, with exactly one result per call (LD-1)."""

    assistant_text: Annotated[str, StringConstraints(max_length=200_000)] = ""
    calls: tuple[ToolCall, ...] = Field(min_length=1, max_length=64)
    results: tuple[ToolResult, ...] = Field(max_length=64)

    @model_validator(mode="after")
    def _paired(self) -> Self:
        validate_tool_result_pairing(self.calls, self.results)  # ToolPairingError: ValueError
        return self

    def size(self) -> int:
        return (
            len(self.assistant_text)
            + sum(len(json.dumps(c.model_dump(mode="json"), sort_keys=True)) for c in self.calls)
            + sum(len(json.dumps(r.model_dump(mode="json"), sort_keys=True)) for r in self.results)
        )


class DroppedContext(CoreModel):
    """Optional context left out of the model context, reported (never silent)."""

    trust: ContentTrust
    items: PositiveInt
    chars: NonNegativeInt
    reason_code: ReasonCode

    @model_validator(mode="after")
    def _optional_only(self) -> Self:
        if self.trust not in ASSEMBLABLE_TRUST:
            raise ValueError("mandatory context (system, user turn, tool turns) is never dropped")
        return self


class ContextRequest(CoreModel):
    security_context: SecurityContext
    request: AgentRequest
    system_prompt_ref: SourceRef
    max_context_tokens: PositiveInt
    memory: tuple[MemoryItem, ...] = Field(default=(), max_length=MAX_MEMORY_ITEMS)
    retrieved: tuple[RetrievedChunk, ...] = Field(default=(), max_length=MAX_TOP_K)
    tool_history: tuple[ToolTurn, ...] = Field(default=(), max_length=MAX_TOOL_TURNS)
    plan: ExecutionPlan | None = None
    max_untrusted_chars: PositiveInt = DEFAULT_MAX_UNTRUSTED_CHARS
    max_context_chars: PositiveInt = DEFAULT_MAX_CONTEXT_CHARS


class ModelContext(CoreModel):
    system: ContextSegment
    segments: tuple[ContextSegment, ...] = ()
    tool_turns: tuple[ToolTurn, ...] = Field(default=(), max_length=MAX_TOOL_TURNS)
    dropped: tuple[DroppedContext, ...] = ()
    estimated_tokens: NonNegativeInt = 0

    @model_validator(mode="after")
    def _enforce_trust_boundary(self) -> Self:
        if self.system.trust is not ContentTrust.TRUSTED_SYSTEM:
            raise ValueError("the system position accepts TRUSTED_SYSTEM content only")
        if any(seg.trust is ContentTrust.TRUSTED_SYSTEM for seg in self.segments):
            raise ValueError("TRUSTED_SYSTEM content is only allowed in the system position")
        return self


class ContextOverflowError(ExecutionLimitExceededError):
    """draft.9: mandatory context exceeds the total model-context limit. Safe failure: no
    mandatory content is ever dropped or compacted (no compaction is approved)."""


def plan_text(plan: ExecutionPlan) -> str:
    """Advisory rendering of a plan (descriptions only; tool names are not repeated)."""
    return "\n".join(f"{i}. {step.description}" for i, step in enumerate(plan.steps, 1))


def optional_segments(
    memory: Sequence[MemoryItem] = (),
    retrieved: Sequence[RetrievedChunk] = (),
    plan: ExecutionPlan | None = None,
) -> list[ContextSegment]:
    """Memory, retrieved and plan inputs as trust-classified segments (in that order)."""
    segments = [
        ContextSegment(
            trust=ContentTrust.UNTRUSTED_HISTORY, content=m.content, source_ref=m.memory_id
        )
        for m in memory
    ]
    segments += [
        ContextSegment(
            trust=ContentTrust.UNTRUSTED_RETRIEVED, content=c.content, source_ref=c.source_ref
        )
        for c in retrieved
    ]
    if plan is not None and plan.steps:
        segments.append(
            ContextSegment(
                trust=ContentTrust.UNTRUSTED_PLAN, content=plan_text(plan), source_ref="planning"
            )
        )
    return segments


def assemble_model_context(
    *,
    system_prompt: str,
    user_message: str,
    optional: Sequence[ContextSegment] = (),
    tool_history: Sequence[ToolTurn] = (),
    max_untrusted_chars: int = DEFAULT_MAX_UNTRUSTED_CHARS,
    max_context_chars: int = DEFAULT_MAX_CONTEXT_CHARS,
) -> ModelContext:
    """Reference assembly honouring the draft.9 rules.

    Mandatory: system prompt, user turn, every tool turn. If they alone exceed
    ``max_context_chars`` → ``ContextOverflowError``. Optional segments (memory, retrieved,
    plan, draft.11 specialist output; trust labels kept) are added in order while they fit both
    ``max_untrusted_chars`` and the remaining total budget; the rest is reported in
    ``dropped`` by trust class."""
    for segment in optional:
        if segment.trust not in ASSEMBLABLE_TRUST:
            raise ValueError("only memory, retrieved, plan or agent content is optional context")
    turns = tuple(tool_history)
    mandatory = len(system_prompt) + len(user_message) + sum(t.size() for t in turns)
    if mandatory > max_context_chars:
        raise ContextOverflowError()
    budget = min(max_untrusted_chars, max_context_chars - mandatory)
    kept: list[ContextSegment] = []
    dropped: dict[ContentTrust, list[int]] = {}
    for segment in optional:
        size = len(segment.content)
        if size <= budget:
            kept.append(segment)
            budget -= size
        else:
            counts = dropped.setdefault(segment.trust, [0, 0])
            counts[0] += 1
            counts[1] += size
    return ModelContext(
        system=ContextSegment(trust=ContentTrust.TRUSTED_SYSTEM, content=system_prompt),
        segments=(*kept, ContextSegment(trust=ContentTrust.UNTRUSTED_USER, content=user_message)),
        tool_turns=turns,
        dropped=tuple(
            DroppedContext(trust=t, items=n, chars=c, reason_code=SIZE_LIMIT_REASON)
            for t, (n, c) in dropped.items()
        ),
    )


MAX_PREPARED_ITEMS: Final = 256


class PreparedItem(CoreModel):
    """draft.10 (X10-1): one optional, untrusted context item proposed by a Context
    provider. Compaction may merge items of ONE trust class only; every source is cited."""

    trust: ContentTrust
    content: Annotated[str, StringConstraints(min_length=1, max_length=200_000)]
    source_refs: tuple[SourceRef, ...] = Field(min_length=1, max_length=256)
    rank: NonNegativeInt = 0

    @model_validator(mode="after")
    def _optional_only(self) -> Self:
        if self.trust not in OPTIONAL_TRUST:
            raise ValueError("a Context provider proposes memory, retrieved or plan items only")
        if len(set(self.source_refs)) != len(self.source_refs):
            raise ValueError("source_refs must be unique")
        return self


class PreparedContext(CoreModel):
    items: tuple[PreparedItem, ...] = Field(default=(), max_length=MAX_PREPARED_ITEMS)
    dropped: tuple[DroppedContext, ...] = ()


class ContextPreparationError(ValueError):
    """A prepared context violates the advisory contract. Carries no content."""


def request_sources(request: ContextRequest) -> dict[ContentTrust, frozenset[str]]:
    """The sources a provider may cite, by trust class, for ``request``."""
    plan = request.plan
    return {
        ContentTrust.UNTRUSTED_HISTORY: frozenset(m.memory_id for m in request.memory),
        ContentTrust.UNTRUSTED_RETRIEVED: frozenset(c.source_ref for c in request.retrieved),
        ContentTrust.UNTRUSTED_PLAN: frozenset(
            {"planning"} if plan is not None and plan.steps else set()
        ),
    }


def validate_prepared_context(request: ContextRequest, prepared: PreparedContext) -> None:
    """X10-1 enforcement used by Core before assembly and by the contract kit.

    Every item cites only sources of its own trust class that were in the request (no
    invented content, no cross-class merging, no relabelling), and the total stays within
    ``request.max_untrusted_chars``."""
    if not isinstance(prepared, PreparedContext):
        raise ContextPreparationError("not_a_prepared_context")
    allowed = request_sources(request)
    total = 0
    for item in prepared.items:
        if not set(item.source_refs) <= allowed[item.trust]:
            raise ContextPreparationError("source_outside_trust_class")
        total += len(item.content)
    if total > request.max_untrusted_chars:
        raise ContextPreparationError("untrusted_size_exceeded")


def prepared_segments(prepared: PreparedContext) -> list[ContextSegment]:
    """Prepared items as optional segments, best rank first; Core then assembles them."""
    ordered = sorted(enumerate(prepared.items), key=lambda pair: (pair[1].rank, pair[0]))
    return [
        ContextSegment(
            trust=item.trust,
            content=item.content,
            source_ref=item.source_refs[0]
            if len(item.source_refs) == 1
            else f"{item.source_refs[0]}+{len(item.source_refs) - 1}",
        )
        for _, item in ordered
    ]


@runtime_checkable
class ContextProvider(Protocol):
    """draft.10 (X10-1, C9-4): ADVISORY. Prepares, ranks and compacts the request's
    untrusted optional items. It never sees or returns the system prompt, the user turn or
    tool turns as trusted content and never builds a ``ModelContext``: Core
    ``assemble_model_context`` is the only constructor of trusted model context."""

    async def prepare_context(self, request: ContextRequest) -> PreparedContext: ...
