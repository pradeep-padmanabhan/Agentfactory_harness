"""Enforced isolation at every model, tool and persistence boundary (Phase 4A.1, I-8, DT-31).

The execution loop (not yet implemented) may cross a trust boundary ONLY through these
types and wrappers; each one runs ``ensure_boundary_safe`` itself, so a caller cannot
forget it:

- Model prompt: ``ModelRequest.build`` (its only constructor) checks messages, tool specs
  and options.
- Tool arguments: ``GuardedToolProvider.execute`` checks ``ToolCall.arguments`` before the
  provider runs.
- Tool result to state/model: ``GuardedToolProvider.execute`` checks ``ToolResult.content``
  after the provider returns.
- Step result to checkpoint: ``guard_step`` checks ``StepResult.data`` before the engine
  sees it.
- Checkpoint persistence: ``GuardedPayloadStore.put`` accepts only a valid ``RunState``
  whose ``data`` is plain JSON.

``SecurityContext`` is passed to in-process capability providers through their Core
Protocol arguments (they are trusted runtime code); it is never part of any value above.
"""

import json
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any, Final, NoReturn

from panasa_runtime_core.contracts import (
    SecurityContext,
    ToolCall,
    ToolDefinition,
    ToolProvider,
    ToolResult,
)
from panasa_runtime_core.contracts.checkpoint_integrity import (
    CheckpointIntegrityError,
    CheckpointIntegrityReason,
)
from panasa_runtime_core.contracts.common import RunId
from panasa_runtime_core.contracts.tool_idempotency import (
    AdapterIdentity,
    IdempotentToolProvider,
    LookupResult,
    ToolOperation,
)
from panasa_runtime_core.framework import (
    CheckpointPayloadStore,
    ExecutionStep,
    RunState,
    StepContext,
    StepResult,
    run_state_from_payload,
)

from agent_harness.checkpoint_integrity import CheckpointIntegrityGuard
from agent_harness.errors import RuntimeObjectLeakError
from agent_harness.isolation import Boundary, JsonValue, ensure_boundary_safe

_BUILD_TOKEN: Final = object()
_ALLOWED_ROLES: Final = frozenset({"system", "user", "assistant", "tool"})


class ModelRequest:
    """The only value a model gateway accepts. Plain JSON by construction; immutable;
    never pickled or copied."""

    __slots__ = ("_messages", "_options", "_tools")
    _messages: tuple[JsonValue, ...]
    _tools: tuple[JsonValue, ...]
    _options: JsonValue

    def __init__(
        self,
        token: object,
        messages: tuple[JsonValue, ...],
        tools: tuple[JsonValue, ...],
        options: JsonValue,
    ) -> None:
        if token is not _BUILD_TOKEN:
            raise TypeError("ModelRequest is created by ModelRequest.build only")
        object.__setattr__(self, "_messages", messages)
        object.__setattr__(self, "_tools", tools)
        object.__setattr__(self, "_options", options)

    @classmethod
    def build(
        cls,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[ToolDefinition] = (),
        options: Mapping[str, Any] | None = None,
    ) -> "ModelRequest":
        boundary = Boundary.MODEL_PROMPT
        safe_messages = ensure_boundary_safe(list(messages), boundary=boundary)
        if not isinstance(safe_messages, list):
            raise RuntimeObjectLeakError(boundary.value, "invalid_message_shape")
        for message in safe_messages:
            if not isinstance(message, dict) or message.get("role") not in _ALLOWED_ROLES:
                raise RuntimeObjectLeakError(boundary.value, "invalid_message_shape")
        specs = []
        for tool in tools:
            if not isinstance(tool, ToolDefinition):
                raise RuntimeObjectLeakError(boundary.value, "invalid_tool_spec")
            specs.append(ensure_boundary_safe(tool.model_dump(mode="json"), boundary=boundary))
        safe_options = ensure_boundary_safe(dict(options or {}), boundary=boundary)
        return cls(_BUILD_TOKEN, tuple(safe_messages), tuple(specs), safe_options)

    @property
    def messages(self) -> tuple[JsonValue, ...]:
        return self._messages

    @property
    def tools(self) -> tuple[JsonValue, ...]:
        return self._tools

    @property
    def options(self) -> JsonValue:
        return self._options

    def to_json(self) -> str:
        """Exactly what is sent to the model gateway."""
        return json.dumps(
            {
                "messages": list(self._messages),
                "tools": list(self._tools),
                "options": self._options,
            },
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("ModelRequest is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError("ModelRequest cannot be pickled")

    def __copy__(self) -> NoReturn:
        raise TypeError("ModelRequest cannot be copied")

    def __deepcopy__(self, memo: dict[int, Any]) -> NoReturn:
        raise TypeError("ModelRequest cannot be copied")

    def __repr__(self) -> str:
        return f"ModelRequest(messages={len(self._messages)}, tools={len(self._tools)})"


class GuardedToolProvider:
    """Wraps a Core ``ToolProvider``: arguments are checked before execution and the
    result content after, so neither direction can carry runtime objects."""

    __slots__ = ("_inner",)

    def __init__(self, inner: ToolProvider) -> None:
        self._inner = inner

    async def list_tools(self, security_context: SecurityContext) -> list[ToolDefinition]:
        return await self._inner.list_tools(security_context)

    def operation_adapter_identity(self) -> AdapterIdentity | None:
        """draft.16 (F-7): the inner adapter's identity if it implements
        ``IdempotentToolProvider``; ``None`` otherwise (its operations stay ``NONE``)."""
        if not isinstance(self._inner, IdempotentToolProvider):
            return None
        identity = self._inner.adapter_identity()
        return identity if isinstance(identity, AdapterIdentity) else None

    async def execute_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> ToolResult:
        """Same argument and result guards as ``execute`` (F-7)."""
        if not isinstance(self._inner, IdempotentToolProvider):
            raise RuntimeObjectLeakError(Boundary.TOOL_ARGUMENTS.value, "not_idempotent_provider")
        ensure_boundary_safe(call.arguments, boundary=Boundary.TOOL_ARGUMENTS)
        result = await self._inner.execute_operation(call, security_context, operation)
        return self._checked(result)

    async def lookup_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> LookupResult:
        if not isinstance(self._inner, IdempotentToolProvider):
            raise RuntimeObjectLeakError(Boundary.TOOL_ARGUMENTS.value, "not_idempotent_provider")
        ensure_boundary_safe(call.arguments, boundary=Boundary.TOOL_ARGUMENTS)
        result = await self._inner.lookup_operation(call, security_context, operation)
        if not isinstance(result, LookupResult):
            raise RuntimeObjectLeakError(Boundary.TOOL_ARGUMENTS.value, "invalid_lookup_result")
        return result

    @staticmethod
    def _checked(result: object) -> ToolResult:
        if not isinstance(result, ToolResult):
            raise RuntimeObjectLeakError(Boundary.TOOL_ARGUMENTS.value, "invalid_tool_result")
        ensure_boundary_safe(result.content, boundary=Boundary.EXECUTION_PAYLOAD)
        return result

    async def execute(self, call: ToolCall, security_context: SecurityContext) -> ToolResult:
        ensure_boundary_safe(call.arguments, boundary=Boundary.TOOL_ARGUMENTS)
        result = await self._inner.execute(call, security_context)
        if not isinstance(result, ToolResult):
            raise RuntimeObjectLeakError(Boundary.TOOL_ARGUMENTS.value, "invalid_tool_result")
        ensure_boundary_safe(result.content, boundary=Boundary.EXECUTION_PAYLOAD)
        return result


def guard_step(step: ExecutionStep) -> ExecutionStep:
    """Wrap a step so its ``StepResult.data`` is checked before the engine checkpoints it."""

    async def guarded(ctx: StepContext, state: RunState) -> StepResult:
        result = await step(ctx, state)
        if isinstance(result, StepResult):
            ensure_boundary_safe(result.data, boundary=Boundary.EXECUTION_PAYLOAD)
        return result

    return guarded


PAUSED_AT: Final = "paused_at"
PAUSED_SECONDS: Final = "paused_seconds"


def paused_seconds(data: Mapping[str, Any]) -> float:
    """draft.13 (D12-4): the run's durable total time spent paused (human review or
    waiting on specialists). Deadlines count ACTIVE time only."""
    value = data.get(PAUSED_SECONDS, 0.0)
    if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
        return 0.0
    return float(value)


def account_pauses(step: ExecutionStep, clock: Callable[[], datetime]) -> ExecutionStep:
    """draft.13 (D12-4): a step that pauses the run records WHEN (``paused_at`` in the
    checkpointed data); the first step after the resume adds the elapsed time to
    ``paused_seconds``. Both live in Panasa checkpoints, so restarts lose nothing."""

    async def accounted(ctx: StepContext, state: RunState) -> StepResult:
        marker = state.data.get(PAUSED_AT)
        if state.resume is not None and isinstance(marker, str):
            try:
                since = datetime.fromisoformat(marker)
            except ValueError:
                since = None
            data = {k: v for k, v in state.data.items() if k != PAUSED_AT}
            if since is not None:
                elapsed = max(0.0, (clock() - since).total_seconds())
                data[PAUSED_SECONDS] = round(paused_seconds(state.data) + elapsed, 3)
            state = state.model_copy(update={"data": data})
        result = await step(ctx, state)
        if isinstance(result, StepResult) and result.interrupt is not None:
            result = result.model_copy(
                update={"data": {**result.data, PAUSED_AT: clock().isoformat()}}
            )
        return result

    return accounted


class GuardedPayloadStore:
    """Wraps a ``CheckpointPayloadStore``: only a valid ``RunState`` whose ``data`` is plain
    JSON is ever persisted. ``subject_binding`` is the one engine-owned field allowed to
    hold a binding; nothing in ``data`` may."""

    __slots__ = ("_guard", "_inner")

    def __init__(
        self, inner: CheckpointPayloadStore, guard: CheckpointIntegrityGuard | None = None
    ) -> None:
        self._inner = inner
        self._guard = guard
        """P2-R1 D-F03-1: records the digest of every stored payload and verifies every
        fetched payload against its checkpoint before it is returned (``None`` only for
        callers that persist no checkpoints)."""

    async def put(
        self, security_context: SecurityContext, run_id: RunId, sequence: int, payload: bytes
    ) -> str:
        try:
            state = run_state_from_payload(payload)
        except ValueError:
            raise RuntimeObjectLeakError(
                Boundary.EXECUTION_PAYLOAD.value, "not_a_run_state"
            ) from None
        ensure_boundary_safe(state.data, boundary=Boundary.EXECUTION_PAYLOAD)
        ref = await self._inner.put(security_context, run_id, sequence, payload)
        if self._guard is not None:
            self._guard.record_put(security_context, ref, payload)
        return ref

    async def get(self, security_context: SecurityContext, payload_ref: str) -> bytes:
        payload = await self._inner.get(security_context, payload_ref)
        if self._guard is not None:
            if not await self._guard.ensure_fresh():
                raise CheckpointIntegrityError(CheckpointIntegrityReason.FAILED)
            self._guard.verify(security_context, payload_ref, payload)  # before any parse
        return payload
