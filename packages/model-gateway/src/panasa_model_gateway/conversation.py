"""Harness ``ModelRequest`` → provider-neutral ``ProviderCall`` parts (Phase 5 §3.4).

Correction 1: the trusted system prompt is kept apart from everything else. The request
must start with exactly one ``system`` message and contain no other; anything that is not
that message becomes a user-role text block (labelled untrusted by the Harness), an
assistant turn, or a tool result. A second ``system`` message is refused, never merged.
"""

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from panasa_model_gateway.adapter import (
    Block,
    TextBlock,
    ToolResultBlock,
    ToolSpec,
    ToolUseBlock,
    Turn,
)
from panasa_model_gateway.errors import GatewayError, GatewayReason
from panasa_model_gateway.tool_names import ToolNameMap


def _invalid() -> GatewayError:
    return GatewayError(GatewayReason.REQUEST_INVALID)


def split_system(messages: Sequence[Any]) -> tuple[str, list[Mapping[str, Any]]]:
    if not messages:
        raise _invalid()
    first = messages[0]
    if not isinstance(first, Mapping) or first.get("role") != "system":
        raise _invalid()
    system = first.get("content")
    if not isinstance(system, str) or not system:
        raise _invalid()
    rest: list[Mapping[str, Any]] = []
    for message in messages[1:]:
        if not isinstance(message, Mapping) or message.get("role") == "system":
            raise _invalid()  # never a second trusted channel
        rest.append(message)
    return system, rest


def build_turns(messages: list[Mapping[str, Any]], names: ToolNameMap) -> tuple[Turn, ...]:
    """Merge consecutive user/tool messages into one user turn; pair every tool result with
    a tool use of the immediately preceding assistant turn."""
    turns: list[Turn] = []
    pending: list[Block] = []
    open_uses: set[str] = set()

    def flush_user() -> None:
        if pending:
            turns.append(Turn(role="user", blocks=tuple(pending)))
            pending.clear()

    for message in messages:
        role = message.get("role")
        if role == "user":
            content = message.get("content")
            if not isinstance(content, str):
                raise _invalid()
            if content:
                pending.append(TextBlock(text=content))
        elif role == "tool":
            call_id = message.get("tool_call_id")
            if not isinstance(call_id, str) or call_id not in open_uses:
                raise _invalid()  # unpaired result
            open_uses.discard(call_id)
            status: Literal["success", "error"] = (
                "success" if message.get("outcome") == "success" else "error"
            )
            pending.append(
                ToolResultBlock(tool_use_id=call_id, status=status, content=message.get("content"))
            )
        elif role == "assistant":
            if open_uses:
                raise _invalid()  # previous tool uses left without results
            flush_user()
            if not turns or turns[-1].role != "user":
                raise _invalid()
            blocks: list[Block] = []
            text = message.get("content")
            if isinstance(text, str) and text:
                blocks.append(TextBlock(text=text))
            calls = message.get("tool_calls") or []
            if not isinstance(calls, list | tuple):
                raise _invalid()
            for call in calls:
                if not isinstance(call, Mapping):
                    raise _invalid()
                call_id, name = call.get("call_id"), call.get("tool_name")
                arguments = call.get("arguments")
                if not isinstance(call_id, str) or not isinstance(name, str):
                    raise _invalid()
                if not isinstance(arguments, Mapping) or call_id in open_uses:
                    raise _invalid()
                open_uses.add(call_id)
                blocks.append(
                    ToolUseBlock(
                        tool_use_id=call_id, name=names.to_provider(name), input=dict(arguments)
                    )
                )
            if not blocks:
                blocks.append(TextBlock(text="(no content)"))
            turns.append(Turn(role="assistant", blocks=tuple(blocks)))
        else:
            raise _invalid()
    if open_uses:
        raise _invalid()
    flush_user()
    if not turns or turns[0].role != "user" or turns[-1].role != "user":
        raise _invalid()
    return tuple(turns)


def tool_specs(tools: Sequence[Any], names: ToolNameMap) -> tuple[ToolSpec, ...]:
    specs = []
    for tool in tools:
        if not isinstance(tool, Mapping) or not isinstance(tool.get("name"), str):
            raise _invalid()
        schema = tool.get("input_schema") or {}
        if not isinstance(schema, Mapping):
            raise _invalid()
        description = tool.get("description") or ""
        specs.append(
            ToolSpec(
                name=names.to_provider(tool["name"]),
                description=str(description),
                input_schema=dict(schema) or {"type": "object", "properties": {}},
            )
        )
    return tuple(specs)
