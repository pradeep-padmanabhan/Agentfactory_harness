"""Bijective Harness ↔ provider tool-name mapping (Phase 5 §3.4).

Harness tool names (``^[A-Za-z0-9_.-]{1,128}$``) are wider than what providers accept
(Bedrock Converse: ``^[a-zA-Z0-9_-]{1,64}$``). Safe names pass through unchanged; any
other name gets a deterministic encoded alias (sanitised prefix + 16 hex of its SHA-256).
The mapping is refused if two names would collide. A provider name in a reply that is not
in the map is never guessed back: the reply is rejected (``model_reply_invalid``).
"""

import hashlib
import re
from collections.abc import Iterable

from panasa_model_gateway.errors import GatewayError, GatewayReason

_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")


def _alias(name: str, max_length: int) -> str:
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]
    prefix = _UNSAFE.sub("_", name)[: max(1, max_length - 18)]
    return f"{prefix}_x{digest}"


class ToolNameMap:
    __slots__ = ("_to_harness", "_to_provider")

    def __init__(self, names: Iterable[str], pattern: re.Pattern[str], max_length: int = 64):
        self._to_provider: dict[str, str] = {}
        self._to_harness: dict[str, str] = {}
        for name in names:
            if name in self._to_provider:
                continue
            provider = name if pattern.fullmatch(name) else _alias(name, max_length)
            if not pattern.fullmatch(provider) or provider in self._to_harness:
                raise GatewayError(GatewayReason.TOOL_NAME_UNMAPPABLE)
            self._to_provider[name] = provider
            self._to_harness[provider] = name

    def to_provider(self, name: str) -> str:
        try:
            return self._to_provider[name]
        except KeyError:
            raise GatewayError(GatewayReason.REQUEST_INVALID) from None

    def to_harness(self, provider_name: str) -> str | None:
        return self._to_harness.get(provider_name)

    def __len__(self) -> int:
        return len(self._to_provider)
