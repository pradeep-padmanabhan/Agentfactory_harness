"""Definition integrity hashes.

``legacy_config_hash`` reproduces the legacy ``AGENT_CONFIG_HASH`` byte for byte
(legacy ``app/shared/config_hash.py`` and ``services/agent-runtime/config_hash.py``):
hex SHA-256 of ``json.dumps(configuration, sort_keys=True, default=str)`` with Python's
default separators and ``ensure_ascii=True``. It is computed over the stored legacy
configuration dict BEFORE projection (R68, R-MAP-10). Do not change it.
"""

import hashlib
import hmac
import json
from collections.abc import Mapping
from enum import Enum
from typing import TYPE_CHECKING, Any, Final

from pydantic import BaseModel

if TYPE_CHECKING:
    from panasa_runtime_core.config.agent_definition import AgentDefinition

DEFINITION_HASH_PREFIX: Final = "sha256:"


def legacy_config_hash(stored_configuration: Mapping[str, Any]) -> str:
    """Legacy ``AGENT_CONFIG_HASH`` (hex, no prefix). Byte-compatible; never change."""
    canonical = json.dumps(dict(stored_configuration), sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _strip_new_defaults(value: Any, dumped: Any) -> None:
    """Remove fields declared ``CANONICAL_OMIT_IF_DEFAULT`` that hold their default
    (draft.11), recursively. Leaves every other byte of the canonical form unchanged."""
    if isinstance(value, BaseModel) and isinstance(dumped, dict):
        omit: frozenset[str] = getattr(type(value), "CANONICAL_OMIT_IF_DEFAULT", frozenset())
        for name, info in type(value).model_fields.items():
            if name not in dumped:
                continue
            current = getattr(value, name)
            if name in omit and current == info.get_default(call_default_factory=True):
                del dumped[name]
                continue
            _strip_new_defaults(current, dumped[name])
    elif isinstance(value, tuple | list) and isinstance(dumped, list):
        for item, item_dumped in zip(value, dumped, strict=False):
            _strip_new_defaults(item, item_dumped)
    elif isinstance(value, Mapping) and isinstance(dumped, dict):
        for key, item in value.items():
            text = key.value if isinstance(key, Enum) else key
            if text in dumped:
                _strip_new_defaults(item, dumped[text])


def canonical_definition_document(definition: "AgentDefinition") -> dict[str, Any]:
    dumped = definition.model_dump(mode="json")
    _strip_new_defaults(definition, dumped)
    return dumped


def canonical_definition_json(definition: "AgentDefinition") -> str:
    return json.dumps(
        canonical_definition_document(definition),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def definition_hash(definition: "AgentDefinition") -> str:
    """``sha256:<hex>`` over the canonical JSON of the definition."""
    digest = hashlib.sha256(canonical_definition_json(definition).encode("utf-8")).hexdigest()
    return DEFINITION_HASH_PREFIX + digest


def hashes_equal(left: str, right: str) -> bool:
    """Constant-time comparison."""
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
