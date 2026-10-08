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
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from panasa_runtime_core.config.agent_definition import AgentDefinition

DEFINITION_HASH_PREFIX: Final = "sha256:"


def legacy_config_hash(stored_configuration: Mapping[str, Any]) -> str:
    """Legacy ``AGENT_CONFIG_HASH`` (hex, no prefix). Byte-compatible; never change."""
    canonical = json.dumps(dict(stored_configuration), sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def canonical_definition_json(definition: "AgentDefinition") -> str:
    return json.dumps(
        definition.model_dump(mode="json"),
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
