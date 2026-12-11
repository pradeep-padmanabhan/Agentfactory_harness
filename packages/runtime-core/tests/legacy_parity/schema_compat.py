"""P2-R1 SEC-F01 hash-compatibility helper.

Before P2-R1, an unset ``ToolBinding.input_schema`` was stored as ``{}``. The golden
hashes pinned before P2-R1 therefore cover a document with ``"input_schema": {}``. This
helper rebuilds exactly that stored document from a definition built today (same fields,
explicit schema) so tests can prove (a) the canonical bytes, and so the hash, of such a
stored definition are unchanged, and (b) that stored definition is now REFUSED
(``schema_empty_ambiguous``), never silently reinterpreted.
"""

import hashlib
import json
from typing import Any

from panasa_runtime_core.config import AgentDefinition
from panasa_runtime_core.config.integrity import (
    DEFINITION_HASH_PREFIX,
    canonical_definition_document,
)


def pre_p2r1_document(definition: AgentDefinition) -> dict[str, Any]:
    document = canonical_definition_document(definition)
    tools = document["capabilities"].get("tools")
    if tools is not None:
        for binding in tools["bindings"]:
            binding["input_schema"] = {}
    return document


def document_hash(document: dict[str, Any]) -> str:
    canonical = json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return DEFINITION_HASH_PREFIX + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
