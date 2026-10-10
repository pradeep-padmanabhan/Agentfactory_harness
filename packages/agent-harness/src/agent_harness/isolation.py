"""Runtime-object isolation (I-8, DT-31).

Everything that leaves the trusted runtime towards a model prompt, tool arguments or a
serialized execution payload passes ``ensure_boundary_safe``. It is an ALLOW-list: only
plain JSON values survive (None, bool, int, finite float, str, lists/tuples, mappings with
str keys). Trusted runtime objects (``StepContext``, ``SubjectBinder``, key rings,
``SecurityContext``, ``ResolvedCapabilities``, ``VerifiedDefinition``, verifiers, ...) and
anything else that is not plain JSON are refused, as are subject-binding strings and keys
that name trusted runtime state. The returned value is a fresh plain copy, so later changes
to the input cannot smuggle anything across.
"""

import math
import re
from collections.abc import Mapping
from enum import StrEnum
from typing import Final

from panasa_runtime_core.config import SignatureVerifier, VerifiedActivation, VerifiedDefinition
from panasa_runtime_core.contracts import SecurityContext
from panasa_runtime_core.contracts.subject import (
    ProtectedKeyMaterial,
    SubjectBinder,
    SubjectKeyRing,
)
from panasa_runtime_core.framework import StepContext
from panasa_runtime_core.registry import ResolvedCapabilities

from agent_harness.errors import RuntimeObjectLeakError

JsonValue = None | bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"]

MAX_DEPTH: Final = 32
MAX_NODES: Final = 20_000
_BINDING_TEXT: Final = re.compile(r"hmac-sha256:v[0-9]{1,4}:[0-9a-f]{64}")
_RESERVED_KEYS: Final = frozenset(
    {
        "subject_binding",
        "security_context",
        "step_context",
        "subject_binder",
        "key_ring",
        "capabilities",
        "verified_definition",
        "activation",
    }
)
TRUSTED_RUNTIME_TYPES: Final = (
    StepContext,
    ProtectedKeyMaterial,
    SecurityContext,
    ResolvedCapabilities,
    VerifiedDefinition,
    VerifiedActivation,
)
TRUSTED_RUNTIME_PROTOCOLS: Final = (SubjectBinder, SubjectKeyRing, SignatureVerifier)


class Boundary(StrEnum):
    MODEL_PROMPT = "model_prompt"
    TOOL_ARGUMENTS = "tool_arguments"
    EXECUTION_PAYLOAD = "execution_payload"


def is_trusted_runtime_object(value: object) -> bool:
    return isinstance(value, TRUSTED_RUNTIME_TYPES) or any(
        isinstance(value, protocol) for protocol in TRUSTED_RUNTIME_PROTOCOLS
    )


def ensure_boundary_safe(value: object, *, boundary: Boundary) -> JsonValue:
    """Return a plain-JSON copy of ``value`` or raise ``RuntimeObjectLeakError``."""
    budget = [MAX_NODES]

    def walk(node: object, depth: int) -> JsonValue:
        budget[0] -= 1
        if budget[0] < 0:
            raise RuntimeObjectLeakError(boundary.value, "too_large")
        if depth > MAX_DEPTH:
            raise RuntimeObjectLeakError(boundary.value, "too_deep")
        if is_trusted_runtime_object(node):
            raise RuntimeObjectLeakError(boundary.value, "trusted_runtime_object")
        if node is None or isinstance(node, bool):
            return node
        if type(node) is int:
            return node
        if type(node) is float:
            if not math.isfinite(node):
                raise RuntimeObjectLeakError(boundary.value, "non_finite_number")
            return node
        if isinstance(node, str):
            text = "".join((node,))  # always a plain str, even for subclasses
            if _BINDING_TEXT.search(text):
                raise RuntimeObjectLeakError(boundary.value, "subject_binding_value")
            return text
        if isinstance(node, list | tuple):
            return [walk(item, depth + 1) for item in node]
        if isinstance(node, Mapping):
            out: dict[str, JsonValue] = {}
            for key, item in node.items():
                if type(key) is not str:
                    raise RuntimeObjectLeakError(boundary.value, "non_string_key")
                if key.casefold() in _RESERVED_KEYS:
                    raise RuntimeObjectLeakError(boundary.value, "reserved_runtime_key")
                out[key] = walk(item, depth + 1)
            return out
        raise RuntimeObjectLeakError(boundary.value, f"not_plain_json:{type(node).__name__}")

    return walk(value, 0)
