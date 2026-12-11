"""Definition-time inspection of tool-argument schemas (P2-R1 SEC-F01; D-F01-1/2/4).

The run-time validator (Agent Harness ``arguments.py``) implements a small, fail-closed JSON
Schema subset. This module checks, at definition validation, Factory publish and signed
activation (every place an ``AgentDefinition`` is constructed), that the schema of every
EXPOSABLE binding (one with an ALLOW policy) is configured, unambiguous and inside that
subset, and reports whether it is explicitly unrestricted.

* ``None`` (absent) -> ``schema_not_configured`` (D-F01-1).
* ``{}`` -> ``schema_empty_ambiguous`` (D-F01-1; never "accept anything").
* Anything outside the subset, a non-list ``required``, a non-boolean
  ``additionalProperties`` -> ``schema_unsupported`` (D-F01-2).
* ``additionalProperties: true`` at any level makes the schema *unrestricted*, which is
  permitted only with a reviewed, independently approved ``unrestricted_arguments`` policy
  on the binding and only for LOW-risk operations (D-F01-4). Absent ``additionalProperties``
  means ``false`` (closed by default, D-F01-2).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

SCHEMA_NOT_CONFIGURED: Final = "schema_not_configured"
SCHEMA_EMPTY_AMBIGUOUS: Final = "schema_empty_ambiguous"
SCHEMA_UNSUPPORTED: Final = "schema_unsupported"
SCHEMA_UNRESTRICTED_WITHOUT_POLICY: Final = "schema_unrestricted_without_policy"
UNRESTRICTED_POLICY_WITHOUT_UNRESTRICTED_SCHEMA: Final = (
    "unrestricted_policy_without_unrestricted_schema"
)
UNRESTRICTED_RISK_ABOVE_LOW: Final = "unrestricted_arguments_risk_above_low"

ANNOTATIONS: Final = frozenset(
    {"title", "description", "examples", "default", "$comment", "format", "$schema"}
)
SUPPORTED: Final = frozenset(
    {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "enum",
        "const",
        "items",
        "minItems",
        "maxItems",
        "minLength",
        "maxLength",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
    }
)
TYPE_NAMES: Final = frozenset({"object", "array", "string", "number", "integer", "boolean", "null"})
MAX_DEPTH: Final = 32
_COUNTS: Final = ("minItems", "maxItems", "minLength", "maxLength")
_BOUNDS: Final = ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum")


@dataclass(frozen=True, slots=True)
class SchemaInspection:
    problem: str | None
    """A refusal reason code, or ``None`` when the schema is configured and supported."""
    unrestricted: bool
    """``additionalProperties: true`` appears somewhere in the schema."""


class _UnsupportedError(Exception):
    pass


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _walk(schema: Any, depth: int) -> bool:
    """Return whether ``additionalProperties: true`` occurs; raise on anything unsupported."""
    if depth > MAX_DEPTH or not isinstance(schema, Mapping):
        raise _UnsupportedError
    if set(schema) - SUPPORTED - ANNOTATIONS:
        raise _UnsupportedError
    open_found = False
    if "type" in schema:
        types = schema["type"]
        names = [types] if isinstance(types, str) else types
        if not isinstance(names, list) or not names:
            raise _UnsupportedError
        if not all(isinstance(n, str) and n in TYPE_NAMES for n in names):
            raise _UnsupportedError
    if "enum" in schema and not isinstance(schema["enum"], list):
        raise _UnsupportedError
    for key in _COUNTS:
        if key in schema:
            value = schema[key]
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise _UnsupportedError
    for key in _BOUNDS:
        if key in schema and not _is_number(schema[key]):
            raise _UnsupportedError
    if "properties" in schema:
        properties = schema["properties"]
        if not isinstance(properties, Mapping):
            raise _UnsupportedError
        for item in properties.values():
            open_found = _walk(item, depth + 1) or open_found
    if "required" in schema:
        required = schema["required"]
        if not isinstance(required, list) or not all(isinstance(n, str) for n in required):
            raise _UnsupportedError
    if "additionalProperties" in schema:
        additional = schema["additionalProperties"]
        if not isinstance(additional, bool):
            raise _UnsupportedError
        open_found = open_found or additional
    if "items" in schema:
        open_found = _walk(schema["items"], depth + 1) or open_found
    return open_found


def inspect_tool_schema(schema: Mapping[str, Any] | None) -> SchemaInspection:
    """Classify a binding's ``input_schema`` (see the module docstring)."""
    if schema is None:
        return SchemaInspection(SCHEMA_NOT_CONFIGURED, unrestricted=False)
    if not isinstance(schema, Mapping):
        return SchemaInspection(SCHEMA_UNSUPPORTED, unrestricted=False)
    if not schema:
        return SchemaInspection(SCHEMA_EMPTY_AMBIGUOUS, unrestricted=False)
    try:
        unrestricted = _walk(schema, 0)
    except _UnsupportedError:
        return SchemaInspection(SCHEMA_UNSUPPORTED, unrestricted=False)
    return SchemaInspection(None, unrestricted=unrestricted)
