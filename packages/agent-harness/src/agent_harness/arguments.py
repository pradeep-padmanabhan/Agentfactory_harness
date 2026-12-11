"""Tool-argument validation against the definition's ``input_schema`` (Phase 5, MG-B1).

Every model-proposed tool call is validated BEFORE it can be approved (HITL) or executed.
The validator implements a deliberately small, fail-closed subset of JSON Schema with no
third-party dependency: a schema that uses anything outside the subset is treated as
unverifiable and the call is refused (never "best effort").

Supported: ``type`` (object, array, string, number, integer, boolean, null, or a list),
``properties``, ``required``, ``additionalProperties`` (boolean), ``enum``, ``const``,
``items`` (single schema), ``minItems``/``maxItems``, ``minLength``/``maxLength``,
``minimum``/``maximum``/``exclusiveMinimum``/``exclusiveMaximum``. Annotations
(``title``, ``description``, ``examples``, ``default``, ``$comment``, ``format``,
``$schema``) are ignored.

P2-R1 SEC-F01 (D-F01-1/2/4), enforced here as defence in depth behind definition
validation:

* an absent (``None``) or empty (``{}``) schema is INVALID, never "accept anything";
* an object schema without ``additionalProperties`` is closed (``false``) at every level;
* ``additionalProperties: true`` is honoured only when the binding carries a reviewed
  ``unrestricted_arguments`` policy (``unrestricted_allowed``); otherwise the schema is
  unverifiable and the call is refused;
* a non-list ``required`` (or a non-string entry) fails closed (``UNSUPPORTED_SCHEMA``).
"""

from collections.abc import Mapping, Sequence
from enum import StrEnum
from typing import Any, Final

_ANNOTATIONS: Final = frozenset(
    {"title", "description", "examples", "default", "$comment", "format", "$schema"}
)
_SUPPORTED: Final = frozenset(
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
MAX_DEPTH: Final = 32


class ArgumentCheck(StrEnum):
    VALID = "valid"
    INVALID = "invalid_tool_arguments"
    UNSUPPORTED_SCHEMA = "tool_schema_unsupported"


class _UnsupportedSchemaError(Exception):
    pass


def _type_ok(value: Any, name: str) -> bool:
    if name == "object":
        return isinstance(value, Mapping)
    if name == "array":
        return isinstance(value, Sequence) and not isinstance(value, str | bytes)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, int | float) and not isinstance(value, bool)
    if name == "null":
        return value is None
    raise _UnsupportedSchemaError()


def _valid(value: Any, schema: Any, depth: int, unrestricted_allowed: bool) -> bool:
    if depth > MAX_DEPTH or not isinstance(schema, Mapping):
        raise _UnsupportedSchemaError()
    unknown = set(schema) - _SUPPORTED - _ANNOTATIONS
    if unknown:
        raise _UnsupportedSchemaError()
    if "type" in schema:
        types = schema["type"]
        names = [types] if isinstance(types, str) else types
        if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
            raise _UnsupportedSchemaError()
        if not any(_type_ok(value, n) for n in names):
            return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    if "const" in schema and value != schema["const"]:
        return False
    if isinstance(value, str) and not (
        schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", len(value))
    ):
        return False
    if isinstance(value, int | float) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            return False
        if "maximum" in schema and value > schema["maximum"]:
            return False
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            return False
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            return False
    if isinstance(value, Sequence) and not isinstance(value, str | bytes):
        if len(value) < schema.get("minItems", 0) or len(value) > schema.get(
            "maxItems", len(value)
        ):
            return False
        if "items" in schema and not all(
            _valid(v, schema["items"], depth + 1, unrestricted_allowed) for v in value
        ):
            return False
    if isinstance(value, Mapping):
        properties = schema.get("properties", {})
        if not isinstance(properties, Mapping):
            raise _UnsupportedSchemaError()
        required = schema.get("required", [])
        if not isinstance(required, list) or not all(isinstance(n, str) for n in required):
            raise _UnsupportedSchemaError()
        if any(name not in value for name in required):
            return False
        additional = schema.get("additionalProperties", False)  # D-F01-2: closed by default
        if not isinstance(additional, bool):
            raise _UnsupportedSchemaError()
        if additional and not unrestricted_allowed:
            raise _UnsupportedSchemaError()  # D-F01-4: no reviewed policy, never open
        for key, item in value.items():
            if key in properties:
                if not _valid(item, properties[key], depth + 1, unrestricted_allowed):
                    return False
            elif not additional:
                return False
    return True


def check_tool_arguments(
    arguments: Mapping[str, Any],
    schema: Mapping[str, Any] | None,
    *,
    unrestricted_allowed: bool = False,
) -> ArgumentCheck:
    """Validate ``arguments`` against ``schema``; fail closed on unsupported schemas.

    ``unrestricted_allowed`` is true only for a binding with a reviewed
    ``unrestricted_arguments`` policy (D-F01-4)."""
    if not isinstance(arguments, Mapping):
        return ArgumentCheck.INVALID
    if not schema:
        return ArgumentCheck.INVALID  # D-F01-1: absent or {} never permits arguments
    try:
        valid = _valid(arguments, schema, 0, unrestricted_allowed)
        return ArgumentCheck.VALID if valid else ArgumentCheck.INVALID
    except _UnsupportedSchemaError:
        return ArgumentCheck.UNSUPPORTED_SCHEMA
