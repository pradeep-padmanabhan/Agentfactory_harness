"""Business references for generic duplicate prevention (draft.16; plan revision 3, §6).

The verified definition's ``BusinessDedupePolicy`` names the argument fields (JSON
pointers) or a caller-supplied reference that identify one business operation. The
reference is a tenant-scoped digest: it never contains the values themselves. A missing
field or a missing required caller reference refuses the call (default deny). Nothing
here is payment-specific.
"""

from collections.abc import Mapping, Sequence
from typing import Any, Final

from panasa_runtime_core.config.agent_definition import BusinessDedupePolicy
from panasa_runtime_core.contracts import SecurityContext, ToolCall
from panasa_runtime_core.contracts.tool_idempotency import business_reference

BUSINESS_REFERENCE_DATA_KEY: Final = "business_reference"
"""Run data key: the caller-supplied reference (N7), stored at start, never in a prompt."""
_MISSING: Final = object()


def _unescape(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def _pointer(document: Any, pointer: str) -> Any:
    current = document
    for raw in pointer.split("/")[1:]:
        token = _unescape(raw)
        if isinstance(current, Mapping):
            if token not in current:
                return _MISSING
            current = current[token]
        elif isinstance(current, Sequence) and not isinstance(current, str | bytes):
            if not token.isdigit() or int(token) >= len(current):
                return _MISSING
            current = current[int(token)]
        else:
            return _MISSING
    return current


def _normalised(value: Any) -> Any:
    """Canonical values: ``10`` and ``10.0`` are the same amount; containers recurse."""
    if isinstance(value, bool) or value is None or isinstance(value, str | int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else value
    if isinstance(value, Mapping):
        return {str(k): _normalised(v) for k, v in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, bytes):
        return [_normalised(v) for v in value]
    return str(value)


def resolve_business_reference(
    policy: BusinessDedupePolicy,
    security_context: SecurityContext,
    call: ToolCall,
    caller_reference: str | None,
) -> str | None:
    """The ``br1-`` reference for this call, or ``None`` when it cannot be determined."""
    scope_agent = security_context.agent_id if policy.scope == "agent" else ""
    if caller_reference and policy.reference_source in ("caller", "arguments_or_caller"):
        return business_reference(
            security_context.tenant_id,
            scope_agent,
            policy.operation_class,
            "caller",
            [caller_reference],
        )
    if policy.reference_source == "caller":
        return None
    values = [_pointer(call.arguments, field) for field in policy.reference_fields]
    if any(v is _MISSING for v in values):
        return None
    return business_reference(
        security_context.tenant_id,
        scope_agent,
        policy.operation_class,
        "arguments",
        [_normalised(v) for v in values],
    )


__all__ = ["BUSINESS_REFERENCE_DATA_KEY", "resolve_business_reference"]
