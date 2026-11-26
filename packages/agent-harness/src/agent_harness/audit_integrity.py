"""D16F F7.2 (P0-1, P1-6): mandatory execution audit versus best-effort telemetry, and the
request correlation id carried into every audit record.

Rules:

- **Mandatory events** (``panasa_runtime_core.contracts.audit.MANDATORY_AUDIT_EVENTS``: what
  a run did) are written through ``RequiredAuditSink.write_required`` when the sink offers
  it. A failure is never silent: it is counted on the request (``RequestAudit``), counted
  process-wide (``MANDATORY_AUDIT_FAILURES``) and alerted (codes only). The Harness then
  refuses to release a successful response for that request (F72-D5): an unaudited success
  becomes ``run_interrupted``.
- **Informational events** keep the best-effort ``AuditSink.write`` contract unchanged.
- **Correlation.** One id per inbound request (``audit_scope``), validated
  (``^[A-Za-z0-9._-]{8,64}$``) or generated, set as ``AuditEvent.request_id`` (an existing
  Core field) on every event written in that request. It is never derived from content and
  never leaves the customer environment through telemetry.
- Nothing here claims persistence while the store itself is unavailable.
"""

import contextlib
import re
import uuid
from collections.abc import Awaitable, Callable, Iterator
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Final

from panasa_runtime_core.contracts import AuditEvent, AuditSink
from panasa_runtime_core.contracts.audit import (
    AuditDurability,
    RequiredAuditSink,
    audit_durability,
)

CORRELATION_PATTERN: Final = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
ALERT_AUDIT_DELIVERY_FAILED: Final = "audit_delivery_failed"
AUDIT_INCOMPLETE: Final = "audit_incomplete"
AUDIT_UNAVAILABLE: Final = "audit_unavailable"


@dataclass
class RequestAudit:
    """What one inbound request has audited so far (never persisted)."""

    correlation_id: str
    mandatory_failures: int = 0


@dataclass
class _Counters:
    mandatory_committed: int = 0
    mandatory_failed: int = 0
    best_effort: int = 0


MANDATORY_AUDIT_FAILURES: Final = _Counters()
"""Process-wide counters (exposed by the runtime under ``/control/resources``)."""

_REQUEST: ContextVar[RequestAudit | None] = ContextVar("agent_harness_request_audit", default=None)


def valid_correlation_id(value: str | None) -> str | None:
    """The caller's correlation id if it is well formed, else ``None`` (never echoed back
    unvalidated, never used when malformed or oversized)."""
    if value is None or not CORRELATION_PATTERN.fullmatch(value):
        return None
    return value


def new_correlation_id() -> str:
    return f"cor-{uuid.uuid4().hex[:24]}"


@contextlib.contextmanager
def audit_scope(correlation_id: str | None = None) -> Iterator[RequestAudit]:
    """The request's audit scope. Nested calls (a Harness entry point inside an API request
    that already opened one) reuse the outer scope unless a new id is given."""
    existing = _REQUEST.get()
    if existing is not None and correlation_id is None:
        yield existing
        return
    chosen = valid_correlation_id(correlation_id) or new_correlation_id()
    state = RequestAudit(correlation_id=chosen)
    token = _REQUEST.set(state)
    try:
        yield state
    finally:
        _REQUEST.reset(token)


def current_request() -> RequestAudit | None:
    return _REQUEST.get()


def correlated(event: AuditEvent) -> AuditEvent:
    """The event with the request's correlation id as ``request_id`` (if not already set)."""
    state = _REQUEST.get()
    if state is None or event.request_id is not None:
        return event
    return event.model_copy(update={"request_id": state.correlation_id})


async def write_audit(
    audit: AuditSink | None,
    event: AuditEvent,
    *,
    alert: Callable[[str, dict[str, str | int]], Awaitable[None]] | None = None,
    best_effort: bool = False,
) -> bool:
    """Write ``event`` with its durability class. ``True`` when a mandatory event was
    confirmed committed or an informational event was handed to the sink; ``False`` when a
    mandatory event could not be confirmed (counted and alerted, never raised).

    ``best_effort``: the caller knows this event records no execution (e.g. a refusal before
    the run's side-effect boundary: nothing ran), so it is written best effort and never
    holds the refusal on the critical reserve."""
    if audit is None:
        return True
    event = correlated(event)
    mandatory = not best_effort and audit_durability(event.event_type) is AuditDurability.MANDATORY
    if mandatory and isinstance(audit, RequiredAuditSink):
        try:
            await audit.write_required(event)
        except Exception:
            MANDATORY_AUDIT_FAILURES.mandatory_failed += 1
            state = _REQUEST.get()
            if state is not None:
                state.mandatory_failures += 1
            if alert is not None:
                with contextlib.suppress(Exception):
                    await alert(
                        ALERT_AUDIT_DELIVERY_FAILED,
                        {"event_type": event.event_type.value, "reason": AUDIT_UNAVAILABLE},
                    )
            return False
        MANDATORY_AUDIT_FAILURES.mandatory_committed += 1
        return True
    with contextlib.suppress(Exception):  # AuditSink.write must not raise; never break a run
        await audit.write(event)
    MANDATORY_AUDIT_FAILURES.best_effort += 1
    return True


def mandatory_audit_incomplete() -> bool:
    """Whether a mandatory event of the current request could not be confirmed."""
    state = _REQUEST.get()
    return state is not None and state.mandatory_failures > 0


__all__ = [
    "ALERT_AUDIT_DELIVERY_FAILED",
    "AUDIT_INCOMPLETE",
    "AUDIT_UNAVAILABLE",
    "CORRELATION_PATTERN",
    "MANDATORY_AUDIT_FAILURES",
    "RequestAudit",
    "audit_scope",
    "correlated",
    "current_request",
    "mandatory_audit_incomplete",
    "new_correlation_id",
    "valid_correlation_id",
    "write_audit",
]
