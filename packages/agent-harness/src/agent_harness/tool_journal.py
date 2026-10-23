"""Write-ahead tool attempts (D16-C recovery review).

The Harness records an attempt BEFORE it executes a tool call and finishes it afterwards
(``ToolJournal``, a customer adapter; required in PRODUCTION). ``begin`` returns True for
exactly one attempt per (run, call); any other attempt for the same call (a re-entry after
a crash, a racing duplicate) is refused and the call is NOT executed: its earlier outcome
may already have happened outside the platform.

Exactly-once execution of an EXTERNAL tool is never claimed. A runtime can die after the
external effect and before ``finish``; that outcome is unknown, never retried
automatically, and reconciled by a human (the deployment's reconciliation sweep turns
unfinished attempts into reconciliation items).
"""

from datetime import datetime
from typing import Protocol, runtime_checkable

from panasa_runtime_core.contracts import SecurityContext, ToolCall, ToolOutcome

TOOL_OUTCOME_UNKNOWN = "tool_outcome_unknown"
"""Alert and reason code: an attempt for this call already exists; not executed again."""


@runtime_checkable
class ToolJournal(Protocol):
    async def begin(
        self, security_context: SecurityContext, run_id: str, call: ToolCall, at: datetime
    ) -> bool:
        """True for exactly one attempt per (tenant, agent, run, call)."""
        ...

    async def finish(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        outcome: ToolOutcome,
        at: datetime,
    ) -> None:
        """Idempotent."""
        ...


class InMemoryToolJournal:
    """TEST ONLY (not durable)."""

    production_ready = False

    def __init__(self) -> None:
        self.attempts: dict[tuple[str, str, str, str], str] = {}

    async def begin(
        self, security_context: SecurityContext, run_id: str, call: ToolCall, at: datetime
    ) -> bool:
        key = (security_context.tenant_id, security_context.agent_id, run_id, call.call_id)
        if key in self.attempts:
            return False
        self.attempts[key] = "started"
        return True

    async def finish(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        outcome: ToolOutcome,
        at: datetime,
    ) -> None:
        key = (security_context.tenant_id, security_context.agent_id, run_id, call_id)
        if self.attempts.get(key) == "started":
            self.attempts[key] = f"finished:{outcome.value}"


__all__ = ["TOOL_OUTCOME_UNKNOWN", "InMemoryToolJournal", "ToolJournal"]
