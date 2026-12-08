"""Controlled fault injection (test process only; nothing here touches product source).

Audit sinks:

- ``DroppingSink``: a sink offering ONLY the best-effort ``write`` (not a
  ``RequiredAuditSink``); it silently drops every event. Models a non-confirmable sink.
- ``CommitFailingRequiredSink``: a ``RequiredAuditSink`` whose ``write_required`` always
  fails (the store cannot confirm a commit). Models an audit outage on a confirmable sink.

Both delegate every OTHER attribute to the real PostgreSQL sink, so the rest of the runtime
(operator run views, chain reads) keeps working.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from panasa_runtime_core.contracts.audit import AuditUnavailableError


@dataclass
class DroppingSink:
    inner: Any
    dropped: list[str] = field(default_factory=list)

    async def write(self, event: Any) -> None:
        self.dropped.append(str(getattr(event, "event_type", "?")))

    def __getattr__(self, name: str) -> Any:
        if name == "write_required":  # must NOT look like a RequiredAuditSink
            raise AttributeError(name)
        return getattr(self.inner, name)


@dataclass
class CommitFailingRequiredSink:
    inner: Any
    failed: list[str] = field(default_factory=list)

    async def write(self, event: Any) -> None:
        await self.inner.write(event)

    async def write_required(self, event: Any) -> None:
        self.failed.append(str(getattr(event, "event_type", "?")))
        raise AuditUnavailableError()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)
