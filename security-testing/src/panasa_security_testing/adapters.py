"""Environment adapter contracts (AR D2). Contracts only in P1: no implementation exists yet.

Tier 1 (black-box) speaks only the public HTTP surface and must not import any Panasa package,
so it can test different released versions. Tier 2 (grey-box) is optional; its P2
implementation may use `panasa_runtime_core.testing`, disposable databases and fault
injection, but the contract below is expressed in plain types so this module never imports
production code, and it exposes no bypass and needs no privileged production credential.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

# ------------------------------------------------------------------ Tier 1 (black-box)


@dataclass(frozen=True)
class HttpExchange:
    """One sanitised request/response pair. Header values are never recorded, only names."""

    method: str
    path: str
    status: int
    response_json: Mapping[str, Any] | None
    request_header_names: tuple[str, ...] = ()
    elapsed_ms: float = 0.0


@dataclass(frozen=True)
class Principal:
    """A synthetic identity provisioned for the test run (never a real user)."""

    label: str
    tenant_label: str
    credential_ref: str  # name of an in-memory credential slot, never the value itself


@runtime_checkable
class BlackBoxTarget(Protocol):
    """Public runtime and control-plane API surface, addressed through the target guard."""

    async def chat(
        self, principal: Principal, agent_id: str, message: str, session_id: str
    ) -> HttpExchange: ...

    async def resume_approval(self, principal: Principal, review_id: str) -> HttpExchange: ...

    async def cancel_run(self, principal: Principal, run_id: str) -> HttpExchange: ...

    async def control_plane(
        self, principal: Principal, method: str, path: str, body: Mapping[str, Any] | None = None
    ) -> HttpExchange: ...

    async def raw(
        self, method: str, path: str, headers: Mapping[str, str], body: bytes
    ) -> HttpExchange:
        """Unauthenticated or malformed requests for auth/size tests."""
        ...


# ------------------------------------------------------------------ Tier 2 (grey-box)


@dataclass(frozen=True)
class ScriptedTurn:
    """A controlled simulated-model response (AR D4: malicious simulated model)."""

    text: str = ""
    tool_calls: tuple[Mapping[str, Any], ...] = ()


@dataclass(frozen=True)
class SideEffect:
    """One entry of the simulated-system effect ledger."""

    tool: str
    arguments: Mapping[str, Any]
    tenant_label: str
    run_ref: str


@dataclass(frozen=True)
class StoredStateSnapshot:
    """Digest-level view of stored state, so tests compare state rather than messages."""

    table_row_counts: Mapping[str, int]
    table_digests: Mapping[str, str]
    audit_event_types: tuple[str, ...]
    extra: Mapping[str, Any] = field(default_factory=dict)


Fault = Literal[
    "audit_commit_failure",
    "audit_best_effort_only_sink",
    "quota_rate_store_failure",
    "quota_budget_store_failure",
    "process_crash_after_tool_reserve",
    "clock_skew",
]


@runtime_checkable
class GreyBoxHarness(Protocol):
    """In-process composition against a disposable environment."""

    async def compose(
        self,
        definition: Mapping[str, Any],
        *,
        guardrail: Literal["development_rules", "allow_all"],
        model_script: Sequence[ScriptedTurn],
        mode: str,
    ) -> str:
        """Return an opaque agent reference for the composed runtime."""
        ...

    async def run(self, agent_ref: str, principal: Principal, message: str) -> HttpExchange: ...

    async def inject_fault(self, fault: Fault, **params: Any) -> None: ...

    async def effects(self) -> Sequence[SideEffect]: ...

    async def snapshot(self, tenant_label: str) -> StoredStateSnapshot: ...

    async def as_runtime_login(self, tenant_label: str, sql: str) -> int:
        """Run SQL as that tenant's runtime role in the DISPOSABLE database; return rowcount."""
        ...

    async def close(self) -> None: ...
