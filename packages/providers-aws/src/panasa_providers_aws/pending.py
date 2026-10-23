"""Placeholders for the AWS adapters scheduled in Phase 4A.5 (not implemented here).

Each class satisfies its Core / Harness Protocol shape so registration, configuration and
composition can be exercised end to end, but every call raises
``ProviderNotImplementedError`` and every placeholder is declared NOT production-ready, so a
PRODUCTION start-up is always refused until the real adapter replaces it.
"""

from collections.abc import Sequence
from datetime import datetime
from typing import Any, Final, NoReturn

from agent_harness.controls import PendingReconciliation
from agent_harness.key_ring import StoredSubjectKey
from panasa_runtime_core.config import ActivationStatus, DefinitionArtifact, SignedActivationRecord
from panasa_runtime_core.contracts import (
    AuditEvent,
    BudgetReservation,
    Checkpoint,
    HITLRequest,
    PendingReview,
    QuotaDecision,
    QuotaLimits,
    ReconcileOutcome,
    ReviewDecision,
    SecurityContext,
    ToolCall,
    ToolOutcome,
    UsageRecord,
)
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.errors import DependencyUnavailableError

PHASE: Final = "4A.5"


class ProviderNotImplementedError(DependencyUnavailableError):
    """The AWS adapter for this provider is scheduled for Phase 4A.5."""


def _pending(name: str) -> NoReturn:
    raise ProviderNotImplementedError(f"AWS {name} provider not implemented (Phase {PHASE})")


class PendingDefinitionSource:
    async def load(self, identity: AgentIdentity, version: int) -> DefinitionArtifact:
        _pending("definition source")


class PendingActivationSource:
    async def load(self, identity: AgentIdentity, version: int) -> SignedActivationRecord:
        _pending("activation record")


class PendingActivationStatus:
    async def status(self, identity: AgentIdentity, version: int) -> ActivationStatus:
        _pending("activation status")


class PendingSubjectKeyStore:
    async def generation(self) -> int:
        _pending("subject-key store")

    async def load(self) -> Sequence[StoredSubjectKey]:
        _pending("subject-key store")

    async def revoke(self, version: int, at: datetime) -> None:
        _pending("subject-key store")


class PendingAuditSink:
    async def write(self, event: AuditEvent) -> None:
        _pending("audit")


class PendingPayloadStore:
    async def put(
        self, security_context: SecurityContext, run_id: str, sequence: int, payload: bytes
    ) -> str:
        _pending("checkpoint payload")

    async def get(self, security_context: SecurityContext, payload_ref: str) -> bytes:
        _pending("checkpoint payload")


class PendingStateProvider:
    async def save(self, checkpoint: Checkpoint, expected_sequence: int | None) -> None:
        _pending("state")

    async def load(self, run_id: str, security_context: SecurityContext) -> Checkpoint:
        _pending("state")


class PendingHITLProvider:
    async def request_review(self, request: HITLRequest) -> PendingReview:
        _pending("HITL")

    async def get_decision(
        self, review_id: str, security_context: SecurityContext
    ) -> ReviewDecision:
        _pending("HITL")

    async def claim_resume(self, review_id: str, security_context: SecurityContext) -> bool:
        _pending("HITL")


class PendingQuotaProvider:
    async def check(self, security_context: SecurityContext, limits: QuotaLimits) -> QuotaDecision:
        _pending("quota")

    async def record_cost(self, security_context: SecurityContext, cost_usd: float | None) -> None:
        _pending("quota")

    async def reserve(
        self,
        security_context: SecurityContext,
        limits: QuotaLimits,
        *,
        reservation_id: str,
        amount_usd: float,
    ) -> BudgetReservation:
        _pending("quota")

    async def reconcile(
        self, security_context: SecurityContext, *, reservation_id: str, usage: UsageRecord
    ) -> ReconcileOutcome:
        _pending("quota")

    async def release(self, security_context: SecurityContext, *, reservation_id: str) -> None:
        _pending("quota")


class PendingRecoveryStore:
    async def record(self, entry: PendingReconciliation) -> None:
        _pending("reconciliation recovery")


class PendingToolJournal:
    """D16-C recovery review: write-ahead tool attempts (DynamoDB adapter pending)."""

    async def begin(
        self, security_context: SecurityContext, run_id: str, call: ToolCall, at: datetime
    ) -> bool:
        _pending("tool journal")

    async def finish(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        outcome: ToolOutcome,
        at: datetime,
    ) -> None:
        _pending("tool journal")


class PendingAlerts:
    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None:
        _pending("alerts")


class PendingTimeReference:
    async def now(self) -> datetime:
        _pending("time reference")


def pending_marker(obj: Any) -> bool:
    return type(obj).__module__ == __name__
