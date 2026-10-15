"""draft.11 WAITING_ON_SPECIALISTS coordination record (X11-10, D11-1 of the review).

A runtime-owned record, persisted by the HITL persistence provider through THIS separate
interface. It is NOT a human review: every human-review API (``HITLProvider.get_decision``,
``claim_resume``, reviewer lists and decisions, operator ``hitl:decide``) must treat a wait
id as unknown. Only the parent Harness of the same tenant, agent and run may settle, claim
or cancel it; operator contexts are refused.

Lifecycle: OPEN → SETTLED (once, after the parent verified every pending specialist is
terminal) → claimed once (resume); OPEN → EXPIRED (latched, CS-1 margin) or CANCELLED.
"""

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final, Protocol, Self, runtime_checkable

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from panasa_runtime_core.contracts.common import AgentId, CoreModel, ReviewId, RunId, TenantId
from panasa_runtime_core.contracts.delegation import DelegationKey, SpecialistPin
from panasa_runtime_core.contracts.hitl import is_expired
from panasa_runtime_core.contracts.security import PrincipalType, SecurityContext

WaitId = Annotated[str, StringConstraints(pattern=r"^SWAIT-[0-9a-f]{32}$")]
MAX_PENDING_SPECIALISTS: Final = 8


class SpecialistWaitStatus(StrEnum):
    OPEN = "open"
    SETTLED = "settled"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class PendingSpecialist(CoreModel):
    delegation_key: DelegationKey
    specialist: SpecialistPin
    child_run_id: RunId
    child_review_id: ReviewId


class SpecialistWait(CoreModel):
    wait_id: WaitId
    tenant_id: TenantId
    agent_id: AgentId
    run_id: RunId
    pending: tuple[PendingSpecialist, ...] = Field(min_length=1, max_length=MAX_PENDING_SPECIALISTS)
    status: SpecialistWaitStatus = SpecialistWaitStatus.OPEN
    opened_at: AwareDatetime
    expires_at: AwareDatetime
    settled_at: AwareDatetime | None = None
    claimed: bool = False

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.expires_at <= self.opened_at:
            raise ValueError("expires_at must be after opened_at")
        if (self.settled_at is not None) != (self.status is SpecialistWaitStatus.SETTLED):
            raise ValueError("settled_at only (and always) when SETTLED")
        if self.claimed and self.status is not SpecialistWaitStatus.SETTLED:
            raise ValueError("only a SETTLED wait can be claimed")
        keys = [p.delegation_key for p in self.pending]
        if len(set(keys)) != len(keys):
            raise ValueError("pending delegations must be unique")
        return self

    def effective_status(self, now: datetime) -> SpecialistWaitStatus:
        """Expiry evaluated on read with the CS-1 early margin; callers latch it."""
        if self.status is SpecialistWaitStatus.OPEN and is_expired(self.expires_at, now):
            return SpecialistWaitStatus.EXPIRED
        return self.status


def ensure_wait_owner(wait: SpecialistWait, security_context: SecurityContext, run_id: str) -> None:
    """Only the parent run itself (never an operator, never another tenant, agent or run)."""
    from panasa_runtime_core.errors import AuthorizationError

    if (
        security_context.principal_type is PrincipalType.OPERATOR
        or (security_context.tenant_id, security_context.agent_id)
        != (wait.tenant_id, wait.agent_id)
        or wait.run_id != run_id
    ):
        raise AuthorizationError()


@runtime_checkable
class SpecialistWaitStore(Protocol):
    """Runtime-owned persistence, implemented by HITL persistence providers. Never part of
    the human-review API; wait ids are unknown there (``LookupError``, no oracle)."""

    async def open_wait(self, wait: SpecialistWait, security_context: SecurityContext) -> None:
        """Create (idempotent for the identical record; one OPEN wait per run)."""
        ...

    async def get_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> SpecialistWait:
        """Owner only; latches EXPIRED on read. Unknown/foreign → ``LookupError``."""
        ...

    async def settle_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        """OPEN (unexpired) → SETTLED exactly once. Owner only."""
        ...

    async def claim_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        """SETTLED and unclaimed → claimed exactly once (single resume). Owner only."""
        ...

    async def cancel_wait(
        self, wait_id: str, run_id: str, security_context: SecurityContext
    ) -> bool:
        """OPEN → CANCELLED. Owner only."""
        ...
