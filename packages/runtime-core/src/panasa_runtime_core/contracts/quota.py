"""Quota, rate-limit and budget contracts (D6, R29, R39, R70).

Rate-limit checks (rpm/rpd) may fail OPEN when their backing store is
unavailable. The monthly budget, like every other security control, fails
CLOSED and can never report ``failed_open``.

draft.8 (C8-5): cost accounting by RESERVATION. Before a model call the runtime reserves an
amount against the monthly budget (atomic across concurrent runs and replicas); after the
call it reconciles the reservation with the actual usage (tokens and cost). Reserve and
reconcile are idempotent per ``reservation_id``, so retries and resumes never double count;
a failed call releases its hold. ``record_cost`` remains for compatibility.
"""

from enum import StrEnum
from typing import Final, Protocol, Self, runtime_checkable

from pydantic import NonNegativeFloat, NonNegativeInt, PositiveFloat, PositiveInt, model_validator

from panasa_runtime_core.contracts.common import CoreModel, Identifier, ReasonCode
from panasa_runtime_core.contracts.security import SecurityContext

RATE_LIMIT_UNAVAILABLE: Final = "rate_limit_unavailable"


class QuotaLimits(CoreModel):
    rpm: PositiveInt | None = None
    rpd: PositiveInt | None = None
    monthly_budget_usd: PositiveFloat | None = None


class QuotaOutcome(StrEnum):
    ALLOWED = "allowed"
    RATE_LIMITED = "rate_limited"
    BUDGET_EXCEEDED = "budget_exceeded"


class QuotaDecision(CoreModel):
    outcome: QuotaOutcome
    reason_code: ReasonCode | None = None
    failed_open: bool = False

    @model_validator(mode="after")
    def _check_rules(self) -> Self:
        if self.failed_open:
            if self.outcome is not QuotaOutcome.ALLOWED:
                raise ValueError("failed_open is only valid with ALLOWED")
            if self.reason_code != RATE_LIMIT_UNAVAILABLE:
                raise ValueError(f"failed_open requires reason_code '{RATE_LIMIT_UNAVAILABLE}'")
        elif self.outcome is QuotaOutcome.ALLOWED and self.reason_code is not None:
            raise ValueError("ALLOWED without failed_open must not carry reason_code")
        if self.outcome is not QuotaOutcome.ALLOWED and self.reason_code is None:
            raise ValueError(f"{self.outcome.value} requires reason_code")
        return self


ReservationId = Identifier


class UsageRecord(CoreModel):
    """Actual usage of one model call. ``cost_usd=None``: the provider could not price it
    (recorded as unknown, never as zero)."""

    input_tokens: NonNegativeInt = 0
    output_tokens: NonNegativeInt = 0
    cost_usd: NonNegativeFloat | None = None


class BudgetReservation(CoreModel):
    reservation_id: ReservationId
    outcome: QuotaOutcome
    reason_code: ReasonCode | None = None
    reserved_usd: NonNegativeFloat = 0.0

    @model_validator(mode="after")
    def _check_rules(self) -> Self:
        if self.outcome is QuotaOutcome.RATE_LIMITED:
            raise ValueError("a budget reservation is ALLOWED or BUDGET_EXCEEDED")
        if (self.outcome is QuotaOutcome.BUDGET_EXCEEDED) != (self.reason_code is not None):
            raise ValueError("reason_code is required for, and only for, BUDGET_EXCEEDED")
        if self.outcome is QuotaOutcome.BUDGET_EXCEEDED and self.reserved_usd:
            raise ValueError("a refused reservation holds nothing")
        return self


class ReconcileOutcome(CoreModel):
    """draft.9 (D9-7): result of a reconciliation.

    ``applied`` is True the first time and False for every repeat; a repeat returns the
    original ``counted_usd``/``overrun_usd`` and counts nothing again. ``counted_usd`` is the
    actual cost charged in full (never capped at the hold; ``None`` = unpriced) and
    ``overrun_usd`` the part above the reservation. Truthiness equals ``applied`` (draft.8
    callers that treated the result as ``bool`` keep working)."""

    applied: bool
    reserved_usd: NonNegativeFloat = 0.0
    counted_usd: NonNegativeFloat | None = None
    overrun_usd: NonNegativeFloat = 0.0

    @model_validator(mode="after")
    def _check_rules(self) -> Self:
        if self.counted_usd is None and self.overrun_usd:
            raise ValueError("an unpriced call has no measurable overrun")
        if self.counted_usd is not None:
            expected = max(0.0, self.counted_usd - self.reserved_usd)
            if abs(self.overrun_usd - expected) > 1e-9:
                raise ValueError("overrun_usd must equal counted_usd - reserved_usd (>= 0)")
        return self

    def __bool__(self) -> bool:
        return self.applied


def reconcile_outcome(
    reserved_usd: float, usage: UsageRecord, *, applied: bool
) -> ReconcileOutcome:
    """Build the outcome for ``usage`` against a hold of ``reserved_usd``."""
    cost = usage.cost_usd
    return ReconcileOutcome(
        applied=applied,
        reserved_usd=reserved_usd,
        counted_usd=cost,
        overrun_usd=0.0 if cost is None else max(0.0, cost - reserved_usd),
    )


@runtime_checkable
class QuotaProvider(Protocol):
    async def check(self, security_context: SecurityContext, limits: QuotaLimits) -> QuotaDecision:
        """Rate-limit store errors may yield ALLOWED + failed_open. Budget errors must
        yield BUDGET_EXCEEDED or raise; never failed_open."""
        ...

    async def record_cost(self, security_context: SecurityContext, cost_usd: float | None) -> None:
        """``None`` means the provider could not report cost; a no-op, never an error.
        Superseded by ``reserve``/``reconcile`` (draft.8); kept for compatibility."""
        ...

    async def reserve(
        self,
        security_context: SecurityContext,
        limits: QuotaLimits,
        *,
        reservation_id: ReservationId,
        amount_usd: NonNegativeFloat,
    ) -> BudgetReservation:
        """Hold ``amount_usd`` against the monthly budget of the caller's tenant + agent.
        ATOMIC across concurrent callers: allowed only if spent + held + amount <= budget.
        Idempotent: the same ``reservation_id`` returns the original decision and holds
        nothing more. Store errors raise or return BUDGET_EXCEEDED; never fail open."""
        ...

    async def reconcile(
        self,
        security_context: SecurityContext,
        *,
        reservation_id: ReservationId,
        usage: UsageRecord,
    ) -> ReconcileOutcome:
        """Replace the hold with the actual usage, counting the FULL actual cost even above
        the hold (draft.9, D9-7: the overrun is reported in ``overrun_usd``). Idempotent:
        ``applied`` is True the first time; a repeat returns the original amounts with
        ``applied=False`` and counts nothing. Unknown reservation → ``LookupError``."""
        ...

    async def release(
        self, security_context: SecurityContext, *, reservation_id: ReservationId
    ) -> None:
        """Drop an unreconciled hold (the call failed). Idempotent; no-op once reconciled."""
        ...
