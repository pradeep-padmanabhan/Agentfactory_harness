"""Quota, rate-limit and budget contracts (D6, R29, R39, R70).

Rate-limit checks (rpm/rpd) may fail OPEN when their backing store is
unavailable. The monthly budget, like every other security control, fails
CLOSED and can never report ``failed_open``.
"""

from enum import StrEnum
from typing import Final, Protocol, Self, runtime_checkable

from pydantic import PositiveFloat, PositiveInt, model_validator

from panasa_runtime_core.contracts.common import CoreModel, ReasonCode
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


@runtime_checkable
class QuotaProvider(Protocol):
    async def check(self, security_context: SecurityContext, limits: QuotaLimits) -> QuotaDecision:
        """Rate-limit store errors may yield ALLOWED + failed_open. Budget errors must
        yield BUDGET_EXCEEDED or raise; never failed_open."""
        ...

    async def record_cost(self, security_context: SecurityContext, cost_usd: float | None) -> None:
        """``None`` means the provider could not report cost; a no-op, never an error."""
        ...
