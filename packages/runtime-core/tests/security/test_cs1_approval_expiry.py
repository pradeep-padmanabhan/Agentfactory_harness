"""CS-1 (approved 2026-10-12): approvals expire 5 s early and expiry never reverts."""

from datetime import timedelta
from typing import Any

import pytest

from panasa_runtime_core.contracts import (
    APPROVAL_EXPIRY_MARGIN,
    CLOCK_DRIFT_ALARM,
    ReviewDecision,
    ReviewStatus,
    is_expired,
    utc_now,
)
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import NOW, make_ctx
from panasa_runtime_core.testing.kits import ContractViolationError
from panasa_runtime_core.testing.reference_fakes import InMemoryHITLProvider

CTX = make_ctx()


class _Clock:
    def __init__(self) -> None:
        self.now = utc_now()

    def __call__(self) -> Any:
        return self.now


def _hooks(hitl: InMemoryHITLProvider, clock: _Clock) -> Any:
    async def shift(delta: timedelta) -> None:
        clock.now += delta

    return shift


def test_margin_and_alarm_values() -> None:
    assert timedelta(seconds=5) == APPROVAL_EXPIRY_MARGIN
    assert timedelta(seconds=1) == CLOCK_DRIFT_ALARM


@pytest.mark.parametrize(
    ("before_expiry", "expired"),
    [(timedelta(seconds=6), False), (timedelta(seconds=5), True), (timedelta(0), True)],
)
def test_expiry_is_five_seconds_early(before_expiry: timedelta, expired: bool) -> None:
    assert is_expired(NOW + before_expiry, NOW) is expired


async def test_reference_hitl_passes_the_cs1_kit() -> None:
    clock = _Clock()
    hitl = InMemoryHITLProvider(clock=clock)
    await kits.check_hitl_expiry_is_early_and_never_reverts(
        hitl, CTX, hitl.decide, _hooks(hitl, clock)
    )


class LateExpiryHITL(InMemoryHITLProvider):
    """Broken: expires exactly at expires_at (no early margin)."""

    def _effective(self, review_id: str) -> ReviewDecision:
        decision = self._decisions[review_id]
        if decision.status is ReviewStatus.PENDING and self._clock() >= self._expires[review_id]:
            return decision.model_copy(
                update={"status": ReviewStatus.TIMED_OUT, "decided_at": self._clock()}
            )
        return decision


class RevertingHITL(InMemoryHITLProvider):
    """Broken: evaluates expiry on read without latching it."""

    def _effective(self, review_id: str) -> ReviewDecision:
        decision = self._decisions[review_id]
        if decision.status is ReviewStatus.PENDING and is_expired(
            self._expires[review_id], self._clock()
        ):
            return decision.model_copy(
                update={"status": ReviewStatus.TIMED_OUT, "decided_at": self._clock()}
            )
        return decision


@pytest.mark.parametrize(
    ("cls", "match"), [(LateExpiryHITL, "margin"), (RevertingHITL, "clock moved back")]
)
async def test_cs1_kit_catches_broken_providers(cls: Any, match: str) -> None:
    clock = _Clock()
    hitl = cls(clock=clock)
    with pytest.raises(ContractViolationError, match=match):
        await kits.check_hitl_expiry_is_early_and_never_reverts(
            hitl, CTX, hitl.decide, _hooks(hitl, clock)
        )


async def test_a_decision_after_expiry_is_ignored() -> None:
    from panasa_runtime_core.contracts import HITLRequest, ReviewKind, ToolCall

    clock = _Clock()
    hitl = InMemoryHITLProvider(clock=clock)
    review = await hitl.request_review(
        HITLRequest(
            security_context=CTX,
            run_id="r",
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_requires_approval",
            tool_call=ToolCall(call_id="c", tool_name="t"),
            timeout_hours=1,
        )
    )
    clock.now += timedelta(hours=1)
    await hitl.decide(review.review_id, ReviewStatus.APPROVED)
    assert (await hitl.get_decision(review.review_id, CTX)).status is ReviewStatus.TIMED_OUT
