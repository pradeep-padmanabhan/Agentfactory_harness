import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import QuotaDecision, QuotaLimits, QuotaOutcome
from panasa_runtime_core.contracts.quota import RATE_LIMIT_UNAVAILABLE


def test_rate_limit_may_fail_open() -> None:
    decision = QuotaDecision(
        outcome=QuotaOutcome.ALLOWED, reason_code=RATE_LIMIT_UNAVAILABLE, failed_open=True
    )
    assert decision.failed_open


@pytest.mark.parametrize("outcome", [QuotaOutcome.RATE_LIMITED, QuotaOutcome.BUDGET_EXCEEDED])
def test_failed_open_only_with_allowed(outcome: QuotaOutcome) -> None:
    with pytest.raises(ValidationError):
        QuotaDecision(outcome=outcome, reason_code=RATE_LIMIT_UNAVAILABLE, failed_open=True)


def test_failed_open_requires_rate_limit_reason() -> None:
    # A budget store failure can never be reported as fail-open.
    with pytest.raises(ValidationError):
        QuotaDecision(
            outcome=QuotaOutcome.ALLOWED, reason_code="budget_unavailable", failed_open=True
        )


def test_denials_require_reason() -> None:
    with pytest.raises(ValidationError):
        QuotaDecision(outcome=QuotaOutcome.RATE_LIMITED)
    assert QuotaDecision(outcome=QuotaOutcome.RATE_LIMITED, reason_code="rpm_exceeded")
    assert QuotaDecision(
        outcome=QuotaOutcome.BUDGET_EXCEEDED, reason_code="monthly_budget_exceeded"
    )


def test_plain_allowed_has_no_reason() -> None:
    assert QuotaDecision(outcome=QuotaOutcome.ALLOWED).reason_code is None
    with pytest.raises(ValidationError):
        QuotaDecision(outcome=QuotaOutcome.ALLOWED, reason_code="x")


def test_limits_must_be_positive() -> None:
    for field in ("rpm", "rpd", "monthly_budget_usd"):
        with pytest.raises(ValidationError):
            QuotaLimits.model_validate({field: 0})
    assert QuotaLimits().rpm is None
