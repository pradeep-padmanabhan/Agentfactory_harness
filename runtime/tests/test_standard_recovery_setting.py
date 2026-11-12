"""F-3T runtime setting ``PANASA_RECOVER_STANDARD_RUNS``: default OFF (standard runs are never
continued automatically, exactly as before). Enabling it is refused at start-up until a
production initiator source is approved (decision F3T-D2): it never silently does nothing."""

import asyncio

import pytest
from agent_harness.errors import HarnessStartupError

from panasa_runtime_api.composition import ENV_RECOVER_STANDARD_RUNS, compose_runtime


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("true", "standard_run_recovery_needs_initiator_source"),
        ("1", "standard_run_recovery_needs_initiator_source"),
        ("TRUE", "standard_run_recovery_needs_initiator_source"),
        ("yes", "standard_run_recovery_setting_invalid"),
        ("on", "standard_run_recovery_setting_invalid"),
    ],
)
def test_enabling_standard_run_recovery_is_refused_until_an_initiator_source_exists(
    value: str, reason: str
) -> None:
    with pytest.raises(HarnessStartupError) as refused:
        asyncio.run(compose_runtime({ENV_RECOVER_STANDARD_RUNS: value}))
    assert refused.value.reasons == (reason,)


@pytest.mark.parametrize("value", ["", "false", "0", None])
def test_off_values_pass_the_guard(value: str | None) -> None:
    """Off (or unset) never trips the F-3T guard; composition then proceeds (and here fails
    later for an unrelated reason: this test supplies no agent configuration)."""
    env = {} if value is None else {ENV_RECOVER_STANDARD_RUNS: value}
    try:
        asyncio.run(compose_runtime(env))
    except Exception as error:
        reasons = getattr(error, "reasons", ())
        assert not any(r.startswith("standard_run_recovery") for r in reasons)
