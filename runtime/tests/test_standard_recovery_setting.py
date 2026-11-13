"""F3T-E1 runtime setting ``PANASA_RECOVER_STANDARD_RUNS``: default OFF (standard runs are never
continued automatically, exactly as before). Enabled, it is composed ONLY in development/test
on a positively disposable PostgreSQL database with gated migration 0024 activated; everything
else is refused at start-up, before anything is composed, and never silently does nothing.

The database conditions (disposable marker, 0024 activated) are proven against real
PostgreSQL in ``test_processes_standard_recovery.py``; here the conditions that need none."""

import asyncio

import pytest
from agent_harness.errors import HarnessStartupError

from panasa_runtime_api.composition import ENV_RECOVER_STANDARD_RUNS, compose_runtime


@pytest.mark.parametrize("value", ["yes", "on", "enabled", "2"])
def test_an_unrecognised_value_is_refused(value: str) -> None:
    with pytest.raises(HarnessStartupError) as refused:
        asyncio.run(compose_runtime({ENV_RECOVER_STANDARD_RUNS: value}))
    assert refused.value.reasons == ("standard_run_recovery_setting_invalid",)


@pytest.mark.parametrize("value", ["true", "1", "TRUE"])
@pytest.mark.parametrize("environment", ["production", "", "staging"])
def test_enabled_outside_development_or_test_is_refused(value: str, environment: str) -> None:
    env = {ENV_RECOVER_STANDARD_RUNS: value, "PANASA_STORE_BACKEND": "postgres"}
    if environment:
        env["RUNTIME_ENVIRONMENT"] = environment
    with pytest.raises(HarnessStartupError) as refused:
        asyncio.run(compose_runtime(env))
    assert refused.value.reasons == ("standard_run_recovery_not_approved",)


@pytest.mark.parametrize("environment", ["development", "test"])
def test_enabled_on_a_sqlite_store_is_refused(environment: str) -> None:
    """SQLite has nowhere durable for the recovery identity, and is never 'disposable'."""
    env = {ENV_RECOVER_STANDARD_RUNS: "true", "RUNTIME_ENVIRONMENT": environment}
    with pytest.raises(HarnessStartupError) as refused:
        asyncio.run(compose_runtime(env))
    assert refused.value.reasons == ("standard_run_recovery_store_not_disposable",)


def test_production_with_sqlite_names_both_refusals() -> None:
    env = {ENV_RECOVER_STANDARD_RUNS: "true", "RUNTIME_ENVIRONMENT": "production"}
    with pytest.raises(HarnessStartupError) as refused:
        asyncio.run(compose_runtime(env))
    assert refused.value.reasons == (
        "standard_run_recovery_not_approved",
        "standard_run_recovery_store_not_disposable",
    )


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


def test_the_harness_refuses_a_recovery_bundle_in_production() -> None:
    """Defence in depth: even a provider factory that supplied the recovery pieces is refused
    by the Harness in PRODUCTION, and a half-supplied pair is refused everywhere."""
    from agent_harness.composition import ProviderBundle, bundle_problems
    from panasa_runtime_core.registry import RuntimeEnvironment

    both = ProviderBundle(recovery_identities=object(), current_authorization=object())  # type: ignore[arg-type]
    half = ProviderBundle(recovery_identities=object())  # type: ignore[arg-type]
    assert "provider:standard_recovery:not_approved" in bundle_problems(
        both, RuntimeEnvironment.PRODUCTION
    )
    assert "provider:standard_recovery:not_approved" not in bundle_problems(
        both, RuntimeEnvironment.TEST
    )
    assert "provider:standard_recovery:incomplete" in bundle_problems(half, RuntimeEnvironment.TEST)
