"""Configuration validation: fail closed, codes only, production hardening, KR-1 / OR-1."""

from typing import Any

import pytest
from agent_harness.composition import ProviderConfigurationError

from panasa_providers_aws.settings import TABLE_VARIABLES, load_aws_settings

ACCOUNT = "123456789012"


def production_env(**overrides: Any) -> dict[str, str]:
    env = {
        "RUNTIME_ENVIRONMENT": "production",
        "AWS_REGION": "eu-west-2",
        "PANASA_AWS_RUN_PAYLOAD_BUCKET": "customer-run-payloads",
        "PANASA_AWS_ALERTS_TOPIC_ARN": f"arn:aws:sns:eu-west-2:{ACCOUNT}:panasa-alerts",
        "PANASA_RATE_LIMIT_REDIS_URL": "rediss://cache.internal:6379/0",
        "PANASA_TRUST_ANCHORS_FILE": "/etc/panasa/trust-anchors.json",
        **{name: f"customer-{key.replace('_', '-')}" for key, name in TABLE_VARIABLES.items()},
    }
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def _reasons(env: dict[str, str]) -> tuple[str, ...]:
    with pytest.raises(ProviderConfigurationError) as info:
        load_aws_settings(env)
    return info.value.reasons


def test_complete_production_configuration_is_accepted() -> None:
    settings = load_aws_settings(production_env())
    assert settings.region == "eu-west-2" and set(settings.tables) == set(TABLE_VARIABLES)
    assert settings.subject_key_rotation_max_days == 90
    assert settings.orphan_min_age_seconds == 3600 and settings.orphan_sweep_interval_hours == 24


@pytest.mark.parametrize(
    "variable",
    [
        "AWS_REGION",
        "PANASA_AWS_RUN_PAYLOAD_BUCKET",
        "PANASA_AWS_ALERTS_TOPIC_ARN",
        "PANASA_RATE_LIMIT_REDIS_URL",
        "PANASA_TRUST_ANCHORS_FILE",
        *TABLE_VARIABLES.values(),
    ],
)
def test_production_requires_every_store_and_security_setting(variable: str) -> None:
    assert f"missing:{variable}" in _reasons(production_env(**{variable: None}))


@pytest.mark.parametrize(
    ("variable", "value", "code"),
    [
        ("PANASA_AWS_ENDPOINT_URL", "http://localhost:4566", "forbidden_in_production"),
        ("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE", "forbidden_in_production"),
        ("AWS_SECRET_ACCESS_KEY", "secret", "forbidden_in_production"),
        ("AWS_SESSION_TOKEN", "token", "forbidden_in_production"),
        ("PANASA_RATE_LIMIT_REDIS_URL", "redis://cache:6379", "tls_required"),
        ("PANASA_RATE_LIMIT_REDIS_URL", "http://cache", "invalid"),
        ("AWS_REGION", "EU-WEST-2", "invalid"),
        ("PANASA_AWS_RUN_PAYLOAD_BUCKET", "Bad_Bucket", "invalid"),
        ("PANASA_AWS_RUN_PAYLOAD_BUCKET", "a..b", "invalid"),
        ("PANASA_AWS_RUN_STATE_TABLE", "x", "invalid"),
        ("PANASA_AWS_ALERTS_TOPIC_ARN", "not-an-arn", "invalid"),
        ("PANASA_AWS_ALERTS_TOPIC_ARN", f"arn:aws:sns:us-east-1:{ACCOUNT}:a", "region_mismatch"),
        ("PANASA_SUBJECT_KEY_ROTATION_MAX_DAYS", "91", "invalid"),  # KR-1
        ("PANASA_SUBJECT_KEY_ROTATION_MAX_DAYS", "0", "invalid"),
        ("PANASA_ORPHAN_MIN_AGE_SECONDS", "3599", "invalid"),  # OR-1
        ("PANASA_ORPHAN_SWEEP_INTERVAL_HOURS", "25", "invalid"),  # OR-1
        ("PANASA_ORPHAN_SWEEP_INTERVAL_HOURS", "daily", "invalid"),
    ],
)
def test_unsafe_or_invalid_values_are_refused(variable: str, value: str, code: str) -> None:
    reasons = _reasons(production_env(**{variable: value}))
    assert f"{code}:{variable}" in reasons
    assert all(value not in reason for reason in reasons)  # codes only, never values


@pytest.mark.parametrize("value", [None, "", "Production", "prod"])
def test_runtime_environment_must_be_explicit_and_exact(value: str | None) -> None:
    assert _reasons(production_env(RUNTIME_ENVIRONMENT=value)) == ("invalid:RUNTIME_ENVIRONMENT",)


def test_development_needs_only_a_region_and_may_use_emulation() -> None:
    settings = load_aws_settings(
        {
            "RUNTIME_ENVIRONMENT": "development",
            "AWS_REGION": "eu-west-2",
            "PANASA_AWS_ENDPOINT_URL": "http://localhost:4566",
            "PANASA_RATE_LIMIT_REDIS_URL": "redis://localhost:6379/0",
        }
    )
    assert settings.endpoint_url == "http://localhost:4566" and settings.tables == {}


def test_lifecycle_bounds_accept_stricter_values() -> None:
    settings = load_aws_settings(
        production_env(
            PANASA_SUBJECT_KEY_ROTATION_MAX_DAYS="30",
            PANASA_ORPHAN_MIN_AGE_SECONDS="7200",
            PANASA_ORPHAN_SWEEP_INTERVAL_HOURS="6",
        )
    )
    assert (settings.subject_key_rotation_max_days, settings.orphan_sweep_interval_hours) == (30, 6)
