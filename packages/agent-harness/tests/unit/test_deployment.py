"""I-9: deployment configuration parsing."""

from datetime import timedelta

import pytest
from panasa_runtime_core.contracts.subject import KeyRetentionPolicy
from panasa_runtime_core.registry import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact

from agent_harness.deployment import load_deployment_config
from agent_harness.errors import HarnessStartupError
from tests.helpers import DEV, PROD, TEST, environment

ARTIFACT = make_artifact()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (PROD, RuntimeEnvironment.PRODUCTION),
        (DEV, RuntimeEnvironment.DEVELOPMENT),
        (TEST, RuntimeEnvironment.TEST),
    ],
)
def test_only_explicit_values_select_an_environment(
    value: str, expected: RuntimeEnvironment
) -> None:
    assert load_deployment_config(environment(ARTIFACT, value)).environment is expected


def test_defaults_are_the_safe_retention_policy_and_no_pin_only() -> None:
    config = load_deployment_config(environment(ARTIFACT))
    assert config.retention == KeyRetentionPolicy()
    assert config.allow_pin_only is False


def test_retention_variables_are_applied() -> None:
    config = load_deployment_config(
        environment(
            ARTIFACT,
            SUBJECT_KEY_MAX_APPROVAL_HOURS="48",
            SUBJECT_KEY_MAX_CHECKPOINT_HOURS="96",
            SUBJECT_KEY_RESUME_WINDOW_HOURS="6",
            SUBJECT_KEY_SAFETY_MARGIN_HOURS="24",
        )
    )
    assert config.retention.minimum_retention == timedelta(hours=96 + 24)


def test_all_problems_reported_without_values() -> None:
    env = environment(ARTIFACT, "Staging", SUBJECT_KEY_MAX_APPROVAL_HOURS="abc")
    del env["TENANT_ID"]
    with pytest.raises(HarnessStartupError) as info:
        load_deployment_config(env)
    assert info.value.reasons == (
        "invalid:RUNTIME_ENVIRONMENT",
        "invalid:SUBJECT_KEY_MAX_APPROVAL_HOURS",
        "missing:TENANT_ID",
    )
    assert "Staging" not in str(info.value) and "abc" not in str(info.value)
