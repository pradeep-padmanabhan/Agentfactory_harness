"""D16F F6 (F6-D3, AR-1124-1): the real-AWS acceptance suite is REFUSED unless every condition
of ``f6_live_config`` holds. Runs in the local gate; never contacts AWS."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.f6_live_config import AcceptanceRefusedError, load_live_config

VALID: dict[str, Any] = {
    "environment": "nonprod",
    "account_id": "111111111111",
    "region": "eu-west-2",
    "approval_ref": "CHG-0001",
    "bucket": "panasa-nonprod-artifacts-111111111111",
    "tenants": {"a": "acceptance-a", "b": "acceptance-b"},
    "tenant_kms_keys": {
        "a": "arn:aws:kms:eu-west-2:111111111111:key/a",
        "b": "arn:aws:kms:eu-west-2:111111111111:key/b",
    },
    "activation_table": "panasa-nonprod-activations",
    "runner_in_vpc": False,
    "profiles": {
        "publisher": "p",
        "runtime_a": "ra",
        "runtime_b": "rb",
        "approval_writer": "w",
        "outsider": "o",
    },
}


def _env(tmp: Path, config: Any = None, **extra: str) -> dict[str, str]:
    path = tmp / "f6.json"
    path.write_text(json.dumps(VALID if config is None else config), encoding="utf-8")
    env = {"PANASA_LIVE_ACCEPTANCE": "f6", "PANASA_F6_LIVE_CONFIG": str(path)}
    env.update(extra)
    return env


def _reason(env: dict[str, str]) -> str:
    with pytest.raises(AcceptanceRefusedError) as refused:
        load_live_config(env)
    return refused.value.reason


def test_a_complete_configuration_is_accepted(tmp_path: Path) -> None:
    config = load_live_config(_env(tmp_path))
    assert config.account_id == "111111111111" and config.profile("outsider") == "o"


def test_only_an_explicit_opt_in_enables_the_suite(tmp_path: Path) -> None:
    env = _env(tmp_path)
    for value in (None, "", "yes", "f5", "F6"):
        changed = dict(env)
        if value is None:
            del changed["PANASA_LIVE_ACCEPTANCE"]
        else:
            changed["PANASA_LIVE_ACCEPTANCE"] = value
        assert _reason(changed) == "not_enabled"


@pytest.mark.parametrize(
    "name", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"]
)
def test_ambient_credentials_are_refused(tmp_path: Path, name: str) -> None:
    assert _reason(_env(tmp_path, **{name: "x"})) == "ambient_credentials_present"


def test_a_missing_unreadable_or_malformed_configuration_is_refused(tmp_path: Path) -> None:
    assert _reason({"PANASA_LIVE_ACCEPTANCE": "f6"}) == "config_missing"
    env = {"PANASA_LIVE_ACCEPTANCE": "f6", "PANASA_F6_LIVE_CONFIG": str(tmp_path / "none.json")}
    assert _reason(env) == "config_unreadable"
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert _reason({**env, "PANASA_F6_LIVE_CONFIG": str(bad)}) == "config_malformed"
    assert _reason(_env(tmp_path, config=["a list"])) == "config_malformed"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"environment": "production"}, "environment_not_nonproduction"),
        ({"environment": "prod"}, "environment_not_nonproduction"),
        ({"account_id": "12345"}, "account_id_invalid"),
        ({"approval_ref": ""}, "approval_ref_missing"),
        ({"profiles": {"publisher": "p"}}, "profiles_incomplete"),
        (
            {"profiles": {**VALID["profiles"], "outsider": "p"}},  # outsider = publisher
            "profiles_shared",
        ),
        ({"bucket": ""}, "missing:bucket"),
        ({"activation_table": ""}, "missing:activation_table"),
    ],
)
def test_unsafe_or_incomplete_configurations_are_refused(
    tmp_path: Path, change: dict[str, Any], reason: str
) -> None:
    assert _reason(_env(tmp_path, config={**VALID, **change})) == reason


def test_without_the_opt_in_the_live_suite_is_skipped_with_its_reason() -> None:
    """Collected and run in a clean environment: every live test is skipped, none calls AWS."""
    root = Path(__file__).resolve().parents[1]
    clean = {k: v for k, v in __import__("os").environ.items() if not k.startswith("AWS_")}
    clean.pop("PANASA_LIVE_ACCEPTANCE", None)
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rs",
         "tests/test_f6_security_live.py"],
        cwd=root, env=clean, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert result.returncode == 0, result.stdout[-2000:]
    assert (
        "8 skipped" in result.stdout and "F6 live acceptance refused: not_enabled" in result.stdout
    )


def test_the_acceptance_client_requires_a_named_profile_and_an_allowed_service() -> None:
    from panasa_providers_aws import _sdk

    with pytest.raises(ValueError, match="profile"):
        _sdk.f6_acceptance_client_for_profile("s3", "", "eu-west-2")
    with pytest.raises(ValueError, match="not allowed"):
        _sdk.f6_acceptance_client_for_profile("iam", "p", "eu-west-2")
