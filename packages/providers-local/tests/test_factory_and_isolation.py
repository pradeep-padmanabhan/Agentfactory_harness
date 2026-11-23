import ast
import importlib.util
from pathlib import Path
from typing import Any

import pytest
from agent_harness.composition import ProviderConfigurationError, bundle_problems
from panasa_runtime_core.registry import RuntimeEnvironment

from panasa_providers_local.engine import LocalTestEngineFactory
from panasa_providers_local.factory import LocalProviderFactory
from panasa_providers_local.model import build_model_gateway
from panasa_providers_local.settings import load_local_settings
from tests.conftest import local_env, write_catalog

SRC = Path(__file__).resolve().parents[1] / "src" / "panasa_providers_local"
FORBIDDEN = {"boto3", "botocore", "panasa_providers_aws", "httpx", "requests", "litellm"}


def _reasons(env: dict[str, str]) -> tuple[str, ...]:
    with pytest.raises(ProviderConfigurationError) as info:
        LocalProviderFactory().build(env)
    return info.value.reasons


def test_production_is_refused(tmp_path: Path) -> None:
    reasons = _reasons(local_env(tmp_path, RUNTIME_ENVIRONMENT="production"))
    assert "forbidden_in_production:local_providers" in reasons


@pytest.mark.parametrize("target", ["panasa_aws", "customer_aws", ""])
def test_only_the_local_target_is_accepted(tmp_path: Path, target: str) -> None:
    assert "required:PANASA_DEPLOYMENT_TARGET=local" in _reasons(
        local_env(tmp_path, PANASA_DEPLOYMENT_TARGET=target)
    )


def test_aws_infrastructure_settings_are_refused(tmp_path: Path) -> None:
    reasons = _reasons(local_env(tmp_path, PANASA_AWS_RUN_PAYLOAD_BUCKET="customer-bucket"))
    assert "forbidden_with_local:PANASA_AWS_RUN_PAYLOAD_BUCKET" in reasons


@pytest.mark.parametrize("value", ["0", "-1", "abc", "1e9", "nan"])
def test_invalid_budgets_are_refused(tmp_path: Path, value: str) -> None:
    assert "invalid:PANASA_MODEL_BUDGET_USD" in _reasons(
        local_env(tmp_path, PANASA_MODEL_BUDGET_USD=value)
    )


def test_run_cap_cannot_exceed_the_allocation(tmp_path: Path) -> None:
    env = local_env(tmp_path, PANASA_MODEL_BUDGET_USD="1", PANASA_MODEL_RUN_BUDGET_USD="2")
    assert "invalid:PANASA_MODEL_RUN_BUDGET_USD" in _reasons(env)


def test_every_local_provider_is_declared_not_production_ready(data_dir: Path) -> None:
    bundle = LocalProviderFactory().build(local_env(data_dir))
    assert all(not r.descriptor.production_ready for r in bundle.capabilities.values())
    problems = bundle_problems(bundle, RuntimeEnvironment.PRODUCTION)
    assert any(p.startswith("provider:not_production_ready:") for p in problems)
    assert bundle_problems(bundle, RuntimeEnvironment.DEVELOPMENT) == []


def test_the_local_engine_and_gateway_are_never_production_grade(data_dir: Path) -> None:
    assert LocalTestEngineFactory.production_grade is False
    gateway, _ = build_model_gateway(load_local_settings(local_env(data_dir)), {})
    assert gateway.local_test_only is True


def test_mock_mode_refuses_paid_routes(data_dir: Path) -> None:
    write_catalog(data_dir, adapter="bedrock", region="eu-west-2")
    settings = load_local_settings(local_env(data_dir))
    with pytest.raises(ProviderConfigurationError) as info:
        build_model_gateway(settings, {})
    assert info.value.reasons == ("catalog:paid_route_in_mock_mode",)


def test_bedrock_mode_without_the_aws_package_is_refused(data_dir: Path) -> None:
    if importlib.util.find_spec("panasa_providers_aws") is not None:
        pytest.skip("panasa-providers-aws is installed in this environment")
    settings = load_local_settings(local_env(data_dir, PANASA_MODEL_MODE="bedrock"))
    with pytest.raises(ProviderConfigurationError) as info:
        build_model_gateway(settings, {})
    assert info.value.reasons == ("bedrock_adapter_not_installed",)


def test_the_aws_package_is_not_installed_for_local_mock() -> None:
    assert importlib.util.find_spec("panasa_providers_aws") is None
    assert importlib.util.find_spec("boto3") is None


def test_the_package_never_imports_an_sdk_statically() -> None:
    for file in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                assert name.split(".")[0] not in FORBIDDEN, (file.name, name)


def test_preflight_without_the_bedrock_extra_reports_a_code(
    data_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import json

    from panasa_providers_local import cli

    assert cli.main(["preflight"], local_env(data_dir)) == 0
    assert json.loads(capsys.readouterr().out) == {
        "ready": False,
        "problems": ["bedrock_adapter_not_installed"],
    }


def test_engine_selection_defaults_to_the_offline_test_engine(monkeypatch: Any) -> None:
    import builtins

    from agent_harness.composition import ProviderConfigurationError

    from panasa_providers_local.engine import LocalTestEngineFactory, local_engine_factory

    assert isinstance(local_engine_factory({}), LocalTestEngineFactory)
    assert isinstance(local_engine_factory({"PANASA_ENGINE": "local"}), LocalTestEngineFactory)
    with pytest.raises(ProviderConfigurationError, match="invalid:PANASA_ENGINE"):
        local_engine_factory({"PANASA_ENGINE": "other"})
    real_import = builtins.__import__

    def without_adapter(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.startswith("panasa_langgraph_adapter"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without_adapter)
    with pytest.raises(ProviderConfigurationError, match="missing:panasa-langgraph-adapter"):
        local_engine_factory({"PANASA_ENGINE": "langgraph"})


def test_a_supplied_signed_activation_path_is_registered_as_is(data_dir: Path) -> None:
    """D16F F5-D2 (AR-1123-7): the caller's customer-signed activation path replaces the
    absent activation source; without one nothing changes (pin-only where permitted)."""

    class Parts:
        source = object()
        status = object()
        verifier = object()

    parts = Parts()
    bundle = LocalProviderFactory(activation=parts).build(local_env(data_dir))
    assert bundle.activation_source is parts.source
    assert bundle.activation_status is parts.status
    assert bundle.verifier is parts.verifier
    plain = LocalProviderFactory().build(local_env(data_dir))
    assert (plain.activation_source, plain.activation_status, plain.verifier) == (None, None, None)
