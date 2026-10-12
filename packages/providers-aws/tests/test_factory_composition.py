"""The AWS factory registers through the provider-neutral composition layer, and PRODUCTION
start-up is refused while any store is still a Phase 4A.5 placeholder."""

import json
from pathlib import Path
from typing import Any

import pytest
from agent_harness.composition import (
    ProviderBundle,
    ProviderFactory,
    bundle_problems,
    compose_harness,
)
from agent_harness.errors import HarnessStartupError
from agent_harness.isolation import is_trusted_runtime_object
from panasa_runtime_core.config import (
    ActivationRecordSource,
    ActivationStatusProvider,
    AgentDefinitionSource,
)
from panasa_runtime_core.contracts import (
    AuditSink,
    ExecutionSettings,
    HITLProvider,
    QuotaProvider,
    StateProvider,
)
from panasa_runtime_core.framework import CheckpointPayloadStore
from panasa_runtime_core.registry import CapabilityName, RuntimeEnvironment
from panasa_runtime_core.registry.conformance import conformance_problems

from panasa_providers_aws.factory import PENDING_DEPENDENCIES, AwsProviderFactory
from panasa_providers_aws.pending import ProviderNotImplementedError
from tests.test_settings import production_env

PUBLIC_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n"
    "-----END PUBLIC KEY-----\n"
)


@pytest.fixture
def anchors(tmp_path: Path) -> str:
    path = tmp_path / "anchors.json"
    path.write_text(
        json.dumps(
            {
                "anchors": [
                    {"key_id": "customer-1", "algorithm": "ED25519", "public_key_pem": PUBLIC_PEM}
                ]
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def _deployment_env(anchors: str, **extra: str) -> dict[str, str]:
    return {
        **production_env(PANASA_TRUST_ANCHORS_FILE=anchors, **extra),
        "TENANT_ID": "tenant-a",
        "AGENT_ID": "agent-a",
        "AGENT_DEFINITION_VERSION": "1",
        "AGENT_DEFINITION_HASH": "sha256:" + "a" * 64,
        "QUOTA_MODEL_CALL_RESERVATION_USD": "0.10",
    }


def test_factory_satisfies_the_provider_neutral_protocol() -> None:
    assert isinstance(AwsProviderFactory(), ProviderFactory)


def test_bundle_is_protocol_shaped_and_declared_not_production_ready(anchors: str) -> None:
    bundle = AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=anchors))
    assert isinstance(bundle, ProviderBundle)
    shapes: list[tuple[Any, type]] = [
        (bundle.definition_source, AgentDefinitionSource),
        (bundle.activation_source, ActivationRecordSource),
        (bundle.activation_status, ActivationStatusProvider),
        (bundle.audit, AuditSink),
        (bundle.payload_store, CheckpointPayloadStore),
        (bundle.capabilities[CapabilityName.STATE].provider, StateProvider),
        (bundle.capabilities[CapabilityName.HITL].provider, HITLProvider),
        (bundle.capabilities[CapabilityName.QUOTA].provider, QuotaProvider),
    ]
    for provider, protocol in shapes:
        assert conformance_problems(provider, protocol) == [], protocol
    assert all(not r.descriptor.production_ready for r in bundle.capabilities.values())
    assert bundle.not_production_ready == PENDING_DEPENDENCIES
    assert bundle.verifier is not None and bundle.verifier.is_production_grade


def test_production_problems_name_every_placeholder(anchors: str) -> None:
    bundle = AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=anchors))
    problems = bundle_problems(bundle, RuntimeEnvironment.PRODUCTION)
    expected = {f"provider:not_production_ready:{n}" for n in PENDING_DEPENDENCIES} | {
        f"provider:not_production_ready:{c.value}" for c in bundle.capabilities
    }
    assert set(problems) == expected


async def test_production_start_up_is_refused_with_placeholders(anchors: str) -> None:
    with pytest.raises(HarnessStartupError) as info:
        await compose_harness(
            _deployment_env(anchors),
            AwsProviderFactory(),
            model=object(),  # type: ignore[arg-type]
            engine_factory=lambda s, p: object(),  # type: ignore[arg-type, return-value]
            settings=ExecutionSettings(),
        )
    assert "provider:not_production_ready:activation_status" in info.value.reasons
    assert "provider:not_production_ready:quota" in info.value.reasons


async def test_misconfiguration_is_a_startup_refusal_with_codes_only(anchors: str) -> None:
    env = _deployment_env(anchors, AWS_ACCESS_KEY_ID="AKIASECRETVALUE")
    with pytest.raises(HarnessStartupError) as info:
        await compose_harness(
            env,
            AwsProviderFactory(),
            model=object(),  # type: ignore[arg-type]
            engine_factory=lambda s, p: object(),  # type: ignore[arg-type, return-value]
            settings=ExecutionSettings(),
        )
    assert info.value.reasons == ("provider_config:forbidden_in_production:AWS_ACCESS_KEY_ID",)
    assert "AKIASECRETVALUE" not in str(info.value)


@pytest.mark.parametrize(
    ("content", "code"),
    [
        ("not json", "invalid_document"),
        (
            json.dumps({"anchors": [{"key_id": "k", "algorithm": "RSA", "public_key_pem": "x"}]}),
            "unknown_algorithm",
        ),
    ],
)
def test_bad_trust_anchor_documents_are_refused(tmp_path: Path, content: str, code: str) -> None:
    from agent_harness.composition import ProviderConfigurationError

    path = tmp_path / "anchors.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ProviderConfigurationError) as info:
        AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=str(path)))
    assert info.value.reasons == (f"{code}:PANASA_TRUST_ANCHORS_FILE",)


def test_missing_trust_anchor_file_is_refused(tmp_path: Path) -> None:
    from agent_harness.composition import ProviderConfigurationError

    with pytest.raises(ProviderConfigurationError) as info:
        AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=str(tmp_path / "x")))
    assert info.value.reasons == ("unreadable:PANASA_TRUST_ANCHORS_FILE",)


async def test_placeholders_fail_closed_when_called(anchors: str) -> None:
    bundle = AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=anchors))
    with pytest.raises(ProviderNotImplementedError):
        await bundle.capabilities[CapabilityName.QUOTA].provider.reserve(  # type: ignore[attr-defined]
            None, None, reservation_id="r", amount_usd=0.1
        )
    with pytest.raises(ProviderNotImplementedError):
        await bundle.activation_status.status(None, 1)  # type: ignore[union-attr, arg-type]


def test_bundle_holds_no_trusted_runtime_objects(anchors: str) -> None:
    bundle = AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=anchors))
    for value in (bundle.definition_source, bundle.key_store, bundle.audit):
        assert not is_trusted_runtime_object(value)
