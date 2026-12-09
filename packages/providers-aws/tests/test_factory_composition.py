"""The AWS factory registers through the provider-neutral composition layer. Phase 4A.5-1:
the activation source/status are the real DynamoDB adapter; every other store is still a
placeholder, so PRODUCTION start-up is refused until Phase 4A.5-2+ lands."""

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest
from agent_harness.composition import (
    ProviderBundle,
    ProviderConfigurationError,
    ProviderFactory,
    bundle_problems,
    compose_harness,
)
from agent_harness.errors import HarnessStartupError
from agent_harness.isolation import is_trusted_runtime_object
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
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

from panasa_providers_aws.activation_store import DynamoDbActivationStatus
from panasa_providers_aws.factory import PENDING_DEPENDENCIES, AwsProviderFactory
from panasa_providers_aws.pending import ProviderNotImplementedError
from tests.conftest import write_read_only
from tests.test_settings import production_env

ACTIVATION_DEPENDENCIES = {"activation_source", "activation_status"}


def _pem(key: Any) -> str:
    return key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def _p256_anchor(key_id: str = "customer-p256-1") -> dict[str, str]:
    return {
        "key_id": key_id,
        "algorithm": "ECDSA_P256_SHA256",
        "public_key_pem": _pem(ec.generate_private_key(ec.SECP256R1())),
    }


@pytest.fixture
def anchors(tmp_path: Path) -> str:
    return write_read_only(tmp_path / "anchors.json", {"anchors": [_p256_anchor()]})


def _deployment_env(anchors: str, **extra: str) -> dict[str, str]:
    return {
        **production_env(PANASA_TRUST_ANCHORS_FILE=anchors, **extra),
        "TENANT_ID": "tenant-a",
        "AGENT_ID": "agent-a",
        "AGENT_DEFINITION_VERSION": "1",
        "AGENT_DEFINITION_HASH": "sha256:" + "a" * 64,
        "QUOTA_MODEL_CALL_RESERVATION_USD": "0.10",
        "PANASA_DEPLOYMENT_TARGET": "customer_aws",  # Harness 0.7.0 H-1
        "PANASA_MODEL_MODE": "bedrock",
    }


def test_factory_satisfies_the_provider_neutral_protocol() -> None:
    assert isinstance(AwsProviderFactory(), ProviderFactory)


def test_bundle_uses_the_real_activation_adapter_and_placeholders_elsewhere(anchors: str) -> None:
    bundle = AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=anchors))
    assert isinstance(bundle, ProviderBundle)
    assert isinstance(bundle.activation_status, DynamoDbActivationStatus)
    assert bundle.activation_source is bundle.activation_status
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
    assert bundle.not_production_ready == PENDING_DEPENDENCIES - ACTIVATION_DEPENDENCIES


def test_without_an_activation_table_the_placeholders_remain(anchors: str) -> None:
    env = {
        "RUNTIME_ENVIRONMENT": "development",
        "AWS_REGION": "eu-west-2",
        "PANASA_TRUST_ANCHORS_FILE": anchors,
    }
    bundle = AwsProviderFactory().build(env)
    assert bundle.not_production_ready == PENDING_DEPENDENCIES
    assert not isinstance(bundle.activation_status, DynamoDbActivationStatus)


def test_production_problems_name_every_remaining_placeholder(anchors: str) -> None:
    bundle = AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=anchors))
    problems = bundle_problems(bundle, RuntimeEnvironment.PRODUCTION)
    expected = {
        f"provider:not_production_ready:{n}" for n in PENDING_DEPENDENCIES - ACTIVATION_DEPENDENCIES
    } | {f"provider:not_production_ready:{c.value}" for c in bundle.capabilities}
    # P2-R1: the placeholders are also refused for what they cannot do (D-F02-1: no confirmed
    # audit commit, no atomic finalisation; D-F25-1: no decision-enforcement probe)
    expected |= {
        "provider:audit_not_confirmable",
        "provider:state_not_finalizer",
        "provider:missing:decision_enforcement",
    }
    assert set(problems) == expected


async def test_production_start_up_is_refused_while_placeholders_remain(anchors: str) -> None:
    with pytest.raises(HarnessStartupError) as info:
        await compose_harness(
            _deployment_env(anchors),
            AwsProviderFactory(),
            model=object(),  # type: ignore[arg-type]
            engine_factory=lambda s, p: object(),  # type: ignore[arg-type, return-value]
            settings=ExecutionSettings(),
        )
    assert "provider:not_production_ready:quota" in info.value.reasons
    assert "provider:not_production_ready:activation_status" not in info.value.reasons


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


def _refused(path: str, **env: str) -> tuple[str, ...]:
    with pytest.raises(ProviderConfigurationError) as info:
        AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=path, **env))
    return info.value.reasons


def test_a_writable_trust_anchor_file_is_refused_in_production(tmp_path: Path) -> None:
    path = tmp_path / "anchors.json"
    path.write_text(json.dumps({"anchors": [_p256_anchor()]}), encoding="utf-8")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IWGRP | stat.S_IWOTH)
    if not os.stat(path).st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        pytest.skip("this platform does not expose group/other write bits")
    assert _refused(str(path)) == ("writable:PANASA_TRUST_ANCHORS_FILE",)


def test_non_p256_anchors_are_refused_in_production(tmp_path: Path) -> None:
    ed = {
        "key_id": "customer-ed",
        "algorithm": "ED25519",
        "public_key_pem": _pem(ed25519.Ed25519PrivateKey.generate()),
    }
    path = write_read_only(tmp_path / "anchors.json", {"anchors": [_p256_anchor(), ed]})
    assert _refused(path) == ("non_ecdsa_p256_anchor:PANASA_TRUST_ANCHORS_FILE",)


def test_revoked_key_ids_are_accepted_and_never_trusted(tmp_path: Path) -> None:
    path = write_read_only(
        tmp_path / "anchors.json",
        {"anchors": [_p256_anchor("old"), _p256_anchor("new")], "revoked_key_ids": ["old"]},
    )
    bundle = AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=path))
    assert bundle.verifier is not None
    assert set(bundle.verifier.key_algorithms()) == {"new"}
    assert bundle.verifier.revoked_key_ids == frozenset({"old"})


@pytest.mark.parametrize(
    ("content", "code"),
    [
        ("not json", "invalid_document"),
        (
            json.dumps({"anchors": [{"key_id": "k", "algorithm": "RSA", "public_key_pem": "x"}]}),
            "unknown_algorithm",
        ),
        (
            json.dumps({"anchors": [_p256_anchor("a")], "revoked_key_ids": ["a"]}),
            "no_trust_anchors",
        ),
    ],
)
def test_bad_trust_anchor_documents_are_refused(tmp_path: Path, content: str, code: str) -> None:
    path = tmp_path / "anchors.json"
    path.write_text(content, encoding="utf-8")
    os.chmod(path, stat.S_IRUSR)
    assert _refused(str(path)) == (f"{code}:PANASA_TRUST_ANCHORS_FILE",)


def test_missing_trust_anchor_file_is_refused(tmp_path: Path) -> None:
    assert _refused(str(tmp_path / "x")) == ("unreadable:PANASA_TRUST_ANCHORS_FILE",)


async def test_placeholders_fail_closed_when_called(anchors: str) -> None:
    bundle = AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=anchors))
    with pytest.raises(ProviderNotImplementedError):
        await bundle.capabilities[CapabilityName.QUOTA].provider.reserve(  # type: ignore[attr-defined]
            None, None, reservation_id="r", amount_usd=0.1
        )


def test_bundle_holds_no_trusted_runtime_objects(anchors: str) -> None:
    bundle = AwsProviderFactory().build(production_env(PANASA_TRUST_ANCHORS_FILE=anchors))
    for value in (
        bundle.definition_source,
        bundle.key_store,
        bundle.audit,
        bundle.activation_status,
    ):
        assert not is_trusted_runtime_object(value)


# --- D16F F5-D2 (AR-1123-7): the signed activation path on its own --------------------------


def test_signed_activation_is_the_real_adapter_with_public_anchors_only(anchors: str) -> None:
    from agent_harness.signing import AsymmetricSignatureVerifier

    from panasa_providers_aws.factory import signed_activation

    env = {
        "RUNTIME_ENVIRONMENT": "test",
        "AWS_REGION": "eu-west-2",
        "PANASA_AWS_ACTIVATIONS_TABLE": "customer-activations",
        "PANASA_TRUST_ANCHORS_FILE": anchors,
    }
    parts = signed_activation(env)
    assert isinstance(parts.status, DynamoDbActivationStatus)
    assert parts.source is parts.status
    assert isinstance(parts.verifier, AsymmetricSignatureVerifier)
    assert not hasattr(parts, "signer") and not hasattr(parts.status, "sign")


@pytest.mark.parametrize(
    ("drop", "code"),
    [
        ("PANASA_AWS_ACTIVATIONS_TABLE", "missing:PANASA_AWS_ACTIVATIONS_TABLE"),
        ("PANASA_TRUST_ANCHORS_FILE", "missing:PANASA_TRUST_ANCHORS_FILE"),
    ],
)
def test_signed_activation_has_no_pin_only_fallback(anchors: str, drop: str, code: str) -> None:
    from panasa_providers_aws.factory import signed_activation

    env = {
        "RUNTIME_ENVIRONMENT": "test",
        "AWS_REGION": "eu-west-2",
        "PANASA_AWS_ACTIVATIONS_TABLE": "customer-activations",
        "PANASA_TRUST_ANCHORS_FILE": anchors,
    }
    del env[drop]
    with pytest.raises(ProviderConfigurationError) as refused:
        signed_activation(env)
    assert code in refused.value.reasons
