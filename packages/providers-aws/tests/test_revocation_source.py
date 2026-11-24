"""D16F F7-D3 (AR-1124-5): the revocation document source (the tenant's own Secrets Manager
secret, read with the task role) and the verifier bound to the runtime revocation state."""

from pathlib import Path
from typing import Any

import pytest
from agent_harness.composition import ProviderConfigurationError
from agent_harness.trust_revocation import RevocationState

from panasa_providers_aws import _sdk, factory
from tests.conftest import KEY_1, TABLE, ActivationWorld

ARN = "arn:aws:secretsmanager:eu-west-2:111111111111:secret:panasa/tenant-a/trust-revocations"


def _env(world: ActivationWorld, **extra: str) -> dict[str, str]:
    env = {"RUNTIME_ENVIRONMENT": "test", "AWS_REGION": "eu-west-2"}
    if world.settings.endpoint_url:
        env["PANASA_AWS_ENDPOINT_URL"] = world.settings.endpoint_url
    env.update(extra)
    return env


async def test_the_source_reads_the_secret_value(world: ActivationWorld) -> None:
    secrets = _sdk.client("secretsmanager", world.settings)
    arn = secrets.create_secret(Name="panasa/tenant-a/trust-revocations", SecretString="{}")["ARN"]
    source = factory.revocation_source(_env(world, PANASA_TRUST_REVOCATIONS_ARN=arn))
    assert await source.read() == b"{}"


async def test_a_missing_document_is_a_typed_failure(world: ActivationWorld) -> None:
    secrets = _sdk.client("secretsmanager", world.settings)
    arn = secrets.create_secret(Name="panasa/tenant-a/trust-revocations")["ARN"]  # no value yet
    source = factory.revocation_source(_env(world, PANASA_TRUST_REVOCATIONS_ARN=arn))
    with pytest.raises(factory.RevocationSourceError) as failed:
        await source.read()
    assert failed.value.reason == "revocation_document_missing"


class _Client:
    def __init__(self, response: Any = None, error: Exception | None = None) -> None:
        self.response, self.error = response, error

    def get_secret_value(self, SecretId: str) -> Any:  # noqa: N803 - boto3 parameter name
        if self.error is not None:
            raise self.error
        return self.response


class _ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


@pytest.mark.parametrize(
    ("client", "reason"),
    [
        (_Client(error=_ClientError("AccessDeniedException")), "revocation_source_denied"),
        (_Client(error=_ClientError("ThrottlingException")), "revocation_source_throttled"),
        (_Client(error=ConnectionError("down")), "revocation_source_unavailable"),
        (
            _Client(response={"SecretString": "x" * (64 * 1024 + 1)}),
            "revocation_document_too_large",
        ),
        (_Client(response={}), "revocation_document_missing"),
    ],
)
async def test_failures_are_reason_codes_only(client: _Client, reason: str) -> None:
    with pytest.raises(factory.RevocationSourceError) as failed:
        await factory.SecretRevocationSource(client, ARN).read()
    assert failed.value.reason == reason


@pytest.mark.parametrize(
    ("value", "code"),
    [
        ("", "missing:PANASA_TRUST_REVOCATIONS_ARN"),
        ("not-an-arn", "invalid:PANASA_TRUST_REVOCATIONS_ARN"),
    ],
)
def test_the_reference_is_required_and_validated(value: str, code: str) -> None:
    env = {"RUNTIME_ENVIRONMENT": "test", "AWS_REGION": "eu-west-2"}
    if value:
        env["PANASA_TRUST_REVOCATIONS_ARN"] = value
    with pytest.raises(ProviderConfigurationError) as refused:
        factory.revocation_source(env)
    assert refused.value.reasons == [code] or code in str(refused.value)


async def test_signed_activation_binds_the_verifier_to_the_revocation_state(
    world: ActivationWorld, tmp_path: Path
) -> None:
    state = RevocationState("tenant-a")
    env = _env(
        world,
        PANASA_AWS_ACTIVATIONS_TABLE=TABLE,
        PANASA_TRUST_ANCHORS_FILE=world.anchors_file(),
    )
    signed = factory.signed_activation(env, state)
    assert signed.verifier.revocation_denial(KEY_1) == "trust_revocation_stale"
    unbound = factory.signed_activation(env)
    assert unbound.verifier.revocation_denial(KEY_1) is None
