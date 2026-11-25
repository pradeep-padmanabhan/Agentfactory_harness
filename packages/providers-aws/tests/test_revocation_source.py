"""D16F F7.1 (F71-D1b, AR-1124-9): the runtime's revocation source is the customer-owned
ledger ONLY (``factory.revocation_ledger_source``; tested with the ledger in
``test_revocation_ledger.py``). The Secrets Manager channel of F7-D3 is retired. The verifier
bound to the runtime revocation state is unchanged."""

from pathlib import Path

from agent_harness.trust_revocation import RevocationState

from panasa_providers_aws import factory
from tests.conftest import KEY_1, TABLE, ActivationWorld


def test_the_secret_revocation_channel_no_longer_exists() -> None:
    for name in (
        "SecretRevocationSource",
        "revocation_source",
        "ENV_REVOCATIONS_ARN",
        "RevocationSourceError",
    ):
        assert not hasattr(factory, name)  # fmt: skip
    assert callable(factory.revocation_ledger_source)


async def test_signed_activation_binds_the_verifier_to_the_revocation_state(
    world: ActivationWorld, tmp_path: Path
) -> None:
    env = {
        "RUNTIME_ENVIRONMENT": "test",
        "AWS_REGION": "eu-west-2",
        "PANASA_AWS_ACTIVATIONS_TABLE": TABLE,
        "PANASA_TRUST_ANCHORS_FILE": world.anchors_file(),
    }
    if world.settings.endpoint_url:
        env["PANASA_AWS_ENDPOINT_URL"] = world.settings.endpoint_url
    state = RevocationState("tenant-a")
    signed = factory.signed_activation(env, state)
    assert signed.verifier.revocation_denial(KEY_1) == "trust_revocation_stale"
    unbound = factory.signed_activation(env)
    assert unbound.verifier.revocation_denial(KEY_1) is None
