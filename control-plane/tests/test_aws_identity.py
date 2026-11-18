"""D16F-C4 / AR-1118-15: the Factory's identity-provider sign-out configuration (no network)."""

import pytest

from panasa_factory_api.aws_identity import SignOutConfigurationError, identity_provider_sign_out

COGNITO = {
    "PANASA_FACTORY_AUTH": "cognito",
    "PANASA_COGNITO_USER_POOL_ID": "eu-west-2_AbC123",
    "PANASA_COGNITO_REGION": "eu-west-2",
}


def test_unset_means_no_adapter() -> None:
    assert identity_provider_sign_out(COGNITO) is None


def test_cognito_mode_builds_the_adapter_without_calling_aws() -> None:
    adapter = identity_provider_sign_out({**COGNITO, "PANASA_FACTORY_IDP_SIGN_OUT": "cognito"})
    assert adapter is not None and hasattr(adapter, "global_sign_out")


@pytest.mark.parametrize(
    "env",
    [
        {**COGNITO, "PANASA_FACTORY_IDP_SIGN_OUT": "okta"},
        {**COGNITO, "PANASA_FACTORY_AUTH": "local", "PANASA_FACTORY_IDP_SIGN_OUT": "cognito"},
        {"PANASA_FACTORY_AUTH": "cognito", "PANASA_FACTORY_IDP_SIGN_OUT": "cognito"},
        {
            **COGNITO,
            "PANASA_COGNITO_USER_POOL_ID": "us-east-1_AbC123",
            "PANASA_FACTORY_IDP_SIGN_OUT": "cognito",
        },
    ],
)
def test_misconfiguration_refuses_start(env: dict[str, str]) -> None:
    with pytest.raises(SignOutConfigurationError):
        identity_provider_sign_out(env)
