"""Identity-provider global sign-out for the Factory (D16F-C4; the ONE AWS SDK use inside the
Factory process, approved as the single exception in AR-1118-15).

``PANASA_FACTORY_IDP_SIGN_OUT=cognito`` (identity-provider mode only) enables Cognito
``AdminUserGlobalSignOut`` on the configured user pool when a tenant admin suspends or revokes
an account. Unset: no sign-out adapter; the status change and the persistent revocation still
refuse the account at once (C4 never relies on the sign-out alone). Configured but the slim
``panasa-providers-aws`` is not installed: the Factory refuses to start (fail closed)."""

from collections.abc import Mapping
from typing import Final

from panasa_factory_api.account_directory import IdentityProviderSignOut

ENV_SIGN_OUT: Final = "PANASA_FACTORY_IDP_SIGN_OUT"


class SignOutConfigurationError(ValueError):
    pass


def identity_provider_sign_out(env: Mapping[str, str]) -> IdentityProviderSignOut | None:
    mode = env.get(ENV_SIGN_OUT)
    if not mode:
        return None
    if mode != "cognito" or env.get("PANASA_FACTORY_AUTH") != "cognito":
        raise SignOutConfigurationError(f"invalid_or_missing:{ENV_SIGN_OUT}")
    pool, region = env.get("PANASA_COGNITO_USER_POOL_ID"), env.get("PANASA_COGNITO_REGION")
    if not pool or not region:
        raise SignOutConfigurationError("invalid_or_missing:cognito_pool_or_region")
    try:
        from panasa_providers_aws.cognito_sign_out import CognitoGlobalSignOut
    except ImportError:
        raise SignOutConfigurationError("identity_provider_sign_out_not_installed") from None
    try:
        return CognitoGlobalSignOut(pool, region)
    except ValueError as error:
        raise SignOutConfigurationError(str(error)) from None


__all__ = ["ENV_SIGN_OUT", "SignOutConfigurationError", "identity_provider_sign_out"]
