"""Identity-provider global sign-out (D16F-C4, AR-1118-11): Cognito
``AdminUserGlobalSignOut`` for one user, invoked by the Factory when an account is suspended or
revoked. It invalidates the user's refresh tokens at the identity provider; access tokens
already issued stay cryptographically valid until they expire, which is why the Factory never
relies on it alone (the directory status, read on every request, refuses them at once).

The caller is the Factory's task role, allowed ``cognito-idp:AdminUserGlobalSignOut`` on its
own user pool only. Raises ``IdentityProviderSignOutError`` (code only) on any failure."""

import re
from collections.abc import Callable
from typing import Any, Final

USER_POOL_ID: Final = re.compile(r"[a-z]{2}(-[a-z]+)+-\d_[0-9A-Za-z]{1,55}")
SUBJECT: Final = re.compile(r"[A-Za-z0-9._:@+-]{1,128}")


class IdentityProviderSignOutError(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class CognitoGlobalSignOut:
    def __init__(
        self, user_pool_id: str, region: str, *, client: Callable[[], Any] | None = None
    ) -> None:
        if not USER_POOL_ID.fullmatch(user_pool_id) or not user_pool_id.startswith(region + "_"):
            raise ValueError("user_pool_id_invalid")
        self._pool = user_pool_id
        self._client_factory = client or self._default_client(region)
        self._client: Any = None

    @staticmethod
    def _default_client(region: str) -> Callable[[], Any]:
        def make() -> Any:
            from panasa_providers_aws import _sdk

            return _sdk.platform_client("cognito-idp", region)

        return make

    def global_sign_out(self, subject: str) -> None:
        if not SUBJECT.fullmatch(subject):
            raise IdentityProviderSignOutError("subject_invalid")
        if self._client is None:
            self._client = self._client_factory()
        try:
            self._client.admin_user_global_sign_out(UserPoolId=self._pool, Username=subject)
        except Exception as error:
            from panasa_providers_aws import _sdk

            raise IdentityProviderSignOutError(
                _sdk.error_code(error) or "identity_provider_unreachable"
            ) from None


__all__ = ["CognitoGlobalSignOut", "IdentityProviderSignOutError"]
