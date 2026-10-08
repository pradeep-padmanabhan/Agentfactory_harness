import pytest
from pydantic import SecretStr, ValidationError

from panasa_runtime_core.contracts import (
    AgentIdentity,
    Authenticator,
    Credentials,
    SecurityContext,
)

SECRET = "sk-live-THIS-MUST-NOT-LEAK-123"


def test_credentials_never_expose_token() -> None:
    creds = Credentials(token=SecretStr(SECRET))
    assert SECRET not in repr(creds)
    assert SECRET not in str(creds)
    assert SECRET not in creds.model_dump_json()
    assert SECRET not in str(creds.model_dump(mode="json"))
    assert creds.token.get_secret_value() == SECRET


def test_credentials_reject_empty_token() -> None:
    with pytest.raises(ValidationError):
        Credentials(token=SecretStr(""))


def test_credentials_scheme_is_bearer_only() -> None:
    with pytest.raises(ValidationError):
        Credentials(scheme="basic", token=SecretStr("x"))  # type: ignore[arg-type]


class _GoodAuthenticator:
    async def authenticate(
        self, credentials: Credentials, agent: AgentIdentity
    ) -> SecurityContext | None:
        return None


class _NotAnAuthenticator:
    def check(self) -> None: ...


def test_authenticator_is_runtime_checkable() -> None:
    assert isinstance(_GoodAuthenticator(), Authenticator)
    assert not isinstance(_NotAnAuthenticator(), Authenticator)
