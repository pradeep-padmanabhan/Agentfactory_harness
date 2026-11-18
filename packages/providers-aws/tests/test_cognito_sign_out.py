"""D16F-C4 (AR-1118-11, 2026-11-18): Cognito global sign-out adapter (no network).

Proven: a provisioned user is signed out on its own pool only; a missing user or any SDK
failure raises a code-only error; malformed pool ids and subjects are refused before any call."""

from typing import Any

import pytest

from panasa_providers_aws.cognito_sign_out import (
    CognitoGlobalSignOut,
    IdentityProviderSignOutError,
)

REGION = "eu-west-2"


class FakeCognito:
    """``admin_user_global_sign_out`` as Cognito answers it (moto's Cognito support needs a
    dependency that is not part of this offline toolchain)."""

    def __init__(self, users: set[str]) -> None:
        self.users = users
        self.calls: list[dict[str, str]] = []

    def admin_user_global_sign_out(self, **kwargs: str) -> None:
        self.calls.append(kwargs)
        if kwargs["Username"] not in self.users:
            error = Exception("UserNotFoundException")
            error.response = {"Error": {"Code": "UserNotFoundException"}}  # type: ignore[attr-defined]
            raise error


POOL = "eu-west-2_AbC123"


def test_signs_out_a_provisioned_user_on_its_own_pool() -> None:
    client = FakeCognito({"alice"})
    CognitoGlobalSignOut(POOL, REGION, client=lambda: client).global_sign_out("alice")
    assert client.calls == [{"UserPoolId": POOL, "Username": "alice"}]


def test_unknown_user_raises_a_code() -> None:
    client = FakeCognito({"alice"})
    with pytest.raises(IdentityProviderSignOutError) as refused:
        CognitoGlobalSignOut(POOL, REGION, client=lambda: client).global_sign_out("bob")
    assert refused.value.code == "UserNotFoundException"


def test_transport_failure_raises_a_code() -> None:
    class Broken:
        def admin_user_global_sign_out(self, **_: Any) -> None:
            raise ConnectionError("down")

    adapter = CognitoGlobalSignOut("eu-west-2_AbC123", REGION, client=lambda: Broken())
    with pytest.raises(IdentityProviderSignOutError, match="identity_provider_unreachable"):
        adapter.global_sign_out("alice")


@pytest.mark.parametrize("pool", ["", "us-east-1_AbC123", "eu-west-2", "eu-west-2_a b"])
def test_pool_id_must_belong_to_the_region(pool: str) -> None:
    with pytest.raises(ValueError, match="user_pool_id_invalid"):
        CognitoGlobalSignOut(pool, REGION, client=lambda: None)


@pytest.mark.parametrize("subject", ["", "a b", "x" * 200, "a/b"])
def test_malformed_subjects_are_refused_before_any_call(subject: str) -> None:
    class NeverCalled:
        def admin_user_global_sign_out(self, **_: Any) -> None:
            raise AssertionError("called")

    adapter = CognitoGlobalSignOut("eu-west-2_AbC123", REGION, client=lambda: NeverCalled())
    with pytest.raises(IdentityProviderSignOutError, match="subject_invalid"):
        adapter.global_sign_out(subject)
