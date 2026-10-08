"""F-4 regression: a serialized (masked) credential can never be loaded back as valid."""

import pytest
from pydantic import SecretStr, ValidationError

from panasa_runtime_core.contracts import Credentials


def test_masked_json_round_trip_rejected() -> None:
    dumped = Credentials(token=SecretStr("real-token-value")).model_dump_json()
    with pytest.raises(ValidationError, match="masked placeholder"):
        Credentials.model_validate_json(dumped)


@pytest.mark.parametrize("mask", ["**********", "*", "********************"])
def test_mask_only_tokens_rejected(mask: str) -> None:
    with pytest.raises(ValidationError):
        Credentials(token=SecretStr(mask))


def test_token_containing_asterisks_is_still_valid() -> None:
    assert Credentials(token=SecretStr("abc*123*")).token.get_secret_value() == "abc*123*"
