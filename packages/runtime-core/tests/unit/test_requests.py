import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import AgentRequest


def _request(**overrides: object) -> AgentRequest:
    data: dict[str, object] = {"request_id": "req-1", "session_id": "s-1", "message": "hello"}
    data.update(overrides)
    return AgentRequest.model_validate(data)


def test_valid_request_preserves_message_exactly() -> None:
    req = _request(message="  keep  whitespace \n")
    assert req.message == "  keep  whitespace \n"


@pytest.mark.parametrize("message", ["", "x" * 100_001], ids=["empty", "over_max"])
def test_message_length_bounds(message: str) -> None:
    with pytest.raises(ValidationError):
        _request(message=message)


def test_message_at_upper_bound_is_accepted() -> None:
    assert len(_request(message="x" * 100_000).message) == 100_000


def test_legacy_user_id_field_is_not_accepted_directly() -> None:
    # Legacy body field user_id must be mapped explicitly to asserted_subject_id by the
    # runtime API; it is never silently accepted as a trusted identity.
    with pytest.raises(ValidationError):
        _request(user_id="u-1")


def test_asserted_subject_is_optional() -> None:
    assert _request().asserted_subject_id is None
    assert _request(asserted_subject_id="u-1").asserted_subject_id == "u-1"


def test_metadata_bounds() -> None:
    with pytest.raises(ValidationError):
        _request(metadata={f"k{i}": "v" for i in range(33)})
    with pytest.raises(ValidationError):
        _request(metadata={"Bad-Key": "v"})
    with pytest.raises(ValidationError):
        _request(metadata={"key": "v" * 257})
    assert _request(metadata={"channel": "web"}).metadata == {"channel": "web"}
