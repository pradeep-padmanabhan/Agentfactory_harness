import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import AgentIdentity, utc_now


@pytest.mark.parametrize(
    "value", ["tenant-a", "a", "Tenant 1", "x" * 256], ids=["dash", "single", "space", "max_len"]
)
def test_identifier_accepts_valid(value: str) -> None:
    assert AgentIdentity(tenant_id=value, agent_id="agent-a").tenant_id == value


@pytest.mark.parametrize(
    "value",
    ["", " leading", "trailing ", "a\x00b", "line\nbreak", "tab\tid", "x" * 257],
    ids=["empty", "leading_ws", "trailing_ws", "nul", "newline", "tab", "over_max"],
)
def test_identifier_rejects_invalid(value: str) -> None:
    with pytest.raises(ValidationError):
        AgentIdentity(tenant_id=value, agent_id="agent-a")


def test_identifier_is_not_silently_stripped() -> None:
    with pytest.raises(ValidationError):
        AgentIdentity(tenant_id=" tenant-a ", agent_id="agent-a")


def test_utc_now_is_timezone_aware() -> None:
    now = utc_now()
    assert now.tzinfo is not None
    assert now.utcoffset() is not None and now.utcoffset().total_seconds() == 0  # type: ignore[union-attr]


def test_core_model_is_frozen() -> None:
    identity = AgentIdentity(tenant_id="t", agent_id="a")
    with pytest.raises(ValidationError):
        identity.tenant_id = "other"  # type: ignore[misc]


def test_core_model_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        AgentIdentity(tenant_id="t", agent_id="a", extra="x")  # type: ignore[call-arg]
