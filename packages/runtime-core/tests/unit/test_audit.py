import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import AuditEvent, AuditEventType, AuditResult
from panasa_runtime_core.testing.builders import NOW


def _event(**overrides: object) -> AuditEvent:
    data: dict[str, object] = {
        "event_id": "evt-1",
        "timestamp": NOW,
        "tenant_id": "t",
        "agent_id": "a",
        "event_type": AuditEventType.AGENT_INVOKED,
        "principal_id": "api_key_caller",
        "action": "invoke",
        "resource": "a",
        "result": AuditResult.SUCCESS,
    }
    data.update(overrides)
    return AuditEvent.model_validate(data)


def test_legacy_agent_invoked_attributes_accepted() -> None:
    event = _event(attributes={"latency_ms": 120, "input_tokens": 10, "output_tokens": 5})
    assert event.attributes["latency_ms"] == 120


@pytest.mark.parametrize(
    "key",
    [
        "prompt",
        "system_prompt",
        "response",
        "message",
        "content",
        "tool_arguments",
        "payload",
        "secret_value",
        "token",
        "api_key",
        "user_id",
        "end_user_id",
        "password",
        "email",
    ],
)
def test_content_and_secret_keys_rejected(key: str) -> None:
    with pytest.raises(ValidationError):
        _event(attributes={key: "x"})


@pytest.mark.parametrize("key", ["Bad", "1key", "has-dash", "k" * 65])
def test_key_pattern_enforced(key: str) -> None:
    with pytest.raises(ValidationError):
        _event(attributes={key: "x"})


def test_attribute_count_and_value_bounds() -> None:
    with pytest.raises(ValidationError):
        _event(attributes={f"k{i}": 1 for i in range(33)})
    with pytest.raises(ValidationError):
        _event(attributes={"reason": "x" * 257})


@pytest.mark.parametrize("value", [{"nested": 1}, [1, 2], None])
def test_non_scalar_values_rejected(value: object) -> None:
    with pytest.raises(ValidationError):
        _event(attributes={"reason": value})


def test_action_and_resource_have_no_whitespace() -> None:
    with pytest.raises(ValidationError):
        _event(action="invoke something")


def test_unknown_event_type_rejected() -> None:
    with pytest.raises(ValidationError):
        _event(event_type="agent.exploded")
