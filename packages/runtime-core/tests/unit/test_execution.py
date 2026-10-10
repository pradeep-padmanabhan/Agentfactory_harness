from datetime import timedelta

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import ExecutionSettings, ExecutionState, ExecutionStatus
from panasa_runtime_core.testing.builders import NOW


def _state(**overrides: object) -> ExecutionState:
    data: dict[str, object] = {
        "run_id": "r-1",
        "tenant_id": "t",
        "agent_id": "a",
        "agent_version": "4",
        "definition_hash": "sha256:" + "0" * 64,
        "session_id": "s",
        "started_at": NOW,
        "updated_at": NOW,
    }
    data.update(overrides)
    return ExecutionState.model_validate(data)


def test_settings_defaults() -> None:
    settings = ExecutionSettings()
    assert settings.max_iterations == 10
    assert settings.timeout_seconds == 30.0
    assert settings.streaming is False


@pytest.mark.parametrize("value", [0, 51])
def test_max_iterations_bounds(value: int) -> None:
    with pytest.raises(ValidationError):
        ExecutionSettings(max_iterations=value)


@pytest.mark.parametrize("value", [0, -1, 3601])
def test_timeout_bounds(value: float) -> None:
    with pytest.raises(ValidationError):
        ExecutionSettings(timeout_seconds=value)


def test_iteration_cannot_exceed_max_iterations() -> None:
    with pytest.raises(ValidationError):
        _state(settings=ExecutionSettings(max_iterations=3), iteration=4)
    assert _state(settings=ExecutionSettings(max_iterations=3), iteration=3).iteration == 3


def test_updated_at_not_before_started_at() -> None:
    with pytest.raises(ValidationError):
        _state(updated_at=NOW - timedelta(seconds=1))


def test_default_status_running() -> None:
    assert _state().status is ExecutionStatus.RUNNING
