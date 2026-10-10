"""G3 (0.4.2, draft.6): a paused run resumes only under the exact definition it started with.

Regression for the 0.4.1 verification probe ``resume: same version, different definition
hash`` (it resumed).
"""

from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config.artifact import DefinitionHash as ConfigDefinitionHash
from panasa_runtime_core.contracts import ExecutionState, ReviewStatus, utc_now
from panasa_runtime_core.contracts.common import DefinitionHash
from panasa_runtime_core.errors import CheckpointError
from panasa_runtime_core.framework import ResumeInput
from panasa_runtime_core.testing.engine_kit import SETTINGS, Harness, _pause_graph
from panasa_runtime_core.testing.reference_engine import ReferenceEngine


def _execution(**overrides: Any) -> ExecutionState:
    now = utc_now()
    data: dict[str, Any] = {
        "run_id": "run-1",
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "agent_version": "1",
        "definition_hash": "sha256:" + "a" * 64,
        "session_id": "s-1",
        "started_at": now,
        "updated_at": now,
    }
    data.update(overrides)
    return ExecutionState.model_validate(data)


def test_definition_hash_is_required_and_well_formed() -> None:
    assert _execution().definition_hash.startswith("sha256:")
    with pytest.raises(ValidationError):
        _execution(definition_hash=None)
    for bad in ("a" * 64, "sha256:" + "A" * 64, "sha256:" + "a" * 63, "md5:" + "a" * 64):
        with pytest.raises(ValidationError):
            _execution(definition_hash=bad)


def test_definition_hash_type_is_shared() -> None:
    assert ConfigDefinitionHash is DefinitionHash


async def test_same_version_different_hash_never_resumes() -> None:
    h = Harness(lambda s, p: ReferenceEngine(s, p))
    spec, steps = _pause_graph(h)
    await h.engine.run(spec, steps, h.initial("run-g3"), await h.ctx(), SETTINGS)
    other = await h.ctx(system_prompt="Reused version label, different artifact.")
    assert other.definition.definition.version == 1
    with pytest.raises(CheckpointError):
        await h.engine.resume(
            spec,
            steps,
            "run-g3",
            ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED),
            other,
            SETTINGS,
        )
    assert "after_pause" not in h.calls
    resumed = await h.engine.resume(
        spec,
        steps,
        "run-g3",
        ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED),
        await h.ctx(),
        SETTINGS,
    )
    assert resumed.state.execution.definition_hash == (await h.ctx()).definition.definition_hash
