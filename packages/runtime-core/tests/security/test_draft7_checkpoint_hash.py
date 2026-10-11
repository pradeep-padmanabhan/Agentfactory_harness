"""draft.7 (C4A-2): checkpoint metadata carries the definition hash; resume refuses a
checkpoint whose metadata hash differs from its payload."""

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import AuditEventType, Checkpoint, ReviewStatus, utc_now
from panasa_runtime_core.errors import CheckpointError
from panasa_runtime_core.framework import ResumeInput
from panasa_runtime_core.testing.engine_kit import SETTINGS, Harness, _pause_graph
from panasa_runtime_core.testing.reference_engine import ReferenceEngine


def test_checkpoint_requires_definition_hash() -> None:
    data = {
        "run_id": "r",
        "tenant_id": "t",
        "agent_id": "a",
        "agent_version": "1",
        "schema_version": 1,
        "created_at": utc_now(),
        "payload_ref": "p",
        "sequence": 0,
    }
    with pytest.raises(ValidationError):
        Checkpoint.model_validate(data)
    assert Checkpoint.model_validate({**data, "definition_hash": "sha256:" + "a" * 64})


async def test_metadata_hash_is_written_and_checked() -> None:
    """Mismatch WITHOUT any sequence change: the refusal comes from the hash check."""
    from panasa_runtime_core.testing import engine_kit

    await engine_kit.check_engine_checkpoint_metadata_hash_bound(lambda s, p: ReferenceEngine(s, p))


async def test_checkpoint_without_definition_hash_is_refused_on_resume() -> None:
    """A store holding pre-draft.7 metadata (no hash) cannot produce a Checkpoint: the
    engine refuses the resume with CheckpointError and runs no step."""
    h = Harness(lambda s, p: ReferenceEngine(s, p))
    spec, steps = _pause_graph(h)
    ctx = await h.ctx()
    await h.engine.run(spec, steps, h.initial("run-legacy"), ctx, SETTINGS)
    stored = await h.state_provider.load("run-legacy", ctx.security_context)
    legacy = stored.model_dump()
    del legacy["definition_hash"]

    class LegacyMetadataProvider(type(h.state_provider)):  # type: ignore[misc]
        async def load(self, run_id: str, security_context: object) -> Checkpoint:
            return Checkpoint.model_validate(legacy)

    h.engine.state_provider = LegacyMetadataProvider()
    with pytest.raises(CheckpointError):
        await h.engine.resume(
            spec,
            steps,
            "run-legacy",
            ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED),
            await h.ctx(),
            SETTINGS,
        )
    assert "after_pause" not in h.calls


def test_resume_refused_event_type() -> None:
    assert AuditEventType.RUN_RESUME_REFUSED.value == "run.resume_refused"
