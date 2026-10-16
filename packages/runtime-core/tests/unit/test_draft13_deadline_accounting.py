"""draft.13 (D12-4, D12-6): durable deadline accounting and write-ahead attempt evidence.

The golden hash below was produced by the COMMITTED draft.12 code (Core 0.6.0, ebbb041),
not by the code under test."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config.agent_definition import OrchestrationLimits
from panasa_runtime_core.config.integrity import canonical_definition_json, definition_hash
from panasa_runtime_core.contracts.delegation import EnvelopeSlice, effective_deadline
from panasa_runtime_core.contracts.run_tree import (
    SliceRequest,
    TreeBudget,
    apply_resume_clock,
    apply_suspend_clock,
    plan_slices,
)
from panasa_runtime_core.testing.builders import make_definition, pinned_orchestration

NOW = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)
DRAFT12_LIMITS_HASH = "sha256:5ffc08a030df2e0d153021016deab473dea2a46b6ec4149d99eb83f3f8bc4dda"


def _with_limits() -> object:
    orch = dict(pinned_orchestration("s-1", "s-2"))
    orch["limits"] = {"max_parallel": 2, "tree_timeout_seconds": 900, "max_total_steps": 30}
    return make_definition(role="orchestrator", capabilities={"orchestration": orch})


def test_explicit_limits_keep_their_draft12_hash() -> None:
    definition = _with_limits()
    assert definition_hash(definition) == DRAFT12_LIMITS_HASH  # type: ignore[arg-type]
    limits = json.loads(canonical_definition_json(definition))["capabilities"]["orchestration"][  # type: ignore[arg-type]
        "limits"
    ]
    assert "max_specialist_wait_seconds" not in limits


def test_a_non_default_wait_allowance_is_hashed() -> None:
    orch = dict(pinned_orchestration("s-1"))
    orch["limits"] = {"max_specialist_wait_seconds": 3600}
    changed = make_definition(role="orchestrator", capabilities={"orchestration": orch})
    assert "max_specialist_wait_seconds" in canonical_definition_json(changed)


def test_wait_allowance_bounds() -> None:
    assert OrchestrationLimits().max_specialist_wait_seconds == 86_400
    with pytest.raises(ValidationError):
        OrchestrationLimits(max_specialist_wait_seconds=604_801)


def _tree() -> TreeBudget:
    return TreeBudget.from_limits(OrchestrationLimits(tree_timeout_seconds=600), NOW)


def test_from_limits_sets_the_hard_bound() -> None:
    tree = _tree()
    assert tree.deadline == NOW + timedelta(seconds=600)
    assert tree.hard_deadline == NOW + timedelta(seconds=600 + 86_400)


def test_paused_time_extends_the_active_deadline_up_to_the_hard_bound() -> None:
    tree = apply_suspend_clock(_tree(), NOW + timedelta(seconds=60))
    assert apply_suspend_clock(tree, NOW + timedelta(hours=1)) == tree  # idempotent
    resumed = apply_resume_clock(tree, NOW + timedelta(seconds=60 + 7200))
    assert resumed.paused_at is None
    assert resumed.deadline == NOW + timedelta(seconds=600 + 7200)
    assert apply_resume_clock(resumed, NOW + timedelta(days=9)) == resumed  # idempotent
    capped = apply_resume_clock(apply_suspend_clock(resumed, NOW), NOW + timedelta(days=30))
    assert capped.deadline == capped.hard_deadline


def test_a_suspended_tree_cannot_reserve() -> None:
    tree = apply_suspend_clock(_tree(), NOW)
    with pytest.raises(ValueError):
        plan_slices(tree, [SliceRequest(delegation_key="dk1-" + "a" * 64, agent_id="s")], NOW)


def test_slices_carry_the_hard_bound_and_the_effective_deadline_uses_it() -> None:
    [piece] = plan_slices(
        _tree(), [SliceRequest(delegation_key="dk1-" + "a" * 64, agent_id="s")], NOW
    ).slices
    assert piece.hard_deadline == _tree().hard_deadline
    assert effective_deadline(piece.deadline, piece.hard_deadline, 3600) == piece.deadline + (
        timedelta(hours=1)
    )
    assert effective_deadline(piece.deadline, piece.hard_deadline, 10**9) == piece.hard_deadline
    assert effective_deadline(piece.deadline, None, -5) == piece.deadline  # never shortened


def test_envelope_without_a_hard_bound_serialises_as_draft12() -> None:
    slice_ = EnvelopeSlice(steps=1, deadline=NOW, max_parallel=1, max_depth=0)
    assert "hard_deadline" not in slice_.model_dump(mode="json")
    with pytest.raises(ValidationError):
        EnvelopeSlice(
            steps=1,
            deadline=NOW,
            max_parallel=1,
            max_depth=0,
            hard_deadline=NOW - timedelta(seconds=1),
        )
