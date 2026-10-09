"""D2: standard | orchestrator, with the legacy normalisation table."""

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import LEGACY_ROLE_MAP, AgentRole, normalise_role
from panasa_runtime_core.testing.builders import make_definition, orchestration

# Literal copy of legacy app/modules/registry/models.py _LEGACY_AGENT_TYPE_MAP.
LEGACY_TABLE = {
    "conversational": "standard",
    "task": "standard",
    "multi-step": "orchestrator",
    "rag": "standard",
    "tool_executor": "standard",
}


def test_role_enum_is_closed_to_two_values() -> None:
    assert {r.value for r in AgentRole} == {"standard", "orchestrator"}


@pytest.mark.parametrize(("legacy", "role"), sorted(LEGACY_TABLE.items()))
def test_retired_types_normalise_exactly_as_legacy(legacy: str, role: str) -> None:
    assert normalise_role(legacy).value == role


@pytest.mark.parametrize("current", ["standard", "orchestrator"])
def test_current_types_unchanged(current: str) -> None:
    assert normalise_role(current).value == current


def test_table_has_no_extra_entries() -> None:
    assert {k: v.value for k, v in LEGACY_ROLE_MAP.items()} == {
        **LEGACY_TABLE,
        "standard": "standard",
        "orchestrator": "orchestrator",
    }


@pytest.mark.parametrize("bad", ["Standard", "manager", "", "multi_step", "agent"])
def test_unknown_types_rejected(bad: str) -> None:
    with pytest.raises(ValueError):
        normalise_role(bad)


def test_orchestrator_requires_orchestration() -> None:
    with pytest.raises(ValidationError, match="role_orchestration_mismatch"):
        make_definition(role="orchestrator")
    assert make_definition(role="orchestrator", capabilities={"orchestration": orchestration()})


def test_standard_must_not_orchestrate() -> None:
    with pytest.raises(ValidationError, match="role_orchestration_mismatch"):
        make_definition(capabilities={"orchestration": orchestration()})


def test_orchestrator_cannot_delegate_to_itself() -> None:
    with pytest.raises(ValidationError):
        make_definition(
            role="orchestrator", capabilities={"orchestration": orchestration("agent-a")}
        )


@pytest.mark.parametrize("depth", [0, 6])
def test_delegation_depth_bounds(depth: int) -> None:
    orch = {**orchestration(), "max_delegation_depth": depth}
    with pytest.raises(ValidationError):
        make_definition(role="orchestrator", capabilities={"orchestration": orch})


def test_sub_agents_unique() -> None:
    with pytest.raises(ValidationError):
        make_definition(
            role="orchestrator", capabilities={"orchestration": orchestration("s1", "s1")}
        )
