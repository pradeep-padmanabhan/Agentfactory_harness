"""draft.11 compatibility: existing definitions keep their hashes, existing checkpoints
still parse, and legacy (unpinned) orchestrators are parseable but never activatable.

The golden hashes and checkpoint fixtures were produced by the COMMITTED draft.10 code
(Core 0.4.8, commit 1082d2c), not by the code under test.
"""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    AgentDefinition,
    Severity,
    to_requirements,
    validate_definition,
)
from panasa_runtime_core.config.integrity import canonical_definition_json, definition_hash
from panasa_runtime_core.contracts import PauseKind
from panasa_runtime_core.framework.engine import RunState
from panasa_runtime_core.registry import CapabilityName, RequirementLevel, RuntimeEnvironment
from panasa_runtime_core.testing.builders import (
    make_definition,
    orchestration,
    pinned_orchestration,
    policy,
    tool_binding,
)
from tests.legacy_parity.schema_compat import document_hash, pre_p2r1_document

FIXTURES = Path(__file__).parent.parent / "fixtures" / "draft10_checkpoints"

DRAFT10_HASHES = {
    "standard": "sha256:9047953ea76f4387a7bfc20d60838ec610ac41e0ff00c9b15bcdd9c1562e8649",
    "tools": "sha256:6752ae3e2e183502da3b906f2c5abeb6df16c26bcf791b653474829f250cc493",
    "hitl": "sha256:9512d541b0ec3ecc75e422550220d93e790538b0343a182d33795472946d49b8",
    "legacy_orchestrator": (
        "sha256:8e4b4bef8c565b5fb7ffb0715580069cf13e3160a787aca83e3af7293ebda1bb"
    ),
}


def _definitions() -> dict[str, AgentDefinition]:
    return {
        "standard": make_definition(),
        "tools": make_definition(
            capabilities={"tools": {"bindings": [tool_binding()], "policies": [policy()]}}
        ),
        "hitl": make_definition(
            capabilities={"hitl": {"enabled": True, "trigger_conditions": ["high_risk"]}}
        ),
        "legacy_orchestrator": make_definition(
            role="orchestrator", capabilities={"orchestration": orchestration("sub-1", "sub-2")}
        ),
    }


@pytest.mark.parametrize("name", sorted(set(DRAFT10_HASHES) - {"tools"}))
def test_draft10_definition_hashes_unchanged(name: str) -> None:
    assert definition_hash(_definitions()[name]) == DRAFT10_HASHES[name]


def test_draft10_tools_definition_bytes_unchanged_but_now_refused() -> None:
    """P2-R1 SEC-F01: the draft.10 ``tools`` definition (ALLOW policy, schema stored as
    ``{}``) keeps its canonical bytes and hash, and is now refused, not reinterpreted."""
    document = pre_p2r1_document(_definitions()["tools"])
    assert document_hash(document) == DRAFT10_HASHES["tools"]
    with pytest.raises(ValidationError, match="schema_empty_ambiguous"):
        AgentDefinition.model_validate(document)


def test_new_orchestration_fields_absent_from_canonical_form_at_default() -> None:
    document = json.loads(canonical_definition_json(_definitions()["legacy_orchestrator"]))
    orchestration_doc = document["capabilities"]["orchestration"]
    for field in ("specialists", "strategy", "sequence", "rules", "aggregation", "limits"):
        assert field not in orchestration_doc
    assert "accept_delegation_from" not in document["identity"]
    assert "high_risk_initiator_scopes" not in document["identity"]


def test_specialist_pins_are_part_of_the_hash() -> None:
    one = make_definition(
        role="orchestrator", capabilities={"orchestration": pinned_orchestration("s-1")}
    )
    data = one.model_dump(mode="json")
    data["capabilities"]["orchestration"]["specialists"][0]["definition_hash"] = (
        "sha256:" + "c" * 64
    )
    other = AgentDefinition.model_validate(data)
    assert definition_hash(one) != definition_hash(other)
    assert '"specialists"' in canonical_definition_json(one)


@pytest.mark.parametrize(
    ("fixture", "kind"),
    [
        ("run_state_tool_approval.json", PauseKind.TOOL_APPROVAL),
        ("run_state_conversation_review.json", PauseKind.CONVERSATION_REVIEW),
    ],
)
def test_draft10_checkpoints_still_parse(fixture: str, kind: PauseKind) -> None:
    raw = (FIXTURES / fixture).read_text(encoding="utf-8").strip()
    state = RunState.model_validate_json(raw)
    assert state.pending is not None
    assert state.pending.kind is kind
    assert state.pending.kind.is_human_review
    assert json.loads(state.model_dump_json()) == json.loads(raw)  # round-trips unchanged


def test_specialist_wait_is_not_a_human_review() -> None:
    assert not PauseKind.WAITING_ON_SPECIALISTS.is_human_review


def test_legacy_orchestrator_parses_but_is_never_activatable() -> None:
    legacy = _definitions()["legacy_orchestrator"]
    problems = validate_definition(legacy, RuntimeEnvironment.DEVELOPMENT)
    assert any(p.code == "specialist_not_pinned" and p.severity is Severity.ERROR for p in problems)


def test_pinned_orchestrator_passes_definition_validation() -> None:
    pinned = make_definition(
        role="orchestrator", capabilities={"orchestration": pinned_orchestration("s-1", "s-2")}
    )
    codes = {p.code for p in validate_definition(pinned, RuntimeEnvironment.DEVELOPMENT)}
    assert "specialist_not_pinned" not in codes


def test_mixed_orchestration_shapes_rejected() -> None:
    mixed = {**orchestration("sub-1"), **pinned_orchestration("s-1")}
    with pytest.raises(ValidationError, match="mixed_orchestration_shapes"):
        make_definition(role="orchestrator", capabilities={"orchestration": mixed})


def test_standard_agents_never_require_delegation() -> None:
    requirements = to_requirements(make_definition())
    levels = {c: r.level for c, r in requirements.requirements.items()}
    assert levels[CapabilityName.DELEGATION] is RequirementLevel.DISABLED


def test_orchestrators_require_delegation_and_state() -> None:
    pinned = make_definition(
        role="orchestrator", capabilities={"orchestration": pinned_orchestration("s-1")}
    )
    levels = {c: r.level for c, r in to_requirements(pinned).requirements.items()}
    assert levels[CapabilityName.DELEGATION] is RequirementLevel.REQUIRED
    assert levels[CapabilityName.STATE] is RequirementLevel.REQUIRED


def _child_lineage():  # type: ignore[no-untyped-def]
    from panasa_runtime_core.contracts.lineage import RunLineage, SpecialistPin

    parent = SpecialistPin(
        agent_id="orchestrator-a", version=1, definition_hash="sha256:" + "a" * 64
    )
    return RunLineage.root("run-root").child(parent, "run-parent")


def test_root_run_state_serialises_exactly_as_draft10() -> None:
    raw = (FIXTURES / "run_state_tool_approval.json").read_text(encoding="utf-8").strip()
    state = RunState.model_validate_json(raw)
    assert state.execution.lineage is None
    assert "lineage" not in state.model_dump_json()


def test_child_lineage_round_trips_in_execution_state() -> None:
    raw = json.loads((FIXTURES / "run_state_tool_approval.json").read_text(encoding="utf-8"))
    lineage = _child_lineage()
    raw["execution"]["lineage"] = lineage.model_dump(mode="json")
    state = RunState.model_validate(raw)
    assert state.execution.lineage == lineage
    assert RunState.model_validate_json(state.model_dump_json()) == state


@pytest.mark.parametrize(
    "broken",
    [
        {"correlation_id": "other"},
        {"depth": 2},
        {"parent_run_id": None},
    ],
)
def test_inconsistent_lineage_rejected(broken: dict[str, object]) -> None:
    from panasa_runtime_core.contracts.lineage import RunLineage

    data = _child_lineage().model_dump(mode="json") | broken
    with pytest.raises(ValidationError):
        RunLineage.model_validate(data)


def test_lineage_keys_are_permitted_audit_attributes() -> None:
    from panasa_runtime_core.contracts import AuditEvent, AuditEventType, AuditResult
    from panasa_runtime_core.testing.builders import NOW

    event = AuditEvent(
        event_id="evt-1",
        timestamp=NOW,
        tenant_id="tenant-a",
        agent_id="orchestrator-a",
        event_type=AuditEventType.DELEGATION_REQUESTED,
        principal_id="svc",
        action="delegate",
        resource="specialist-a",
        result=AuditResult.ALLOWED,
        attributes={
            "root_run_id": "run-root",
            "parent_run_id": "run-parent",
            "correlation_id": "run-root",
            "depth": 1,
            "delegation_key": "dk1-" + "1" * 64,
            "reason_code": "assertion_replayed",
        },
    )
    assert event.attributes["depth"] == 1
