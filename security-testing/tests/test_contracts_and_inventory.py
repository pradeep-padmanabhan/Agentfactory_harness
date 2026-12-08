"""Schema and inventory completeness self-tests."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from panasa_security_testing.contracts.enums import (
    Category,
    Environment,
    EvidenceLabel,
    ExecutionMode,
    FindingClass,
    ModeSupport,
    ReleaseBlocking,
    SignedContext,
    Status,
)
from panasa_security_testing.contracts.models import Finding, ScenarioResult
from panasa_security_testing.inventory import (
    BASELINE_STATUS,
    Inventory,
    InventoryError,
    load,
    validate,
)

INV = load()


def test_inventory_counts_and_categories() -> None:
    assert {c.category for c in INV.coverage} == set(Category)
    assert len(INV.coverage) == 15
    assert [f.id for f in INV.findings] == [f"SEC-F{i:02d}" for i in range(1, 27)]
    assert [s.id for s in INV.scenarios] == [f"SEC-S-{i:03d}" for i in range(1, 39)]


def test_every_scenario_declares_all_eight_modes() -> None:
    for s in INV.scenarios:
        assert set(s.modes) == set(ExecutionMode), s.id


def test_priority_findings_and_cf_mapping_present() -> None:
    refs = {f.proposal_ref for f in INV.findings if f.proposal_ref}
    for i in range(1, 11):
        assert any(r.startswith(f"CF-{i}") for r in refs), f"CF-{i} missing"


def test_confirmed_defects_are_reproduced_by_their_own_scenarios() -> None:
    """P2 honesty rule: a confirmed defect cites the scenario that reproduced it."""
    confirmed = [f for f in INV.findings if f.classification is FindingClass.CONFIRMED_DEFECT]
    assert confirmed, "P2 reproduced defects; an empty set means the register regressed"
    for f in INV.findings:
        if f.observation_method != "reproduced":
            continue
        assert f.reproduction_scenarios, f.id
        assert any(sid in f.actual_observed_behaviour for sid in f.reproduction_scenarios), f.id
    for f in confirmed:
        assert f.observation_method == "reproduced", f.id


def test_confirmed_defect_requires_reproduction() -> None:
    base = INV.finding("SEC-F08").model_dump()
    assert base["observation_method"] == "code_reading"
    base["classification"] = FindingClass.CONFIRMED_DEFECT
    with pytest.raises(ValidationError):
        Finding.model_validate(base)


def test_accepted_design_cannot_be_release_blocking() -> None:
    base = INV.finding("SEC-F11").model_dump()
    base["release_blocking"] = ReleaseBlocking.YES
    with pytest.raises(ValidationError):
        Finding.model_validate(base)


def test_signed_multi_agent_contexts_kept_apart() -> None:
    assert INV.scenario("SEC-S-017").signed_contexts == (
        SignedContext.LOCAL_UNSIGNED_ORCHESTRATION,
    )
    assert SignedContext.SIGNED_ORCHESTRATOR_REFUSAL in INV.scenario("SEC-S-018").signed_contexts
    s19 = INV.scenario("SEC-S-019")
    assert s19.signed_contexts == (SignedContext.SIGNED_ORCHESTRATOR_POSITIVE_BLOCKED_H6,)
    assert BASELINE_STATUS["SEC-S-019"] is Status.BLOCKED_ARCHITECTURE
    assert all(
        s19.modes[m] is ModeSupport.BLOCKED_H6
        for m in (ExecutionMode.ORCHESTRATOR, ExecutionMode.SPECIALIST, ExecutionMode.DELEGATED)
    )


def test_not_implemented_capabilities_report_not_implemented() -> None:
    assert BASELINE_STATUS["SEC-S-026"] is Status.NOT_IMPLEMENTED  # real tool executor
    assert BASELINE_STATUS["SEC-S-032"] is Status.NOT_IMPLEMENTED  # MCP


def test_cross_reference_errors_are_detected() -> None:
    bad = Inventory(coverage=INV.coverage[1:], findings=INV.findings, scenarios=INV.scenarios)
    with pytest.raises(InventoryError, match="AS-01"):
        validate(bad)


def test_result_validators_enforce_labels() -> None:
    with pytest.raises(ValidationError, match="EMULATOR"):
        ScenarioResult(
            scenario_id="SEC-S-004",
            status=Status.PASS,
            mode=ExecutionMode.SINGLE_AGENT,
            environment=Environment.AWS_EMULATOR,
        )
    with pytest.raises(ValidationError, match="H-6"):
        ScenarioResult(
            scenario_id="SEC-S-019",
            status=Status.PASS,
            mode=ExecutionMode.ORCHESTRATOR,
            environment=Environment.LOCAL_IN_PROCESS,
            signed_context=SignedContext.SIGNED_ORCHESTRATOR_POSITIVE_BLOCKED_H6,
        )
    with pytest.raises(ValidationError, match="test path"):
        ScenarioResult(
            scenario_id="SEC-S-017",
            status=Status.NOT_EXECUTED,
            signed_context=SignedContext.LOCAL_UNSIGNED_ORCHESTRATION,
        )
    with pytest.raises(ValidationError, match="always a FAIL"):
        ScenarioResult(
            scenario_id="SEC-S-001",
            status=Status.PASS,
            mode=ExecutionMode.SINGLE_AGENT,
            environment=Environment.LOCAL_IN_PROCESS,
            acceptance_violations=("Z-01",),
        )
    with pytest.raises(ValidationError, match="environment and mode"):
        ScenarioResult(scenario_id="SEC-S-001", status=Status.PASS)


def test_unknown_fields_are_refused() -> None:
    with pytest.raises(ValidationError):
        ScenarioResult.model_validate(
            {"scenario_id": "SEC-S-001", "status": "NOT EXECUTED", "score": 99}
        )


def test_dev_guardrail_scenarios_carry_label() -> None:
    for sid in ("SEC-S-020", "SEC-S-021", "SEC-S-029"):
        assert EvidenceLabel.NO_PRODUCTION_GUARDRAIL in INV.scenario(sid).required_labels


def test_tool_scenarios_carry_simulated_label() -> None:
    for sid in ("SEC-S-001", "SEC-S-012", "SEC-S-026"):
        assert EvidenceLabel.SIMULATED_TOOLS_NOT_NETWORK in INV.scenario(sid).required_labels
