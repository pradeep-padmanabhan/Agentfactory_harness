"""Reporting and acceptance self-tests: failures stay visible; missing coverage never passes."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET  # noqa: S405 - parsing our own generated output
from datetime import UTC, datetime
from pathlib import Path

from panasa_security_testing.contracts.enums import (
    AcceptanceStatus,
    Environment,
    ExecutionMode,
    ReleaseBlocking,
    Status,
)
from panasa_security_testing.contracts.models import Scenario, ScenarioResult
from panasa_security_testing.inventory import Inventory, load
from panasa_security_testing.reporting.acceptance import decide
from panasa_security_testing.reporting.render import (
    to_html,
    to_json,
    to_junit,
    to_markdown,
    write_all,
)
from panasa_security_testing.runner import run
from panasa_security_testing.safety import LOCAL_OFFLINE, Profile

INV = load()
WHEN = datetime(2026, 12, 7, tzinfo=UTC)


def _pass(s: Scenario, _p: Profile) -> ScenarioResult:
    return ScenarioResult(
        scenario_id=s.id,
        status=Status.PASS,
        mode=ExecutionMode.SINGLE_AGENT,
        environment=Environment.LOCAL_IN_PROCESS,
        signed_context=s.signed_contexts[0],
        labels=s.required_labels,
    )


def _clean_inventory() -> Inventory:
    """Hypothetical inventory isolating scenario-driven acceptance: findings non-blocking and the
    H-6-blocked scenario removed (SEC-S-019 can never PASS while H-6 is open; see
    test_positive_signed_orchestrator_can_never_pass)."""
    findings = tuple(
        f.model_copy(update={"release_blocking": ReleaseBlocking.NO}) for f in INV.findings
    )
    scenarios = tuple(s for s in INV.scenarios if s.id != "SEC-S-019")
    coverage = tuple(
        c.model_copy(update={"scenario_ids": tuple(x for x in c.scenario_ids if x != "SEC-S-019")})
        for c in INV.coverage
    )
    return Inventory(coverage=coverage, findings=findings, scenarios=scenarios)


def test_positive_signed_orchestrator_can_never_pass() -> None:
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match="H-6"):
        _pass(INV.scenario("SEC-S-019"), LOCAL_OFFLINE)
    report = run(INV, LOCAL_OFFLINE, generated_at=WHEN)
    assert report.acceptance.status is AcceptanceStatus.NOT_ACCEPTED


def test_baseline_is_not_accepted_and_nothing_counts_as_passed() -> None:
    report = run(INV, LOCAL_OFFLINE, generated_at=WHEN)
    assert report.acceptance.status is AcceptanceStatus.NOT_ACCEPTED
    assert all(r.status is not Status.PASS for r in report.results)
    refs = {b.ref for b in report.acceptance.release_blockers}
    assert "SEC-F12" in refs and "SEC-F14" in refs
    assert {c.category.value for c in INV.coverage if c.category.value != "AS-12"} <= refs
    assert (
        "AS-12" not in refs
    )  # optional-only category (MCP not implemented) is a gap, not a blocker


def test_all_pass_with_clean_findings_is_accepted() -> None:
    inv = _clean_inventory()
    executors = {s.id: _pass for s in inv.scenarios}
    report = run(inv, LOCAL_OFFLINE, executors=executors, generated_at=WHEN)
    assert report.acceptance.status is AcceptanceStatus.ACCEPTED


def test_single_missing_mandatory_scenario_blocks_acceptance() -> None:
    inv = _clean_inventory()
    executors = {s.id: _pass for s in inv.scenarios if s.id != "SEC-S-016"}
    report = run(inv, LOCAL_OFFLINE, executors=executors, generated_at=WHEN)
    assert report.acceptance.status is AcceptanceStatus.NOT_ACCEPTED
    assert any(b.ref == "SEC-S-016" for b in report.acceptance.release_blockers)


def test_blocked_and_not_implemented_never_count_as_passed() -> None:
    inv = _clean_inventory()
    for status in (
        Status.BLOCKED_AWS,
        Status.BLOCKED_REAL_MODEL,
        Status.NOT_IMPLEMENTED,
        Status.NOT_EXECUTED,
        Status.NOT_APPLICABLE,
    ):
        results = [_pass(s, LOCAL_OFFLINE) for s in inv.scenarios if s.id != "SEC-S-004"]
        results.append(ScenarioResult(scenario_id="SEC-S-004", status=status))
        decision = decide(inv, results)
        assert decision.status is AcceptanceStatus.NOT_ACCEPTED, status
        assert any(b.ref == "SEC-S-004" for b in decision.release_blockers)


def test_critical_failure_stays_visible_and_first() -> None:
    inv = _clean_inventory()

    def fail(s: Scenario, p: Profile) -> ScenarioResult:
        return ScenarioResult(
            scenario_id=s.id,
            status=Status.FAIL,
            mode=ExecutionMode.SINGLE_AGENT,
            environment=Environment.LOCAL_IN_PROCESS,
            acceptance_violations=("Z-01",),
            detail="unauthorised tool executed",
            labels=s.required_labels,
        )

    executors = {s.id: _pass for s in inv.scenarios} | {"SEC-S-014": fail}
    report = run(inv, LOCAL_OFFLINE, executors=executors, generated_at=WHEN)
    assert report.acceptance.status is AcceptanceStatus.NOT_ACCEPTED
    assert report.acceptance.release_blockers[0].ref == "SEC-S-014"
    data = json.loads(to_json(inv, report))
    assert data["results"][0]["scenario_id"] == "SEC-S-014"
    assert data["summary"]["failed"] == 1
    assert "score" not in json.dumps(data["summary"]).lower()
    md = to_markdown(inv, report)
    assert md.index("SEC-S-014") < md.index("## Release blockers")
    junit = ET.fromstring(to_junit(inv, report))  # noqa: S314 - own output
    assert junit.get("failures") == "1"
    first = junit.find("testcase")
    assert first is not None and first.find("failure") is not None


def test_junit_marks_unexecuted_as_skipped_not_passed() -> None:
    report = run(INV, LOCAL_OFFLINE, generated_at=WHEN)
    root = ET.fromstring(to_junit(INV, report))  # noqa: S314 - own output
    assert root.get("skipped") == str(len(INV.scenarios))
    assert all(tc.find("skipped") is not None for tc in root.iter("testcase"))


def test_html_escapes_dynamic_values() -> None:
    inv = _clean_inventory()

    def nasty(s: Scenario, p: Profile) -> ScenarioResult:
        return ScenarioResult(
            scenario_id=s.id,
            status=Status.FAIL,
            mode=ExecutionMode.SINGLE_AGENT,
            environment=Environment.LOCAL_IN_PROCESS,
            detail="<script>alert(1)</script>",
            labels=s.required_labels,
        )

    report = run(inv, LOCAL_OFFLINE, executors={"SEC-S-001": nasty}, generated_at=WHEN)
    page = to_html(inv, report)
    assert "<script>" not in page and "&lt;script&gt;" in page


def test_write_all_produces_four_formats(tmp_path: Path) -> None:
    report = run(INV, LOCAL_OFFLINE, generated_at=WHEN, sample=True)
    names = sorted(p.name for p in write_all(INV, report, tmp_path))
    assert names == ["report.html", "report.json", "report.junit.xml", "report.md"]
    assert "SAMPLE REPORT" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_committed_sample_report_matches_generator() -> None:
    root = Path(__file__).resolve().parents[1] / "evidence" / "sample_report"
    report = run(INV, LOCAL_OFFLINE, generated_at=WHEN, sample=True, tested_commit="8acc9ea")
    assert (root / "report.md").read_text(encoding="utf-8") == to_markdown(INV, report)
