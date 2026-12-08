"""Generated documents stay in sync with the inventory; CLI basics."""

from __future__ import annotations

from pathlib import Path

import pytest

from panasa_security_testing.cli import main
from panasa_security_testing.docs_gen import DOCS
from panasa_security_testing.inventory import load

SUITE = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", sorted(DOCS))
def test_committed_docs_match_inventory(name: str) -> None:
    committed = (SUITE / "docs" / name).read_text(encoding="utf-8")
    assert committed == DOCS[name](load()), f"regenerate with `panasa-security-test docs` ({name})"


def test_cli_validate(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["validate"]) == 0
    assert "38 scenarios" in capsys.readouterr().out


def test_cli_report_refuses_production_profile(tmp_path: Path) -> None:
    prof = tmp_path / "p.json"
    prof.write_text('{"name": "prod-x", "environment_class": "production"}', encoding="utf-8")
    assert main(["report", "--out", str(tmp_path / "o"), "--profile", str(prof)]) == 2
    assert not (tmp_path / "o").exists()


def test_cli_report_writes_formats(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["report", "--out", str(tmp_path)]) == 0
    assert "acceptance: NOT ACCEPTED" in capsys.readouterr().out
    assert (tmp_path / "report.junit.xml").exists()


def _write_checks(path: Path, *lines: dict[str, object]) -> Path:
    import json

    base = {
        "mode": "standard_single_agent",
        "signed_context": "not_relevant",
        "labels": [],
        "observed": "",
        "violates": [],
        "findings": [],
        "scope_gap": "",
        "evidence": {},
        "recorded_at": "2026-12-08T00:00:00+00:00",
    }
    path.write_text("".join(json.dumps(base | line) + "\n" for line in lines), encoding="utf-8")
    return path


def test_cli_report_merges_recorded_greybox_results(tmp_path: Path) -> None:
    import json

    checks = _write_checks(
        tmp_path / "checks.jsonl",
        {
            "scenario_id": "SEC-S-001",
            "name": "attack",
            "kind": "attack",
            "secure": False,
            "violates": ["Z-01"],
            "observed": "synthetic",
        },
        {"scenario_id": "SEC-S-001", "name": "ok", "kind": "positive_control", "secure": True},
        {"scenario_id": "SEC-S-002", "name": "attack", "kind": "attack", "secure": True},
        {"scenario_id": "SEC-S-002", "name": "ok", "kind": "positive_control", "secure": True},
    )
    out = tmp_path / "o"
    assert main(["report", "--out", str(out), "--greybox-results", str(checks)]) == 0
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    status = {r["scenario_id"]: r["status"] for r in report["results"]}
    assert status["SEC-S-001"] == "FAIL"
    assert status["SEC-S-002"] == "PASS"
    assert status["SEC-S-003"] == "NOT EXECUTED"  # baseline kept for unrecorded scenarios
    assert status["SEC-S-019"] == "BLOCKED — ARCHITECTURE DEPENDENCY"


def test_cli_report_rejects_unknown_greybox_scenario(tmp_path: Path) -> None:
    checks = _write_checks(
        tmp_path / "checks.jsonl",
        {"scenario_id": "SEC-S-999", "name": "ok", "kind": "positive_control", "secure": True},
    )
    # evidence for a scenario outside the inventory is refused, never silently dropped
    assert main(["report", "--out", str(tmp_path / "o"), "--greybox-results", str(checks)]) == 2
    assert not (tmp_path / "o").exists()
