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
